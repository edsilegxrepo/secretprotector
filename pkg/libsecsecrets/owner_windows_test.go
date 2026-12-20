//go:build windows

// Package libsecsecrets Windows key-file final handle path, owner SID, and strict NTFS DACL unit tests.
//
// Objective:
// Verify that readProtectedKeyFile enforces handle-based final path verification
// (GetFinalPathNameByHandleW), owner SID checks, and a strict NTFS DACL allowlist on
// Windows, additively to validateWindowsKeyPath.
//
// Scenarios Covered:
//   - Owner-only protected DACL passing ResolveKey.
//   - SYSTEM and Administrators ACEs and owner SIDs allowed.
//   - Everyone, BUILTIN\Users (read and DELETE-only), Authenticated Users (read and modify 0x1301bf),
//     and arbitrary non-allowed SIDs (INTERACTIVE / S-1-5-4) rejected with ErrInsecurePermissions
//     and unescaped copy-pasteable icacls hints.
//   - NULL DACL rejected; empty DACL (0 ACEs) and INHERIT_ONLY_ACE allowed.
//   - Mismatched and nil owner SIDs rejected with ErrInsecurePermissions + /setowner hint.
//   - Synthetic mock handles without Fd() skipped cleanly.
//   - Handle-based final path check (checkWindowsFinalPath) and additive %TEMP% path blocking.
package libsecsecrets

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/edsilegxrepo/secretprotector/internal/testutil"
	"golang.org/x/sys/windows"
)

func TestWindowsKeyACL_OwnerOnlyAndElevatedAllowed(t *testing.T) {
	t.Parallel()
	dir := makeTempDirInWD(t)

	// 1. Strict owner-only DACL passes.
	ownerOnly := testutil.WriteProtectedKeyFile(t, dir, "owner.key")
	got, err := ResolveKey(context.Background(), "", "", ownerOnly)
	if err != nil {
		t.Fatalf("owner-only key failed: %v", err)
	}
	if len(got) != 32 {
		t.Fatalf("expected 32-byte key, got %d", len(got))
	}

	// 2. Owner + SYSTEM + Administrators ACEs remain allowed.
	sysSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatalf("create SYSTEM SID: %v", err)
	}
	admSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		t.Fatalf("create Administrators SID: %v", err)
	}
	elevated := testutil.WriteProtectedKeyFile(
		t,
		dir,
		"elevated.key",
		testutil.MakeAllowACE(sysSID, windows.GENERIC_ALL, windows.NO_INHERITANCE),
		testutil.MakeAllowACE(admSID, windows.GENERIC_ALL, windows.NO_INHERITANCE),
	)
	if _, err := ResolveKey(context.Background(), "", "", elevated); err != nil {
		t.Fatalf("owner+SYSTEM+Admins key failed: %v", err)
	}
}

func TestWindowsKeyACL_RejectsForbiddenACEs(t *testing.T) {
	t.Parallel()
	dir := makeTempDirInWD(t)
	cases := []struct {
		name     string
		sidType  windows.WELL_KNOWN_SID_TYPE
		perms    windows.ACCESS_MASK
		wantName string
	}{
		{"Everyone", windows.WinWorldSid, windows.FILE_READ_DATA, "Everyone"},
		{"BuiltinUsers", windows.WinBuiltinUsersSid, windows.FILE_READ_DATA, `BUILTIN\Users`},
		{"AuthenticatedUsersRead", windows.WinAuthenticatedUserSid, windows.FILE_READ_DATA, "Authenticated Users"},
		{"AuthenticatedUsersModify", windows.WinAuthenticatedUserSid, 0x1301bf, "Authenticated Users"},
		{"DeleteOnlyBuiltinUsers", windows.WinBuiltinUsersSid, windows.DELETE, `BUILTIN\Users`},
		{"WriteDACBuiltinUsers", windows.WinBuiltinUsersSid, windows.WRITE_DAC, `BUILTIN\Users`},
		{"WriteOwnerBuiltinUsers", windows.WinBuiltinUsersSid, windows.WRITE_OWNER, `BUILTIN\Users`},
		{"InteractiveSID", windows.WinInteractiveSid, windows.FILE_READ_DATA, "SID S-1-5-4"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			badSID, err := windows.CreateWellKnownSid(tc.sidType)
			if err != nil {
				t.Fatalf("CreateWellKnownSid(%s): %v", tc.name, err)
			}
			keyFile := testutil.WriteProtectedKeyFile(
				t,
				dir,
				tc.name+".key",
				testutil.MakeAllowACE(badSID, tc.perms, windows.NO_INHERITANCE),
			)
			_, err = ResolveKey(context.Background(), "", "", keyFile)
			if !errors.Is(err, ErrInsecurePermissions) {
				t.Fatalf("expected ErrInsecurePermissions for %s, got %v", tc.name, err)
			}
			if !strings.Contains(err.Error(), tc.wantName) || !strings.Contains(err.Error(), "icacls") {
				t.Fatalf("expected principal %q and icacls hint in error, got %v", tc.wantName, err)
			}
			// Verify icacls path is copy-pasteable (single backslashes, not Go %q-escaped).
			if !strings.Contains(err.Error(), `icacls "`+keyFile+`"`) {
				t.Fatalf("expected unescaped copy-pasteable icacls path %q, got %v", keyFile, err)
			}
		})
	}
}

func TestWindowsKeyACL_NullEmptyAndInheritOnly(t *testing.T) {
	t.Parallel()
	userSID := testutil.CurrentUserSID(t)
	sids, err := getWellKnownSIDs()
	if err != nil {
		t.Fatalf("getWellKnownSIDs: %v", err)
	}

	// NULL DACL must fail closed.
	if err := inspectDACL(nil, userSID, sids, `C:\keys\null.key`); !errors.Is(err, ErrInsecurePermissions) || !strings.Contains(err.Error(), "NULL DACL") || !strings.Contains(err.Error(), `icacls "C:\keys\null.key"`) {
		t.Fatalf("expected NULL DACL ErrInsecurePermissions with unescaped icacls hint, got %v", err)
	}

	// Empty DACL (0 ACEs) denies all access and passes inspection.
	emptyACL := &windows.ACL{}
	if err := inspectDACL(emptyACL, userSID, sids, `C:\keys\empty.key`); err != nil {
		t.Fatalf("expected empty DACL to pass, got %v", err)
	}

	// INHERIT_ONLY_ACE for Everyone does not grant access to this file.
	worldSID, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(Everyone): %v", err)
	}
	inheritOnlyACL, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{
		testutil.MakeAllowACE(worldSID, windows.FILE_READ_DATA, windows.INHERIT_ONLY_ACE|windows.OBJECT_INHERIT_ACE),
	}, nil)
	if err != nil {
		t.Fatalf("ACLFromEntries(inherit-only): %v", err)
	}
	if err := inspectDACL(inheritOnlyACL, userSID, sids, `C:\keys\inherit.key`); err != nil {
		t.Fatalf("expected INHERIT_ONLY_ACE to be ignored, got %v", err)
	}
}

func TestWindowsKeyACL_InspectOwnerSID(t *testing.T) {
	t.Parallel()
	userSID := testutil.CurrentUserSID(t)
	sids, err := getWellKnownSIDs()
	if err != nil {
		t.Fatalf("getWellKnownSIDs: %v", err)
	}

	for _, tc := range []struct {
		name    string
		owner   *windows.SID
		wantErr bool
	}{
		{"current-user", userSID, false},
		{"system", sids.systemSID, false},
		{"administrators", sids.adminsSID, false},
		{"nil-owner", nil, true},
		{"mismatched-users", sids.usersSID, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := inspectOwnerSID(tc.owner, userSID, sids.systemSID, sids.adminsSID, `C:\keys\master.key`)
			if tc.wantErr {
				if !errors.Is(err, ErrInsecurePermissions) || !strings.Contains(err.Error(), "/setowner") {
					t.Fatalf("expected ErrInsecurePermissions with /setowner hint, got %v", err)
				}
			} else if err != nil {
				t.Fatalf("unexpected error for %s: %v", tc.name, err)
			}
		})
	}
}

func TestWindowsKeyACL_MockHandleSkipped(t *testing.T) {
	t.Parallel()
	mock := &mockFileHandle{Reader: strings.NewReader("x")}
	if err := checkWindowsFinalPath(mock, `C:\keys\mock.key`, nil); err != nil {
		t.Fatalf("expected synthetic mock without Fd() to skip final path check, got %v", err)
	}
	if err := checkWindowsKeyACL(mock, `C:\keys\mock.key`); err != nil {
		t.Fatalf("expected synthetic mock without Fd() to be skipped, got %v", err)
	}
}

func TestWindowsFinalPath_EnforcesOnOpenedHandle(t *testing.T) {
	t.Parallel()
	// Unprivileged testing uses a direct handle in %TEMP% (creating real NTFS symlinks requires elevation/Developer Mode).
	tempDir := t.TempDir()
	tempKey := testutil.WriteProtectedKeyFile(t, tempDir, "in-temp.key")
	tf, err := os.Open(tempKey)
	if err != nil {
		t.Fatalf("open temp key: %v", err)
	}
	defer func() { _ = tf.Close() }()
	if err := checkWindowsFinalPath(tf, `C:\safe\looking\alias.key`, []string{tempDir}); !errors.Is(err, ErrInsecureLocation) {
		t.Fatalf("expected ErrInsecureLocation for handle in %%TEMP%%, got %v", err)
	}

	// Handle opened outside %TEMP% must pass cleanly.
	safeDir := makeTempDirInWD(t)
	safeKey := testutil.WriteProtectedKeyFile(t, safeDir, "safe.key")
	sf, err := os.Open(safeKey)
	if err != nil {
		t.Fatalf("open safe key: %v", err)
	}
	defer func() { _ = sf.Close() }()
	if err := checkWindowsFinalPath(sf, safeKey, []string{tempDir}); err != nil {
		t.Fatalf("expected safe handle outside %%TEMP%% to pass, got %v", err)
	}
}

func TestWindowsKeyACL_AdditiveWithPathBlock(t *testing.T) {
	t.Parallel()
	// Even with a strict owner-only DACL, a key file inside %TEMP% must still fail ErrInsecureLocation.
	tempDir := t.TempDir()
	keyFile := testutil.WriteProtectedKeyFile(t, tempDir, "strict-in-temp.key")
	if _, err := ResolveKey(context.Background(), "", "", keyFile); !errors.Is(err, ErrInsecureLocation) {
		t.Fatalf("expected ErrInsecureLocation for strict-DACL key inside %%TEMP%%, got %v", err)
	}
}

func TestWindowsKeyACL_DenyAceAndNonForbiddenRights(t *testing.T) {
	t.Parallel()
	dir := makeTempDirInWD(t)
	sids, err := getWellKnownSIDs()
	if err != nil {
		t.Fatalf("getWellKnownSIDs: %v", err)
	}

	// Explicit DENY_ACCESS ACE for Everyone must pass inspectDACL without a false positive.
	userSID := testutil.CurrentUserSID(t)
	denyEveryoneACE := windows.EXPLICIT_ACCESS{
		AccessPermissions: windows.FILE_READ_DATA,
		AccessMode:        windows.DENY_ACCESS,
		Inheritance:       windows.NO_INHERITANCE,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
			TrusteeValue: windows.TrusteeValueFromSID(sids.worldSID),
		},
	}
	denyACL, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{
		testutil.MakeAllowACE(userSID, windows.GENERIC_ALL, windows.NO_INHERITANCE),
		denyEveryoneACE,
	}, nil)
	if err != nil {
		t.Fatalf("ACLFromEntries(deny Everyone): %v", err)
	}
	if err := inspectDACL(denyACL, userSID, sids, `C:\keys\deny-everyone.key`); err != nil {
		t.Fatalf("expected DENY_ACCESS ACE for Everyone to pass inspectDACL, got %v", err)
	}

	// End-to-end: DENY_ACCESS ACE for Guests does not lock out current user and passes ResolveKey.
	guestSID, err := windows.CreateWellKnownSid(windows.WinBuiltinGuestsSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(Guests): %v", err)
	}
	denyGuestACE := windows.EXPLICIT_ACCESS{
		AccessPermissions: windows.FILE_READ_DATA,
		AccessMode:        windows.DENY_ACCESS,
		Inheritance:       windows.NO_INHERITANCE,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
			TrusteeValue: windows.TrusteeValueFromSID(guestSID),
		},
	}
	withDeny := testutil.WriteProtectedKeyFile(t, dir, "with-deny.key", denyGuestACE)
	if _, err := ResolveKey(context.Background(), "", "", withDeny); err != nil {
		t.Fatalf("expected DENY_ACCESS ACE for Guests to pass ResolveKey, got %v", err)
	}

	// Non-forbidden rights (SYNCHRONIZE | FILE_READ_ATTRIBUTES) for BUILTIN\Users must pass.
	withBenign := testutil.WriteProtectedKeyFile(
		t,
		dir,
		"with-benign.key",
		testutil.MakeAllowACE(sids.usersSID, windows.SYNCHRONIZE|windows.FILE_READ_ATTRIBUTES, windows.NO_INHERITANCE),
	)
	if _, err := ResolveKey(context.Background(), "", "", withBenign); err != nil {
		t.Fatalf("expected SYNCHRONIZE|FILE_READ_ATTRIBUTES ACE for BUILTIN\\Users to pass, got %v", err)
	}
}

func TestWindowsKeyACL_JunctionIntoTempBlocked(t *testing.T) {
	t.Parallel()
	// NTFS directory junctions (mklink /J) work without elevation or Developer Mode on Windows.
	targetTemp := t.TempDir()
	_ = testutil.WriteProtectedKeyFile(t, targetTemp, "secret.key")

	safeParent := makeTempDirInWD(t)
	junction := filepath.Join(safeParent, "junction-link")
	out, err := exec.Command("cmd", "/c", "mklink", "/J", junction, targetTemp).CombinedOutput()
	if err != nil {
		t.Fatalf("mklink /J failed: %v (%s)", err, string(out))
	}
	t.Cleanup(func() { _ = os.Remove(junction) })

	aliasKey := filepath.Join(junction, "secret.key")
	if _, err := ResolveKey(context.Background(), "", "", aliasKey); !errors.Is(err, ErrInsecureLocation) {
		t.Fatalf("expected ErrInsecureLocation for NTFS junction into %%TEMP%%, got %v", err)
	}

	// Verify checkWindowsFinalPath directly rejects the opened handle too.
	f, err := os.Open(aliasKey)
	if err != nil {
		t.Fatalf("open junction alias key: %v", err)
	}
	defer func() { _ = f.Close() }()
	if err := checkWindowsFinalPath(f, aliasKey, []string{targetTemp}); !errors.Is(err, ErrInsecureLocation) {
		t.Fatalf("expected checkWindowsFinalPath ErrInsecureLocation for junction handle, got %v", err)
	}
}
