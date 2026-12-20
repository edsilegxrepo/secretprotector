//go:build windows

// Package testutil provides internal Windows NTFS ACL helpers shared exclusively
// by secretprotector test suites (internal/ prevents external module imports and
// keeps zero test code in production binaries or public APIs).
package testutil

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// CurrentUserSID returns the SID of the current process token user.
func CurrentUserSID(t *testing.T) *windows.SID {
	t.Helper()
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		t.Fatalf("OpenProcessToken: %v", err)
	}
	defer func() { _ = token.Close() }()
	tu, err := token.GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	return tu.User.Sid
}

// SetProtectedDACL replaces inherited ACEs on path with a protected DACL built from entries.
func SetProtectedDACL(t *testing.T, path string, entries []windows.EXPLICIT_ACCESS) {
	t.Helper()
	acl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		t.Fatalf("ACLFromEntries(%s): %v", path, err)
	}
	if err := windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		acl,
		nil,
	); err != nil {
		t.Fatalf("SetNamedSecurityInfo(%s): %v", path, err)
	}
}

// MakeAllowACE constructs a GRANT_ACCESS EXPLICIT_ACCESS entry for sid.
func MakeAllowACE(sid *windows.SID, perms windows.ACCESS_MASK, inherit uint32) windows.EXPLICIT_ACCESS {
	return windows.EXPLICIT_ACCESS{
		AccessPermissions: perms,
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       inherit,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
			TrusteeValue: windows.TrusteeValueFromSID(sid),
		},
	}
}

// RestrictDirOwnerOnly replaces inherited ACEs on dir with a protected owner-only DACL
// so key files created inside dir during Windows tests pass checkWindowsKeyACL.
func RestrictDirOwnerOnly(t *testing.T, dir string) {
	t.Helper()
	inherit := uint32(windows.CONTAINER_INHERIT_ACE | windows.OBJECT_INHERIT_ACE)
	SetProtectedDACL(t, dir, []windows.EXPLICIT_ACCESS{
		MakeAllowACE(CurrentUserSID(t), windows.GENERIC_ALL, inherit),
	})
}

// WriteProtectedKeyFile writes a 64-char hex key file inside dir with a protected owner-only
// DACL plus any optional extra ACE entries.
func WriteProtectedKeyFile(t *testing.T, dir, name string, extras ...windows.EXPLICIT_ACCESS) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(strings.Repeat("a", 64)), 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}
	entries := append([]windows.EXPLICIT_ACCESS{
		MakeAllowACE(CurrentUserSID(t), windows.GENERIC_ALL, windows.NO_INHERITANCE),
	}, extras...)
	SetProtectedDACL(t, p, entries)
	return p
}

// GrantUsersReadACE replaces path's DACL with current user full access plus BUILTIN\Users read access.
func GrantUsersReadACE(t *testing.T, path string) {
	t.Helper()
	usersSID, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(Users): %v", err)
	}
	SetProtectedDACL(t, path, []windows.EXPLICIT_ACCESS{
		MakeAllowACE(CurrentUserSID(t), windows.GENERIC_ALL, windows.NO_INHERITANCE),
		MakeAllowACE(usersSID, windows.FILE_READ_DATA, windows.NO_INHERITANCE),
	})
}

// GrantSystemAndAdminsACEs replaces path's DACL with current user, SYSTEM, and Administrators full access.
func GrantSystemAndAdminsACEs(t *testing.T, path string) {
	t.Helper()
	sysSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(SYSTEM): %v", err)
	}
	admSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(Administrators): %v", err)
	}
	SetProtectedDACL(t, path, []windows.EXPLICIT_ACCESS{
		MakeAllowACE(CurrentUserSID(t), windows.GENERIC_ALL, windows.NO_INHERITANCE),
		MakeAllowACE(sysSID, windows.GENERIC_ALL, windows.NO_INHERITANCE),
		MakeAllowACE(admSID, windows.GENERIC_ALL, windows.NO_INHERITANCE),
	})
}
