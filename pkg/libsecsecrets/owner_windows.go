//go:build windows

// Package libsecsecrets Windows key-file path, ownership, and NTFS DACL verification helper.
//
// Objective:
// Enforce owner-only security boundaries on Windows master key files directly on the
// opened OS file handle (eliminating TOCTOU windows), additive to the path-location
// checks performed by validateWindowsKeyPath (Public/Temp/tmp blocking).
//
// Enforcement:
//   - Final handle path check: Verifies the opened kernel handle's normalized path via
//     GetFinalPathNameByHandleW against Public/Temp/tmp rules (closes symlink-swap TOCTOU).
//   - Owner SID check: File owner must match the current process token user SID,
//     NT AUTHORITY\SYSTEM, or BUILTIN\Administrators (mirroring Unix owner_unix.go).
//   - Strict NTFS DACL allowlist: Rejects NULL DACLs and any ACCESS_ALLOWED_ACE (excluding
//     INHERIT_ONLY_ACE) granting read, write, DELETE, or ACL-modification rights to any
//     principal other than the current user, NT AUTHORITY\SYSTEM, or BUILTIN\Administrators.
//     Empty DACLs (0 ACEs) and deny ACEs remain permitted.
package libsecsecrets

import (
	"fmt"
	"os"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// keyForbiddenMask covers standard and generic read, write, DELETE, and ACL-modification
// rights that allow reading, deleting, modifying, or re-ACLing a master key file.
const keyForbiddenMask = windows.ACCESS_MASK(
	windows.GENERIC_ALL |
		windows.GENERIC_READ | windows.GENERIC_WRITE |
		windows.FILE_READ_DATA | windows.FILE_WRITE_DATA |
		windows.FILE_APPEND_DATA |
		windows.FILE_WRITE_ATTRIBUTES | windows.FILE_WRITE_EA |
		windows.DELETE |
		windows.WRITE_DAC | windows.WRITE_OWNER,
)

type wellKnownSIDCache struct {
	once         sync.Once
	systemSID    *windows.SID
	adminsSID    *windows.SID
	worldSID     *windows.SID
	usersSID     *windows.SID
	authUsersSID *windows.SID
	err          error
}

var cachedSIDs wellKnownSIDCache

func getWellKnownSIDs() (*wellKnownSIDCache, error) {
	cachedSIDs.once.Do(func() {
		var err error
		if cachedSIDs.systemSID, err = windows.CreateWellKnownSid(windows.WinLocalSystemSid); err != nil {
			cachedSIDs.err = fmt.Errorf("create SYSTEM SID: %w", err)
			return
		}
		if cachedSIDs.adminsSID, err = windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid); err != nil {
			cachedSIDs.err = fmt.Errorf("create Administrators SID: %w", err)
			return
		}
		if cachedSIDs.worldSID, err = windows.CreateWellKnownSid(windows.WinWorldSid); err != nil {
			cachedSIDs.err = fmt.Errorf("create Everyone SID: %w", err)
			return
		}
		if cachedSIDs.usersSID, err = windows.CreateWellKnownSid(windows.WinBuiltinUsersSid); err != nil {
			cachedSIDs.err = fmt.Errorf("create Users SID: %w", err)
			return
		}
		if cachedSIDs.authUsersSID, err = windows.CreateWellKnownSid(windows.WinAuthenticatedUserSid); err != nil {
			cachedSIDs.err = fmt.Errorf("create Authenticated Users SID: %w", err)
			return
		}
	})
	if cachedSIDs.err != nil {
		return nil, cachedSIDs.err
	}
	return &cachedSIDs, nil
}

// checkWindowsFinalPath resolves the opened kernel handle's normalized final path via
// GetFinalPathNameByHandleW and checks it against insecure Public/Temp/tmp boundaries,
// closing any symlink-swap TOCTOU window between os.Open and filepath.EvalSymlinks.
// Synthetic in-memory mocks without an Fd() method are skipped cleanly.
func checkWindowsFinalPath(f fileHandle, origPath string, tempDirs []string) error {
	fdProvider, ok := f.(interface{ Fd() uintptr })
	if !ok {
		return nil
	}

	const maxFinalPathUTF16 = 65536
	buf := make([]uint16, windows.MAX_PATH)
	for {
		bufLen := len(buf)
		if bufLen > maxFinalPathUTF16 {
			return fmt.Errorf("%w: final handle path exceeds %d UTF-16 code units for %q", ErrInsecureLocation, maxFinalPathUTF16, origPath)
		}
		n, err := windows.GetFinalPathNameByHandle(
			windows.Handle(fdProvider.Fd()),
			&buf[0],
			uint32(bufLen), // #nosec G115 -- bounded by bufLen <= maxFinalPathUTF16 (65536)
			0,              // FILE_NAME_NORMALIZED | VOLUME_NAME_DOS
		)
		// Belt-and-suspenders alongside defer f.Close() in readProtectedKeyFile.
		runtime.KeepAlive(f)
		if err != nil {
			return fmt.Errorf("%w: resolve final handle path for %q: %v", ErrInsecureLocation, origPath, err)
		}
		if n == 0 {
			return fmt.Errorf("%w: empty final handle path for %q", ErrInsecureLocation, origPath)
		}
		if int(n) < bufLen {
			finalPath := windows.UTF16ToString(buf[:n])
			if isInsecureWindowsPath(finalPath, tempDirs) {
				return fmt.Errorf("%w: %s", ErrInsecureLocation, origPath)
			}
			return nil
		}
		if int(n) >= maxFinalPathUTF16 {
			return fmt.Errorf("%w: final handle path exceeds %d UTF-16 code units for %q", ErrInsecureLocation, maxFinalPathUTF16, origPath)
		}
		buf = make([]uint16, int(n)+1)
	}
}

// checkWindowsKeyACL validates both the owner SID and NTFS DACL directly on the opened
// file handle. Synthetic in-memory mocks without an Fd() method are skipped cleanly.
func checkWindowsKeyACL(f fileHandle, path string) error {
	fdProvider, ok := f.(interface{ Fd() uintptr })
	if !ok {
		return nil
	}

	sd, err := windows.GetSecurityInfo(
		windows.Handle(fdProvider.Fd()),
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.OWNER_SECURITY_INFORMATION,
	)
	// Belt-and-suspenders alongside defer f.Close() in readProtectedKeyFile.
	runtime.KeepAlive(f)
	if err != nil {
		return fmt.Errorf("%w: inspect key file %q NTFS security descriptor: %v", ErrInsecurePermissions, path, err)
	}

	ownerSID, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("%w: read key file %q owner SID: %v", ErrInsecurePermissions, path, err)
	}

	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		return fmt.Errorf("%w: open current process token: %v", ErrInsecurePermissions, err)
	}
	defer func() {
		_ = token.Close()
	}()

	tokenUser, err := token.GetTokenUser()
	if err != nil {
		return fmt.Errorf("%w: read current process token user: %v", ErrInsecurePermissions, err)
	}

	sids, err := getWellKnownSIDs()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInsecurePermissions, err)
	}

	if err := inspectOwnerSID(ownerSID, tokenUser.User.Sid, sids.systemSID, sids.adminsSID, path); err != nil {
		return err
	}

	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("%w: read key file %q DACL: %v", ErrInsecurePermissions, path, err)
	}
	return inspectDACL(dacl, tokenUser.User.Sid, sids, path)
}

// inspectOwnerSID verifies the key file owner matches the current user, NT AUTHORITY\SYSTEM,
// or BUILTIN\Administrators.
func inspectOwnerSID(ownerSID, currentUserSID, systemSID, adminsSID *windows.SID, path string) error {
	if ownerSID == nil {
		return fmt.Errorf("%w: key file %q has no owner SID; set owner with: icacls \"%s\" /setowner \"<USER>\"", ErrInsecurePermissions, path, path)
	}
	if isAllowedSID(ownerSID, currentUserSID, systemSID, adminsSID) {
		return nil
	}
	return fmt.Errorf("%w: key file %q owner SID %s does not match current user, SYSTEM, or Administrators; set owner with: icacls \"%s\" /setowner \"<USER>\"", ErrInsecurePermissions, path, ownerSID.String(), path)
}

func isAllowedSID(sid, currentUserSID, systemSID, adminsSID *windows.SID) bool {
	if currentUserSID != nil && sid.Equals(currentUserSID) {
		return true
	}
	if systemSID != nil && sid.Equals(systemSID) {
		return true
	}
	if adminsSID != nil && sid.Equals(adminsSID) {
		return true
	}
	return false
}

func describeForbiddenSID(sid *windows.SID, sids *wellKnownSIDCache) string {
	if sids != nil {
		switch {
		case sids.worldSID != nil && sid.Equals(sids.worldSID):
			return "Everyone"
		case sids.usersSID != nil && sid.Equals(sids.usersSID):
			return `BUILTIN\Users`
		case sids.authUsersSID != nil && sid.Equals(sids.authUsersSID):
			return "Authenticated Users"
		}
	}
	return "SID " + sid.String()
}

// inspectDACL enforces a strict allowlist on the NTFS DACL: rejects NULL DACLs and any
// ACCESS_ALLOWED_ACE (skipping INHERIT_ONLY_ACE) granting read, write, DELETE, or
// ACL-modification rights to any principal other than currentUserSID, NT AUTHORITY\SYSTEM,
// or BUILTIN\Administrators. Empty DACLs (0 ACEs) and deny ACEs remain permitted.
// Note: rare conditional ACCESS_ALLOWED_CALLBACK_ACE_TYPE entries are intentionally ignored.
func inspectDACL(dacl *windows.ACL, currentUserSID *windows.SID, sids *wellKnownSIDCache, path string) error {
	if dacl == nil {
		return fmt.Errorf("%w: key file %q has an unrestricted NULL DACL; restrict with: icacls \"%s\" /inheritance:r /grant:r \"<USER>:(R)\"", ErrInsecurePermissions, path, path)
	}

	var sysSID, admSID *windows.SID
	if sids != nil {
		sysSID = sids.systemSID
		admSID = sids.adminsSID
	}

	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("%w: read ACE %d on key file %q: %v", ErrInsecurePermissions, i, path, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		if ace.Mask&keyForbiddenMask == 0 {
			continue
		}
		// #nosec G103 -- required Win32 API cast to read variable-length SID from ACCESS_ALLOWED_ACE
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !isAllowedSID(sid, currentUserSID, sysSID, admSID) {
			return fmt.Errorf("%w: key file %q NTFS ACL grants access to %s (mask 0x%x); restrict with: icacls \"%s\" /inheritance:r /grant:r \"<USER>:(R)\"", ErrInsecurePermissions, path, describeForbiddenSID(sid, sids), ace.Mask, path)
		}
	}
	return nil
}

// checkFileOwner is a no-op on Windows because owner SID verification runs inside checkWindowsKeyACL.
func checkFileOwner(_ os.FileInfo, _ func() int) error {
	return nil
}
