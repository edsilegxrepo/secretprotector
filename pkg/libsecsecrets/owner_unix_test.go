//go:build !windows

// Package libsecsecrets Unix key-file ownership unit tests.
//
// Objective:
// Validate that readProtectedKeyFile rejects key files whose Unix owner UID differs from the process effective UID
// while permitting files owned by the current effective user.
//
// Scenarios Covered:
// - Mismatched owner UID returning ErrInsecurePermissions.
// - Matching owner UID resolving a valid 32-byte key.
package libsecsecrets

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// TestUnixFileOwnershipEnforcement validates Unix effective-UID enforcement on key files.
//
// Scenario:
// 1. Provide a mock stat UID differing from effective UID -> must fail with ErrInsecurePermissions.
// 2. Provide a matching mock stat UID and effective UID -> must resolve the 32-byte master key.
//
// Success Criteria:
// - UID mismatch fails fast with ErrInsecurePermissions.
// - Matching UID succeeds and decodes a 32-byte key.
func TestUnixFileOwnershipEnforcement(t *testing.T) {
	t.Parallel()
	keyHex := strings.Repeat("a", 64)

	makeDeps := func(uid uint32, euid int) sysDeps {
		return sysDeps{
			goos:    "linux",
			geteuid: func() int { return euid },
			openFile: func(name string) (fileHandle, error) {
				return &mockFileHandle{
					Reader: strings.NewReader(keyHex),
					info: &mockFileInfo{
						mode: 0o400,
						size: int64(len(keyHex)),
						sys:  &syscall.Stat_t{Uid: uid},
					},
				}, nil
			},
		}
	}

	// 1. Verify mismatched owner UID returns ErrInsecurePermissions.
	if _, err := makeDeps(99999, 1000).resolveKey(context.Background(), "", "", "/etc/secrets/master.key"); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("expected ErrInsecurePermissions for uid mismatch, got %v", err)
	}

	// 2. Verify matching owner UID resolves the 32-byte key cleanly.
	got, err := makeDeps(1000, 1000).resolveKey(context.Background(), "", "", "/etc/secrets/master.key")
	if err != nil {
		t.Fatalf("expected matching uid to succeed, got %v", err)
	}
	if len(got) != 32 {
		t.Fatalf("expected 32-byte key, got %d", len(got))
	}
}

// TestUnixRealSymlinkAndNonRegularRejected exercises real OS symlinks and FIFOs on Unix.
func TestUnixRealSymlinkAndNonRegularRejected(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	// 1. Real symlink pointing to a group/world-readable 0644 file must be rejected.
	insecureTarget := filepath.Join(dir, "target.key")
	if err := os.WriteFile(insecureTarget, []byte(strings.Repeat("a", 64)), 0o644); err != nil {
		t.Fatalf("write target: %v", err)
	}
	if err := os.Chmod(insecureTarget, 0o644); err != nil {
		t.Fatalf("chmod target: %v", err)
	}
	linkPath := filepath.Join(dir, "link.key")
	if err := os.Symlink(insecureTarget, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := ResolveKey(context.Background(), "", "", linkPath); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("expected ErrInsecurePermissions for symlink to 0644 key, got %v", err)
	}

	// 2. Real symlink pointing to a valid 0400 file owned by the current user resolves cleanly.
	secureTarget := filepath.Join(dir, "secure.key")
	if err := os.WriteFile(secureTarget, []byte(strings.Repeat("b", 64)), 0o400); err != nil {
		t.Fatalf("write secure target: %v", err)
	}
	secureLink := filepath.Join(dir, "secure-link.key")
	if err := os.Symlink(secureTarget, secureLink); err != nil {
		t.Fatalf("symlink secure: %v", err)
	}
	got, err := ResolveKey(context.Background(), "", "", secureLink)
	if err != nil || len(got) != 32 {
		t.Fatalf("expected symlink to 0400 key to resolve, got len=%d err=%v", len(got), err)
	}

	// 3. Real directory (non-regular file) must be rejected with ErrInsecurePermissions.
	subDir := filepath.Join(dir, "dir.key")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if _, err := ResolveKey(context.Background(), "", "", subDir); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("expected ErrInsecurePermissions for directory key path, got %v", err)
	}

	// 4. Real FIFO opened non-blocking via sysDeps.openFile must be rejected as non-regular.
	fifoPath := filepath.Join(dir, "pipe.key")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	fifoDeps := newTestDeps()
	fifoDeps.openFile = func(name string) (fileHandle, error) {
		return os.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	}
	if _, err := fifoDeps.resolveKey(context.Background(), "", "", fifoPath); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("expected ErrInsecurePermissions for FIFO key path, got %v", err)
	}
}
