//go:build !windows

// Package testutil provides internal test helpers shared exclusively by
// secretprotector test suites (no-op stubs on Unix where tests enforce 0600 POSIX modes).
package testutil

import "testing"

// RestrictDirOwnerOnly is a no-op on Unix.
func RestrictDirOwnerOnly(_ *testing.T, _ string) {}

// GrantUsersReadACE is a no-op on Unix.
func GrantUsersReadACE(_ *testing.T, _ string) {}

// GrantSystemAndAdminsACEs is a no-op on Unix.
func GrantSystemAndAdminsACEs(_ *testing.T, _ string) {}
