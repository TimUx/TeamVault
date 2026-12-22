//go:build !windows

package backend

const canProtectForAccount = false

// Linux has no counterpart to DPAPI that is present on every desktop; the
// files stay protected by the account (0600) and their own encryption.
func protectForAccount(raw []byte) ([]byte, error)   { return raw, nil }
func unprotectForAccount(raw []byte) ([]byte, error) { return raw, nil }
