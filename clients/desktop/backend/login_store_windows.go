//go:build windows

package backend

import "os"

// The file is bound to the Windows account with DPAPI.
func storeLogin(path string, raw []byte) error {
	raw, err := protectForAccount(raw)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, raw)
}

func readLogin(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return unprotectForAccount(raw)
}

func removeLogin(path string) error { return os.Remove(path) }
