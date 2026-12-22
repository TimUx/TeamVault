package backend

import (
	"errors"
	"os"
	"strings"
)

// KeyError means that the offline copy needs a software key: none was given
// or remembered, or the one used does not fit.
type KeyError struct {
	Missing bool
	Msg     string
}

func (e *KeyError) Error() string { return e.Msg }

// CanRememberOfflineKey reports whether this system can bind the software key
// to the signed-in account. Elsewhere it would lie readable next to the copy.
const CanRememberOfflineKey = canProtectForAccount

func offlineKeyPath(tenantSlug, username string) (string, error) {
	p, err := offlineSnapshotPath(tenantSlug, username)
	return strings.TrimSuffix(p, ".json") + ".key", err
}

// SaveOfflineKey remembers the software key of an account on this device.
func SaveOfflineKey(tenantSlug, username, keyB64 string) error {
	if !CanRememberOfflineKey {
		return errors.New("Der Software-Key kann auf diesem Betriebssystem nicht geschützt gespeichert werden.")
	}
	key, err := DecodeOfflineSoftwareKey(keyB64)
	if err != nil {
		return err
	}
	zeroBytes(key)
	p, err := offlineKeyPath(tenantSlug, username)
	if err != nil {
		return err
	}
	raw, err := protectForAccount([]byte(strings.TrimSpace(keyB64)))
	if err != nil {
		return err
	}
	return writeFileAtomic(p, raw)
}

// HasOfflineKey reports whether a software key is remembered.
func HasOfflineKey(tenantSlug, username string) bool {
	p, err := offlineKeyPath(tenantSlug, username)
	if err != nil || !CanRememberOfflineKey {
		return false
	}
	_, err = os.Stat(p)
	return err == nil
}

// DeleteOfflineKey removes the remembered software key.
func DeleteOfflineKey(tenantSlug, username string) error {
	p, err := offlineKeyPath(tenantSlug, username)
	if err != nil {
		return err
	}
	return removeIfExists(p)
}

// ResolveOfflineKey decodes the given key or, if empty, the remembered one.
func ResolveOfflineKey(tenantSlug, username, keyB64 string) ([]byte, error) {
	if strings.TrimSpace(keyB64) != "" {
		return DecodeOfflineSoftwareKey(keyB64)
	}
	if !HasOfflineKey(tenantSlug, username) {
		return nil, &KeyError{Missing: true, Msg: "Für die Offline-Kopie wird der Software-Key benötigt."}
	}
	unreadable := &KeyError{Msg: "Der auf diesem Gerät gemerkte Software-Key ist nicht lesbar. Bitte erneut laden."}
	p, err := offlineKeyPath(tenantSlug, username)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, unreadable
	}
	if raw, err = unprotectForAccount(raw); err != nil {
		return nil, unreadable
	}
	defer zeroBytes(raw)
	key, err := DecodeOfflineSoftwareKey(string(raw))
	if err != nil {
		return nil, unreadable
	}
	return key, nil
}
