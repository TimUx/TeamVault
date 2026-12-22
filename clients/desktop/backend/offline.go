package backend

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"
)

// OfflineKeys is the sealed identity blob needed to unlock offline (same
// fields as GET /api/vault/keys) — ciphertext only, never plaintext.
type OfflineKeys struct {
	SaltB64                     string `json:"salt_b64"`
	EncryptedPrivateKeyNonceB64 string `json:"encrypted_private_key_nonce_b64"`
	EncryptedPrivateKeyB64      string `json:"encrypted_private_key_b64"`
	PublicKeyB64                string `json:"public_key_b64"`
}

// OfflineSecret is a cached ciphertext row (same shape as GET /api/secrets/{id}).
type OfflineSecret struct {
	ID                 string         `json:"id"`
	TitleCiphertextB64 string         `json:"title_ciphertext_b64"`
	TitleNonceB64      string         `json:"title_nonce_b64"`
	CiphertextB64      string         `json:"ciphertext_b64"`
	NonceB64           string         `json:"nonce_b64"`
	KeyVersion         uint32         `json:"key_version"`
	Envelope           map[string]any `json:"envelope"`
	Visibility         string         `json:"visibility,omitempty"`
	HasAccess          bool           `json:"has_access"`
	CreatedBy          string         `json:"created_by,omitempty"`
	CreatedByUsername  string         `json:"created_by_username,omitempty"`
	SharedUsers        []string       `json:"shared_users,omitempty"`
	SharedGroups       []string       `json:"shared_groups,omitempty"`
}

// OfflineSnapshot is a full, ciphertext-only vault snapshot cached to disk
// so the desktop app keeps working without a server connection. Same
// zero-knowledge contract as web/static/offline-store.js.
type OfflineSnapshot struct {
	Version      int             `json:"version"`
	TenantID     string          `json:"tenant_id"`
	TenantSlug   string          `json:"tenant_slug"`
	TenantName   string          `json:"tenant_name,omitempty"`
	UserID       string          `json:"user_id"`
	Username     string          `json:"username"`
	SyncedAt     time.Time       `json:"synced_at"`
	Keys         OfflineKeys     `json:"keys"`
	CryptoParams map[string]any  `json:"crypto_params"`
	Secrets      []OfflineSecret `json:"secrets"`
}

// OfflineCacheEnvelope contains only encrypted snapshot data and the metadata
// required to bind it to a user, tenant, origin, and security profile.
type OfflineCacheEnvelope struct {
	Format             string   `json:"format"`
	Version            int      `json:"version"`
	Profile            string   `json:"profile"`
	TenantID           string   `json:"tenant_id"`
	TenantSlug         string   `json:"tenant_slug"`
	TenantName         string   `json:"tenant_name,omitempty"`
	UserID             string   `json:"user_id"`
	Username           string   `json:"username"`
	Origin             string   `json:"origin"`
	CreatedAt          string   `json:"created_at"`
	ExpiresAt          string   `json:"expires_at"`
	PolicyVersion      int      `json:"policy_version"`
	EffectivePolicy    string   `json:"effective_policy"`
	ServerRequirement  string   `json:"server_requirement,omitempty"`
	RequiredFactors    []string `json:"required_factors"`
	KeyslotID          string   `json:"keyslot_id"`
	KeyslotKind        string   `json:"keyslot_kind"`
	KeyslotVersion     int      `json:"keyslot_version"`
	KDF                string   `json:"kdf"`
	SnapshotAlgorithm  string   `json:"snapshot_algorithm"`
	SaltB64            string   `json:"salt_b64"`
	WrappedDEKNonceB64 string   `json:"wrapped_dek_nonce_b64"`
	WrappedDEKB64      string   `json:"wrapped_dek_b64"`
	SnapshotNonceB64   string   `json:"snapshot_nonce_b64"`
	CiphertextB64      string   `json:"ciphertext_b64"`
	SecretCount        int      `json:"secret_count"`
}

func offlineSnapshotPath(tenantSlug, username string) (string, error) {
	dir, err := configDir()
	if err != nil {
		return "", err
	}
	safe := func(s string) string {
		if s == "" {
			return "_"
		}
		return strings.Map(func(r rune) rune {
			if r == '/' || r == '\\' || r == ':' || unicode.IsControl(r) || strings.ContainsRune(`*?"<>|`, r) {
				return '_'
			}
			return r
		}, s)
	}
	name := "offline-" + safe(tenantSlug) + "-" + safe(username) + ".json"
	return filepath.Join(dir, name), nil
}

// ErrOfflineCacheUnreadable means that a copy exists but cannot be used.
var ErrOfflineCacheUnreadable = errors.New("Die Offline-Kopie auf diesem Gerät ist beschädigt oder gehört zu einem anderen Betriebssystem-Konto. Bitte online anmelden und neu synchronisieren.")

// LoadOfflineCache returns the protected cache envelope for tenant/user.
func LoadOfflineCache(tenantSlug, username string) (OfflineCacheEnvelope, bool, error) {
	p, err := offlineSnapshotPath(tenantSlug, username)
	if err != nil {
		return OfflineCacheEnvelope{}, false, err
	}
	return readOfflineCache(p)
}

func readOfflineCache(path string) (OfflineCacheEnvelope, bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return OfflineCacheEnvelope{}, false, nil
		}
		return OfflineCacheEnvelope{}, false, fmt.Errorf("Offline-Kopie kann nicht gelesen werden: %w", err)
	}
	var cache OfflineCacheEnvelope
	raw, err = unprotectForAccount(raw)
	if err != nil || json.Unmarshal(raw, &cache) != nil {
		return OfflineCacheEnvelope{}, false, ErrOfflineCacheUnreadable
	}
	return cache, true, nil
}

// SaveOfflineCache persists the encrypted cache envelope with user-only
// permissions, replacing any previous format for this tenant/user.
func SaveOfflineCache(cache OfflineCacheEnvelope) error {
	p, err := offlineSnapshotPath(cache.TenantSlug, cache.Username)
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(cache, "", "  ")
	if err != nil {
		return err
	}
	raw, err = protectForAccount(raw)
	if err != nil {
		return fmt.Errorf("Offline-Kopie kann nicht an das Windows-Konto gebunden werden: %w", err)
	}
	return writeFileAtomic(p, raw)
}

// Deadline is the time from which the copy must not exist any more: the last
// synchronization plus the retention period. A period that the administrator
// shortened later also applies to existing copies; a longer one does not.
func (cache OfflineCacheEnvelope) Deadline() (time.Time, bool) {
	created, expires, ok := cacheTimes(cache)
	if !ok {
		return time.Time{}, false
	}
	if limit := created.Add(LoadClientPolicy(cache.Origin).Retention()); limit.Before(expires) {
		return limit, true
	}
	return expires, true
}

// Expired reports whether the retention period of the copy has passed.
func (cache OfflineCacheEnvelope) Expired() bool {
	deadline, ok := cache.Deadline()
	return !ok || !time.Now().Before(deadline)
}

// PurgeExpiredOfflineCaches deletes every local copy, of any account, that was
// not synchronized within its retention period. Copies whose own time cannot
// be read are judged by the file time.
func PurgeExpiredOfflineCaches() error {
	dir, err := configDir()
	if err != nil {
		return err
	}
	paths, err := filepath.Glob(filepath.Join(dir, "offline-*.json"))
	if err != nil {
		return err
	}
	var errs []error
	for _, path := range paths {
		cache, ok, err := readOfflineCache(path)
		if ok && err == nil {
			if _, _, valid := cacheTimes(cache); valid {
				if cache.Expired() {
					errs = append(errs, removeIfExists(path))
				}
				continue
			}
		}
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		if time.Since(info.ModTime()) >= DefaultClientPolicy().Retention() {
			errs = append(errs, removeIfExists(path))
		}
	}
	return errors.Join(errs...)
}

func removeIfExists(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// DeleteOfflineSnapshot removes a cached snapshot (e.g. on explicit logout
// with "forget this device").
func DeleteOfflineSnapshot(tenantSlug, username string) error {
	p, err := offlineSnapshotPath(tenantSlug, username)
	if err != nil {
		return err
	}
	return removeIfExists(p)
}
