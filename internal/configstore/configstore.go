// Package configstore persists instance configuration as an AES-256-GCM sealed blob.
//
// Security decision: Config encryption is orthogonal to vault Zero-Knowledge.
// The server may hold LDAP/SMTP secrets after unlock; it must never hold vault
// plaintext. Key derivation uses HKDF-SHA256 because MASTER_UNLOCK_KEY is a
// high-entropy keyfile (not a user password) — Argon2id is reserved for vault
// master-password KDF on the client (Prinzip 4).
package configstore

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"os"
	"path/filepath"
	"time"

	"github.com/teamvault/teamvault/internal/cryptocore"
	"github.com/teamvault/teamvault/internal/store"
)

const (
	fileName   = "config.sealed"
	nonceSize  = 12
	currentVer = 1
	hkdfInfo   = "teamvault-config-v1"
	macInfo    = "teamvault-mac-v1"
	backupInfo = "teamvault-backup-v1"
	auditInfo  = "teamvault-audit-v1"
)

// Data is the plaintext configuration held only in process memory after unlock.
type Data struct {
	Version     int           `json:"version"`
	Initialized bool          `json:"initialized"`
	UpdatedAt   time.Time     `json:"updated_at"`
	Storage     StorageConfig `json:"storage"`
	// AuditChained tells that the audit log is linked. Kept here, out of reach of
	// whoever can only write to the database: a log without its head is then no
	// longer mistaken for one from before the chain.
	AuditChained bool `json:"audit_chained,omitempty"`
	// Extra holds future wizard fields (LDAP, mail, …) without schema churn.
	Extra        json.RawMessage     `json:"extra,omitempty"`
	PendingSetup *store.InitialSetup `json:"pending_setup,omitempty"`
}

type StorageConfig struct {
	Backend string `json:"backend"` // sqlite | postgres | json
	DSN     string `json:"dsn"`
}

type Store struct {
	path   string
	aead   cipher.AEAD
	macKey []byte
	backup cipher.AEAD
	audit  []byte
}

// Open derives the AEAD key from unlockKey and prepares the store at dir.
func Open(dir string, unlockKey []byte) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	aead, err := newAEAD(unlockKey, hkdfInfo)
	if err != nil {
		return nil, err
	}
	backup, err := newAEAD(unlockKey, backupInfo)
	if err != nil {
		return nil, err
	}
	audit, err := hkdfSHA256(unlockKey, nil, []byte(auditInfo), 32)
	if err != nil {
		return nil, err
	}
	macKey, err := hkdfSHA256(unlockKey, nil, []byte(macInfo), 32)
	if err != nil {
		return nil, err
	}
	s := &Store{path: filepath.Join(dir, fileName), aead: aead, macKey: macKey, backup: backup, audit: audit}
	return s, s.recoverTmp()
}

// newAEAD derives a separate key per purpose.
func newAEAD(unlockKey []byte, info string) (cipher.AEAD, error) {
	key, err := hkdfSHA256(unlockKey, nil, []byte(info), 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// hkdfSHA256 implements RFC 5869 using stdlib HMAC-SHA256 (not a custom primitive).
func hkdfSHA256(secret, salt, info []byte, length int) ([]byte, error) {
	if length > 255*sha256.Size {
		return nil, errors.New("hkdf length too large")
	}
	if salt == nil {
		salt = make([]byte, sha256.Size)
	}
	prk := hkdfExtract(sha256.New, secret, salt)
	return hkdfExpand(sha256.New, prk, info, length)
}

func hkdfExtract(hash func() hash.Hash, secret, salt []byte) []byte {
	m := hmac.New(hash, salt)
	_, _ = m.Write(secret)
	return m.Sum(nil)
}

func hkdfExpand(hash func() hash.Hash, prk, info []byte, length int) ([]byte, error) {
	hashLen := hash().Size()
	n := (length + hashLen - 1) / hashLen
	var out, t []byte
	for i := 1; i <= n; i++ {
		m := hmac.New(hash, prk)
		_, _ = m.Write(t)
		_, _ = m.Write(info)
		_, _ = m.Write([]byte{byte(i)})
		t = m.Sum(nil)
		out = append(out, t...)
	}
	return out[:length], nil
}

func (s *Store) Exists() bool {
	_, err := os.Stat(s.path)
	return err == nil
}

// Load decrypts and returns config. ErrNotExist if first run.
func (s *Store) Load() (*Data, error) {
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotExist
		}
		return nil, err
	}
	if len(raw) < nonceSize {
		return nil, errors.New("config blob truncated")
	}
	nonce, ct := raw[:nonceSize], raw[nonceSize:]
	pt, err := s.aead.Open(nil, nonce, ct, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrDecrypt, err)
	}
	var d Data
	if err := json.Unmarshal(pt, &d); err != nil {
		return nil, err
	}
	return &d, nil
}

// Save encrypts and atomically replaces the sealed config file.
func (s *Store) Save(d *Data) error {
	d.Version = currentVer
	d.UpdatedAt = time.Now().UTC()
	pt, err := json.Marshal(d)
	if err != nil {
		return err
	}
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	ct := s.aead.Seal(nil, nonce, pt, nil)
	out := append(append([]byte{}, nonce...), ct...)
	tmp := s.path + ".tmp"
	if err := writeSynced(tmp, out); err != nil {
		return err
	}
	// The old file stays in place until the new one replaces it. On Windows the
	// destination may be briefly locked by another program, hence the retries.
	for i := 0; ; i++ {
		err := os.Rename(tmp, s.path)
		if err == nil {
			break
		}
		if i == 7 {
			return err
		}
		time.Sleep(time.Duration(20*(i+1)) * time.Millisecond)
	}
	syncDir(filepath.Dir(s.path))
	return nil
}

func writeSynced(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}

// syncDir makes the rename durable; not every system supports it.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

// recoverTmp puts a complete leftover of an interrupted Save in place. Versions
// up to 1.6.11 removed the config before renaming the new one.
func (s *Store) recoverTmp() error {
	if s.Exists() {
		return nil
	}
	tmp := &Store{path: s.path + ".tmp", aead: s.aead}
	if _, err := tmp.Load(); err != nil {
		return nil // none, or incomplete
	}
	return os.Rename(tmp.path, s.path)
}

var ErrNotExist = errors.New("config store does not exist")

// ErrDecrypt is returned by Load if the config does not belong to the unlock key.
var ErrDecrypt = errors.New("config decrypt failed (wrong unlock key or corrupt file)")

const (
	blobAAD   = "teamvault-blob-v1"
	blobAADv2 = "teamvault-blob-v2"
)

func blobContext(context []string) []byte {
	return cryptocore.AppendFields(nil, append([]string{blobAADv2}, context...)...)
}

// SealBlob encrypts a small secret (e.g. TOTP) with the unlock-derived AEAD.
// It opens only with the same context, which names what the blob belongs to.
// Output: version byte (2) || nonce || ciphertext.
func (s *Store) SealBlob(plain []byte, context ...string) ([]byte, error) {
	out := make([]byte, 1+nonceSize, 1+nonceSize+len(plain)+16)
	out[0] = 2
	nonce := out[1:]
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return s.aead.Seal(out, nonce, plain, blobContext(context)), nil
}

// OpenBlob decrypts a SealBlob payload. Returns error if corrupt, sealed for
// another context or with another key.
func (s *Store) OpenBlob(blob []byte, context ...string) ([]byte, error) {
	return s.openBlob(blob, 2, blobContext(context))
}

// OpenLegacyBlob decrypts a blob of version 1, which is not bound to a context.
func (s *Store) OpenLegacyBlob(blob []byte) ([]byte, error) {
	return s.openBlob(blob, 1, []byte(blobAAD))
}

func (s *Store) openBlob(blob []byte, version byte, aad []byte) ([]byte, error) {
	if len(blob) < 1+nonceSize+16 {
		return nil, errors.New("blob truncated")
	}
	if blob[0] != version {
		return nil, errors.New("unsupported blob version")
	}
	return s.aead.Open(nil, blob[1:1+nonceSize], blob[1+nonceSize:], aad)
}

// SealBackup encrypts an instance backup; header is authenticated as well.
func (s *Store) SealBackup(plain, header []byte) ([]byte, error) {
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return s.backup.Seal(nonce, nonce, plain, header), nil
}

func (s *Store) OpenBackup(sealed, header []byte) ([]byte, error) {
	if len(sealed) < nonceSize {
		return nil, errors.New("backup truncated")
	}
	return s.backup.Open(nil, sealed[:nonceSize], sealed[nonceSize:], header)
}

// AuditKey is the key that links the entries of the audit log.
func (s *Store) AuditKey() []byte { return s.audit }

// MAC returns a value for data that stays the same across restarts and cannot be
// predicted without the unlock key.
func (s *Store) MAC(data string) []byte {
	m := hmac.New(sha256.New, s.macKey)
	m.Write([]byte(data))
	return m.Sum(nil)
}
