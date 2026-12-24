package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"
)

// SnapshotSecret is one vault item in a StoreSnapshot (ciphertext + envelopes only).
type SnapshotSecret struct {
	Meta SecretMeta      `json:"meta"`
	Blob *CiphertextBlob `json:"blob,omitempty"`
	Envs []KeyEnvelope   `json:"envelopes"`
}

// SnapshotTrashed is a deleted secret that can still be restored.
type SnapshotTrashed struct {
	SnapshotSecret
	DeletedAt time.Time `json:"deleted_at"`
	DeletedBy UserID    `json:"deleted_by"`
}

// SnapshotRecords is the backend-neutral payload inside StoreSnapshot.Records.
// Extra fields are additive: older snapshots without groups/webauthn/shares still import.
type SnapshotRecords struct {
	Tenants      []Tenant             `json:"tenants"`
	Users        []UserRecord         `json:"users"`
	Secrets      []SnapshotSecret     `json:"secrets"`
	Groups       []Group              `json:"groups,omitempty"`
	Members      []GroupMember        `json:"members,omitempty"`
	WebAuthn     []WebAuthnCredential `json:"webauthn,omitempty"`
	DirectShares []SecretDirectShare  `json:"direct_shares,omitempty"`
	GroupShares  []SecretGroupShare   `json:"group_shares,omitempty"`
	// Kept apart from Secrets, so that older versions do not revive the trash.
	Trash    []SnapshotTrashed `json:"trash,omitempty"`
	Versions []SecretVersion   `json:"versions,omitempty"`
	// ArchivedEnvelopes were revoked by a rotation but still open Versions.
	ArchivedEnvelopes []KeyEnvelope `json:"archived_envelopes,omitempty"`
}

// Open verifies the checksum and returns the records. The web client and other
// JSON tools reformat the file, so the checksum may also match the records as
// this server would write them.
func (s StoreSnapshot) Open() (SnapshotRecords, error) {
	var rec SnapshotRecords
	if err := json.Unmarshal(s.Records, &rec); err != nil {
		return rec, err
	}
	matches := func(raw []byte) bool {
		sum := sha256.Sum256(raw)
		return hex.EncodeToString(sum[:]) == s.ChecksumSHA256
	}
	if matches(s.Records) {
		return rec, nil
	}
	if raw, err := json.Marshal(rec); err == nil && matches(raw) {
		return rec, nil
	}
	return rec, errors.New("snapshot checksum mismatch")
}

// OpenFor also refuses to replace the store with a snapshot without tenants:
// nobody could log in afterwards.
func (s StoreSnapshot) OpenFor(mode ImportMode) (SnapshotRecords, error) {
	rec, err := s.Open()
	if err == nil && mode == ImportReplace && len(rec.Tenants) == 0 {
		err = errors.New("snapshot contains no tenants")
	}
	return rec, err
}
