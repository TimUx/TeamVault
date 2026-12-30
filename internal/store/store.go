// Package store defines the vault persistence contract.
//
// Security decision (Prinzip 8): implementations must treat secret payloads as
// opaque ciphertext. No backend may decrypt vault data or accept plaintext
// secret bodies. Titles are also ciphertext (OQ-12).
package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

type TenantID string
type UserID string
type SecretID string

// TenantSecurityPolicy updates only the supplied optional settings so older
// clients cannot accidentally remove an export restriction or recipient.
type TenantSecurityPolicy struct {
	TOTPRequired          *bool   `json:"totp_required"`
	OfflineKeyRequirement *string `json:"offline_key_requirement"`
	BlockPlainExports     *bool   `json:"block_plain_exports"`
	ExportPublicKey       *string `json:"export_public_key"`
}

type Tenant struct {
	ID                    TenantID
	Name                  string
	Slug                  string
	RecoveryMode          string // user_kit | admin_escrow
	EscrowAllowed         bool
	TOTPRequired          bool
	OfflineKeyRequirement string
	BlockPlainExports     bool
	ExportPublicKey       string
	EscrowPublicKey       []byte // X25519 pub for admin escrow envelopes
	DirectoryJSON         string // signed vault keys, see server/directory.go
	Status                string
	CreatedAt             time.Time
	UpdatedAt             time.Time
}

type UserRecord struct {
	ID                          UserID
	TenantID                    TenantID
	Username                    string
	DisplayName                 string
	Email                       string
	AuthBackend                 string     // local | ldap | oidc
	LocalPasswordHash           string     // empty for ldap; never a vault master password
	MustChangePassword          bool       // an admin chose the login password
	KeyChangedAt                *time.Time // key pair replaced after onboarding
	AccessResetAt               *time.Time // an admin last reset login password, 2FA or passkeys
	HandledJSON                 string     // which admins recently reset or redirected the sign-in, or made the account admin
	SSOSubject                  string     // linked single sign-on identity ("issuer|subject")
	Status                      string
	RolesJSON                   string // JSON array of roles
	PublicKey                   []byte
	EncryptedPrivateKey         []byte
	EncryptedPrivateKeyRecovery []byte
	EscrowEnvelope              []byte // SK sealed to tenant escrow pub (opaque)
	EscrowEnvelopeKey           []byte // escrow pub the envelope is sealed to; empty: unknown
	EscrowSharesJSON            string // sealed escrow shares this user keeps
	RecoveryRequestJSON         string // open admin recovery: sealed one-time key, approval, sealed result
	TotpSecretEnc               []byte // server-at-rest sealed TOTP secret (config-key later; Phase4: opaque blob)
	TotpEnabled                 bool
	OnboardedAt                 *time.Time
	KdfParamsJSON               string // Argon2id params used to seal EncryptedPrivateKey
	PreferencesJSON             string // JSON object for non-secret per-user UI preferences
	CreatedAt                   time.Time
	UpdatedAt                   time.Time
}

// WebAuthnCredential is a login-only passkey (OQ-04): never used for vault unlock.
type WebAuthnCredential struct {
	ID           string
	TenantID     TenantID
	UserID       UserID
	CredentialID []byte
	PublicKey    []byte
	Attestation  string
	Transport    string // JSON array of transports
	SignCount    uint32
	Name         string
	AAGUID       []byte
	CreatedAt    time.Time
}

type UserQuery struct {
	UsernameContains string
	Status           string
	Limit            int
}

// SecretVisibility separates personal vault entries from team-shared ones.
type SecretVisibility string

const (
	VisibilityPrivate SecretVisibility = "private"
	VisibilityShared  SecretVisibility = "shared"
)

func NormalizeVisibility(v SecretVisibility) SecretVisibility {
	if v == VisibilityShared {
		return VisibilityShared
	}
	return VisibilityPrivate
}

// SecretMeta holds non-decryptable identifiers. Title is ciphertext (OQ-12).
type SecretMeta struct {
	ID              SecretID
	TenantID        TenantID
	CollectionID    string
	TitleCiphertext []byte
	TitleNonce      []byte
	CreatedBy       UserID
	Visibility      SecretVisibility // private = nur unter „Meine Secrets“; shared = nur unter „Geteilt“
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

type CiphertextBlob struct {
	Ciphertext  []byte
	Nonce       []byte
	KeyVersion  uint32
	ContentType string
}

type KeyEnvelope struct {
	SecretID   SecretID
	TenantID   TenantID
	UserID     UserID
	KeyVersion uint32
	WrappedDK  []byte
}

// SecretVersion is an earlier, still encrypted state of a secret. After a key
// rotation it stays readable only through the envelopes of its own KeyVersion.
type SecretVersion struct {
	ID              string
	TenantID        TenantID
	SecretID        SecretID
	TitleCiphertext []byte
	TitleNonce      []byte
	Ciphertext      []byte
	Nonce           []byte
	KeyVersion      uint32
	ContentType     string
	SavedAt         time.Time // when this state was written
	ReplacedAt      time.Time
	ReplacedBy      UserID
}

// TrashedSecret is a deleted secret that can still be restored. Its content,
// envelopes and shares are kept until it is purged.
type TrashedSecret struct {
	Meta      SecretMeta
	DeletedAt time.Time
	DeletedBy UserID
}

// EnvelopeID identifies an envelope of one user.
type EnvelopeID struct {
	Secret  SecretID
	Version uint32
}

// SameEnvelopes reports whether the lists together name exactly the stored ones.
func SameEnvelopes(stored []KeyEnvelope, lists ...[]KeyEnvelope) bool {
	want := map[EnvelopeID]bool{}
	for _, e := range stored {
		want[EnvelopeID{e.SecretID, e.KeyVersion}] = true
	}
	for _, l := range lists {
		for _, e := range l {
			id := EnvelopeID{e.SecretID, e.KeyVersion}
			if !want[id] {
				return false
			}
			delete(want, id)
		}
	}
	return len(want) == 0
}

// NoArchive tells UpdateSecret to replace the content without keeping it.
const NoArchive = -1

type AuditEvent struct {
	ID           string
	TenantID     TenantID
	ActorID      string
	Action       string
	ResourceType string
	ResourceID   string
	IP           string
	UserAgent    string
	Metadata     json.RawMessage `json:",omitempty"`
	CreatedAt    time.Time
	// Position and keyed hash in the AuditChain, set by the store. Seq is 0 for
	// entries outside the chain.
	Seq int64  `json:",omitempty"`
	MAC []byte `json:",omitempty"`
}

// AuditQuery filters the whole log, then returns Limit entries after Offset.
type AuditQuery struct {
	ActionContains string
	ActorID        string
	Limit          int // default 200, at most 1000
	Offset         int
}

func (q AuditQuery) PageLimit() int {
	if q.Limit <= 0 {
		return 200
	}
	return min(q.Limit, 1000)
}

type Health struct {
	Backend string
	OK      bool
	Detail  string
}

type GroupID string

type Group struct {
	ID          GroupID
	TenantID    TenantID
	Name        string
	Description string
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

type GroupMember struct {
	TenantID TenantID
	GroupID  GroupID
	UserID   UserID
}

// SecretDirectShare is an explicit per-user share (not inferred from envelopes).
type SecretDirectShare struct {
	TenantID   TenantID `json:"tenant_id"`
	SecretID   SecretID `json:"secret_id"`
	UserID     UserID   `json:"user_id"`
	Capability string   `json:"capability,omitempty"` // view|write|share|admin; empty and legacy read → write
}

// SecretGroupShare is an explicit group share marker (envelopes still per member).
type SecretGroupShare struct {
	TenantID   TenantID `json:"tenant_id"`
	SecretID   SecretID `json:"secret_id"`
	GroupID    GroupID  `json:"group_id"`
	Capability string   `json:"capability,omitempty"` // view|write|share|admin; empty and legacy read → write
}

// ShareSet holds the shares a new secret starts with.
type ShareSet struct {
	Users  []SecretDirectShare
	Groups []SecretGroupShare
}

// ShareDrop names the shares that end with a key rotation.
type ShareDrop struct {
	Users  []UserID
	Groups []GroupID
}

// Secret capability levels (architecture.md §5.4). Higher includes lower for ranking.
const (
	CapRead = "read"
	// CapView is how a read-only share is stored. Shares stored as "read" by
	// earlier versions always allowed editing and keep doing so.
	CapView  = "view"
	CapWrite = "write"
	CapShare = "share"
	CapAdmin = "admin"
)

// NormalizeCapability returns a valid capability; empty defaults to write (legacy shared=editable).
func NormalizeCapability(c string) string {
	switch strings.ToLower(strings.TrimSpace(c)) {
	case CapRead:
		return CapRead
	case CapView:
		return CapView
	case CapShare:
		return CapShare
	case CapAdmin:
		return CapAdmin
	case CapWrite, "":
		return CapWrite
	default:
		return CapWrite
	}
}

// SharedCapability is the effective capability of a stored share. Only shares
// explicitly stored as read-only (CapView) are limited to reading.
func SharedCapability(c string) string {
	switch n := NormalizeCapability(c); n {
	case CapView:
		return CapRead
	case CapRead:
		return CapWrite
	default:
		return n
	}
}

// RequestedCapability converts the capability asked for by a client into the
// one to store. Unless read-only shares are allowed, "read" means "write".
func RequestedCapability(c string, readOnlyAllowed bool) string {
	switch n := NormalizeCapability(c); n {
	case CapRead, CapView:
		if readOnlyAllowed {
			return CapView
		}
		return CapWrite
	default:
		return n
	}
}

// CapRank ranks capabilities for max() comparisons (higher = more privilege).
func CapRank(c string) int {
	switch NormalizeCapability(c) {
	case CapRead, CapView:
		return 1
	case CapWrite:
		return 2
	case CapShare:
		return 3
	case CapAdmin:
		return 4
	default:
		return 0
	}
}

// CapAtLeast reports whether have grants at least want.
func CapAtLeast(have, want string) bool {
	return CapRank(have) >= CapRank(want)
}

type ImportMode string

const (
	ImportReplace ImportMode = "replace"
	ImportMerge   ImportMode = "merge"
)

// StoreSnapshot is a backend-neutral export (JSON + base64 blobs in records).
type StoreSnapshot struct {
	FormatVersion  int             `json:"format_version"`
	ExportedAt     time.Time       `json:"exported_at"`
	TenantFilter   *TenantID       `json:"tenant_filter,omitempty"`
	Records        json.RawMessage `json:"records"`
	ChecksumSHA256 string          `json:"checksum_sha256"`
}

var (
	ErrNotFound        = errors.New("not found")
	ErrTenantRequired  = errors.New("tenant_id required")
	ErrConflict        = errors.New("conflict")
	ErrRevokedEnvelope = errors.New("cannot revive revoked envelope")
	ErrAuditInvalid    = errors.New("invalid audit event")
)

// ValidateAudit returns nil if e is nil (optional) or a complete event.
func ValidateAudit(e *AuditEvent) error {
	if e == nil {
		return nil
	}
	if e.TenantID == "" {
		return ErrTenantRequired
	}
	if strings.TrimSpace(e.ID) == "" || strings.TrimSpace(e.Action) == "" {
		return ErrAuditInvalid
	}
	return nil
}

// VaultStore is implemented by SQLite (Phase 1), later Postgres and JSON.
type VaultStore interface {
	Close() error

	// Initialize writes the initial tenant, account and audit record together.
	Initialize(context.Context, InitialSetup) error

	// UpdateTenant is UpdateUser for tenants.
	UpdateTenant(ctx context.Context, before, after Tenant) error
	// MigrateToEscrow changes only the tenant recovery policy and records the audit event atomically.
	MigrateToEscrow(ctx context.Context, event AuditEvent) error
	SecretCounts(ctx context.Context, tenant TenantID) (active, trashed int, err error)
	// PutTenant preserves existing offline and export settings.
	// Change those through SetTenantSecurityPolicy instead.
	PutTenant(ctx context.Context, t Tenant) error
	// SetTenantSecurityPolicy only updates the non-nil fields.
	SetTenantSecurityPolicy(ctx context.Context, id TenantID, policy TenantSecurityPolicy) error
	GetTenant(ctx context.Context, id TenantID) (*Tenant, error)
	GetTenantBySlug(ctx context.Context, slug string) (*Tenant, error)
	ListTenants(ctx context.Context) ([]Tenant, error)

	// UpsertUser writes the whole record: for new accounts only. Existing ones
	// change through UpdateUser, which keeps what others changed meanwhile.
	UpsertUser(ctx context.Context, u UserRecord) error
	// UpdateUser stores the fields that differ between before (as read) and
	// after, see MergeUser. ErrConflict: someone else changed one of them or
	// the roles.
	UpdateUser(ctx context.Context, before, after UserRecord) error
	// UpdateUserWithAudit saves a key change and its completion event together.
	// Replaying an already applied change must not append a second event.
	UpdateUserWithAudit(ctx context.Context, before, after UserRecord, audit AuditEvent) error
	GetUser(ctx context.Context, tenant TenantID, id UserID) (*UserRecord, error)
	GetUserByUsername(ctx context.Context, tenant TenantID, username string) (*UserRecord, error)
	// GetUserBySSOSubject finds the account linked to a single sign-on identity.
	GetUserBySSOSubject(ctx context.Context, tenant TenantID, subject string) (*UserRecord, error)
	ListUsers(ctx context.Context, tenant TenantID, q UserQuery) ([]UserRecord, error)

	PutWebAuthnCredential(ctx context.Context, c WebAuthnCredential) error
	ListWebAuthnCredentials(ctx context.Context, tenant TenantID, user UserID) ([]WebAuthnCredential, error)
	GetWebAuthnCredentialByCredID(ctx context.Context, tenant TenantID, credentialID []byte) (*WebAuthnCredential, error)
	DeleteWebAuthnCredential(ctx context.Context, tenant TenantID, id string) error
	UpdateWebAuthnSignCount(ctx context.Context, tenant TenantID, id string, signCount uint32) error

	PutGroup(ctx context.Context, g Group) error
	ListGroups(ctx context.Context, tenant TenantID) ([]Group, error)
	// DeleteGroup removes the group with its memberships and shares and revokes the
	// members' envelopes by the rules of RemoveGroupMemberWithRevoke, all atomically.
	// Returned IDs need client-side DK rotation.
	DeleteGroup(ctx context.Context, tenant TenantID, id GroupID, audit *AuditEvent) (rotateIDs []SecretID, err error)
	AddGroupMember(ctx context.Context, m GroupMember) error
	RemoveGroupMember(ctx context.Context, tenant TenantID, group GroupID, user UserID) error
	ListGroupMembers(ctx context.Context, tenant TenantID, group GroupID) ([]UserID, error)
	ListUserGroups(ctx context.Context, tenant TenantID, user UserID) ([]GroupID, error)

	PutSecretMeta(ctx context.Context, meta SecretMeta) error
	GetSecretMeta(ctx context.Context, tenant TenantID, id SecretID) (*SecretMeta, error)
	ListSecretMetas(ctx context.Context, tenant TenantID) ([]SecretMeta, error)
	// DeleteSecret removes a secret for good, whether or not it is in the trash.
	DeleteSecret(ctx context.Context, tenant TenantID, id SecretID) error
	// TrashSecret hides a secret from all other methods until RestoreSecret.
	// Only the two methods below, DeleteSecret and snapshots still see it.
	TrashSecret(ctx context.Context, tenant TenantID, id SecretID, by UserID, audit *AuditEvent) error
	RestoreSecret(ctx context.Context, tenant TenantID, id SecretID, audit *AuditEvent) error
	ListTrashedSecrets(ctx context.Context, tenant TenantID) ([]TrashedSecret, error)
	// UpdateSecret atomically replaces title and content and archives the
	// previous state, keeping the newest `keep` versions (NoArchive: none added).
	// meta.UpdatedAt tells how old the content is; zero means changed now.
	UpdateSecret(ctx context.Context, meta SecretMeta, blob CiphertextBlob, by UserID, keep int, audit *AuditEvent) error
	// ListSecretVersions returns earlier states, newest first.
	ListSecretVersions(ctx context.Context, tenant TenantID, id SecretID) ([]SecretVersion, error)
	// TrimSecretVersions applies a lower limit to all secrets.
	TrimSecretVersions(ctx context.Context, keep int) error
	// GetArchivedKeyEnvelope also returns envelopes revoked by a rotation. The
	// caller must have checked that the user still has access to the secret.
	GetArchivedKeyEnvelope(ctx context.Context, tenant TenantID, secret SecretID, user UserID, version uint32) (*KeyEnvelope, error)
	// ListUserKeyEnvelopes returns all envelopes of one user, archived ones included.
	ListUserKeyEnvelopes(ctx context.Context, tenant TenantID, user UserID) ([]KeyEnvelope, error)
	// ReplaceUserKeys stores u with its new key pair together with the envelopes
	// sealed again for it. Envelopes in keep stay as they are. ErrConflict: the
	// user's envelopes changed since the caller read them; nothing is stored.
	ReplaceUserKeys(ctx context.Context, before, u UserRecord, envelopes, keep []KeyEnvelope, audit *AuditEvent) error
	PutSecretCiphertext(ctx context.Context, tenant TenantID, id SecretID, blob CiphertextBlob) error
	GetSecretCiphertext(ctx context.Context, tenant TenantID, id SecretID) (*CiphertextBlob, error)

	PutKeyEnvelope(ctx context.Context, env KeyEnvelope) error
	// DeleteKeyEnvelope revokes all envelope versions for user on a secret.
	DeleteKeyEnvelope(ctx context.Context, tenant TenantID, secret SecretID, user UserID) error
	ListKeyEnvelopes(ctx context.Context, tenant TenantID, secret SecretID) ([]KeyEnvelope, error)
	// ListKeyEnvelopesByTenant returns all non-revoked envelopes for the tenant (list-path batching).
	ListKeyEnvelopesByTenant(ctx context.Context, tenant TenantID) ([]KeyEnvelope, error)
	InvalidateKeyVersion(ctx context.Context, tenant TenantID, secret SecretID, version uint32) error
	// ListSecretKeyVersions returns current ciphertext key_version per secret in the tenant.
	ListSecretKeyVersions(ctx context.Context, tenant TenantID) (map[SecretID]uint32, error)
	// RotateSecret atomically invalidates oldKeyVersion, archives the old state like UpdateSecret, updates meta+ciphertext, writes envelopes, removes the shares in drop, and the optional audit event. The content stays the same, and so does meta.UpdatedAt unless it is zero.
	RotateSecret(ctx context.Context, tenant TenantID, id SecretID, oldKeyVersion uint32, meta SecretMeta, blob CiphertextBlob, envelopes []KeyEnvelope, drop ShareDrop, by UserID, keep int, audit *AuditEvent) error
	// CreateSecret atomically writes meta, ciphertext, initial envelopes and shares, and the optional audit event.
	CreateSecret(ctx context.Context, meta SecretMeta, blob CiphertextBlob, envelopes []KeyEnvelope, shares ShareSet, audit *AuditEvent) error
	// The methods that add or remove shares also keep the visibility of the secret up to date.

	// ShareSecret writes envelopes, optional direct-share rows, and audit in one transaction.
	ShareSecret(ctx context.Context, envelopes []KeyEnvelope, directs []SecretDirectShare, audit *AuditEvent) error
	// ShareSecretGroup writes envelopes, the group-share row, and audit in one transaction.
	ShareSecretGroup(ctx context.Context, envelopes []KeyEnvelope, group SecretGroupShare, audit *AuditEvent) error
	// RemoveGroupMemberWithRevoke drops membership, revokes envelopes on group-shared secrets
	// (unless the user created the secret or a direct or other group share remains), and writes audit atomically. Returned IDs need client-side DK rotation.
	RemoveGroupMemberWithRevoke(ctx context.Context, tenant TenantID, group GroupID, user UserID, audit *AuditEvent) (rotateIDs []SecretID, err error)

	PutSecretDirectShare(ctx context.Context, share SecretDirectShare) error
	DeleteSecretDirectShare(ctx context.Context, tenant TenantID, secret SecretID, user UserID) error
	ListSecretDirectShares(ctx context.Context, tenant TenantID, secret SecretID) ([]SecretDirectShare, error)
	ListSecretDirectSharesByTenant(ctx context.Context, tenant TenantID) ([]SecretDirectShare, error)
	PutSecretGroupShare(ctx context.Context, share SecretGroupShare) error
	DeleteSecretGroupShare(ctx context.Context, tenant TenantID, secret SecretID, group GroupID) error
	ListSecretGroupShares(ctx context.Context, tenant TenantID, secret SecretID) ([]SecretGroupShare, error)
	ListSecretGroupSharesByTenant(ctx context.Context, tenant TenantID) ([]SecretGroupShare, error)
	ListSecretGroupSharesByGroup(ctx context.Context, tenant TenantID, group GroupID) ([]SecretGroupShare, error)

	AppendAudit(ctx context.Context, e AuditEvent) error
	ListAudit(ctx context.Context, tenant TenantID, q AuditQuery) ([]AuditEvent, error)
	// StartAuditChain makes the store link its audit entries, existing ones included.
	// started tells that this was done before, so a missing head was removed.
	StartAuditChain(ctx context.Context, c *AuditChain, started bool) error
	// EachAudit passes the entries of all tenants to f, oldest first; with after > 0
	// only those of the chain behind that position. It returns the matching head.
	EachAudit(ctx context.Context, after int64, f func(AuditEvent) error) (*AuditHead, error)
	// ImportAudit replaces the audit log with that of src when the backend changes.
	ImportAudit(ctx context.Context, src VaultStore) error

	Health(ctx context.Context) (Health, error)
	ExportSnapshot(ctx context.Context, tenant *TenantID) (*StoreSnapshot, error)
	ImportSnapshot(ctx context.Context, snap StoreSnapshot, mode ImportMode) error
}
