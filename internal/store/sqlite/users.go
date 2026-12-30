package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/teamvault/teamvault/internal/store"
)

func (s *Store) PutTenant(ctx context.Context, t store.Tenant) error {
	if t.ID == "" {
		return store.ErrTenantRequired
	}
	now := time.Now().UTC()
	if t.CreatedAt.IsZero() {
		t.CreatedAt = now
	}
	t.UpdatedAt = now
	_, err := s.q.ExecContext(ctx, `
INSERT INTO tenants(id, name, slug, recovery_mode, escrow_allowed, totp_required, offline_key_requirement, block_plain_exports, export_public_key, escrow_public_key, directory_json, status, created_at, updated_at)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(id) DO UPDATE SET
  name=excluded.name, slug=excluded.slug, recovery_mode=excluded.recovery_mode,
  escrow_allowed=excluded.escrow_allowed, totp_required=excluded.totp_required, escrow_public_key=excluded.escrow_public_key,
  directory_json=excluded.directory_json,
  status=excluded.status, updated_at=excluded.updated_at
`, t.ID, t.Name, t.Slug, t.RecoveryMode, boolToInt(t.EscrowAllowed), boolToInt(t.TOTPRequired), t.OfflineKeyRequirement, boolToInt(t.BlockPlainExports), t.ExportPublicKey, t.EscrowPublicKey, t.DirectoryJSON, t.Status,
		t.CreatedAt.Format(time.RFC3339Nano), t.UpdatedAt.Format(time.RFC3339Nano))
	return err
}

func (s *Store) SetTenantSecurityPolicy(ctx context.Context, id store.TenantID, p store.TenantSecurityPolicy) error {
	if err := requireTenant(id); err != nil {
		return err
	}
	res, err := s.q.ExecContext(ctx, `
UPDATE tenants SET totp_required = COALESCE(?, totp_required), offline_key_requirement = COALESCE(?, offline_key_requirement),
  block_plain_exports = COALESCE(?, block_plain_exports), export_public_key = COALESCE(?, export_public_key), updated_at = ?
WHERE id = ?`, p.TOTPRequired, p.OfflineKeyRequirement, p.BlockPlainExports, p.ExportPublicKey, time.Now().UTC().Format(time.RFC3339Nano), id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *Store) GetTenant(ctx context.Context, id store.TenantID) (*store.Tenant, error) {
	if err := requireTenant(id); err != nil {
		return nil, err
	}
	return s.scanTenant(s.q.QueryRowContext(ctx, `
SELECT id, name, slug, recovery_mode, escrow_allowed, totp_required, offline_key_requirement, block_plain_exports, export_public_key, escrow_public_key, directory_json, status, created_at, updated_at
FROM tenants WHERE id = ?`, id))
}

func (s *Store) GetTenantBySlug(ctx context.Context, slug string) (*store.Tenant, error) {
	return s.scanTenant(s.db.QueryRowContext(ctx, `
SELECT id, name, slug, recovery_mode, escrow_allowed, totp_required, offline_key_requirement, block_plain_exports, export_public_key, escrow_public_key, directory_json, status, created_at, updated_at
FROM tenants WHERE slug = ?`, slug))
}

func (s *Store) ListTenants(ctx context.Context) ([]store.Tenant, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT id, name, slug, recovery_mode, escrow_allowed, totp_required, offline_key_requirement, block_plain_exports, export_public_key, escrow_public_key, directory_json, status, created_at, updated_at
FROM tenants ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.Tenant
	for rows.Next() {
		t, err := s.scanTenant(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	return out, rows.Err()
}

func (s *Store) scanTenant(row scanner) (*store.Tenant, error) {
	var t store.Tenant
	var escrow, totpRequired int
	var cAt, uAt string
	if err := row.Scan(&t.ID, &t.Name, &t.Slug, &t.RecoveryMode, &escrow, &totpRequired, &t.OfflineKeyRequirement, &t.BlockPlainExports, &t.ExportPublicKey, &t.EscrowPublicKey, &t.DirectoryJSON, &t.Status, &cAt, &uAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		return nil, err
	}
	t.EscrowAllowed = escrow == 1
	t.TOTPRequired = totpRequired == 1
	t.CreatedAt, _ = time.Parse(time.RFC3339Nano, cAt)
	t.UpdatedAt, _ = time.Parse(time.RFC3339Nano, uAt)
	return &t, nil
}

func (s *Store) UpdateTenant(ctx context.Context, before, after store.Tenant) error {
	return s.atomically(ctx, func(t *Store) error {
		current, err := t.GetTenant(ctx, before.ID)
		if err != nil {
			return err
		}
		merged, err := store.Merge(*current, before, after)
		if err != nil {
			return err
		}
		return t.PutTenant(ctx, merged)
	})
}

func (s *Store) UpdateUser(ctx context.Context, before, after store.UserRecord) error {
	return s.atomically(ctx, func(t *Store) error { return t.mergeUser(ctx, before, after) })
}

func (s *Store) mergeUser(ctx context.Context, before, after store.UserRecord) error {
	current, err := s.GetUser(ctx, before.TenantID, before.ID)
	if err != nil {
		return err
	}
	merged, err := store.MergeUser(*current, before, after)
	if err != nil {
		return err
	}
	return s.UpsertUser(ctx, merged)
}

func (s *Store) UpsertUser(ctx context.Context, u store.UserRecord) error {
	return upsertUser(ctx, s.q, u)
}

func upsertUser(ctx context.Context, db execer, u store.UserRecord) error {
	if err := requireTenant(u.TenantID); err != nil {
		return err
	}
	if u.ID == "" {
		return fmt.Errorf("user id required")
	}
	now := time.Now().UTC()
	if u.CreatedAt.IsZero() {
		u.CreatedAt = now
	}
	u.UpdatedAt = now
	var onboarded any
	if u.OnboardedAt != nil {
		onboarded = u.OnboardedAt.UTC().Format(time.RFC3339Nano)
	}
	keyChanged := ""
	if u.KeyChangedAt != nil {
		keyChanged = u.KeyChangedAt.UTC().Format(time.RFC3339Nano)
	}
	accessReset := ""
	if u.AccessResetAt != nil {
		accessReset = u.AccessResetAt.UTC().Format(time.RFC3339Nano)
	}
	_, err := db.ExecContext(ctx, `
INSERT INTO users(id, tenant_id, username, display_name, email, auth_backend, local_password_hash,
  status, roles_json, public_key, encrypted_private_key, encrypted_private_key_recovery,
  escrow_envelope, totp_secret_enc, totp_enabled, kdf_params_json, preferences_json, sso_subject, must_change_password, key_changed_at, access_reset_at, recovery_request_json, escrow_envelope_key, escrow_shares_json, handled_json, onboarded_at, created_at, updated_at)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(tenant_id, id) DO UPDATE SET
  username=excluded.username, display_name=excluded.display_name, email=excluded.email,
  auth_backend=excluded.auth_backend, local_password_hash=excluded.local_password_hash,
  status=excluded.status, roles_json=excluded.roles_json, public_key=excluded.public_key,
  encrypted_private_key=excluded.encrypted_private_key,
  encrypted_private_key_recovery=excluded.encrypted_private_key_recovery,
  escrow_envelope=excluded.escrow_envelope, totp_secret_enc=excluded.totp_secret_enc,
  totp_enabled=excluded.totp_enabled, kdf_params_json=excluded.kdf_params_json,
  preferences_json=excluded.preferences_json, sso_subject=excluded.sso_subject,
  must_change_password=excluded.must_change_password, key_changed_at=excluded.key_changed_at,
  access_reset_at=excluded.access_reset_at,
  recovery_request_json=excluded.recovery_request_json,
  escrow_envelope_key=excluded.escrow_envelope_key, escrow_shares_json=excluded.escrow_shares_json, handled_json=excluded.handled_json,
  onboarded_at=excluded.onboarded_at, updated_at=excluded.updated_at
`, u.ID, u.TenantID, u.Username, u.DisplayName, u.Email, u.AuthBackend, u.LocalPasswordHash,
		u.Status, u.RolesJSON, u.PublicKey, u.EncryptedPrivateKey, u.EncryptedPrivateKeyRecovery,
		u.EscrowEnvelope, u.TotpSecretEnc, boolToInt(u.TotpEnabled), u.KdfParamsJSON,
		u.PreferencesJSON, u.SSOSubject, boolToInt(u.MustChangePassword), keyChanged, accessReset, u.RecoveryRequestJSON, u.EscrowEnvelopeKey, u.EscrowSharesJSON, u.HandledJSON, onboarded, u.CreatedAt.Format(time.RFC3339Nano), u.UpdatedAt.Format(time.RFC3339Nano))
	return err
}

type scanner interface{ Scan(dest ...any) error }

func scanUser(row scanner) (*store.UserRecord, error) {
	var u store.UserRecord
	var onboarded, cAt, uAt sql.NullString
	var totpEnabled int
	var kdf, prefs sql.NullString
	var keyChanged, accessReset string
	if err := row.Scan(&u.ID, &u.TenantID, &u.Username, &u.DisplayName, &u.Email, &u.AuthBackend,
		&u.LocalPasswordHash, &u.Status, &u.RolesJSON, &u.PublicKey, &u.EncryptedPrivateKey,
		&u.EncryptedPrivateKeyRecovery, &u.EscrowEnvelope, &u.TotpSecretEnc, &totpEnabled, &kdf,
		&prefs, &u.SSOSubject, &u.MustChangePassword, &keyChanged, &accessReset, &u.RecoveryRequestJSON, &u.EscrowEnvelopeKey, &u.EscrowSharesJSON, &u.HandledJSON, &onboarded, &cAt, &uAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		return nil, err
	}
	u.TotpEnabled = totpEnabled == 1
	if kdf.Valid {
		u.KdfParamsJSON = kdf.String
	}
	if prefs.Valid {
		u.PreferencesJSON = prefs.String
	}
	if onboarded.Valid {
		t, _ := time.Parse(time.RFC3339Nano, onboarded.String)
		u.OnboardedAt = &t
	}
	if t, err := time.Parse(time.RFC3339Nano, keyChanged); err == nil {
		u.KeyChangedAt = &t
	}
	if t, err := time.Parse(time.RFC3339Nano, accessReset); err == nil {
		u.AccessResetAt = &t
	}
	u.CreatedAt, _ = time.Parse(time.RFC3339Nano, cAt.String)
	u.UpdatedAt, _ = time.Parse(time.RFC3339Nano, uAt.String)
	return &u, nil
}

func (s *Store) GetUser(ctx context.Context, tenant store.TenantID, id store.UserID) (*store.UserRecord, error) {
	if err := requireTenant(tenant); err != nil {
		return nil, err
	}
	row := s.q.QueryRowContext(ctx, `
SELECT id, tenant_id, username, display_name, email, auth_backend, local_password_hash, status, roles_json,
  public_key, encrypted_private_key, encrypted_private_key_recovery, escrow_envelope, totp_secret_enc, totp_enabled,
  kdf_params_json, preferences_json, sso_subject, must_change_password, key_changed_at, access_reset_at, recovery_request_json, escrow_envelope_key, escrow_shares_json, handled_json, onboarded_at, created_at, updated_at
FROM users WHERE tenant_id = ? AND id = ?`, tenant, id)
	return scanUser(row)
}

func (s *Store) GetUserByUsername(ctx context.Context, tenant store.TenantID, username string) (*store.UserRecord, error) {
	if err := requireTenant(tenant); err != nil {
		return nil, err
	}
	row := s.db.QueryRowContext(ctx, `
SELECT id, tenant_id, username, display_name, email, auth_backend, local_password_hash, status, roles_json,
  public_key, encrypted_private_key, encrypted_private_key_recovery, escrow_envelope, totp_secret_enc, totp_enabled,
  kdf_params_json, preferences_json, sso_subject, must_change_password, key_changed_at, access_reset_at, recovery_request_json, escrow_envelope_key, escrow_shares_json, handled_json, onboarded_at, created_at, updated_at
FROM users WHERE tenant_id = ? AND lower(username) = lower(?)`, tenant, username)
	return scanUser(row)
}

func (s *Store) GetUserBySSOSubject(ctx context.Context, tenant store.TenantID, subject string) (*store.UserRecord, error) {
	if err := requireTenant(tenant); err != nil {
		return nil, err
	}
	row := s.db.QueryRowContext(ctx, `
SELECT id, tenant_id, username, display_name, email, auth_backend, local_password_hash, status, roles_json,
  public_key, encrypted_private_key, encrypted_private_key_recovery, escrow_envelope, totp_secret_enc, totp_enabled,
  kdf_params_json, preferences_json, sso_subject, must_change_password, key_changed_at, access_reset_at, recovery_request_json, escrow_envelope_key, escrow_shares_json, handled_json, onboarded_at, created_at, updated_at
FROM users WHERE tenant_id = ? AND sso_subject = ? AND sso_subject <> ''`, tenant, subject)
	return scanUser(row)
}

func (s *Store) ListUsers(ctx context.Context, tenant store.TenantID, q store.UserQuery) ([]store.UserRecord, error) {
	if err := requireTenant(tenant); err != nil {
		return nil, err
	}
	limit := q.Limit
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT id, tenant_id, username, display_name, email, auth_backend, local_password_hash, status, roles_json,
  public_key, encrypted_private_key, encrypted_private_key_recovery, escrow_envelope, totp_secret_enc, totp_enabled,
  kdf_params_json, preferences_json, sso_subject, must_change_password, key_changed_at, access_reset_at, recovery_request_json, escrow_envelope_key, escrow_shares_json, handled_json, onboarded_at, created_at, updated_at
FROM users WHERE tenant_id = ?
ORDER BY username LIMIT ?`, tenant, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.UserRecord
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *u)
	}
	return out, rows.Err()
}

func (s *Store) PutWebAuthnCredential(ctx context.Context, c store.WebAuthnCredential) error {
	if err := requireTenant(c.TenantID); err != nil {
		return err
	}
	if c.ID == "" || c.UserID == "" || len(c.CredentialID) == 0 {
		return fmt.Errorf("webauthn credential incomplete")
	}
	if c.CreatedAt.IsZero() {
		c.CreatedAt = time.Now().UTC()
	}
	if c.Transport == "" {
		c.Transport = "[]"
	}
	_, err := s.q.ExecContext(ctx, `
INSERT INTO webauthn_credentials(id, tenant_id, user_id, credential_id, public_key, attestation, transport, sign_count, name, aaguid, created_at)
VALUES(?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(tenant_id, id) DO UPDATE SET
  credential_id=excluded.credential_id, public_key=excluded.public_key, attestation=excluded.attestation,
  transport=excluded.transport, sign_count=excluded.sign_count, name=excluded.name, aaguid=excluded.aaguid
`, c.ID, c.TenantID, c.UserID, c.CredentialID, c.PublicKey, c.Attestation, c.Transport, c.SignCount, c.Name, c.AAGUID,
		c.CreatedAt.Format(time.RFC3339Nano))
	return err
}

func (s *Store) ListWebAuthnCredentials(ctx context.Context, tenant store.TenantID, user store.UserID) ([]store.WebAuthnCredential, error) {
	if err := requireTenant(tenant); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT id, tenant_id, user_id, credential_id, public_key, attestation, transport, sign_count, name, aaguid, created_at
FROM webauthn_credentials WHERE tenant_id = ? AND user_id = ?`, tenant, user)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.WebAuthnCredential
	for rows.Next() {
		var c store.WebAuthnCredential
		var cAt string
		if err := rows.Scan(&c.ID, &c.TenantID, &c.UserID, &c.CredentialID, &c.PublicKey, &c.Attestation, &c.Transport,
			&c.SignCount, &c.Name, &c.AAGUID, &cAt); err != nil {
			return nil, err
		}
		c.CreatedAt, _ = time.Parse(time.RFC3339Nano, cAt)
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) GetWebAuthnCredentialByCredID(ctx context.Context, tenant store.TenantID, credentialID []byte) (*store.WebAuthnCredential, error) {
	if err := requireTenant(tenant); err != nil {
		return nil, err
	}
	row := s.db.QueryRowContext(ctx, `
SELECT id, tenant_id, user_id, credential_id, public_key, attestation, transport, sign_count, name, aaguid, created_at
FROM webauthn_credentials WHERE tenant_id = ? AND credential_id = ?`, tenant, credentialID)
	var c store.WebAuthnCredential
	var cAt string
	if err := row.Scan(&c.ID, &c.TenantID, &c.UserID, &c.CredentialID, &c.PublicKey, &c.Attestation, &c.Transport,
		&c.SignCount, &c.Name, &c.AAGUID, &cAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		return nil, err
	}
	c.CreatedAt, _ = time.Parse(time.RFC3339Nano, cAt)
	return &c, nil
}

func (s *Store) DeleteWebAuthnCredential(ctx context.Context, tenant store.TenantID, id string) error {
	if err := requireTenant(tenant); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM webauthn_credentials WHERE tenant_id = ? AND id = ?`, tenant, id)
	return err
}

func (s *Store) UpdateWebAuthnSignCount(ctx context.Context, tenant store.TenantID, id string, signCount uint32) error {
	if err := requireTenant(tenant); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `UPDATE webauthn_credentials SET sign_count = ? WHERE tenant_id = ? AND id = ? AND sign_count <= ?`, signCount, tenant, id, signCount)
	return err
}

func (s *Store) UpdateUserWithAudit(ctx context.Context, before, after store.UserRecord, audit store.AuditEvent) error {
	return s.atomically(ctx, func(t *Store) error {
		current, err := t.GetUser(ctx, before.TenantID, before.ID)
		if err != nil {
			return err
		}
		merged, changed, err := store.MergeKeyChange(*current, before, after, audit)
		if err != nil {
			return err
		}
		if !changed {
			// A confirmed first request is auditable even if the client
			// sent its current envelope. A retry already has a completion.
			var recorded bool
			err := t.q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM audit_events
WHERE tenant_id=? AND resource_type='user' AND resource_id=? AND action IN ('vault.change_master','recovery.finish'))`,
				before.TenantID, before.ID).Scan(&recorded)
			if err != nil || recorded {
				return err
			}
			return s.insertAuditTx(ctx, t.q.(*sql.Tx), &audit)
		}
		if err := t.UpsertUser(ctx, merged); err != nil {
			return err
		}
		return s.insertAuditTx(ctx, t.q.(*sql.Tx), &audit)
	})
}

func (s *Store) Initialize(ctx context.Context, p store.InitialSetup) error {
	if err := p.Validate(); err != nil {
		return err
	}
	return s.atomically(ctx, func(t *Store) error {
		var occupied bool
		if err := t.q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM tenants) OR EXISTS(SELECT 1 FROM users) OR EXISTS(SELECT 1 FROM audit_events)`).Scan(&occupied); err != nil {
			return err
		}
		if occupied {
			return store.ErrConflict
		}
		if err := t.PutTenant(ctx, p.Tenant); err != nil {
			return err
		}
		if err := t.UpsertUser(ctx, p.Admin); err != nil {
			return err
		}
		return s.insertAuditTx(ctx, t.q.(*sql.Tx), &p.Event)
	})
}

func (s *Store) MigrateToEscrow(ctx context.Context, event store.AuditEvent) error {
	return s.atomically(ctx, func(t *Store) error {
		current, err := t.GetTenant(ctx, event.TenantID)
		if err != nil {
			return err
		}
		next, err := store.StartEscrowMigration(*current, &event)
		if err != nil {
			return err
		}
		if err := t.PutTenant(ctx, next); err != nil {
			return err
		}
		return s.insertAuditTx(ctx, t.q.(*sql.Tx), &event)
	})
}
