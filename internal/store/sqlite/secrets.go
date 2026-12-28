package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/teamvault/teamvault/internal/store"
)

func (s *Store) PutSecretMeta(ctx context.Context, meta store.SecretMeta) error {
	if err := requireTenant(meta.TenantID); err != nil {
		return err
	}
	now := time.Now().UTC()
	if meta.CreatedAt.IsZero() {
		meta.CreatedAt = now
	}
	meta.UpdatedAt = now
	meta.Visibility = store.NormalizeVisibility(meta.Visibility)
	_, err := s.q.ExecContext(ctx, `
INSERT INTO secrets(id, tenant_id, collection_id, title_ciphertext, title_nonce, created_by, visibility, created_at, updated_at)
VALUES(?,?,?,?,?,?,?,?,?)
ON CONFLICT(tenant_id, id) DO UPDATE SET
  collection_id=excluded.collection_id, title_ciphertext=excluded.title_ciphertext,
  title_nonce=excluded.title_nonce, visibility=excluded.visibility, updated_at=excluded.updated_at
`, meta.ID, meta.TenantID, meta.CollectionID, meta.TitleCiphertext, meta.TitleNonce, meta.CreatedBy, string(meta.Visibility),
		meta.CreatedAt.Format(time.RFC3339Nano), meta.UpdatedAt.Format(time.RFC3339Nano))
	return err
}

func (s *Store) GetSecretMeta(ctx context.Context, tenant store.TenantID, id store.SecretID) (*store.SecretMeta, error) {
	if err := requireTenant(tenant); err != nil {
		return nil, err
	}
	row := s.db.QueryRowContext(ctx, `
SELECT id, tenant_id, collection_id, title_ciphertext, title_nonce, created_by, COALESCE(visibility,'private'), created_at, updated_at
FROM secrets WHERE tenant_id = ? AND id = ? AND deleted_at = ''`, tenant, id)
	var m store.SecretMeta
	var cAt, uAt, vis string
	if err := row.Scan(&m.ID, &m.TenantID, &m.CollectionID, &m.TitleCiphertext, &m.TitleNonce, &m.CreatedBy, &vis, &cAt, &uAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		return nil, err
	}
	m.Visibility = store.NormalizeVisibility(store.SecretVisibility(vis))
	m.CreatedAt, _ = time.Parse(time.RFC3339Nano, cAt)
	m.UpdatedAt, _ = time.Parse(time.RFC3339Nano, uAt)
	return &m, nil
}

func (s *Store) ListSecretMetas(ctx context.Context, tenant store.TenantID) ([]store.SecretMeta, error) {
	if err := requireTenant(tenant); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT id, tenant_id, collection_id, title_ciphertext, title_nonce, created_by, COALESCE(visibility,'private'), created_at, updated_at
FROM secrets WHERE tenant_id = ? AND deleted_at = '' ORDER BY updated_at DESC`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.SecretMeta
	for rows.Next() {
		var m store.SecretMeta
		var cAt, uAt, vis string
		if err := rows.Scan(&m.ID, &m.TenantID, &m.CollectionID, &m.TitleCiphertext, &m.TitleNonce, &m.CreatedBy, &vis, &cAt, &uAt); err != nil {
			return nil, err
		}
		m.Visibility = store.NormalizeVisibility(store.SecretVisibility(vis))
		m.CreatedAt, _ = time.Parse(time.RFC3339Nano, cAt)
		m.UpdatedAt, _ = time.Parse(time.RFC3339Nano, uAt)
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Store) DeleteSecret(ctx context.Context, tenant store.TenantID, id store.SecretID) error {
	if err := requireTenant(tenant); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, q := range []string{
		`DELETE FROM secret_direct_shares WHERE tenant_id = ? AND secret_id = ?`,
		`DELETE FROM secret_group_shares WHERE tenant_id = ? AND secret_id = ?`,
		`DELETE FROM key_envelopes WHERE tenant_id = ? AND secret_id = ?`,
		`DELETE FROM secret_versions WHERE tenant_id = ? AND secret_id = ?`,
		`DELETE FROM secret_ciphertext WHERE tenant_id = ? AND secret_id = ?`,
		`DELETE FROM secrets WHERE tenant_id = ? AND id = ?`,
	} {
		if _, err := tx.ExecContext(ctx, q, tenant, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) PutSecretCiphertext(ctx context.Context, tenant store.TenantID, id store.SecretID, blob store.CiphertextBlob) error {
	if err := requireTenant(tenant); err != nil {
		return err
	}
	_, err := s.q.ExecContext(ctx, `
INSERT INTO secret_ciphertext(secret_id, tenant_id, ciphertext, nonce, key_version, content_type)
VALUES(?,?,?,?,?,?)
ON CONFLICT(tenant_id, secret_id) DO UPDATE SET
  ciphertext=excluded.ciphertext, nonce=excluded.nonce, key_version=excluded.key_version,
  content_type=excluded.content_type
`, id, tenant, blob.Ciphertext, blob.Nonce, blob.KeyVersion, blob.ContentType)
	return err
}

func (s *Store) GetSecretCiphertext(ctx context.Context, tenant store.TenantID, id store.SecretID) (*store.CiphertextBlob, error) {
	if err := requireTenant(tenant); err != nil {
		return nil, err
	}
	row := s.db.QueryRowContext(ctx, `
SELECT ciphertext, nonce, key_version, content_type FROM secret_ciphertext
WHERE tenant_id = ? AND secret_id = ?`, tenant, id)
	var b store.CiphertextBlob
	if err := row.Scan(&b.Ciphertext, &b.Nonce, &b.KeyVersion, &b.ContentType); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		return nil, err
	}
	return &b, nil
}

func (s *Store) PutKeyEnvelope(ctx context.Context, env store.KeyEnvelope) error {
	if err := requireTenant(env.TenantID); err != nil {
		return err
	}
	var revoked int
	err := s.q.QueryRowContext(ctx, `
SELECT revoked FROM key_envelopes
WHERE tenant_id = ? AND secret_id = ? AND user_id = ? AND key_version = ?`,
		env.TenantID, env.SecretID, env.UserID, env.KeyVersion).Scan(&revoked)
	if err == nil && revoked != 0 {
		return store.ErrRevokedEnvelope
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	_, err = s.q.ExecContext(ctx, `
INSERT INTO key_envelopes(secret_id, tenant_id, user_id, key_version, wrapped_dk, revoked)
VALUES(?,?,?,?,?,0)
ON CONFLICT(tenant_id, secret_id, user_id, key_version) DO UPDATE SET
  wrapped_dk=excluded.wrapped_dk
WHERE key_envelopes.revoked = 0
`, env.SecretID, env.TenantID, env.UserID, env.KeyVersion, env.WrappedDK)
	return err
}

func (s *Store) DeleteKeyEnvelope(ctx context.Context, tenant store.TenantID, secret store.SecretID, user store.UserID) error {
	if err := requireTenant(tenant); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `
UPDATE key_envelopes SET revoked = 1
WHERE tenant_id = ? AND secret_id = ? AND user_id = ? AND revoked = 0`, tenant, secret, user)
	return err
}

func (s *Store) ListKeyEnvelopes(ctx context.Context, tenant store.TenantID, secret store.SecretID) ([]store.KeyEnvelope, error) {
	if err := requireTenant(tenant); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT secret_id, tenant_id, user_id, key_version, wrapped_dk FROM key_envelopes
WHERE tenant_id = ? AND secret_id = ? AND revoked = 0`, tenant, secret)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.KeyEnvelope
	for rows.Next() {
		var e store.KeyEnvelope
		if err := rows.Scan(&e.SecretID, &e.TenantID, &e.UserID, &e.KeyVersion, &e.WrappedDK); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) ListKeyEnvelopesByTenant(ctx context.Context, tenant store.TenantID) ([]store.KeyEnvelope, error) {
	if err := requireTenant(tenant); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT secret_id, tenant_id, user_id, key_version, wrapped_dk FROM key_envelopes
WHERE tenant_id = ? AND revoked = 0`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.KeyEnvelope
	for rows.Next() {
		var e store.KeyEnvelope
		if err := rows.Scan(&e.SecretID, &e.TenantID, &e.UserID, &e.KeyVersion, &e.WrappedDK); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) ListSecretKeyVersions(ctx context.Context, tenant store.TenantID) (map[store.SecretID]uint32, error) {
	if err := requireTenant(tenant); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT secret_id, key_version FROM secret_ciphertext WHERE tenant_id = ?`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[store.SecretID]uint32)
	for rows.Next() {
		var id store.SecretID
		var kv uint32
		if err := rows.Scan(&id, &kv); err != nil {
			return nil, err
		}
		out[id] = kv
	}
	return out, rows.Err()
}

func (s *Store) InvalidateKeyVersion(ctx context.Context, tenant store.TenantID, secret store.SecretID, version uint32) error {
	if err := requireTenant(tenant); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `
UPDATE key_envelopes SET revoked = 1
WHERE tenant_id = ? AND secret_id = ? AND key_version = ?`, tenant, secret, version)
	return err
}

func (s *Store) RotateSecret(ctx context.Context, tenant store.TenantID, id store.SecretID, oldKeyVersion uint32, meta store.SecretMeta, blob store.CiphertextBlob, envelopes []store.KeyEnvelope, drop store.ShareDrop, by store.UserID, keep int, audit *store.AuditEvent) error {
	if err := requireTenant(tenant); err != nil {
		return err
	}
	if err := store.ValidateAudit(audit); err != nil {
		return err
	}
	if meta.TenantID != tenant || meta.ID != id {
		return store.ErrConflict
	}
	if len(envelopes) == 0 {
		return errors.New("envelopes required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `
UPDATE key_envelopes SET revoked = 1
WHERE tenant_id = ? AND secret_id = ? AND key_version = ?`, tenant, id, oldKeyVersion); err != nil {
		return err
	}

	if err := archiveVersionTx(ctx, tx, tenant, id, by, keep); err != nil {
		return err
	}

	now := time.Now().UTC()
	if meta.CreatedAt.IsZero() {
		meta.CreatedAt = now
	}
	if meta.UpdatedAt.IsZero() {
		meta.UpdatedAt = now
	}
	meta.Visibility = store.NormalizeVisibility(meta.Visibility)
	if _, err := tx.ExecContext(ctx, `
INSERT INTO secrets(id, tenant_id, collection_id, title_ciphertext, title_nonce, created_by, visibility, created_at, updated_at)
VALUES(?,?,?,?,?,?,?,?,?)
ON CONFLICT(tenant_id, id) DO UPDATE SET
  collection_id=excluded.collection_id, title_ciphertext=excluded.title_ciphertext,
  title_nonce=excluded.title_nonce, visibility=excluded.visibility, updated_at=excluded.updated_at
`, meta.ID, meta.TenantID, meta.CollectionID, meta.TitleCiphertext, meta.TitleNonce, meta.CreatedBy, string(meta.Visibility),
		meta.CreatedAt.Format(time.RFC3339Nano), meta.UpdatedAt.Format(time.RFC3339Nano)); err != nil {
		return err
	}

	if _, err := tx.ExecContext(ctx, `
INSERT INTO secret_ciphertext(secret_id, tenant_id, ciphertext, nonce, key_version, content_type)
VALUES(?,?,?,?,?,?)
ON CONFLICT(tenant_id, secret_id) DO UPDATE SET
  ciphertext=excluded.ciphertext, nonce=excluded.nonce, key_version=excluded.key_version,
  content_type=excluded.content_type
`, id, tenant, blob.Ciphertext, blob.Nonce, blob.KeyVersion, blob.ContentType); err != nil {
		return err
	}

	for _, env := range envelopes {
		if env.TenantID != tenant || env.SecretID != id {
			return store.ErrConflict
		}
		var revoked int
		err := tx.QueryRowContext(ctx, `
SELECT revoked FROM key_envelopes
WHERE tenant_id = ? AND secret_id = ? AND user_id = ? AND key_version = ?`,
			env.TenantID, env.SecretID, env.UserID, env.KeyVersion).Scan(&revoked)
		if err == nil && revoked != 0 {
			return store.ErrRevokedEnvelope
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO key_envelopes(secret_id, tenant_id, user_id, key_version, wrapped_dk, revoked)
VALUES(?,?,?,?,?,0)
ON CONFLICT(tenant_id, secret_id, user_id, key_version) DO UPDATE SET
  wrapped_dk=excluded.wrapped_dk
WHERE key_envelopes.revoked = 0
`, env.SecretID, env.TenantID, env.UserID, env.KeyVersion, env.WrappedDK); err != nil {
			return err
		}
	}
	for _, user := range drop.Users {
		if _, err := tx.ExecContext(ctx, `DELETE FROM secret_direct_shares WHERE tenant_id = ? AND secret_id = ? AND user_id = ?`, tenant, id, user); err != nil {
			return err
		}
	}
	for _, group := range drop.Groups {
		if _, err := tx.ExecContext(ctx, `DELETE FROM secret_group_shares WHERE tenant_id = ? AND secret_id = ? AND group_id = ?`, tenant, id, group); err != nil {
			return err
		}
	}
	if err := syncVisibilityTx(ctx, tx, tenant, id); err != nil {
		return err
	}
	if err := s.insertAuditTx(ctx, tx, audit); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) CreateSecret(ctx context.Context, meta store.SecretMeta, blob store.CiphertextBlob, envelopes []store.KeyEnvelope, shares store.ShareSet, audit *store.AuditEvent) error {
	if err := requireTenant(meta.TenantID); err != nil {
		return err
	}
	if err := store.ValidateAudit(audit); err != nil {
		return err
	}
	if len(envelopes) == 0 {
		return errors.New("envelopes required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().UTC()
	if meta.CreatedAt.IsZero() {
		meta.CreatedAt = now
	}
	meta.UpdatedAt = now
	meta.Visibility = store.NormalizeVisibility(meta.Visibility)
	if _, err := tx.ExecContext(ctx, `
INSERT INTO secrets(id, tenant_id, collection_id, title_ciphertext, title_nonce, created_by, visibility, created_at, updated_at)
VALUES(?,?,?,?,?,?,?,?,?)
`, meta.ID, meta.TenantID, meta.CollectionID, meta.TitleCiphertext, meta.TitleNonce, meta.CreatedBy, string(meta.Visibility),
		meta.CreatedAt.Format(time.RFC3339Nano), meta.UpdatedAt.Format(time.RFC3339Nano)); err != nil {
		return err
	}

	if _, err := tx.ExecContext(ctx, `
INSERT INTO secret_ciphertext(secret_id, tenant_id, ciphertext, nonce, key_version, content_type)
VALUES(?,?,?,?,?,?)
`, meta.ID, meta.TenantID, blob.Ciphertext, blob.Nonce, blob.KeyVersion, blob.ContentType); err != nil {
		return err
	}

	for _, env := range envelopes {
		if env.TenantID != meta.TenantID || env.SecretID != meta.ID {
			return store.ErrConflict
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO key_envelopes(secret_id, tenant_id, user_id, key_version, wrapped_dk, revoked)
VALUES(?,?,?,?,?,0)
`, env.SecretID, env.TenantID, env.UserID, env.KeyVersion, env.WrappedDK); err != nil {
			return err
		}
	}
	for _, share := range shares.Users {
		if share.TenantID != meta.TenantID || share.SecretID != meta.ID {
			return store.ErrConflict
		}
		if err := putDirectShare(ctx, tx, share); err != nil {
			return err
		}
	}
	for _, share := range shares.Groups {
		if share.TenantID != meta.TenantID || share.SecretID != meta.ID {
			return store.ErrConflict
		}
		if err := putGroupShare(ctx, tx, share); err != nil {
			return err
		}
	}
	if err := s.insertAuditTx(ctx, tx, audit); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) SecretCounts(ctx context.Context, tenant store.TenantID) (active, trashed int, err error) {
	if err = requireTenant(tenant); err != nil {
		return
	}
	err = s.db.QueryRowContext(ctx, `SELECT COUNT(CASE WHEN deleted_at = '' THEN 1 END),
COUNT(CASE WHEN deleted_at <> '' THEN 1 END) FROM secrets WHERE tenant_id = ?`, tenant).Scan(&active, &trashed)
	return
}
