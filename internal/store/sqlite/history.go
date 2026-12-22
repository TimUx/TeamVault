package sqlite

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/teamvault/teamvault/internal/store"
)

// migrateHistory adds the trash columns and the version table (schema v8).
func (s *Store) migrateHistory() error {
	for _, col := range []string{"deleted_at", "deleted_by"} {
		var n int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('secrets') WHERE name = ?`, col).Scan(&n); err != nil {
			return fmt.Errorf("inspect secrets: %w", err)
		}
		if n > 0 {
			continue
		}
		if _, err := s.db.Exec(`ALTER TABLE secrets ADD COLUMN ` + col + ` TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("migrate trash: %w", err)
		}
	}
	_, err := s.db.Exec(`
CREATE TABLE IF NOT EXISTS secret_versions (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  secret_id TEXT NOT NULL,
  title_ciphertext BLOB NOT NULL,
  title_nonce BLOB NOT NULL,
  ciphertext BLOB NOT NULL,
  nonce BLOB NOT NULL,
  key_version INTEGER NOT NULL,
  content_type TEXT NOT NULL DEFAULT '',
  saved_at TEXT NOT NULL,
  replaced_at TEXT NOT NULL,
  replaced_by TEXT NOT NULL DEFAULT '',
  UNIQUE (tenant_id, secret_id, id)
)`)
	if err != nil {
		return fmt.Errorf("migrate secret versions: %w", err)
	}
	return nil
}

func newVersionID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "ver_" + hex.EncodeToString(b), nil
}

// archiveVersionTx copies the current state into the history, then trims it.
func archiveVersionTx(ctx context.Context, tx *sql.Tx, tenant store.TenantID, id store.SecretID, by store.UserID, keep int) error {
	if keep < 0 {
		return nil
	}
	if keep > 0 {
		vid, err := newVersionID()
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO secret_versions(id, tenant_id, secret_id, title_ciphertext, title_nonce, ciphertext, nonce, key_version, content_type, saved_at, replaced_at, replaced_by)
SELECT ?, s.tenant_id, s.id, s.title_ciphertext, s.title_nonce, c.ciphertext, c.nonce, c.key_version, c.content_type, s.updated_at, ?, ?
FROM secrets s JOIN secret_ciphertext c ON c.tenant_id = s.tenant_id AND c.secret_id = s.id
WHERE s.tenant_id = ? AND s.id = ?`,
			vid, time.Now().UTC().Format(time.RFC3339Nano), by, tenant, id); err != nil {
			return err
		}
	}
	_, err := tx.ExecContext(ctx, `
DELETE FROM secret_versions WHERE tenant_id = ?1 AND secret_id = ?2 AND seq NOT IN (
  SELECT seq FROM secret_versions WHERE tenant_id = ?1 AND secret_id = ?2 ORDER BY seq DESC LIMIT ?3)`,
		tenant, id, keep)
	return err
}

func (s *Store) UpdateSecret(ctx context.Context, meta store.SecretMeta, blob store.CiphertextBlob, by store.UserID, keep int, audit *store.AuditEvent) error {
	if err := requireTenant(meta.TenantID); err != nil {
		return err
	}
	if err := store.ValidateAudit(audit); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := archiveVersionTx(ctx, tx, meta.TenantID, meta.ID, by, keep); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `
UPDATE secrets SET title_ciphertext = ?, title_nonce = ?, updated_at = ?
WHERE tenant_id = ? AND id = ? AND deleted_at = ''`,
		meta.TitleCiphertext, meta.TitleNonce, time.Now().UTC().Format(time.RFC3339Nano), meta.TenantID, meta.ID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return errors.Join(err, store.ErrNotFound)
	}
	if _, err := tx.ExecContext(ctx, `
UPDATE secret_ciphertext SET ciphertext = ?, nonce = ?, key_version = ?, content_type = ?
WHERE tenant_id = ? AND secret_id = ?`,
		blob.Ciphertext, blob.Nonce, blob.KeyVersion, blob.ContentType, meta.TenantID, meta.ID); err != nil {
		return err
	}
	if err := insertAuditTx(ctx, tx, audit); err != nil {
		return err
	}
	return tx.Commit()
}

const versionColumns = `id, tenant_id, secret_id, title_ciphertext, title_nonce, ciphertext, nonce, key_version, content_type, saved_at, replaced_at, replaced_by`

func (s *Store) queryVersions(ctx context.Context, where string, args ...any) ([]store.SecretVersion, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+versionColumns+` FROM secret_versions WHERE `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.SecretVersion
	for rows.Next() {
		var v store.SecretVersion
		var saved, replaced string
		if err := rows.Scan(&v.ID, &v.TenantID, &v.SecretID, &v.TitleCiphertext, &v.TitleNonce, &v.Ciphertext, &v.Nonce,
			&v.KeyVersion, &v.ContentType, &saved, &replaced, &v.ReplacedBy); err != nil {
			return nil, err
		}
		v.SavedAt, _ = time.Parse(time.RFC3339Nano, saved)
		v.ReplacedAt, _ = time.Parse(time.RFC3339Nano, replaced)
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) ListSecretVersions(ctx context.Context, tenant store.TenantID, id store.SecretID) ([]store.SecretVersion, error) {
	if err := requireTenant(tenant); err != nil {
		return nil, err
	}
	return s.queryVersions(ctx, `tenant_id = ? AND secret_id = ? ORDER BY seq DESC`, tenant, id)
}

func (s *Store) TrimSecretVersions(ctx context.Context, keep int) error {
	_, err := s.db.ExecContext(ctx, `
DELETE FROM secret_versions WHERE seq IN (
  SELECT seq FROM (
    SELECT seq, ROW_NUMBER() OVER (PARTITION BY tenant_id, secret_id ORDER BY seq DESC) AS n FROM secret_versions
  ) WHERE n > ?)`, max(keep, 0))
	return err
}

func (s *Store) GetArchivedKeyEnvelope(ctx context.Context, tenant store.TenantID, secret store.SecretID, user store.UserID, version uint32) (*store.KeyEnvelope, error) {
	if err := requireTenant(tenant); err != nil {
		return nil, err
	}
	e := store.KeyEnvelope{SecretID: secret, TenantID: tenant, UserID: user, KeyVersion: version}
	err := s.db.QueryRowContext(ctx, `
SELECT wrapped_dk FROM key_envelopes
WHERE tenant_id = ? AND secret_id = ? AND user_id = ? AND key_version = ?`, tenant, secret, user, version).Scan(&e.WrappedDK)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	return &e, err
}

// setDeleted moves a secret into or out of the trash.
func (s *Store) setDeleted(ctx context.Context, tenant store.TenantID, id store.SecretID, trash bool, by store.UserID, audit *store.AuditEvent) error {
	if err := requireTenant(tenant); err != nil {
		return err
	}
	if err := store.ValidateAudit(audit); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	at := ""
	if trash {
		at = time.Now().UTC().Format(time.RFC3339Nano)
	}
	res, err := tx.ExecContext(ctx, `
UPDATE secrets SET deleted_at = ?, deleted_by = ? WHERE tenant_id = ? AND id = ? AND (deleted_at = '') = ?`,
		at, by, tenant, id, boolToInt(trash))
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return errors.Join(err, store.ErrNotFound)
	}
	if err := insertAuditTx(ctx, tx, audit); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) TrashSecret(ctx context.Context, tenant store.TenantID, id store.SecretID, by store.UserID, audit *store.AuditEvent) error {
	return s.setDeleted(ctx, tenant, id, true, by, audit)
}

func (s *Store) RestoreSecret(ctx context.Context, tenant store.TenantID, id store.SecretID, audit *store.AuditEvent) error {
	return s.setDeleted(ctx, tenant, id, false, "", audit)
}

func (s *Store) ListTrashedSecrets(ctx context.Context, tenant store.TenantID) ([]store.TrashedSecret, error) {
	if err := requireTenant(tenant); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT id, tenant_id, collection_id, title_ciphertext, title_nonce, created_by, visibility, created_at, updated_at, deleted_at, deleted_by
FROM secrets WHERE tenant_id = ? AND deleted_at <> '' ORDER BY deleted_at DESC`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.TrashedSecret
	for rows.Next() {
		var t store.TrashedSecret
		m := &t.Meta
		var vis, cAt, uAt, dAt string
		if err := rows.Scan(&m.ID, &m.TenantID, &m.CollectionID, &m.TitleCiphertext, &m.TitleNonce, &m.CreatedBy, &vis, &cAt, &uAt, &dAt, &t.DeletedBy); err != nil {
			return nil, err
		}
		m.Visibility = store.NormalizeVisibility(store.SecretVisibility(vis))
		m.CreatedAt, _ = time.Parse(time.RFC3339Nano, cAt)
		m.UpdatedAt, _ = time.Parse(time.RFC3339Nano, uAt)
		t.DeletedAt, _ = time.Parse(time.RFC3339Nano, dAt)
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) appendHistorySnapshot(ctx context.Context, rec *store.SnapshotRecords, tid store.TenantID) error {
	versions, err := s.queryVersions(ctx, `tenant_id = ? ORDER BY seq`, tid)
	if err != nil {
		return err
	}
	rec.Versions = append(rec.Versions, versions...)
	rows, err := s.db.QueryContext(ctx, `
SELECT secret_id, tenant_id, user_id, key_version, wrapped_dk FROM key_envelopes e
WHERE tenant_id = ? AND revoked = 1 AND EXISTS (
  SELECT 1 FROM secret_versions v
  WHERE v.tenant_id = e.tenant_id AND v.secret_id = e.secret_id AND v.key_version = e.key_version)`, tid)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var e store.KeyEnvelope
		if err := rows.Scan(&e.SecretID, &e.TenantID, &e.UserID, &e.KeyVersion, &e.WrappedDK); err != nil {
			return err
		}
		rec.ArchivedEnvelopes = append(rec.ArchivedEnvelopes, e)
	}
	return rows.Err()
}

// keepUpdatedAt undoes the new timestamp that PutSecretMeta sets.
func (s *Store) keepUpdatedAt(ctx context.Context, m store.SecretMeta) error {
	if m.UpdatedAt.IsZero() {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `UPDATE secrets SET updated_at = ? WHERE tenant_id = ? AND id = ?`,
		m.UpdatedAt.Format(time.RFC3339Nano), m.TenantID, m.ID)
	return err
}

func (s *Store) importHistory(ctx context.Context, rec store.SnapshotRecords) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, t := range rec.Trash {
		if _, err := tx.ExecContext(ctx, `UPDATE secrets SET deleted_at = ?, deleted_by = ? WHERE tenant_id = ? AND id = ?`,
			t.DeletedAt.Format(time.RFC3339Nano), t.DeletedBy, t.Meta.TenantID, t.Meta.ID); err != nil {
			return err
		}
	}
	for _, v := range rec.Versions {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO secret_versions(`+versionColumns+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
			v.ID, v.TenantID, v.SecretID, v.TitleCiphertext, v.TitleNonce, v.Ciphertext, v.Nonce, v.KeyVersion, v.ContentType,
			v.SavedAt.Format(time.RFC3339Nano), v.ReplacedAt.Format(time.RFC3339Nano), v.ReplacedBy); err != nil {
			return err
		}
	}
	for _, e := range rec.ArchivedEnvelopes {
		if _, err := tx.ExecContext(ctx, `
INSERT OR IGNORE INTO key_envelopes(secret_id, tenant_id, user_id, key_version, wrapped_dk, revoked) VALUES(?,?,?,?,?,1)`,
			e.SecretID, e.TenantID, e.UserID, e.KeyVersion, e.WrappedDK); err != nil {
			return err
		}
	}
	return tx.Commit()
}

type queryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func userEnvelopes(ctx context.Context, db queryer, tenant store.TenantID, user store.UserID) ([]store.KeyEnvelope, error) {
	rows, err := db.QueryContext(ctx, `
SELECT secret_id, key_version, wrapped_dk FROM key_envelopes
WHERE tenant_id = ? AND user_id = ? ORDER BY secret_id, key_version`, tenant, user)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.KeyEnvelope
	for rows.Next() {
		e := store.KeyEnvelope{TenantID: tenant, UserID: user}
		if err := rows.Scan(&e.SecretID, &e.KeyVersion, &e.WrappedDK); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) ListUserKeyEnvelopes(ctx context.Context, tenant store.TenantID, user store.UserID) ([]store.KeyEnvelope, error) {
	if err := requireTenant(tenant); err != nil {
		return nil, err
	}
	return userEnvelopes(ctx, s.db, tenant, user)
}

func (s *Store) ReplaceUserKeys(ctx context.Context, u store.UserRecord, envelopes, keep []store.KeyEnvelope, audit *store.AuditEvent) error {
	if err := requireTenant(u.TenantID); err != nil {
		return err
	}
	if err := store.ValidateAudit(audit); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	stored, err := userEnvelopes(ctx, tx, u.TenantID, u.ID)
	if err != nil {
		return err
	}
	if !store.SameEnvelopes(stored, envelopes, keep) {
		return store.ErrConflict
	}
	for _, e := range envelopes {
		if _, err := tx.ExecContext(ctx, `
UPDATE key_envelopes SET wrapped_dk = ?
WHERE tenant_id = ? AND secret_id = ? AND user_id = ? AND key_version = ?`,
			e.WrappedDK, u.TenantID, e.SecretID, u.ID, e.KeyVersion); err != nil {
			return err
		}
	}
	if err := upsertUser(ctx, tx, u); err != nil {
		return err
	}
	if err := insertAuditTx(ctx, tx, audit); err != nil {
		return err
	}
	return tx.Commit()
}
