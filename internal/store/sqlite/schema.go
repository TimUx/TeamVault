package sqlite

import (
	"fmt"
	"time"
)

const schemaVersion = 17

func (s *Store) migrate() error {
	_, err := s.db.Exec(`
CREATE TABLE IF NOT EXISTS schema_migrations (
  version INTEGER PRIMARY KEY,
  applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tenants (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  slug TEXT NOT NULL UNIQUE,
  recovery_mode TEXT NOT NULL,
  escrow_allowed INTEGER NOT NULL DEFAULT 1,
  totp_required INTEGER NOT NULL DEFAULT 0,
  offline_key_requirement TEXT NOT NULL DEFAULT '',
  escrow_public_key BLOB,
  status TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  username TEXT NOT NULL,
  display_name TEXT NOT NULL DEFAULT '',
  email TEXT NOT NULL DEFAULT '',
  auth_backend TEXT NOT NULL,
  local_password_hash TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL,
  roles_json TEXT NOT NULL DEFAULT '[]',
  public_key BLOB,
  encrypted_private_key BLOB,
  encrypted_private_key_recovery BLOB,
  escrow_envelope BLOB,
  totp_secret_enc BLOB,
  totp_enabled INTEGER NOT NULL DEFAULT 0,
  kdf_params_json TEXT NOT NULL DEFAULT '',
  preferences_json TEXT NOT NULL DEFAULT '',
  sso_subject TEXT NOT NULL DEFAULT '',
  onboarded_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, username)
);
CREATE TABLE IF NOT EXISTS secrets (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  collection_id TEXT NOT NULL DEFAULT '',
  title_ciphertext BLOB NOT NULL,
  title_nonce BLOB NOT NULL,
  created_by TEXT NOT NULL,
  visibility TEXT NOT NULL DEFAULT 'private',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id)
);
CREATE TABLE IF NOT EXISTS secret_ciphertext (
  secret_id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  ciphertext BLOB NOT NULL,
  nonce BLOB NOT NULL,
  key_version INTEGER NOT NULL,
  content_type TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (tenant_id, secret_id)
);
CREATE TABLE IF NOT EXISTS key_envelopes (
  secret_id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  key_version INTEGER NOT NULL,
  wrapped_dk BLOB NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (tenant_id, secret_id, user_id, key_version)
);
CREATE TABLE IF NOT EXISTS audit_events (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  action TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  resource_id TEXT NOT NULL,
  ip TEXT NOT NULL DEFAULT '',
  user_agent TEXT NOT NULL DEFAULT '',
  metadata TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS groups (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, name)
);
CREATE TABLE IF NOT EXISTS group_members (
  tenant_id TEXT NOT NULL,
  group_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  PRIMARY KEY (tenant_id, group_id, user_id)
);
CREATE TABLE IF NOT EXISTS webauthn_credentials (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  credential_id BLOB NOT NULL,
  public_key BLOB NOT NULL,
  attestation TEXT NOT NULL DEFAULT '',
  transport TEXT NOT NULL DEFAULT '[]',
  sign_count INTEGER NOT NULL DEFAULT 0,
  name TEXT NOT NULL DEFAULT '',
  aaguid BLOB,
  created_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_webauthn_cred ON webauthn_credentials(tenant_id, credential_id);
CREATE TABLE IF NOT EXISTS secret_direct_shares (
  tenant_id TEXT NOT NULL,
  secret_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  capability TEXT NOT NULL DEFAULT 'write',
  PRIMARY KEY (tenant_id, secret_id, user_id)
);
CREATE TABLE IF NOT EXISTS secret_group_shares (
  tenant_id TEXT NOT NULL,
  secret_id TEXT NOT NULL,
  group_id TEXT NOT NULL,
  capability TEXT NOT NULL DEFAULT 'write',
  PRIMARY KEY (tenant_id, secret_id, group_id)
);
`)
	if err != nil {
		return err
	}
	// Columns added since v1.
	if err := s.addColumns("tenants", []column{
		{"escrow_public_key", "BLOB"},
		{"totp_required", "INTEGER NOT NULL DEFAULT 0"},
		{"offline_key_requirement", "TEXT NOT NULL DEFAULT ''"},
		{"block_plain_exports", "INTEGER NOT NULL DEFAULT 0"},
		{"export_public_key", "TEXT NOT NULL DEFAULT ''"},
		{"directory_json", "TEXT NOT NULL DEFAULT ''"},
	}); err != nil {
		return err
	}
	if err := s.addColumns("users", []column{
		{"escrow_envelope", "BLOB"},
		{"totp_secret_enc", "BLOB"},
		{"totp_enabled", "INTEGER NOT NULL DEFAULT 0"},
		{"kdf_params_json", "TEXT NOT NULL DEFAULT ''"},
		{"preferences_json", "TEXT NOT NULL DEFAULT ''"},
		{"must_change_password", "INTEGER NOT NULL DEFAULT 0"},
		{"key_changed_at", "TEXT NOT NULL DEFAULT ''"},
		{"access_reset_at", "TEXT NOT NULL DEFAULT ''"},
		{"recovery_request_json", "TEXT NOT NULL DEFAULT ''"},
		{"escrow_envelope_key", "BLOB"},
		{"escrow_shares_json", "TEXT NOT NULL DEFAULT ''"},
		{"handled_json", "TEXT NOT NULL DEFAULT ''"},
	}); err != nil {
		return err
	}
	if err := s.addColumns("secrets", []column{{"visibility", "TEXT NOT NULL DEFAULT 'private'"}}); err != nil {
		return err
	}
	for _, table := range []string{"secret_direct_shares", "secret_group_shares"} {
		if err := s.addColumns(table, []column{{"capability", "TEXT NOT NULL DEFAULT 'write'"}}); err != nil {
			return err
		}
	}
	if err := s.migrateHistory(); err != nil {
		return err
	}
	if err := s.migrateSSO(); err != nil {
		return err
	}
	if err := s.migrateAuditChain(); err != nil {
		return fmt.Errorf("migrate audit log: %w", err)
	}
	// v6: mark existing shared secrets (explicit shares or extra envelopes).
	if _, err := s.db.Exec(`
UPDATE secrets SET visibility = 'shared'
WHERE visibility = 'private' AND (
  EXISTS (
    SELECT 1 FROM secret_direct_shares d
    WHERE d.tenant_id = secrets.tenant_id AND d.secret_id = secrets.id
  )
  OR EXISTS (
    SELECT 1 FROM secret_group_shares g
    WHERE g.tenant_id = secrets.tenant_id AND g.secret_id = secrets.id
  )
  OR EXISTS (
    SELECT 1 FROM key_envelopes e
    WHERE e.tenant_id = secrets.tenant_id AND e.secret_id = secrets.id
      AND e.revoked = 0 AND e.user_id != secrets.created_by
  )
)`); err != nil {
		return fmt.Errorf("migrate visibility: %w", err)
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(1) FROM schema_migrations WHERE version = ?`, schemaVersion).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		_, err = s.db.Exec(`INSERT INTO schema_migrations(version, applied_at) VALUES (?, ?)`,
			schemaVersion, time.Now().UTC().Format(time.RFC3339Nano))
	}
	return err
}

func (s *Store) migrateSSO() error {
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('users') WHERE name = 'sso_subject'`).Scan(&n); err != nil {
		return fmt.Errorf("inspect users: %w", err)
	}
	if n == 0 {
		if _, err := s.db.Exec(`ALTER TABLE users ADD COLUMN sso_subject TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("migrate sso: %w", err)
		}
	}
	if _, err := s.db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_sso ON users(tenant_id, sso_subject) WHERE sso_subject <> ''`); err != nil {
		return fmt.Errorf("migrate sso: %w", err)
	}
	return nil
}

type column struct{ name, def string }

// addColumns adds what an older database lacks.
func (s *Store) addColumns(table string, columns []column) error {
	for _, c := range columns {
		var n int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`, table, c.name).Scan(&n); err != nil {
			return fmt.Errorf("inspect %s: %w", table, err)
		}
		if n > 0 {
			continue
		}
		if _, err := s.db.Exec(`ALTER TABLE ` + table + ` ADD COLUMN ` + c.name + ` ` + c.def); err != nil {
			return fmt.Errorf("migrate %s.%s: %w", table, c.name, err)
		}
	}
	return nil
}
