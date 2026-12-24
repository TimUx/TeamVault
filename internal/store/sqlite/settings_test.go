package sqlite

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
)

func TestSettingsApplyToEveryConnection(t *testing.T) {
	dir := t.TempDir()
	for _, dsn := range []string{filepath.Join(dir, "a.db"), filepath.Join(dir, "b.db") + "?_pragma=foreign_keys(0)", "file:" + filepath.Join(dir, "c.db") + "?mode=rwc"} {
		s, err := Open(dsn)
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		for range 4 { // all of the pool: none is given back
			c, err := s.db.Conn(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			var keys, wait int
			var mode string
			for q, dst := range map[string]any{"foreign_keys": &keys, "busy_timeout": &wait, "journal_mode": &mode} {
				if err := c.QueryRowContext(ctx, "PRAGMA "+q).Scan(dst); err != nil {
					t.Fatal(err)
				}
			}
			if keys != 1 || wait != 5000 || mode != "wal" {
				t.Fatalf("%s: foreign_keys %d, busy_timeout %d, journal_mode %s", dsn, keys, wait, mode)
			}
		}
	}
}

// A database of an old version gets all columns; a failing step is reported.
func TestMigrationAddsColumnsAndReportsErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	old, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Exec(`CREATE TABLE tenants (id TEXT PRIMARY KEY, name TEXT NOT NULL, slug TEXT NOT NULL UNIQUE, recovery_mode TEXT NOT NULL, escrow_allowed INTEGER NOT NULL DEFAULT 1, status TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
INSERT INTO tenants VALUES('t1','T','t','user_kit',1,'active','2024-01-01T00:00:00Z','2024-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	_ = old.Close()
	for range 2 { // the second start has nothing left to do
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if ten, err := s.GetTenant(t.Context(), "t1"); err != nil || ten.Name != "T" || ten.TOTPRequired {
			t.Fatalf("%+v %v", ten, err)
		}
		_ = s.Close()
	}

	old, _ = sql.Open("sqlite", path)
	if _, err := old.Exec(`DROP TABLE secret_group_shares; CREATE VIEW secret_group_shares AS SELECT 1 AS tenant_id, 2 AS secret_id`); err != nil {
		t.Fatal(err)
	}
	_ = old.Close()
	if _, err := Open(path); err == nil || !strings.Contains(err.Error(), "secret_group_shares") {
		t.Fatalf("failed migration not reported: %v", err)
	}
}
