package sqlite

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/teamvault/teamvault/internal/store"
)

// A database of the previous schema gets the column, keeps its users and
// allows each identity once per tenant.
func TestMigrateSSO(t *testing.T) {
	ctx, path := context.Background(), filepath.Join(t.TempDir(), "v.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	user := func(tenant, id, subject string) store.UserRecord {
		return store.UserRecord{ID: store.UserID(id), TenantID: store.TenantID(tenant), Username: id, AuthBackend: "local", Status: "active", RolesJSON: "[]", SSOSubject: subject}
	}
	if err := s.UpsertUser(ctx, user("t1", "anna", "")); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`DROP INDEX idx_users_sso`, `ALTER TABLE users DROP COLUMN sso_subject`, `DELETE FROM schema_migrations WHERE version = 12`} {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	_ = s.Close()
	for range 2 { // the second start must not fail either
		if s, err = Open(path); err != nil {
			t.Fatal(err)
		}
		if u, err := s.GetUser(ctx, "t1", "anna"); err != nil || u.SSOSubject != "" {
			t.Fatal(u, err)
		}
		_ = s.Close()
	}
	if s, err = Open(path); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.GetUserBySSOSubject(ctx, "t1", ""); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("empty subject: %v", err)
	}
	for _, u := range []store.UserRecord{user("t1", "anna", "iss|1"), user("t1", "berta", ""), user("t2", "carla", "iss|1")} {
		if err := s.UpsertUser(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	if u, err := s.GetUserBySSOSubject(ctx, "t2", "iss|1"); err != nil || u.ID != "carla" {
		t.Fatal(u, err)
	}
	if err := s.UpsertUser(ctx, user("t1", "berta", "iss|1")); err == nil {
		t.Fatal("one identity for two accounts of a tenant")
	}
}
