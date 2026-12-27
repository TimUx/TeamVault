package store_test

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/teamvault/teamvault/internal/store"
	"github.com/teamvault/teamvault/internal/store/jsonfile"
	"github.com/teamvault/teamvault/internal/store/sqlite"
)

func TestKeyChangeAudit(t *testing.T) {
	for _, backend := range []string{"sqlite", "json"} {
		t.Run(backend, func(t *testing.T) {
			ctx := context.Background()
			path := filepath.Join(t.TempDir(), "vault")
			var v store.VaultStore
			var err error
			if backend == "sqlite" {
				v, err = sqlite.Open(path)
			} else {
				v, err = jsonfile.Open(path)
			}
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			must(err)
			defer func() { _ = v.Close() }()
			chain := store.NewAuditChain(make([]byte, 32))
			must(v.StartAuditChain(ctx, chain, false))
			must(v.PutTenant(ctx, store.Tenant{ID: "t", Slug: "t", Name: "T", Status: "active", RecoveryMode: "user_kit"}))
			must(v.UpsertUser(ctx, store.UserRecord{TenantID: "t", ID: "u", Username: "user", Status: "active", AuthBackend: "local", RecoveryRequestJSON: "pending"}))
			get := func() store.UserRecord { u, err := v.GetUser(ctx, "t", "u"); must(err); return *u }
			before := get()
			after := before
			after.EncryptedPrivateKey = []byte("sealed")
			after.RecoveryRequestJSON = ""
			event := store.AuditEvent{ID: "a", TenantID: "t", ActorID: "u", Action: "recovery.finish", ResourceType: "user", ResourceID: "u"}
			var unblock func()
			if backend == "sqlite" {
				db, err := sql.Open("sqlite", path)
				must(err)
				defer db.Close()
				_, err = db.Exec("CREATE TRIGGER reject_event BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'audit failed'); END")
				must(err)
				unblock = func() { _, err := db.Exec("DROP TRIGGER reject_event"); must(err) }
			} else {
				must(os.Mkdir(path+".tmp", 0700))
				unblock = func() { must(os.Remove(path + ".tmp")) }
			}
			if err := v.UpdateUserWithAudit(ctx, before, after, event); err == nil {
				t.Fatal("write unexpectedly succeeded")
			}
			unblock()
			if u := get(); u.RecoveryRequestJSON != "pending" || len(u.EncryptedPrivateKey) != 0 {
				t.Fatal("partial key change")
			}
			check := func(n int) {
				events, err := v.ListAudit(ctx, "t", store.AuditQuery{})
				must(err)
				if len(events) != n {
					t.Fatalf("got %d events, want %d", len(events), n)
				}
				status, err := store.VerifyAudit(ctx, v, chain)
				must(err)
				if !status.OK {
					t.Fatalf("audit: %+v", status)
				}
			}
			check(0)
			other := before
			other.DisplayName = "concurrent"
			must(v.UpdateUser(ctx, before, other))
			must(v.UpdateUserWithAudit(ctx, before, after, event))
			event.ID = "retry"
			must(v.UpdateUserWithAudit(ctx, before, after, event))
			if u := get(); u.DisplayName != "concurrent" || u.RecoveryRequestJSON != "" || string(u.EncryptedPrivateKey) != "sealed" {
				t.Fatal("incorrect merge")
			}
			current := get()
			event.Action = "vault.change_master"
			must(v.UpdateUserWithAudit(ctx, current, current, event))
			after.EncryptedPrivateKey = []byte("conflict")
			if err := v.UpdateUserWithAudit(ctx, before, after, event); !errors.Is(err, store.ErrConflict) {
				t.Fatalf("expected conflict: %v", err)
			}
			check(1)
			if backend == "json" {
				must(v.Close())
				v, err = jsonfile.Open(path)
				must(err)
				check(1)
			}
		})
	}
}
