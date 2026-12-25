package bootstrap

import (
	"bytes"
	"context"
	"database/sql"
	"testing"

	"github.com/teamvault/teamvault/internal/store"
)

// Stripping the chain from the database must not pass for an old log, while the
// log of a version without the chain is still linked.
func TestStrippedAuditChainIsNoticed(t *testing.T) {
	ctx := context.Background()
	opts := Options{DataDir: t.TempDir(), UnlockKey: bytes.Repeat([]byte("k"), 32)}
	for _, step := range []struct {
		name  string
		known bool
		want  string
	}{{"setup", false, ""}, {"stripped", true, store.AuditHeadMissing}, {"old version", false, ""}} {
		app, err := Run(opts)
		if err != nil {
			t.Fatal(err)
		}
		if err := app.Vault.AppendAudit(ctx, store.AuditEvent{ID: step.name, TenantID: "t", Action: "a"}); err != nil {
			t.Fatal(err)
		}
		app.Config.Initialized, app.Config.AuditChained = true, step.known
		if err := app.ConfigStore.Save(app.Config); err != nil {
			t.Fatal(err)
		}
		_ = app.Vault.Close()
		db, err := sql.Open("sqlite", app.Config.Storage.DSN)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`DELETE FROM audit_chain; UPDATE audit_events SET seq = NULL, mac = NULL`); err != nil {
			t.Fatal(err)
		}
		_ = db.Close()
		if app, err = Run(opts); err != nil {
			t.Fatal(err)
		}
		st, err := store.VerifyAudit(ctx, app.Vault, store.NewAuditChain(app.ConfigStore.AuditKey()))
		_ = app.Vault.Close()
		if err != nil || st.Problem != step.want {
			t.Fatalf("%s: %q %v", step.name, st.Problem, err)
		}
	}
}
