package bootstrap

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/teamvault/teamvault/internal/configstore"
	"github.com/teamvault/teamvault/internal/store"
)

func TestSetupRestart(t *testing.T) {
	for _, backend := range []string{"sqlite", "json"} {
		for _, stage := range []string{"before-plan", "before-vault", "before-final-save", "wrong-plan", "complete"} {
			t.Run(backend+"/"+stage, func(t *testing.T) {
				ctx := context.Background()
				opts := Options{DataDir: t.TempDir(), UnlockKey: make([]byte, 32)}
				must := func(err error) {
					t.Helper()
					if err != nil {
						t.Fatal(err)
					}
				}
				app, err := Run(opts)
				must(err)
				p := store.InitialSetup{
					Tenant: store.Tenant{ID: "t", Slug: "one", Name: "One", Status: "active", RecoveryMode: "user_kit"},
					Admin:  store.UserRecord{ID: "u", TenantID: "t", Username: "admin", Status: "pending_onboarding", RolesJSON: `["platform_admin"]`, AuthBackend: "local", LocalPasswordHash: "hash"},
					Event:  store.AuditEvent{ID: "a", TenantID: "t", ActorID: "u", Action: "setup.commit", ResourceType: "tenant", ResourceID: "t"},
					Extra:  []byte(`{"primary_tenant_id":"t"}`),
				}
				cfg := app.Config
				sc := configstore.StorageConfig{Backend: backend, DSN: filepath.Join(opts.DataDir, "new."+backend)}
				tmp := filepath.Join(opts.DataDir, "config", "config.sealed.tmp")
				if stage == "before-plan" {
					must(os.Mkdir(tmp, 0700))
					if app.BeginSetup(ctx, sc, p) == nil || cfg.PendingSetup != nil || cfg.Initialized {
						t.Fatal("failed save published state")
					}
					must(os.Remove(tmp))
				} else if stage == "complete" {
					must(app.BeginSetup(ctx, sc, p))
				} else {
					cfg.Storage = sc
					must(app.ReopenVault())
					cfg.PendingSetup = &p
					must(app.ConfigStore.Save(cfg))
					if stage != "before-vault" {
						other := p
						if stage == "wrong-plan" {
							other.Admin.Username = "different"
						}
						must(app.Vault.Initialize(ctx, other))
						if stage == "before-final-save" {
							must(os.Mkdir(tmp, 0700))
							if finishSetup(ctx, app.ConfigStore, cfg, app.Vault) == nil || cfg.Initialized || cfg.PendingSetup == nil {
								t.Fatal("published incomplete setup")
							}
							must(os.Remove(tmp))
						}
					}
				}
				must(app.Vault.Close())
				app, err = Run(opts)
				if stage == "wrong-plan" {
					if err == nil {
						app.Vault.Close()
						t.Fatal("accepted different admin")
					}
					return
				}
				must(err)
				if stage == "before-plan" {
					must(app.BeginSetup(ctx, sc, p))
				}
				for range 2 {
					if !app.Config.Initialized || app.Config.PendingSetup != nil || string(app.Config.Extra) != string(p.Extra) {
						t.Fatal("incomplete config")
					}
					must(checkSetup(ctx, app.Vault, &p))
					must(app.Vault.Close())
					app, err = Run(opts)
					must(err)
				}
				must(app.Vault.Close())
			})
		}
	}
}
