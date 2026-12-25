package bootstrap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/teamvault/teamvault/internal/backup"
	"github.com/teamvault/teamvault/internal/configstore"
	"github.com/teamvault/teamvault/internal/store"
	"github.com/teamvault/teamvault/internal/unlock"
)

// Restore rebuilds an instance, configuration included, from an encrypted backup.
// It needs the unlock key of the lost instance and a data directory without an
// initialized one. The vault is always placed inside the data directory.
func Restore(opts Options, file string) (exportedAt time.Time, err error) {
	key := opts.UnlockKey
	if key == nil {
		if key, err = unlock.Load(); err != nil {
			return exportedAt, err
		}
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		return exportedAt, err
	}
	cs, err := configstore.Open(filepath.Join(opts.DataDir, "config"), key)
	if err != nil {
		return exportedAt, err
	}
	switch existing, err := cs.Load(); {
	case errors.Is(err, configstore.ErrNotExist):
		if err := noVaultFiles(opts.DataDir); err != nil {
			return exportedAt, err
		}
	case err != nil:
		return exportedAt, err
	case existing.Initialized:
		return exportedAt, fmt.Errorf("%s already contains an instance: restore in the web interface instead", opts.DataDir)
	}
	c, err := backup.Open(cs, raw)
	if err != nil {
		return exportedAt, err
	}
	if c.Config == nil || !c.Config.Initialized || c.Snapshot.TenantFilter != nil {
		return exportedAt, errors.New("backup does not contain a complete instance")
	}
	cfg := *c.Config
	name := "vault.db"
	if cfg.Storage.Backend == "json" || cfg.Storage.Backend == "jsonfile" {
		name = "vault.json"
	}
	cfg.Storage.DSN = filepath.Join(opts.DataDir, name)
	vault, err := openVault(cfg.Storage)
	if err != nil {
		return exportedAt, err
	}
	defer func() { err = errors.Join(err, vault.Close()) }()
	ctx := context.Background()
	if err := vault.StartAuditChain(ctx, store.NewAuditChain(cs.AuditKey()), false); err != nil {
		return exportedAt, fmt.Errorf("audit log: %w", err)
	}
	cfg.AuditChained = true
	if err := vault.ImportSnapshot(ctx, c.Snapshot, store.ImportReplace); err != nil {
		return exportedAt, err
	}
	exportedAt = c.Snapshot.ExportedAt
	rec, err := c.Snapshot.Open()
	if err != nil {
		return exportedAt, err
	}
	meta, _ := json.Marshal(map[string]string{"exported_at": exportedAt.Format(time.RFC3339), "mode": "new_instance"})
	for _, t := range rec.Tenants {
		if err := vault.AppendAudit(ctx, store.AuditEvent{
			ID: "aud_restore_" + string(t.ID) + "_" + time.Now().UTC().Format("20060102T150405.000"), TenantID: t.ID, ActorID: "system",
			Action: "admin.backup.restore", ResourceType: "storage", ResourceID: "snapshot", Metadata: meta,
		}); err != nil {
			return exportedAt, err
		}
	}
	// Last: only now the directory counts as an instance.
	return exportedAt, cs.Save(&cfg)
}
