package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"time"

	"github.com/teamvault/teamvault/internal/configstore"
	"github.com/teamvault/teamvault/internal/store"
)

// BeginSetup checks the target before switching the sealed configuration.
// From the first durable save onwards Run can finish the exact same request.
func (r *Result) BeginSetup(ctx context.Context, storage configstore.StorageConfig, plan store.InitialSetup) error {
	if r.Config.Initialized || r.Config.PendingSetup != nil {
		return store.ErrConflict
	}
	if err := plan.Validate(); err != nil {
		return err
	}
	cfg := *r.Config
	cfg.Storage = storage
	v, err := openChained(r.ConfigStore, &cfg)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer func() {
		if v != nil {
			_ = v.Close()
		}
	}()
	tenants, err := v.ListTenants(ctx)
	if err != nil {
		return err
	}
	if len(tenants) != 0 {
		return errors.New("Der Speicher enthält bereits Organisationen. Bitte einen leeren Speicher wählen oder eine Sicherung wiederherstellen.")
	}
	cfg.PendingSetup = &plan
	if err := r.ConfigStore.Save(&cfg); err != nil {
		return err
	}
	old := r.Vault
	*r.Config = cfg
	r.Vault = v
	v = nil
	_ = old.Close()
	if err := finishSetup(ctx, r.ConfigStore, r.Config, r.Vault); err != nil {
		return fmt.Errorf("Einrichtung vorgemerkt. Speicher prüfen und Server neu starten: %w", err)
	}
	return nil
}

// The vault and config file cannot share a transaction. If the vault committed
// first, accept only the records from the sealed plan, never another admin.
func finishSetup(ctx context.Context, cs *configstore.Store, cfg *configstore.Data, v store.VaultStore) error {
	p := cfg.PendingSetup
	if cfg.Initialized || p == nil {
		return store.ErrConflict
	}
	if err := v.Initialize(ctx, *p); err != nil {
		if !errors.Is(err, store.ErrConflict) {
			return err
		}
		if err := checkSetup(ctx, v, p); err != nil {
			return err
		}
	}
	status, err := store.VerifyAudit(ctx, v, store.NewAuditChain(cs.AuditKey()))
	if err != nil {
		return err
	}
	if !status.OK || status.Unchained != 0 {
		return errors.New("setup audit verification failed")
	}
	ready := *cfg
	ready.Extra = p.Extra
	ready.Initialized = true
	ready.PendingSetup = nil
	if err := cs.Save(&ready); err != nil {
		return err
	}
	*cfg = ready
	return nil
}

func checkSetup(ctx context.Context, v store.VaultStore, p *store.InitialSetup) error {
	tenants, err := v.ListTenants(ctx)
	if err != nil {
		return err
	}
	users, err := v.ListUsers(ctx, p.Tenant.ID, store.UserQuery{Limit: 2})
	if err != nil {
		return err
	}
	events, err := v.ListAudit(ctx, p.Tenant.ID, store.AuditQuery{Limit: 2})
	if err != nil {
		return err
	}
	if len(tenants) != 1 || len(users) != 1 || len(events) != 1 {
		return store.ErrConflict
	}
	t, u, e := tenants[0], users[0], events[0]
	t.CreatedAt, t.UpdatedAt = time.Time{}, time.Time{}
	u.CreatedAt, u.UpdatedAt = time.Time{}, time.Time{}
	if !reflect.DeepEqual(t, p.Tenant) || !reflect.DeepEqual(u, p.Admin) ||
		e.ID != p.Event.ID || e.Action != p.Event.Action || e.ResourceID != p.Event.ResourceID || e.ActorID != p.Event.ActorID {
		return store.ErrConflict
	}
	return nil
}
