package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/teamvault/teamvault/internal/auth/ldapauth"
	"github.com/teamvault/teamvault/internal/instcfg"
	"github.com/teamvault/teamvault/internal/store"
)

// missingInLDAP returns the enabled LDAP accounts the directory does not know,
// and how many were looked up. Any error of the directory ends the search.
func (a *API) missingInLDAP(ctx context.Context, tenant store.TenantID, cfg ldapauth.Config) (missing []store.UserRecord, checked int, err error) {
	users, err := a.App.Vault.ListUsers(ctx, tenant, store.UserQuery{Limit: 5000})
	if err != nil {
		return nil, 0, err
	}
	for _, u := range users {
		if u.AuthBackend != "ldap" || u.Status == "disabled" {
			continue
		}
		checked++
		ok, err := ldapauth.UserExists(cfg, u.Username)
		if err != nil {
			return nil, checked, fmt.Errorf("LDAP-Abgleich fehlgeschlagen: %w", err)
		}
		if !ok {
			missing = append(missing, u)
		}
	}
	return missing, checked, nil
}

// suspiciousSync reports whether so many accounts are missing that a wrong
// base DN or filter is more likely than people having left: all of them, or
// at least three and more than a fifth.
func suspiciousSync(missing, checked int) bool {
	return missing > 0 && (missing == checked || missing >= 3 && missing*5 > checked)
}

func usernames(users []store.UserRecord) []string {
	out := make([]string, 0, len(users))
	for _, u := range users {
		out = append(out, u.Username)
	}
	return out
}

// handleLDAPSync disables accounts that are gone from the directory. With
// dry_run it only lists them. If suspiciously many are missing, the admin has
// to name them in confirm; only accounts missing now and named are disabled.
func (a *API) handleLDAPSync(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var body struct {
		DryRun  bool     `json:"dry_run"`
		Confirm []string `json:"confirm"` // usernames
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	cfg := a.ldapConfigFor(sess.TenantID)
	if !cfg.Enabled {
		writeErr(w, http.StatusBadRequest, "ldap disabled")
		return
	}
	missing, checked, err := a.missingInLDAP(r.Context(), sess.TenantID, cfg)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	suspicious := suspiciousSync(len(missing), checked)
	if body.DryRun {
		writeJSON(w, http.StatusOK, map[string]any{"checked": checked, "missing": usernames(missing), "suspicious": suspicious})
		return
	}
	if len(body.Confirm) > 0 {
		missing = slices.DeleteFunc(missing, func(u store.UserRecord) bool { return !slices.Contains(body.Confirm, u.Username) })
	} else if suspicious {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": fmt.Sprintf("Das Verzeichnis kennt %d von %d LDAP-Benutzern nicht. Wahrscheinlich stimmen Base DN oder Benutzer-Filter nicht. Es wurde niemand deaktiviert.", len(missing), checked),
			"code":  "ldap_sync_suspicious", "missing": usernames(missing),
		})
		return
	}
	disabled, kept := 0, ""
	for _, u := range missing {
		gone, err := a.disableLDAPUser(r.Context(), sess.TenantID, u.ID)
		if errors.Is(err, errNothingToDo) || errors.Is(err, store.ErrNotFound) {
			continue
		}
		if errors.Is(err, errLastPlatformAdmin) {
			kept = u.Username
			continue
		}
		if err != nil {
			writeInternal(w, err)
			return
		}
		disabled++
		if !a.appendAuditStrict(w, r, a.userAudit(r, sess, "admin.ldap.sync_disable", *gone, nil)) {
			return
		}
		a.maybeMailDisabled(*gone, sess.TenantID)
	}
	now := time.Now().UTC()
	if !a.editBundle(w, func(b *instcfg.Bundle) bool { b.LastLDAPSyncAt = &now; return true }) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"checked": checked, "disabled": disabled, "kept_last_admin": kept})
}

func (a *API) ldapSyncLoop() {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for range ticker.C {
		a.ldapSyncDue()
	}
}

func (a *API) ldapSyncDue() {
	a.vaultGate.RLock()
	defer a.vaultGate.RUnlock()
	b := a.bundle()
	if b.Policy.LDAPSyncHours <= 0 {
		return
	}
	if b.LastLDAPSyncAt != nil && time.Since(*b.LastLDAPSyncAt) < time.Duration(b.Policy.LDAPSyncHours)*time.Hour {
		return
	}
	ctx := context.Background()
	tenants, err := a.App.Vault.ListTenants(ctx)
	if err != nil {
		return
	}
	for _, t := range tenants {
		if cfg := a.ldapConfigFor(t.ID); cfg.Enabled {
			a.autoSyncTenant(ctx, t.ID, cfg)
		}
	}
	now := time.Now().UTC()
	if _, err := a.changeBundle(func(b *instcfg.Bundle) bool { b.LastLDAPSyncAt = &now; return true }); err != nil {
		log.Printf("ldap sync: save time: %v", err)
	}
}

func (a *API) autoSyncTenant(ctx context.Context, tenant store.TenantID, cfg ldapauth.Config) {
	audit := func(action, typ, id string, meta map[string]string) {
		meta["actor_username"] = "LDAP-Sync"
		raw, _ := json.Marshal(meta)
		_ = a.App.Vault.AppendAudit(ctx, store.AuditEvent{
			ID: newID("aud"), TenantID: tenant, ActorID: "system", Action: action,
			ResourceType: typ, ResourceID: id, Metadata: raw, CreatedAt: time.Now().UTC(),
		})
	}
	missing, checked, err := a.missingInLDAP(ctx, tenant, cfg)
	if err != nil {
		log.Printf("ldap sync: tenant %s: %v", tenant, err)
		return
	}
	if suspiciousSync(len(missing), checked) {
		log.Printf("ldap sync: tenant %s: %d of %d accounts not found, nobody disabled; check base DN and filter", tenant, len(missing), checked)
		audit("admin.ldap.sync_refused", "tenant", string(tenant), map[string]string{
			"missing": strings.Join(usernames(missing), ", "), "checked": fmt.Sprint(checked),
		})
		return
	}
	for _, u := range missing {
		gone, err := a.disableLDAPUser(ctx, tenant, u.ID)
		if errors.Is(err, errLastPlatformAdmin) {
			log.Printf("ldap sync: tenant %s: last platform admin %s is not in the directory, but stays enabled", tenant, u.ID)
			audit("admin.ldap.sync_kept", "user", string(u.ID), map[string]string{"target_username": u.Username})
			continue
		}
		if err != nil {
			if !errors.Is(err, errNothingToDo) {
				log.Printf("ldap sync: disable user %s: %v", u.ID, err)
			}
			continue
		}
		audit("admin.ldap.sync_disable", "user", string(u.ID), map[string]string{"target_username": u.Username})
		a.maybeMailDisabled(*gone, tenant)
	}
}
