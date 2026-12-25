package server

import (
	"context"
	"errors"
	"log"
	"net/http"
	"slices"
	"strings"

	"github.com/teamvault/teamvault/internal/auth/password"
	"github.com/teamvault/teamvault/internal/auth/session"
	"github.com/teamvault/teamvault/internal/instcfg"
	"github.com/teamvault/teamvault/internal/setup"
	"github.com/teamvault/teamvault/internal/store"
)

func (a *API) handleListTenants(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	list, err := a.App.Vault.ListTenants(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	type row struct {
		ID           string `json:"id"`
		Name         string `json:"name"`
		Slug         string `json:"slug"`
		Status       string `json:"status"`
		RecoveryMode string `json:"recovery_mode"`
		Current      bool   `json:"current"` // the caller's own tenant, cannot be disabled
		HasAdmin     bool   `json:"has_admin"`
		OwnLDAP      bool   `json:"own_ldap"`
		SharedLDAP   bool   `json:"shared_ldap"` // may use the instance-wide connection
	}
	b := a.bundle()
	out := make([]row, 0, len(list))
	for _, t := range list {
		admin, err := a.hasTenantAdmin(r.Context(), t.ID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		out = append(out, row{
			ID: string(t.ID), Name: t.Name, Slug: t.Slug, Status: t.Status, RecoveryMode: t.RecoveryMode, Current: t.ID == sess.TenantID,
			HasAdmin: admin, OwnLDAP: b.HasOwnLDAP(string(t.ID)), SharedLDAP: b.LDAPShared(string(t.ID)),
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) hasTenantAdmin(ctx context.Context, id store.TenantID) (bool, error) {
	users, err := a.tenantUsers(ctx, id)
	return slices.ContainsFunc(users, func(u store.UserRecord) bool {
		return u.Status != "disabled" && !unusedAccount(u) && hasRole(rolesFromJSON(u.RolesJSON), "tenant_admin")
	}), err
}

// unusedAccount reports that nobody has set a password of their own yet. If the
// one-time password got lost, it may be replaced.
func unusedAccount(u store.UserRecord) bool {
	return u.AuthBackend == "local" && u.MustChangePassword && u.Status == "pending_onboarding" && len(u.PublicKey) == 0
}

type newTenantAdmin struct {
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
	Email       string `json:"email"`
}

func (a *API) handleCreateTenant(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var body struct {
		Name         string          `json:"name"`
		Slug         string          `json:"slug"`
		RecoveryMode string          `json:"recovery_mode"`
		Admin        *newTenantAdmin `json:"admin"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	name, slug := strings.TrimSpace(body.Name), strings.ToLower(strings.TrimSpace(body.Slug))
	if name == "" || !setup.ValidSlug(slug) {
		writeErr(w, http.StatusBadRequest, "Bitte Namen und Slug angeben. Der Slug darf nur Kleinbuchstaben, Ziffern und einzelne Bindestriche enthalten.")
		return
	}
	if body.RecoveryMode == "" {
		body.RecoveryMode = "user_kit"
	}
	if body.RecoveryMode != "user_kit" && body.RecoveryMode != "admin_escrow" {
		writeErr(w, http.StatusBadRequest, "recovery_mode must be user_kit or admin_escrow")
		return
	}
	if body.Admin != nil && strings.TrimSpace(body.Admin.Username) == "" {
		writeErr(w, http.StatusBadRequest, "admin username required")
		return
	}
	a.tenantStatusMu.Lock()
	defer a.tenantStatusMu.Unlock()
	if _, err := a.App.Vault.GetTenantBySlug(r.Context(), slug); err == nil {
		writeErr(w, http.StatusConflict, "Diesen Slug gibt es schon.")
		return
	} else if !errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Before the new tenant exists, otherwise it would count as an old one.
	if err := a.fixLDAPTenants(); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	t := store.Tenant{
		ID: store.TenantID(newID("ten")), Name: name, Slug: slug,
		RecoveryMode: body.RecoveryMode, EscrowAllowed: body.RecoveryMode == "admin_escrow", Status: "active",
	}
	if err := a.App.Vault.PutTenant(r.Context(), t); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !a.appendAuditStrict(w, r, store.AuditEvent{
		TenantID: sess.TenantID, ActorID: string(sess.UserID),
		Action: "admin.tenant.create", ResourceType: "tenant", ResourceID: string(t.ID),
	}) {
		return
	}
	out := map[string]any{"id": string(t.ID), "slug": t.Slug}
	if body.Admin != nil {
		admin, ok := a.createTenantAdmin(w, r, sess, t, *body.Admin)
		if !ok {
			return
		}
		out["admin"] = admin
	}
	writeJSON(w, http.StatusOK, out)
}

// handleCreateTenantAdmin helps a tenant that nobody can administrate. It is no
// way into others: those with an active admin are left alone.
func (a *API) handleCreateTenantAdmin(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var body struct {
		newTenantAdmin
		reauthProof
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(body.Username) == "" {
		writeErr(w, http.StatusBadRequest, "username required")
		return
	}
	a.tenantStatusMu.Lock()
	defer a.tenantStatusMu.Unlock()
	t, err := a.App.Vault.GetTenant(r.Context(), store.TenantID(r.PathValue("id")))
	if err != nil {
		writeErr(w, http.StatusNotFound, "tenant not found")
		return
	}
	exists, err := a.hasTenantAdmin(r.Context(), t.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if exists {
		writeErr(w, http.StatusConflict, "Dieser Tenant hat bereits einen Administrator.")
		return
	}
	if !a.confirmAdmin(w, r, sess, body.reauthProof, "Für einen anderen Tenant wird ein Administrator angelegt.") {
		return
	}
	if out, ok := a.createTenantAdmin(w, r, sess, *t, body.newTenantAdmin); ok {
		writeJSON(w, http.StatusOK, out)
	}
}

// createTenantAdmin returns the one-time password, which is stored nowhere else.
func (a *API) createTenantAdmin(w http.ResponseWriter, r *http.Request, sess session.Session, t store.Tenant, in newTenantAdmin) (map[string]string, bool) {
	username := strings.TrimSpace(in.Username)
	old, err := a.App.Vault.GetUserByUsername(r.Context(), t.ID, username)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return nil, false
	}
	if err == nil && (!unusedAccount(*old) || !hasRole(rolesFromJSON(old.RolesJSON), "tenant_admin")) {
		writeErr(w, http.StatusConflict, "Diesen Benutzernamen gibt es in dem Tenant schon.")
		return nil, false
	}
	pw := password.Generate()
	hash, err := password.Hash(pw, password.Default)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return nil, false
	}
	u := store.UserRecord{
		ID: store.UserID(newID("usr")), TenantID: t.ID, Username: username,
		DisplayName: strings.TrimSpace(in.DisplayName), Email: strings.TrimSpace(in.Email),
		AuthBackend: "local", LocalPasswordHash: hash, MustChangePassword: true, Status: "pending_onboarding", RolesJSON: `["tenant_admin"]`,
	}
	if old != nil {
		before := *old
		u = *old
		u.LocalPasswordHash = hash
		if !a.saveUser(w, r, before, &u) {
			return nil, false
		}
		a.Sessions.DeleteByUser(u.ID)
	} else if err := a.App.Vault.UpsertUser(r.Context(), u); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return nil, false
	}
	// In both logs: whoever takes over the tenant should see where the account came from.
	for _, id := range []store.TenantID{sess.TenantID, t.ID} {
		e := a.userAudit(r, sess, "admin.tenant.admin_create", u, map[string]any{"tenant_name": t.Name, "tenant_id": t.ID})
		e.TenantID = id
		if !a.appendAuditStrict(w, r, e) {
			return nil, false
		}
	}
	a.maybeMailInvite(u, t.ID)
	return map[string]string{"id": string(u.ID), "username": username, "password": pw}, true
}

// fixLDAPTenants writes down who may use the instance-wide LDAP connection if an
// older version left that open: all tenants there are now, but no later ones.
func (a *API) fixLDAPTenants() error {
	if a.App == nil || a.App.Vault == nil || !a.App.Config.Initialized || a.bundle().LDAPTenants != nil {
		return nil
	}
	list, err := a.App.Vault.ListTenants(context.Background())
	if err == nil {
		_, err = a.changeBundle(func(b *instcfg.Bundle) bool {
			if b.LDAPTenants != nil {
				return false
			}
			b.LDAPTenants = []string{}
			for _, t := range list {
				b.LDAPTenants = append(b.LDAPTenants, string(t.ID))
			}
			return true
		})
	}
	if err != nil {
		log.Printf("WARN: LDAP access of the tenants not saved: %v", err)
	}
	return err
}

func (a *API) handleShareLDAP(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	id := store.TenantID(r.PathValue("id"))
	var body struct {
		Allowed *bool `json:"allowed"`
	}
	if err := readJSON(r, &body); err != nil || body.Allowed == nil {
		writeErr(w, http.StatusBadRequest, "allowed required")
		return
	}
	t, err := a.App.Vault.GetTenant(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "tenant not found")
		return
	}
	users, err := a.tenantUsers(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := a.fixLDAPTenants(); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	cut := false // members lose their login
	if !a.editBundle(w, func(b *instcfg.Bundle) bool {
		cut = !*body.Allowed && !b.HasOwnLDAP(string(id))
		if cut && id == sess.TenantID && slices.ContainsFunc(users, func(u store.UserRecord) bool { return u.ID == sess.UserID && u.AuthBackend == "ldap" }) {
			writeErr(w, http.StatusConflict, "Sie melden sich selbst über diese Verbindung an und würden sich aussperren.")
			return false
		}
		b.LDAPTenants = slices.DeleteFunc(slices.Clone(b.LDAPTenants), func(x string) bool { return x == string(id) })
		if *body.Allowed {
			b.LDAPTenants = append(b.LDAPTenants, string(id))
		}
		return true
	}) {
		return
	}
	if cut {
		for _, u := range users {
			if u.AuthBackend == "ldap" {
				a.Sessions.DeleteByUser(u.ID)
			}
		}
	}
	action := "admin.tenant.ldap_deny"
	if *body.Allowed {
		action = "admin.tenant.ldap_allow"
	}
	if !a.appendAuditStrict(w, r, store.AuditEvent{
		TenantID: sess.TenantID, ActorID: string(sess.UserID),
		Action: action, ResourceType: "tenant", ResourceID: string(t.ID),
	}) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"allowed": *body.Allowed})
}
