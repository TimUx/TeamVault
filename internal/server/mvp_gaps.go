package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/teamvault/teamvault/internal/auth/ldapauth"
	"github.com/teamvault/teamvault/internal/auth/password"
	"github.com/teamvault/teamvault/internal/buildinfo"
	"github.com/teamvault/teamvault/internal/instcfg"
	"github.com/teamvault/teamvault/internal/mailer"
	"github.com/teamvault/teamvault/internal/offlinepolicy"
	"github.com/teamvault/teamvault/internal/store"
)

func (a *API) registerMVPGaps(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/admin/ldap/connections", a.requireAuth(a.requireAdmin(a.handleListLDAPConns)))
	mux.HandleFunc("POST /api/admin/ldap/connections", a.requireAuth(a.requireAdmin(a.handlePutLDAPConn)))
	mux.HandleFunc("DELETE /api/admin/ldap/connections/{id}", a.requireAuth(a.requireAdmin(a.handleDeleteLDAPConn)))
	mux.HandleFunc("POST /api/admin/ldap/sync", a.requireAuth(a.requireAdmin(a.handleLDAPSync)))
	mux.HandleFunc("GET /api/admin/mail/templates", a.requireAuth(a.requirePlatformAdmin(a.handleGetMailTemplates)))
	mux.HandleFunc("PUT /api/admin/mail/templates", a.requireAuth(a.requirePlatformAdmin(a.handlePutMailTemplates)))
	mux.HandleFunc("POST /api/admin/users/{id}/password", a.requireAuth(a.requireAdmin(a.handleResetPassword)))
	mux.HandleFunc("POST /api/admin/users/{id}/totp/reset", a.requireAuth(a.requireAdmin(a.handleResetTOTP)))
	mux.HandleFunc("POST /api/admin/users/{id}/passkeys/reset", a.requireAuth(a.requireAdmin(a.handleResetPasskeys)))
	mux.HandleFunc("POST /api/admin/users/{id}/roles", a.requireAuth(a.requireAdmin(a.handleSetRoles)))
	mux.HandleFunc("GET /api/policy/client", a.requireAuth(a.handleClientPolicy))
}

func (a *API) handleClientPolicy(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	p := a.bundle().Policy
	tenant, err := a.App.Vault.GetTenant(r.Context(), sess.TenantID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "tenant policy unavailable")
		return
	}
	requirement, err := offlinepolicy.Combine(p.OfflineKeyRequirementValue(), tenant.OfflineKeyRequirement)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "invalid offline key policy")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"session_hours":               p.SessionHours,
		"unlock_idle_minutes":         p.UnlockIdleMinutes,
		"unlock_idle_seconds":         p.UnlockIdleMinutes * 60,
		"clipboard_clear_seconds":     p.ClipboardClearSecondsValue(),
		"offline_retention_days":      p.OfflineRetentionDaysValue(),
		"lock_on_minimize":            p.LockOnMinimizeEnabled(),
		"lock_on_screen_lock":         p.LockOnScreenLockEnabled(),
		"block_printing":              p.BlockPrintingEnabled(),
		"ssh_agent_minutes":           p.SSHAgentMinutesValue(),
		"read_only_shares_allowed":    p.ReadOnlySharesEnabled(),
		"trash_retention_days":        p.TrashRetentionDaysValue(),
		"secret_versions_kept":        p.SecretVersionsKeptValue(),
		"breach_check":                a.breachSource(),
		"min_client_version":          effectiveMinClientVersion(p, buildinfo.Version),
		"totp_required":               a.effectiveTOTPRequired(r.Context(), tenant),
		"escrow_shamir_k":             p.EscrowShamirK,
		"escrow_shamir_n":             p.EscrowShamirN,
		"offline_cache_allowed":       p.OfflineCacheEnabled(),
		"offline_key_requirement":     requirement,
		"cli_integration_enabled":     p.ShowCLIIntegration(),
		"desktop_integration_enabled": p.ShowDesktopIntegration(),
	})
}

func (a *API) handleListLDAPConns(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	b := a.bundle()
	out := []instcfg.LDAPConnection{}
	for _, c := range b.LDAPConnections {
		if c.TenantID == string(sess.TenantID) || hasRole(sess.Roles, "platform_admin") {
			out = append(out, instcfg.RedactLDAPConn(c))
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) handlePutLDAPConn(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var body instcfg.LDAPConnection
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.TenantID == "" {
		body.TenantID = string(sess.TenantID)
	}
	if !hasRole(sess.Roles, "platform_admin") && body.TenantID != string(sess.TenantID) {
		writeErr(w, http.StatusForbidden, "tenant mismatch")
		return
	}
	if !a.confirmRequest(w, r, sess, "Die LDAP-Verbindung wird geändert.") {
		return
	}
	if !a.editBundle(w, func(b *instcfg.Bundle) bool {
		if body.ID == "" {
			body.ID = newID("ldap")
		}
		var stored ldapauth.Config
		for _, existing := range b.LDAPConnections {
			if existing.ID == body.ID {
				if !hasRole(sess.Roles, "platform_admin") && existing.TenantID != string(sess.TenantID) {
					writeErr(w, http.StatusForbidden, "forbidden")
					return false
				}
				stored = existing.Config
				break
			}
		}
		if !keepBindPassword(w, &body.Config, stored) {
			return false
		}
		body.CACertPEM = ""
		if err := ldapauth.ValidateTLS(body.Config); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return false
		}
		found := false
		for i := range b.LDAPConnections {
			if b.LDAPConnections[i].ID == body.ID {
				b.LDAPConnections[i] = body
				found = true
				break
			}
		}
		if !found {
			b.LDAPConnections = append(b.LDAPConnections, body)
		}
		// The legacy field is the fallback for every tenant without its own
		// connection, so only a platform admin may change it along the way.
		if hasRole(sess.Roles, "platform_admin") && body.TenantID == string(sess.TenantID) {
			b.LDAP = body.Config
		}
		return true
	}) {
		return
	}
	if !a.appendAuditStrict(w, r, a.ldapAudit(r, sess, "admin.ldap.connection_save", body.ID, body.Config)) {
		return
	}
	writeJSON(w, http.StatusOK, instcfg.RedactLDAPConn(body))
}

func (a *API) handleDeleteLDAPConn(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	id := r.PathValue("id")
	if !a.confirmRequest(w, r, sess, "Die LDAP-Verbindung wird geändert.") {
		return
	}
	var removed ldapauth.Config
	if !a.editBundle(w, func(b *instcfg.Bundle) bool {
		next := b.LDAPConnections[:0]
		found := false
		for _, c := range b.LDAPConnections {
			if c.ID == id {
				found = true
				if !hasRole(sess.Roles, "platform_admin") && c.TenantID != string(sess.TenantID) {
					writeErr(w, http.StatusForbidden, "forbidden")
					return false
				}
				removed = c.Config
				continue
			}
			next = append(next, c)
		}
		if !found {
			writeErr(w, http.StatusNotFound, "not found")
			return false
		}
		b.LDAPConnections = next
		return true
	}) {
		return
	}
	if !a.appendAuditStrict(w, r, a.ldapAudit(r, sess, "admin.ldap.connection_delete", id, removed)) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (a *API) handleLDAPSync(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	cfg := a.ldapConfigFor(sess.TenantID)
	if !cfg.Enabled {
		writeErr(w, http.StatusBadRequest, "ldap disabled")
		return
	}
	users, err := a.App.Vault.ListUsers(r.Context(), sess.TenantID, store.UserQuery{Limit: 5000})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	disabled := 0
	checked := 0
	for _, u := range users {
		if u.AuthBackend != "ldap" || u.Status == "disabled" {
			continue
		}
		checked++
		ok, err := ldapauth.UserExists(cfg, u.Username)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "ldap sync error: "+err.Error())
			return
		}
		if ok {
			continue
		}
		gone, err := a.disableLDAPUser(r.Context(), sess.TenantID, u.ID)
		if errors.Is(err, errNothingToDo) || errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		disabled++
		if !a.appendAuditStrict(w, r, store.AuditEvent{
			TenantID: sess.TenantID, ActorID: string(sess.UserID),
			Action: "admin.ldap.sync_disable", ResourceType: "user", ResourceID: string(u.ID),
		}) {
			return
		}
		a.maybeMailDisabled(*gone, sess.TenantID)
	}
	now := time.Now().UTC()
	if !a.editBundle(w, func(b *instcfg.Bundle) bool { b.LastLDAPSyncAt = &now; return true }) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"checked": checked, "disabled": disabled, "note": "rotation of secrets remains client-side after revoke (Prinzip 7)",
	})
}

func (a *API) handleGetMailTemplates(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, a.bundle().MailTemplates)
}

func (a *API) handlePutMailTemplates(w http.ResponseWriter, r *http.Request) {
	var t instcfg.MailTemplates
	if err := readJSON(r, &t); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !a.editBundle(w, func(b *instcfg.Bundle) bool { b.MailTemplates = t; return true }) {
		return
	}
	sess, _ := a.sessionFrom(r)
	if !a.appendAuditStrict(w, r, a.mutationAudit(r, sess, "admin.mail.templates", "mail", "templates")) {
		return
	}
	writeJSON(w, http.StatusOK, t)
}

func (a *API) handleResetPassword(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var body struct {
		Password string `json:"password"`
		reauthProof
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, store.UserID(r.PathValue("id")))
	if err != nil {
		writeErr(w, http.StatusNotFound, "user not found")
		return
	}
	if u.AuthBackend != "local" && u.AuthBackend != "oidc" {
		writeErr(w, http.StatusBadRequest, "only local users")
		return
	}
	if !actorMayModifyUser(sess.Roles, *u) {
		writeErr(w, http.StatusForbidden, "cannot modify platform_admin")
		return
	}
	if err := a.checkNewPassword(body.Password, u.Username, u.DisplayName, u.Email); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !a.confirmAdmin(w, r, sess, body.reauthProof, "Das Login-Passwort eines Benutzers wird neu gesetzt.") {
		return
	}
	hash, err := password.Hash(body.Password, password.Default)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// An account created by single sign-on becomes a local one that stays linked.
	before := *u
	u.AuthBackend = "local"
	u.LocalPasswordHash = hash
	u.MustChangePassword = u.ID != sess.UserID
	if !a.saveUser(w, r, before, u) {
		return
	}
	a.Sessions.DeleteByUser(u.ID)
	a.loginGuard.clear(u)
	if sess.UserID == u.ID {
		fresh := a.Sessions.Create(sess.UserID, sess.TenantID, sess.Username, sess.Roles)
		a.setSessionCookie(w, r, fresh)
	}
	if !a.appendAuditStrict(w, r, a.userAudit(r, sess, "admin.user.password_reset", *u, nil)) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// handleResetTOTP removes the second factor of a user who lost the device. The
// admin confirms with their own code or password; a stolen session is not enough.
func (a *API) handleResetTOTP(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var body reauthProof
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, store.UserID(r.PathValue("id")))
	if err != nil {
		writeErr(w, http.StatusNotFound, "user not found")
		return
	}
	if u.ID == sess.UserID {
		writeErr(w, http.StatusBadRequest, "Die eigene 2FA bitte unter Konto ersetzen.")
		return
	}
	if !actorMayModifyUser(sess.Roles, *u) {
		writeErr(w, http.StatusForbidden, "cannot modify platform_admin")
		return
	}
	if !u.TotpEnabled {
		writeErr(w, http.StatusConflict, "2FA ist für diesen Benutzer nicht aktiv.")
		return
	}
	admin, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "user missing")
		return
	}
	if !a.confirmIdentity(w, r, admin, body.Code, body.Password, "2FA eines Benutzers zurücksetzen.") {
		return
	}
	before := *u
	u.TotpEnabled, u.TotpSecretEnc = false, nil
	if !a.saveUser(w, r, before, u) {
		return
	}
	a.forgetTOTP(u)
	a.Sessions.DeleteByUser(u.ID)
	if !a.appendAuditStrict(w, r, a.userAudit(r, sess, "admin.user.totp_reset", *u, nil)) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// sameRoles ignores order and repetition.
func sameRoles(a, b []string) bool {
	norm := func(in []string) []string {
		out := slices.Clone(in)
		slices.Sort(out)
		return slices.Compact(out)
	}
	return slices.Equal(norm(a), norm(b))
}

func (a *API) handleSetRoles(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var body struct {
		Roles []string `json:"roles"`
		reauthProof
	}
	if err := readJSON(r, &body); err != nil || len(body.Roles) == 0 {
		writeErr(w, http.StatusBadRequest, "roles required")
		return
	}
	for _, role := range body.Roles {
		switch role {
		case "member", "tenant_admin", "platform_admin", "auditor":
		default:
			writeErr(w, http.StatusBadRequest, "invalid role")
			return
		}
		if role == "platform_admin" && !hasRole(sess.Roles, "platform_admin") {
			writeErr(w, http.StatusForbidden, "cannot grant platform_admin")
			return
		}
	}
	u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, store.UserID(r.PathValue("id")))
	if err != nil {
		writeErr(w, http.StatusNotFound, "user not found")
		return
	}
	if !actorMayModifyUser(sess.Roles, *u) {
		writeErr(w, http.StatusForbidden, "cannot modify platform_admin")
		return
	}
	oldRoles := rolesFromJSON(u.RolesJSON)
	if !sameRoles(oldRoles, body.Roles) && !a.confirmAdmin(w, r, sess, body.reauthProof, "Die Rollen eines Benutzers werden geändert.") {
		return
	}
	before := *u
	raw, _ := json.Marshal(body.Roles)
	u.RolesJSON = string(raw)
	if !a.saveUser(w, r, before, u) {
		return
	}
	a.Sessions.DeleteByUser(u.ID)
	if sess.UserID == u.ID {
		fresh := a.Sessions.Create(sess.UserID, sess.TenantID, sess.Username, body.Roles)
		a.setSessionCookie(w, r, fresh)
	}
	if !a.appendAuditStrict(w, r, a.userAudit(r, sess, "admin.user.roles", *u, map[string]any{"old_roles": oldRoles, "roles": body.Roles})) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"roles": body.Roles})
}

func (a *API) maybeMailInvite(u store.UserRecord, tenant store.TenantID) {
	b := a.bundle()
	if !b.Mail.Enabled || u.Email == "" {
		return
	}
	ten, _ := a.App.Vault.GetTenant(context.Background(), tenant)
	slug := string(tenant)
	if ten != nil {
		slug = ten.Slug
	}
	_ = mailer.Send(b.Mail, b.CACertPEM, u.Email,
		mailer.Render(b.MailTemplates.InviteSubject, u.Username, slug),
		mailer.Render(b.MailTemplates.InviteBody, u.Username, slug),
	)
}

func (a *API) maybeMailDisabled(u store.UserRecord, tenant store.TenantID) {
	b := a.bundle()
	if !b.Mail.Enabled || u.Email == "" {
		return
	}
	ten, _ := a.App.Vault.GetTenant(context.Background(), tenant)
	slug := string(tenant)
	if ten != nil {
		slug = ten.Slug
	}
	_ = mailer.Send(b.Mail, b.CACertPEM, u.Email,
		mailer.Render(b.MailTemplates.DisabledSubject, u.Username, slug),
		mailer.Render(b.MailTemplates.DisabledBody, u.Username, slug),
	)
}

func (a *API) ldapConfigFor(tenant store.TenantID) ldapauth.Config {
	b := a.bundle()
	return b.WithTrust(b.LDAPForTenant(string(tenant)))
}

// --- login rate limit (in-memory; Prinzip: no secrets in logs) ---

type rateLimiter struct {
	mu   sync.Mutex
	hits map[string][]time.Time
}

func newRateLimiter() *rateLimiter {
	return &rateLimiter{hits: map[string][]time.Time{}}
}

func (rl *rateLimiter) allow(key string, max int, window time.Duration) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := time.Now()
	cut := now.Add(-window)
	arr := rl.hits[key]
	n := arr[:0]
	for _, t := range arr {
		if t.After(cut) {
			n = append(n, t)
		}
	}
	if len(n) >= max {
		rl.hits[key] = n
		return false
	}
	rl.hits[key] = append(n, now)
	// Bound map growth: drop keys with no recent hits when oversized.
	if len(rl.hits) > 10_000 {
		for k, times := range rl.hits {
			alive := false
			for _, t := range times {
				if t.After(cut) {
					alive = true
					break
				}
			}
			if !alive {
				delete(rl.hits, k)
			}
		}
	}
	return true
}
