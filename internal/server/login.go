package server

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/teamvault/teamvault/internal/auth/ldapauth"
	"github.com/teamvault/teamvault/internal/auth/password"
	"github.com/teamvault/teamvault/internal/auth/session"
	"github.com/teamvault/teamvault/internal/instcfg"
	"github.com/teamvault/teamvault/internal/store"
)

type loginReq struct {
	TenantSlug    string `json:"tenant_slug"`
	Username      string `json:"username"`
	Password      string `json:"password"`
	TOTPCode      string `json:"totp_code"`
	LoginToken    string `json:"login_token"`
	RememberLogin bool   `json:"remember_login"`
}

// handleAuthOptions tells what the login page has to show. Names of tenants stay
// private; only those that offer SSO appear, since their button needs a target.
func (a *API) handleAuthOptions(w http.ResponseWriter, r *http.Request) {
	if !a.App.Config.Initialized {
		writeErr(w, http.StatusConflict, "setup not completed")
		return
	}
	list, err := a.App.Vault.ListTenants(r.Context())
	if err != nil {
		writeInternal(w, err)
		return
	}
	type row struct {
		Slug  string `json:"slug"`
		Label string `json:"label"` // of the login button
	}
	b := a.bundle()
	sso, active := []row{}, 0
	hasLDAP := false
	for _, t := range list {
		if t.Status == "disabled" {
			continue
		}
		active++
		if b.LDAPForTenant(string(t.ID)).Enabled {
			hasLDAP = true
		}
		if label := ssoLabel(b.OIDCForTenant(string(t.ID))); label != "" {
			sso = append(sso, row{Slug: t.Slug, Label: label})
		}
	}
	slices.SortFunc(sso, func(x, y row) int { return cmp.Or(cmp.Compare(x.Label, y.Label), cmp.Compare(x.Slug, y.Slug)) })
	options := map[string]any{"several_tenants": active > 1, "sso": sso}
	// An existing name in another tenant can also prevent a first login
	// via shared LDAP. Offer explicit routing without disclosing any names.
	if active > 1 && hasLDAP {
		options["directory_hint"] = true
	}
	writeJSON(w, http.StatusOK, options)
}

// onlyTenant returns the slug of the only active tenant, or "" if there are more.
func (a *API) onlyTenant(ctx context.Context) (string, error) {
	list, err := a.App.Vault.ListTenants(ctx)
	if err != nil {
		return "", err
	}
	list = slices.DeleteFunc(list, func(t store.Tenant) bool { return t.Status == "disabled" })
	if len(list) != 1 {
		return "", nil
	}
	return list[0].Slug, nil
}

// candidateUser returns the account of a login that is otherwise complete.
func (a *API) candidateUser(r *http.Request, c pendingCandidate) (*store.UserRecord, error) {
	if c.UserID != "" {
		return a.App.Vault.GetUser(r.Context(), c.TenantID, c.UserID)
	}
	b := a.bundle()
	if b.HasOwnLDAP(string(c.TenantID)) || !b.LDAPShared(string(c.TenantID)) || !b.LDAP.Enabled {
		return nil, store.ErrNotFound // changed in the meantime
	}
	u, created, err := a.ldapFirstLogin(r.Context(), c.TenantID, b.WithTrust(b.LDAP), c.LDAPName, c.LDAPEntry)
	if created {
		a.auditAccount(r, c.TenantID, u, "auth.ldap_provision", nil)
	}
	return u, err
}

func (a *API) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !a.App.Config.Initialized {
		writeErr(w, http.StatusConflict, "setup not completed")
		return
	}
	ip := a.clientIP(r)
	if !a.loginRL.allow("login:"+ip, 20, time.Minute) {
		writeErr(w, http.StatusTooManyRequests, "too many login attempts")
		return
	}
	var req loginReq
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.LoginToken != "" && req.TenantSlug != "" {
		pending, ok := a.pendingLogins.consumeSelection(req.LoginToken, strings.TrimSpace(req.TenantSlug))
		if !ok {
			a.handleLoginTOTPStep(w, r, req.LoginToken, req.TOTPCode, ip)
			return
		}
		user, err := a.candidateUser(r, pending.Candidates[0])
		tenant, terr := a.App.Vault.GetTenant(r.Context(), pending.TenantID)
		if err != nil || terr != nil || user.Status == "disabled" || tenant.Status == "disabled" {
			writeErr(w, http.StatusUnauthorized, "invalid login")
			return
		}
		if !a.gateTOTPOrIssueToken(w, r, user, tenant, req.TOTPCode, pending.Remember, "") {
			return
		}
		a.writeLoginSuccess(w, r, user, tenant, pending.Remember, "")
		return
	}
	if req.LoginToken != "" {
		a.handleLoginTOTPStep(w, r, req.LoginToken, req.TOTPCode, ip)
		return
	}
	if strings.TrimSpace(req.TenantSlug) == "" {
		slug, err := a.onlyTenant(r.Context())
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "tenant lookup failed")
			return
		}
		req.TenantSlug = slug
	}
	userKey := strings.ToLower(strings.TrimSpace(req.TenantSlug)) + ":" + strings.ToLower(strings.TrimSpace(req.Username))
	if userKey != ":" && !a.loginRL.allow("login:user:"+userKey, 10, time.Minute) {
		writeErr(w, http.StatusTooManyRequests, "too many login attempts")
		return
	}
	if strings.TrimSpace(req.TenantSlug) == "" {
		a.handleTenantlessLogin(w, r, req)
		return
	}
	tenant, err := a.App.Vault.GetTenantBySlug(r.Context(), req.TenantSlug)
	if errors.Is(err, store.ErrNotFound) {
		a.failUnknownTenant(w, req, ip)
		return
	}
	if err != nil {
		writeInternal(w, err)
		return
	}
	// Only who knows the password learns that the tenant is disabled.
	disabled := tenant.Status == "disabled"
	key := guardKey(tenant.ID, req.Username)
	if wait := a.loginGuard.wait(key, ip); wait > 0 {
		writeLoginWait(w, wait)
		return
	}
	user, err := a.App.Vault.GetUserByUsername(r.Context(), tenant.ID, req.Username)
	ldapCfg := a.ldapConfigFor(tenant.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		writeInternal(w, err)
		return
	}
	if err != nil {
		// JIT LDAP provision on first successful bind
		reason := "unknown_user"
		var entry ldapauth.DirectoryUser
		if ldapCfg.Enabled && !disabled {
			var lerr error
			if entry, lerr = ldapauth.AuthenticateUser(ldapCfg, req.Username, req.Password); lerr != nil {
				reason = a.ldapFailure(ldapCfg, lerr)
			}
		}
		if entry.DN == "" {
			password.Burn(req.Password)
			a.loginGuard.failed(key, ip, nil)
			a.auditLoginFailed(r, tenant.ID, nil, reason)
			a.writeLoginFailed(w, ldapCfg, reason == "ldap_down")
			return
		}
		u, created, perr := a.ldapFirstLogin(r.Context(), tenant.ID, ldapCfg, req.Username, entry)
		if perr != nil {
			writeErr(w, http.StatusInternalServerError, "provision failed")
			return
		}
		user = u
		if created {
			a.auditAccount(r, tenant.ID, u, "auth.ldap_provision", nil)
		}
	} else if reason := a.checkPassword(tenant.ID, user, req.Password); reason != "" {
		a.loginGuard.failed(key, ip, user)
		a.auditLoginFailed(r, tenant.ID, user, reason)
		a.writeLoginFailed(w, ldapCfg, reason == "ldap_down")
		return
	}
	if disabled {
		a.auditLoginFailed(r, tenant.ID, user, "tenant_disabled")
		writeErr(w, http.StatusForbidden, "tenant disabled")
		return
	}
	if user.Status == "disabled" {
		a.auditLoginFailed(r, tenant.ID, user, "disabled")
		writeErr(w, http.StatusForbidden, "account disabled")
		return
	}
	if !a.gateTOTPOrIssueToken(w, r, user, tenant, req.TOTPCode, req.RememberLogin, "") {
		return
	}
	a.writeLoginSuccess(w, r, user, tenant, req.RememberLogin, "")
}

// failUnknownTenant answers like a wrong password in a tenant that exists, with
// the same work and the same waiting times.
func (a *API) failUnknownTenant(w http.ResponseWriter, req loginReq, ip string) {
	key := guardKey(store.TenantID("?"+strings.ToLower(strings.TrimSpace(req.TenantSlug))), req.Username)
	if wait := a.loginGuard.wait(key, ip); wait > 0 {
		writeLoginWait(w, wait)
		return
	}
	password.Burn(req.Password)
	a.loginGuard.failed(key, ip, nil)
	// Without the name: people sometimes type a password into the wrong field.
	if a.loginRL.allow("tenantlog:"+ip, 1, time.Minute) {
		log.Printf("login: unknown tenant, from %s", ip)
	}
	writeErr(w, http.StatusUnauthorized, "invalid credentials")
}

// handleTenantlessLogin finds the tenant by name and password, and asks only if
// several fit. The password must not reach a server that some tenant's admin
// chose, unless the name has an account in that tenant only. Everybody else
// with a directory of their own has to name the tenant.
func (a *API) handleTenantlessLogin(w http.ResponseWriter, r *http.Request, req loginReq) {
	tenants, err := a.App.Vault.ListTenants(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "tenant lookup failed")
		return
	}
	type account struct {
		tenant store.Tenant
		user   *store.UserRecord
		key    string
	}
	b := a.bundle()
	var matches []pendingCandidate
	var own []account // in a directory of the tenant's own
	var fresh []store.Tenant
	var failed []*store.UserRecord
	var reasons []string
	ip := a.clientIP(r)
	// Failures count in every tenant, whether or not the name exists there. The
	// waiting time would otherwise show which names exist.
	var wait time.Duration
	var unknown []string
	checked := false
	var central ldapauth.Config // enabled if a tenant uses the instance-wide directory
	down := false
	check := func(x account) {
		checked = true
		if reason := a.checkPassword(x.tenant.ID, x.user, req.Password); reason != "" {
			a.loginGuard.failed(x.key, ip, x.user)
			failed = append(failed, x.user)
			reasons = append(reasons, reason)
			// Only the instance-wide directory may show in the answer: a tenant's
			// own one would tell that the name has an account there.
			down = down || reason == "ldap_down" && !b.HasOwnLDAP(string(x.tenant.ID))
			return
		}
		if x.user.Status == "disabled" {
			failed = append(failed, x.user)
			reasons = append(reasons, "disabled")
			return
		}
		matches = append(matches, pendingCandidate{UserID: x.user.ID, TenantID: x.tenant.ID, Slug: x.tenant.Slug, Name: x.tenant.Name})
	}
	for _, tenant := range tenants {
		if tenant.Status == "disabled" {
			continue
		}
		user, uerr := a.App.Vault.GetUserByUsername(r.Context(), tenant.ID, req.Username)
		x := account{tenant, user, guardKey(tenant.ID, req.Username)}
		ownLDAP := b.HasOwnLDAP(string(tenant.ID))
		if !ownLDAP && b.LDAPShared(string(tenant.ID)) {
			central = b.WithTrust(b.LDAP)
		}
		if left := a.loginGuard.wait(x.key, ip); left > 0 {
			wait = max(wait, left)
			continue
		}
		if uerr != nil {
			if !errors.Is(uerr, store.ErrNotFound) {
				writeInternal(w, uerr)
				return
			}
			unknown = append(unknown, x.key)
			if !ownLDAP && b.LDAPShared(string(tenant.ID)) {
				fresh = append(fresh, tenant)
			}
			continue
		}
		if user.AuthBackend == "ldap" && ownLDAP {
			own = append(own, x)
			continue
		}
		check(x)
	}
	var firstFailure string
	if !checked && wait == 0 {
		// First login of somebody from the instance-wide directory.
		if len(fresh) > 0 && b.LDAP.Enabled {
			if entry, err := ldapauth.AuthenticateUser(central, req.Username, req.Password); err != nil {
				firstFailure = a.ldapFailure(central, err)
				down = firstFailure == "ldap_down"
			} else {
				for _, t := range fresh {
					matches = append(matches, pendingCandidate{LDAPName: req.Username, LDAPEntry: entry, TenantID: t.ID, Slug: t.Slug, Name: t.Name})
				}
			}
		}
		if len(matches) == 0 && len(own) == 1 {
			check(own[0])
			own = nil
		}
	}
	if len(matches) == 0 {
		// Never distribute an unassigned login attempt across tenants.
		if firstFailure != "" && len(fresh) == 1 && !checked && len(own) == 0 {
			a.auditLoginFailed(r, fresh[0].ID, nil, firstFailure)
		}
		for i, u := range failed {
			a.auditLoginFailed(r, u.TenantID, u, reasons[i])
		}
		for _, x := range own {
			unknown = append(unknown, x.key)
		}
		for _, key := range unknown {
			a.loginGuard.failed(key, ip, nil)
		}
		if !checked && len(unknown) > 0 {
			password.Burn(req.Password)
		}
		if wait > 0 {
			writeLoginWait(w, wait)
			return
		}
		a.writeLoginFailed(w, central, down)
		return
	}
	if len(matches) > 1 {
		token := a.pendingLogins.issueSelection(matches, req.RememberLogin)
		type tenantChoice struct {
			Slug string `json:"slug"`
			Name string `json:"name"`
		}
		choices := make([]tenantChoice, 0, len(matches))
		for _, c := range matches {
			choices = append(choices, tenantChoice{Slug: c.Slug, Name: c.Name})
		}
		sort.Slice(choices, func(i, j int) bool { return choices[i].Name < choices[j].Name })
		writeJSON(w, http.StatusOK, map[string]any{"needs_tenant": true, "login_token": token, "tenants": choices})
		return
	}
	tenant, terr := a.App.Vault.GetTenant(r.Context(), matches[0].TenantID)
	user, uerr := a.candidateUser(r, matches[0])
	if terr != nil || uerr != nil || user.Status == "disabled" {
		writeErr(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if !a.gateTOTPOrIssueToken(w, r, user, tenant, req.TOTPCode, req.RememberLogin, "") {
		return
	}
	a.writeLoginSuccess(w, r, user, tenant, req.RememberLogin, "")
}

// checkPassword returns "" for the right password, otherwise the reason for the
// audit log.
func (a *API) checkPassword(tenant store.TenantID, user *store.UserRecord, pass string) string {
	switch user.AuthBackend {
	case "local":
		if ok, err := password.Verify(pass, user.LocalPasswordHash); err != nil || !ok {
			return "password"
		}
		return ""
	case "ldap":
		cfg := a.ldapConfigFor(tenant)
		if !cfg.Enabled {
			password.Burn(pass)
			return "ldap_off"
		}
		// Bind with the stored name: the account was found ignoring case, but a
		// DN typed in another case may belong to somebody else.
		if _, err := ldapauth.Authenticate(cfg, user.Username, pass); err != nil {
			password.Burn(pass)
			return a.ldapFailure(cfg, err)
		}
		return ""
	default:
		password.Burn(pass)
		return "no_password"
	}
}

// ldapFailure names the reason for the audit log. Problems of the directory
// itself also go to the server log, at most once a minute.
func (a *API) ldapFailure(cfg ldapauth.Config, err error) string {
	reason := "password"
	switch {
	case errors.Is(err, ldapauth.ErrUserNotFound):
		return "ldap_not_found"
	case errors.Is(err, ldapauth.ErrBindRejected):
		return "ldap_bind_rejected"
	case errors.Is(err, ldapauth.ErrUnavailable):
		reason = "ldap_down"
	case errors.Is(err, ldapauth.ErrMisconfigured):
		reason = "ldap_error"
	default:
		return reason
	}
	if a.loginRL.allow("ldaplog:"+reason+":"+cfg.Host, 1, time.Minute) {
		log.Printf("WARN: ldap %s: %v", cfg.Host, err)
	}
	return reason
}

const ldapDownText = "Der Verzeichnisdienst (LDAP) ist nicht erreichbar. Anmeldungen darüber sind gerade nicht möglich. Bitte später erneut versuchen oder die IT informieren."

// writeLoginFailed answers every failed login alike. While the directory is
// down, wrong passwords of local accounts get the same answer as everybody
// else: it would otherwise show which names are local accounts.
func (a *API) writeLoginFailed(w http.ResponseWriter, cfg ldapauth.Config, down bool) {
	if !down && cfg.Enabled {
		if err := ldapauth.TestServiceBind(cfg); err != nil {
			a.ldapFailure(cfg, fmt.Errorf("%w: %w", ldapauth.ErrUnavailable, err))
			down = true
		}
	}
	if down {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": ldapDownText, "code": "ldap_down"})
		return
	}
	writeErr(w, http.StatusUnauthorized, "invalid credentials")
}

func normalizeTOTPCode(s string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func (a *API) writeLoginSuccess(w http.ResponseWriter, r *http.Request, user *store.UserRecord, tenant *store.Tenant, remember bool, method string) {
	sess := a.startSession(w, r, user, tenant, remember, method)
	a.auditLogin(r, user, method)
	writeJSON(w, http.StatusOK, a.loginResponse(r, sess, user, tenant))
}

func (a *API) loginResponse(r *http.Request, sess session.Session, user *store.UserRecord, tenant *store.Tenant) map[string]any {
	out := map[string]any{
		"username": user.Username, "tenant_id": tenant.ID, "tenant_name": tenant.Name, "tenant_slug": tenant.Slug,
		"roles": sess.Roles, "status": user.Status,
		"needs_vault_onboard": user.OnboardedAt == nil, "totp_enabled": user.TotpEnabled,
		"recovery_mode":      tenant.RecoveryMode,
		"preferences":        userPreferences(user),
		"remembered_login":   sess.Remembered,
		"session_expires_at": sess.ExpiresAt,
	}
	a.addPendingSteps(r.Context(), out, sess, user)
	return out
}

// startSession signs the user in on this browser. method is empty for passwords.
func (a *API) startSession(w http.ResponseWriter, r *http.Request, user *store.UserRecord, tenant *store.Tenant, remember bool, method string) session.Session {
	next := session.Session{
		UserID: user.ID, TenantID: tenant.ID, Username: user.Username, Roles: rolesFromJSON(user.RolesJSON), Remembered: remember,
	}
	next.FailedLogins, next.LastFailedAt = a.loginGuard.succeeded(guardKey(tenant.ID, user.Username), a.clientIP(r), user)
	if method == "" {
		next.NeedsPasswordChange = user.MustChangePassword
		next.NeedsPasskeySetup = a.passkeyRequired(user)
	}
	// Concurrent sessions allowed: a login no longer revokes existing sessions on other
	// clients/devices. Explicit revocation still happens on password/role change or disable.
	sess := a.Sessions.Start(next, rememberLoginTTL(remember))
	a.setSessionCookie(w, r, sess)
	return sess
}

func (a *API) auditLogin(r *http.Request, user *store.UserRecord, method string) {
	var extra map[string]any
	if method != "" {
		extra = map[string]any{"method": method}
	}
	a.auditAccount(r, user.TenantID, user, "auth.login", extra)
}

func rememberLoginTTL(remember bool) time.Duration {
	if remember {
		return session.MaxRememberedTTL
	}
	return 0
}

func (a *API) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("tv_session"); err == nil {
		a.Sessions.Delete(c.Value)
	}
	a.clearSessionCookie(w, r)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (a *API) ldapConfig() ldapauth.Config {
	b := a.bundle()
	return b.WithTrust(b.LDAP)
}

func (a *API) sessionFrom(r *http.Request) (session.Session, bool) {
	if c, err := r.Cookie("tv_session"); err == nil {
		if sess, ok := a.Sessions.Get(c.Value); ok {
			if a.cookieSessionValid(r, sess) {
				return sess, true
			}
			a.Sessions.Delete(sess.ID)
		}
	}
	// Machine auth: Bearer tvk_… (hashed in sealed config).
	auth := r.Header.Get("Authorization")
	if strings.HasPrefix(auth, "Bearer ") {
		token := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
		if sess, ok := a.sessionFromAPIKey(r, token); ok {
			return sess, true
		}
	}
	return session.Session{}, false
}

func (a *API) cookieSessionValid(r *http.Request, sess session.Session) bool {
	ten, err := a.App.Vault.GetTenant(r.Context(), sess.TenantID)
	if err != nil || ten.Status == "disabled" {
		return false
	}
	u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	if err != nil || u.Status == "disabled" {
		return false
	}
	return true
}

func (a *API) sessionFromAPIKey(r *http.Request, token string) (session.Session, bool) {
	if !strings.HasPrefix(token, "tvk_") {
		return session.Session{}, false
	}
	want := instcfg.HashAPIKey(token)
	b := a.bundle()
	var rec *instcfg.APIKeyRecord
	for i := range b.APIKeys {
		k := &b.APIKeys[i]
		if k.Revoked || k.HashHex != want {
			continue
		}
		if k.ExpiresAt != nil && time.Now().UTC().After(*k.ExpiresAt) {
			continue
		}
		rec = k
		break
	}
	if rec == nil || rec.UserID == "" || rec.TenantID == "" {
		return session.Session{}, false
	}
	u, err := a.App.Vault.GetUser(r.Context(), store.TenantID(rec.TenantID), store.UserID(rec.UserID))
	if err != nil || u.Status == "disabled" {
		return session.Session{}, false
	}
	ten, terr := a.App.Vault.GetTenant(r.Context(), u.TenantID)
	if terr != nil || ten.Status == "disabled" {
		return session.Session{}, false
	}
	var roles []string
	_ = json.Unmarshal([]byte(u.RolesJSON), &roles)
	return session.Session{
		ID: "apk:" + rec.ID, UserID: u.ID, TenantID: u.TenantID, Username: u.Username, Roles: roles,
		Scopes:    append([]string{}, rec.Scopes...),
		ExpiresAt: time.Now().UTC().Add(24 * time.Hour),
	}, true
}
