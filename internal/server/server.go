package server

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"image/png"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/teamvault/teamvault/internal/auth/ldapauth"
	"github.com/teamvault/teamvault/internal/auth/passkey"
	"github.com/teamvault/teamvault/internal/auth/password"
	"github.com/teamvault/teamvault/internal/auth/session"
	"github.com/teamvault/teamvault/internal/auth/totp"
	"github.com/teamvault/teamvault/internal/bootstrap"
	"github.com/teamvault/teamvault/internal/breach"
	"github.com/teamvault/teamvault/internal/buildinfo"
	"github.com/teamvault/teamvault/internal/cryptocore"
	"github.com/teamvault/teamvault/internal/instcfg"
	"github.com/teamvault/teamvault/internal/setup"
	"github.com/teamvault/teamvault/internal/store"
	"github.com/teamvault/teamvault/web"
)

type API struct {
	App            *bootstrap.Result
	Sessions       *session.Store
	Passkeys       *passkey.Manager
	loginRL        *rateLimiter
	pendingLogins  *pendingLoginStore
	configMu       sync.RWMutex
	vaultGate      sync.RWMutex // held for reading while App.Vault is in use, see lockVault
	escrowReplace  map[store.TenantID]escrowReplacePending
	totpMu         sync.Mutex
	totpCounters   map[store.UserID]int64
	totpSetups     map[string]totpSetup // tenant/user -> not yet confirmed secret
	ldapCreateMu   sync.Mutex
	sso            *ssoStore
	ssoLinkMu      sync.Mutex // makes "is it free, then link or create" one step
	leaks          *breach.List
	secretEditMu   sync.Mutex // makes "compare revision, then write" one step
	tenantStatusMu sync.Mutex // "own tenant is active, then change another" is one step
	recoveryMu     sync.Mutex // one change to a recovery request at a time

	backupMu     sync.Mutex // one automatic backup at a time
	backupErr    string     // reason if the last automatic backup failed
	backupFailed time.Time

	seenMu     sync.Mutex
	seenDay    string
	seen       map[string]bool // see firstToday
	loginGuard *loginGuard
}

func New(app *bootstrap.Result) *API {
	hours := 8
	idle := instcfg.Policy{}.SessionIdle()
	if app != nil && app.Config != nil {
		b := instcfg.Load(app.Config)
		if b.Policy.SessionHours > 0 {
			hours = b.Policy.SessionHours
		}
		idle = b.Policy.SessionIdle()
	}
	ttl := time.Duration(hours) * time.Hour
	sessPath := filepath.Join(app.DataDir, "sessions.json")
	api := &API{
		App: app, Sessions: session.NewPersistent(sessPath, ttl),
		Passkeys: passkey.NewManager(), loginRL: newRateLimiter(),
		pendingLogins: newPendingLoginStore(),
		sso:           newSSOStore(),
		escrowReplace: map[store.TenantID]escrowReplacePending{},
		totpCounters:  map[store.UserID]int64{},
		totpSetups:    map[string]totpSetup{},
		leaks:         breach.Open(os.Getenv("TEAMVAULT_BREACH_LIST"), app.DataDir),
		loginGuard:    newLoginGuard(filepath.Join(app.DataDir, "login-failures.json")),
	}
	api.loadTOTPCounters(filepath.Join(app.DataDir, "totp-counters.json"))
	api.Sessions.SetIdle(idle)
	api.fixLDAPTenants()
	api.bindTOTPSecrets(false)
	go api.ldapSyncLoop()
	go api.maintenanceLoop()
	if os.Getenv("TEAMVAULT_AUDIT_STDOUT") == "1" {
		go api.auditStreamLoop(os.Stdout)
	}
	return api
}

func (a *API) loadTOTPCounters(path string) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var counters map[store.UserID]int64
	if json.Unmarshal(raw, &counters) == nil {
		a.totpCounters = counters
	}
}

func (a *API) saveTOTPCounters() error {
	raw, err := json.Marshal(a.totpCounters)
	if err != nil {
		return err
	}
	path := filepath.Join(a.App.DataDir, "totp-counters.json")
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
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
	tenants, err := a.App.Vault.ListTenants(context.Background())
	if err != nil {
		return
	}
	for _, t := range tenants {
		cfg := a.ldapConfigFor(t.ID)
		if !cfg.Enabled {
			continue
		}
		users, err := a.App.Vault.ListUsers(context.Background(), t.ID, store.UserQuery{Limit: 5000})
		if err != nil {
			continue
		}
		for _, u := range users {
			if u.AuthBackend != "ldap" || u.Status == "disabled" {
				continue
			}
			ok, err := ldapauth.UserExists(cfg, u.Username)
			if err != nil || ok {
				continue
			}
			gone, err := a.disableLDAPUser(context.Background(), t.ID, u.ID)
			if err != nil {
				if !errors.Is(err, errNothingToDo) {
					log.Printf("ldap sync: disable user %s: %v", u.ID, err)
				}
				continue
			}
			meta, _ := json.Marshal(map[string]string{"actor_username": "LDAP-Sync", "target_username": u.Username})
			_ = a.App.Vault.AppendAudit(context.Background(), store.AuditEvent{
				ID: newID("aud"), TenantID: t.ID, ActorID: "system", Action: "admin.ldap.sync_disable",
				ResourceType: "user", ResourceID: string(u.ID), Metadata: meta, CreatedAt: time.Now().UTC(),
			})
			a.maybeMailDisabled(*gone, t.ID)
		}
	}
	now := time.Now().UTC()
	if _, err := a.changeBundle(func(b *instcfg.Bundle) bool { b.LastLDAPSyncAt = &now; return true }); err != nil {
		log.Printf("ldap sync: save time: %v", err)
	}
}

func (a *API) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", a.handleHealth)
	mux.HandleFunc("GET /api/version", a.handleVersion)
	mux.HandleFunc("GET /openapi.yaml", a.handleOpenAPI)
	mux.HandleFunc("GET /api/openapi.yaml", a.handleOpenAPI)
	mux.HandleFunc("GET /api/setup/status", a.handleSetupStatus)
	mux.HandleFunc("POST /api/setup/commit", a.handleSetupCommit)
	a.registerPublicAccess(mux)
	mux.HandleFunc("GET /api/auth/options", a.handleAuthOptions)
	mux.HandleFunc("POST /api/auth/login", a.handleLogin)
	mux.HandleFunc("POST /api/auth/logout", a.handleLogout)
	mux.HandleFunc("GET /api/me", a.handleMe)
	mux.HandleFunc("PUT /api/me/profile", a.requireAuth(a.handleUpdateProfile))
	mux.HandleFunc("PUT /api/me/preferences", a.requireAuth(a.handleUpdatePreferences))
	mux.HandleFunc("GET /api/vault/status", a.requireAuth(a.handleVaultStatus))
	mux.HandleFunc("GET /api/vault/crypto-params", a.requireAuth(a.handleCryptoParams))
	mux.HandleFunc("POST /api/vault/onboard", a.requireAuth(a.handleVaultOnboard))
	mux.HandleFunc("GET /api/vault/keys", a.requireAuth(a.handleVaultKeys))
	mux.HandleFunc("POST /api/vault/kdf-params", a.requireAuth(a.requireOnboarded(a.handlePersistKDFParams)))
	mux.HandleFunc("POST /api/vault/change-master", a.requireAuth(a.requireOnboarded(a.handleChangeMaster)))
	mux.HandleFunc("GET /api/vault/key-envelopes", a.requireAuth(a.requireOnboarded(a.handleListOwnEnvelopes)))
	mux.HandleFunc("POST /api/vault/renew-keys", a.requireAuth(a.requireOnboarded(a.handleRenewKeys)))
	mux.HandleFunc("GET /api/breach/range/{prefix}", a.requireAuth(a.requireOnboarded(a.handleBreachRange)))
	mux.HandleFunc("POST /api/me/password", a.requireAuth(a.handleChangeLoginPassword))
	mux.HandleFunc("POST /api/totp/setup", a.requireAuth(a.handleTOTPSetup))
	mux.HandleFunc("POST /api/totp/enable", a.requireAuth(a.handleTOTPEnable))
	mux.HandleFunc("POST /api/admin/tenant/recovery", a.requireAuth(a.handleAdminRecovery))
	a.registerRecovery(mux)
	a.registerEscrow(mux)
	a.registerPhase5(mux)
	a.registerPhase6(mux)
	a.registerMVPGaps(mux)
	a.registerPhase7(mux)
	a.registerPhase12(mux)
	a.registerOIDC(mux)
	dl := filepath.Join(a.App.DataDir, "downloads")
	_ = os.MkdirAll(dl, 0o755)
	a.seedClientDownloads()
	mux.HandleFunc("GET /api/client-downloads", a.handleClientDownloads)
	mux.HandleFunc("GET /downloads/{path...}", a.handleDownloads)
	webUI := web.HandlerFor(a.resolveBasePath)
	mux.Handle("GET /{$}", webUI)
	mux.Handle("GET /setup", webUI)
	mux.Handle("GET /login", webUI)
	mux.Handle("GET /onboard", webUI)
	mux.Handle("GET /onboard-2fa", webUI)
	mux.Handle("GET /onboard-password", webUI)
	mux.Handle("GET /onboard-passkey", webUI)
	mux.Handle("GET /app", webUI)
	mux.Handle("GET /help", webUI)
	mux.Handle("GET /help/cli", webUI)
	mux.Handle("GET /help/desktop", webUI)
	mux.Handle("GET /help/vault", webUI)
	mux.Handle("GET /help/account", webUI)
	mux.Handle("GET /help/", webUI)
	mux.Handle("GET /vendor/", webUI)
	mux.Handle("GET /styles.css", webUI)
	mux.Handle("GET /app.js", webUI)
	mux.Handle("GET /js/", webUI)
	mux.Handle("GET /import-parse.js", webUI)
	mux.Handle("GET /vault-io.js", webUI)
	mux.Handle("GET /secret-check.js", webUI)
	mux.Handle("GET /cryptocore.js", webUI)
	mux.Handle("GET /offline-store.js", webUI)
	mux.Handle("GET /offline-hardware.js", webUI)
	mux.Handle("GET /qrcode.js", webUI)
	mux.Handle("GET /sw.js", webUI)
	mux.Handle("GET /sw-register.js", webUI)
	mux.Handle("GET /manifest.webmanifest", webUI)
	mux.Handle("GET /icons/", webUI)
	mux.Handle("GET /index.html", webUI)
	return web.DynamicStripBasePath(a.resolveBasePath, a.withSecurity(mux))
}

func (a *API) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, ok := a.sessionFrom(r)
		if !ok {
			writeErr(w, http.StatusUnauthorized, "not authenticated")
			return
		}
		if !apiKeyScopesOK(sess, r) {
			writeErr(w, http.StatusForbidden, "api key scope denied")
			return
		}
		if isAPIKeySession(sess) {
			a.auditUnversionedAPIKey(r, sess)
		}
		u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "user missing")
			return
		}
		if step := a.pendingAccountStep(r.Context(), sess, u); step != "" && !allowedDuringStep(step, r.URL.Path) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": accountStepErrors[step], "code": step + "_required"})
			return
		}
		next(w, r)
	}
}

func isAPIKeySession(sess session.Session) bool {
	return strings.HasPrefix(sess.ID, "apk:")
}

func hasAPIKeyScope(scopes []string, want string) bool {
	for _, s := range scopes {
		if s == want {
			return true
		}
	}
	return false
}

// isReadOnlyAPIKey is true when scopes are non-empty and only contain "read".
func isReadOnlyAPIKey(scopes []string) bool {
	if len(scopes) == 0 {
		return false
	}
	for _, s := range scopes {
		if s != "read" {
			return false
		}
	}
	return true
}

func apiKeyReadAllowed(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	p := r.URL.Path
	switch {
	case p == "/api/me", p == "/api/vault/status", p == "/api/vault/crypto-params", p == "/api/vault/keys",
		p == "/api/secrets", p == "/api/users/public-keys", p == "/api/crypto/presets", p == "/api/groups",
		p == "/api/policy/client":
		return true
	case strings.HasPrefix(p, "/api/secrets/") && !strings.Contains(p[len("/api/secrets/"):], "/"):
		return true // GET /api/secrets/{id}
	case strings.HasPrefix(p, "/api/secrets/") && strings.HasSuffix(p, "/access"):
		return true
	case p == "/api/secrets/group-share-gaps":
		return true
	case strings.HasPrefix(p, "/api/secrets/") && strings.HasSuffix(p, "/group-member-keys"):
		return true
	default:
		return false
	}
}

// apiKeyScopesOK enforces API-key scopes. Cookie sessions (non-apk) are unrestricted by scopes.
// Model: read = GET allowlist; vault = vault/secret mutations (+ read GETs); admin = /api/admin/* (+ vault).
func apiKeyScopesOK(sess session.Session, r *http.Request) bool {
	if !isAPIKeySession(sess) {
		return true
	}
	scopes := sess.Scopes
	if len(scopes) == 0 {
		// Legacy keys without scopes: read-only GET allowlist (re-issue key with explicit scopes).
		return apiKeyReadAllowed(r)
	}
	p := r.URL.Path
	if isAccountAuthAPIPath(p) {
		return false
	}
	if isReadOnlyAPIKey(scopes) {
		return apiKeyReadAllowed(r)
	}
	if strings.HasPrefix(p, "/api/admin/") {
		return hasAPIKeyScope(scopes, "admin")
	}
	mutating := r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions
	if mutating {
		if !apiKeyVaultMutationAllowed(p) {
			return false
		}
		return hasAPIKeyScope(scopes, "vault") || hasAPIKeyScope(scopes, "admin")
	}
	// Non-admin GETs: read, vault, or admin
	return hasAPIKeyScope(scopes, "read") || hasAPIKeyScope(scopes, "vault") || hasAPIKeyScope(scopes, "admin")
}

func isAccountAuthAPIPath(p string) bool {
	return p == "/api/me/password" ||
		strings.HasPrefix(p, "/api/totp/") ||
		strings.HasPrefix(p, "/api/webauthn/") ||
		strings.HasPrefix(p, "/api/oidc/")
}

func apiKeyVaultMutationAllowed(p string) bool {
	if strings.HasPrefix(p, "/api/secrets") {
		return true
	}
	switch p {
	case "/api/vault/onboard", "/api/vault/change-master", "/api/vault/kdf-params":
		return true
	default:
		return false
	}
}

func normalizeAPIKeyScopes(in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, errors.New("scopes required: read, vault, and/or admin")
	}
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(strings.ToLower(s))
		switch s {
		case "read", "vault", "admin":
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		default:
			return nil, errors.New("invalid scope: " + s + " (allowed: read, vault, admin)")
		}
	}
	return out, nil
}

func (a *API) handleHealth(w http.ResponseWriter, r *http.Request) {
	h, err := a.App.Vault.Health(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": err == nil && h.OK, "initialized": a.App.Config.Initialized, "storage": a.App.Config.Storage.Backend,
	})
}

func (a *API) handleVersion(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"product":   buildinfo.Product,
		"version":   buildinfo.Version,
		"commit":    buildinfo.Commit,
		"developer": buildinfo.Developer,
		// Lets outdated clients show the update before a login attempt.
		"min_client_version": a.minClientVersion(),
	})
}

func (a *API) handleSetupStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"initialized":          a.App.Config.Initialized,
		"storage":              map[string]string{"backend": a.App.Config.Storage.Backend},
		"setup_token_required": !a.App.Config.Initialized,
		"setup_token_header":   bootstrap.SetupTokenHeader,
	})
}

func (a *API) handleSetupCommit(w http.ResponseWriter, r *http.Request) {
	if a.App.Config.Initialized {
		writeErr(w, http.StatusConflict, "already initialized")
		return
	}
	var req setup.CommitRequest
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	token := strings.TrimSpace(r.Header.Get(bootstrap.SetupTokenHeader))
	if token == "" {
		token = strings.TrimSpace(req.SetupToken)
	}
	if !bootstrap.SetupTokenValid(a.App.DataDir, token) {
		writeErr(w, http.StatusUnauthorized, "invalid setup token")
		return
	}
	res, err := setup.Commit(r.Context(), a.App, req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	bootstrap.ClearSetupToken(a.App.DataDir)
	writeJSON(w, http.StatusOK, res)
}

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
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	type row struct {
		Slug  string `json:"slug"`
		Label string `json:"label"` // of the login button
	}
	b := a.bundle()
	sso, active := []row{}, 0
	for _, t := range list {
		if t.Status == "disabled" {
			continue
		}
		active++
		if label := ssoLabel(b.OIDCForTenant(string(t.ID))); label != "" {
			sso = append(sso, row{Slug: t.Slug, Label: label})
		}
	}
	slices.SortFunc(sso, func(x, y row) int { return cmp.Or(cmp.Compare(x.Label, y.Label), cmp.Compare(x.Slug, y.Slug)) })
	writeJSON(w, http.StatusOK, map[string]any{"several_tenants": active > 1, "sso": sso})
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
	u, created, err := a.ldapFirstLogin(r.Context(), c.TenantID, b.WithTrust(b.LDAP), c.LDAPName, c.LDAPDN)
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
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if tenant.Status == "disabled" {
		writeErr(w, http.StatusForbidden, "tenant disabled")
		return
	}
	key := guardKey(tenant.ID, req.Username)
	if wait := a.loginGuard.wait(key, ip); wait > 0 {
		writeLoginWait(w, wait)
		return
	}
	user, err := a.App.Vault.GetUserByUsername(r.Context(), tenant.ID, req.Username)
	ldapCfg := a.ldapConfigFor(tenant.ID)
	if err != nil {
		// JIT LDAP provision on first successful bind
		reason, dn := "unknown_user", ""
		if ldapCfg.Enabled {
			var lerr error
			if dn, lerr = ldapauth.Authenticate(ldapCfg, req.Username, req.Password); lerr != nil {
				if why := a.ldapFailure(ldapCfg, lerr); why != "password" {
					reason = why
				}
			}
		}
		if dn == "" {
			password.Burn(req.Password)
			a.loginGuard.failed(key, ip, nil)
			a.auditLoginFailed(r, tenant.ID, nil, reason)
			a.writeLoginFailed(w, ldapCfg, reason == "ldap_down")
			return
		}
		u, created, perr := a.ldapFirstLogin(r.Context(), tenant.ID, ldapCfg, req.Username, dn)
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
	if !checked && wait == 0 {
		// First login of somebody from the instance-wide directory.
		if len(fresh) > 0 && b.LDAP.Enabled {
			if dn, err := ldapauth.Authenticate(central, req.Username, req.Password); err != nil {
				down = a.ldapFailure(central, err) == "ldap_down"
			} else {
				for _, t := range fresh {
					matches = append(matches, pendingCandidate{LDAPName: req.Username, LDAPDN: dn, TenantID: t.ID, Slug: t.Slug, Name: t.Name})
				}
			}
		}
		if len(matches) == 0 && len(own) == 1 {
			check(own[0])
			own = nil
		}
	}
	if len(matches) == 0 {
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

func (a *API) gateTOTPOrIssueToken(w http.ResponseWriter, r *http.Request, user *store.UserRecord, tenant *store.Tenant, totpCode string, remember bool, method string) bool {
	if method == "" && a.refusePasswordLogin(w, r, user) {
		return false
	}
	if !user.TotpEnabled {
		return true
	}

	code := normalizeTOTPCode(totpCode)
	if code == "" {
		token := a.pendingLogins.issue(user.ID, tenant.ID, remember, method)
		writeJSON(w, http.StatusOK, map[string]any{
			"needs_totp":  true,
			"login_token": token,
		})
		return false
	}
	ip := a.clientIP(r)
	if wait := a.loginGuard.wait(guardKey(user.TenantID, user.Username), ip); wait > 0 {
		writeLoginWait(w, wait)
		return false
	}
	sec, oerr := a.openTOTP(user)
	if oerr != nil || !a.validateTOTP(user.ID, code, sec) {
		a.loginGuard.failed(guardKey(user.TenantID, user.Username), ip, user)
		a.auditLoginFailed(r, user.TenantID, user, "totp")
		writeErr(w, http.StatusUnauthorized, "invalid totp")
		return false
	}
	return true
}

func (a *API) validateTOTP(userID store.UserID, code, secret string) bool {
	counter, ok := totp.ValidateCounter(code, secret, time.Now().UTC())
	if !ok {
		return false
	}
	a.totpMu.Lock()
	defer a.totpMu.Unlock()
	if last, exists := a.totpCounters[userID]; exists && counter <= last {
		return false
	}
	a.totpCounters[userID] = counter
	_ = a.saveTOTPCounters()
	return true
}

func (a *API) handleLoginTOTPStep(w http.ResponseWriter, r *http.Request, loginToken, totpCode, ip string) {
	if !a.loginRL.allow("totp:"+ip, 30, time.Minute) {
		writeErr(w, http.StatusTooManyRequests, "too many login attempts")
		return
	}
	pending, ok := a.pendingLogins.consume(loginToken)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "login expired")
		return
	}
	user, err := a.App.Vault.GetUser(r.Context(), pending.TenantID, pending.UserID)
	if err != nil || user.Status == "disabled" || !user.TotpEnabled {
		writeErr(w, http.StatusUnauthorized, "invalid login")
		return
	}
	code := normalizeTOTPCode(totpCode)
	if code == "" {
		writeErr(w, http.StatusBadRequest, "totp required")
		return
	}
	if wait := a.loginGuard.wait(guardKey(user.TenantID, user.Username), ip); wait > 0 {
		writeLoginWait(w, wait)
		return
	}
	sec, oerr := a.openTOTP(user)
	if oerr != nil || !a.validateTOTP(user.ID, code, sec) {
		a.loginGuard.failed(guardKey(user.TenantID, user.Username), ip, user)
		a.auditLoginFailed(r, user.TenantID, user, "totp")
		writeErr(w, http.StatusUnauthorized, "invalid totp")
		return
	}
	tenant, err := a.App.Vault.GetTenant(r.Context(), pending.TenantID)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "invalid login")
		return
	}
	a.writeLoginSuccess(w, r, user, tenant, pending.Remember, pending.Method)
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

func (a *API) effectiveTOTPRequired(ctx context.Context, tenant *store.Tenant) bool {
	if a.bundle().Policy.TOTPRequired {
		return true
	}
	if tenant == nil {
		return false
	}
	return tenant.TOTPRequired
}

func (a *API) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("tv_session"); err == nil {
		a.Sessions.Delete(c.Value)
	}
	a.clearSessionCookie(w, r)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (a *API) handleMe(w http.ResponseWriter, r *http.Request) {
	sess, ok := a.sessionFrom(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "not authenticated")
		return
	}
	u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "user missing")
		return
	}
	ten, _ := a.App.Vault.GetTenant(r.Context(), sess.TenantID)
	tenantName, tenantSlug := "", ""
	if ten != nil {
		tenantName, tenantSlug = ten.Name, ten.Slug
	}
	out := map[string]any{
		"user_id": sess.UserID, "tenant_id": sess.TenantID, "tenant_name": tenantName, "tenant_slug": tenantSlug,
		"username": sess.Username, "display_name": u.DisplayName, "email": u.Email, "roles": sess.Roles,
		"needs_vault_onboard": u.OnboardedAt == nil, "totp_enabled": u.TotpEnabled,
		"auth_backend": u.AuthBackend,
		"entry_format": 2, // clients choose the ID of new secrets
		"sso_linked":   u.SSOSubject != "",
		"sso_label":    ssoLabel(a.bundle().OIDCForTenant(string(sess.TenantID))),
		"preferences":  userPreferences(u),
		"passkey_count": func() int {
			creds, _ := a.App.Vault.ListWebAuthnCredentials(r.Context(), sess.TenantID, sess.UserID)
			return len(creds)
		}(),
		"recovery_mode": func() string {
			if ten != nil {
				return ten.RecoveryMode
			}

			return ""
		}(),
	}
	a.addPendingSteps(r.Context(), out, sess, u)
	if sess.FailedLogins > 0 {
		out["failed_logins"] = map[string]any{"count": sess.FailedLogins, "last_at": sess.LastFailedAt}
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) handleUpdateProfile(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var body struct {
		DisplayName string `json:"display_name"`
		Email       string `json:"email"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "user not found")
		return
	}
	before := *u
	u.DisplayName = strings.TrimSpace(body.DisplayName)
	u.Email = strings.TrimSpace(body.Email)
	if !a.saveUser(w, r, before, u) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func validThemePref(v string) string {
	if v == "light" || v == "dark" {
		return v
	}
	return "system"
}

func validAccentPref(v string) string {
	switch v {
	case "blue", "indigo", "teal", "graphite", "rose", "amber", "emerald":
		return v
	default:
		return "blue"
	}
}

func userPreferences(u *store.UserRecord) map[string]string {
	out := map[string]string{"theme": "system", "accent": "blue"}
	if u == nil || strings.TrimSpace(u.PreferencesJSON) == "" {
		return out
	}
	var raw map[string]string
	if json.Unmarshal([]byte(u.PreferencesJSON), &raw) != nil {
		return out
	}
	out["theme"] = validThemePref(raw["theme"])
	out["accent"] = validAccentPref(raw["accent"])
	return out
}

func (a *API) handleUpdatePreferences(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var body struct {
		Theme  string `json:"theme"`
		Accent string `json:"accent"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "user not found")
		return
	}
	prefs := userPreferences(u)
	if body.Theme != "" {
		prefs["theme"] = validThemePref(body.Theme)
	}
	if body.Accent != "" {
		prefs["accent"] = validAccentPref(body.Accent)
	}
	raw, _ := json.Marshal(prefs)
	before := *u
	u.PreferencesJSON = string(raw)
	if !a.saveUser(w, r, before, u) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "updated", "preferences": prefs})
}

func (a *API) handleVaultStatus(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ten, _ := a.App.Vault.GetTenant(r.Context(), sess.TenantID)
	out := map[string]any{
		"onboarded": u.OnboardedAt != nil, "recovery_mode": "",
		"escrow_allowed": false, "has_escrow_pubkey": false, "escrow_public_key_b64": "",
	}
	if ten != nil {
		out["recovery_mode"] = ten.RecoveryMode
		out["escrow_allowed"] = ten.EscrowAllowed
		out["has_escrow_pubkey"] = len(ten.EscrowPublicKey) > 0
		out["escrow_public_key_b64"] = base64.StdEncoding.EncodeToString(ten.EscrowPublicKey)
		out["escrow_deposit_needed"] = ten.RecoveryMode == "admin_escrow" && len(ten.EscrowPublicKey) == 32 && u.OnboardedAt != nil && !escrowCurrent(u, ten)
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) handleCryptoParams(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, newKeyParams(a.bundle().Argon2))
}

type onboardReq struct {
	PublicKey                   string                  `json:"public_key_b64"`
	EncryptedPrivateKey         string                  `json:"encrypted_private_key_b64"`
	EncryptedPrivateKeyNonce    string                  `json:"encrypted_private_key_nonce_b64"`
	Salt                        string                  `json:"salt_b64"`
	EncryptedPrivateKeyRecovery string                  `json:"encrypted_private_key_recovery_b64"`
	RecoveryNonce               string                  `json:"recovery_nonce_b64"`
	RecoverySalt                string                  `json:"recovery_salt_b64"`
	EscrowEnvelope              string                  `json:"escrow_envelope_b64"`
	EscrowKey                   string                  `json:"escrow_public_key_b64"` // the envelope is sealed for
	Argon2                      cryptocore.Argon2Params `json:"argon2"`
	reauthProof                                         // change-master only
}

func (a *API) handleVaultOnboard(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if u.OnboardedAt != nil {
		writeErr(w, http.StatusConflict, "already onboarded")
		return
	}
	ten, err := a.App.Vault.GetTenant(r.Context(), sess.TenantID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req onboardReq
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !checkSealParams(w, req.Argon2) {
		return
	}
	pub, err := b64(req.PublicKey)
	if err != nil || len(pub) != 32 {
		writeErr(w, http.StatusBadRequest, "invalid public key")
		return
	}
	ct, err := b64(req.EncryptedPrivateKey)
	nonce, err2 := b64(req.EncryptedPrivateKeyNonce)
	salt, err3 := b64(req.Salt)
	if err != nil || err2 != nil || err3 != nil || len(nonce) != 24 || len(salt) != 16 {
		writeErr(w, http.StatusBadRequest, "invalid sealed private key")
		return
	}
	// Pack sealed key as salt|nonce|ciphertext for storage simplicity
	sealed := append(append(append([]byte{}, salt...), nonce...), ct...)
	before := *u
	u.PublicKey = pub
	u.EncryptedPrivateKey = sealed

	switch ten.RecoveryMode {
	case "user_kit", "":
		rct, e1 := b64(req.EncryptedPrivateKeyRecovery)
		rn, e2 := b64(req.RecoveryNonce)
		rs, e3 := b64(req.RecoverySalt)
		if e1 != nil || e2 != nil || e3 != nil {
			writeErr(w, http.StatusBadRequest, "recovery kit material required")
			return
		}
		u.EncryptedPrivateKeyRecovery = append(append(append([]byte{}, rs...), rn...), rct...)
	case "admin_escrow":
		if !setEscrowEnvelope(w, u, ten, req) {
			return
		}
	}
	now := time.Now().UTC()
	u.OnboardedAt = &now
	u.Status = "active"
	u.KdfParamsJSON = argonParamsJSON(req.Argon2)
	if !a.saveUser(w, r, before, u) {
		return
	}
	meta, _ := json.Marshal(map[string]string{"actor_username": u.Username})
	_ = a.App.Vault.AppendAudit(r.Context(), store.AuditEvent{
		ID: newID("aud"), TenantID: u.TenantID, ActorID: string(u.ID), IP: a.clientIP(r),
		Action: "vault.onboard", ResourceType: "user", ResourceID: string(u.ID), CreatedAt: now,
		Metadata: meta,
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (a *API) handleVaultKeys(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	if err != nil || u.OnboardedAt == nil {
		writeErr(w, http.StatusForbidden, "vault onboarding required")
		return
	}
	if len(u.EncryptedPrivateKey) < 16+24 {
		writeErr(w, http.StatusInternalServerError, "corrupt key blob")
		return
	}
	salt, nonce, ct := u.EncryptedPrivateKey[:16], u.EncryptedPrivateKey[16:40], u.EncryptedPrivateKey[40:]
	params, stored := userArgonParams(*u, a.bundle().Argon2)
	out := map[string]any{
		"public_key_b64":                  base64.StdEncoding.EncodeToString(u.PublicKey),
		"salt_b64":                        base64.StdEncoding.EncodeToString(salt),
		"encrypted_private_key_nonce_b64": base64.StdEncoding.EncodeToString(nonce),
		"encrypted_private_key_b64":       base64.StdEncoding.EncodeToString(ct),
		"argon2":                          params,
		"kdf_params_stored":               stored,
	}
	ten, terr := a.App.Vault.GetTenant(r.Context(), sess.TenantID)
	if terr != nil {
		writeErr(w, http.StatusInternalServerError, terr.Error())
		return
	}
	if ten != nil && (ten.RecoveryMode == "" || ten.RecoveryMode == "user_kit") &&
		len(u.EncryptedPrivateKeyRecovery) >= 16+24 {
		rs, rn, rct := u.EncryptedPrivateKeyRecovery[:16], u.EncryptedPrivateKeyRecovery[16:40], u.EncryptedPrivateKeyRecovery[40:]
		out["recovery_salt_b64"] = base64.StdEncoding.EncodeToString(rs)
		out["recovery_nonce_b64"] = base64.StdEncoding.EncodeToString(rn)
		out["encrypted_private_key_recovery_b64"] = base64.StdEncoding.EncodeToString(rct)
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) handlePersistKDFParams(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if u.KdfParamsJSON != "" {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "stored": true})
		return
	}
	var body struct {
		Argon2 cryptocore.Argon2Params `json:"argon2"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	js := argonParamsJSON(body.Argon2)
	if js == "" {
		writeErr(w, http.StatusBadRequest, "argon2 params required")
		return
	}
	before := *u
	u.KdfParamsJSON = js
	if !a.saveUser(w, r, before, u) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "stored": true})
}

// setEscrowEnvelope takes over the private key sealed for the escrow key. A
// client leaves it out while there is no key or its user has not confirmed it;
// it then deposits the envelope later, and until then a present one stays.
func setEscrowEnvelope(w http.ResponseWriter, u *store.UserRecord, ten *store.Tenant, req onboardReq) bool {
	if req.EscrowKey == "" && req.EscrowEnvelope == "" {
		return true
	}
	// A page from before the update does not name the key; its envelope may be
	// sealed for a former one.
	if req.EscrowKey != base64.StdEncoding.EncodeToString(ten.EscrowPublicKey) {
		writeErr(w, http.StatusConflict, "Der Escrow-Schlüssel wurde geändert. Bitte die Seite neu laden und noch einmal versuchen.")
		return false
	}
	u.EscrowEnvelope, u.EscrowEnvelopeKey = nil, nil
	if len(ten.EscrowPublicKey) == 0 {
		return true
	}
	env, err := b64(req.EscrowEnvelope)
	if err != nil || len(env) == 0 {
		writeErr(w, http.StatusBadRequest, "escrow envelope required")
		return false
	}
	u.EscrowEnvelope, u.EscrowEnvelopeKey = env, ten.EscrowPublicKey
	return true
}

// handleChangeMaster stores newly sealed private-key material after a client-side master-password change.
// Public key stays the same; server never sees the master password or plaintext SK.
// applySealedKeys takes over a private key sealed by the client, together with
// its recovery material. It has answered the request when it returns false.
func applySealedKeys(w http.ResponseWriter, u *store.UserRecord, ten *store.Tenant, req onboardReq) bool {
	if !checkSealParams(w, req.Argon2) {
		return false
	}
	ct, err := b64(req.EncryptedPrivateKey)
	nonce, err2 := b64(req.EncryptedPrivateKeyNonce)
	salt, err3 := b64(req.Salt)
	if err != nil || err2 != nil || err3 != nil || len(nonce) != 24 || len(salt) != 16 {
		writeErr(w, http.StatusBadRequest, "invalid sealed private key")
		return false
	}
	u.EncryptedPrivateKey = append(append(append([]byte{}, salt...), nonce...), ct...)
	u.RecoveryRequestJSON = "" // finished or no longer needed

	switch ten.RecoveryMode {
	case "user_kit", "":
		rct, e1 := b64(req.EncryptedPrivateKeyRecovery)
		rn, e2 := b64(req.RecoveryNonce)
		rs, e3 := b64(req.RecoverySalt)
		if e1 != nil || e2 != nil || e3 != nil {
			writeErr(w, http.StatusBadRequest, "recovery kit material required")
			return false
		}
		u.EncryptedPrivateKeyRecovery = append(append(append([]byte{}, rs...), rn...), rct...)
	case "admin_escrow":
		if !setEscrowEnvelope(w, u, ten, req) {
			return false
		}
	}
	u.KdfParamsJSON = argonParamsJSON(req.Argon2)
	return true
}

func (a *API) handleChangeMaster(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var req onboardReq
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// See handleRenewKeys.
	a.recoveryMu.Lock()
	defer a.recoveryMu.Unlock()
	u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ten, err := a.App.Vault.GetTenant(r.Context(), sess.TenantID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !a.confirmIdentity(w, r, u, req.Code, req.Password, "Das Master-Passwort wird geändert.") {
		return
	}
	action := "vault.change_master"
	if q := pendingRecovery(u); q != nil && q.status() == "ready" {
		action = "recovery.finish"
	}
	before := *u
	if !applySealedKeys(w, u, ten, req) {
		return
	}
	if !a.saveUser(w, r, before, u) {
		return
	}
	_ = a.App.Vault.AppendAudit(r.Context(), store.AuditEvent{
		ID: newID("aud"), TenantID: sess.TenantID, ActorID: string(sess.UserID),
		Action: action, ResourceType: "user", ResourceID: string(sess.UserID),
		IP: a.clientIP(r), CreatedAt: time.Now().UTC(),
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (a *API) handleChangeLoginPassword(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var body struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "user not found")
		return
	}
	if u.AuthBackend != "local" && u.AuthBackend != "" {
		writeErr(w, http.StatusBadRequest, "only local login password can be changed here")
		return
	}
	if err := a.checkNewPassword(body.NewPassword, u.Username, u.DisplayName, u.Email); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !a.loginRL.allow("reauth:"+totpSetupKey(u), 10, time.Minute) {
		writeErr(w, http.StatusTooManyRequests, "too many attempts")
		return
	}
	ok, verr := password.Verify(body.CurrentPassword, u.LocalPasswordHash)
	if verr != nil || !ok {
		writeErr(w, http.StatusUnauthorized, "current password incorrect")
		return
	}
	if body.NewPassword == body.CurrentPassword {
		writeErr(w, http.StatusBadRequest, "Bitte ein anderes Passwort als das bisherige wählen.")
		return
	}
	hash, err := password.Hash(body.NewPassword, password.Default)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	before := *u
	u.LocalPasswordHash = hash
	u.MustChangePassword = false
	if !a.saveUser(w, r, before, u) {
		return
	}
	a.Sessions.DeleteByUser(sess.UserID)
	fresh := sess // keeps the setup steps that are still open
	fresh.NeedsPasswordChange, fresh.Remembered = false, false
	a.setSessionCookie(w, r, a.Sessions.Start(fresh, 0))
	a.auditAccount(r, sess.TenantID, u, "account.password_change", nil)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (a *API) handleTOTPSetup(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if u.TotpEnabled && !a.confirmTOTPReplacement(w, r, u) {
		return
	}
	key, err := totp.GenerateSecret("TeamVault", u.Username)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// The stored secret stays in force until the new one is confirmed.
	a.putTOTPSetup(u, key.Secret())
	out := map[string]string{
		"secret": key.Secret(), "otpauth_url": key.URL(),
	}
	if img, err := key.Image(200, 200); err == nil {
		var buf bytes.Buffer
		if err := png.Encode(&buf, img); err == nil {
			out["qr_data_url"] = "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes())
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) handleTOTPEnable(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var body struct {
		Code string `json:"code"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	sec, ok := a.pendingTOTPSetup(u)
	if !ok {
		writeErr(w, http.StatusBadRequest, "totp setup unavailable — bitte erneut einrichten")
		return
	}
	counter, ok := totp.ValidateCounter(body.Code, sec, time.Now().UTC())
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid totp code")
		return
	}
	sealed, err := a.sealTOTP(u, sec)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	before := *u
	u.TotpSecretEnc = sealed
	u.TotpEnabled = true
	if !a.saveUser(w, r, before, u) {
		return
	}
	a.finishTOTPSetup(u, counter)
	a.auditAccount(r, sess.TenantID, u, "account.totp_enable", nil)
	writeJSON(w, http.StatusOK, map[string]string{"status": "enabled"})
}

func (a *API) handleAdminRecovery(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	if !hasRole(sess.Roles, "tenant_admin") && !hasRole(sess.Roles, "platform_admin") {
		writeErr(w, http.StatusForbidden, "admin required")
		return
	}
	var body struct {
		RecoveryMode  string `json:"recovery_mode"`
		EscrowAllowed bool   `json:"escrow_allowed"`
		Confirm       string `json:"confirm"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ten, err := a.App.Vault.GetTenant(r.Context(), sess.TenantID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.RecoveryMode != "user_kit" && body.RecoveryMode != "admin_escrow" {
		writeErr(w, http.StatusBadRequest, "invalid mode")
		return
	}
	modeChanged := ten.RecoveryMode != body.RecoveryMode
	if modeChanged && body.Confirm != "REONBOARD" {
		writeErr(w, http.StatusBadRequest, "confirm must be REONBOARD when changing recovery mode")
		return
	}
	if modeChanged {
		metas, err := a.App.Vault.ListSecretMetas(r.Context(), ten.ID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		trash, err := a.App.Vault.ListTrashedSecrets(r.Context(), ten.ID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if len(metas)+len(trash) > 0 {
			writeErr(w, http.StatusConflict, "cannot change recovery mode while tenant has secrets (including the trash)")
			return
		}
	}
	before := *ten
	ten.RecoveryMode = body.RecoveryMode
	ten.EscrowAllowed = body.EscrowAllowed
	if body.RecoveryMode == "admin_escrow" {
		ten.EscrowAllowed = true
	}
	if modeChanged {
		// The custodians lose their vault keys, and with them the shares and the key directory.
		a.recoveryMu.Lock()
		defer a.recoveryMu.Unlock()
		ten.EscrowPublicKey, ten.DirectoryJSON = nil, ""
		delete(a.escrowReplace, ten.ID)
	}
	if !a.storeOK(w, a.App.Vault.UpdateTenant(r.Context(), before, *ten)) {
		return
	}
	reOnboarded := 0
	if modeChanged {
		users, err := a.App.Vault.ListUsers(r.Context(), ten.ID, store.UserQuery{Limit: 10000})
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		for _, u := range users {
			if _, err := a.changeUser(r.Context(), ten.ID, u.ID, func(u *store.UserRecord) error {
				u.OnboardedAt = nil
				u.Status = "pending_onboarding"
				u.PublicKey = nil
				u.EncryptedPrivateKey = nil
				u.EncryptedPrivateKeyRecovery = nil
				u.EscrowEnvelope, u.EscrowEnvelopeKey, u.EscrowSharesJSON = nil, nil, ""
				u.RecoveryRequestJSON = ""
				return nil
			}); err != nil {
				writeErr(w, http.StatusInternalServerError, "re-onboard user: "+err.Error())
				return
			}
			reOnboarded++
		}
		if !a.appendAuditStrict(w, r, store.AuditEvent{
			TenantID: ten.ID, ActorID: string(sess.UserID),
			Action: "tenant.recovery_mode_change", ResourceType: "tenant", ResourceID: string(ten.ID),
		}) {
			return
		}
	} else {
		if !a.appendAuditStrict(w, r, store.AuditEvent{
			TenantID: ten.ID, ActorID: string(sess.UserID),
			Action: "tenant.recovery_settings", ResourceType: "tenant", ResourceID: string(ten.ID),
		}) {
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "re_onboarded": reOnboarded})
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

func hasRole(roles []string, want string) bool {
	for _, r := range roles {
		if r == want {
			return true
		}
	}
	return false
}

func b64(s string) ([]byte, error) {
	if s == "" {
		return nil, errors.New("empty")
	}
	return base64.StdEncoding.DecodeString(s)
}

func readJSON(r *http.Request, dst any) error { return readJSONUpTo(r, dst, 1<<20) }

func readJSONUpTo(r *http.Request, dst any, limit int64) error {
	defer r.Body.Close()
	b, err := io.ReadAll(io.LimitReader(r.Body, limit))
	if err != nil {
		return err
	}
	return json.Unmarshal(b, dst)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
