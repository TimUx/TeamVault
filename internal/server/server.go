package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/teamvault/teamvault/internal/auth/passkey"
	"github.com/teamvault/teamvault/internal/auth/session"
	"github.com/teamvault/teamvault/internal/bootstrap"
	"github.com/teamvault/teamvault/internal/breach"
	"github.com/teamvault/teamvault/internal/buildinfo"
	"github.com/teamvault/teamvault/internal/instcfg"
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
	tenantStatusMu sync.Mutex // "another platform admin stays, then lock out this one" is one step; before ldapRightsMu
	ldapRightsMu   sync.Mutex // "no platform admin uses this LDAP, then change it" is one step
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
	mux.Handle("GET /licenses.txt", webUI)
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
	if err := json.Unmarshal(b, dst); err != nil {
		return badRequest(err)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
