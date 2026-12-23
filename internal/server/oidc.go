package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"

	"github.com/teamvault/teamvault/internal/auth/oidc"
	"github.com/teamvault/teamvault/internal/auth/session"
	"github.com/teamvault/teamvault/internal/instcfg"
	"github.com/teamvault/teamvault/internal/store"
)

const (
	ssoFlowTTL  = 10 * time.Minute
	ssoGrantTTL = 5 * time.Minute
	ssoMaxFlows = 5000

	ssoLogin  = "login"
	ssoLink   = "link"
	ssoReauth = "reauth"
)

// ssoFlow is one trip to the provider. The browser keeps only state (in the
// URL) and binding (in a cookie), so a callback works only where it started.
type ssoFlow struct {
	mode     string
	binding  string
	nonce    string
	verifier string
	redirect string
	tenant   store.TenantID
	user     store.UserID // link and reauth: who started it
	session  string
	remember bool
	recover  bool
	started  time.Time
}

type ssoStore struct {
	mu     sync.Mutex
	flows  map[string]ssoFlow
	grants map[string]time.Time // session -> end of a confirmation via SSO
}

func newSSOStore() *ssoStore {
	return &ssoStore{flows: map[string]ssoFlow{}, grants: map[string]time.Time{}}
}

func (s *ssoStore) put(state string, f ssoFlow) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, old := range s.flows {
		if time.Since(old.started) > ssoFlowTTL {
			delete(s.flows, k)
		}
	}
	if len(s.flows) >= ssoMaxFlows {
		return false
	}
	s.flows[state] = f
	return true
}

func (s *ssoStore) take(state string) (ssoFlow, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.flows[state]
	delete(s.flows, state)
	return f, ok && time.Since(f.started) <= ssoFlowTTL
}

func (s *ssoStore) grant(sessionID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for k, end := range s.grants {
		if now.After(end) {
			delete(s.grants, k)
		}
	}
	s.grants[sessionID] = now.Add(ssoGrantTTL)
}

// useGrant accepts a confirmation via SSO once.
func (s *ssoStore) useGrant(sessionID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	end, ok := s.grants[sessionID]
	delete(s.grants, sessionID)
	return ok && time.Now().Before(end)
}

func (a *API) registerOIDC(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/auth/oidc/start", a.handleSSOStart)
	mux.HandleFunc("GET /api/auth/oidc/callback", a.handleSSOCallback)
	mux.HandleFunc("POST /api/oidc/link", a.requireAuth(a.handleSSOLink))
	mux.HandleFunc("DELETE /api/oidc/link", a.requireAuth(a.handleSSOUnlink))
	mux.HandleFunc("POST /api/oidc/reauth", a.requireAuth(a.handleSSOReauth))
	mux.HandleFunc("GET /api/admin/oidc", a.requireAuth(a.requireAdmin(a.handleGetOIDC)))
	mux.HandleFunc("PUT /api/admin/oidc", a.requireAuth(a.requireAdmin(a.handlePutOIDC)))
	mux.HandleFunc("DELETE /api/admin/oidc", a.requireAuth(a.requireAdmin(a.handleDeleteOIDC)))
	mux.HandleFunc("POST /api/admin/oidc/test", a.requireAuth(a.requireAdmin(a.handleTestOIDC)))
}

func randomHex() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func ssoCookie(state string) string { return "tv_sso_" + state[:16] }

func (a *API) ssoRedirectURI(r *http.Request) string {
	return a.effectivePublicURL(r) + "/api/auth/oidc/callback"
}

// beginSSO stores the flow, binds it to this browser and returns the address
// of the provider.
func (a *API) beginSSO(w http.ResponseWriter, r *http.Request, f ssoFlow) (string, error) {
	b := a.bundle()
	client, err := oidc.Connect(r.Context(), b.OIDCForTenant(string(f.tenant)), b.CACertPEM)
	if err != nil {
		return "", err
	}
	state := randomHex()
	f.binding, f.nonce, f.verifier = randomHex(), randomHex(), oauth2.GenerateVerifier()
	f.redirect, f.started = a.ssoRedirectURI(r), time.Now()
	if !a.sso.put(state, f) {
		return "", errors.New("too many open logins")
	}
	http.SetCookie(w, &http.Cookie{
		Name: ssoCookie(state), Value: f.binding, Path: a.cookiePath(r), MaxAge: int(ssoFlowTTL.Seconds()),
		HttpOnly: true, Secure: a.requestSecure(r), SameSite: http.SameSiteLaxMode,
	})
	return client.AuthURL(f.redirect, state, f.nonce, f.verifier, f.mode == ssoReauth), nil
}

func (a *API) handleSSOStart(w http.ResponseWriter, r *http.Request) {
	if !a.App.Config.Initialized {
		writeErr(w, http.StatusConflict, "setup not completed")
		return
	}
	if !a.loginRL.allow("login:"+a.clientIP(r), 20, time.Minute) {
		a.ssoLoginFailed(w, r, "limit")
		return
	}
	q := r.URL.Query()
	tenant, err := a.App.Vault.GetTenantBySlug(r.Context(), q.Get("tenant"))
	if err != nil || tenant.Status == "disabled" || !a.bundle().OIDCForTenant(string(tenant.ID)).Enabled {
		a.ssoLoginFailed(w, r, "unavailable")
		return
	}
	target, err := a.beginSSO(w, r, ssoFlow{
		mode: ssoLogin, tenant: tenant.ID, remember: q.Get("remember") == "1", recover: q.Get("recover") == "1",
	})
	if err != nil {
		log.Printf("sso: start for tenant %s: %v", tenant.ID, err)
		a.ssoLoginFailed(w, r, "unavailable")
		return
	}
	http.Redirect(w, r, target, http.StatusFound)
}

func (a *API) ssoGo(w http.ResponseWriter, r *http.Request, path string) {
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, a.resolveBasePath(r)+path, http.StatusFound)
}

func (a *API) ssoLoginFailed(w http.ResponseWriter, r *http.Request, code string) {
	a.ssoGo(w, r, "/login?sso_error="+code)
}

// ssoPage ends a flow that ran in its own window.
func ssoPage(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`<!doctype html><html lang="de"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>TeamVault</title>` +
		`<body style="font:1rem system-ui;max-width:32rem;margin:3rem auto;padding:0 1rem"><h1>TeamVault</h1><p>` + html.EscapeString(msg) + `</p></body></html>`))
}

func (a *API) handleSSOCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	state := q.Get("state")
	if len(state) != 64 {
		a.ssoLoginFailed(w, r, "expired")
		return
	}
	// The cookie is checked before the flow is used up: a stranger who learns
	// the state must not be able to cancel the login.
	c, err := r.Cookie(ssoCookie(state))
	if err != nil {
		a.ssoLoginFailed(w, r, "expired")
		return
	}
	f, ok := a.sso.take(state)
	http.SetCookie(w, &http.Cookie{Name: ssoCookie(state), Path: a.cookiePath(r), MaxAge: -1,
		HttpOnly: true, Secure: a.requestSecure(r), SameSite: http.SameSiteLaxMode})
	if !ok || subtle.ConstantTimeCompare([]byte(c.Value), []byte(f.binding)) != 1 {
		a.ssoLoginFailed(w, r, "expired")
		return
	}
	fail := func(code, msg string) {
		if f.mode == ssoLogin {
			a.ssoLoginFailed(w, r, code)
			return
		}
		ssoPage(w, http.StatusForbidden, msg+" Sie können dieses Fenster schließen.")
	}
	if q.Get("error") != "" || q.Get("code") == "" {
		fail("denied", "Der Anbieter hat die Anmeldung abgebrochen.")
		return
	}
	b := a.bundle()
	cfg := b.OIDCForTenant(string(f.tenant))
	tenant, err := a.App.Vault.GetTenant(r.Context(), f.tenant)
	if err != nil || tenant.Status == "disabled" || !cfg.Enabled {
		fail("unavailable", "SSO ist nicht verfügbar.")
		return
	}
	client, err := oidc.Connect(r.Context(), cfg, b.CACertPEM)
	var id *oidc.Identity
	if err == nil {
		id, err = client.Exchange(r.Context(), f.redirect, q.Get("code"), f.verifier, f.nonce)
	}
	if err != nil {
		log.Printf("sso: callback for tenant %s: %v", f.tenant, err)
		a.auditLoginFailed(r, f.tenant, nil, "sso")
		if errors.Is(err, oidc.ErrDomain) {
			fail("domain", "Diese E-Mail-Adresse ist nicht zugelassen.")
			return
		}
		fail("failed", "Die Antwort des Anbieters war ungültig.")
		return
	}
	if f.mode == ssoLogin {
		a.finishSSOLogin(w, r, f, tenant, cfg, id)
		return
	}
	sess, ok := a.sessionFrom(r)
	if !ok || sess.ID != f.session || sess.UserID != f.user || sess.TenantID != f.tenant {
		fail("", "Ihre Anmeldung bei TeamVault ist abgelaufen.")
		return
	}
	if f.mode == ssoLink {
		a.finishSSOLink(w, r, f, id, fail)
		return
	}
	u, err := a.App.Vault.GetUser(r.Context(), f.tenant, f.user)
	if err != nil || u.SSOSubject == "" || u.SSOSubject != id.Subject {
		if err == nil {
			a.auditAccount(r, f.tenant, u, "account.reauth_failed", map[string]any{"method": "sso"})
		}
		fail("", "Das ist nicht das Konto, das mit Ihrem TeamVault-Benutzer verknüpft ist.")
		return
	}
	if !id.FreshSince(f.started) {
		fail("", "Der Anbieter hat nicht bestätigt, dass Sie sich gerade neu angemeldet haben (auth_time fehlt oder ist zu alt).")
		return
	}
	a.sso.grant(sess.ID)
	ssoPage(w, http.StatusOK, "Bestätigt. Schließen Sie dieses Fenster und klicken Sie in TeamVault auf „Weiter“.")
}

var errSSOUnknown = errors.New("no account for this identity")

func (a *API) finishSSOLogin(w http.ResponseWriter, r *http.Request, f ssoFlow, tenant *store.Tenant, cfg oidc.Config, id *oidc.Identity) {
	user, err := a.App.Vault.GetUserBySSOSubject(r.Context(), tenant.ID, id.Subject)
	if errors.Is(err, store.ErrNotFound) {
		if cfg.AutoProvision {
			user, err = a.createSSOUser(r.Context(), tenant.ID, id)
			if err == nil {
				a.auditAccount(r, tenant.ID, user, "auth.sso_provision", nil)
			}
		} else {
			err = errSSOUnknown
		}
	}
	switch {
	case errors.Is(err, errSSONameTaken):
		a.auditLoginFailed(r, tenant.ID, nil, "sso_name_taken")
		a.ssoLoginFailed(w, r, "name_taken")
		return
	case errors.Is(err, errSSOUnknown):
		a.auditLoginFailed(r, tenant.ID, nil, "unknown_user")
		a.ssoLoginFailed(w, r, "unknown")
		return
	case err != nil:
		log.Printf("sso: account lookup for tenant %s: %v", tenant.ID, err)
		a.ssoLoginFailed(w, r, "failed")
		return
	case user.Status == "disabled":
		a.auditLoginFailed(r, tenant.ID, user, "disabled")
		a.ssoLoginFailed(w, r, "disabled")
		return
	}
	recoverQuery := ""
	if f.recover {
		recoverQuery = "?recover=1"
	}
	if user.TotpEnabled {
		// The fragment never leaves the browser, and the token is worthless
		// without the 2FA code.
		v := url.Values{"sso": {a.pendingLogins.issue(user.ID, tenant.ID, f.remember, "sso")}, "tenant": {tenant.Slug}}
		a.ssoGo(w, r, "/login"+recoverQuery+"#"+v.Encode())
		return
	}
	sess := a.startSession(w, r, user, tenant, f.remember, "sso")
	a.auditLogin(r, user, "sso")
	switch {
	case a.needsTOTPSetup(r.Context(), sess, user): // first, because it blocks the vault onboarding
		a.ssoGo(w, r, "/onboard-2fa")
	case user.OnboardedAt == nil:
		a.ssoGo(w, r, "/onboard")
	default:
		a.ssoGo(w, r, "/app"+recoverQuery)
	}
}

var errSSONameTaken = errors.New("username already in use")

// createSSOUser never touches an existing account. Whoever already has one
// links it while signed in, because a matching name proves nothing.
func (a *API) createSSOUser(ctx context.Context, tenant store.TenantID, id *oidc.Identity) (*store.UserRecord, error) {
	if id.Username == "" {
		return nil, errors.New("provider sent no username")
	}
	a.ssoLinkMu.Lock()
	defer a.ssoLinkMu.Unlock()
	if u, err := a.App.Vault.GetUserBySSOSubject(ctx, tenant, id.Subject); err == nil {
		return u, nil
	}
	if _, err := a.App.Vault.GetUserByUsername(ctx, tenant, id.Username); err == nil {
		return nil, errSSONameTaken
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	display := id.DisplayName
	if display == "" {
		display = id.Username
	}
	u := store.UserRecord{
		ID: store.UserID(newID("usr")), TenantID: tenant, Username: id.Username, DisplayName: display,
		Email: id.Email, AuthBackend: "oidc", SSOSubject: id.Subject,
		Status: "pending_onboarding", RolesJSON: `["member"]`,
	}
	if err := a.App.Vault.UpsertUser(ctx, u); err != nil {
		return nil, err
	}
	return &u, nil
}

func (a *API) finishSSOLink(w http.ResponseWriter, r *http.Request, f ssoFlow, id *oidc.Identity, fail func(code, msg string)) {
	a.ssoLinkMu.Lock()
	defer a.ssoLinkMu.Unlock()
	u, err := a.App.Vault.GetUser(r.Context(), f.tenant, f.user)
	if err != nil {
		fail("", "Benutzer nicht gefunden.")
		return
	}
	other, err := a.App.Vault.GetUserBySSOSubject(r.Context(), f.tenant, id.Subject)
	if err == nil && other.ID != u.ID {
		fail("", "Dieses SSO-Konto ist bereits mit einem anderen Benutzer verknüpft.")
		return
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		fail("", "Die Verknüpfung konnte nicht gespeichert werden.")
		return
	}
	u.SSOSubject = id.Subject
	if err := a.App.Vault.UpsertUser(r.Context(), *u); err != nil {
		log.Printf("sso: link user %s: %v", u.ID, err)
		fail("", "Die Verknüpfung konnte nicht gespeichert werden.")
		return
	}
	a.auditAccount(r, f.tenant, u, "account.sso_link", nil)
	ssoPage(w, http.StatusOK, "Verknüpft. Sie können sich künftig über SSO anmelden. Schließen Sie dieses Fenster.")
}

// ssoFromAccount starts a flow for the signed-in user.
func (a *API) ssoFromAccount(w http.ResponseWriter, r *http.Request, sess session.Session, mode string) {
	if !a.bundle().OIDCForTenant(string(sess.TenantID)).Enabled {
		writeErr(w, http.StatusBadRequest, "sso disabled")
		return
	}
	target, err := a.beginSSO(w, r, ssoFlow{mode: mode, tenant: sess.TenantID, user: sess.UserID, session: sess.ID})
	if err != nil {
		log.Printf("sso: %s for tenant %s: %v", mode, sess.TenantID, err)
		writeErr(w, http.StatusBadGateway, "SSO-Anbieter nicht erreichbar.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"url": target})
}

func (a *API) ssoAccount(w http.ResponseWriter, r *http.Request) (session.Session, *store.UserRecord, bool) {
	sess, _ := a.sessionFrom(r)
	if isAPIKeySession(sess) {
		writeErr(w, http.StatusForbidden, "not available with an api key")
		return sess, nil, false
	}
	u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "user not found")
		return sess, nil, false
	}
	return sess, u, true
}

func (a *API) handleSSOLink(w http.ResponseWriter, r *http.Request) {
	sess, u, ok := a.ssoAccount(w, r)
	if !ok {
		return
	}
	var proof reauthProof
	if err := readJSON(r, &proof); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !a.confirmIdentity(w, r, u, proof.Code, proof.Password, "Eine Verknüpfung erlaubt künftig die Anmeldung über SSO.") {
		return
	}
	a.ssoFromAccount(w, r, sess, ssoLink)
}

func (a *API) handleSSOReauth(w http.ResponseWriter, r *http.Request) {
	sess, u, ok := a.ssoAccount(w, r)
	if !ok {
		return
	}
	if u.SSOSubject == "" {
		writeErr(w, http.StatusBadRequest, "account is not linked")
		return
	}
	a.ssoFromAccount(w, r, sess, ssoReauth)
}

func (a *API) handleSSOUnlink(w http.ResponseWriter, r *http.Request) {
	_, u, ok := a.ssoAccount(w, r)
	if !ok {
		return
	}
	if u.AuthBackend == "oidc" {
		writeErr(w, http.StatusBadRequest, "Dieses Konto hat keine andere Anmeldung. Ein Administrator kann zuerst ein Login-Passwort setzen.")
		return
	}
	a.ssoLinkMu.Lock()
	defer a.ssoLinkMu.Unlock()
	u.SSOSubject = ""
	if err := a.App.Vault.UpsertUser(r.Context(), *u); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.auditAccount(r, u.TenantID, u, "account.sso_unlink", nil)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (a *API) oidcView(r *http.Request, cfg oidc.Config) map[string]any {
	raw, _ := json.Marshal(instcfg.RedactOIDC(cfg))
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	out["redirect_uri"] = a.ssoRedirectURI(r)
	return out
}

func (a *API) handleGetOIDC(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	writeJSON(w, http.StatusOK, a.oidcView(r, a.bundle().OIDCForTenant(string(sess.TenantID))))
}

// readOIDC reads the admin form. The stored secret is kept only for the same
// provider: otherwise an admin could send it to a server of their choice.
func (a *API) readOIDC(w http.ResponseWriter, r *http.Request, sess session.Session) (oidc.Config, bool) {
	var cfg oidc.Config
	if err := readJSON(r, &cfg); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return cfg, false
	}
	cfg.Normalize()
	if cfg.ClientSecret == "***" {
		old := a.bundle().OIDCForTenant(string(sess.TenantID))
		if old.ClientSecret != "" && (old.Issuer != cfg.Issuer || old.ClientID != cfg.ClientID) {
			writeErr(w, http.StatusBadRequest, "Anbieter oder Client-ID geändert: bitte das Client-Secret neu eingeben.")
			return cfg, false
		}
		cfg.ClientSecret = old.ClientSecret
	}
	if err := cfg.Validate(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return cfg, false
	}
	return cfg, true
}

func (a *API) saveOIDC(w http.ResponseWriter, r *http.Request, sess session.Session, cfg *oidc.Config, action string) bool {
	b := a.bundle()
	next := make([]instcfg.OIDCConnection, 0, len(b.OIDCConnections)+1)
	for _, c := range b.OIDCConnections {
		if c.TenantID != string(sess.TenantID) {
			next = append(next, c)
		}
	}
	e := store.AuditEvent{TenantID: sess.TenantID, ActorID: string(sess.UserID), Action: action, ResourceType: "config", ResourceID: "oidc"}
	if cfg != nil {
		next = append(next, instcfg.OIDCConnection{TenantID: string(sess.TenantID), Config: *cfg})
		e.Metadata, _ = json.Marshal(map[string]any{"issuer": cfg.Issuer, "enabled": cfg.Enabled, "auto_provision": cfg.AutoProvision})
	}
	b.OIDCConnections = next
	if err := a.saveBundle(b); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return false
	}
	return a.appendAuditStrict(w, r, e)
}

func (a *API) handlePutOIDC(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	cfg, ok := a.readOIDC(w, r, sess)
	if ok && a.saveOIDC(w, r, sess, &cfg, "admin.oidc.update") {
		writeJSON(w, http.StatusOK, a.oidcView(r, cfg))
	}
}

func (a *API) handleDeleteOIDC(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	if a.saveOIDC(w, r, sess, nil, "admin.oidc.delete") {
		writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
	}
}

func (a *API) handleTestOIDC(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	cfg, ok := a.readOIDC(w, r, sess)
	if !ok {
		return
	}
	if _, err := oidc.Connect(r.Context(), cfg, a.bundle().CACertPEM); err != nil {
		log.Printf("sso: test for tenant %s: %v", sess.TenantID, err)
		writeErr(w, http.StatusBadRequest, "Anbieter nicht erreichbar, oder die Issuer-URL stimmt nicht mit seinen Angaben überein. Details stehen im Server-Log.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// ssoLabel is the text of the login button, or "" without SSO.
func ssoLabel(cfg oidc.Config) string {
	if !cfg.Enabled {
		return ""
	}
	if l := strings.TrimSpace(cfg.Label); l != "" {
		return l
	}
	return "Mit SSO anmelden"
}
