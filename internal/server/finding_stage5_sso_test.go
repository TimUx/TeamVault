package server_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/pquerna/otp/totp"

	"github.com/teamvault/teamvault/internal/store"
)

// fakeIdP is an OpenID Connect provider that signs in whoever is in claims.
type fakeIdP struct {
	*httptest.Server
	mu     sync.Mutex
	key    *rsa.PrivateKey
	claims map[string]any // extra or replaced claims of the next id_token
	info   map[string]any // answer of the userinfo endpoint
	signer *rsa.PrivateKey
	alg    jose.SignatureAlgorithm
	codes  map[string]url.Values
}

func newIdP(t *testing.T) *fakeIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &fakeIdP{key: key, signer: key, alg: jose.RS256, codes: map[string]url.Values{}}
	mux := http.NewServeMux()
	reply := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, map[string]any{
			"issuer": p.URL, "authorization_endpoint": p.URL + "/auth", "token_endpoint": p.URL + "/token",
			"jwks_uri": p.URL + "/keys", "userinfo_endpoint": p.URL + "/userinfo",
			"id_token_signing_alg_values_supported": []string{"RS256", "HS256", "none"},
		})
	})
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("GET /userinfo", func(w http.ResponseWriter, _ *http.Request) { reply(w, p.info) })
	mux.HandleFunc("GET /auth", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		p.mu.Lock()
		p.codes["code-"+q.Get("state")] = q
		p.mu.Unlock()
		http.Redirect(w, r, q.Get("redirect_uri")+"?code=code-"+q.Get("state")+"&state="+q.Get("state"), http.StatusFound)
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		p.mu.Lock()
		defer p.mu.Unlock()
		q, ok := p.codes[r.Form.Get("code")]
		delete(p.codes, r.Form.Get("code"))
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		_, secret, _ := r.BasicAuth()
		if secret == "" {
			secret = r.Form.Get("client_secret")
		}
		if !ok || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") != base64.RawURLEncoding.EncodeToString(sum[:]) ||
			q.Get("redirect_uri") != r.Form.Get("redirect_uri") || secret != "geheim" {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		claims := map[string]any{
			"iss": p.URL, "aud": "teamvault", "sub": "s-1", "nonce": q.Get("nonce"),
			"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(),
			"preferred_username": "anna", "name": "Anna Alt", "email": "anna@example.com", "email_verified": true,
		}
		if q.Get("prompt") == "login" && q.Get("max_age") == "0" {
			claims["auth_time"] = time.Now().Unix()
		}
		maps.Copy(claims, p.claims)
		var k any = p.signer
		if p.alg == jose.HS256 {
			k = []byte(strings.Repeat("geheim", 6))
		}
		s, err := jose.NewSigner(jose.SigningKey{Algorithm: p.alg, Key: k}, (&jose.SignerOptions{}).WithHeader("kid", "k"))
		if err != nil {
			t.Error(err)
			return
		}
		raw, _ := json.Marshal(claims)
		sig, _ := s.Sign(raw)
		tok, _ := sig.CompactSerialize()
		reply(w, map[string]any{"access_token": "a", "token_type": "Bearer", "id_token": tok})
	})
	p.Server = httptest.NewServer(mux)
	t.Cleanup(p.Close)
	return p
}

func (p *fakeIdP) config(extra map[string]any) map[string]any {
	cfg := map[string]any{"enabled": true, "issuer": p.URL, "client_id": "teamvault", "client_secret": "geheim", "auto_provision": true}
	maps.Copy(cfg, extra)
	return cfg
}

// browser follows redirects like a real one and keeps cookies per site.
type browser struct {
	e *policyEnv
	c *http.Client
}

func (e *policyEnv) browser() *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{e: e, c: &http.Client{Jar: jar, CheckRedirect: func(r *http.Request, _ []*http.Request) error {
		if p := r.URL.Path; p == "/login" || p == "/app" || strings.HasPrefix(p, "/onboard") {
			return http.ErrUseLastResponse
		}
		return nil
	}}}
}

func (b *browser) with(jar *cookieJar) *browser {
	u, _ := url.Parse(b.e.url)
	b.c.Jar.SetCookies(u, []*http.Cookie{{Name: "tv_session", Value: jar.m["tv_session"], Path: "/"}})
	return b
}

// open returns where the browser ended up and the page it shows.
func (b *browser) open(u string) (target, body string) {
	b.e.t.Helper()
	res, err := b.c.Get(u)
	if err != nil {
		b.e.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	return res.Header.Get("Location"), string(raw)
}

func (b *browser) sso(query string) string {
	b.e.t.Helper()
	target, _ := b.open(b.e.url + "/api/auth/oidc/start?tenant=tenant" + query)
	return target
}

func (b *browser) send(method, path string, body any) (int, map[string]any) {
	b.e.t.Helper()
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest(method, b.e.url+path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	setTestOrigin(req)
	res, err := b.c.Do(req)
	if err != nil {
		b.e.t.Fatal(err)
	}
	defer res.Body.Close()
	out := map[string]any{}
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func (e *policyEnv) setSSO(cfg map[string]any) {
	e.t.Helper()
	if code, out := e.browser().with(e.admin).send(http.MethodPut, "/api/admin/oidc", cfg); code != http.StatusOK {
		e.t.Fatal(code, out)
	}
}

func eachSSOBackend(t *testing.T, f func(t *testing.T, e *policyEnv, p *fakeIdP)) {
	for _, backend := range []string{"sqlite", "json"} {
		t.Run(backend, func(t *testing.T) {
			e, _ := newPolicyEnv(t, backend)
			f(t, e, newIdP(t))
		})
	}
}

func TestSSOFirstAndLaterLogin(t *testing.T) {
	eachSSOBackend(t, func(t *testing.T, e *policyEnv, p *fakeIdP) {
		if got := e.browser().sso(""); got != "/login?sso_error=unavailable" {
			t.Fatalf("without configuration: %s", got)
		}
		e.setSSO(p.config(nil))
		b := e.browser()
		if got := b.sso(""); got != "/onboard" {
			t.Fatalf("first login: %s", got)
		}
		_, me := b.send(http.MethodGet, "/api/me", nil)
		if me["username"] != "anna" || me["auth_backend"] != "oidc" || me["display_name"] != "Anna Alt" || me["sso_linked"] != true {
			t.Fatalf("%v", me)
		}
		if roles, _ := json.Marshal(me["roles"]); string(roles) != `["member"]` {
			t.Fatalf("roles %s", roles)
		}
		// The person stays the same when the provider renames the account.
		p.claims = map[string]any{"preferred_username": "anna.neu"}
		b2 := e.browser()
		b2.sso("&remember=1")
		if _, again := b2.send(http.MethodGet, "/api/me", nil); again["user_id"] != me["user_id"] || again["username"] != "anna" {
			t.Fatalf("%v", again)
		}
		if n := len(e.audit("auth.sso_provision")); n != 1 {
			t.Fatalf("%d accounts created", n)
		}
		// No password works for an account without one.
		for _, pw := range []string{"", testPW} {
			if e.post("/api/auth/login", map[string]string{"tenant_slug": "tenant", "username": "anna", "password": pw}, newJar()) == http.StatusOK {
				t.Fatalf("password %q accepted", pw)
			}
		}
		u, err := e.app.Vault.GetUser(context.Background(), e.tenant(), store.UserID(me["user_id"].(string)))
		if err != nil {
			t.Fatal(err)
		}
		u.Status = "disabled"
		if err := e.app.Vault.UpsertUser(context.Background(), *u); err != nil {
			t.Fatal(err)
		}
		if got := e.browser().sso(""); got != "/login?sso_error=disabled" {
			t.Fatalf("disabled user: %s", got)
		}
	})
}

// A matching name or address must never open an existing account.
func TestSSONeverTakesOverAccounts(t *testing.T) {
	eachSSOBackend(t, func(t *testing.T, e *policyEnv, p *fakeIdP) {
		e.setSSO(p.config(nil))
		for _, name := range []string{"admin", "ADMIN"} {
			p.claims = map[string]any{"sub": "evil", "preferred_username": name}
			b := e.browser()
			if got := b.sso(""); got != "/login?sso_error=name_taken" {
				t.Fatalf("%s: %s", name, got)
			}
			if code, _ := b.send(http.MethodGet, "/api/me", nil); code != http.StatusUnauthorized {
				t.Fatal("got a session")
			}
		}
		e.setSSO(p.config(map[string]any{"auto_provision": false}))
		p.claims = map[string]any{"sub": "new", "preferred_username": "neu"}
		if got := e.browser().sso(""); got != "/login?sso_error=unknown" {
			t.Fatalf("unknown person: %s", got)
		}
	})
}

// Another provider cannot open accounts linked to the old one, even if it names
// the same person. So a change of the provider is no reset of the sign-in.
func TestSSOOtherProviderOpensNoAccount(t *testing.T) {
	eachSSOBackend(t, func(t *testing.T, e *policyEnv, p *fakeIdP) {
		e.setSSO(p.config(nil))
		if got := e.browser().sso(""); got != "/onboard" {
			t.Fatalf("first login: %s", got)
		}
		e.setSSO(newIdP(t).config(nil)) // same subject, name and address
		b := e.browser()
		if got := b.sso(""); got != "/login?sso_error=name_taken" {
			t.Fatalf("other provider: %s", got)
		}
		if code, _ := b.send(http.MethodGet, "/api/me", nil); code != http.StatusUnauthorized {
			t.Fatal("got a session")
		}
	})
}

func TestSSORejectsForgedTokens(t *testing.T) {
	e, _ := newPolicyEnv(t, "json")
	p := newIdP(t)
	e.setSSO(p.config(nil))
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	for name, claims := range map[string]map[string]any{
		"other nonce":    {"nonce": "x"},
		"no nonce":       {"nonce": ""},
		"other audience": {"aud": "someone"},
		"other issuer":   {"iss": "https://evil.example"},
		"expired":        {"exp": time.Now().Add(-time.Hour).Unix()},
		"no subject":     {"sub": ""},
		"other party":    {"aud": []string{"teamvault", "x"}, "azp": "x"},
	} {
		p.claims = claims
		if got := e.browser().sso(""); got != "/login?sso_error=failed" {
			t.Errorf("%s: %s", name, got)
		}
	}
	p.claims, p.signer = nil, other
	if got := e.browser().sso(""); got != "/login?sso_error=failed" {
		t.Errorf("foreign signature: %s", got)
	}
	p.signer, p.alg = p.key, jose.HS256
	if got := e.browser().sso(""); got != "/login?sso_error=failed" {
		t.Errorf("symmetric signature: %s", got)
	}
}

// The callback works once, and only in the browser that started the login.
func TestSSOCallbackIsBoundToBrowser(t *testing.T) {
	e, _ := newPolicyEnv(t, "json")
	p := newIdP(t)
	e.setSSO(p.config(nil))
	victim, attacker := e.browser(), e.browser()
	var callback string
	follow := attacker.c.CheckRedirect
	attacker.c.CheckRedirect = func(r *http.Request, via []*http.Request) error {
		if strings.HasSuffix(r.URL.Path, "/callback") {
			callback = r.URL.String()
			return http.ErrUseLastResponse
		}
		return follow(r, via)
	}
	attacker.sso("")
	if got, _ := victim.open(callback); got != "/login?sso_error=expired" {
		t.Fatalf("other browser: %s", got)
	}
	attacker.c.CheckRedirect = follow
	if got, _ := attacker.open(callback); got != "/onboard" {
		t.Fatalf("own browser: %s", got)
	}
	if got, _ := attacker.open(callback); got != "/login?sso_error=expired" {
		t.Fatalf("second use: %s", got)
	}
	for _, q := range []string{"", "?state=x&code=y", "?state=" + strings.Repeat("0", 64)} {
		if got, _ := victim.open(e.url + "/api/auth/oidc/callback" + q); got != "/login?sso_error=expired" {
			t.Fatalf("%q: %s", q, got)
		}
	}
}

func TestSSODomainsAndUserinfo(t *testing.T) {
	e, _ := newPolicyEnv(t, "json")
	p := newIdP(t)
	e.setSSO(p.config(map[string]any{"allowed_domains": []string{" @Example.com "}}))
	for want, list := range map[string][]map[string]any{
		"/login?sso_error=domain": {
			{"email": "anna@example.com.evil.example"}, {"email": "anna@sub.example.com"}, {"email": "example.com"},
			{"email_verified": false}, {"email_verified": nil},
		},
		"/onboard": {{}},
	} {
		for _, claims := range list {
			p.claims = claims
			if got := e.browser().sso(""); got != want {
				t.Errorf("%v: %s", claims, got)
			}
		}
	}
	// Name and address only at the userinfo endpoint; it must be the same person.
	p.claims = map[string]any{"sub": "s-2", "preferred_username": nil, "email": nil, "email_verified": nil}
	p.info = map[string]any{"sub": "s-3", "preferred_username": "berta", "email": "berta@example.com", "email_verified": true}
	if got := e.browser().sso(""); got != "/login?sso_error=domain" {
		t.Errorf("userinfo of somebody else: %s", got)
	}
	p.info["sub"] = "s-2"
	b := e.browser()
	b.sso("")
	if _, me := b.send(http.MethodGet, "/api/me", nil); me["username"] != "berta" {
		t.Errorf("%v", me)
	}
}

func TestSSOLinkExistingAccount(t *testing.T) {
	eachSSOBackend(t, func(t *testing.T, e *policyEnv, p *fakeIdP) {
		e.setSSO(p.config(nil))
		berta := e.user("berta")
		b := e.browser().with(berta.jar)
		// A session alone is not enough for a new way to sign in.
		if code, out := b.send(http.MethodPost, "/api/oidc/link", nil); code != http.StatusForbidden || out["code"] != "reauth_required" {
			t.Fatal(code, out)
		}
		proof := map[string]string{"reauth_password": testPW}
		_, out := b.send(http.MethodPost, "/api/oidc/link", proof)
		if _, page := b.open(out["url"].(string)); !strings.Contains(page, "Verknüpft") {
			t.Fatal(page)
		}
		b2 := e.browser()
		if got := b2.sso(""); got != "/app" {
			t.Fatalf("login after linking: %s", got)
		}
		if _, me := b2.send(http.MethodGet, "/api/me", nil); me["user_id"] != berta.id || me["auth_backend"] != "local" {
			t.Fatalf("%v", me)
		}
		// One identity belongs to one account.
		carla := e.browser().with(e.user("carla").jar)
		_, out = carla.send(http.MethodPost, "/api/oidc/link", proof)
		if _, page := carla.open(out["url"].(string)); !strings.Contains(page, "bereits mit einem anderen") {
			t.Fatal(page)
		}
		// The flow of one user must not end in the session of another.
		_, out = carla.send(http.MethodPost, "/api/oidc/link", proof)
		p.claims = map[string]any{"sub": "s-9"}
		carla.with(berta.jar)
		if _, page := carla.open(out["url"].(string)); !strings.Contains(page, "abgelaufen") {
			t.Fatal(page)
		}
		p.claims = nil
		if code, _ := b.send(http.MethodDelete, "/api/oidc/link", nil); code != http.StatusOK {
			t.Fatal(code)
		}
		if got := e.browser().sso(""); got != "/onboard" { // a new account "anna"
			t.Fatalf("login after unlinking: %s", got)
		}
	})
}

// Accounts without password and 2FA confirm themselves at the provider.
func TestSSOReauth(t *testing.T) {
	e, _ := newPolicyEnv(t, "json")
	p := newIdP(t)
	e.setSSO(p.config(nil))
	b := e.browser()
	b.sso("")
	sensitive := func() int {
		code, _ := b.send(http.MethodPost, "/api/webauthn/register/begin", nil)
		return code
	}
	confirm := func() string {
		_, out := b.send(http.MethodPost, "/api/oidc/reauth", nil)
		_, page := b.open(out["url"].(string))
		return page
	}
	if code := sensitive(); code != http.StatusForbidden {
		t.Fatal(code)
	}
	for name, claims := range map[string]map[string]any{
		"old login":    {"auth_time": time.Now().Add(-time.Hour).Unix()},
		"no auth_time": {"auth_time": nil},
		"other person": {"sub": "s-2"},
	} {
		p.claims = claims
		if page := confirm(); strings.Contains(page, "Bestätigt") {
			t.Errorf("%s: accepted", name)
		}
		if code := sensitive(); code != http.StatusForbidden {
			t.Errorf("%s: %d", name, code)
		}
	}
	p.claims = nil
	if page := confirm(); !strings.Contains(page, "Bestätigt") {
		t.Fatal(page)
	}
	if code := sensitive(); code != http.StatusOK {
		t.Fatal(code)
	}
	if code := sensitive(); code != http.StatusForbidden {
		t.Fatalf("confirmation used twice: %d", code)
	}
	if code, _ := b.send(http.MethodDelete, "/api/oidc/link", nil); code != http.StatusBadRequest {
		t.Fatalf("removed the only way to sign in: %d", code)
	}
}

func TestSSOKeepsTeamVault2FA(t *testing.T) {
	e, _ := newPolicyEnv(t, "json")
	p := newIdP(t)
	e.setSSO(p.config(nil))
	b := e.browser()
	b.sso("")
	_, setup := b.send(http.MethodPost, "/api/totp/setup", nil)
	secret, _ := setup["secret"].(string)
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err, setup)
	}
	if st, out := b.send(http.MethodPost, "/api/totp/enable", map[string]string{"code": code}); st != http.StatusOK {
		t.Fatal(st, out)
	}
	b = e.browser()
	target, err := url.Parse(b.sso(""))
	if err != nil || target.Path != "/login" {
		t.Fatal(target, err)
	}
	if st, _ := b.send(http.MethodGet, "/api/me", nil); st != http.StatusUnauthorized {
		t.Fatal("signed in without the second factor")
	}
	frag, _ := url.ParseQuery(target.Fragment)
	next, _ := totp.GenerateCode(secret, time.Now().Add(30*time.Second))
	if st, out := b.send(http.MethodPost, "/api/auth/login", map[string]string{"login_token": frag.Get("sso"), "totp_code": next}); st != http.StatusOK {
		t.Fatal(st, out)
	}
}

// With mandatory 2FA the vault onboarding is refused until 2FA is set up, so
// a new person has to get there first.
func TestSSOFirstLoginWithMandatory2FA(t *testing.T) {
	e, _ := newPolicyEnv(t, "json")
	p := newIdP(t)
	e.setSSO(p.config(nil))
	putJSONCookie(t, e.url+"/api/admin/tenant/settings", map[string]any{"totp_required": true}, e.admin)
	b := e.browser()
	if got := b.sso(""); got != "/onboard-2fa" {
		t.Fatalf("first login: %s", got)
	}
	if st, _ := b.send(http.MethodGet, "/api/vault/crypto-params", nil); st != http.StatusForbidden {
		t.Fatalf("onboarding before 2FA: %d", st)
	}
	_, setup := b.send(http.MethodPost, "/api/totp/setup", nil)
	code, err := totp.GenerateCode(setup["secret"].(string), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if st, out := b.send(http.MethodPost, "/api/totp/enable", map[string]string{"code": code}); st != http.StatusOK {
		t.Fatal(st, out)
	}
	if st, _ := b.send(http.MethodGet, "/api/vault/crypto-params", nil); st != http.StatusOK {
		t.Fatalf("onboarding after 2FA: %d", st)
	}
	if _, me := b.send(http.MethodGet, "/api/me", nil); me["needs_totp_setup"] != false || me["needs_vault_onboard"] != true {
		t.Fatalf("%v", me)
	}
}

func TestSSOAdmin(t *testing.T) {
	e, _ := newPolicyEnv(t, "json")
	p := newIdP(t)
	admin := e.browser().with(e.admin)
	for name, bad := range map[string]map[string]any{
		"no TLS":       {"issuer": "http://idp.example.com", "client_id": "x"},
		"no client":    {"issuer": "https://idp.example.com"},
		"open Google":  {"issuer": "https://accounts.google.com", "client_id": "x"},
		"not a URL":    {"issuer": "idp", "client_id": "x"},
		"other scheme": {"issuer": "file:///etc/passwd", "client_id": "x"},
	} {
		if code, _ := admin.send(http.MethodPut, "/api/admin/oidc", bad); code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, code)
		}
	}
	e.setSSO(p.config(nil))
	_, view := admin.send(http.MethodGet, "/api/admin/oidc", nil)
	if view["client_secret"] != "***" || view["redirect_uri"] != e.url+"/api/auth/oidc/callback" {
		t.Fatalf("%v", view)
	}
	// Saving the form again keeps the secret, but only for the same provider.
	e.setSSO(p.config(map[string]any{"client_secret": "***", "label": "Firma"}))
	if got := e.browser().sso(""); got != "/onboard" {
		t.Fatal(got)
	}
	evil := newIdP(t)
	for _, path := range []string{"/api/admin/oidc/test", "/api/admin/oidc"} {
		method := http.MethodPut
		if strings.HasSuffix(path, "test") {
			method = http.MethodPost
		}
		if code, _ := admin.send(method, path, evil.config(map[string]any{"client_secret": "***"})); code != http.StatusBadRequest {
			t.Errorf("%s sent the stored secret to another provider: %d", path, code)
		}
	}
	if code, _ := admin.send(http.MethodPost, "/api/admin/oidc/test", p.config(nil)); code != http.StatusOK {
		t.Error("test failed", code)
	}
	member := e.browser().with(e.user("berta").jar)
	if code, _ := member.send(http.MethodGet, "/api/admin/oidc", nil); code != http.StatusForbidden {
		t.Error("member may read the settings", code)
	}
	// An account created by SSO can be given a password, e.g. for the desktop app.
	anna, err := e.app.Vault.GetUserByUsername(context.Background(), e.tenant(), "anna")
	if err != nil {
		t.Fatal(err)
	}
	if code := e.post("/api/admin/users/"+string(anna.ID)+"/password", map[string]string{"reauth_password": testPW, "password": testPW}, e.admin); code != http.StatusOK {
		t.Fatal(code)
	}
	if e.post("/api/auth/login", map[string]string{"tenant_slug": "tenant", "username": "anna", "password": testPW}, newJar()) != http.StatusOK {
		t.Error("new password rejected")
	}
	if got := e.browser().sso(""); got != "/onboard" {
		t.Errorf("link lost: %s", got)
	}
	if code, _ := admin.send(http.MethodDelete, "/api/admin/oidc", nil); code != http.StatusOK {
		t.Fatal(code)
	}
	if got := e.browser().sso(""); got != "/login?sso_error=unavailable" {
		t.Fatal(got)
	}
	if len(e.audit("admin.oidc.update")) != 2 || len(e.audit("admin.oidc.delete")) != 1 {
		t.Error("audit entries missing")
	}
}
