package server_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/teamvault/teamvault/internal/auth/password"
	"github.com/teamvault/teamvault/internal/bootstrap"
	"github.com/teamvault/teamvault/internal/server"
	"github.com/teamvault/teamvault/internal/store"
)

func newBareServer(t *testing.T) (string, *bootstrap.Result) {
	t.Helper()
	app, err := bootstrap.Run(bootstrap.Options{DataDir: t.TempDir(), UnlockKey: bytes.Repeat([]byte("b"), 32)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.Vault.Close() })
	ts := httptest.NewServer(server.New(app).Handler())
	t.Cleanup(ts.Close)
	return ts.URL, app
}

func acmeSetup(app *bootstrap.Result) map[string]any {
	return map[string]any{
		"storage": map[string]string{"backend": "sqlite", "dsn": filepath.Join(app.DataDir, "v.db")},
		"tenant":  map[string]any{"name": "Acme", "slug": "acme"},
		"admin":   map[string]string{"username": "admin", "password": password.TestLocalPassword},
		"argon2":  map[string]any{"Time": 2, "Memory": 19456, "Threads": 1, "KeyLen": 32},
	}
}

func newReadyServer(t *testing.T) (string, *cookieJar, *bootstrap.Result) {
	t.Helper()
	url, app := newBareServer(t)
	postJSON(t, url+"/api/setup/commit", acmeSetup(app), nil)
	jar := &cookieJar{m: map[string]string{}}
	postJSON(t, url+"/api/auth/login", map[string]string{"tenant_slug": "acme", "username": "admin", "password": password.TestLocalPassword}, jar)
	return url, jar, app
}

func TestNewInstanceIsSecureByDefault(t *testing.T) {
	url, app := newBareServer(t)
	body := acmeSetup(app)
	body["require_2fa"] = nil // as if the field were missing
	postJSON(t, url+"/api/setup/commit", body, nil)
	jar := &cookieJar{m: map[string]string{}}
	res := postJSON(t, url+"/api/auth/login", map[string]string{"tenant_slug": "acme", "username": "admin", "password": password.TestLocalPassword}, jar)
	if res["needs_totp_setup"] != true || res["needs_password_change"] != false {
		t.Fatalf("%v", res)
	}
	setup := postJSONCookie(t, url+"/api/totp/setup", map[string]any{}, jar)
	code, err := totp.GenerateCode(setup["secret"].(string), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	postJSONCookie(t, url+"/api/totp/enable", map[string]string{"code": code}, jar)
	pol := getJSONCookie(t, url+"/api/admin/policy", jar)
	if pol["totp_required"] != true || pol["auto_backup_hours"] != float64(24) {
		t.Fatalf("%v", pol)
	}
}

func TestOneTimePassword(t *testing.T) {
	url, admin, _ := newReadyServer(t)
	const own = "Vq8!sNw2-Hr5tKd0"
	st, body := postJSONCookieStatus(t, url+"/api/admin/users", map[string]string{"username": "berta", "password": "Willkommen-2026!"}, admin)
	if st != http.StatusBadRequest || !strings.Contains(body["error"].(string), "leicht zu erraten") {
		t.Fatalf("weak password: %d %v", st, body)
	}
	st, body = postJSONCookieStatus(t, url+"/api/admin/users", map[string]string{"username": "berta", "password": password.TestLocalPassword}, admin)
	if st != http.StatusOK {
		t.Fatalf("%d %v", st, body)
	}
	id := body["id"].(string)
	login := func(pw string) (*cookieJar, map[string]any) {
		jar := &cookieJar{m: map[string]string{}}
		return jar, postJSON(t, url+"/api/auth/login", map[string]string{"tenant_slug": "acme", "username": "berta", "password": pw}, jar)
	}
	jar, res := login(password.TestLocalPassword)
	if res["needs_password_change"] != true {
		t.Fatalf("%v", res)
	}
	if st, body := getJSONCookieStatus(t, url+"/api/secrets", jar); st != http.StatusForbidden || body["code"] != "password_change_required" {
		t.Fatalf("open with one-time password: %d %v", st, body)
	}
	change := func(jar *cookieJar, cur, neu string) int {
		st, _ := postJSONCookieStatus(t, url+"/api/me/password", map[string]string{"current_password": cur, "new_password": neu}, jar)
		return st
	}
	if st := change(jar, password.TestLocalPassword, password.TestLocalPassword); st != http.StatusBadRequest {
		t.Fatalf("same password accepted: %d", st)
	}
	postJSONCookie(t, url+"/api/me/password", map[string]string{"current_password": password.TestLocalPassword, "new_password": own}, jar)
	if me := getJSONCookie(t, url+"/api/me", jar); me["needs_password_change"] != false {
		t.Fatalf("%v", me)
	}
	getJSONCookieStatus(t, url+"/api/me", jar)
	if _, res := login(own); res["needs_password_change"] != false {
		t.Fatalf("%v", res)
	}
	// A reset by an admin starts over, a new own password does not.
	putJSONCookie(t, url+"/api/admin/users/"+id, map[string]any{"reauth_password": testPW, "display_name": "Berta", "password": password.TestLocalPassword}, admin)
	if _, res := login(password.TestLocalPassword); res["needs_password_change"] != true {
		t.Fatalf("%v", res)
	}
}

func TestFailedLoginsDelayAndNotice(t *testing.T) {
	url, _, _ := newReadyServer(t)
	try := func(slug, user, pw string) (int, map[string]any) {
		return postJSONCookieStatus(t, url+"/api/auth/login", map[string]string{"tenant_slug": slug, "username": user, "password": pw}, &cookieJar{m: map[string]string{}})
	}
	// The test's own address has signed in before and is counted separately.
	for _, c := range []struct{ slug, user string }{{"acme", "admin"}, {"acme", "nobody"}} {
		for i := 0; i < 5; i++ {
			if st, body := try(c.slug, c.user, "wrong"); st != http.StatusUnauthorized {
				t.Fatalf("%s #%d: %d %v", c.user, i, st, body)
			}
		}
		st, body := try(c.slug, c.user, password.TestLocalPassword)
		if st != http.StatusTooManyRequests || body["code"] != "login_wait" || body["retry_after"].(float64) < 1 {
			t.Fatalf("%s: %d %v", c.user, st, body)
		}
	}
	// Leaving out the organisation is no way around it.
	if st, body := try("", "admin", password.TestLocalPassword); st != http.StatusTooManyRequests {
		t.Fatalf("tenantless: %d %v", st, body)
	}
}

func TestFailedLoginsAreShownOnce(t *testing.T) {
	url, _, _ := newReadyServer(t)
	login := func(pw string) map[string]any {
		jar := &cookieJar{m: map[string]string{}}
		body := map[string]string{"tenant_slug": "acme", "username": "admin", "password": pw}
		if pw != password.TestLocalPassword {
			postJSONCookieStatus(t, url+"/api/auth/login", body, jar)
			return nil
		}
		postJSON(t, url+"/api/auth/login", body, jar)
		return getJSONCookie(t, url+"/api/me", jar)
	}
	login("wrong")
	login("wrong")
	n, _ := login(password.TestLocalPassword)["failed_logins"].(map[string]any)
	if n["count"] != float64(2) || n["last_at"] == "" {
		t.Fatalf("%v", n)
	}
	if n := login(password.TestLocalPassword)["failed_logins"]; n != nil {
		t.Fatalf("shown again: %v", n)
	}
}

func TestPasskeyPolicy(t *testing.T) {
	url, admin, app := newReadyServer(t)
	for value, want := range map[string]int{"admins": http.StatusBadRequest, "sometimes": http.StatusBadRequest, "": http.StatusOK} {
		pol := getJSONCookie(t, url+"/api/admin/policy", admin)
		pol["passkey_required"] = value
		if st, body := putJSONCookieStatus(t, url+"/api/admin/policy", pol, admin); st != want {
			t.Fatalf("%q: %d %v", value, st, body)
		}
	}
	me := getJSONCookie(t, url+"/api/me", admin)
	cred := store.WebAuthnCredential{
		ID: "wa1", TenantID: store.TenantID(me["tenant_id"].(string)), UserID: store.UserID(me["user_id"].(string)),
		CredentialID: []byte("x"), PublicKey: []byte("y"), Name: "Key", CreatedAt: time.Now(),
	}
	if err := app.Vault.PutWebAuthnCredential(context.Background(), cred); err != nil {
		t.Fatal(err)
	}
	pol := getJSONCookie(t, url+"/api/admin/policy", admin)
	pol["passkey_required"] = "admins"
	putJSONCookie(t, url+"/api/admin/policy", pol, admin)
	login := func(user string) (int, map[string]any) {
		st, body := postJSONCookieStatus(t, url+"/api/auth/login", map[string]string{"tenant_slug": "acme", "username": user, "password": password.TestLocalPassword}, &cookieJar{m: map[string]string{}})
		return st, body
	}
	if st, body := login("admin"); st != http.StatusForbidden || body["code"] != "passkey_required" {
		t.Fatalf("password still accepted: %d %v", st, body)
	}
	if st, _ := deleteJSONCookie(t, url+"/api/webauthn/credentials/wa1", admin); st != http.StatusConflict {
		t.Fatalf("last passkey removed: %d", st)
	}
	id := postJSONCookie(t, url+"/api/admin/users", map[string]string{"username": "berta", "password": password.TestLocalPassword}, admin)["id"].(string)
	if st, body := login("berta"); st != http.StatusOK || body["needs_passkey_setup"] != false {
		t.Fatalf("members are not covered: %d %v", st, body)
	}
	putJSONCookie(t, url+"/api/admin/users/"+id, map[string]any{"reauth_password": testPW, "display_name": "Berta", "roles": []string{"tenant_admin"}}, admin)
	jar := &cookieJar{m: map[string]string{}}
	res := postJSON(t, url+"/api/auth/login", map[string]string{"tenant_slug": "acme", "username": "berta", "password": password.TestLocalPassword}, jar)
	if res["needs_passkey_setup"] != true {
		t.Fatalf("%v", res)
	}
	if st, body := getJSONCookieStatus(t, url+"/api/vault/crypto-params", jar); st != http.StatusForbidden || body["code"] != "passkey_setup_required" {
		t.Fatalf("%d %v", st, body)
	}
	if st, body := postJSONCookieStatus(t, url+"/api/webauthn/register/begin", map[string]string{"reauth_password": password.TestLocalPassword}, jar); st != http.StatusOK {
		t.Fatalf("cannot register a passkey: %d %v", st, body)
	}
	t.Setenv("TEAMVAULT_IGNORE_PASSKEY_POLICY", "1")
	if st, body := login("admin"); st != http.StatusOK || body["needs_passkey_setup"] != false {
		t.Fatalf("no way back in: %d %v", st, body)
	}
}

func TestResetPasswordPausesAPIKeys(t *testing.T) {
	url, admin, app := newReadyServer(t)
	token := postJSONCookie(t, url+"/api/admin/api-keys", map[string]any{"name": "k", "scopes": []string{"read"}}, admin)["token"].(string)
	me := getJSONCookie(t, url+"/api/me", admin)
	set := func(must bool) {
		u, err := app.Vault.GetUser(context.Background(), store.TenantID(me["tenant_id"].(string)), store.UserID(me["user_id"].(string)))
		if err != nil {
			t.Fatal(err)
		}
		u.MustChangePassword = must
		if err := app.Vault.UpsertUser(context.Background(), *u); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		must bool
		want int
	}{{false, http.StatusOK}, {true, http.StatusForbidden}, {false, http.StatusOK}} {
		set(c.must)
		req, _ := http.NewRequest(http.MethodGet, url+"/api/vault/status", nil) // needs no onboarded vault
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != c.want {
			t.Fatalf("must change %v: %d", c.must, resp.StatusCode)
		}
	}
}
