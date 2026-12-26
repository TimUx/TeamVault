package server_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
)

// Audit S-04: a taken over session or an API key is not enough for changes to
// the whole instance, and neither to download all data.
func TestAdminChangesNeedConfirmation(t *testing.T) {
	e, _ := newPolicyEnv(t, "sqlite")
	bob := e.user("bob")
	other := postJSONCookie(t, e.url+"/api/admin/tenants", map[string]any{"name": "O", "slug": "other"}, e.admin)["id"].(string)
	raw := e.backup()
	postJSONCookie(t, e.url+"/api/admin/backups", map[string]any{}, e.admin)
	name := getJSONCookie(t, e.url+"/api/admin/backups", e.admin)["items"].([]any)[0].(map[string]any)["name"].(string)
	ldap := newFakeLDAP(t, nil).config("dc=corp")
	conn := postJSONCookie(t, e.url+"/api/admin/ldap/connections", ldap, e.admin)["id"].(string)
	key := postJSONCookie(t, e.url+"/api/admin/api-keys", map[string]any{"name": "k", "scopes": []string{"read", "vault", "admin"}}, e.admin)["token"].(string)
	js := func(v any) []byte { b, _ := json.Marshal(v); return b }
	sso := map[string]any{"enabled": false, "issuer": "https://sso.example.test", "client_id": "x", "client_secret": "y"}

	do := func(method, path string, body []byte, key, pw string) (int, string) {
		req, _ := http.NewRequest(method, e.url+path, bytes.NewReader(body))
		req.Header.Set("Origin", e.url)
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		} else {
			req.AddCookie(&http.Cookie{Name: "tv_session", Value: e.admin.m["tv_session"]})
		}
		if pw != "" {
			req.Header.Set("X-Reauth-Password", url.PathEscape(pw))
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var out struct{ Code string }
		_ = json.NewDecoder(res.Body).Decode(&out)
		return res.StatusCode, out.Code
	}
	for _, c := range []struct {
		method, path string
		body         []byte
		keys         bool // API keys are admitted
	}{
		{"GET", "/api/admin/backup", nil, true},
		{"GET", "/api/admin/backups/" + name, nil, true},
		{"POST", "/api/admin/backup/restore?confirm=RESTORE", raw, false},
		{"POST", "/api/admin/backups/" + name + "/restore", js(map[string]string{"confirm": "RESTORE"}), false},
		{"POST", "/api/admin/storage/migrate", js(map[string]string{"confirm": "MIGRATE", "backend": "json"}), false},
		{"POST", "/api/admin/api-keys", js(map[string]any{"name": "x", "scopes": []string{"admin"}}), false},
		{"PUT", "/api/admin/ldap", js(ldap), false},
		{"POST", "/api/admin/ldap/connections", js(ldap), false},
		{"DELETE", "/api/admin/ldap/connections/" + conn, nil, false},
		{"PUT", "/api/admin/oidc", js(sso), false},
		{"DELETE", "/api/admin/oidc", nil, false},
		{"PUT", "/api/admin/mail", js(map[string]any{"host": "mail.example.test"}), false},
		{"PUT", "/api/admin/policy", js(map[string]any{"session_hours": 1}), false},
		{"PUT", "/api/admin/trust", js(map[string]any{"ca_cert_pem": ""}), false},
		// Audit S-13
		{"POST", "/api/admin/users/" + bob.id + "/disable", js(map[string]any{}), true},
		{"POST", "/api/admin/tenants/" + other + "/disable", js(map[string]any{}), false},
		{"POST", "/api/admin/tenants/" + other + "/enable", js(map[string]any{}), false},
		{"PUT", "/api/admin/mail/templates", js(map[string]any{"invite_subject": "x"}), false},
		{"PUT", "/api/admin/public-access", js(map[string]any{"base_path": ""}), false},
		{"POST", "/api/admin/tenant/recovery", js(map[string]any{"recovery_mode": "user_kit"}), false},
		{"PUT", "/api/admin/tenant/settings", js(map[string]any{"totp_required": false}), false},
		// Audit S-16
		{"POST", "/api/admin/users", js(map[string]any{"username": "neu", "password": testPW}), true},
		{"POST", "/api/admin/tenants", js(map[string]any{"name": "N", "slug": "neu", "admin": map[string]string{"username": "chef"}}), false},
		{"PUT", "/api/admin/tenants/" + other + "/ldap", js(map[string]any{"allowed": true}), false},
	} {
		before := len(e.items("/api/admin/audit", policyUser{jar: e.admin}))
		if code, why := do(c.method, c.path, c.body, "", ""); code != http.StatusForbidden || why != "reauth_required" {
			t.Errorf("%s %s without proof: %d %q", c.method, c.path, code, why)
		}
		if code, _ := do(c.method, c.path, c.body, key, ""); (code == http.StatusOK) != c.keys || !c.keys && code != http.StatusForbidden {
			t.Errorf("%s %s with an API key: %d", c.method, c.path, code)
		}
		if after := len(e.items("/api/admin/audit", policyUser{jar: e.admin})); !c.keys && after != before {
			t.Errorf("%s %s: something was logged as done", c.method, c.path)
		}
	}
	if code, why := do("PUT", "/api/admin/mail", js(map[string]any{}), "", "falsches Passwort ü%"); code != http.StatusForbidden || why != "reauth_required" {
		t.Errorf("wrong password: %d %q", code, why)
	}
	if code, _ := do("PUT", "/api/admin/mail", js(map[string]any{}), "", testPW); code != http.StatusOK {
		t.Errorf("right password: %d", code)
	}
}
