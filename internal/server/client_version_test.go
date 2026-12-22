package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/teamvault/teamvault/internal/buildinfo"
	"github.com/teamvault/teamvault/internal/server"
	"github.com/teamvault/teamvault/internal/store"
)

func setServerVersion(t *testing.T, v string) {
	t.Helper()
	old := buildinfo.Version
	buildinfo.Version = v
	t.Cleanup(func() { buildinfo.Version = old })
}

// as sends a request the way a client of the given version does.
func (e *policyEnv) as(client, bearer string, jar *cookieJar, method, path string, body any) (int, map[string]any) {
	e.t.Helper()
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest(method, e.url+path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	setTestOrigin(req)
	if client != "" {
		req.Header.Set(server.ClientHeader, client)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if jar != nil {
		req.AddCookie(&http.Cookie{Name: "tv_session", Value: jar.m["tv_session"]})
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func (e *policyEnv) setMin(client string, policy map[string]any) {
	e.t.Helper()
	if code, out := e.as(client, "", e.admin, http.MethodPut, "/api/admin/policy", policy); code != http.StatusOK {
		e.t.Fatalf("set policy %v: %d %v", policy, code, out)
	}
}

func TestMinimumClientVersion(t *testing.T) {
	setServerVersion(t, "v1.5.43")
	e, admin := newPolicyEnv(t, "sqlite")
	login := map[string]string{"tenant_slug": "tenant", "username": "admin", "password": "Tk7#wQz-Lx92mRb4"}
	expect := func(client string, want int) {
		t.Helper()
		if code, out := e.as(client, "", admin.jar, http.MethodGet, "/api/secrets", nil); code != want {
			t.Fatalf("%q with session: got %d, want %d (%v)", client, code, want, out)
		}
		if code, out := e.as(client, "", nil, http.MethodPost, "/api/auth/login", login); code != want {
			t.Fatalf("%q login: got %d, want %d (%v)", client, code, want, out)
		}
	}
	if _, list := e.as("", "", admin.jar, http.MethodGet, "/api/secrets", nil); list["items"] == nil {
		t.Fatalf("empty vault must be an empty list: %v", list)
	}
	// Off by default: an update must not lock anybody out.
	expect("", http.StatusOK)

	e.setMin("", map[string]any{"min_client_version": "v1.5.42"})
	for client, want := range map[string]int{
		"": 426, "desktop/1.5.41": 426, "desktop/dev": 426, "extension/0.10.0": 426, "garbage": 426,
		"desktop/1.5.42": 200, "cli/v1.5.42": 200, "web/v1.5.43": 200, "extension/2.0.0": 200,
	} {
		expect(client, want)
	}
	code, out := e.as("desktop/1.5.41", "", admin.jar, http.MethodGet, "/api/me", nil)
	if code != 426 || out["code"] != "client_outdated" || out["min_client_version"] != "1.5.42" {
		t.Fatalf("answer: %d %v", code, out)
	}
	// What an outdated client needs for the update stays available.
	for _, path := range []string{"/api/version", "/api/client-downloads", "/api/health", "/api/public/config", "/app", "/app.js"} {
		if code, _ := e.as("", "", nil, http.MethodGet, path, nil); code != http.StatusOK {
			t.Fatalf("%s: got %d, want 200", path, code)
		}
	}
	if _, v := e.as("", "", nil, http.MethodGet, "/api/version", nil); v["min_client_version"] != "1.5.42" {
		t.Fatalf("version info: %v", v)
	}
	if _, p := e.as("web/1.5.43", "", admin.jar, http.MethodGet, "/api/policy/client", nil); p["min_client_version"] != "1.5.42" {
		t.Fatalf("client policy: %v", p)
	}

	// Admin clients that do not know the field keep it; bad values are refused.
	e.setMin("web/1.5.43", map[string]any{"totp_required": false})
	expect("desktop/1.5.41", 426)
	for _, bad := range []string{"newest", "1.5.x", "1.5.44"} {
		if code, _ := e.as("web/1.5.43", "", admin.jar, http.MethodPut, "/api/admin/policy", map[string]any{"min_client_version": bad}); code != http.StatusBadRequest {
			t.Fatalf("min %q: got %d, want 400", bad, code)
		}
	}

	e.setMin("web/1.5.43", map[string]any{"min_client_version": "server"})
	expect("desktop/1.5.42", 426)
	expect("desktop/1.5.43", 200)

	// After a server downgrade its own web UI must keep working.
	e.setMin("web/1.5.43", map[string]any{"min_client_version": "1.5.43"})
	setServerVersion(t, "1.5.40")
	expect("web/1.5.40", 200)
	expect("desktop/1.5.39", 426)
	// A build without a release number cannot offer clients that pass.
	setServerVersion(t, "dev")
	expect("web/dev", 200)
	setServerVersion(t, "1.5.43")
	e.setMin("web/1.5.43", map[string]any{"min_client_version": ""})
	expect("", 200)
}

func TestMinimumClientVersionAPIKeys(t *testing.T) {
	setServerVersion(t, "1.5.43")
	e, admin := newPolicyEnv(t, "sqlite")
	created := postJSONCookie(t, e.url+"/api/admin/api-keys", map[string]any{"name": "script", "scopes": []string{"read"}}, admin.jar)
	key, _ := created["token"].(string)
	if key == "" {
		t.Fatalf("no token in %v", created)
	}
	get := func(client string, jar *cookieJar, want int) {
		t.Helper()
		if code, out := e.as(client, key, jar, http.MethodGet, "/api/secrets", nil); code != want {
			t.Fatalf("%q with API key: got %d, want %d (%v)", client, code, want, out)
		}
	}
	missing := func() int {
		t.Helper()
		me := getJSONClient(t, e, admin.jar)
		n := 0
		events, err := e.app.Vault.ListAudit(context.Background(), store.TenantID(me), store.AuditQuery{Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		for _, ev := range events {
			if ev.Action == "client.version.missing" {
				n++
			}
		}
		return n
	}
	get("", nil, 200)
	if missing() != 0 {
		t.Fatal("audited without a minimum version")
	}
	e.setMin("", map[string]any{"min_client_version": "1.5.42"})
	get("", nil, 200)
	get("", nil, 200)
	if n := missing(); n != 1 {
		t.Fatalf("audit entries: %d, want 1 per key and day", n)
	}
	get("cli/1.5.41", nil, 426)
	get("cli/1.5.42", nil, 200)
	get("", admin.jar, 426) // a session cookie is not covered by the exemption
	e.setMin("web/1.5.43", map[string]any{"client_version_api_keys": true})
	get("", nil, 426)
}

func getJSONClient(t *testing.T, e *policyEnv, jar *cookieJar) string {
	t.Helper()
	_, me := e.as("web/"+buildinfo.Version, "", jar, http.MethodGet, "/api/me", nil)
	id, _ := me["tenant_id"].(string)
	return id
}
