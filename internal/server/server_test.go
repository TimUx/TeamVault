package server_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/teamvault/teamvault/internal/bootstrap"
	"github.com/teamvault/teamvault/internal/server"
)

func TestSetupCommitAndLoginHTTP(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte("s"), 32)
	app, err := bootstrap.Run(bootstrap.Options{DataDir: dir, UnlockKey: key})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.Vault.Close() })
	api := server.New(app)
	ts := httptest.NewServer(api.Handler())
	t.Cleanup(ts.Close)

	status := getJSON(t, ts.URL+"/api/setup/status")
	if status["initialized"] != false {
		t.Fatal(status)
	}
	hardwareScript, err := http.Get(ts.URL + "/offline-hardware.js")
	if err != nil {
		t.Fatal(err)
	}
	if hardwareScript.StatusCode != http.StatusOK {
		hardwareScript.Body.Close()
		t.Fatalf("offline hardware script: status %d", hardwareScript.StatusCode)
	}
	hardwareScript.Body.Close()

	body := map[string]any{
		"storage": map[string]string{"backend": "sqlite", "dsn": filepath.Join(dir, "v.db")},
		"tenant":  map[string]any{"name": "T", "slug": "t1", "recovery_mode": "user_kit", "escrow_allowed": false},
		"admin":   map[string]string{"username": "admin", "password": "Tk7#wQz-Lx92mRb4", "display_name": "A"},
		"argon2":  map[string]any{"Time": 2, "Memory": 19456, "Threads": 1, "KeyLen": 32},
	}
	postJSON(t, ts.URL+"/api/setup/commit", body, nil)

	status = getJSON(t, ts.URL+"/api/setup/status")
	if status["initialized"] != true {
		t.Fatal(status)
	}

	tenants := getJSONSlice(t, ts.URL+"/api/auth/tenants")
	if len(tenants) != 1 || tenants[0]["slug"] != "t1" || tenants[0]["name"] != "T" {
		t.Fatalf("auth tenants: %#v", tenants)
	}

	jar := &cookieJar{m: map[string]string{}}
	autoLogin := postJSON(t, ts.URL+"/api/auth/login", map[string]string{
		"username": "admin", "password": "Tk7#wQz-Lx92mRb4",
	}, jar)
	if autoLogin["tenant_slug"] != "t1" {
		t.Fatalf("single-tenant login: %#v", autoLogin)
	}
	login := postJSON(t, ts.URL+"/api/auth/login", map[string]string{
		"tenant_slug": "t1", "username": "admin", "password": "Tk7#wQz-Lx92mRb4",
	}, jar)
	if login["username"] != "admin" {
		t.Fatal(login)
	}
	if login["needs_vault_onboard"] != true {
		t.Fatal(login)
	}
	me := getJSONCookie(t, ts.URL+"/api/me", jar)
	if me["username"] != "admin" {
		t.Fatal(me)
	}
	ts.Close()
	_ = app.Vault.Close()
}

func getJSON(t *testing.T, url string) map[string]any {
	t.Helper()
	res, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(res.Body).Decode(&m)
	return m
}

func getJSONSlice(t *testing.T, url string) []map[string]any {
	t.Helper()
	res, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out []map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	if res.StatusCode >= 300 {
		t.Fatalf("%d %v", res.StatusCode, out)
	}
	return out
}

func getJSONCookie(t *testing.T, url string, jar *cookieJar) map[string]any {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	if c := jar.m["tv_session"]; c != "" {
		req.AddCookie(&http.Cookie{Name: "tv_session", Value: c})
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(res.Body).Decode(&m)
	if res.StatusCode >= 300 {
		t.Fatalf("%d %v", res.StatusCode, m)
	}
	return m
}

func postJSON(t *testing.T, rawURL string, body any, jar *cookieJar) map[string]any {
	t.Helper()
	b, _ := json.Marshal(body)
	if strings.HasSuffix(rawURL, "/api/setup/commit") {
		b = withoutSetupDefaults(t, b)
	}
	req, err := http.NewRequest(http.MethodPost, rawURL, bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	setTestOrigin(req)
	attachSetupTokenIfNeeded(t, req, body)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if jar != nil {
		for _, c := range res.Cookies() {
			jar.m[c.Name] = c.Value
		}
	}
	var m map[string]any
	_ = json.NewDecoder(res.Body).Decode(&m)
	if res.StatusCode >= 300 {
		t.Fatalf("%d %v", res.StatusCode, m)
	}
	return m
}

// withoutSetupDefaults keeps tests about other topics free of the 2FA and
// the backups that new instances start with; tests of the default set require_2fa themselves.
func withoutSetupDefaults(t *testing.T, raw []byte) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if _, set := m["require_2fa"]; !set {
		m["require_2fa"], m["auto_backup"] = false, false
	}
	out, _ := json.Marshal(m)
	return out
}

func setTestOrigin(req *http.Request) {
	u, err := url.Parse(req.URL.String())
	if err != nil || u.Host == "" {
		return
	}
	scheme := u.Scheme
	if scheme == "" {
		scheme = "http"
	}
	req.Header.Set("Origin", scheme+"://"+u.Host)
}

func attachSetupTokenIfNeeded(t *testing.T, req *http.Request, body any) {
	t.Helper()
	if !strings.Contains(req.URL.Path, "/api/setup/commit") {
		return
	}
	if req.Header.Get(bootstrap.SetupTokenHeader) != "" {
		return
	}
	dsn := extractStorageDSN(body)
	if dsn == "" {
		t.Fatal("setup commit test missing storage.dsn (needed to load setup token)")
	}
	tok, err := bootstrap.LoadSetupToken(filepath.Dir(dsn))
	if err != nil || tok == "" {
		t.Fatalf("load setup token from %s: %v", filepath.Dir(dsn), err)
	}
	req.Header.Set(bootstrap.SetupTokenHeader, tok)
}

func extractStorageDSN(body any) string {
	raw, err := json.Marshal(body)
	if err != nil {
		return ""
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return ""
	}
	st, _ := m["storage"].(map[string]any)
	if st == nil {
		return ""
	}
	dsn, _ := st["dsn"].(string)
	return dsn
}

type cookieJar struct{ m map[string]string }
