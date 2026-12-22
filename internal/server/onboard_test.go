package server_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/teamvault/teamvault/internal/bootstrap"
	"github.com/teamvault/teamvault/internal/cryptocore"
	"github.com/teamvault/teamvault/internal/server"
)

func TestOnboardAndTOTP(t *testing.T) {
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

	postJSON(t, ts.URL+"/api/setup/commit", map[string]any{
		"storage": map[string]string{"backend": "sqlite", "dsn": filepath.Join(dir, "v.db")},
		"tenant":  map[string]any{"name": "T", "slug": "t1", "recovery_mode": "user_kit"},
		"admin":   map[string]string{"username": "admin", "password": "Tk7#wQz-Lx92mRb4"},
		"argon2":  map[string]any{"Time": 1, "Memory": 8192, "Threads": 1, "KeyLen": 32},
	}, nil)

	jar := &cookieJar{m: map[string]string{}}
	postJSON(t, ts.URL+"/api/auth/login", map[string]string{
		"tenant_slug": "t1", "username": "admin", "password": "Tk7#wQz-Lx92mRb4",
	}, jar)

	// Simulate client onboarding with Go cryptocore
	pw := []byte("vault-master-pw!")
	kp, sealed, err := cryptocore.CreateIdentity(pw, cryptocore.Argon2Params{Time: 1, Memory: 8192, Threads: 1, KeyLen: 32})
	if err != nil {
		t.Fatal(err)
	}
	kit := bytes.Repeat([]byte("r"), 32)
	rec, err := cryptocore.SealPrivateKeyWithRecoveryKey(kp.Private[:], kit, cryptocore.Argon2Params{Time: 1, Memory: 8192, Threads: 1, KeyLen: 32})
	if err != nil {
		t.Fatal(err)
	}
	postJSONCookie(t, ts.URL+"/api/vault/onboard", map[string]any{
		"public_key_b64":                     base64.StdEncoding.EncodeToString(kp.Public[:]),
		"encrypted_private_key_b64":          base64.StdEncoding.EncodeToString(sealed.Ciphertext),
		"encrypted_private_key_nonce_b64":    base64.StdEncoding.EncodeToString(sealed.Nonce),
		"salt_b64":                           base64.StdEncoding.EncodeToString(sealed.Salt),
		"encrypted_private_key_recovery_b64": base64.StdEncoding.EncodeToString(rec.Ciphertext),
		"recovery_nonce_b64":                 base64.StdEncoding.EncodeToString(rec.Nonce),
		"recovery_salt_b64":                  base64.StdEncoding.EncodeToString(rec.Salt),
		"argon2":                             map[string]any{"Time": 1, "Memory": 8192, "Threads": 1, "KeyLen": 32},
	}, jar)

	me := getJSONCookie(t, ts.URL+"/api/me", jar)
	if me["needs_vault_onboard"] != false {
		t.Fatalf("me=%v", me)
	}

	setup := postJSONCookie(t, ts.URL+"/api/totp/setup", map[string]any{}, jar)
	secret, _ := setup["secret"].(string)
	if secret == "" {
		t.Fatal(setup)
	}
	if qr, _ := setup["qr_data_url"].(string); qr == "" || len(qr) < 64 {
		t.Fatalf("missing qr_data_url: %v", setup)
	}
	code, err := totp.GenerateCode(secret, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	enable := postJSONCookie(t, ts.URL+"/api/totp/enable", map[string]string{"code": code}, jar)
	if enable["status"] != "enabled" {
		t.Fatalf("enable: %v", enable)
	}
	me2 := getJSONCookie(t, ts.URL+"/api/me", jar)
	if me2["totp_enabled"] != true {
		t.Fatalf("me after enable: %v", me2)
	}
	// verify setup stored
	keys := getJSONCookie(t, ts.URL+"/api/vault/keys", jar)
	if keys["public_key_b64"] == "" {
		t.Fatal(keys)
	}
	if keys["encrypted_private_key_recovery_b64"] == "" || keys["recovery_nonce_b64"] == "" || keys["recovery_salt_b64"] == "" {
		t.Fatalf("expected recovery material in keys response, got %#v", keys)
	}
	if keys["kdf_params_stored"] != true {
		t.Fatalf("expected stored kdf params, got %#v", keys["kdf_params_stored"])
	}
	argonOut, _ := keys["argon2"].(map[string]any)
	if argonOut == nil {
		t.Fatalf("keys missing argon2: %#v", keys)
	}
	ts.Close()
	_ = app.Vault.Close()
}

func TestVaultKeysOmitsRecoveryMaterialForAdminEscrow(t *testing.T) {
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

	postJSON(t, ts.URL+"/api/setup/commit", map[string]any{
		"storage": map[string]string{"backend": "sqlite", "dsn": filepath.Join(dir, "v.db")},
		"tenant":  map[string]any{"name": "T", "slug": "t1", "recovery_mode": "admin_escrow"},
		"admin":   map[string]string{"username": "admin", "password": "Tk7#wQz-Lx92mRb4"},
		"argon2":  map[string]any{"Time": 1, "Memory": 8192, "Threads": 1, "KeyLen": 32},
	}, nil)

	jar := &cookieJar{m: map[string]string{}}
	postJSON(t, ts.URL+"/api/auth/login", map[string]string{
		"tenant_slug": "t1", "username": "admin", "password": "Tk7#wQz-Lx92mRb4",
	}, jar)

	postJSONCookie(t, ts.URL+"/api/admin/tenant/escrow-pubkey", map[string]any{
		"public_key_b64": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)),
	}, jar)

	pw := []byte("vault-master-pw!")
	kp, sealed, err := cryptocore.CreateIdentity(pw, cryptocore.Argon2Params{Time: 1, Memory: 8192, Threads: 1, KeyLen: 32})
	if err != nil {
		t.Fatal(err)
	}
	postJSONCookie(t, ts.URL+"/api/vault/onboard", map[string]any{
		"public_key_b64":                  base64.StdEncoding.EncodeToString(kp.Public[:]),
		"encrypted_private_key_b64":       base64.StdEncoding.EncodeToString(sealed.Ciphertext),
		"encrypted_private_key_nonce_b64": base64.StdEncoding.EncodeToString(sealed.Nonce),
		"salt_b64":                        base64.StdEncoding.EncodeToString(sealed.Salt),
		"escrow_envelope_b64":             base64.StdEncoding.EncodeToString([]byte("escrow-envelope")),
		"argon2":                          map[string]any{"Time": 1, "Memory": 8192, "Threads": 1, "KeyLen": 32},
	}, jar)

	keys := getJSONCookie(t, ts.URL+"/api/vault/keys", jar)
	if keys["public_key_b64"] == "" {
		t.Fatal(keys)
	}
	if _, ok := keys["encrypted_private_key_recovery_b64"]; ok {
		t.Fatalf("recovery material must be omitted for admin_escrow mode, got %#v", keys)
	}
	if _, ok := keys["recovery_nonce_b64"]; ok {
		t.Fatalf("recovery nonce must be omitted for admin_escrow mode, got %#v", keys)
	}
	if _, ok := keys["recovery_salt_b64"]; ok {
		t.Fatalf("recovery salt must be omitted for admin_escrow mode, got %#v", keys)
	}
}

func postJSONCookie(t *testing.T, url string, body any, jar *cookieJar) map[string]any {
	t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, url, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	setTestOrigin(req)
	if c := jar.m["tv_session"]; c != "" {
		req.AddCookie(&http.Cookie{Name: "tv_session", Value: c})
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	for _, c := range res.Cookies() {
		jar.m[c.Name] = c.Value
	}
	var m map[string]any
	_ = json.NewDecoder(res.Body).Decode(&m)
	if res.StatusCode >= 300 {
		t.Fatalf("%d %v", res.StatusCode, m)
	}
	if base, ok := strings.CutSuffix(url, "/api/admin/users"); ok {
		replaceOneTimePassword(t, base, body, jar)
	}
	return m
}

// replaceOneTimePassword signs a new user in for the first time. Tests go on
// with the password they chose, so it is changed twice.
func replaceOneTimePassword(t *testing.T, base string, created any, admin *cookieJar) {
	t.Helper()
	raw, _ := json.Marshal(created)
	var u struct{ Username, Password string }
	_ = json.Unmarshal(raw, &u)
	if u.Password == "" {
		return
	}
	me := getJSONCookie(t, base+"/api/me", admin)
	jar := &cookieJar{m: map[string]string{}}
	postJSON(t, base+"/api/auth/login", map[string]any{"tenant_slug": me["tenant_slug"], "username": u.Username, "password": u.Password}, jar)
	other := u.Password + "+x"
	postJSONCookie(t, base+"/api/me/password", map[string]string{"current_password": u.Password, "new_password": other}, jar)
	postJSONCookie(t, base+"/api/me/password", map[string]string{"current_password": other, "new_password": u.Password}, jar)
}
