package server_test

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/teamvault/teamvault/internal/bootstrap"
	"github.com/teamvault/teamvault/internal/cryptocore"
	"github.com/teamvault/teamvault/internal/server"
)

func TestAdminBackupRestoreAndMigratePreservesCiphertext(t *testing.T) {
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

	argon := cryptocore.Argon2Params{Time: 2, Memory: 19456, Threads: 1, KeyLen: 32}
	postJSON(t, ts.URL+"/api/setup/commit", map[string]any{
		"storage": map[string]string{"backend": "sqlite", "dsn": filepath.Join(dir, "v.db")},
		"tenant":  map[string]any{"name": "T", "slug": "t1", "recovery_mode": "user_kit"},
		"admin":   map[string]string{"username": "admin", "password": "Tk7#wQz-Lx92mRb4"},
		"argon2":  argon,
	}, nil)

	jar := &cookieJar{m: map[string]string{}}
	postJSON(t, ts.URL+"/api/auth/login", map[string]string{
		"tenant_slug": "t1", "username": "admin", "password": "Tk7#wQz-Lx92mRb4",
	}, jar)
	adminKP, _ := onboardUser(t, ts.URL, jar, []byte("admin-master-pw!"), argon)
	me := getJSONCookie(t, ts.URL+"/api/me", jar)
	adminUID, _ := me["user_id"].(string)

	dk := bytes.Repeat([]byte{7}, 32)
	env, err := cryptocore.SealDataKeyForRecipient(dk, adminKP.Public[:], 1)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := sealTest([]byte("t"), dk, 1)
	if err != nil {
		t.Fatal(err)
	}
	created := postJSONCookie(t, ts.URL+"/api/secrets", map[string]any{
		"title_ciphertext_b64": base64.StdEncoding.EncodeToString(sealed.Ciphertext),
		"title_nonce_b64":      base64.StdEncoding.EncodeToString(sealed.Nonce),
		"ciphertext_b64":       base64.StdEncoding.EncodeToString(sealed.Ciphertext),
		"nonce_b64":            base64.StdEncoding.EncodeToString(sealed.Nonce),
		"key_version":          1,
		"envelopes":            []map[string]any{envAPI(adminUID, env)},
	}, jar)
	sid, _ := created["id"].(string)
	if sid == "" {
		t.Fatal(created)
	}

	e := &policyEnv{t: t, app: app, url: ts.URL, admin: jar}
	raw := e.backup()
	if code, _ := e.restore(raw, "nope"); code < 400 {
		t.Fatalf("expected reject without RESTORE, got %d", code)
	}
	if code, ok := e.restore(raw, "RESTORE"); code != http.StatusOK || ok["status"] != "ok" {
		t.Fatal(code, ok)
	}
	postJSON(t, ts.URL+"/api/auth/login", map[string]string{"username": "admin", "password": testPW}, jar)
	got := getJSONCookie(t, ts.URL+"/api/secrets/"+sid, jar)
	if got["id"] != sid {
		t.Fatalf("secret lost after restore: %#v", got)
	}

	dst := filepath.Join(dir, "migrated.json")
	mig := postJSONCookie(t, ts.URL+"/api/admin/storage/migrate", map[string]string{
		"backend": "json", "dsn": dst, "confirm": "MIGRATE",
	}, jar)
	st, _ := mig["storage"].(map[string]any)
	if st["backend"] != "json" {
		t.Fatal(mig)
	}
	got2 := getJSONCookie(t, ts.URL+"/api/secrets/"+sid, jar)
	if got2["id"] != sid {
		t.Fatalf("secret lost after migrate: %#v", got2)
	}
	if st := getJSONCookie(t, ts.URL+"/api/admin/audit/verify", jar); st["ok"] != true {
		t.Fatalf("audit log after migration: %v", st)
	}
	if ev := e.items("/api/admin/audit?action=secret.create", policyUser{jar: jar}); len(ev) != 1 {
		t.Fatalf("audit log lost in migration: %v", ev)
	}
}
