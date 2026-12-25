package backend

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/teamvault/teamvault/internal/cryptocore"
)

const testOrigin = "https://vault.example.test"

func sealTestCache(t *testing.T, user string, synced time.Time, days int) OfflineCacheEnvelope {
	t.Helper()
	cache, err := SealOfflineSnapshot(OfflineSnapshot{
		TenantID: "t1", TenantSlug: "acme", UserID: user, Username: user, SyncedAt: synced,
	}, bytes.Repeat([]byte{3}, 32), testOrigin, "ANY", days)
	if err != nil {
		t.Fatal(err)
	}
	return cache
}

func TestClientPolicyDefaultsRangesAndPersistence(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	if got := LoadClientPolicy(testOrigin); got != DefaultClientPolicy() {
		t.Fatalf("unknown server policy = %+v", got)
	}
	answer := `{"unlock_idle_seconds":600,"clipboard_clear_seconds":20,"offline_retention_days":7,"block_printing":false}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(answer)) }))
	defer server.Close()
	c, err := NewClient(server.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	want := ClientPolicy{IdleSeconds: 600, ClipboardSeconds: 20, RetentionDays: 7, LockOnMinimize: true, LockOnScreenLock: true}
	if got, err := FetchClientPolicy(c); err != nil || got != want {
		t.Fatalf("fetched %+v, %v", got, err)
	}
	if got := LoadClientPolicy(server.URL); got != want {
		t.Fatalf("stored policy = %+v", got)
	}
	if got := LoadClientPolicy(testOrigin); got != DefaultClientPolicy() {
		t.Fatalf("policy leaked to another server: %+v", got)
	}
	answer = `{"unlock_idle_seconds":0,"clipboard_clear_seconds":-1,"offline_retention_days":9999}`
	if got, err := FetchClientPolicy(c); err != nil || got != DefaultClientPolicy() {
		t.Fatalf("out-of-range values accepted: %+v, %v", got, err)
	}
}

func TestOfflineRetentionDeletesOnlyExpiredCopies(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	day := 24 * time.Hour
	now := time.Now().UTC()
	for user, cache := range map[string]OfflineCacheEnvelope{
		"fresh":   sealTestCache(t, "fresh", now.Add(-6*day), 7),
		"expired": sealTestCache(t, "expired", now.Add(-8*day), 7),
		"long":    sealTestCache(t, "long", now.Add(-60*day), 90),
	} {
		if err := SaveOfflineCache(cache); err != nil {
			t.Fatalf("%s: %v", user, err)
		}
	}
	corrupt, _ := offlineSnapshotPath("acme", "corrupt")
	oldCorrupt, _ := offlineSnapshotPath("acme", "oldcorrupt")
	for _, p := range []string{corrupt, oldCorrupt} {
		if err := os.WriteFile(p, []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := now.Add(-31 * day)
	if err := os.Chtimes(oldCorrupt, old, old); err != nil {
		t.Fatal(err)
	}
	if err := SaveSettings(Settings{ServerURL: testOrigin}); err != nil {
		t.Fatal(err)
	}

	exists := func(user string) bool {
		p, _ := offlineSnapshotPath("acme", user)
		_, err := os.Stat(p)
		return err == nil
	}
	check := func(want map[string]bool) {
		t.Helper()
		if err := PurgeExpiredOfflineCaches(); err != nil {
			t.Fatal(err)
		}
		for user, w := range want {
			if exists(user) != w {
				t.Fatalf("%s exists = %v, want %v", user, !w, w)
			}
		}
	}
	// "long" was sealed for 90 days, but the policy in force allows 30.
	check(map[string]bool{"fresh": true, "expired": false, "long": false, "corrupt": true, "oldcorrupt": false})
	if s, err := LoadSettings(); err != nil || s.ServerURL != testOrigin {
		t.Fatalf("purge touched other files: %+v, %v", s, err)
	}

	// A period shortened later also applies to existing copies.
	p := DefaultClientPolicy()
	p.RetentionDays = 5
	if err := saveClientPolicy(testOrigin, p); err != nil {
		t.Fatal(err)
	}
	check(map[string]bool{"fresh": false})

	// A longer period does not extend a copy beyond its authenticated end.
	p.RetentionDays = 365
	if err := saveClientPolicy(testOrigin, p); err != nil {
		t.Fatal(err)
	}
	if !sealTestCache(t, "x", now.Add(-8*day), 7).Expired() {
		t.Fatal("longer policy revived an expired copy")
	}
}

func TestOfflineRetentionIsAuthenticated(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	cache := sealTestCache(t, "u", time.Now().UTC(), 7)
	if _, err := OpenOfflineSnapshot(cache, bytes.Repeat([]byte{3}, 32), testOrigin, "t1", "u"); err != nil {
		t.Fatal(err)
	}
	created, _ := time.Parse(time.RFC3339Nano, cache.CreatedAt)
	cache.ExpiresAt = created.Add(20 * 24 * time.Hour).Format("2006-01-02T15:04:05.000Z")
	if _, err := OpenOfflineSnapshot(cache, bytes.Repeat([]byte{3}, 32), testOrigin, "t1", "u"); err == nil {
		t.Fatal("manipulated expiry opened the copy")
	}
	for _, days := range []int{0, 366} {
		if _, err := SealOfflineSnapshot(OfflineSnapshot{TenantID: "t", TenantSlug: "t", UserID: "u", Username: "u"},
			bytes.Repeat([]byte{3}, 32), testOrigin, "ANY", days); err == nil {
			t.Fatalf("retention of %d days accepted", days)
		}
	}
}

func TestErrorsAreClassifiedAndReadable(t *testing.T) {
	status, body := http.StatusOK, `{}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	c, _ := NewClient(server.URL, "")
	for _, tc := range []struct {
		status           int
		body, path, code string
		want             string
	}{
		{401, `{"error":"not authenticated"}`, "/api/me", "unauthorized", "abgelaufen"},
		{503, `<html>bad</html>`, "/api/me", "unreachable", "nicht verfügbar"},
		{503, `{"error":"Der Verzeichnisdienst (LDAP) ist nicht erreichbar.","code":"ldap_down"}`, "/api/auth/login", "", "Verzeichnisdienst"},
		{403, `{"error":"nope"}`, "/api/me", "", "Keine Berechtigung"},
		{500, `{"error":"boom"}`, "/api/me", "", "boom"},
		{200, `<html>login</html>`, "/api/me", "", "kein TeamVault-Server"},
	} {
		status, body = tc.status, tc.body
		_, err := c.GetJSON(tc.path)
		if err == nil || ErrorCode(err) != tc.code || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("HTTP %d: code %q, %v", tc.status, ErrorCode(err), err)
		}
	}
	status, body = 200, `{}`
	if err := c.CheckServer(); !errors.Is(err, errNotTeamVault) {
		t.Fatalf("foreign server accepted: %v", err)
	}
	status = 401
	if _, err := Login(c, "", "u", "p", "", false); err == nil || !strings.Contains(err.Error(), "Anmeldung fehlgeschlagen") {
		t.Fatalf("login error: %v", err)
	}
	server.Close()
	if err := c.CheckServer(); ErrorCode(err) != "unreachable" || strings.Contains(err.Error(), "dial tcp") {
		t.Fatalf("closed server: %v", err)
	}
	c, _ = NewClient("https://does-not-exist.invalid", "")
	if err := c.CheckServer(); ErrorCode(err) != "unreachable" {
		t.Fatalf("unknown host: %v", err)
	}
	tlsServer := httptest.NewTLSServer(http.NotFoundHandler())
	defer tlsServer.Close()
	c, _ = NewClient(tlsServer.URL, "")
	if err := c.CheckServer(); ErrorCode(err) != "unreachable" || !strings.Contains(err.Error(), "Zertifikat") {
		t.Fatalf("untrusted certificate: %v", err)
	}
}

// A lost connection must surface as an error, never as an empty or partial list.
func TestListSecretsReportsLostConnection(t *testing.T) {
	kp, _ := cryptocore.GenerateKeyPair()
	fixture := encryptedListFixture(t, kp, "s1", "One", "me", "private")
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/secrets", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{fixture}, "total": 1})
	})
	mux.HandleFunc("GET /api/secrets/{id}", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) })
	server := httptest.NewServer(mux)
	defer server.Close()
	s := newTestSession(t, server, kp, "me")
	if rows, err := s.ListSecrets(); !IsUnreachable(err) || rows != nil {
		t.Fatalf("got %+v, %v", rows, err)
	}
	s.Lock()
	if _, err := s.ListSecrets(); !errors.Is(err, ErrLocked) {
		t.Fatalf("locked session: %v", err)
	}
}

func TestUpdateSecretKeepsUnknownFields(t *testing.T) {
	kp, _ := cryptocore.GenerateKeyPair()
	dk, _ := cryptocore.GenerateDataKey()
	title, _ := cryptocore.EncryptPayload([]byte("T"), dk, 1)
	body, _ := cryptocore.EncryptPayload([]byte(`{"password":"TEST_ONLY_old","extra":[{"label":"PIN","value":"TEST_ONLY_1"}],"web_only":{"a":1}}`), dk, 1)
	env, _ := cryptocore.SealDataKeyForRecipient(dk, kp.Public[:], 1)
	var put map[string]any
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/secrets/s1", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "s1", "key_version": 1, "envelope": sealedEnvelopeBody("me", env, 1),
			"title_ciphertext_b64": b64(title.Ciphertext), "title_nonce_b64": b64(title.Nonce),
			"ciphertext_b64": b64(body.Ciphertext), "nonce_b64": b64(body.Nonce),
		})
	})
	mux.HandleFunc("PUT /api/secrets/s1", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&put)
		_, _ = w.Write([]byte(`{}`))
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	s := newTestSession(t, server, kp, "me")
	if err := s.UpdateSecret("s1", SecretInput{Title: "T", Password: "TEST_ONLY_new", Revision: "as-opened"}); err != nil {
		t.Fatal(err)
	}
	// The state the form was opened with, not the one fetched just before saving.
	if put["base_revision"] != "as-opened" {
		t.Fatalf("base_revision %v", put["base_revision"])
	}
	_, pt, err := cryptocore.OpenEntry(titleOf(put), cryptocore.Ciphertext{Nonce: mustB64(str(put["nonce_b64"])), Ciphertext: mustB64(str(put["ciphertext_b64"]))},
		dk, cryptocore.EntryRef{TenantID: "ten1", SecretID: "s1", KeyVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"password":"TEST_ONLY_new"`, `"label":"PIN"`, `"web_only":{"a":1}`} {
		if !strings.Contains(string(pt), want) {
			t.Fatalf("%s missing after update: %s", want, pt)
		}
	}
}

func TestUnshareAbortsWhenGroupMembersAreUnknown(t *testing.T) {
	kp, _ := cryptocore.GenerateKeyPair()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/secrets/s1/access", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"owner":{"id":"me"},"shared_users":[{"id":"drop"}],"shared_groups":[{"id":"g1","name":"IT"}]}`))
	})
	mux.HandleFunc("GET /api/secrets/s1/group-member-keys", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) })
	mux.HandleFunc("POST /api/secrets/s1/rotate", func(http.ResponseWriter, *http.Request) { t.Error("rotated without the group members") })
	server := httptest.NewServer(mux)
	defer server.Close()
	if err := newTestSession(t, server, kp, "me").UnshareSecret("s1", []string{"drop"}, nil); err == nil {
		t.Fatal("expected an error")
	}
}
