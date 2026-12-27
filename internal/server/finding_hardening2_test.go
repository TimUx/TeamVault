package server_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/teamvault/teamvault/internal/instcfg"
)

func edit(content map[string]any, base any) map[string]any {
	out := map[string]any{}
	for _, k := range []string{"title_ciphertext_b64", "title_nonce_b64", "ciphertext_b64", "nonce_b64", "key_version"} {
		out[k] = content[k]
	}
	if base != nil {
		out["base_revision"] = base
	}
	return out
}

// Two people editing the same secret: the second save must not silently
// overwrite the first.
func TestFindingConcurrentEditIsReported(t *testing.T) {
	for _, backend := range []string{"sqlite", "json"} {
		t.Run(backend, func(t *testing.T) {
			e, admin := newPolicyEnv(t, backend)
			bob := e.user("bob")
			body := e.sealed(1, admin, bob)
			body["visibility"], body["share_user_ids"] = "shared", []string{bob.id}
			path := e.url + "/api/secrets/" + postJSONCookie(t, e.url+"/api/secrets", body, admin.jar)["id"].(string)
			revision := func() string { return getJSONCookie(t, path, admin.jar)["revision"].(string) }

			seen := revision()
			bobs := e.sealed(1)
			putJSONCookie(t, path, edit(bobs, seen), bob.jar)
			if seen == revision() {
				t.Fatal("revision unchanged after an edit")
			}
			rotation := e.sealed(2, admin, bob)
			rotation["base_revision"] = seen
			if code, res := putJSONCookieStatus(t, path, edit(e.sealed(1), seen), admin.jar); code != http.StatusConflict || res["code"] != "edit_conflict" {
				t.Fatalf("stale edit: HTTP %d %v", code, res)
			}
			if code, res := postJSONCookieStatus(t, path+"/rotate", rotation, admin.jar); code != http.StatusConflict || res["code"] != "edit_conflict" {
				t.Fatalf("stale rotation: HTTP %d %v", code, res)
			}
			if got := getJSONCookie(t, path, admin.jar); got["ciphertext_b64"] != bobs["ciphertext_b64"] || got["key_version"] != 1.0 {
				t.Fatal("bob's edit was overwritten")
			}

			// Only one of several simultaneous saves may win.
			var wg sync.WaitGroup
			var saved atomic.Int32
			base := revision()
			for range 8 {
				raw, _ := json.Marshal(edit(e.sealed(1), base))
				wg.Go(func() {
					req, _ := http.NewRequest(http.MethodPut, path, bytes.NewReader(raw))
					req.Header.Set("Content-Type", "application/json")
					setTestOrigin(req)
					req.AddCookie(&http.Cookie{Name: "tv_session", Value: admin.jar.m["tv_session"]})
					if res, err := http.DefaultClient.Do(req); err == nil {
						res.Body.Close()
						if res.StatusCode == http.StatusOK {
							saved.Add(1)
						}
					}
				})
			}
			wg.Wait()
			if saved.Load() != 1 {
				t.Fatalf("%d simultaneous saves succeeded", saved.Load())
			}

			// Without a revision nobody can tell whether something gets lost.
			for _, u := range []string{path, path + "/rotate"} {
				send := putJSONCookieStatus
				if u != path {
					send = postJSONCookieStatus
				}
				without := e.sealed(2, admin, bob)
				without["base_revision"] = ""
				if code, res := send(t, u, without, admin.jar); code != http.StatusPreconditionRequired || res["code"] != "base_revision_required" {
					t.Fatalf("%s without revision: HTTP %d %v", u, code, res)
				}
			}
			rotation["base_revision"] = revision()
			postJSONCookie(t, path+"/rotate", rotation, admin.jar)
		})
	}
}

func TestFindingLoginLimitUsesClientBehindProxy(t *testing.T) {
	login := func(e *policyEnv, name, forwarded string) int {
		raw, _ := json.Marshal(map[string]string{"tenant_slug": "tenant", "username": name, "password": "wrong"})
		req, _ := http.NewRequest(http.MethodPost, e.url+"/api/auth/login", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Forwarded-For", forwarded)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	// limited reports whether 25 failed logins from the address hit the limit.
	limited := func(e *policyEnv, address func(i int) string) bool {
		code := 0
		for i := range 25 {
			code = login(e, "nobody"+string(rune('a'+i)), address(i))
		}
		return code == http.StatusTooManyRequests
	}

	t.Run("trusted", func(t *testing.T) {
		t.Setenv("TEAMVAULT_TRUST_FORWARDED", "1")
		e, _ := newPolicyEnv(t, "sqlite")
		if !limited(e, func(i int) string { return "198.51.100." + string(rune('0'+i%10)) + ", 203.0.113.7" }) {
			t.Fatal("made-up first entries evade the login limit")
		}
		if code := login(e, "admin", "203.0.113.8"); code != http.StatusUnauthorized {
			t.Fatalf("other client is locked out as well: HTTP %d", code)
		}
		if got := e.audit("auth.login_failed")[0]["ip"]; got != "203.0.113.8" {
			t.Fatalf("audit address %v", got)
		}
	})
	t.Run("untrusted", func(t *testing.T) {
		t.Setenv("TEAMVAULT_TRUST_FORWARDED", "0")
		e, _ := newPolicyEnv(t, "sqlite")
		if !limited(e, func(i int) string { return "203.0.113." + string(rune('0'+i%10)) }) {
			t.Fatal("untrusted header evades the login limit")
		}
		if got := e.audit("auth.login_failed")[0]["ip"]; got != "127.0.0.1" {
			t.Fatalf("audit address %v", got)
		}
	})
}

func TestFindingSessionFileHasNoTokens(t *testing.T) {
	e, _ := newPolicyEnv(t, "sqlite")
	raw, err := os.ReadFile(filepath.Join(e.app.DataDir, "sessions.json"))
	if err != nil || !strings.Contains(string(raw), "admin") {
		t.Fatalf("no session stored: %v", err)
	}
	if strings.Contains(string(raw), e.admin.m["tv_session"]) {
		t.Fatal("session file contains a usable token")
	}
}

func TestFindingAPIKeysExpire(t *testing.T) {
	e, _ := newPolicyEnv(t, "sqlite")
	create := func(days any) (int, map[string]any) {
		body := map[string]any{"name": "k", "scopes": []string{"read"}}
		if days != nil {
			body["expires_in_days"] = days
		}
		return postJSONCookieStatus(t, e.url+"/api/admin/api-keys", body, e.admin)
	}
	_, def := create(nil)
	at, err := time.Parse(time.RFC3339, def["expires_at"].(string))
	if days := time.Until(at).Hours() / 24; err != nil || days < 364 || days > 366 {
		t.Fatalf("default lifetime %v days, %v", days, err)
	}
	if code, res := create(0); code != http.StatusOK || res["expires_at"] != nil {
		t.Fatalf("unlimited key: HTTP %d %v", code, res)
	}
	for _, days := range []int{-1, 3651} {
		if code, _ := create(days); code != http.StatusBadRequest {
			t.Fatalf("%d days: HTTP %d", days, code)
		}
	}
	use := func() int {
		code, _ := e.as("", def["token"].(string), nil, http.MethodGet, "/api/me", nil)
		return code
	}
	if code := use(); code != http.StatusOK {
		t.Fatalf("fresh key: HTTP %d", code)
	}
	b, past := instcfg.Load(e.app.Config), time.Now().Add(-time.Minute)
	b.APIKeys[0].ExpiresAt = &past
	if err := instcfg.Save(e.app.Config, e.app.ConfigStore, b); err != nil {
		t.Fatal(err)
	}
	if code := use(); code != http.StatusUnauthorized {
		t.Fatalf("expired key: HTTP %d", code)
	}
}

// A stolen session must not be enough to set a new master password or to add
// a passkey that outlives the session.
func TestFindingLastingChangesNeedConfirmation(t *testing.T) {
	e, _ := newPolicyEnv(t, "sqlite")
	keys := getJSONCookie(t, e.url+"/api/vault/keys", e.admin)
	master := map[string]any{"argon2": e.argon}
	for _, k := range []string{"encrypted_private_key_b64", "encrypted_private_key_nonce_b64", "salt_b64", "encrypted_private_key_recovery_b64", "recovery_nonce_b64", "recovery_salt_b64"} {
		master[k] = keys[k]
	}
	for path, body := range map[string]map[string]any{
		"/api/vault/change-master": master, "/api/webauthn/register/begin": {},
	} {
		for _, pw := range []string{"", "wrong"} {
			body["reauth_password"] = pw
			if code, res := postJSONCookieStatus(t, e.url+path, body, e.admin); code != http.StatusForbidden || res["code"] != "reauth_required" {
				t.Fatalf("%s with password %q: HTTP %d %v", path, pw, code, res)
			}
		}
		body["reauth_password"] = testPW
		if code, res := postJSONCookieStatus(t, e.url+path, body, e.admin); code != http.StatusOK {
			t.Fatalf("%s confirmed: HTTP %d %v", path, code, res)
		}
	}
	// A retry after a lost response must not add another completion.
	if code, _ := postJSONCookieStatus(t, e.url+"/api/vault/change-master", master, e.admin); code != http.StatusOK {
		t.Fatalf("master change retry: HTTP %d", code)
	}
	if n := len(e.audit("vault.change_master")); n != 1 {
		t.Fatalf("%d master password changes", n)
	}
}
