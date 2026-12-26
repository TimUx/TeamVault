package server_test

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/teamvault/teamvault/internal/cryptocore"
	"github.com/teamvault/teamvault/internal/store"
)

// Audit S-03: whoever reset somebody's sign-in cannot approve the recovery of
// that vault, and neither can an account the same admin has just appointed.
func TestRecoveryApprovalNeedsUninvolvedAdmin(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		e, _ := newPolicyEnv(t, backend)
		const pw = "Tk7#wQz-Lx92mRb4"
		enc := base64.StdEncoding.EncodeToString
		if code := e.post("/api/admin/tenant/recovery", map[string]any{"recovery_mode": "admin_escrow", "confirm": "REONBOARD"}, e.admin); code != http.StatusOK {
			t.Fatalf("escrow mode: %d", code)
		}
		tenant := e.tenant()
		change := func(id string, f func(u *store.UserRecord)) {
			t.Helper()
			u, err := e.app.Vault.GetUser(t.Context(), tenant, store.UserID(id))
			if err != nil {
				t.Fatal(err)
			}
			before := *u
			f(u)
			if err := e.app.Vault.UpdateUser(t.Context(), before, *u); err != nil {
				t.Fatal(err)
			}
		}
		signIn := func(name string) *cookieJar {
			jar := &cookieJar{m: map[string]string{}}
			postJSON(t, e.url+"/api/auth/login", map[string]string{"tenant_slug": "tenant", "username": name, "password": pw}, jar)
			return jar
		}
		call := func(jar *cookieJar, path string, body map[string]any) (int, map[string]any) {
			body["reauth_password"] = pw
			return e.as("", "", jar, http.MethodPost, path, body)
		}
		add := func(name string, by *cookieJar) string {
			t.Helper()
			id := postJSONCookie(t, e.url+"/api/admin/users", map[string]string{"username": name, "password": pw}, e.admin)["id"].(string)
			if by != nil {
				if code, out := call(by, "/api/admin/users/"+id+"/roles", map[string]any{"roles": []string{"tenant_admin"}}); code != http.StatusOK {
					t.Fatalf("appoint %s: %d %v", name, code, out)
				}
			}
			return id
		}
		eva := e.admin
		conrad := add("conrad", eva)
		change(conrad, func(u *store.UserRecord) { u.HandledJSON = "" }) // appointed long ago
		helperID := add("helfer", eva)
		helper, other := signIn("helfer"), signIn("conrad")
		add("kette", helper)
		chain := signIn("kette")

		victim := add("opfer", nil)
		now := time.Now().UTC()
		change(victim, func(u *store.UserRecord) {
			u.Status, u.OnboardedAt, u.PublicKey = "active", &now, bytes.Repeat([]byte{5}, 32)
			u.EscrowEnvelope, u.EscrowEnvelopeKey = make([]byte, 104), bytes.Repeat([]byte{6}, 32)
		})
		// A request filed after the wait.
		request := func() string {
			t.Helper()
			change(victim, func(u *store.UserRecord) { u.AccessResetAt, u.MustChangePassword = nil, false })
			kp, sealed, err := cryptocore.CreateIdentity([]byte("TEST_ONLY_x"), e.argon)
			if err != nil {
				t.Fatal(err)
			}
			if code, out := call(signIn("opfer"), "/api/vault/recovery", map[string]any{
				"public_key_b64": enc(kp.Public[:]), "encrypted_private_key_b64": enc(sealed.Ciphertext),
				"encrypted_private_key_nonce_b64": enc(sealed.Nonce), "salt_b64": enc(sealed.Salt), "argon2": e.argon,
			}); code != http.StatusOK {
				t.Fatalf("request: %d %v", code, out)
			}
			return enc(kp.Public[:])
		}
		reset := func(by *cookieJar) {
			t.Helper()
			change(victim, func(u *store.UserRecord) { u.HandledJSON = "" })
			if code, out := call(by, "/api/admin/users/"+victim+"/password", map[string]any{"password": pw}); code != http.StatusOK {
				t.Fatalf("reset: %d %v", code, out)
			}
		}
		approve := func(what string, by *cookieJar, key string, allowed bool) {
			t.Helper()
			item := getJSONCookie(t, e.url+"/api/admin/recovery", by)["items"].([]any)[0].(map[string]any)
			if item["can_approve"] != allowed || (item["involved_until"] == nil) != allowed {
				t.Errorf("%s, list: %v", what, item)
			}
			if !allowed {
				if names := fmt.Sprint(item["independent_admins"]); names != "[conrad]" {
					t.Errorf("%s: independent %s", what, names)
				}
			}
			code, out := call(by, "/api/admin/recovery/"+victim+"/approve", map[string]any{"public_key_b64": key})
			if allowed && code != http.StatusOK || !allowed && (code != http.StatusForbidden || out["code"] != "recovery_involved") {
				t.Errorf("%s: %d %v", what, code, out)
			}
		}

		approve("no reset", eva, request(), true)

		reset(eva)
		key := request()
		approve("who did the reset", eva, key, false)
		approve("appointed by them", helper, key, false)
		approve("appointed by the appointed", chain, key, false)
		approve("somebody else", other, key, true)

		reset(helper)
		key = request()
		approve("who appointed the one who did the reset", eva, key, false)
		approve("a sibling account", chain, key, false)
		// A second reset by an uninvolved person does not hide the first.
		if code, out := call(other, "/api/admin/users/"+victim+"/password", map[string]any{"password": pw}); code != http.StatusOK {
			t.Fatalf("second reset: %d %v", code, out)
		}
		key = request()
		item := getJSONCookie(t, e.url+"/api/admin/recovery", eva)["items"].([]any)[0].(map[string]any)
		if names := item["independent_admins"].([]any); item["can_approve"] != false || len(names) != 0 {
			t.Errorf("after two resets: %v", item)
		}

		// Taking over the sign-in of the uninvolved admin does not help either.
		reset(eva)
		if code, out := call(eva, "/api/admin/users/"+conrad+"/password", map[string]any{"password": pw}); code != http.StatusOK {
			t.Fatalf("reset an admin: %d %v", code, out)
		}
		change(conrad, func(u *store.UserRecord) { u.MustChangePassword = false })
		key = request()
		if code, out := call(signIn("conrad"), "/api/admin/recovery/"+victim+"/approve", map[string]any{"public_key_b64": key}); code != http.StatusForbidden || out["code"] != "recovery_involved" {
			t.Errorf("reset admin approves: %d %v", code, out)
		}

		// It ends after 30 days, also for appointments.
		old := now.Add(-31 * 24 * time.Hour).Format(time.RFC3339)
		me := getJSONCookie(t, e.url+"/api/me", eva)["user_id"]
		change(victim, func(u *store.UserRecord) { u.HandledJSON = fmt.Sprintf(`[{"by":%q,"at":%q,"reset":true}]`, me, old) })
		approve("30 days later", eva, key, true)
		reset(eva)
		change(helperID, func(u *store.UserRecord) { u.HandledJSON = fmt.Sprintf(`[{"by":%q,"at":%q}]`, me, old) })
		key = request()
		if names := getJSONCookie(t, e.url+"/api/admin/recovery", eva)["items"].([]any)[0].(map[string]any)["independent_admins"].([]any); !slices.Contains(names, any("helfer")) {
			t.Errorf("appointed long ago: %v", names)
		}
		if code, out := call(helper, "/api/admin/recovery/"+victim+"/approve", map[string]any{"public_key_b64": key}); code != http.StatusOK {
			t.Errorf("appointed long ago: %d %v", code, out)
		}
	})
}
