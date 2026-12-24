package server_test

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/teamvault/teamvault/internal/store"
)

// relogin replaces the session in jar, which a restore has ended.
func (e *policyEnv) relogin(name string, jar *cookieJar) {
	e.t.Helper()
	postJSON(e.t, e.url+"/api/auth/login", map[string]string{"tenant_slug": "tenant", "username": name, "password": testPW}, jar)
}

// Audit A-07: an open admin session is not enough to take over an account.
func TestPasswordAndRolesNeedConfirmation(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		e, _ := newPolicyEnv(t, backend)
		berta := e.user("berta")
		path := "/api/admin/users/" + berta.id
		const newPW = "Vq8!sNw2-Hr5tKd0"
		roles := []string{"tenant_admin"}
		type call struct {
			method, path string
			body         map[string]any
		}
		calls := map[string]call{
			"reset":        {http.MethodPost, path + "/password", map[string]any{"password": newPW}},
			"roles":        {http.MethodPost, path + "/roles", map[string]any{"roles": roles}},
			"edit":         {http.MethodPut, path, map[string]any{"display_name": "Berta", "password": newPW}},
			"edit roles":   {http.MethodPut, path, map[string]any{"display_name": "Berta", "roles": roles}},
			"drop a role":  {http.MethodPut, path, map[string]any{"roles": []string{"auditor"}}},
			"wrong person": {http.MethodPost, path + "/password", map[string]any{"password": newPW, "reauth_password": newPW}},
		}
		for name, c := range calls {
			code, out := e.as("", "", e.admin, c.method, c.path, c.body)
			if code != http.StatusForbidden || out["code"] != "reauth_required" {
				t.Errorf("%s: %d %v", name, code, out)
			}
		}
		if code, _ := getJSONCookieStatus(t, e.url+"/api/me", berta.jar); code != http.StatusOK {
			t.Fatal("a refused change ended the session")
		}
		if code := e.post("/api/auth/login", map[string]string{"tenant_slug": "tenant", "username": "berta", "password": newPW}, &cookieJar{m: map[string]string{}}); code != http.StatusUnauthorized {
			t.Fatalf("password was changed: %d", code)
		}

		// Name and e-mail alone, with the roles as they are, need no confirmation.
		if code, out := e.as("", "", e.admin, http.MethodPut, path, map[string]any{"display_name": "B.", "roles": []string{"member"}}); code != http.StatusOK {
			t.Fatalf("name only: %d %v", code, out)
		}
		c := calls["roles"]
		c.body["reauth_password"] = testPW
		if code, out := e.as("", "", e.admin, c.method, c.path, c.body); code != http.StatusOK {
			t.Fatalf("confirmed: %d %v", code, out)
		}
	})
}

// Audit B-02: sessions carry the roles from before the restore.
func TestRestoreSignsEverybodyOut(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		e, _ := newPolicyEnv(t, backend)
		berta := e.user("berta")
		snap := getJSONCookie(t, e.url+"/api/admin/backup", e.admin)
		res := postJSONCookie(t, e.url+"/api/admin/backup/restore", map[string]any{"confirm": "RESTORE", "snapshot": snap}, e.admin)
		if res["signed_out"] != true || res["previous_state"] == "" {
			t.Fatalf("answer: %v", res)
		}
		for name, jar := range map[string]*cookieJar{"admin": e.admin, "member": berta.jar} {
			if code, _ := getJSONCookieStatus(t, e.url+"/api/secrets", jar); code != http.StatusUnauthorized {
				t.Errorf("%s still signed in: %d", name, code)
			}
		}
		e.relogin("berta", berta.jar)
		if code, _ := getJSONCookieStatus(t, e.url+"/api/secrets", berta.jar); code != http.StatusOK {
			t.Fatalf("login after restore: %d", code)
		}
	})
}

// Audit A-06: neither the answer nor its duration tells which names exist.
func TestUnknownNamesLookLikeKnownOnes(t *testing.T) {
	setup := func(t *testing.T) (*policyEnv, policyUser) {
		e, admin := newPolicyEnv(t, "sqlite")
		sso := store.UserRecord{ID: "usr_sso", TenantID: e.tenant(), Username: "sso", AuthBackend: "oidc", Status: "active", RolesJSON: `["member"]`}
		ldap := sso
		ldap.ID, ldap.Username, ldap.AuthBackend = "usr_ldap", "ldap", "ldap"
		for _, u := range []store.UserRecord{sso, ldap} {
			if err := e.app.Vault.UpsertUser(t.Context(), u); err != nil {
				t.Fatal(err)
			}
		}
		return e, admin
	}
	try := func(e *policyEnv, slug, name string, times int) (time.Duration, string) {
		best, answer := time.Hour, ""
		for range times {
			start := time.Now()
			code, out := postJSONCookieStatus(e.t, e.url+"/api/auth/login", map[string]string{"tenant_slug": slug, "username": name, "password": "falsch"}, &cookieJar{m: map[string]string{}})
			best = min(best, time.Since(start))
			raw, _ := json.Marshal([]any{code, out})
			answer = string(raw)
		}
		return best, answer
	}
	for _, slug := range []string{"tenant", ""} {
		t.Run("slug "+slug, func(t *testing.T) {
			e, _ := setup(t)
			want, answer := try(e, slug, "admin", 3)
			for _, name := range []string{"niemand", "sso", "ldap"} {
				if got, a := try(e, slug, name, 3); a != answer || got < want/3 {
					t.Errorf("%s: %v %s, admin: %v %s", name, got, a, want, answer)
				}
			}
		})
	}
	t.Run("waiting time", func(t *testing.T) {
		e, _ := setup(t)
		for _, slugs := range [][2]string{{"tenant", ""}, {"", "tenant"}} {
			for _, name := range []string{"admin", "niemand"} {
				if slugs[0] == "" {
					name = map[string]string{"admin": "sso", "niemand": "keiner"}[name]
				}
				try(e, slugs[0], name, 5)
				code, out := postJSONCookieStatus(t, e.url+"/api/auth/login", map[string]string{"tenant_slug": slugs[1], "username": name, "password": "falsch"}, &cookieJar{m: map[string]string{}})
				if code != http.StatusTooManyRequests || out["code"] != "login_wait" {
					t.Errorf("%s after 5 failures: %d %v", name, code, out)
				}
			}
			if slugs[0] == "tenant" {
				e, _ = setup(t) // the address may only try 20 times a minute
			}
		}
	})

	e, admin := setup(t)
	// Passkeys: one account has several, one has none, one does not exist.
	for i, transport := range []string{`["internal","hybrid"]`, `["usb"]`} {
		if err := e.app.Vault.PutWebAuthnCredential(t.Context(), store.WebAuthnCredential{
			ID: "wak" + string(rune('0'+i)), TenantID: e.tenant(), UserID: store.UserID(admin.id), CredentialID: append(make([]byte, 31), byte(i)),
			PublicKey: []byte{9}, Name: "key", Transport: transport,
		}); err != nil {
			t.Fatal(err)
		}
	}
	begin := func(name string) (shape []string, id string) {
		code, out := postJSONCookieStatus(t, e.url+"/api/webauthn/login/begin", map[string]string{"tenant_slug": "tenant", "username": name}, &cookieJar{m: map[string]string{}})
		pk, _ := out["publicKey"].(map[string]any)
		allow, _ := pk["allowCredentials"].([]any)
		if code != http.StatusOK || len(allow) != 8 {
			t.Fatalf("%s: %d %v", name, code, out)
		}
		for k := range pk {
			shape = append(shape, k)
		}
		for _, c := range allow {
			for k, v := range c.(map[string]any) {
				shape = append(shape, "cred."+k)
				if k == "id" {
					id += v.(string) + " "
				}
			}
		}
		slices.Sort(shape)
		key, _ := out["challenge_key"].(string)
		return append(shape, key[:6]), id
	}
	want, _ := begin("admin")
	seen := map[string]bool{}
	for _, name := range []string{"sso", "niemand"} {
		shape, id := begin(name)
		if _, again := begin(name); !slices.Equal(shape, want) || id != again || seen[id] {
			t.Errorf("%s: %v %s, want %v", name, shape, id, want)
		}
		seen[id] = true
	}
	for _, name := range []string{"admin", "sso", "niemand"} {
		code, out := postJSONCookieStatus(t, e.url+"/api/webauthn/login/finish", map[string]any{"tenant_slug": "tenant", "username": name, "challenge_key": "login:x", "credential": map[string]any{}}, &cookieJar{m: map[string]string{}})
		if code != http.StatusUnauthorized || out["error"] != "passkey verification failed" {
			t.Errorf("finish %s: %d %v", name, code, out)
		}
	}
}
