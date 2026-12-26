package server_test

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"github.com/teamvault/teamvault/internal/auth/ldapauth"
	"github.com/teamvault/teamvault/internal/cryptocore"
	"github.com/teamvault/teamvault/internal/store"
)

// Audit S-03: a directory of one's own accepts any password. Whoever changed
// the LDAP server cannot approve the recovery of the accounts behind it.
func TestLDAPChangeCountsAsReset(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		e, _ := newPolicyEnv(t, backend)
		enc := base64.StdEncoding.EncodeToString
		people := map[string]ldapauth.DirectoryUser{
			"max":  {Username: "max", DN: "uid=max,dc=corp"},
			"tina": {Username: "tina", DN: "uid=tina,dc=corp"},
		}
		good, evil := newFakeLDAP(t, people), newFakeLDAP(t, people)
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
		local := e.user("lokal")
		other := e.user("conrad")
		e.setRoles(other.id, e.admin, "tenant_admin")
		change(other.id, func(u *store.UserRecord) { u.HandledJSON = "" }) // appointed long ago
		otherJar, _ := e.signIn("conrad", testPW)

		putJSONCookie(t, e.url+"/api/admin/ldap", good.config("dc=corp"), e.admin)
		max, tina := e.login("max", newJar()), e.login("tina", newJar())
		change(tina.id, func(u *store.UserRecord) { u.TotpEnabled = true })
		change(max.id, func(u *store.UserRecord) {
			u.EscrowEnvelope, u.EscrowEnvelopeKey = make([]byte, 104), bytes.Repeat([]byte{6}, 32)
		})

		// marked reports whether max counts as reset, and starts over.
		marked := func(what string, want bool) {
			t.Helper()
			for _, x := range []struct {
				id   string
				want bool
			}{{max.id, want}, {tina.id, false}, {local.id, false}} {
				u, err := e.app.Vault.GetUser(t.Context(), tenant, store.UserID(x.id))
				if err != nil {
					t.Fatal(err)
				}
				if got := strings.Contains(u.HandledJSON, `"reset":true`); got != x.want {
					t.Errorf("%s, %s: %q", what, u.Username, u.HandledJSON)
				}
			}
			change(max.id, func(u *store.UserRecord) { u.HandledJSON = "" })
		}
		with := func(f *fakeLDAP, k string, v any) map[string]any {
			c := f.config("dc=corp")
			if k != "" {
				c[k] = v
			}
			return c
		}
		marked("first connection", false)
		putJSONCookie(t, e.url+"/api/admin/ldap", with(good, "", nil), e.admin)
		marked("saved again", false)
		putJSONCookie(t, e.url+"/api/admin/ldap", with(good, "bind_dn", "cn=reader"), e.admin)
		marked("other bind account", false)
		putJSONCookie(t, e.url+"/api/admin/ldap", with(good, "user_filter", "(mail=%s)"), e.admin)
		marked("other filter", true)
		putJSONCookie(t, e.url+"/api/admin/ldap", with(good, "enabled", false), e.admin)
		marked("switched off", false)
		putJSONCookie(t, e.url+"/api/admin/ldap", with(good, "", nil), e.admin)
		marked("switched on", true)
		conn := postJSONCookie(t, e.url+"/api/admin/ldap/connections", with(evil, "", nil), otherJar)
		marked("connection of the tenant", true)
		if code := deleteStatus(t, e.url+"/api/admin/ldap/connections/"+conn["id"].(string), otherJar); code != http.StatusOK {
			t.Fatalf("delete: %d", code)
		}
		marked("back to the shared one", true)
		e.shareLDAP(string(tenant), false)
		marked("not shared", false)
		e.shareLDAP(string(tenant), true)
		marked("shared", true)

		// The whole way: any password opens the account, the approval does not
		// work.
		good.Passwords = map[string]string{"uid=max,dc=corp": "TEST_ONLY_right"}
		if code := e.post("/api/auth/login", map[string]string{"tenant_slug": "tenant", "username": "max", "password": "TEST_ONLY_wrong"}, newJar()); code == http.StatusOK {
			t.Fatal("signed in with a wrong password")
		}
		putJSONCookie(t, e.url+"/api/admin/ldap", evil.config("dc=corp"), e.admin)
		jar, _ := e.signIn("max", "TEST_ONLY_wrong")
		kp, sealed, err := cryptocore.CreateIdentity([]byte("TEST_ONLY_x"), e.argon)
		if err != nil {
			t.Fatal(err)
		}
		key := enc(kp.Public[:])
		if code, out := e.as("", "", jar, http.MethodPost, "/api/vault/recovery", map[string]any{
			"reauth_password": "TEST_ONLY_wrong", "public_key_b64": key, "encrypted_private_key_b64": enc(sealed.Ciphertext),
			"encrypted_private_key_nonce_b64": enc(sealed.Nonce), "salt_b64": enc(sealed.Salt), "argon2": e.argon,
		}); code != http.StatusOK {
			t.Fatalf("request: %d %v", code, out)
		}
		approve := func(by *cookieJar) (int, map[string]any) {
			return e.as("", "", by, http.MethodPost, "/api/admin/recovery/"+max.id+"/approve", map[string]any{"public_key_b64": key, "reauth_password": testPW})
		}
		if code, out := approve(e.admin); code != http.StatusForbidden || out["code"] != "recovery_involved" {
			t.Errorf("who changed the server: %d %v", code, out)
		}
		if code, out := approve(otherJar); code != http.StatusOK {
			t.Errorf("somebody else: %d %v", code, out)
		}
	})
}
