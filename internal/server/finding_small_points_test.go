package server_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/teamvault/teamvault/internal/store"
)

// Audit S-10: the answers told which tenants exist and which are disabled.
func TestLoginDoesNotTellWhichTenantsExist(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		e, _ := newPolicyEnv(t, backend)
		out := postJSONCookie(t, e.url+"/api/admin/tenants", map[string]any{
			"name": "Zu", "slug": "zu", "admin": map[string]string{"username": "eva"},
		}, e.admin)
		pw := out["admin"].(map[string]any)["password"].(string)
		if code, res := postJSONCookieStatus(t, e.url+"/api/admin/tenants/"+out["id"].(string)+"/disable", map[string]string{}, e.admin); code != http.StatusOK {
			t.Fatal(code, res)
		}
		login := func(slug, name, pw string) (int, string) {
			_, code, res := e.loginAs(slug, name, pw)
			delete(res, "retry_after")
			raw, _ := json.Marshal(res)
			return code, string(raw)
		}
		wantCode, want := login("tenant", "niemand", "TEST_ONLY_x")
		if wantCode != http.StatusUnauthorized {
			t.Fatal(wantCode, want)
		}
		for _, x := range [][2]string{{"gibtsnicht", "eva"}, {"zu", "eva"}, {"zu", "niemand"}} {
			if code, got := login(x[0], x[1], "TEST_ONLY_x"); code != wantCode || got != want {
				t.Errorf("%v: %d %s", x, code, got)
			}
			// Passkeys: always the same kind of answer.
			if code, res := postJSONCookieStatus(t, e.url+"/api/webauthn/login/begin", map[string]string{"tenant_slug": x[0], "username": x[1]}, newJar()); code != http.StatusOK || res["publicKey"] == nil {
				t.Errorf("passkey %v: %d %v", x, code, res)
			}
		}
		// The owner of the password still learns why it does not work.
		if code, res := login("zu", "eva", pw); code != http.StatusForbidden {
			t.Errorf("right password: %d %s", code, res)
		}
		// Waiting times start after as many failures as elsewhere. Fewer than 20
		// logins in total, or the limit per address answers first.
		count := func(slug string) int {
			for i := 1; i < 20; i++ {
				if _, code, res := e.loginAs(slug, "zaehler", "TEST_ONLY_x"); code == http.StatusTooManyRequests {
					if res["code"] != "login_wait" {
						t.Errorf("%s: %v", slug, res)
					}
					return i
				}
			}
			return 0
		}
		if a, b := count("fehlt"), count("zu"); a != 6 || b != 6 {
			t.Errorf("wait after %d and %d attempts", a, b)
		}
	})
}

// Audit S-15: the tenant's own LDAP server decides who can sign in as the new
// platform admin.
func TestPromotingAnLDAPAccountNamesTheServer(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		e, _ := newPolicyEnv(t, backend)
		dir := newFakeLDAP(t, nil)
		putJSONCookie(t, e.url+"/api/admin/ldap", dir.config("dc=corp"), e.admin)
		max := e.login("max", newJar())
		local := e.user("lokal")
		set := func(id, server string, put bool, roles ...string) (int, map[string]any) {
			body := map[string]any{"roles": roles, "ldap_server": server, "reauth_password": testPW}
			if put {
				return e.as("", "", e.admin, http.MethodPut, "/api/admin/users/"+id, body)
			}
			return e.as("", "", e.admin, http.MethodPost, "/api/admin/users/"+id+"/roles", body)
		}
		if code, res := set(max.id, "", false, "platform_admin"); code != http.StatusOK {
			t.Fatalf("instance-wide server: %d %v", code, res)
		}
		if code, res := set(max.id, "", false, "member"); code != http.StatusOK {
			t.Fatal(code, res)
		}
		postJSONCookie(t, e.url+"/api/admin/ldap/connections", dir.config("dc=corp"), e.admin)
		if code, res := set(local.id, "", false, "platform_admin"); code != http.StatusOK {
			t.Errorf("local account: %d %v", code, res)
		}
		if code, res := set(max.id, "", false, "tenant_admin"); code != http.StatusOK {
			t.Errorf("tenant admin: %d %v", code, res)
		}
		for _, put := range []bool{false, true} {
			code, res := set(max.id, "", put, "platform_admin")
			server, _ := res["ldap_server"].(string)
			if code != http.StatusConflict || res["code"] != "ldap_platform_admin" || server == "" {
				t.Fatalf("no question (put %t): %d %v", put, code, res)
			}
			if code, _ := set(max.id, "other:636", put, "platform_admin"); code != http.StatusConflict {
				t.Errorf("another server confirmed: %d", code)
			}
			if u, err := e.app.Vault.GetUser(t.Context(), e.tenant(), store.UserID(max.id)); err != nil || u.RolesJSON != `["tenant_admin"]` {
				t.Errorf("roles changed: %v %v", u, err)
			}
			if code, res := set(max.id, server, put, "platform_admin"); code != http.StatusOK {
				t.Errorf("confirmed (put %t): %d %v", put, code, res)
			}
			if code, res := set(max.id, "", put, "platform_admin", "member"); code != http.StatusOK {
				t.Errorf("already platform admin: %d %v", code, res)
			}
			set(max.id, "", put, "tenant_admin")
		}
	})
}
