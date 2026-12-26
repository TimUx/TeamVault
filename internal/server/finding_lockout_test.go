package server_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/teamvault/teamvault/internal/auth/ldapauth"
	"github.com/teamvault/teamvault/internal/store"
)

func (e *policyEnv) setRoles(id string, jar *cookieJar, roles ...string) int {
	e.t.Helper()
	return e.post("/api/admin/users/"+id+"/roles", map[string]any{"reauth_password": testPW, "roles": roles}, jar)
}

// Audit B-08: somebody must always be able to administrate the instance.
func TestLastPlatformAdminStays(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		e, admin := newPolicyEnv(t, backend)
		me := "/api/admin/users/" + admin.id
		refused := func(why, path string, body map[string]any, code string) {
			t.Helper()
			body["reauth_password"] = testPW
			if st, res := postJSONCookieStatus(t, e.url+path, body, e.admin); st != http.StatusConflict || res["code"] != code {
				t.Fatalf("%s: %d %v", why, st, res)
			}
		}
		refused("own account", me+"/disable", map[string]any{}, "cannot_disable_your_own_account")
		refused("own role", me+"/roles", map[string]any{"roles": []string{"tenant_admin"}}, "last_platform_admin")
		if st, res := e.as("", "", e.admin, http.MethodPut, me, map[string]any{"roles": []string{"member"}, "reauth_password": testPW}); st != http.StatusConflict || res["code"] != "last_platform_admin" {
			t.Fatalf("own role in the editor: %d %v", st, res)
		}

		// Neither a locked account nor one that nobody has used yet can take over.
		_, res := postJSONCookieStatus(t, e.url+"/api/admin/users", map[string]any{"username": "fresh", "password": testPW}, e.admin)
		fresh := res["id"].(string)
		if code := e.setRoles(fresh, e.admin, "platform_admin"); code != http.StatusOK {
			t.Fatalf("appoint: %d", code)
		}
		refused("other one never signed in", me+"/roles", map[string]any{"roles": []string{"member"}}, "last_platform_admin")
		berta := e.user("berta")
		e.setRoles(berta.id, e.admin, "platform_admin")
		e.post("/api/admin/users/"+berta.id+"/disable", map[string]any{}, e.admin)
		refused("other one locked", me+"/roles", map[string]any{"roles": []string{"member"}}, "last_platform_admin")
		if e.status(admin.id) != "active" {
			t.Fatal("admin was locked")
		}

		e.post("/api/admin/users/"+berta.id+"/enable", map[string]any{"reauth_password": testPW}, e.admin)
		if code := e.setRoles(admin.id, e.admin, "member"); code != http.StatusOK {
			t.Fatalf("resign with a successor: %d", code)
		}
	})
}

// Two admins who lock or demote each other at the same moment.
func TestPlatformAdminsCannotRemoveEachOther(t *testing.T) {
	e, admin := newPolicyEnv(t, "sqlite")
	berta := e.user("berta")
	left := func() (n int) {
		users, err := e.app.Vault.ListUsers(t.Context(), e.tenant(), store.UserQuery{})
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range users {
			if u.Status != "disabled" && strings.Contains(u.RolesJSON, "platform_admin") {
				n++
			}
		}
		return n
	}
	restore := func(id string) {
		u, err := e.app.Vault.GetUser(t.Context(), e.tenant(), store.UserID(id))
		if err != nil {
			t.Fatal(err)
		}
		before := *u
		u.Status, u.RolesJSON = "active", `["platform_admin"]`
		if err := e.app.Vault.UpdateUser(t.Context(), before, *u); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 6 {
		restore(admin.id)
		restore(berta.id)
		a, _ := e.signIn("admin", testPW)
		b, _ := e.signIn("berta", testPW)
		var wg sync.WaitGroup
		for _, x := range []struct {
			jar    *cookieJar
			target string
		}{{a, berta.id}, {b, admin.id}} {
			wg.Go(func() {
				path, body := "/api/admin/users/"+x.target, map[string]any{"reauth_password": testPW}
				if i%2 == 0 {
					path += "/disable"
				} else {
					path += "/roles"
					body["roles"] = []string{"member"}
				}
				raw, _ := json.Marshal(body)
				req, _ := http.NewRequest(http.MethodPost, e.url+path, bytes.NewReader(raw))
				setTestOrigin(req)
				req.AddCookie(&http.Cookie{Name: "tv_session", Value: x.jar.m["tv_session"]})
				if res, err := http.DefaultClient.Do(req); err != nil {
					t.Error(err)
				} else {
					res.Body.Close()
				}
			})
		}
		wg.Wait()
		if n := left(); n != 1 {
			t.Fatalf("round %d: %d platform admins left", i, n)
		}
	}
}

func TestLDAPSyncKeepsLastPlatformAdmin(t *testing.T) {
	e, admin := newPolicyEnv(t, "sqlite")
	use := func(names ...string) {
		m := map[string]ldapauth.DirectoryUser{}
		for _, n := range names {
			m[n] = ldapauth.DirectoryUser{Username: n, DN: "uid=" + n + ",dc=corp"}
		}
		putJSONCookie(t, e.url+"/api/admin/ldap", newFakeLDAP(t, m).config("dc=corp"), e.admin)
	}
	use("lena", "max")
	lena := postJSONCookie(t, e.url+"/api/admin/users", map[string]any{"username": "lena", "auth_backend": "ldap"}, e.admin)["id"].(string)
	postJSONCookie(t, e.url+"/api/admin/users", map[string]any{"username": "max", "auth_backend": "ldap"}, e.admin)
	use("max")
	u, _ := e.app.Vault.GetUser(t.Context(), e.tenant(), store.UserID(lena))
	before := *u
	u.RolesJSON = `["platform_admin"]`
	if err := e.app.Vault.UpdateUser(t.Context(), before, *u); err != nil {
		t.Fatal(err)
	}
	e.policy(map[string]any{"ldap_sync_hours": 1})
	setAdmin := func(status string) {
		u, _ := e.app.Vault.GetUser(t.Context(), e.tenant(), store.UserID(admin.id))
		before := *u
		u.Status = status
		if err := e.app.Vault.UpdateUser(t.Context(), before, *u); err != nil {
			t.Fatal(err)
		}
	}
	setAdmin("disabled")
	e.api.LDAPSyncDue()
	if e.status(lena) == "disabled" {
		t.Fatal("last platform admin locked by the sync")
	}
	setAdmin("active")
	e.admin, _ = e.signIn("admin", testPW)
	if len(e.audit("admin.ldap.sync_kept")) != 1 {
		t.Fatal("not logged")
	}
	if res := postJSONCookie(t, e.url+"/api/admin/ldap/sync", map[string]any{"confirm": []string{"lena"}}, e.admin); res["disabled"] != 1.0 || e.status(lena) != "disabled" {
		t.Fatalf("with another admin: %v", res)
	}
}

// Audit B-07: a wrong public address must not lock out every browser.
func TestPublicURLOfAnotherHostIsRefused(t *testing.T) {
	e, _ := newPolicyEnv(t, "sqlite")
	const path = "/api/admin/public-access"
	host := strings.TrimPrefix(e.url, "http://")
	send := func(origin string, body map[string]any) (int, map[string]any) {
		t.Helper()
		raw, _ := json.Marshal(body)
		req, _ := http.NewRequest(http.MethodPut, e.url+path, bytes.NewReader(raw))
		setTestOrigin(req)
		req.Header.Set("Origin", origin)
		req.AddCookie(&http.Cookie{Name: "tv_session", Value: e.admin.m["tv_session"]})
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(res.Body).Decode(&out)
		return res.StatusCode, out
	}
	saved := func() any { return getJSONCookie(t, e.url+path, e.admin)["configured_public_url"] }

	if code, _ := send(e.url, map[string]any{"public_url": e.url}); code != http.StatusOK {
		t.Fatalf("address in use: %d", code)
	}
	for _, confirm := range []string{"", "vault.example.org", host} {
		code, out := send(e.url, map[string]any{"public_url": "https://vault.example.test", "confirm_host": confirm})
		if code != http.StatusConflict || out["code"] != "public_url_other_host" || out["host"] != "vault.example.test" {
			t.Fatalf("other host, confirmed %q: %d %v", confirm, code, out)
		}
		if saved() != e.url {
			t.Fatalf("changed to %v", saved())
		}
	}

	// On purpose, e.g. before moving to a new name.
	if code, out := send(e.url, map[string]any{"public_url": "https://vault.example.test", "confirm_host": "Vault.Example.test"}); code != http.StatusOK {
		t.Fatalf("confirmed: %d %v", code, out)
	}
	if code, _ := send(e.url, map[string]any{"public_url": ""}); code != http.StatusForbidden {
		t.Fatalf("old address still accepted: %d", code)
	}
	// Here the proxy does not pass on the host name: without the address nothing would work.
	if code, out := send("https://vault.example.test", map[string]any{"public_url": ""}); code != http.StatusConflict || out["host"] != host {
		t.Fatalf("removed: %d %v", code, out)
	}

	// The way back on the server.
	t.Setenv("TEAMVAULT_PUBLIC_URL", "keine Adresse")
	if code, _ := send(e.url, map[string]any{"public_url": ""}); code != http.StatusForbidden {
		t.Fatalf("unusable variable: %d", code)
	}
	t.Setenv("TEAMVAULT_PUBLIC_URL", e.url)
	if got := getJSONCookie(t, e.url+path, e.admin); got["public_url"] != e.url || got["env_overrides"].(map[string]any)["public_url"] != true {
		t.Fatalf("variable: %v", got)
	}
	if code, out := send(e.url, map[string]any{"public_url": ""}); code != http.StatusOK || saved() != "" {
		t.Fatalf("correct it: %d %v", code, out)
	}
}

// Only wrong confirmations count towards the limit: an admin may lock many people in a row.
func TestConfirmationLimitCountsFailures(t *testing.T) {
	e, admin := newPolicyEnv(t, "sqlite")
	try := func(pw string) int {
		return e.post("/api/admin/users/"+admin.id+"/roles", map[string]any{"reauth_password": pw, "roles": []string{"platform_admin", "auditor"}}, e.admin)
	}
	for range 12 {
		putJSONCookie(t, e.url+"/api/admin/mail/templates", map[string]any{"invite_subject": "x"}, e.admin)
	}
	for range 10 {
		if code := try("wrong"); code != http.StatusForbidden {
			t.Fatalf("wrong password: %d", code)
		}
	}
	if code := try(testPW); code != http.StatusTooManyRequests {
		t.Fatalf("after ten wrong ones: %d", code)
	}
}
