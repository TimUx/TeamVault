package server_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/teamvault/teamvault/internal/instcfg"
	"github.com/teamvault/teamvault/internal/server"
	"github.com/teamvault/teamvault/internal/store"
)

func (e *policyEnv) loginAs(slug, name, pw string) (*cookieJar, int, map[string]any) {
	e.t.Helper()
	body, _ := json.Marshal(map[string]string{"tenant_slug": slug, "username": name, "password": pw})
	req, _ := http.NewRequest(http.MethodPost, e.url+"/api/auth/login", bytes.NewReader(body))
	setTestOrigin(req)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	jar, out := newJar(), map[string]any{}
	for _, c := range res.Cookies() {
		jar.m[c.Name] = c.Value
	}
	_ = json.NewDecoder(res.Body).Decode(&out)
	return jar, res.StatusCode, out
}

func (e *policyEnv) newTenant(slug string) string {
	e.t.Helper()
	return postJSONCookie(e.t, e.url+"/api/admin/tenants", map[string]string{"name": strings.ToUpper(slug), "slug": slug}, e.admin)["id"].(string)
}

func (e *policyEnv) shareLDAP(id string, allowed bool) {
	e.t.Helper()
	putJSONCookie(e.t, e.url+"/api/admin/tenants/"+id+"/ldap", map[string]bool{"allowed": allowed}, e.admin)
}

func (e *policyEnv) members(tenant string) int {
	e.t.Helper()
	list, err := e.app.Vault.ListUsers(e.t.Context(), store.TenantID(tenant), store.UserQuery{Limit: 100})
	if err != nil {
		e.t.Fatal(err)
	}
	return len(list)
}

// A-05: everybody in the directory became a member of any tenant they named.
func TestFindingLDAPNeedsPermissionPerTenant(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		e, _ := newPolicyEnv(t, backend)
		dir := newFakeLDAP(t, nil)
		putJSONCookie(t, e.url+"/api/admin/ldap", dir.config("dc=corp"), e.admin)
		other := e.newTenant("other")

		if _, code, _ := e.loginAs("other", "anna", "TEST_ONLY_a"); code != http.StatusUnauthorized || dir.sawPassword("TEST_ONLY_a") {
			t.Fatalf("login to a tenant without permission: HTTP %d", code)
		}
		// Without a tenant only the permitted one counts, so there is no question.
		if _, code, res := e.loginAs("", "anna", "TEST_ONLY_b"); code != http.StatusOK || res["tenant_slug"] != "tenant" {
			t.Fatalf("login without tenant: HTTP %d %v", code, res)
		}
		if n := e.members(other); n != 0 {
			t.Fatalf("other tenant has %d members", n)
		}

		e.shareLDAP(other, true)
		jar, code, _ := e.loginAs("other", "anna", "TEST_ONLY_c")
		if code != http.StatusOK || e.members(other) != 1 {
			t.Fatalf("login after permission: HTTP %d", code)
		}
		getJSONCookie(t, e.url+"/api/me", jar)
		e.shareLDAP(other, false)
		if code, _ := getJSONCookieStatus(t, e.url+"/api/me", jar); code != http.StatusUnauthorized {
			t.Fatalf("session after withdrawal: HTTP %d", code)
		}
		if _, code, _ := e.loginAs("other", "anna", "TEST_ONLY_d"); code != http.StatusUnauthorized {
			t.Fatalf("login after withdrawal: HTTP %d", code)
		}
		if len(e.audit("admin.tenant.ldap_allow")) != 1 || len(e.audit("admin.tenant.ldap_deny")) != 1 {
			t.Error("changes missing in the audit log")
		}
	})
}

func TestLDAPPermissionAfterUpdate(t *testing.T) {
	e, _ := newPolicyEnv(t, "sqlite")
	old := e.newTenant("old")
	b := instcfg.Load(e.app.Config)
	b.LDAPTenants = nil // as saved by an older version
	if err := instcfg.Save(e.app.Config, e.app.ConfigStore, b); err != nil {
		t.Fatal(err)
	}
	server.New(e.app)
	b = instcfg.Load(e.app.Config)
	if !b.LDAPShared(old) || !b.LDAPShared(string(e.tenant())) || b.LDAPShared("ten_later") {
		t.Fatalf("permissions after update: %v", b.LDAPTenants)
	}
}

func TestLDAPAdminCannotLockThemselvesOut(t *testing.T) {
	e, _ := newPolicyEnv(t, "sqlite")
	putJSONCookie(t, e.url+"/api/admin/ldap", newFakeLDAP(t, nil).config("dc=corp"), e.admin)
	boss := e.login("boss", newJar())
	postJSONCookie(t, e.url+"/api/admin/users/"+boss.id+"/roles", map[string]any{"reauth_password": testPW, "roles": []string{"platform_admin"}}, e.admin)
	jar, _ := e.signIn("boss", testPW)
	url := e.url + "/api/admin/tenants/" + string(e.tenant()) + "/ldap"
	if code, _ := putJSONCookieStatus(t, url, map[string]bool{"allowed": false}, jar); code != http.StatusConflict {
		t.Fatalf("HTTP %d", code)
	}
}

// A-04: a new tenant had no administrator and no way to get one.
func TestFindingNewTenantGetsAdmin(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		e, first := newPolicyEnv(t, backend)
		url := e.url + "/api/admin/tenants"
		for name, body := range map[string]map[string]any{
			"slug":     {"name": "X", "slug": "a b"},
			"name":     {"name": " ", "slug": "x"},
			"recovery": {"name": "X", "slug": "x", "recovery_mode": "none"},
			"username": {"name": "X", "slug": "x", "admin": map[string]string{"username": " "}},
		} {
			if code, _ := postJSONCookieStatus(t, url, body, e.admin); code != http.StatusBadRequest {
				t.Errorf("wrong %s: HTTP %d", name, code)
			}
		}
		if code, _ := postJSONCookieStatus(t, url, map[string]any{"name": "X", "slug": "TENANT"}, e.admin); code != http.StatusConflict {
			t.Fatalf("slug in use: HTTP %d", code)
		}
		res := postJSONCookie(t, url, map[string]any{"name": "Nord", "slug": "nord", "admin": map[string]string{"username": "nora"}}, e.admin)
		id, nora := res["id"].(string), res["admin"].(map[string]any)
		once := nora["password"].(string)

		// Lost before the first login: the same name gets a new password.
		again := url + "/" + id + "/admin"
		if code, res := postJSONCookieStatus(t, again, map[string]string{"username": "nora"}, e.admin); code != http.StatusForbidden || res["code"] != "reauth_required" {
			t.Fatalf("second password without confirmation: HTTP %d", code)
		}
		confirmed := func(name string) (int, map[string]any) {
			return postJSONCookieStatus(t, again, map[string]string{"username": name, "reauth_password": testPW}, e.admin)
		}
		_, res = confirmed("nora")
		if _, code, _ := e.loginAs("nord", "nora", once); code != http.StatusUnauthorized {
			t.Fatalf("replaced password: HTTP %d", code)
		}
		once = res["password"].(string)
		jar, code, login := e.loginAs("nord", "nora", once)
		if code != http.StatusOK || login["needs_password_change"] != true {
			t.Fatalf("first login: HTTP %d %v", code, login)
		}
		if code, _ := getJSONCookieStatus(t, e.url+"/api/admin/users", jar); code != http.StatusForbidden {
			t.Fatalf("admin page before the password change: HTTP %d", code)
		}
		postJSONCookie(t, e.url+"/api/me/password", map[string]string{"current_password": once, "new_password": testPW}, jar)
		jar, _, _ = e.loginAs("nord", "nora", testPW)
		if code, _ := confirmed("eve"); code != http.StatusConflict {
			t.Fatalf("second administrator: HTTP %d", code)
		}

		// In charge of the own tenant and of nothing else.
		postJSONCookie(t, e.url+"/api/admin/users", map[string]string{"username": "nils", "password": testPW}, jar)
		if e.members(id) != 2 {
			t.Fatal("new user is not in the new tenant")
		}
		if code, _ := postJSONCookieStatus(t, e.url+"/api/admin/users/"+first.id+"/disable", nil, jar); code != http.StatusNotFound {
			t.Fatalf("user of another tenant: HTTP %d", code)
		}
		if code, _ := getJSONCookieStatus(t, url, jar); code != http.StatusForbidden {
			t.Fatalf("list of tenants: HTTP %d", code)
		}
		if code, _ := postJSONCookieStatus(t, again, map[string]string{"username": "x"}, jar); code != http.StatusForbidden {
			t.Fatalf("create administrator: HTTP %d", code)
		}
		if code, _ := putJSONCookieStatus(t, url+"/"+id+"/ldap", map[string]bool{"allowed": true}, jar); code != http.StatusForbidden {
			t.Fatalf("allow LDAP: HTTP %d", code)
		}
		log, _ := json.Marshal(getJSONListCookie(t, e.url+"/api/admin/audit?limit=200", jar))
		if !strings.Contains(string(log), "admin.tenant.admin_create") || strings.Contains(string(log), once) {
			t.Error("origin of the account missing in the new tenant's log, or password in it")
		}
	})
}

// U-05: the names of all tenants were public.
func TestFindingTenantNamesStayPrivate(t *testing.T) {
	e, _ := newPolicyEnv(t, "sqlite")
	if got := getJSON(t, e.url+"/api/auth/options"); got["several_tenants"] != false {
		t.Fatalf("one tenant: %v", got)
	}
	e.newTenant("geheim")
	raw, _ := json.Marshal(getJSON(t, e.url+"/api/auth/options"))
	if string(raw) != `{"several_tenants":true,"sso":[]}` {
		t.Fatalf("options: %s", raw)
	}
	res, err := http.Get(e.url + "/api/auth/tenants")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("old list: HTTP %d", res.StatusCode)
	}
}

func TestLoginWithoutTenant(t *testing.T) {
	e, _ := newPolicyEnv(t, "sqlite")
	dir := newFakeLDAP(t, nil)
	putJSONCookie(t, e.url+"/api/admin/ldap", dir.config("dc=corp"), e.admin)
	// One tenant: also for the first login from the directory.
	if _, code, res := e.loginAs("", "carla", "TEST_ONLY_c"); code != http.StatusOK || res["tenant_slug"] != "tenant" {
		t.Fatalf("one tenant: HTTP %d %v", code, res)
	}

	two := e.newTenant("two")
	e.shareLDAP(two, true)
	choose := func(token any, slug string) (int, map[string]any) {
		return postJSONCookieStatus(t, e.url+"/api/auth/login", map[string]any{"login_token": token, "tenant_slug": slug}, newJar())
	}
	_, _, res := e.loginAs("", "dora", "TEST_ONLY_d")
	if res["needs_tenant"] != true || len(res["tenants"].([]any)) != 2 || e.members(two) != 0 {
		t.Fatalf("first login with two tenants: %v", res)
	}
	// Permission withdrawn between password and choice.
	e.shareLDAP(two, false)
	if code, _ := choose(res["login_token"], "two"); code != http.StatusUnauthorized || e.members(two) != 0 {
		t.Fatalf("choice after withdrawal: HTTP %d", code)
	}
	e.shareLDAP(two, true)
	_, _, res = e.loginAs("", "dora", "TEST_ONLY_d")
	if code, out := choose(res["login_token"], "two"); code != http.StatusOK || out["tenant_slug"] != "two" || e.members(two) != 1 {
		t.Fatalf("choice: HTTP %d %v", code, out)
	}
	// With an account in one tenant there is nothing to choose.
	if _, _, res := e.loginAs("", "dora", "TEST_ONLY_d"); res["tenant_slug"] != "two" {
		t.Fatalf("existing account: %v", res)
	}
}

// A tenant's admin chooses the server of its own connection, so passwords of
// people from elsewhere must not get there.
func TestLoginWithoutTenantKeepsPasswordFromOtherTenants(t *testing.T) {
	e, _ := newPolicyEnv(t, "sqlite")
	evil := newFakeLDAP(t, nil)
	two := e.newTenant("two")
	b := instcfg.Load(e.app.Config)
	conn := evil.config("dc=evil")
	conn["id"], conn["tenant_id"], conn["name"] = "ldap_two", two, "x"
	raw, _ := json.Marshal(conn)
	var c instcfg.LDAPConnection
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	b.LDAPConnections = append(b.LDAPConnections, c)
	if err := instcfg.Save(e.app.Config, e.app.ConfigStore, b); err != nil {
		t.Fatal(err)
	}
	if opts := getJSON(t, e.url+"/api/auth/options"); opts["directory_hint"] != true {
		t.Fatal("missing organization field for separate directory")
	}
	e.user("berta")
	for _, name := range []string{"berta", "emil"} {
		if err := e.app.Vault.UpsertUser(t.Context(), store.UserRecord{
			ID: store.UserID("usr_two_" + name), TenantID: store.TenantID(two), Username: name, AuthBackend: "ldap", Status: "active", RolesJSON: `["member"]`,
		}); err != nil {
			t.Fatal(err)
		}
	}
	for _, x := range []struct{ name, pw string }{{"berta", testPW}, {"berta", "TEST_ONLY_typo"}, {"nobody", "TEST_ONLY_nobody"}} {
		e.loginAs("", x.name, x.pw)
		if evil.sawPassword(x.pw) {
			t.Errorf("%s: password reached the other tenant's server", x.name)
		}
	}
	if _, code, res := e.loginAs("", "emil", "TEST_ONLY_emil"); code != http.StatusOK || res["tenant_slug"] != "two" {
		t.Errorf("account of that tenant only: HTTP %d %v", code, res)
	}
	if _, code, _ := e.loginAs("two", "berta", "TEST_ONLY_named"); code != http.StatusOK {
		t.Errorf("tenant named: HTTP %d", code)
	}
}
