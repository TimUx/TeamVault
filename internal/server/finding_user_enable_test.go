package server_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/teamvault/teamvault/internal/auth/ldapauth"
	"github.com/teamvault/teamvault/internal/store"
)

func (e *policyEnv) status(id string) string {
	e.t.Helper()
	u, err := e.app.Vault.GetUser(e.t.Context(), e.tenant(), store.UserID(id))
	if err != nil {
		e.t.Fatal(err)
	}
	return u.Status
}

// Audit B-01: a locked account can be unlocked again.
func TestDisabledUserCanBeEnabled(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		e, admin := newPolicyEnv(t, backend)
		bob := e.user("bob")
		id := e.create(admin, "read", bob)
		path := "/api/admin/users/" + bob.id
		if code := e.post(path+"/enable", map[string]any{"reauth_password": testPW}, e.admin); code != http.StatusConflict {
			t.Fatalf("enable an active account: %d", code)
		}
		e.post(path+"/disable", map[string]any{}, e.admin)
		code, res := postJSONCookieStatus(t, e.url+"/api/admin/users", map[string]string{"username": "bob", "password": testPW}, e.admin)
		if msg, _ := res["error"].(string); code != http.StatusConflict || !strings.Contains(msg, "wieder aktivieren") {
			t.Fatalf("same username again: %d %v", code, res)
		}
		if code, res := postJSONCookieStatus(t, e.url+path+"/enable", map[string]any{}, e.admin); code != http.StatusForbidden || res["code"] != "reauth_required" {
			t.Fatalf("without proof: %d %v", code, res)
		}
		if e.status(bob.id) != "disabled" {
			t.Fatal("enabled without proof")
		}
		if code := e.post(path+"/enable", map[string]any{"reauth_password": testPW}, e.admin); code != http.StatusOK || e.status(bob.id) != "active" {
			t.Fatalf("enable: %d %s", code, e.status(bob.id))
		}
		jar, _ := e.signIn("bob", testPW)
		if got := e.capability(id, policyUser{id: bob.id, jar: jar}); got == "" {
			t.Fatalf("access after enabling: %q", got)
		}
		if len(e.audit("admin.user.enable")) != 1 {
			t.Fatal("no audit entry")
		}

		// Tenant admins may not touch a platform admin.
		postJSONCookie(t, e.url+path+"/roles", map[string]any{"reauth_password": testPW, "roles": []string{"tenant_admin"}}, e.admin)
		jar, _ = e.signIn("bob", testPW)
		boss := e.user("boss")
		postJSONCookie(t, e.url+"/api/admin/users/"+boss.id+"/roles", map[string]any{"reauth_password": testPW, "roles": []string{"platform_admin"}}, e.admin)
		e.post("/api/admin/users/"+boss.id+"/disable", map[string]any{}, e.admin)
		if code := e.post("/api/admin/users/"+boss.id+"/enable", map[string]any{"reauth_password": testPW}, jar); code != http.StatusForbidden {
			t.Fatalf("tenant admin enables a platform admin: %d", code)
		}
	})
}

// Audit B-01: a wrong base DN or filter must not lock out everybody.
func TestLDAPSyncStopsWhenTooManyAreMissing(t *testing.T) {
	e, _ := newPolicyEnv(t, "sqlite")
	names := []string{"anna", "ben", "cora", "dirk"}
	entries := func(list ...string) map[string]ldapauth.DirectoryUser {
		m := map[string]ldapauth.DirectoryUser{}
		for _, n := range list {
			m[n] = ldapauth.DirectoryUser{Username: n, DN: "uid=" + n + ",dc=corp"}
		}
		return m
	}
	use := func(list ...string) {
		putJSONCookie(t, e.url+"/api/admin/ldap", newFakeLDAP(t, entries(list...)).config("dc=corp"), e.admin)
	}
	use(names...)
	ids := map[string]string{}
	for _, n := range names {
		ids[n] = postJSONCookie(t, e.url+"/api/admin/users", map[string]any{"username": n, "auth_backend": "ldap"}, e.admin)["id"].(string)
	}
	locked := func() (out []string) {
		for _, n := range names {
			if e.status(ids[n]) == "disabled" {
				out = append(out, n)
			}
		}
		return out
	}
	sync := func(body map[string]any) (int, map[string]any) {
		return postJSONCookieStatus(t, e.url+"/api/admin/ldap/sync", body, e.admin)
	}

	use() // as with a wrong base DN
	code, res := sync(map[string]any{})
	if code != http.StatusConflict || res["code"] != "ldap_sync_suspicious" || len(res["missing"].([]any)) != 4 || locked() != nil {
		t.Fatalf("all missing: %d %v %v", code, res, locked())
	}
	e.policy(map[string]any{"ldap_sync_hours": 1})
	e.api.LDAPSyncDue()
	if locked() != nil || len(e.audit("admin.ldap.sync_refused")) != 1 {
		t.Fatalf("automatic sync: %v", locked())
	}

	use("ben", "cora", "dirk")
	if code, res := sync(map[string]any{"dry_run": true}); code != http.StatusOK || res["suspicious"] != false || len(res["missing"].([]any)) != 1 || locked() != nil {
		t.Fatalf("dry run: %d %v", code, res)
	}
	if code, res := sync(map[string]any{}); code != http.StatusOK || res["disabled"] != 1.0 || strings.Join(locked(), " ") != "anna" {
		t.Fatalf("one person left: %d %v %v", code, res, locked())
	}

	// Named explicitly, but only who is really missing.
	use("dirk")
	if code, res := sync(map[string]any{"confirm": []string{"ben", "dirk"}}); code != http.StatusOK || res["disabled"] != 1.0 || strings.Join(locked(), " ") != "anna ben" {
		t.Fatalf("confirmed: %d %v %v", code, res, locked())
	}
}
