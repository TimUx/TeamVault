package server_test

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/teamvault/teamvault/internal/auth/ldapauth"
	"github.com/teamvault/teamvault/internal/store"
)

// Audit S-02: a tenant admin must not become platform admin by sending a
// platform admin's login to a directory of their own.
func TestTenantAdminCannotRedirectAPlatformAdminsLogin(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		e, _ := newPolicyEnv(t, backend)
		good := newFakeLDAP(t, map[string]ldapauth.DirectoryUser{"boss": {Username: "boss", DN: "uid=boss,dc=corp"}})
		good.Passwords = map[string]string{"uid=boss,dc=corp": "TEST_ONLY_boss"}
		evil := newFakeLDAP(t, map[string]ldapauth.DirectoryUser{"boss": {Username: "boss", DN: "uid=boss,dc=evil"}})
		org := e.user("orgadmin")
		roles := func(id string, r ...string) {
			postJSONCookie(t, e.url+"/api/admin/users/"+id+"/roles", map[string]any{"reauth_password": testPW, "roles": r, "ldap_server": fmt.Sprintf("127.0.0.1:%d", good.Port)}, e.admin)
		}
		roles(org.id, "tenant_admin")
		orgJar, _ := e.signIn("orgadmin", testPW)
		putJSONCookie(t, e.url+"/api/admin/ldap", good.config("dc=corp"), e.admin)
		conn := postJSONCookie(t, e.url+"/api/admin/ldap/connections", good.config("dc=corp"), orgJar)
		e.signIn("boss", "TEST_ONLY_boss")

		var boss store.UserRecord
		users, err := e.app.Vault.ListUsers(context.Background(), e.tenant(), store.UserQuery{Limit: 50})
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range users {
			if u.Username == "boss" {
				boss = u
			}
		}
		roles(string(boss.ID), "platform_admin")

		if code, _ := putJSONCookieStatus(t, e.url+"/api/admin/ldap", evil.config("dc=evil"), orgJar); code != http.StatusForbidden {
			t.Errorf("change: %d", code)
		}
		if code, _ := postJSONCookieStatus(t, e.url+"/api/admin/ldap/connections", evil.config("dc=evil"), orgJar); code != http.StatusForbidden {
			t.Errorf("new connection: %d", code)
		}
		if code := deleteStatus(t, e.url+"/api/admin/ldap/connections/"+conn["id"].(string), orgJar); code != http.StatusForbidden {
			t.Errorf("delete: %d", code)
		}
		if code, _ := postJSONCookieStatus(t, e.url+"/api/auth/login", map[string]string{"tenant_slug": "tenant", "username": "boss", "password": "anything"}, newJar()); code == http.StatusOK {
			t.Fatal("signed in as platform admin with any password")
		}

		roles(string(boss.ID), "member")
		if code, res := putJSONCookieStatus(t, e.url+"/api/admin/ldap", good.config("dc=corp"), orgJar); code != http.StatusOK {
			t.Errorf("without an LDAP platform admin: %d %v", code, res)
		}
	})
}

// Checking the roles and saving the connection is one step, so that nobody
// becomes platform admin in between.
func TestLDAPChangeAndPromotionTakeTurns(t *testing.T) {
	e, _ := newPolicyEnv(t, "json")
	dir := newFakeLDAP(t, nil)
	org, anna, berta := e.user("orgadmin"), e.user("anna"), e.user("berta")
	postJSONCookie(t, e.url+"/api/admin/users/"+org.id+"/roles", map[string]any{"reauth_password": testPW, "roles": []string{"tenant_admin"}}, e.admin)
	orgJar, _ := e.signIn("orgadmin", testPW)
	conn := postJSONCookie(t, e.url+"/api/admin/ldap/connections", dir.config("dc=a"), orgJar)

	roles := map[string]any{"reauth_password": testPW, "roles": []string{"platform_admin"}}
	for name, request := range map[string]func() int{
		"roles": func() int { return e.post("/api/admin/users/"+anna.id+"/roles", roles, e.admin) },
		"edit": func() int {
			c, _ := putJSONCookieStatus(t, e.url+"/api/admin/users/"+berta.id, roles, e.admin)
			return c
		},
		"ldap": func() int {
			c, _ := putJSONCookieStatus(t, e.url+"/api/admin/ldap", dir.config("dc=b"), orgJar)
			return c
		},
		"new":    func() int { return e.post("/api/admin/ldap/connections", dir.config("dc=c"), orgJar) },
		"delete": func() int { return deleteStatus(t, e.url+"/api/admin/ldap/connections/"+conn["id"].(string), orgJar) },
	} {
		release := e.api.HoldLDAPRights()
		done := make(chan int, 1)
		go func() { done <- request() }()
		select {
		case code := <-done:
			t.Errorf("%s did not wait: %d", name, code)
			release()
			continue
		case <-time.After(300 * time.Millisecond):
		}
		release()
		if code := <-done; code != http.StatusOK {
			t.Errorf("%s: %d", name, code)
		}
	}
}

// Audit S-06: no new connection without encryption; existing ones keep working.
func TestLDAPNeedsEncryption(t *testing.T) {
	e, _ := newPolicyEnv(t, "sqlite")
	cfg := map[string]any{"enabled": true, "host": "ldap.example.invalid", "base_dn": "dc=x", "bind_dn": "cn=svc", "bind_password": "x"}
	put := func() (int, map[string]any) { return putJSONCookieStatus(t, e.url+"/api/admin/ldap", cfg, e.admin) }
	code, res := put()
	if msg, _ := res["error"].(string); code != http.StatusBadRequest || !strings.Contains(msg, "StartTLS") {
		t.Fatalf("plaintext saved: %d %v", code, res)
	}
	if code, res := postJSONCookieStatus(t, e.url+"/api/admin/ldap/test", cfg, e.admin); code != http.StatusBadRequest || !strings.Contains(res["error"].(string), "StartTLS wählen") {
		t.Fatalf("plaintext test: %d %v", code, res)
	}
	if code, _ := postJSONCookieStatus(t, e.url+"/api/admin/ldap/connections", cfg, e.admin); code != http.StatusBadRequest {
		t.Fatalf("plaintext connection: %d", code)
	}
	for _, k := range []string{"use_tls", "start_tls"} {
		cfg["use_tls"], cfg["start_tls"] = false, false
		cfg[k] = true
		if code, res := put(); code != http.StatusOK {
			t.Fatalf("%s: %d %v", k, code, res)
		}
		if getJSONCookie(t, e.url+"/api/admin/overview", e.admin)["ldap_insecure"] != false {
			t.Fatalf("%s reported as insecure", k)
		}
	}
	// Turning encryption off must not carry the stored password along.
	t.Setenv("TEAMVAULT_LDAP_ALLOW_PLAINTEXT", "1")
	cfg["start_tls"], cfg["bind_password"] = false, "***"
	if code, _ := put(); code != http.StatusBadRequest {
		t.Fatalf("stored password for a plaintext connection: %d", code)
	}
	cfg["bind_password"] = "x"
	if code, res := put(); code != http.StatusOK {
		t.Fatalf("explicitly allowed: %d %v", code, res)
	}
	if getJSONCookie(t, e.url+"/api/admin/overview", e.admin)["ldap_insecure"] != true {
		t.Fatal("no hint about the plaintext connection")
	}
}
