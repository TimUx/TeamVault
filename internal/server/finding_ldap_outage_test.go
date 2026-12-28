package server_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/teamvault/teamvault/internal/auth/ldapauth"
)

// An unreachable directory must not look like a wrong password, and the answer
// must not show which names exist (E-07).
func TestFindingLDAPOutageIsNamed(t *testing.T) {
	e, _ := newPolicyEnv(t, "sqlite")
	e.user("nina")
	dir := newFakeLDAP(t, map[string]ldapauth.DirectoryUser{"anna": {DN: "cn=anna,dc=x", Username: "anna"}})
	putJSONCookie(t, e.url+"/api/admin/ldap", dir.config("dc=x"), e.admin)

	login := func(tenant, name, pw string) (int, map[string]any) {
		t.Helper()
		return postJSONCookieStatus(t, e.url+"/api/auth/login", map[string]string{"tenant_slug": tenant, "username": name, "password": pw}, newJar())
	}
	if code, _ := login("tenant", "anna", "right"); code != http.StatusOK {
		t.Fatalf("directory login: HTTP %d", code)
	}
	for _, name := range []string{"anna", "nina", "nobody"} {
		if code, body := login("tenant", name, "wrong"); code != http.StatusUnauthorized {
			t.Fatalf("%s, directory up: HTTP %d %v", name, code, body)
		}
	}
	dir.Close()
	for _, tenant := range []string{"tenant", ""} {
		for _, name := range []string{"anna", "nina", "nobody"} {
			code, body := login(tenant, name, "wrong")
			if code != http.StatusServiceUnavailable || body["code"] != "ldap_down" || !strings.Contains(body["error"].(string), "nicht erreichbar") {
				t.Errorf("tenant %q, %s: HTTP %d %v", tenant, name, code, body)
			}
		}
	}
	// Local accounts keep working.
	if code, _ := login("tenant", "nina", testPW); code != http.StatusOK {
		t.Errorf("local login during the outage: HTTP %d", code)
	}
	reasons := map[string]int{}
	for _, x := range e.audit("auth.login_failed") {
		reasons[x["metadata"].(map[string]any)["reason"].(string)]++
	}
	// Up: anna, nina, nobody. Down, each with and without tenant: anna and nobody
	// could not be checked, nina's local password was wrong.
	if reasons["ldap_down"] < 3 || reasons["password"] != 3 || reasons["ldap_bind_rejected"] != 2 {
		t.Errorf("reasons: %v", reasons)
	}
}
