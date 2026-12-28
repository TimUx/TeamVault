package server_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/teamvault/teamvault/internal/auth/ldapauth"
	"github.com/teamvault/teamvault/internal/store"
)

func directoryForLogin(t *testing.T, e *policyEnv) *fakeLDAP {
	t.Helper()
	entry := ldapauth.DirectoryUser{DN: "cn=Test Person,ou=staff,dc=corp", Username: "alex"}
	dir := newFakeLDAP(t, map[string]ldapauth.DirectoryUser{"alex": entry, "alex@corp.example": entry})
	cfg := dir.config("dc=corp")
	cfg["bind_dn"], cfg["bind_password"] = "cn=reader,dc=corp", "service-only"
	cfg["user_filter"] = "(sAMAccountName=%s)"
	putJSONCookie(t, e.url+"/api/admin/ldap", cfg, e.admin)
	return dir
}

func TestLDAPFirstLoginUsesBoundEntry(t *testing.T) {
	for _, mode := range []string{"single", "automatic", "selection"} {
		t.Run(mode, func(t *testing.T) {
			e, _ := newPolicyEnv(t, "sqlite")
			dir := directoryForLogin(t, e)
			var queries atomic.Int32
			dir.OnSearch = func() { queries.Add(1) }
			if mode != "single" {
				other := e.newTenant("other")
				if mode == "selection" {
					e.shareLDAP(other, true)
				}
			}
			_, code, res := e.loginAs("", "alex", "test-only")
			if mode == "selection" {
				if res["needs_tenant"] != true || e.members(string(e.tenant())) != 1 {
					t.Fatal("expected selection before provisioning")
				}
				code, res = postJSONCookieStatus(t, e.url+"/api/auth/login", map[string]any{"login_token": res["login_token"], "tenant_slug": "tenant"}, newJar())
			}
			if code != http.StatusOK || res["tenant_slug"] != "tenant" {
				t.Fatalf("first login: HTTP %d", code)
			}
			if n := queries.Load(); n != 1 {
				t.Fatalf("LDAP searches for one login: got %d, want 1", n)
			}
			if len(e.audit("auth.ldap_provision")) != 1 {
				t.Fatal("missing account creation event")
			}
		})
	}
}

func TestLDAPConcurrentFirstLogin(t *testing.T) {
	for _, mode := range []string{"single", "automatic"} {
		t.Run(mode, func(t *testing.T) {
			eachBackend(t, func(t *testing.T, backend string) {
				testConcurrentLDAPLogin(t, backend, mode)
			})
		})
	}
}

func testConcurrentLDAPLogin(t *testing.T, backend, mode string) {
	e, _ := newPolicyEnv(t, backend)
	dir := directoryForLogin(t, e)
	names := []string{"alex", "alex@corp.example"}
	if mode == "automatic" {
		e.newTenant("other")
		names[1] = "alex"
	}
	var queries atomic.Int32
	ready := make(chan struct{})
	dir.OnSearch = func() {
		if queries.Add(1) == 2 {
			close(ready)
		}
		select {
		case <-ready:
		case <-time.After(5 * time.Second):
			t.Error("logins did not overlap")
		}
	}
	handler := e.api.Handler()
	results := make(chan int, 2)
	for _, name := range names {
		payload, _ := json.Marshal(map[string]string{"username": name, "password": "test-only"})
		req := httptest.NewRequest(http.MethodPost, e.url+"/api/auth/login", bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		setTestOrigin(req)
		go func() {
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			results <- w.Code
		}()
	}
	for range 2 {
		if code := <-results; code != http.StatusOK {
			t.Errorf("parallel login: HTTP %d", code)
		}
	}
	if n := queries.Load(); n != 2 {
		t.Errorf("LDAP searches: got %d, want 2", n)
	}
	if e.members(string(e.tenant())) != 2 || len(e.audit("auth.ldap_provision")) != 1 {
		t.Error("expected exactly one LDAP account and creation event")
	}
}

func TestLDAPFirstLoginWithNameInAnotherTenant(t *testing.T) {
	e, _ := newPolicyEnv(t, "sqlite")
	e.user("alex")
	dir := directoryForLogin(t, e)
	other := e.newTenant("other")
	e.shareLDAP(other, true)
	if _, code, _ := e.loginAs("", "alex", "test-only"); code != http.StatusUnauthorized || dir.sawPassword("test-only") {
		t.Fatal("ambiguous login must not forward a local password")
	}
	opts := getJSON(t, e.url+"/api/auth/options")
	if opts["directory_hint"] != true {
		t.Error("login form hides the organization field for shared LDAP")
	}
	if _, code, res := e.loginAs("other", "alex", "test-only"); code != http.StatusOK || res["tenant_slug"] != "other" {
		t.Fatalf("explicit directory login: HTTP %d", code)
	}
	if u, err := e.app.Vault.GetUserByUsername(t.Context(), store.TenantID(other), "alex"); err != nil || u.AuthBackend != "ldap" {
		t.Fatal("missing directory account")
	}
}

func TestLDAPFirstLoginFailureDiagnostics(t *testing.T) {
	e, _ := newPolicyEnv(t, "sqlite")
	directoryForLogin(t, e)
	for _, tc := range []struct{ name, pw, reason string }{
		{"no-such-login", "test-only", "ldap_not_found"},
		{"alex", "wrong", "ldap_bind_rejected"},
	} {
		_, code, body := e.loginAs("", tc.name, tc.pw)
		if code != http.StatusUnauthorized || body["code"] != "invalid_credentials" {
			t.Fatalf("unexpected public response: HTTP %d", code)
		}
		events := e.audit("auth.login_failed")
		if len(events) == 0 {
			t.Fatal("missing login failure")
		}
		meta := events[0]["metadata"].(map[string]any)
		raw, _ := json.Marshal(meta)
		if meta["reason"] != tc.reason || strings.Contains(string(raw), tc.name) || strings.Contains(string(raw), tc.pw) {
			t.Errorf("expected anonymous %s event, got %v", tc.reason, meta["reason"])
		}
	}
}
