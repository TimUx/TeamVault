package server_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/teamvault/teamvault/internal/auth/ldapauth"
	"github.com/teamvault/teamvault/internal/cryptocore"
	"github.com/teamvault/teamvault/internal/store"
)

var secretWrite = regexp.MustCompile(`^(.*/api/secrets/[^/]+)(/rotate)?$`)

// withRevision adds the current revision to a change of a secret, as a client
// does that has just opened it. Tests that care set base_revision themselves.
func withRevision(t *testing.T, url string, body any, jar *cookieJar) any {
	t.Helper()
	m, ok := body.(map[string]any)
	if _, set := m["id"]; ok && !set && strings.HasSuffix(url, "/api/secrets") && m["ciphertext_b64"] != nil {
		out := maps.Clone(m)
		out["id"], _ = cryptocore.NewSecretID()
		return out
	}
	hit := secretWrite.FindStringSubmatch(url)
	if !ok || hit == nil || m["ciphertext_b64"] == nil {
		return body
	}
	if _, set := m["base_revision"]; set {
		return body
	}
	code, det := getJSONCookieStatus(t, hit[1], jar)
	if code != http.StatusOK {
		return body
	}
	out := map[string]any{"base_revision": det["revision"]}
	for k, v := range m {
		out[k] = v
	}
	return out
}

// Every request changes another part of the settings or of one account at the
// same moment. Before, each wrote back the whole record it had read.
func TestFindingSimultaneousChangesAllSurvive(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		e, _ := newPolicyEnv(t, backend)
		bob := e.user("bob")
		var wg sync.WaitGroup
		send := func(method, path string, body any, jar *cookieJar) {
			raw, _ := json.Marshal(body)
			token := jar.m["tv_session"]
			wg.Go(func() {
				req, _ := http.NewRequest(method, e.url+path, bytes.NewReader(raw))
				req.Header.Set("Content-Type", "application/json")
				setTestOrigin(req)
				req.AddCookie(&http.Cookie{Name: "tv_session", Value: token})
				res, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Error(err)
					return
				}
				res.Body.Close()
				if res.StatusCode >= 300 {
					t.Errorf("%s %s: HTTP %d", method, path, res.StatusCode)
				}
			})
		}
		const n = 8 // each needs a proof of identity, and those are limited per minute
		for i := range n {
			send("POST", "/api/admin/api-keys", map[string]any{"name": fmt.Sprint("key", i), "scopes": []string{"read"}}, e.admin)
		}
		send("PUT", "/api/admin/mail/templates", map[string]any{"invite_subject": "Hallo", "invite_body": "x"}, e.admin)
		send("PUT", "/api/me/profile", map[string]any{"display_name": "Bob B.", "email": "bob@example.test"}, bob.jar)
		send("PUT", "/api/me/preferences", map[string]any{"theme": "dark"}, bob.jar)
		wg.Wait()

		if got := len(getJSONListCookie(t, e.url+"/api/admin/api-keys", e.admin)); got != n {
			t.Errorf("%d of %d API keys left", got, n)
		}
		if got := getJSONCookie(t, e.url+"/api/admin/mail/templates", e.admin)["invite_subject"]; got != "Hallo" {
			t.Errorf("mail template %v", got)
		}
		me := getJSONCookie(t, e.url+"/api/me", bob.jar)
		if me["display_name"] != "Bob B." || me["preferences"].(map[string]any)["theme"] != "dark" {
			t.Errorf("account %v %v", me["display_name"], me["preferences"])
		}
	})
}

// What an admin decides while someone else still works with the old record stays.
func TestFindingStaleRecordKeepsWhatOthersChanged(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		e, _ := newPolicyEnv(t, backend)
		bob := e.user("bob")
		v, ctx, tenant := e.app.Vault, t.Context(), e.tenant()
		get := func() store.UserRecord {
			u, err := v.GetUser(ctx, tenant, store.UserID(bob.id))
			if err != nil {
				t.Fatal(err)
			}
			return *u
		}
		stale := get()
		if code := e.post("/api/admin/users/"+bob.id+"/disable", map[string]any{}, e.admin); code != http.StatusOK {
			t.Fatalf("disable: HTTP %d", code)
		}
		edited := stale
		edited.DisplayName = "Bob B."
		if err := v.UpdateUser(ctx, stale, edited); err != nil {
			t.Fatal(err)
		}
		if u := get(); u.Status != "disabled" || u.DisplayName != "Bob B." || !bytes.Equal(u.PublicKey, bob.pub) {
			t.Fatalf("status %q, name %q", u.Status, u.DisplayName)
		}
		// The same field: refused, nothing stored.
		edited = stale
		edited.Status, edited.Email = "pending_onboarding", "new@example.test"
		if err := v.UpdateUser(ctx, stale, edited); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("conflicting change: %v", err)
		}
		if u := get(); u.Status != "disabled" || u.Email != stale.Email {
			t.Fatalf("status %q, mail %q", u.Status, u.Email)
		}

		ten, err := v.GetTenant(ctx, tenant)
		if err != nil {
			t.Fatal(err)
		}
		a, b := *ten, *ten
		a.EscrowPublicKey, b.Name = bytes.Repeat([]byte{7}, 32), "Neu"
		if err := errors.Join(v.UpdateTenant(ctx, *ten, a), v.UpdateTenant(ctx, *ten, b)); err != nil {
			t.Fatal(err)
		}
		if got, _ := v.GetTenant(ctx, tenant); got.Name != "Neu" || len(got.EscrowPublicKey) != 32 {
			t.Fatalf("tenant %+v", got)
		}
	})
}

// The LDAP sync talks to the directory for a while. A key revoked and an
// account changed in that time must not come back when it saves.
func TestFindingLDAPSyncKeepsChangesMadeMeanwhile(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		e, _ := newPolicyEnv(t, backend)
		dir := newFakeLDAP(t, map[string]ldapauth.DirectoryUser{"anna": {DN: "uid=anna,dc=corp", Username: "anna"}})
		var once sync.Once
		var during atomic.Pointer[func()]
		dir.OnSearch = func() {
			if f := during.Load(); f != nil {
				once.Do(*f)
			}
		}
		cfg := dir.config("dc=corp")
		cfg["bind_dn"], cfg["bind_password"] = "cn=svc", "svc"
		putJSONCookie(t, e.url+"/api/admin/ldap", cfg, e.admin)
		anna := postJSONCookie(t, e.url+"/api/admin/users", map[string]any{"username": "anna", "auth_backend": "ldap"}, e.admin)["id"].(string)
		key := postJSONCookie(t, e.url+"/api/admin/api-keys", map[string]any{"name": "ci", "scopes": []string{"read"}}, e.admin)["id"].(string)

		delete(dir.Entries, "anna") // left the company
		f := func() {
			if code := e.post("/api/admin/api-keys/"+key+"/revoke", map[string]any{}, e.admin); code != http.StatusOK {
				t.Errorf("revoke: HTTP %d", code)
			}
			if code, res := putJSONCookieStatus(t, e.url+"/api/admin/users/"+anna, map[string]any{"reauth_password": testPW, "display_name": "Anna A.", "email": ""}, e.admin); code != http.StatusOK {
				t.Errorf("rename: HTTP %d %v", code, res)
			}
		}
		during.Store(&f)
		if res := postJSONCookie(t, e.url+"/api/admin/ldap/sync", map[string]any{"confirm": []string{"anna"}}, e.admin); res["disabled"] != 1.0 {
			t.Fatalf("sync %v", res)
		}
		if k := getJSONListCookie(t, e.url+"/api/admin/api-keys", e.admin)[0]; k["revoked"] != true {
			t.Fatalf("revoked key is valid again: %v", k)
		}
		u, err := e.app.Vault.GetUser(t.Context(), e.tenant(), store.UserID(anna))
		if err != nil || u.Status != "disabled" || u.DisplayName != "Anna A." {
			t.Fatalf("%+v %v", u, err)
		}
	})
}

// A tenant admin may reset a member, not a platform admin. If the member
// becomes one between the check and the save, the reset must fail.
func TestFindingRoleChangeStopsRunningReset(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		e, _ := newPolicyEnv(t, backend)
		bob := e.user("bob")
		v, ctx := e.app.Vault, t.Context()
		checked, err := v.GetUser(ctx, e.tenant(), store.UserID(bob.id))
		if err != nil {
			t.Fatal(err)
		}
		postJSONCookie(t, e.url+"/api/admin/users/"+bob.id+"/roles", map[string]any{"reauth_password": testPW, "roles": []string{"platform_admin"}}, e.admin)
		reset := *checked
		reset.LocalPasswordHash = "attacker"
		if err := v.UpdateUser(ctx, *checked, reset); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("reset after promotion: %v", err)
		}
		u, err := v.GetUser(ctx, e.tenant(), store.UserID(bob.id))
		if err != nil || u.LocalPasswordHash != checked.LocalPasswordHash || u.RolesJSON == checked.RolesJSON {
			t.Fatalf("%+v %v", u, err)
		}
	})
}
