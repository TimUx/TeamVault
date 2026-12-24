package server_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/teamvault/teamvault/internal/server"
	"github.com/teamvault/teamvault/internal/store"
)

// Audit A-03: nobody can lock themselves out by disabling their own tenant, and
// a disabled tenant can be enabled again.
func TestTenantDisableIsSafe(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		e, admin := newPolicyEnv(t, backend)
		ctx := t.Context()
		me, err := e.app.Vault.GetTenantBySlug(ctx, "tenant")
		if err != nil {
			t.Fatal(err)
		}
		own := string(me.ID)
		other, _ := postJSONCookie(t, e.url+"/api/admin/tenants", map[string]any{"name": "Zwei", "slug": "zwei"}, e.admin)["id"].(string)

		// Same login in the second tenant, as platform admin.
		u, err := e.app.Vault.GetUser(ctx, me.ID, store.UserID(admin.id))
		if err != nil {
			t.Fatal(err)
		}
		second := *u
		second.ID, second.TenantID = "usr_second", store.TenantID(other)
		if err := e.app.Vault.UpsertUser(ctx, second); err != nil {
			t.Fatal(err)
		}
		login := func(slug string) (*cookieJar, int) {
			jar := &cookieJar{m: map[string]string{}}
			code, _ := e.as("", "", nil, http.MethodPost, "/api/auth/login", map[string]string{
				"tenant_slug": slug, "username": "admin", "password": "Tk7#wQz-Lx92mRb4",
			})
			if code == http.StatusOK {
				postJSON(t, e.url+"/api/auth/login", map[string]string{
					"tenant_slug": slug, "username": "admin", "password": "Tk7#wQz-Lx92mRb4",
				}, jar)
			}
			return jar, code
		}
		set := func(id, action string, jar *cookieJar) int {
			return e.post("/api/admin/tenants/"+id+"/"+action, map[string]any{}, jar)
		}
		expect := func(what string, got, want int) {
			t.Helper()
			if got != want {
				t.Fatalf("%s: got %d, want %d", what, got, want)
			}
		}

		expect("disable own tenant", set(own, "disable", e.admin), http.StatusConflict)
		if _, code := login("tenant"); code != http.StatusOK {
			t.Fatalf("login after rejected disable: %d", code)
		}
		expect("unknown tenant", set("ten_missing", "enable", e.admin), http.StatusNotFound)
		bob := e.user("bob")
		expect("member enables", set(other, "enable", bob.jar), http.StatusForbidden)

		jar, code := login("zwei")
		expect("login second tenant", code, http.StatusOK)
		expect("disable other", set(other, "disable", e.admin), http.StatusOK)
		expect("old session of disabled tenant", set(own, "disable", jar), http.StatusUnauthorized)
		_, code = login("zwei")
		expect("login while disabled", code, http.StatusForbidden)
		expect("enable other", set(other, "enable", e.admin), http.StatusOK)
		jar, code = login("zwei")
		expect("login after enable", code, http.StatusOK)

		seen := map[any]int{}
		for _, ev := range e.items("/api/admin/audit?limit=1000", admin) {
			seen[ev["action"]]++
		}
		if seen["admin.tenant.disable"] != 1 || seen["admin.tenant.enable"] != 1 {
			t.Fatalf("audit: %v", seen)
		}

		// Both admins disable each other's tenant at once: only one may win.
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); set(other, "disable", e.admin) }()
		go func() { defer wg.Done(); set(own, "disable", jar) }()
		wg.Wait()
		list, err := e.app.Vault.ListTenants(ctx)
		if err != nil {
			t.Fatal(err)
		}
		active := 0
		for _, tn := range list {
			if tn.Status != "disabled" {
				active++
			}
		}
		if active != 1 {
			raw, _ := json.Marshal(list)
			t.Fatalf("%d active tenants: %s", active, raw)
		}
	})
}

// A login that passed its checks just before the tenant was disabled stores its
// session afterwards. Enabling the tenant must not make that session valid.
func TestTenantEnableDropsLeftoverSessions(t *testing.T) {
	e, admin := newPolicyEnv(t, "sqlite")
	ctx := t.Context()
	other, _ := postJSONCookie(t, e.url+"/api/admin/tenants", map[string]any{"name": "Zwei", "slug": "zwei"}, e.admin)["id"].(string)
	me, err := e.app.Vault.GetTenantBySlug(ctx, "tenant")
	if err != nil {
		t.Fatal(err)
	}
	u, err := e.app.Vault.GetUser(ctx, me.ID, store.UserID(admin.id))
	if err != nil {
		t.Fatal(err)
	}
	second := *u
	second.ID, second.TenantID = "usr_second", store.TenantID(other)
	if err := e.app.Vault.UpsertUser(ctx, second); err != nil {
		t.Fatal(err)
	}

	api := server.New(e.app)
	ts := httptest.NewServer(api.Handler())
	t.Cleanup(ts.Close)
	e.url = ts.URL
	session := func(tenant store.TenantID, user store.UserID) *cookieJar {
		s := api.Sessions.Create(user, tenant, "admin", []string{"platform_admin"})
		return &cookieJar{m: map[string]string{"tv_session": s.ID}}
	}
	status := func(jar *cookieJar) int {
		code, _ := getJSONCookieStatus(t, e.url+"/api/me", jar)
		return code
	}
	adm := session(me.ID, u.ID)
	set := func(action string) {
		t.Helper()
		if code := e.post("/api/admin/tenants/"+other+"/"+action, map[string]any{}, adm); code != http.StatusOK {
			t.Fatalf("%s: %d", action, code)
		}
	}

	set("disable")
	late := session(store.TenantID(other), second.ID)
	set("enable")
	if code := status(late); code != http.StatusUnauthorized {
		t.Fatalf("leftover session after enable: %d", code)
	}
	// Enabling an active tenant again logs nobody out.
	fresh := session(store.TenantID(other), second.ID)
	set("enable")
	if code := status(fresh); code != http.StatusOK {
		t.Fatalf("session after repeated enable: %d", code)
	}
}
