package server_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

func enableTOTP(t *testing.T, url string, jar *cookieJar) {
	t.Helper()
	setup := postJSONCookie(t, url+"/api/totp/setup", map[string]any{}, jar)
	code, err := totp.GenerateCode(setup["secret"].(string), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	postJSONCookie(t, url+"/api/totp/enable", map[string]string{"code": code}, jar)
}

// A 2FA requirement used to reach people only at their next login, which a
// remembered session puts off for up to 90 days.
func TestNewTOTPRequirementReachesRunningSessions(t *testing.T) {
	const pw = "Tk7#wQz-Lx92mRb4"
	for _, c := range []struct{ name, path string }{
		{"platform", "/api/admin/policy"},
		{"tenant", "/api/admin/tenant/settings"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, _ := newPolicyEnv(t, "json")
			token := postJSONCookie(t, e.url+"/api/admin/api-keys", map[string]any{"name": "k", "scopes": []string{"read"}}, e.admin)["token"].(string)
			remembered := &cookieJar{m: map[string]string{}}
			login := postJSON(t, e.url+"/api/auth/login", map[string]any{"tenant_slug": "tenant", "username": "admin", "password": pw, "remember_login": true}, remembered)
			if login["remembered_login"] != true || login["needs_totp_setup"] != false {
				t.Fatalf("login: %v", login)
			}
			set := func(on bool) {
				t.Helper()
				if st, out := putJSONCookieStatus(t, e.url+c.path, map[string]any{"totp_required": on, "session_hours": 8}, e.admin); st != http.StatusOK {
					t.Fatalf("policy: %d %v", st, out)
				}
			}
			expect := func(jar *cookieJar, want int) map[string]any {
				t.Helper()
				st, out := getJSONCookieStatus(t, e.url+"/api/vault/status", jar)
				if st != want {
					t.Fatalf("got %d, want %d (%v)", st, want, out)
				}
				return out
			}

			expect(remembered, http.StatusOK)
			set(true)
			for _, jar := range []*cookieJar{remembered, e.admin} { // the admin's own session as well
				if out := expect(jar, http.StatusForbidden); out["code"] != "totp_setup_required" {
					t.Fatalf("answer: %v", out)
				}
			}
			if me := getJSONCookie(t, e.url+"/api/me", remembered); me["needs_totp_setup"] != true {
				t.Fatalf("me: %v", me)
			}
			if st, out := e.as("", token, nil, http.MethodGet, "/api/vault/status", nil); st != http.StatusOK {
				t.Fatalf("api key: %d %v", st, out)
			}

			enableTOTP(t, e.url, remembered)
			// Same sessions, no new login.
			expect(remembered, http.StatusOK)
			expect(e.admin, http.StatusOK)
		})
	}
}

// Whoever has not set up 2FA yet is free again once the requirement is gone.
func TestWithdrawnTOTPRequirementFreesSessions(t *testing.T) {
	e, _ := newPolicyEnv(t, "json")
	postJSONCookie(t, e.url+"/api/admin/users", map[string]any{"username": "berta", "password": "Tk7#wQz-Lx92mRb4"}, e.admin)
	enableTOTP(t, e.url, e.admin)
	berta := &cookieJar{m: map[string]string{}}
	postJSON(t, e.url+"/api/auth/login", map[string]string{"tenant_slug": "tenant", "username": "berta", "password": "Tk7#wQz-Lx92mRb4"}, berta)
	for _, on := range []bool{false, true, false} {
		putJSONCookie(t, e.url+"/api/admin/tenant/settings", map[string]any{"totp_required": on}, e.admin)
		if me := getJSONCookie(t, e.url+"/api/me", berta); me["needs_totp_setup"] != on {
			t.Fatalf("required %v: %v", on, me)
		}
	}
}
