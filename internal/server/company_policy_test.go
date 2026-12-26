package server_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/teamvault/teamvault/internal/bootstrap"
	"github.com/teamvault/teamvault/internal/cryptocore"
	"github.com/teamvault/teamvault/internal/server"
	"github.com/teamvault/teamvault/internal/store"
)

type policyEnv struct {
	t     *testing.T
	app   *bootstrap.Result
	api   *server.API
	url   string
	admin *cookieJar
	argon cryptocore.Argon2Params
}

type policyUser struct {
	id  string
	jar *cookieJar
	pub []byte
}

func newPolicyEnv(t *testing.T, backend string) (*policyEnv, policyUser) {
	t.Helper()
	dir := t.TempDir()
	app, err := bootstrap.Run(bootstrap.Options{DataDir: dir, UnlockKey: bytes.Repeat([]byte("s"), 32)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.Vault.Close() })
	api := server.New(app)
	ts := httptest.NewServer(api.Handler())
	t.Cleanup(ts.Close)
	e := &policyEnv{t: t, app: app, api: api, url: ts.URL, admin: &cookieJar{m: map[string]string{}},
		argon: cryptocore.Argon2Params{Time: 2, Memory: 19456, Threads: 1, KeyLen: 32}}
	postJSON(t, e.url+"/api/setup/commit", map[string]any{
		"storage": map[string]string{"backend": backend, "dsn": filepath.Join(dir, "vault."+backend)},
		"tenant":  map[string]any{"name": "Tenant", "slug": "tenant", "recovery_mode": "user_kit"},
		"admin":   map[string]string{"username": "admin", "password": "Tk7#wQz-Lx92mRb4"},
		"argon2":  e.argon,
	}, nil)
	return e, e.login("admin", e.admin)
}

func (e *policyEnv) login(name string, jar *cookieJar) policyUser {
	e.t.Helper()
	postJSON(e.t, e.url+"/api/auth/login", map[string]string{
		"tenant_slug": "tenant", "username": name, "password": "Tk7#wQz-Lx92mRb4",
	}, jar)
	kp, _ := onboardUser(e.t, e.url, jar, []byte("TEST_ONLY_"+name), e.argon)
	me := getJSONCookie(e.t, e.url+"/api/me", jar)
	return policyUser{id: me["user_id"].(string), jar: jar, pub: bytes.Clone(kp.Public[:])}
}

func (e *policyEnv) user(name string) policyUser {
	e.t.Helper()
	postJSONCookie(e.t, e.url+"/api/admin/users", map[string]string{
		"username": name, "password": "Tk7#wQz-Lx92mRb4", "display_name": name,
	}, e.admin)
	return e.login(name, &cookieJar{m: map[string]string{}})
}

func (e *policyEnv) sealed(kv uint32, users ...policyUser) map[string]any {
	e.t.Helper()
	dk, _ := cryptocore.GenerateDataKey()
	title, _ := cryptocore.EncryptPayload([]byte("Doc"), dk, kv)
	body, _ := cryptocore.EncryptPayload([]byte(`{"n":1}`), dk, kv)
	envs := []map[string]any{}
	for _, u := range users {
		env, err := cryptocore.SealDataKeyForRecipient(dk, u.pub, kv)
		if err != nil {
			e.t.Fatal(err)
		}
		m := envAPI(u.id, env)
		m["key_version"] = kv
		envs = append(envs, m)
	}
	return map[string]any{
		"title_ciphertext_b64": base64.StdEncoding.EncodeToString(title.Ciphertext),
		"title_nonce_b64":      base64.StdEncoding.EncodeToString(title.Nonce),
		"ciphertext_b64":       base64.StdEncoding.EncodeToString(body.Ciphertext),
		"nonce_b64":            base64.StdEncoding.EncodeToString(body.Nonce),
		"key_version":          kv, "envelopes": envs,
	}
}

func (e *policyEnv) post(path string, body any, jar *cookieJar) int {
	e.t.Helper()
	raw, _ := json.Marshal(withRevision(e.t, e.url+path, body, jar))
	req, _ := http.NewRequest(http.MethodPost, e.url+path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	setTestOrigin(req)
	req.AddCookie(&http.Cookie{Name: "tv_session", Value: jar.m["tv_session"]})
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode
}

func (e *policyEnv) capability(id string, u policyUser) string {
	e.t.Helper()
	c, _ := getJSONCookie(e.t, e.url+"/api/secrets/"+id+"/access", u.jar)["my_capability"].(string)
	return c
}

func TestCompanyPolicyDefaultsRangesAndLegacyUpdates(t *testing.T) {
	e, admin := newPolicyEnv(t, "sqlite")
	want := map[string]any{
		"unlock_idle_minutes": 5.0, "unlock_idle_seconds": 300.0, "clipboard_clear_seconds": 12.0,
		"offline_retention_days": 30.0, "lock_on_minimize": true, "lock_on_screen_lock": true, "block_printing": true,
		"ssh_agent_minutes": 0.0,
	}
	check := func() {
		t.Helper()
		got := getJSONCookie(t, e.url+"/api/policy/client", admin.jar)
		for k, v := range want {
			if got[k] != v {
				t.Fatalf("%s = %v, want %v", k, got[k], v)
			}
		}
	}
	check()
	putJSONCookie(t, e.url+"/api/admin/policy", map[string]any{
		"unlock_idle_minutes": 10, "clipboard_clear_seconds": 20, "offline_retention_days": 7, "ssh_agent_minutes": 60,
		"lock_on_minimize": false, "lock_on_screen_lock": false, "block_printing": false,
	}, admin.jar)
	want = map[string]any{
		"unlock_idle_seconds": 600.0, "clipboard_clear_seconds": 20.0, "offline_retention_days": 7.0, "ssh_agent_minutes": 60.0,
		"lock_on_minimize": false, "lock_on_screen_lock": false, "block_printing": false,
	}
	check()
	// Admin clients that do not know the fields must not reset them.
	putJSONCookie(t, e.url+"/api/admin/policy", map[string]any{"totp_required": false}, admin.jar)
	check()
	for field, values := range map[string][]int{
		"unlock_idle_minutes": {1441}, "clipboard_clear_seconds": {0, 4, 301}, "offline_retention_days": {0, -1, 366},
		"ssh_agent_minutes": {-1, 481},
	} {
		for _, v := range values {
			if code, _ := putJSONCookieStatus(t, e.url+"/api/admin/policy", map[string]any{field: v}, admin.jar); code != http.StatusBadRequest {
				t.Fatalf("%s=%d: got %d, want 400", field, v, code)
			}
		}
	}
	check()
	// Company policies are platform-wide: members cannot change them.
	bob := e.user("bob")
	if code, _ := putJSONCookieStatus(t, e.url+"/api/admin/policy", map[string]any{"clipboard_clear_seconds": 60}, bob.jar); code != http.StatusForbidden {
		t.Fatalf("member policy update: got %d, want 403", code)
	}
	check()
}

func TestSharedSecretSurvivesInactiveCreator(t *testing.T) {
	for _, backend := range []string{"sqlite", "json"} {
		t.Run(backend, func(t *testing.T) {
			e, admin := newPolicyEnv(t, backend)
			creator, member, late := e.user("creator"), e.user("member"), e.user("late")
			body := e.sealed(1, creator, member)
			body["share_user_ids"] = []string{member.id}
			body["share_capability"] = "read"
			id := postJSONCookie(t, e.url+"/api/secrets", body, creator.jar)["id"].(string)
			if got := e.capability(id, member); got != store.CapWrite {
				t.Fatalf("member capability = %q, want write", got)
			}

			if code := e.post("/api/admin/users/"+creator.id+"/disable", map[string]any{}, admin.jar); code != http.StatusOK {
				t.Fatalf("disable: %d", code)
			}
			if st, _ := getJSONCookieStatus(t, e.url+"/api/secrets/"+id, member.jar); st != http.StatusOK {
				t.Fatalf("read after creator disabled: %d", st)
			}
			update := e.sealed(1)
			delete(update, "envelopes")
			if code, out := putJSONCookieStatus(t, e.url+"/api/secrets/"+id, update, member.jar); code != http.StatusOK {
				t.Fatalf("edit after creator disabled: %d %v", code, out)
			}
			if got := e.capability(id, member); got != store.CapShare {
				t.Fatalf("member capability = %q, want share", got)
			}
			if code := deleteStatus(t, e.url+"/api/secrets/"+id, member.jar); code != http.StatusForbidden {
				t.Fatalf("member delete: got %d, want 403", code)
			}
			// The member hands access to an admin, who can then manage it
			// without a key for the disabled creator.
			for _, u := range []policyUser{admin, late} {
				if code := e.post("/api/secrets/"+id+"/share", map[string]any{"envelopes": e.sealed(1, u)["envelopes"]}, member.jar); code != http.StatusOK {
					t.Fatalf("share after creator disabled: %d", code)
				}
			}
			if got := e.capability(id, admin); got != store.CapAdmin {
				t.Fatalf("admin capability = %q, want admin", got)
			}
			rotate := e.sealed(2, admin, member)
			rotate["drop_user_ids"] = []string{late.id}
			if code := e.post("/api/secrets/"+id+"/rotate", rotate, admin.jar); code != http.StatusOK {
				t.Fatalf("rotate without inactive creator: %d", code)
			}
			if st, _ := getJSONCookieStatus(t, e.url+"/api/secrets/"+id, member.jar); st != http.StatusOK {
				t.Fatalf("read after rotation: %d", st)
			}
			if st, _ := getJSONCookieStatus(t, e.url+"/api/secrets/"+id, late.jar); st != http.StatusForbidden {
				t.Fatalf("revoked user read: got %d, want 403", st)
			}
		})
	}
}

func TestRotationStillRequiresActiveCreator(t *testing.T) {
	e, admin := newPolicyEnv(t, "sqlite")
	creator := e.user("creator")
	body := e.sealed(1, creator, admin)
	body["share_user_ids"] = []string{admin.id}
	body["share_capability"] = "admin"
	id := postJSONCookie(t, e.url+"/api/secrets", body, creator.jar)["id"].(string)
	if code := e.post("/api/secrets/"+id+"/rotate", e.sealed(2, admin), admin.jar); code != http.StatusBadRequest {
		t.Fatalf("rotation dropped an active creator: %d", code)
	}
}

func TestGroupRemovalKeepsRemainingAccess(t *testing.T) {
	for _, backend := range []string{"sqlite", "json"} {
		t.Run(backend, func(t *testing.T) {
			e, admin := newPolicyEnv(t, backend)
			creator, both, single := e.user("creator"), e.user("both"), e.user("single")
			var groups []string
			for _, name := range []string{"g1", "g2"} {
				gid := postJSONCookie(t, e.url+"/api/admin/groups", map[string]string{"name": name}, admin.jar)["id"].(string)
				groups = append(groups, gid)
				for _, u := range []policyUser{creator, both, single} {
					if name == "g2" && u.id == single.id {
						continue
					}
					e.post("/api/admin/groups/"+gid+"/members", map[string]string{"user_id": u.id}, admin.jar)
				}
			}
			body := e.sealed(1, creator, both, single)
			body["share_group_ids"] = groups
			id := postJSONCookie(t, e.url+"/api/secrets", body, creator.jar)["id"].(string)
			for _, u := range []policyUser{creator, both, single} {
				if code := deleteStatus(t, e.url+"/api/admin/groups/"+groups[0]+"/members/"+u.id, admin.jar); code != http.StatusOK {
					t.Fatalf("remove member: %d", code)
				}
			}
			for u, want := range map[string]int{creator.id: 200, both.id: 200, single.id: 403} {
				jar := map[string]*cookieJar{creator.id: creator.jar, both.id: both.jar, single.id: single.jar}[u]
				if st, _ := getJSONCookieStatus(t, e.url+"/api/secrets/"+id, jar); st != want {
					t.Fatalf("access after group removal: got %d, want %d", st, want)
				}
			}
		})
	}
}
