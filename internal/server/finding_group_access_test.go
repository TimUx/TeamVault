package server_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/teamvault/teamvault/internal/bootstrap"
	"github.com/teamvault/teamvault/internal/cryptocore"
	"github.com/teamvault/teamvault/internal/server"
	"github.com/teamvault/teamvault/internal/store"
)

type groupUser struct {
	id  string
	jar *cookieJar
	kp  cryptocore.KeyPair
}

// groupFixture: owner shares a secret with group Ops, whose only member is reader.
type groupFixture struct {
	app                  *bootstrap.Result
	url, gid, sid        string
	dk                   []byte
	owner, reader, admin groupUser
}

func newGroupFixture(t *testing.T, backend string) *groupFixture {
	t.Helper()
	dir := t.TempDir()
	app, err := bootstrap.Run(bootstrap.Options{DataDir: dir, UnlockKey: bytes.Repeat([]byte("g"), 32)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.Vault.Close() })
	ts := httptest.NewServer(server.New(app).Handler())
	t.Cleanup(ts.Close)
	const pw = "Tk7#wQz-Lx92mRb4"
	argon := cryptocore.Argon2Params{Time: 2, Memory: 19456, Threads: 1, KeyLen: 32}
	postJSON(t, ts.URL+"/api/setup/commit", map[string]any{
		"storage": map[string]string{"backend": backend, "dsn": filepath.Join(dir, "vault.store")},
		"tenant":  map[string]any{"name": "T", "slug": "t1", "recovery_mode": "user_kit"},
		"admin":   map[string]string{"username": "root", "password": pw},
		"argon2":  argon,
	}, nil)
	login := func(name string) groupUser {
		u := groupUser{jar: &cookieJar{m: map[string]string{}}}
		postJSON(t, ts.URL+"/api/auth/login", map[string]string{"tenant_slug": "t1", "username": name, "password": pw}, u.jar)
		u.kp, _ = onboardUser(t, ts.URL, u.jar, []byte("TEST_ONLY_"+name+"_MP"), argon)
		u.id, _ = getJSONCookie(t, ts.URL+"/api/me", u.jar)["user_id"].(string)
		return u
	}
	f := &groupFixture{app: app, url: ts.URL}
	f.admin = login("root")
	for _, name := range []string{"owner", "reader"} {
		postJSONCookie(t, ts.URL+"/api/admin/users", map[string]string{"username": name, "password": pw, "display_name": name}, f.admin.jar)
	}
	f.owner, f.reader = login("owner"), login("reader")
	f.gid, _ = postJSONCookie(t, ts.URL+"/api/admin/groups", map[string]string{"name": "Ops"}, f.admin.jar)["id"].(string)
	for _, u := range []groupUser{f.owner, f.reader} {
		postJSONCookie(t, ts.URL+"/api/admin/groups/"+f.gid+"/members", map[string]string{"user_id": u.id}, f.admin.jar)
	}
	f.dk, _ = cryptocore.GenerateDataKey()
	body := f.content()
	body["envelopes"] = []map[string]any{f.envelope(f.owner)}
	f.sid, _ = postJSONCookie(t, ts.URL+"/api/secrets", body, f.owner.jar)["id"].(string)
	postJSONCookie(t, ts.URL+"/api/secrets/"+f.sid+"/share-group", map[string]any{
		"group_id": f.gid, "capability": store.CapWrite, "envelopes": []map[string]any{f.envelope(f.reader)},
	}, f.owner.jar)
	return f
}

func (f *groupFixture) envelope(u groupUser) map[string]any {
	env, _ := cryptocore.SealDataKeyForRecipient(f.dk, u.kp.Public[:], 1)
	return envAPI(u.id, env)
}

func (f *groupFixture) content() map[string]any {
	title, _ := cryptocore.EncryptPayload([]byte("Doc"), f.dk, 1)
	body, _ := cryptocore.EncryptPayload([]byte(`{"n":1}`), f.dk, 1)
	return map[string]any{
		"title_ciphertext_b64": base64.StdEncoding.EncodeToString(title.Ciphertext),
		"title_nonce_b64":      base64.StdEncoding.EncodeToString(title.Nonce),
		"ciphertext_b64":       base64.StdEncoding.EncodeToString(body.Ciphertext),
		"nonce_b64":            base64.StdEncoding.EncodeToString(body.Nonce),
		"key_version":          1,
	}
}

// Audit A-02: deleting a group must take access away, not raise it to write.
func TestDeleteGroupTakesAccessAway(t *testing.T) {
	for _, backend := range []string{"sqlite", "json"} {
		t.Run(backend, func(t *testing.T) {
			f := newGroupFixture(t, backend)
			secret := f.url + "/api/secrets/" + f.sid
			if code, _ := getJSONCookieStatus(t, secret, f.reader.jar); code != http.StatusOK {
				t.Fatalf("member before delete: %d", code)
			}
			if code := deleteStatus(t, f.url+"/api/admin/groups/"+f.gid, f.admin.jar); code != http.StatusOK {
				t.Fatalf("delete group: %d", code)
			}
			if code, _ := getJSONCookieStatus(t, secret, f.reader.jar); code != http.StatusForbidden {
				t.Errorf("GET by former member: %d, want 403", code)
			}
			if code, _ := putJSONCookieStatus(t, secret, f.content(), f.reader.jar); code != http.StatusForbidden {
				t.Errorf("PUT by former member: %d, want 403", code)
			}
			access := getJSONCookie(t, secret+"/access", f.owner.jar)
			if access["my_capability"] != store.CapAdmin || access["visibility"] != string(store.VisibilityPrivate) {
				t.Errorf("owner after delete: %v / %v", access["my_capability"], access["visibility"])
			}
		})
	}
}

type noMetaWrites struct{ store.VaultStore }

func (noMetaWrites) PutSecretMeta(context.Context, store.SecretMeta) error {
	return errors.New("disk full")
}

// Once access is revoked, the client must learn which keys to renew, even if
// the visibility cannot be updated: a second delete would no longer find them.
func TestDeleteGroupReturnsRotationsDespiteLaterFailure(t *testing.T) {
	f := newGroupFixture(t, "sqlite")
	f.app.Vault = noMetaWrites{f.app.Vault}
	req, _ := http.NewRequest(http.MethodDelete, f.url+"/api/admin/groups/"+f.gid, nil)
	setTestOrigin(req)
	req.AddCookie(&http.Cookie{Name: "tv_session", Value: f.admin.jar.m["tv_session"]})
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var body struct {
		IDs []string `json:"rotate_secret_ids"`
	}
	_ = json.NewDecoder(res.Body).Decode(&body)
	if res.StatusCode != http.StatusOK || len(body.IDs) != 1 || body.IDs[0] != f.sid {
		t.Fatalf("delete: %d, rotate %v, want %s", res.StatusCode, body.IDs, f.sid)
	}
}

// Audit A-02: an envelope left over without any share record allows reading only.
func TestEnvelopeWithoutShareIsReadOnly(t *testing.T) {
	f := newGroupFixture(t, "sqlite")
	body := f.content()
	body["visibility"] = "shared"
	body["share_group_ids"] = []string{f.gid}
	body["envelopes"] = []map[string]any{f.envelope(f.owner), f.envelope(f.admin)}
	sid, _ := postJSONCookie(t, f.url+"/api/secrets", body, f.owner.jar)["id"].(string)
	if got := getJSONCookie(t, f.url+"/api/secrets/"+sid+"/access", f.admin.jar)["my_capability"]; got != store.CapRead {
		t.Errorf("capability = %v, want read", got)
	}
	if code, _ := putJSONCookieStatus(t, f.url+"/api/secrets/"+sid, f.content(), f.admin.jar); code != http.StatusForbidden {
		t.Errorf("PUT: %d, want 403", code)
	}
}

// Audit A-01: an administrator who joins a group gets its secrets only if
// somebody with the right to share agrees.
func TestNewGroupMemberNeedsConfirmation(t *testing.T) {
	f := newGroupFixture(t, "sqlite")
	postJSONCookie(t, f.url+"/api/admin/groups/"+f.gid+"/members", map[string]string{"user_id": f.admin.id}, f.admin.jar)
	secret := f.url + "/api/secrets/" + f.sid
	gaps := func(u groupUser) []any {
		items, _ := getJSONCookie(t, f.url+"/api/secrets/group-share-gaps", u.jar)["items"].([]any)
		return items
	}
	share := func(u groupUser) int {
		code, _ := postJSONCookieStatus(t, secret+"/share-group", map[string]any{
			"group_id": f.gid, "envelopes": []map[string]any{f.envelope(f.admin)},
		}, u.jar)
		return code
	}
	if got := gaps(f.reader); len(got) != 0 {
		t.Errorf("gaps offered to a member without share right: %v", got)
	}
	if code := share(f.reader); code != http.StatusForbidden {
		t.Errorf("catch-up without share right: %d, want 403", code)
	}
	// Rotation reuses this list, so it must not let the new member in either.
	for _, k := range getJSONListCookie(t, secret+"/group-member-keys?group_id="+f.gid, f.owner.jar) {
		if k["user_id"] == f.admin.id {
			t.Error("unconfirmed member is part of the rotation recipients")
		}
	}
	if code, _ := getJSONCookieStatus(t, secret, f.admin.jar); code != http.StatusForbidden {
		t.Errorf("admin before confirmation: %d, want 403", code)
	}
	items := gaps(f.owner)
	if len(items) != 1 || items[0].(map[string]any)["group_name"] != "Ops" {
		t.Fatalf("gaps for the owner: %v", items)
	}
	if code := share(f.owner); code != http.StatusOK {
		t.Fatalf("confirmation by the owner: %d", code)
	}
	if code, _ := getJSONCookieStatus(t, secret, f.admin.jar); code != http.StatusOK {
		t.Errorf("admin after confirmation: %d, want 200", code)
	}
}

// E2E finding E-02: entries an administrator cannot open must not fill the pages of the web list.
func TestSecretListOnlyAccessible(t *testing.T) {
	f := newGroupFixture(t, "sqlite")
	for query, want := range map[string]float64{"": 1, "?accessible=1": 0} {
		if got := getJSONCookie(t, f.url+"/api/secrets"+query, f.admin.jar)["total"]; got != want {
			t.Errorf("admin%s: total %v, want %v", query, got, want)
		}
	}
	if got := getJSONCookie(t, f.url+"/api/secrets?accessible=1", f.reader.jar)["total"]; got != float64(1) {
		t.Errorf("reader: total %v, want 1", got)
	}
}
