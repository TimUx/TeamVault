package server_test

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/teamvault/teamvault/internal/server"
	"github.com/teamvault/teamvault/internal/store"
)

func (e *policyEnv) policy(set map[string]any) {
	e.t.Helper()
	p := getJSONCookie(e.t, e.url+"/api/admin/policy", e.admin)
	for k, v := range set {
		p[k] = v
	}
	if code, body := putJSONCookieStatus(e.t, e.url+"/api/admin/policy", p, e.admin); code != http.StatusOK {
		e.t.Fatalf("policy: %d %v", code, body)
	}
}

// create stores a secret of owner that is readable by the other users too.
func (e *policyEnv) create(owner policyUser, capability string, others ...policyUser) string {
	e.t.Helper()
	body := e.sealed(1, append([]policyUser{owner}, others...)...)
	ids := []string{}
	for _, u := range others {
		ids = append(ids, u.id)
	}
	if len(ids) > 0 {
		body["share_user_ids"], body["share_capability"] = ids, capability
	}
	return postJSONCookie(e.t, e.url+"/api/secrets", body, owner.jar)["id"].(string)
}

func (e *policyEnv) items(path string, u policyUser) []map[string]any {
	e.t.Helper()
	code, body := getJSONCookieStatus(e.t, e.url+path, u.jar)
	if code != http.StatusOK {
		e.t.Fatalf("GET %s: %d %v", path, code, body)
	}
	out := []map[string]any{}
	for _, it := range body["items"].([]any) {
		out = append(out, it.(map[string]any))
	}
	return out
}

func (e *policyEnv) update(id string, u policyUser, extra map[string]any) int {
	e.t.Helper()
	body := e.sealed(1, u)
	delete(body, "envelopes")
	for k, v := range extra {
		body[k] = v
	}
	code, _ := putJSONCookieStatus(e.t, e.url+"/api/secrets/"+id, body, u.jar)
	return code
}

func eachBackend(t *testing.T, f func(t *testing.T, backend string)) {
	for _, backend := range []string{"sqlite", "json"} {
		t.Run(backend, func(t *testing.T) { t.Parallel(); f(t, backend) })
	}
}

func TestTrashRestoreAndPurge(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		e, admin := newPolicyEnv(t, backend)
		bob := e.user("bob")
		id := e.create(admin, "write", bob)
		if code := deleteStatus(t, e.url+"/api/secrets/"+id, bob.jar); code != http.StatusForbidden {
			t.Fatalf("recipient may not delete, got %d", code)
		}
		if code := deleteStatus(t, e.url+"/api/secrets/"+id, admin.jar); code != http.StatusOK {
			t.Fatalf("delete: %d", code)
		}
		// Gone for everyone, on every path that only checks the envelope too.
		for _, path := range []string{"", "/access", "/versions"} {
			if code, _ := getJSONCookieStatus(t, e.url+"/api/secrets/"+id+path, bob.jar); code < 400 {
				t.Fatalf("trashed secret still served at %q", path)
			}
		}
		if n := len(e.items("/api/secrets", admin)); n != 0 {
			t.Fatalf("trashed secret still listed: %d", n)
		}
		if code := e.update(id, admin, nil); code < 400 {
			t.Fatalf("trashed secret updated: %d", code)
		}
		if n := len(e.items("/api/trash", bob)); n != 0 {
			t.Fatal("recipient sees the trash of others")
		}
		if code := e.post("/api/trash/"+id+"/restore", map[string]any{}, bob.jar); code != http.StatusNotFound {
			t.Fatalf("recipient restore: %d", code)
		}
		if code := deleteStatus(t, e.url+"/api/trash/"+id, bob.jar); code != http.StatusNotFound {
			t.Fatalf("recipient purge: %d", code)
		}
		trash := e.items("/api/trash", admin)
		if len(trash) != 1 || trash[0]["envelope"] == nil || trash[0]["deleted_by_username"] != "admin" {
			t.Fatalf("trash = %v", trash)
		}
		if code := e.post("/api/trash/"+id+"/restore", map[string]any{}, admin.jar); code != http.StatusOK {
			t.Fatalf("restore: %d", code)
		}
		if got := e.capability(id, bob); got != store.CapWrite {
			t.Fatalf("shares lost after restore: %q", got)
		}
		// A live secret cannot be purged directly.
		if code := deleteStatus(t, e.url+"/api/trash/"+id, admin.jar); code != http.StatusNotFound {
			t.Fatalf("purge live secret: %d", code)
		}
		deleteStatus(t, e.url+"/api/secrets/"+id, admin.jar)
		if code := deleteStatus(t, e.url+"/api/trash/"+id, admin.jar); code != http.StatusOK {
			t.Fatalf("purge: %d", code)
		}
		if n := len(e.items("/api/trash", admin)); n != 0 {
			t.Fatal("purged secret still in trash")
		}
	})
}

func TestTrashIsEmptiedAfterRetention(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		e, admin := newPolicyEnv(t, backend)
		e.policy(map[string]any{"trash_retention_days": 7})
		id := e.create(admin, "")
		kept := e.create(admin, "")
		deleteStatus(t, e.url+"/api/secrets/"+id, admin.jar)
		api := server.New(e.app)
		api.RunMaintenanceAt(time.Now().AddDate(0, 0, 6))
		if n := len(e.items("/api/trash", admin)); n != 1 {
			t.Fatalf("purged too early: %d", n)
		}
		api.RunMaintenanceAt(time.Now().AddDate(0, 0, 8))
		if n := len(e.items("/api/trash", admin)); n != 0 {
			t.Fatalf("not purged: %d", n)
		}
		if got := e.items("/api/secrets", admin); len(got) != 1 || got[0]["id"] != kept {
			t.Fatalf("live secrets = %v", got)
		}
		if len(e.audit("secret.purge")) != 1 {
			t.Fatal("purge is not audited")
		}
	})
}

func TestSecretVersions(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		e, admin := newPolicyEnv(t, backend)
		e.policy(map[string]any{"secret_versions_kept": 3, "read_only_shares_allowed": true})
		bob, eve := e.user("bob"), e.user("eve")
		id := e.create(admin, "write", bob)
		path := "/api/secrets/" + id + "/versions"
		before := getJSONCookie(t, e.url+"/api/secrets/"+id, admin.jar)
		if code := e.update(id, bob, nil); code != http.StatusOK {
			t.Fatalf("update: %d", code)
		}
		v := e.items(path, admin)
		if len(v) != 1 || v[0]["ciphertext_b64"] != before["ciphertext_b64"] || v[0]["title_ciphertext_b64"] != before["title_ciphertext_b64"] || v[0]["replaced_by_username"] != "bob" {
			t.Fatalf("versions = %v", v)
		}
		if code := e.update(id, bob, map[string]any{"skip_history": true}); code != http.StatusOK || len(e.items(path, admin)) != 1 {
			t.Fatal("skip_history ignored")
		}
		if code, _ := getJSONCookieStatus(t, e.url+path, eve.jar); code != http.StatusForbidden {
			t.Fatalf("stranger reads versions: %d", code)
		}
		// Old states stay readable after a rotation, for people who had that key.
		rot := e.sealed(2, admin, eve)
		rot["drop_user_ids"] = []string{bob.id}
		if code := e.post("/api/secrets/"+id+"/rotate", rot, admin.jar); code != http.StatusOK {
			t.Fatalf("rotate: %d", code)
		}
		v = e.items(path, admin)
		if len(v) != 2 || v[0]["envelope"] == nil || v[1]["envelope"].(map[string]any)["key_version"] != float64(1) {
			t.Fatalf("after rotation = %v", v)
		}
		if code, _ := getJSONCookieStatus(t, e.url+path, bob.jar); code != http.StatusForbidden {
			t.Fatalf("removed user reads versions: %d", code)
		}
		for i := 0; i < 4; i++ {
			e.update(id, admin, map[string]any{"key_version": 2})
		}
		if n := len(e.items(path, admin)); n != 3 {
			t.Fatalf("kept %d versions, want 3", n)
		}

		// A snapshot round trip keeps history and trash.
		second := e.create(admin, "")
		deleteStatus(t, e.url+"/api/secrets/"+second, admin.jar)
		snap := getJSONCookie(t, e.url+"/api/admin/backup", e.admin)
		if code := e.post("/api/admin/backup/restore", map[string]any{"confirm": "RESTORE", "snapshot": snap}, e.admin); code != http.StatusOK {
			t.Fatalf("restore: %d", code)
		}
		e.relogin("admin", e.admin)
		snap["checksum_sha256"] = "00"
		if code := e.post("/api/admin/backup/restore", map[string]any{"confirm": "RESTORE", "snapshot": snap}, e.admin); code < 400 {
			t.Fatalf("wrong checksum accepted: %d", code)
		}
		if n := len(e.items(path, admin)); n != 3 {
			t.Fatalf("versions after restore: %d", n)
		}
		if tr := e.items("/api/trash", admin); len(tr) != 1 || tr[0]["id"] != second || tr[0]["envelope"] == nil {
			t.Fatalf("trash after restore: %v", tr)
		}
		if n := len(e.items("/api/secrets", admin)); n != 1 {
			t.Fatalf("trash came back to life: %d", n)
		}

		e.policy(map[string]any{"secret_versions_kept": 0})
		if n := len(e.items(path, admin)); n != 0 {
			t.Fatalf("history switched off but %d left", n)
		}
	})
}

func TestReadOnlyShares(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		e, admin := newPolicyEnv(t, backend)
		bob, eve := e.user("bob"), e.user("eve")
		// Company rule by default: "read" still means "may edit" ...
		old := e.create(admin, "read", bob)
		e.policy(map[string]any{"read_only_shares_allowed": true})
		// ... and allowing read-only shares does not take rights away.
		if got := e.capability(old, bob); got != store.CapWrite {
			t.Fatalf("existing share became %q", got)
		}
		id := e.create(admin, "read", bob)
		if got := e.capability(id, bob); got != store.CapRead {
			t.Fatalf("capability = %q", got)
		}
		if code, _ := getJSONCookieStatus(t, e.url+"/api/secrets/"+id, bob.jar); code != http.StatusOK {
			t.Fatalf("read: %d", code)
		}
		if code := e.update(id, bob, nil); code != http.StatusForbidden {
			t.Fatalf("read-only user updated: %d", code)
		}
		if code, _ := getJSONCookieStatus(t, e.url+"/api/secrets/"+id+"/versions", bob.jar); code != http.StatusForbidden {
			t.Fatalf("read-only user sees old passwords: %d", code)
		}
		// Raising own rights, directly or through a group, is refused.
		raise := map[string]any{"capability": "write", "envelopes": e.sealed(1, bob)["envelopes"]}
		if code := e.post("/api/secrets/"+id+"/share", raise, bob.jar); code != http.StatusForbidden {
			t.Fatalf("raised own share: %d", code)
		}
		gid := postJSONCookie(t, e.url+"/api/admin/groups", map[string]string{"name": "team"}, e.admin)["id"].(string)
		for _, u := range []policyUser{admin, bob, eve} {
			postJSONCookie(t, e.url+"/api/admin/groups/"+gid+"/members", map[string]string{"user_id": u.id}, e.admin)
		}
		share := func(c string, u policyUser) int {
			return e.post("/api/secrets/"+id+"/share-group", map[string]any{
				"group_id": gid, "capability": c, "envelopes": e.sealed(1, eve)["envelopes"],
			}, u.jar)
		}
		if code := share("read", admin); code != http.StatusOK {
			t.Fatalf("group share: %d", code)
		}
		if code := share("write", bob); code != http.StatusForbidden {
			t.Fatalf("raised the group: %d", code)
		}
		// Letting new members in is sharing: a reader may not do it (audit A-01).
		if code := share("", bob); code != http.StatusForbidden || e.capability(id, eve) != store.CapRead {
			t.Fatalf("catch-up: %d %q", code, e.capability(id, eve))
		}
		if code := share("write", admin); code != http.StatusOK || e.capability(id, eve) != store.CapWrite {
			t.Fatalf("owner raises the group: %d", code)
		}
		// Editors must not lower the group either.
		if code := share("read", eve); code != http.StatusForbidden {
			t.Fatalf("editor lowered the group: %d", code)
		}
	})
}

func TestReadOnlyShareStaysReadOnlyWhenCreatorLeaves(t *testing.T) {
	e, _ := newPolicyEnv(t, "sqlite")
	e.policy(map[string]any{"read_only_shares_allowed": true})
	owner, bob := e.user("owner"), e.user("bob")
	id := e.create(owner, "read", bob)
	if code := e.post("/api/admin/users/"+owner.id+"/disable", map[string]any{}, e.admin); code != http.StatusOK {
		t.Fatalf("disable: %d", code)
	}
	if got := e.capability(id, bob); got != store.CapRead {
		t.Fatalf("capability = %q", got)
	}
}

func TestAdminResetsTOTP(t *testing.T) {
	e, admin := newPolicyEnv(t, "sqlite")
	bob := e.user("bob")
	ctx := t.Context()
	u, err := e.app.Vault.GetUser(ctx, e.tenant(), store.UserID(bob.id))
	if err != nil {
		t.Fatal(err)
	}
	u.TotpEnabled, u.TotpSecretEnc = true, []byte("sealed")
	if err := e.app.Vault.UpsertUser(ctx, *u); err != nil {
		t.Fatal(err)
	}
	path := "/api/admin/users/" + bob.id + "/totp/reset"
	proof := map[string]string{"reauth_password": "Tk7#wQz-Lx92mRb4"}
	for name, tc := range map[string]struct {
		path string
		body any
		jar  *cookieJar
	}{
		"no proof":    {path, map[string]string{}, e.admin},
		"wrong proof": {path, map[string]string{"reauth_password": "nope"}, e.admin},
		"no admin":    {path, proof, bob.jar},
		"own account": {"/api/admin/users/" + admin.id + "/totp/reset", proof, e.admin},
	} {
		if code := e.post(tc.path, tc.body, tc.jar); code < 400 {
			t.Fatalf("%s: %d", name, code)
		}
	}
	if u, _ = e.app.Vault.GetUser(ctx, e.tenant(), u.ID); !u.TotpEnabled {
		t.Fatal("2FA removed by a refused request")
	}
	if code := e.post(path, proof, e.admin); code != http.StatusOK {
		t.Fatalf("reset: %d", code)
	}
	if u, _ = e.app.Vault.GetUser(ctx, e.tenant(), u.ID); u.TotpEnabled || len(u.TotpSecretEnc) != 0 {
		t.Fatal("2FA still set")
	}
	if code, _ := getJSONCookieStatus(t, e.url+"/api/me", bob.jar); code != http.StatusUnauthorized {
		t.Fatalf("session survived: %d", code)
	}
	if len(e.audit("admin.user.totp_reset")) != 1 {
		t.Fatal("reset is not audited")
	}
}

func TestAutomaticBackups(t *testing.T) {
	e, admin := newPolicyEnv(t, "sqlite")
	bob := e.user("bob")
	dir := filepath.Join(e.app.DataDir, "backups")
	api := server.New(e.app)
	api.RunMaintenanceAt(time.Now())
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("backup written although switched off")
	}
	e.policy(map[string]any{"auto_backup_hours": 24, "auto_backup_keep": 2})
	id := e.create(admin, "")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"teamvault-auto-20200101T000000Z.json", "teamvault-auto-20200102T000000Z.json", "keep-me.json"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	api.RunMaintenanceAt(time.Now())
	files := e.items("/api/admin/backups", admin)
	if len(files) != 2 || files[1]["name"] != "teamvault-auto-20200102T000000Z.json" {
		t.Fatalf("files = %v", files)
	}
	if _, err := os.Stat(filepath.Join(dir, "keep-me.json")); err != nil {
		t.Fatal("foreign file deleted")
	}
	name := files[0]["name"].(string)
	info, err := os.Stat(filepath.Join(dir, name))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode: %v %v", info, err)
	}
	api.RunMaintenanceAt(time.Now().Add(time.Hour)) // not due yet
	if again := e.items("/api/admin/backups", admin); again[0]["name"] != name {
		t.Fatal("backup written too early")
	}
	for _, bad := range []string{"keep-me.json", "..%2Fsessions.json"} {
		if code, _ := getJSONCookieStatus(t, e.url+"/api/admin/backups/"+bad, e.admin); code != http.StatusNotFound {
			t.Fatalf("%s: %d", bad, code)
		}
	}
	if code, _ := getJSONCookieStatus(t, e.url+"/api/admin/backups/"+name, bob.jar); code != http.StatusForbidden {
		t.Fatalf("member downloads backup: %d", code)
	}
	deleteStatus(t, e.url+"/api/secrets/"+id, admin.jar)
	deleteStatus(t, e.url+"/api/trash/"+id, admin.jar)
	restore := "/api/admin/backups/" + name + "/restore"
	if code := e.post(restore, map[string]string{"confirm": "ja"}, e.admin); code != http.StatusBadRequest {
		t.Fatalf("unconfirmed restore: %d", code)
	}
	if code := e.post(restore, map[string]string{"confirm": "RESTORE"}, e.admin); code != http.StatusOK {
		t.Fatalf("restore: %d", code)
	}
	e.relogin("admin", e.admin)
	if got := e.items("/api/secrets", admin); len(got) != 1 || got[0]["id"] != id {
		t.Fatalf("after restore: %v", got)
	}
}
