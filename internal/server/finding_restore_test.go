package server_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/teamvault/teamvault/internal/backup"
	"github.com/teamvault/teamvault/internal/bootstrap"
	"github.com/teamvault/teamvault/internal/server"
	"github.com/teamvault/teamvault/internal/store"
)

func checksum(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func (e *policyEnv) send(method, path string, body []byte) (int, []byte) {
	e.t.Helper()
	req, _ := http.NewRequest(method, e.url+path, bytes.NewReader(body))
	req.AddCookie(&http.Cookie{Name: "tv_session", Value: e.admin.m["tv_session"]})
	setTestOrigin(req)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	return res.StatusCode, raw
}

func (e *policyEnv) backup() []byte {
	e.t.Helper()
	code, raw := e.send(http.MethodGet, "/api/admin/backup", nil)
	if code != http.StatusOK {
		e.t.Fatalf("backup: %d %s", code, raw)
	}
	return raw
}

func (e *policyEnv) restore(raw []byte, confirm string) (int, map[string]any) {
	e.t.Helper()
	code, body := e.send(http.MethodPost, "/api/admin/backup/restore?confirm="+confirm, raw)
	var out map[string]any
	_ = json.Unmarshal(body, &out)
	return code, out
}

func (e *policyEnv) seal(snap store.StoreSnapshot) []byte {
	e.t.Helper()
	raw, err := backup.Seal(e.app.ConfigStore, backup.Contents{Snapshot: snap})
	if err != nil {
		e.t.Fatal(err)
	}
	return raw
}

// Audit B-03: a stolen backup tells nothing, and a lost instance can be rebuilt
// from backup and unlock key alone.
func TestBackupIsEncryptedAndComplete(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		e, admin := newPolicyEnv(t, backend)
		berta := e.user("berta")
		e.user("carla")
		id := e.create(admin, "write", berta)
		e.policy(map[string]any{"trash_retention_days": 77})
		raw := e.backup()
		for _, word := range []string{"berta", "tenant", "argon2", "password", "records"} {
			if bytes.Contains(raw[20:], []byte(word)) {
				t.Errorf("backup contains %q in the clear", word)
			}
		}
		dir := t.TempDir()
		file := filepath.Join(dir, "b.tvsnap")
		if err := os.WriteFile(file, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		key := bytes.Repeat([]byte("s"), 32)
		if _, err := bootstrap.Restore(bootstrap.Options{DataDir: filepath.Join(dir, "other"), UnlockKey: bytes.Repeat([]byte("x"), 32)}, file); err == nil {
			t.Fatal("restored with another unlock key")
		}
		// A new installation that started before the old key was in place.
		used := filepath.Join(dir, "used")
		other, err := bootstrap.Run(bootstrap.Options{DataDir: used, UnlockKey: bytes.Repeat([]byte("x"), 32)})
		if err != nil {
			t.Fatal(err)
		}
		_ = other.Vault.Close()
		if _, err := bootstrap.Restore(bootstrap.Options{DataDir: used, UnlockKey: key}, file); err == nil || !strings.Contains(err.Error(), "another unlock key, ") || !strings.Contains(err.Error(), "damaged") {
			t.Fatalf("directory of another key: %v", err) // a damaged one looks the same, so both have to be named
		}
		if _, err := bootstrap.Restore(bootstrap.Options{DataDir: e.app.DataDir, UnlockKey: key}, file); err == nil || !strings.Contains(err.Error(), "already contains") {
			t.Fatalf("existing instance overwritten: %v", err)
		}
		// A new server that was started once, but not set up.
		opts := bootstrap.Options{DataDir: filepath.Join(dir, "new"), UnlockKey: key}
		app, err := bootstrap.Run(opts)
		if err != nil {
			t.Fatal(err)
		}
		_ = app.Vault.Close()
		if _, err := bootstrap.Restore(opts, file); err != nil {
			t.Fatal(err)
		}
		if app, err = bootstrap.Run(opts); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = app.Vault.Close() })
		ts := httptest.NewServer(server.New(app).Handler())
		t.Cleanup(ts.Close)
		n := &policyEnv{t: t, app: app, url: ts.URL, admin: &cookieJar{m: map[string]string{}}, argon: e.argon}
		n.relogin("admin", n.admin)
		if code, _ := getJSONCookieStatus(t, n.url+"/api/secrets/"+id, n.admin); code != http.StatusOK {
			t.Fatalf("secret after rebuild: %d", code)
		}
		// Check the restored grants through fresh sessions on the new instance.
		for _, name := range []string{"berta", "carla"} {
			jar := newJar()
			n.relogin(name, jar)
			code, _ := getJSONCookieStatus(t, n.url+"/api/secrets/"+id, jar)
			if name == "berta" && code != http.StatusOK ||
				name == "carla" && code != http.StatusForbidden && code != http.StatusNotFound {
				t.Fatalf("restored access for %s: %d", name, code)
			}
			if code, _ := getJSONCookieStatus(t, n.url+"/api/admin/policy", jar); code != http.StatusForbidden {
				t.Fatalf("restored platform permissions for %s: %d", name, code)
			}
		}
		if pol := getJSONCookie(t, n.url+"/api/admin/policy", n.admin); pol["trash_retention_days"] != float64(77) {
			t.Fatalf("configuration not restored: %v", pol["trash_retention_days"])
		}
		if !strings.HasPrefix(app.Config.Storage.DSN, opts.DataDir) {
			t.Fatalf("vault outside the data directory: %s", app.Config.Storage.DSN)
		}
		if st := getJSONCookie(t, n.url+"/api/admin/audit/verify", n.admin); st["ok"] != true {
			t.Fatalf("audit log: %v", st)
		}
	})
}

// Files of older versions stay usable where only the operator can put them.
func TestPlainBackupOnServer(t *testing.T) {
	e, admin := newPolicyEnv(t, "sqlite")
	id := e.create(admin, "")
	snap, err := e.app.Vault.ExportSnapshot(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(snap)
	dir := filepath.Join(e.app.DataDir, "backups")
	if err := errors.Join(os.MkdirAll(dir, 0o700), os.WriteFile(filepath.Join(dir, "teamvault-auto-20260101T000000Z.json"), raw, 0o600)); err != nil {
		t.Fatal(err)
	}
	if list := e.items("/api/admin/backups", admin); len(list) != 1 || list[0]["encrypted"] != false {
		t.Fatalf("list: %v", list)
	}
	if code := e.post("/api/admin/backups/teamvault-auto-20260101T000000Z.json/restore", map[string]any{"confirm": "RESTORE"}, e.admin); code != http.StatusOK {
		t.Fatalf("restore: %d", code)
	}
	e.relogin("admin", e.admin)
	if code, _ := getJSONCookieStatus(t, e.url+"/api/secrets/"+id, e.admin); code != http.StatusOK {
		t.Fatalf("secret: %d", code)
	}
	ev := e.items("/api/admin/audit?action=backup.restore", admin)
	if len(ev) != 1 || ev[0]["metadata"].(map[string]any)["verified"] != false {
		t.Fatalf("audit: %v", ev)
	}
}

// Audit B-02: a broken snapshot changes nothing, a good one can be undone, and
// neither clears the audit log.
func TestRestoreIsSafe(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		e, admin := newPolicyEnv(t, backend)
		first := e.create(admin, "")
		old := e.backup()
		second := e.create(admin, "")
		names := func() []string {
			var out []string
			for _, b := range e.items("/api/admin/backups", admin) {
				out = append(out, b["name"].(string))
			}
			return out
		}
		has := func(id string) bool {
			code, _ := getJSONCookieStatus(t, e.url+"/api/secrets/"+id, admin.jar)
			return code == http.StatusOK
		}
		audited := func(action string) (n int) {
			for _, ev := range e.items("/api/admin/audit?limit=1000", admin) {
				if ev["action"] == action {
					n++
				}
			}
			return n
		}
		created := audited("secret.create")
		if created < 2 {
			t.Fatalf("audit before restore: %d", created)
		}

		changed := bytes.Clone(old)
		changed[len(changed)-1] ^= 1
		for name, c := range map[string]struct {
			raw  []byte
			code string
		}{
			"no tenants": {e.seal(store.StoreSnapshot{FormatVersion: 1, Records: json.RawMessage(`{}`), ChecksumSHA256: checksum(`{}`)}), ""},
			"altered":    {changed, "backup_wrong_key"},
			"plain":      {[]byte(`{"format_version":1,"records":{},"checksum_sha256":"` + checksum(`{}`) + `"}`), "backup_not_encrypted"},
			"other file": {[]byte("PK"), "backup_invalid"},
		} {
			if status, res := e.restore(c.raw, "RESTORE"); status != http.StatusBadRequest || c.code != "" && res["code"] != c.code {
				t.Fatalf("%s: %d %v", name, status, res)
			}
		}
		if status, _ := e.restore(old, "nope"); status != http.StatusBadRequest {
			t.Fatalf("without confirmation: %d", status)
		}
		if !has(first) || !has(second) || len(names()) != 0 {
			t.Fatalf("rejected snapshot left traces: %v", names())
		}

		_, res := e.restore(old, "RESTORE")
		saved, _ := res["previous_state"].(string)
		e.relogin("admin", e.admin)
		if got := names(); len(got) != 1 || got[0] != saved {
			t.Fatalf("backups = %v, reported %q", got, saved)
		}
		if !has(first) || has(second) {
			t.Fatal("old state not restored")
		}
		if got := audited("secret.create"); got != created || audited("admin.backup.restore") != 1 {
			t.Fatalf("audit after restore: %d of %d", got, created)
		}

		// Undo within the same second: the first backup must not be overwritten.
		if code := e.post("/api/admin/backups/"+saved+"/restore", map[string]any{"confirm": "RESTORE"}, e.admin); code != http.StatusOK {
			t.Fatalf("undo: %d", code)
		}
		e.relogin("admin", e.admin)
		if !has(second) || len(names()) != 2 || audited("admin.backup.restore") != 2 {
			t.Fatalf("undo incomplete, backups %v", names())
		}
	})
}
