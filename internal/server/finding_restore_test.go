package server_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"testing"
)

// Audit B-02: a broken snapshot changes nothing, a good one can be undone, and
// neither clears the audit log.
func TestRestoreIsSafe(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		e, admin := newPolicyEnv(t, backend)
		first := e.create(admin, "")
		old := getJSONCookie(t, e.url+"/api/admin/backup", e.admin)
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

		sum := sha256.Sum256([]byte(`{}`))
		for name, snap := range map[string]map[string]any{
			"no tenants":     {"format_version": 1, "records": json.RawMessage(`{}`), "checksum_sha256": hex.EncodeToString(sum[:])},
			"wrong checksum": {"format_version": 1, "records": old["records"], "checksum_sha256": "00"},
		} {
			if code := e.post("/api/admin/backup/restore", map[string]any{"confirm": "RESTORE", "snapshot": snap}, e.admin); code != http.StatusBadRequest {
				t.Fatalf("%s: %d", name, code)
			}
		}
		if !has(first) || !has(second) || len(names()) != 0 {
			t.Fatalf("rejected snapshot left traces: %v", names())
		}

		res := postJSONCookie(t, e.url+"/api/admin/backup/restore", map[string]any{"confirm": "RESTORE", "snapshot": old}, e.admin)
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
