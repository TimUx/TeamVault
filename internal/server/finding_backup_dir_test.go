package server_test

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Audit B-04: backups can leave the data directory, older ones stay usable.
func TestFindingBackupsOutsideTheDataDirectory(t *testing.T) {
	e, admin := newPolicyEnv(t, "sqlite")
	e.policy(map[string]any{"auto_backup_hours": 24, "auto_backup_keep": 2})
	list := func() map[string]any { return getJSONCookie(t, e.url+"/api/admin/backups", e.admin) }
	names := func() (out []string) {
		for _, f := range list()["items"].([]any) {
			out = append(out, f.(map[string]any)["name"].(string))
		}
		return out
	}
	e.create(admin, "")
	e.api.RunMaintenanceAt(time.Now())
	if got := list(); got["with_data"] != true || len(names()) != 1 {
		t.Fatalf("default place: %v", got)
	}
	first := names()[0]

	dir := filepath.Join(t.TempDir(), "elsewhere")
	t.Setenv("TEAMVAULT_BACKUP_DIR", dir)
	if got := list(); got["with_data"] != false || len(names()) != 1 {
		t.Fatalf("after the move: %v", got)
	}
	if code := e.post("/api/admin/backups/"+first+"/restore", map[string]any{"confirm": "RESTORE"}, e.admin); code != http.StatusOK {
		t.Fatalf("restore from the old place: %d", code)
	}
	e.relogin("admin", e.admin)
	for range 2 {
		postJSONCookie(t, e.url+"/api/admin/backups", map[string]any{}, e.admin)
	}
	if got := names(); len(got) != 2 {
		t.Fatalf("kept %v, want 2", got)
	}
	for _, n := range names() {
		if _, err := os.Stat(filepath.Join(dir, n)); err != nil {
			t.Errorf("not in the new place: %v", err)
		}
	}
	if left, _ := os.ReadDir(filepath.Join(e.app.DataDir, "backups")); len(left) != 0 {
		t.Errorf("old place was not cleaned up: %v", left)
	}

	// A folder inside the data directory does not help, whatever it is called.
	t.Setenv("TEAMVAULT_BACKUP_DIR", filepath.Join(e.app.DataDir, "..", filepath.Base(e.app.DataDir), "other"))
	if list()["with_data"] != true {
		t.Error("folder inside the data directory not recognised")
	}
}
