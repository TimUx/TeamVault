package server

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/teamvault/teamvault/internal/backup"
	"github.com/teamvault/teamvault/internal/store"
)

// Only files with this name pattern are ever listed or deleted. Versions up to
// 1.6.11 wrote unencrypted .json files.
var backupNameRE = regexp.MustCompile(`^teamvault-auto-(\d{8}T\d{6}Z)(\.json|\.tvsnap)$`)

const (
	backupNameLayout  = "20060102T150405Z"
	backupRetryDelay  = time.Hour
	maintenancePeriod = 10 * time.Minute
)

type backupFile struct {
	Name      string    `json:"name"`
	Size      int64     `json:"size"`
	Encrypted bool      `json:"encrypted"`
	CreatedAt time.Time `json:"created_at"`
}

// backupDir may be moved to another disk by the operator, but not by API.
func (a *API) backupDir() string {
	if dir := strings.TrimSpace(os.Getenv("TEAMVAULT_BACKUP_DIR")); dir != "" {
		return dir
	}
	return filepath.Join(a.App.DataDir, "backups")
}

// exportSnapshot keeps edits and rotations out while the store is read, so
// that content and keys of a secret belong together.
func (a *API) exportSnapshot(ctx context.Context) (*store.StoreSnapshot, error) {
	a.secretEditMu.Lock()
	defer a.secretEditMu.Unlock()
	return a.App.Vault.ExportSnapshot(ctx, nil)
}

// listBackups returns the automatic backups, newest first.
func (a *API) listBackups() ([]backupFile, error) {
	entries, err := os.ReadDir(a.backupDir())
	if errors.Is(err, os.ErrNotExist) {
		return []backupFile{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := []backupFile{}
	for _, e := range entries {
		parts := backupNameRE.FindStringSubmatch(e.Name())
		if !e.Type().IsRegular() || parts == nil {
			continue
		}
		at, err := time.Parse(backupNameLayout, parts[1])
		if err != nil {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, backupFile{Name: e.Name(), Size: info.Size(), Encrypted: parts[2] == backup.Extension, CreatedAt: at})
	}
	slices.SortFunc(out, func(x, y backupFile) int { return y.CreatedAt.Compare(x.CreatedAt) })
	return out, nil
}

// writeBackup stores a new snapshot, then removes the oldest ones.
func (a *API) writeBackup(ctx context.Context, keep int) (name string, err error) {
	a.backupMu.Lock()
	defer a.backupMu.Unlock()
	defer func() {
		a.backupErr = ""
		if err != nil {
			a.backupErr, a.backupFailed = err.Error(), time.Now()
		}
	}()
	snap, err := a.exportSnapshot(ctx)
	if err != nil {
		return "", err
	}
	if name, err = a.saveBackupLocked(snap); err != nil {
		return "", err
	}
	dir := a.backupDir()
	files, err := a.listBackups()
	if err != nil {
		return name, err
	}
	for _, old := range files[min(max(keep, 1), len(files)):] {
		if err := os.Remove(filepath.Join(dir, old.Name)); err != nil {
			return name, err
		}
	}
	return name, nil
}

// sealSnapshot adds the configuration and encrypts both.
func (a *API) sealSnapshot(snap *store.StoreSnapshot) ([]byte, error) {
	a.configMu.RLock()
	cfg := *a.App.Config
	a.configMu.RUnlock()
	return backup.Seal(a.App.ConfigStore, backup.Contents{Snapshot: *snap, Config: &cfg})
}

// saveBackupLocked writes snap under a new name; the caller holds backupMu.
func (a *API) saveBackupLocked(snap *store.StoreSnapshot) (string, error) {
	raw, err := a.sealSnapshot(snap)
	if err != nil {
		return "", err
	}
	dir := a.backupDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	for at := time.Now().UTC(); ; at = at.Add(time.Second) {
		name := "teamvault-auto-" + at.Format(backupNameLayout) + backup.Extension
		path := filepath.Join(dir, name)
		if _, err := os.Lstat(path); err == nil {
			continue // two backups within a second: keep both
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		return name, writeFileSynced(path, func(f *os.File) error {
			_, err := f.Write(raw)
			return err
		})
	}
}

// writeFileSynced never leaves a partly written file under the final name.
func writeFileSynced(path string, write func(*os.File) error) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	err = write(f)
	if err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

func (a *API) maintenanceLoop() {
	time.Sleep(time.Minute)
	for {
		a.vaultGate.RLock()
		a.runMaintenance(context.Background(), time.Now())
		a.vaultGate.RUnlock()
		time.Sleep(maintenancePeriod)
	}
}

// runMaintenance empties old trash and writes a backup when one is due.
func (a *API) runMaintenance(ctx context.Context, now time.Time) {
	if a.App == nil || a.App.Vault == nil {
		return // setup not finished
	}
	policy := a.bundle().Policy
	if err := a.purgeTrash(ctx, now.AddDate(0, 0, -policy.TrashRetentionDaysValue())); err != nil {
		log.Printf("WARN: trash could not be emptied: %v", err)
	}
	a.checkAudit(ctx)
	hours := policy.AutoBackupHoursValue()
	if hours <= 0 {
		return
	}
	a.backupMu.Lock()
	waiting := a.backupErr != "" && now.Sub(a.backupFailed) < backupRetryDelay
	a.backupMu.Unlock()
	if waiting {
		return
	}
	files, err := a.listBackups()
	if err == nil && len(files) > 0 && now.Sub(files[0].CreatedAt) < time.Duration(hours)*time.Hour {
		return
	}
	if _, err := a.writeBackup(ctx, policy.AutoBackupKeepValue()); err != nil {
		log.Printf("WARN: automatic backup failed: %v", err)
	}
}

func (a *API) handleListBackups(w http.ResponseWriter, r *http.Request) {
	files, err := a.listBackups()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.backupMu.Lock()
	lastErr := a.backupErr
	a.backupMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"items": files, "directory": a.backupDir(), "last_error": lastErr})
}

func (a *API) handleRunBackup(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	name, err := a.writeBackup(r.Context(), a.bundle().Policy.AutoBackupKeepValue())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "backup: "+err.Error())
		return
	}
	if !a.appendAuditStrict(w, r, a.mutationAudit(r, sess, "admin.backup.create", "storage", name)) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"name": name})
}

func (a *API) openBackup(w http.ResponseWriter, r *http.Request) (*os.File, bool) {
	name := r.PathValue("name")
	if !backupNameRE.MatchString(name) {
		writeErr(w, http.StatusNotFound, "not found")
		return nil, false
	}
	f, err := os.Open(filepath.Join(a.backupDir(), name))
	if err != nil {
		writeErr(w, http.StatusNotFound, "not found")
		return nil, false
	}
	return f, true
}

func (a *API) handleDownloadBackup(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	f, ok := a.openBackup(w, r)
	if !ok {
		return
	}
	defer f.Close()
	// Scripts may fetch backups with an API key.
	if !isAPIKeySession(sess) && !a.confirmRequest(w, r, sess, "Ein Backup aller Daten wird heruntergeladen.") {
		return
	}
	if !a.appendAuditStrict(w, r, a.mutationAudit(r, sess, "admin.backup.export", "storage", r.PathValue("name"))) {
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", `attachment; filename="`+r.PathValue("name")+`"`)
	http.ServeContent(w, r, "", time.Time{}, f)
}

func (a *API) handleRestoreBackup(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var body struct {
		Confirm string `json:"confirm"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.Confirm != "RESTORE" {
		writeErr(w, http.StatusBadRequest, `confirm must be exactly "RESTORE"`)
		return
	}
	f, ok := a.openBackup(w, r)
	if !ok {
		return
	}
	defer f.Close()
	raw, err := io.ReadAll(f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	c, err := backup.Open(a.App.ConfigStore, raw)
	plain := errors.Is(err, backup.ErrPlain)
	if plain { // written by an older version; only the operator can put files here
		c, err = backup.OpenPlain(raw)
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	a.restoreSnapshot(w, r, sess, c.Snapshot, !plain)
}
