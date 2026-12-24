package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/teamvault/teamvault/internal/auth/session"
	"github.com/teamvault/teamvault/internal/store"
)

const backupRestoreMaxBytes = 64 << 20 // 64 MiB ciphertext snapshot

func (a *API) handleBackupExport(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	snap, err := a.exportSnapshot(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "export: "+err.Error())
		return
	}
	if !a.appendAuditStrict(w, r, store.AuditEvent{
		TenantID: sess.TenantID, ActorID: string(sess.UserID),
		Action: "admin.backup.export", ResourceType: "storage", ResourceID: "snapshot",
	}) {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", `attachment; filename="teamvault-backup.json"`)
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(snap)
}

func (a *API) handleBackupRestore(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	defer r.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(r.Body, backupRestoreMaxBytes+1))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(raw) > backupRestoreMaxBytes {
		writeErr(w, http.StatusRequestEntityTooLarge, "snapshot too large")
		return
	}
	confirm := r.URL.Query().Get("confirm")
	var snap store.StoreSnapshot
	var wrapped struct {
		Confirm  string              `json:"confirm"`
		Snapshot store.StoreSnapshot `json:"snapshot"`
	}
	if err := json.Unmarshal(raw, &wrapped); err == nil && (wrapped.Confirm != "" || len(wrapped.Snapshot.Records) > 0) {
		if wrapped.Confirm != "" {
			confirm = wrapped.Confirm
		}
		if len(wrapped.Snapshot.Records) > 0 {
			snap = wrapped.Snapshot
		}
	}
	if len(snap.Records) == 0 {
		if err := json.Unmarshal(raw, &snap); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid snapshot json")
			return
		}
	}
	if confirm != "RESTORE" {
		writeErr(w, http.StatusBadRequest, `confirm must be exactly "RESTORE"`)
		return
	}
	if snap.FormatVersion == 0 || len(snap.Records) == 0 {
		writeErr(w, http.StatusBadRequest, "snapshot missing records")
		return
	}
	a.restoreSnapshot(w, r, sess, snap)
}

// restoreSnapshot replaces the whole vault store and answers the request. The
// current state is first saved as a server backup, so that a wrong or outdated
// snapshot can be undone. Old backups are not pruned here: the one being
// restored could be the oldest.
func (a *API) restoreSnapshot(w http.ResponseWriter, r *http.Request, sess session.Session, snap store.StoreSnapshot) {
	if _, err := snap.OpenFor(store.ImportReplace); err != nil {
		writeErr(w, http.StatusBadRequest, "nothing changed: "+err.Error())
		return
	}
	// Finish, including the audit entry, even if the client hangs up.
	r = r.WithContext(context.WithoutCancel(r.Context()))
	a.backupMu.Lock() // same order as writeBackup
	defer a.backupMu.Unlock()
	a.secretEditMu.Lock()
	defer a.secretEditMu.Unlock()
	current, err := a.App.Vault.ExportSnapshot(r.Context(), nil)
	var saved string
	if err == nil {
		saved, err = a.saveBackupLocked(current)
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "nothing changed, current state could not be backed up: "+err.Error())
		return
	}
	if err := a.App.Vault.ImportSnapshot(r.Context(), snap, store.ImportReplace); err != nil {
		writeErr(w, http.StatusInternalServerError, "nothing changed, import failed: "+err.Error())
		return
	}
	// Accounts and roles are those of the snapshot now: everybody signs in again.
	a.Sessions.DeleteAll()
	a.pendingLogins.clear()
	a.clearSessionCookie(w, r)
	audit := a.mutationAudit(r, sess, "admin.backup.restore", "storage", "snapshot")
	audit.Metadata, _ = json.Marshal(map[string]string{
		"exported_at": snap.ExportedAt.Format(time.RFC3339), "previous_state": saved,
	})
	if !a.appendAuditStrict(w, r, audit) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "ok",
		"exported_at":    snap.ExportedAt.Format(time.RFC3339),
		"previous_state": saved,
		"signed_out":     true,
	})
}
