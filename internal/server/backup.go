package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/teamvault/teamvault/internal/auth/session"
	"github.com/teamvault/teamvault/internal/backup"
	"github.com/teamvault/teamvault/internal/store"
)

const backupRestoreMaxBytes = 64 << 20 // 64 MiB ciphertext snapshot

func (a *API) handleBackupExport(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	// Scripts may fetch backups with an API key.
	if !isAPIKeySession(sess) && !a.confirmRequest(w, r, sess, "Ein Backup aller Daten wird heruntergeladen.") {
		return
	}
	snap, err := a.exportSnapshot(r.Context())
	if err != nil {
		writeFailure(w, "Das Backup konnte nicht erstellt werden.", err)
		return
	}
	raw, err := a.sealSnapshot(snap)
	if err != nil {
		writeFailure(w, "Das Backup konnte nicht erstellt werden.", err)
		return
	}
	if !a.appendAuditStrict(w, r, a.mutationAudit(r, sess, "admin.backup.export", "storage", "snapshot")) {
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", `attachment; filename="teamvault-backup`+backup.Extension+`"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

// handleBackupRestore takes an encrypted backup as the request body. Plain
// snapshots of older versions are refused: anybody could have written them.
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
	if r.URL.Query().Get("confirm") != "RESTORE" {
		writeErr(w, http.StatusBadRequest, `confirm must be exactly "RESTORE"`)
		return
	}
	c, err := backup.Open(a.App.ConfigStore, raw)
	if err != nil {
		code := "backup_invalid"
		if errors.Is(err, backup.ErrPlain) {
			code = "backup_not_encrypted"
		} else if errors.Is(err, backup.ErrKey) {
			code = "backup_wrong_key"
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error(), "code": code})
		return
	}
	a.restoreSnapshot(w, r, sess, c.Snapshot, true)
}

// restoreSnapshot replaces the whole vault store and answers the request. The
// current state is first saved as a server backup, so that a wrong or outdated
// snapshot can be undone. Old backups are not pruned here: the one being
// restored could be the oldest. verified tells whether its origin is certain.
func (a *API) restoreSnapshot(w http.ResponseWriter, r *http.Request, sess session.Session, snap store.StoreSnapshot, verified bool) {
	if _, err := snap.OpenFor(store.ImportReplace); err != nil {
		writeErr(w, http.StatusBadRequest, "Es wurde nichts geändert. Das Backup ist nicht lesbar: "+err.Error())
		return
	}
	if !a.confirmRequest(w, r, sess, "Alle Daten der Instanz werden durch das Backup ersetzt.") {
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
		writeFailure(w, "Es wurde nichts geändert: Der jetzige Stand ließ sich nicht sichern.", err)
		return
	}
	if err := a.App.Vault.ImportSnapshot(r.Context(), snap, store.ImportReplace); err != nil {
		writeFailure(w, "Es wurde nichts geändert: Das Backup ließ sich nicht einspielen.", err)
		return
	}
	a.bindTOTPSecrets(true)
	// Accounts and roles are those of the snapshot now: everybody signs in again.
	a.Sessions.DeleteAll()
	a.pendingLogins.clear()
	a.clearSessionCookie(w, r)
	audit := a.mutationAudit(r, sess, "admin.backup.restore", "storage", "snapshot")
	audit.Metadata, _ = json.Marshal(map[string]any{
		"exported_at": snap.ExportedAt.Format(time.RFC3339), "previous_state": saved, "verified": verified,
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
