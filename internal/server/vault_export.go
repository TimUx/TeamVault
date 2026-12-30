package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
)

// OpenPGP.js parses and canonicalizes the public key in the browser. Reject
// private, multiple and oversized armor blocks at the API boundary as well.
func validExportKeyArmor(key string) bool {
	return len(key) <= 64*1024 &&
		strings.HasPrefix(key, "-----BEGIN PGP PUBLIC KEY BLOCK-----\n") &&
		strings.HasSuffix(key, "\n-----END PGP PUBLIC KEY BLOCK-----") &&
		strings.Count(key, "-----BEGIN") == 1 && strings.Count(key, "-----END") == 1
}

// The browser requests the download after building the file locally. Only
// allowlisted metadata goes into the audit log, never the file or entry IDs.
func (a *API) handleVaultExport(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var req struct {
		Format  string `json:"format"`
		Count   int    `json:"count"`
		KeyHash string `json:"key_sha256"`
	}
	if err := readJSONUpTo(r, &req, 512); err != nil || req.Count < 1 {
		writeErr(w, http.StatusBadRequest, "Ungültige Exportangaben.")
		return
	}
	encrypted := true
	switch req.Format {
	case "backup", "kdbx", "bitwarden-encrypted", "pgp", "pgp-key", "zip-json", "zip-csv":
	case "teamvault", "bitwarden", "xml", "csv":
		encrypted = false
	default:
		writeErr(w, http.StatusBadRequest, "Unbekanntes Exportformat.")
		return
	}
	tenant, err := a.App.Vault.GetTenant(r.Context(), sess.TenantID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	blocked := !encrypted && tenant.BlockPlainExports
	if req.Format == "pgp-key" {
		hash := sha256.Sum256([]byte(tenant.ExportPublicKey))
		if tenant.ExportPublicKey == "" || req.KeyHash != hex.EncodeToString(hash[:]) {
			writeErr(w, http.StatusConflict, "Der OpenPGP-Schlüssel hat sich geändert. Bitte neu laden.")
			return
		}
	}
	action := "vault.export"
	if blocked {
		action = "vault.export.blocked"
	}
	event := a.mutationAudit(r, sess, action, "vault", "")
	event.Metadata, _ = json.Marshal(map[string]any{"format": req.Format, "count": req.Count, "encrypted": encrypted})
	if !a.appendAuditStrict(w, r, event) {
		return
	}
	if blocked {
		writeErr(w, http.StatusForbidden, "Ihre Organisation erlaubt nur verschlüsselte Exporte.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"allowed": true})
}
