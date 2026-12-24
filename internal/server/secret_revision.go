package server

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"

	"github.com/teamvault/teamvault/internal/store"
)

// secretRevision names the current content of a secret. Every save uses fresh
// nonces, so it changes with each edit or rotation but not when sharing.
func secretRevision(meta *store.SecretMeta, blob *store.CiphertextBlob) string {
	h := sha256.New()
	for _, part := range [][]byte{meta.TitleNonce, meta.TitleCiphertext, blob.Nonce, blob.Ciphertext} {
		sum := sha256.Sum256(part)
		h.Write(sum[:])
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// checkBaseRevision refuses to overwrite changes the caller has not seen.
// Clients up to 1.5.42 send no revision and must be updated.
func checkBaseRevision(w http.ResponseWriter, base string, meta *store.SecretMeta, blob *store.CiphertextBlob) bool {
	if base == "" {
		writeJSON(w, http.StatusPreconditionRequired, map[string]string{
			"error": "Es wurde nichts gespeichert: Dieser Client nennt nicht, auf welchem Stand die Änderung beruht (base_revision). Bitte den Client aktualisieren.",
			"code":  "base_revision_required",
		})
		return false
	}
	if base == secretRevision(meta, blob) {
		return true
	}
	writeJSON(w, http.StatusConflict, map[string]string{
		"error": "Das Secret wurde inzwischen geändert. Es wurde nichts gespeichert; bitte neu öffnen und die Änderung wiederholen.",
		"code":  "edit_conflict",
	})
	return false
}
