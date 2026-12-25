package server

import (
	"errors"
	"net/http"
	"regexp"

	"github.com/teamvault/teamvault/internal/cryptocore"
	"github.com/teamvault/teamvault/internal/store"
)

var clientSecretID = regexp.MustCompile(`^sec_[0-9a-f]{32}$`)

// newSecretID takes over the ID a client chose for a new secret. Clients up to
// 1.6.11 send none. It has answered the request when it returns false.
func (a *API) newSecretID(w http.ResponseWriter, r *http.Request, tenant store.TenantID, wanted string, title, body []byte) (store.SecretID, bool) {
	bound := cryptocore.IsBoundEntry(title)
	if bound != cryptocore.IsBoundEntry(body) || bound && wanted == "" {
		writeErr(w, http.StatusBadRequest, "title and body need the same format, format 2 also an id")
		return "", false
	}
	if wanted == "" {
		return store.SecretID(newID("sec")), true
	}
	if !clientSecretID.MatchString(wanted) {
		writeErr(w, http.StatusBadRequest, "invalid id")
		return "", false
	}
	id := store.SecretID(wanted)
	_, err := a.App.Vault.GetSecretMeta(r.Context(), tenant, id)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return "", false
	}
	taken := err == nil
	trash, err := a.App.Vault.ListTrashedSecrets(r.Context(), tenant)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return "", false
	}
	for _, t := range trash {
		taken = taken || t.Meta.ID == id
	}
	if taken {
		writeErr(w, http.StatusConflict, "id already in use")
		return "", false
	}
	return id, true
}

// checkEntryFormat keeps an outdated client from replacing a bound entry with
// an unbound one.
func checkEntryFormat(w http.ResponseWriter, old *store.CiphertextBlob, title, body []byte) bool {
	bound := cryptocore.IsBoundEntry(body)
	if bound != cryptocore.IsBoundEntry(title) {
		writeErr(w, http.StatusBadRequest, "title and body need the same format")
		return false
	}
	if !bound && cryptocore.IsBoundEntry(old.Ciphertext) {
		writeErr(w, http.StatusConflict, "Dieses Programm ist zu alt für diesen Eintrag. Bitte aktualisieren.")
		return false
	}
	return true
}
