package server

import (
	"errors"
	"net/http"
	"time"

	"github.com/teamvault/teamvault/internal/store"
)

// maxRenewBody is room for about 100,000 envelopes.
const maxRenewBody = 32 << 20

func keyChangedAt(u store.UserRecord) *time.Time {
	if u.KeyChangedAt != nil {
		return u.KeyChangedAt
	}
	return u.OnboardedAt
}

// handleListOwnEnvelopes returns every data key sealed for the caller,
// including those of earlier versions and of secrets in the trash.
func (a *API) handleListOwnEnvelopes(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	envs, err := a.App.Vault.ListUserKeyEnvelopes(r.Context(), sess.TenantID, sess.UserID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	type item struct {
		SecretID   string        `json:"secret_id"`
		KeyVersion uint32        `json:"key_version"`
		Envelope   *sealedKeyOut `json:"envelope"`
	}
	out := make([]item, 0, len(envs))
	for i, e := range envs {
		out = append(out, item{string(e.SecretID), e.KeyVersion, sealedKey(&envs[i])})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

// handleRenewKeys replaces the caller's key pair. The client has sealed all
// data keys again; everything is stored in one step or not at all.
func (a *API) handleRenewKeys(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ten, err := a.App.Vault.GetTenant(r.Context(), sess.TenantID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req struct {
		onboardReq
		Envelopes []struct {
			SecretID string `json:"secret_id"`
			envelopeIn
		} `json:"envelopes"`
		// Envelopes the client could not open; they stay as they are.
		Unreadable []struct {
			SecretID   string `json:"secret_id"`
			KeyVersion uint32 `json:"key_version"`
		} `json:"unreadable"`
	}
	if err := readJSONUpTo(r, &req, maxRenewBody); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !a.confirmIdentity(w, r, u, req.Code, req.Password, "Ihre Vault-Schlüssel werden erneuert.") {
		return
	}
	pub, err := b64(req.PublicKey)
	if err != nil || len(pub) != 32 || string(pub) == string(u.PublicKey) {
		writeErr(w, http.StatusBadRequest, "new public key required")
		return
	}
	if !applySealedKeys(w, u, ten, req.onboardReq) {
		return
	}
	now := time.Now().UTC()
	u.PublicKey, u.KeyChangedAt = pub, &now

	envs := make([]store.KeyEnvelope, 0, len(req.Envelopes))
	for _, e := range req.Envelopes {
		packed, err := packEnvelope(e.envelopeIn)
		if err != nil || len(packed) <= 32+24 {
			writeErr(w, http.StatusBadRequest, "invalid envelope")
			return
		}
		envs = append(envs, store.KeyEnvelope{
			SecretID: store.SecretID(e.SecretID), TenantID: u.TenantID, UserID: u.ID,
			KeyVersion: e.KeyVersion, WrappedDK: packed,
		})
	}
	keep := make([]store.KeyEnvelope, 0, len(req.Unreadable))
	for _, e := range req.Unreadable {
		keep = append(keep, store.KeyEnvelope{SecretID: store.SecretID(e.SecretID), KeyVersion: e.KeyVersion})
	}
	audit := a.userAudit(r, sess, "vault.renew_keys", *u, map[string]any{
		"fingerprint": publicKeyFingerprint(pub), "envelopes": len(envs), "unreadable": len(keep),
	})
	err = a.App.Vault.ReplaceUserKeys(r.Context(), *u, envs, keep, &audit)
	if errors.Is(err, store.ErrConflict) {
		writeJSON(w, http.StatusConflict, map[string]string{
			"code":  "envelopes_changed",
			"error": "Inzwischen wurde ein Secret geteilt oder geändert. Es wurde nichts erneuert, bitte noch einmal versuchen.",
		})
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Other sessions still hold the old private key.
	a.Sessions.DeleteByUser(sess.UserID)
	fresh := sess
	fresh.Remembered = false
	a.setSessionCookie(w, r, a.Sessions.Start(fresh, 0))
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "fingerprint": publicKeyFingerprint(pub)})
}
