package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/teamvault/teamvault/internal/auth/session"
	"github.com/teamvault/teamvault/internal/store"
)

type sealedKeyOut struct {
	EphemeralPubB64 string `json:"ephemeral_pub_b64"`
	NonceB64        string `json:"nonce_b64"`
	WrappedDKB64    string `json:"wrapped_dk_b64"`
	KeyVersion      uint32 `json:"key_version"`
}

func sealedKey(env *store.KeyEnvelope) *sealedKeyOut {
	if env == nil || len(env.WrappedDK) < 32+24 {
		return nil
	}
	b64 := base64.StdEncoding.EncodeToString
	return &sealedKeyOut{
		EphemeralPubB64: b64(env.WrappedDK[:32]), NonceB64: b64(env.WrappedDK[32:56]),
		WrappedDKB64: b64(env.WrappedDK[56:]), KeyVersion: env.KeyVersion,
	}
}

// liveSecrets names all secrets of a tenant that are not in the trash.
func (a *API) liveSecrets(ctx context.Context, tenant store.TenantID) (map[store.SecretID]bool, error) {
	metas, err := a.App.Vault.ListSecretMetas(ctx, tenant)
	if err != nil {
		return nil, err
	}
	out := make(map[store.SecretID]bool, len(metas))
	for _, m := range metas {
		out[m.ID] = true
	}
	return out, nil
}

func (a *API) usernames(ctx context.Context, tenant store.TenantID) map[store.UserID]string {
	out := map[store.UserID]string{}
	users, _ := a.App.Vault.ListUsers(ctx, tenant, store.UserQuery{Limit: 10000})
	for _, u := range users {
		out[u.ID] = u.Username
	}
	return out
}

// handleListVersions returns earlier states of a secret. They may contain old
// passwords from before it was shared, so reading requires the right to edit.
func (a *API) handleListVersions(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	id := store.SecretID(r.PathValue("id"))
	if !a.callerHasEnvelope(r, sess.TenantID, id, sess.UserID) || !a.requireSecretCap(r, sess.TenantID, id, sess.UserID, store.CapWrite) {
		writeErr(w, http.StatusForbidden, "write capability required")
		return
	}
	versions, err := a.App.Vault.ListSecretVersions(r.Context(), sess.TenantID, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if len(versions) > 0 {
		a.auditSecretRead(r, sess, "secret.history_read", id)
	}
	type item struct {
		ID                 string        `json:"id"`
		TitleCiphertextB64 string        `json:"title_ciphertext_b64"`
		TitleNonceB64      string        `json:"title_nonce_b64"`
		CiphertextB64      string        `json:"ciphertext_b64"`
		NonceB64           string        `json:"nonce_b64"`
		KeyVersion         uint32        `json:"key_version"`
		SavedAt            string        `json:"saved_at"`
		ReplacedAt         string        `json:"replaced_at"`
		ReplacedBy         string        `json:"replaced_by_username,omitempty"`
		Envelope           *sealedKeyOut `json:"envelope,omitempty"` // missing: caller never had this key
	}
	names := a.usernames(r.Context(), sess.TenantID)
	b64 := base64.StdEncoding.EncodeToString
	out := make([]item, 0, len(versions))
	for _, v := range versions {
		env, err := a.App.Vault.GetArchivedKeyEnvelope(r.Context(), sess.TenantID, id, sess.UserID, v.KeyVersion)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		out = append(out, item{
			ID: v.ID, TitleCiphertextB64: b64(v.TitleCiphertext), TitleNonceB64: b64(v.TitleNonce),
			CiphertextB64: b64(v.Ciphertext), NonceB64: b64(v.Nonce), KeyVersion: v.KeyVersion,
			SavedAt: v.SavedAt.UTC().Format(time.RFC3339), ReplacedAt: v.ReplacedAt.UTC().Format(time.RFC3339),
			ReplacedBy: names[v.ReplacedBy], Envelope: sealedKey(env),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out, "kept": a.bundle().Policy.SecretVersionsKeptValue()})
}

// trashedFor returns a deleted secret if the caller may manage it, i.e. could
// have deleted it. Everybody else gets "not found".
func (a *API) trashedFor(w http.ResponseWriter, r *http.Request, sess session.Session) (store.TrashedSecret, bool) {
	id := store.SecretID(r.PathValue("id"))
	trash, err := a.App.Vault.ListTrashedSecrets(r.Context(), sess.TenantID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return store.TrashedSecret{}, false
	}
	for _, t := range trash {
		if t.Meta.ID == id && a.mayManageTrashed(r, &t.Meta, sess.UserID) {
			return t, true
		}
	}
	writeErr(w, http.StatusNotFound, "not found")
	return store.TrashedSecret{}, false
}

func (a *API) mayManageTrashed(r *http.Request, meta *store.SecretMeta, user store.UserID) bool {
	return a.callerHasEnvelope(r, meta.TenantID, meta.ID, user) && a.capabilityOn(r, meta, user) == store.CapAdmin
}

func (a *API) handleListTrash(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	trash, err := a.App.Vault.ListTrashedSecrets(r.Context(), sess.TenantID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	type item struct {
		ID                 string        `json:"id"`
		TitleCiphertextB64 string        `json:"title_ciphertext_b64"`
		TitleNonceB64      string        `json:"title_nonce_b64"`
		Visibility         string        `json:"visibility"`
		DeletedAt          string        `json:"deleted_at"`
		DeletedBy          string        `json:"deleted_by_username,omitempty"`
		PurgeAt            string        `json:"purge_at"`
		Envelope           *sealedKeyOut `json:"envelope,omitempty"`
	}
	days := a.bundle().Policy.TrashRetentionDaysValue()
	names := a.usernames(r.Context(), sess.TenantID)
	b64 := base64.StdEncoding.EncodeToString
	out := []item{}
	for _, t := range trash {
		if !a.mayManageTrashed(r, &t.Meta, sess.UserID) {
			continue
		}
		envs, err := a.App.Vault.ListKeyEnvelopes(r.Context(), sess.TenantID, t.Meta.ID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		it := item{
			ID: string(t.Meta.ID), TitleCiphertextB64: b64(t.Meta.TitleCiphertext), TitleNonceB64: b64(t.Meta.TitleNonce),
			Visibility: string(t.Meta.Visibility), DeletedAt: t.DeletedAt.UTC().Format(time.RFC3339),
			DeletedBy: names[t.DeletedBy], PurgeAt: t.DeletedAt.AddDate(0, 0, days).UTC().Format(time.RFC3339),
		}
		for i := range envs {
			if envs[i].UserID == sess.UserID {
				it.Envelope = sealedKey(&envs[i])
			}
		}
		out = append(out, it)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out, "retention_days": days})
}

func (a *API) handleRestoreSecret(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	a.secretEditMu.Lock()
	defer a.secretEditMu.Unlock()
	t, ok := a.trashedFor(w, r, sess)
	if !ok {
		return
	}
	audit := a.mutationAudit(r, sess, "secret.restore", "secret", string(t.Meta.ID))
	if err := a.App.Vault.RestoreSecret(r.Context(), sess.TenantID, t.Meta.ID, &audit); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "restored"})
}

func (a *API) handlePurgeSecret(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	a.secretEditMu.Lock()
	defer a.secretEditMu.Unlock()
	t, ok := a.trashedFor(w, r, sess)
	if !ok {
		return
	}
	if err := a.App.Vault.DeleteSecret(r.Context(), sess.TenantID, t.Meta.ID); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !a.appendAuditStrict(w, r, a.mutationAudit(r, sess, "secret.purge", "secret", string(t.Meta.ID))) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "purged"})
}

// purgeTrash deletes everything for good that was trashed before the limit.
func (a *API) purgeTrash(ctx context.Context, before time.Time) error {
	a.secretEditMu.Lock()
	defer a.secretEditMu.Unlock()
	tenants, err := a.App.Vault.ListTenants(ctx)
	if err != nil {
		return err
	}
	for _, ten := range tenants {
		trash, err := a.App.Vault.ListTrashedSecrets(ctx, ten.ID)
		if err != nil {
			return err
		}
		for _, t := range trash {
			if !t.DeletedAt.Before(before) {
				continue
			}
			if err := a.App.Vault.DeleteSecret(ctx, ten.ID, t.Meta.ID); err != nil {
				return err
			}
			meta, _ := json.Marshal(map[string]string{"reason": "retention"})
			if err := a.App.Vault.AppendAudit(ctx, store.AuditEvent{
				ID: newID("aud"), TenantID: ten.ID, Action: "secret.purge", ResourceType: "secret",
				ResourceID: string(t.Meta.ID), Metadata: meta, CreatedAt: time.Now().UTC(),
			}); err != nil {
				return err
			}
		}
	}
	return nil
}
