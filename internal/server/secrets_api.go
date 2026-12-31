package server

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/teamvault/teamvault/internal/cryptocore"

	"github.com/teamvault/teamvault/internal/store"
)

type envelopeIn struct {
	UserID          string `json:"user_id"`
	KeyVersion      uint32 `json:"key_version"`
	WrappedDKB64    string `json:"wrapped_dk_b64"`
	EphemeralPubB64 string `json:"ephemeral_pub_b64"`
	NonceB64        string `json:"nonce_b64"`
}

type createSecretReq struct {
	ID                 string       `json:"id,omitempty"` // create only: chosen by the client, format 2 is bound to it
	TitleCiphertextB64 string       `json:"title_ciphertext_b64"`
	TitleNonceB64      string       `json:"title_nonce_b64"`
	CiphertextB64      string       `json:"ciphertext_b64"`
	NonceB64           string       `json:"nonce_b64"`
	KeyVersion         uint32       `json:"key_version"`
	CollectionID       string       `json:"collection_id"`
	Envelopes          []envelopeIn `json:"envelopes"`
	ShareUserIDs       []string     `json:"share_user_ids,omitempty"`
	ShareGroupIDs      []string     `json:"share_group_ids,omitempty"`
	ShareCapability    string       `json:"share_capability,omitempty"` // read|write|share|admin; default write
	Visibility         string       `json:"visibility,omitempty"`       // private | shared
	DropUserIDs        []string     `json:"drop_user_ids,omitempty"`
	DropGroupIDs       []string     `json:"drop_group_ids,omitempty"`
	BaseRevision       string       `json:"base_revision"` // rotate only
	SkipHistory        bool         `json:"skip_history"`  // rotate only: same content, new data key
}

func packEnvelope(e envelopeIn) ([]byte, error) {
	// packed: eph(32) | nonce(24) | ct
	eph, err := base64.StdEncoding.DecodeString(e.EphemeralPubB64)
	if err != nil {
		return nil, err
	}
	nonce, err := base64.StdEncoding.DecodeString(e.NonceB64)
	if err != nil {
		return nil, err
	}
	ct, err := base64.StdEncoding.DecodeString(e.WrappedDKB64)
	if err != nil {
		return nil, err
	}
	out := append(append(append([]byte{}, eph...), nonce...), ct...)
	return out, nil
}

func (a *API) handleCreateSecret(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var req createSecretReq
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	titleCT, err := base64.StdEncoding.DecodeString(req.TitleCiphertextB64)
	titleN, err2 := base64.StdEncoding.DecodeString(req.TitleNonceB64)
	ct, err3 := base64.StdEncoding.DecodeString(req.CiphertextB64)
	nonce, err4 := base64.StdEncoding.DecodeString(req.NonceB64)
	if err != nil || err2 != nil || err3 != nil || err4 != nil {
		writeErr(w, http.StatusBadRequest, "invalid ciphertext")
		return
	}
	if req.KeyVersion == 0 {
		req.KeyVersion = 1
	}
	if len(req.Envelopes) == 0 {
		writeErr(w, http.StatusBadRequest, "envelopes required")
		return
	}
	// Check every recipient before anything is stored. Until then nobody may leave
	// a group, or the former member would keep a key.
	a.secretEditMu.Lock()
	defer a.secretEditMu.Unlock()
	var shareUsers, shareGroups []string
	for _, uid := range req.ShareUserIDs {
		if uid = strings.TrimSpace(uid); uid == "" || uid == string(sess.UserID) {
			continue
		}
		if !a.recipientShareable(r, sess.TenantID, store.UserID(uid)) {
			writeErr(w, http.StatusBadRequest, "share_user_ids: recipient must be onboarded")
			return
		}
		shareUsers = append(shareUsers, uid)
	}
	for _, gid := range req.ShareGroupIDs {
		if gid = strings.TrimSpace(gid); gid != "" {
			shareGroups = append(shareGroups, gid)
		}
	}
	if !a.checkGroups(w, r, sess.TenantID, http.StatusBadRequest, shareGroups...) {
		return
	}
	for _, e := range req.Envelopes {
		if !a.recipientShareable(r, sess.TenantID, store.UserID(e.UserID)) {
			writeErr(w, http.StatusBadRequest, "envelopes: recipient must be onboarded user in tenant")
			return
		}
	}
	entitled, err := a.shareRecipients(r.Context(), sess.TenantID, sess.UserID, shareUsers, shareGroups)
	if err != nil {
		writeInternal(w, err)
		return
	}
	for _, e := range req.Envelopes {
		if !entitled[store.UserID(e.UserID)] {
			writeErr(w, http.StatusBadRequest, errEnvelopeWithoutShare)
			return
		}
	}
	shareUserN, shareGroupN := len(shareUsers), len(shareGroups)
	vis := store.NormalizeVisibility(store.SecretVisibility(strings.TrimSpace(req.Visibility)))
	if req.Visibility == "" {
		if shareUserN+shareGroupN > 0 {
			vis = store.VisibilityShared
		} else {
			vis = store.VisibilityPrivate
		}
	}
	if vis == store.VisibilityShared && shareUserN+shareGroupN == 0 {
		writeErr(w, http.StatusBadRequest, "shared secrets require at least one user or group")
		return
	}
	if vis == store.VisibilityPrivate && shareUserN+shareGroupN > 0 {
		vis = store.VisibilityShared
	}
	id, ok := a.newSecretID(w, r, sess.TenantID, req.ID, titleCT, ct)
	if !ok {
		return
	}
	meta := store.SecretMeta{
		ID: id, TenantID: sess.TenantID, CollectionID: req.CollectionID,
		TitleCiphertext: titleCT, TitleNonce: titleN, CreatedBy: sess.UserID,
		Visibility: vis,
	}
	envs := make([]store.KeyEnvelope, 0, len(req.Envelopes))
	for _, e := range req.Envelopes {
		packed, err := packEnvelope(e)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid envelope")
			return
		}
		kv := e.KeyVersion
		if kv == 0 {
			kv = req.KeyVersion
		}
		envs = append(envs, store.KeyEnvelope{
			SecretID: id, TenantID: sess.TenantID, UserID: store.UserID(e.UserID),
			KeyVersion: kv, WrappedDK: packed,
		})
	}
	shareCap := store.RequestedCapability(req.ShareCapability, a.bundle().Policy.ReadOnlySharesEnabled())
	var shares store.ShareSet
	for _, uid := range shareUsers {
		shares.Users = append(shares.Users, store.SecretDirectShare{
			TenantID: sess.TenantID, SecretID: id, UserID: store.UserID(uid), Capability: shareCap,
		})
	}
	for _, gid := range shareGroups {
		shares.Groups = append(shares.Groups, store.SecretGroupShare{
			TenantID: sess.TenantID, SecretID: id, GroupID: store.GroupID(gid), Capability: shareCap,
		})
	}
	if err := a.App.Vault.CreateSecret(r.Context(), meta, store.CiphertextBlob{
		Ciphertext: ct, Nonce: nonce, KeyVersion: req.KeyVersion, ContentType: "application/octet-stream",
	}, envs, shares, func() *store.AuditEvent {
		e := a.mutationAudit(r, sess, "secret.create", "secret", string(id))
		return &e
	}()); err != nil {
		writeInternal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "key_version": req.KeyVersion, "visibility": string(vis)})
}

func (a *API) handleListSecrets(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	metas, err := a.App.Vault.ListSecretMetas(r.Context(), sess.TenantID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	allEnvs, err := a.App.Vault.ListKeyEnvelopesByTenant(r.Context(), sess.TenantID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	envsBySecret := make(map[store.SecretID][]store.KeyEnvelope, len(metas))
	for i := range allEnvs {
		e := allEnvs[i]
		envsBySecret[e.SecretID] = append(envsBySecret[e.SecretID], e)
	}
	versions, err := a.App.Vault.ListSecretKeyVersions(r.Context(), sess.TenantID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	limit, offset := parseLimitOffset(r, 200, 0)
	// The web list cannot show entries without access, and they would fill its pages.
	adminSeeAll := !a.bundle().Policy.AdminSecretsEnvelopeOnly && r.URL.Query().Get("accessible") != "1"
	shareCtx, err := a.loadSecretShareContext(r.Context(), sess.TenantID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	allGroupShares, err := a.App.Vault.ListSecretGroupSharesByTenant(r.Context(), sess.TenantID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	groupSharesBySecret := map[store.SecretID][]store.SecretGroupShare{}
	for _, sh := range allGroupShares {
		groupSharesBySecret[sh.SecretID] = append(groupSharesBySecret[sh.SecretID], sh)
	}
	type envOut struct {
		EphemeralPubB64 string `json:"ephemeral_pub_b64"`
		NonceB64        string `json:"nonce_b64"`
		WrappedDKB64    string `json:"wrapped_dk_b64"`
		KeyVersion      uint32 `json:"key_version"`
	}
	type item struct {
		ID                 string   `json:"id"`
		TitleCiphertextB64 string   `json:"title_ciphertext_b64"`
		TitleNonceB64      string   `json:"title_nonce_b64"`
		CreatedBy          string   `json:"created_by"`
		CreatedByUsername  string   `json:"created_by_username,omitempty"`
		Visibility         string   `json:"visibility"`
		HasAccess          bool     `json:"has_access"`
		KeyVersion         uint32   `json:"key_version"`
		UpdatedAt          string   `json:"updated_at"`
		SharedGroups       []string `json:"shared_groups,omitempty"`
		SharedUsers        []string `json:"shared_users,omitempty"`
		Envelope           *envOut  `json:"envelope,omitempty"`
	}
	allDirectShares, err := a.App.Vault.ListSecretDirectSharesByTenant(r.Context(), sess.TenantID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	directSharesBySecret := map[store.SecretID][]store.SecretDirectShare{}
	for _, sh := range allDirectShares {
		directSharesBySecret[sh.SecretID] = append(directSharesBySecret[sh.SecretID], sh)
	}
	filtered := []item{} // never null: clients expect a list
	for _, m := range metas {
		envs := envsBySecret[m.ID]
		access := false
		var mine *store.KeyEnvelope
		for i := range envs {
			if envs[i].UserID == sess.UserID {
				access = true
				mine = &envs[i]
				break
			}
		}
		if !access {
			if adminSeeAll && (hasRole(sess.Roles, "tenant_admin") || hasRole(sess.Roles, "platform_admin")) {
				// Admin inventory (title ciphertext only â€” no envelope in response).
			} else {
				continue
			}
		}
		kv := versions[m.ID]
		it := item{
			ID: string(m.ID), TitleCiphertextB64: base64.StdEncoding.EncodeToString(m.TitleCiphertext),
			TitleNonceB64: base64.StdEncoding.EncodeToString(m.TitleNonce), CreatedBy: string(m.CreatedBy),
			Visibility: string(store.NormalizeVisibility(m.Visibility)),
			HasAccess:  access, KeyVersion: kv, UpdatedAt: m.UpdatedAt.UTC().Format(time.RFC3339),
		}
		if shareCtx != nil {
			it.CreatedByUsername = shareCtx.usernameByID[m.CreatedBy]
			it.SharedGroups = sharedGroupNames(shareCtx, groupSharesBySecret[m.ID])
			it.SharedUsers = sharedUserNames(shareCtx, directSharesBySecret[m.ID])
		}
		if mine != nil && len(mine.WrappedDK) >= 32+24 {
			eph, nonce, ct := mine.WrappedDK[:32], mine.WrappedDK[32:56], mine.WrappedDK[56:]
			it.Envelope = &envOut{
				EphemeralPubB64: base64.StdEncoding.EncodeToString(eph),
				NonceB64:        base64.StdEncoding.EncodeToString(nonce),
				WrappedDKB64:    base64.StdEncoding.EncodeToString(ct),
				KeyVersion:      mine.KeyVersion,
			}
		}
		filtered = append(filtered, it)
	}
	total := len(filtered)
	if offset > total {
		offset = total
	}
	end := offset + limit
	if end > total {
		end = total
	}
	page := filtered[offset:end]
	writeJSON(w, http.StatusOK, map[string]any{
		"items": page, "total": total, "limit": limit, "offset": offset,
	})
}

func (a *API) handleGetSecret(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	id := store.SecretID(r.PathValue("id"))
	meta, err := a.App.Vault.GetSecretMeta(r.Context(), sess.TenantID, id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	blob, err := a.App.Vault.GetSecretCiphertext(r.Context(), sess.TenantID, id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "missing ciphertext")
		return
	}
	envs, _ := a.App.Vault.ListKeyEnvelopes(r.Context(), sess.TenantID, id)
	var mine *store.KeyEnvelope
	recipients := []string{}
	for i := range envs {
		recipients = append(recipients, string(envs[i].UserID))
		if envs[i].UserID == sess.UserID {
			mine = &envs[i]
		}
	}
	if mine == nil {
		writeErr(w, http.StatusForbidden, "no access envelope")
		return
	}
	if len(mine.WrappedDK) < 32+24 {
		writeErr(w, http.StatusInternalServerError, "corrupt envelope")
		return
	}
	a.auditSecretRead(r, sess, "secret.read", id)
	eph, nonce, ct := mine.WrappedDK[:32], mine.WrappedDK[32:56], mine.WrappedDK[56:]
	out := map[string]any{
		"id":                   meta.ID,
		"title_ciphertext_b64": base64.StdEncoding.EncodeToString(meta.TitleCiphertext),
		"title_nonce_b64":      base64.StdEncoding.EncodeToString(meta.TitleNonce),
		"ciphertext_b64":       base64.StdEncoding.EncodeToString(blob.Ciphertext),
		"nonce_b64":            base64.StdEncoding.EncodeToString(blob.Nonce),
		"key_version":          blob.KeyVersion,
		"created_by":           string(meta.CreatedBy),
		"visibility":           string(store.NormalizeVisibility(meta.Visibility)),
		"revision":             secretRevision(meta, blob),
		"my_capability":        a.callerEffectiveCapability(r, sess.TenantID, id, sess.UserID),
		"envelope": map[string]any{
			"ephemeral_pub_b64": base64.StdEncoding.EncodeToString(eph),
			"nonce_b64":         base64.StdEncoding.EncodeToString(nonce),
			"wrapped_dk_b64":    base64.StdEncoding.EncodeToString(ct),
			"key_version":       mine.KeyVersion,
		},
		"recipients": recipients,
	}
	if shareCtx, err := a.loadSecretShareContext(r.Context(), sess.TenantID); err == nil && shareCtx != nil {
		out["created_by_username"] = shareCtx.usernameByID[meta.CreatedBy]
		if gShares, err := a.App.Vault.ListSecretGroupShares(r.Context(), sess.TenantID, id); err == nil {
			out["shared_groups"] = sharedGroupNames(shareCtx, gShares)
		}
		if dShares, err := a.App.Vault.ListSecretDirectShares(r.Context(), sess.TenantID, id); err == nil {
			out["shared_users"] = sharedUserNames(shareCtx, dShares)
			ids := make([]string, 0, len(dShares))
			for _, sh := range dShares {
				ids = append(ids, string(sh.UserID))
			}
			out["shared_user_ids"] = ids
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) handleUpdateSecret(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	id := store.SecretID(r.PathValue("id"))
	if !a.callerHasEnvelope(r, sess.TenantID, id, sess.UserID) {
		writeErr(w, http.StatusForbidden, "no access envelope")
		return
	}
	if !a.requireSecretCap(r, sess.TenantID, id, sess.UserID, store.CapWrite) {
		writeErr(w, http.StatusForbidden, "write capability required")
		return
	}
	var req struct {
		TitleCiphertextB64 string `json:"title_ciphertext_b64"`
		TitleNonceB64      string `json:"title_nonce_b64"`
		CiphertextB64      string `json:"ciphertext_b64"`
		NonceB64           string `json:"nonce_b64"`
		KeyVersion         uint32 `json:"key_version"`
		BaseRevision       string `json:"base_revision"`
		SkipHistory        bool   `json:"skip_history"` // e.g. only the favourite mark changed
		Convert            bool   `json:"convert"`      // same content, from format 1 to format 2
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	a.secretEditMu.Lock()
	defer a.secretEditMu.Unlock()
	oldBlob, err := a.App.Vault.GetSecretCiphertext(r.Context(), sess.TenantID, id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "secret not found")
		return
	}
	meta, err := a.App.Vault.GetSecretMeta(r.Context(), sess.TenantID, id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "meta missing")
		return
	}
	if !checkBaseRevision(w, req.BaseRevision, meta, oldBlob) {
		return
	}
	if req.KeyVersion == 0 {
		req.KeyVersion = oldBlob.KeyVersion
	}
	if req.KeyVersion != oldBlob.KeyVersion {
		writeErr(w, http.StatusBadRequest, "key_version must match current secret version")
		return
	}
	titleCT, err := base64.StdEncoding.DecodeString(req.TitleCiphertextB64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid title ciphertext")
		return
	}
	titleN, err := base64.StdEncoding.DecodeString(req.TitleNonceB64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid title nonce")
		return
	}
	ct, err := base64.StdEncoding.DecodeString(req.CiphertextB64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid ciphertext")
		return
	}
	nonce, err := base64.StdEncoding.DecodeString(req.NonceB64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid nonce")
		return
	}
	if !checkEntryFormat(w, titleCT, ct) {
		return
	}
	meta.TitleCiphertext, meta.TitleNonce = titleCT, titleN
	keep := a.bundle().Policy.SecretVersionsKeptValue()
	action := "secret.update"
	switch {
	case req.Convert:
		if cryptocore.IsBoundEntry(oldBlob.Ciphertext) {
			writeErr(w, http.StatusConflict, "already in format 2")
			return
		}
		if !conversionReady(a.bundle().Policy) {
			writeErr(w, http.StatusConflict, "min_client_version is too low to convert")
			return
		}
		// Nobody can check here that the content is the same, so the old state
		// is kept, without pushing out another one.
		if keep > 0 {
			keep++
		}
		action = "secret.convert"
	case req.SkipHistory:
		keep = store.NoArchive
	default:
		meta.UpdatedAt = time.Now()
	}
	audit := a.mutationAudit(r, sess, action, "secret", string(id))
	if err := a.App.Vault.UpdateSecret(r.Context(), *meta, store.CiphertextBlob{
		Ciphertext: ct, Nonce: nonce, KeyVersion: req.KeyVersion, ContentType: "application/octet-stream",
	}, sess.UserID, keep, &audit); err != nil {
		writeInternal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "key_version": req.KeyVersion})
}

func (a *API) handleRotateSecret(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	id := store.SecretID(r.PathValue("id"))
	if !a.callerHasEnvelope(r, sess.TenantID, id, sess.UserID) {
		writeErr(w, http.StatusForbidden, "no access envelope")
		return
	}
	if !a.requireSecretCap(r, sess.TenantID, id, sess.UserID, store.CapAdmin) {
		writeErr(w, http.StatusForbidden, "admin capability required")
		return
	}
	var req createSecretReq
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(req.Envelopes) == 0 {
		writeErr(w, http.StatusBadRequest, "envelopes required")
		return
	}
	a.secretEditMu.Lock()
	defer a.secretEditMu.Unlock()
	oldBlob, err := a.App.Vault.GetSecretCiphertext(r.Context(), sess.TenantID, id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "secret not found")
		return
	}
	meta, err := a.App.Vault.GetSecretMeta(r.Context(), sess.TenantID, id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "meta missing")
		return
	}
	if !checkBaseRevision(w, req.BaseRevision, meta, oldBlob) {
		return
	}
	if req.KeyVersion <= oldBlob.KeyVersion {
		writeErr(w, http.StatusBadRequest, "key_version must increase")
		return
	}

	titleCT, err := base64.StdEncoding.DecodeString(req.TitleCiphertextB64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid title ciphertext")
		return
	}
	titleN, err := base64.StdEncoding.DecodeString(req.TitleNonceB64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid title nonce")
		return
	}
	ct, err := base64.StdEncoding.DecodeString(req.CiphertextB64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid ciphertext")
		return
	}
	nonce, err := base64.StdEncoding.DecodeString(req.NonceB64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid nonce")
		return
	}
	if !checkEntryFormat(w, titleCT, ct) {
		return
	}
	meta.TitleCiphertext, meta.TitleNonce = titleCT, titleN

	var drop store.ShareDrop
	for _, uid := range req.DropUserIDs {
		if uid = strings.TrimSpace(uid); uid != "" {
			drop.Users = append(drop.Users, store.UserID(uid))
		}
	}
	for _, gid := range req.DropGroupIDs {
		if gid = strings.TrimSpace(gid); gid != "" {
			drop.Groups = append(drop.Groups, store.GroupID(gid))
		}
	}
	entitled, dropped, err := a.rotationRecipients(r.Context(), meta, drop)
	if err != nil {
		writeInternal(w, err)
		return
	}
	envs := make([]store.KeyEnvelope, 0, len(req.Envelopes))
	ownerIncluded := false
	for _, e := range req.Envelopes {
		if !a.checkUser(w, r, sess.TenantID, e.UserID) {
			return
		}
		packed, err := packEnvelope(e)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid envelope")
			return
		}
		if uid := store.UserID(e.UserID); !entitled[uid] {
			// Clients always include the person who rotates, even if they give up their own share.
			if uid == sess.UserID && dropped[uid] {
				continue
			}
			writeErr(w, http.StatusConflict, errEnvelopeWithoutShare)
			return
		}
		envs = append(envs, store.KeyEnvelope{
			SecretID: id, TenantID: sess.TenantID, UserID: store.UserID(e.UserID),
			KeyVersion: req.KeyVersion, WrappedDK: packed,
		})
		if store.UserID(e.UserID) == meta.CreatedBy {
			ownerIncluded = true
		}
	}
	// An inactive creator must not block rotation of a shared secret.
	if !ownerIncluded && a.userActive(r.Context(), sess.TenantID, meta.CreatedBy) {
		writeErr(w, http.StatusBadRequest, "owner envelope required")
		return
	}

	if len(envs) == 0 {
		writeErr(w, http.StatusBadRequest, "envelopes required")
		return
	}

	keep := a.bundle().Policy.SecretVersionsKeptValue()
	if req.SkipHistory {
		keep = store.NoArchive
	}
	if err := a.App.Vault.RotateSecret(r.Context(), sess.TenantID, id, oldBlob.KeyVersion, *meta, store.CiphertextBlob{
		Ciphertext: ct, Nonce: nonce, KeyVersion: req.KeyVersion,
	}, envs, drop, sess.UserID, keep, func() *store.AuditEvent {
		e := a.mutationAudit(r, sess, "secret.key_rotated", "secret", string(id))
		return &e
	}()); err != nil {
		if errors.Is(err, store.ErrRevokedEnvelope) {
			writeErr(w, http.StatusConflict, "cannot revive revoked envelope")
			return
		}
		writeInternal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "key_version": req.KeyVersion})
}

func (a *API) handleDeleteSecret(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	id := store.SecretID(r.PathValue("id"))
	if !a.callerHasEnvelope(r, sess.TenantID, id, sess.UserID) {
		writeErr(w, http.StatusForbidden, "no access envelope")
		return
	}
	if !a.requireSecretCap(r, sess.TenantID, id, sess.UserID, store.CapAdmin) {
		writeErr(w, http.StatusForbidden, "admin capability required")
		return
	}
	a.secretEditMu.Lock()
	defer a.secretEditMu.Unlock()
	audit := a.mutationAudit(r, sess, "secret.delete", "secret", string(id))
	if err := a.App.Vault.TrashSecret(r.Context(), sess.TenantID, id, sess.UserID, &audit); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "not found")
			return
		}
		writeInternal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func newID(prefix string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return prefix + "_" + hex.EncodeToString(b)
}
