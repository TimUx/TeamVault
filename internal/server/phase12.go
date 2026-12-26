package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/teamvault/teamvault/internal/store"
)

func (a *API) registerPhase12(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/crypto/presets", a.requireAuth(a.handleCryptoPresets))
	mux.HandleFunc("GET /api/admin/groups/{id}/members/public-keys", a.requireAuth(a.requireTenantAdminOrAuditor(a.handleGroupMemberPublicKeys)))
	mux.HandleFunc("GET /api/groups/{id}/member-keys", a.requireAuth(a.requireOnboarded(a.handleGroupMemberKeysForShare)))
	mux.HandleFunc("GET /api/secrets/{id}/group-member-keys", a.requireAuth(a.requireOnboarded(a.handleSecretGroupMemberKeys)))
	mux.HandleFunc("GET /api/secrets/group-share-gaps", a.requireAuth(a.requireOnboarded(a.handleGroupShareGaps)))
	mux.HandleFunc("POST /api/secrets/{id}/share-group", a.requireAuth(a.requireOnboarded(a.handleShareGroup)))
}

func parseLimitOffset(r *http.Request, defLimit, defOffset int) (limit, offset int) {
	limit, offset = defLimit, defOffset
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}
	if limit > 500 {
		limit = 500
	}
	if v := r.URL.Query().Get("offset"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			offset = n
		}
	}
	return limit, offset
}

func (a *API) requireTenantAdminOrAuditor(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, ok := a.sessionFrom(r)
		if !ok {
			writeErr(w, http.StatusUnauthorized, "not authenticated")
			return
		}
		if hasRole(sess.Roles, "tenant_admin") || hasRole(sess.Roles, "platform_admin") || hasRole(sess.Roles, "auditor") {
			next(w, r)
			return
		}
		writeErr(w, http.StatusForbidden, "admin or auditor required")
	}
}

func (a *API) handleCryptoPresets(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"presets": []map[string]any{
			{"id": "fast", "label": "Schnell", "time": 2, "memory_kib": 32768, "threads": 1, "key_len": 32},
			{"id": "recommended", "label": "Empfohlen", "time": 3, "memory_kib": 65536, "threads": 1, "key_len": 32},
			{"id": "strong", "label": "Stark", "time": 4, "memory_kib": 131072, "threads": 2, "key_len": 32},
		},
	})
}

func (a *API) handleGroupMemberPublicKeys(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	a.writeGroupMemberPublicKeys(w, r, sess.TenantID, store.GroupID(r.PathValue("id")), nil)
}

func (a *API) handleGroupMemberKeysForShare(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	gid := store.GroupID(r.PathValue("id"))
	if isAdmin := hasRole(sess.Roles, "tenant_admin") || hasRole(sess.Roles, "platform_admin"); !isAdmin {
		memberOf, err := a.App.Vault.ListUserGroups(r.Context(), sess.TenantID, sess.UserID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		allowed := false
		for _, id := range memberOf {
			if id == gid {
				allowed = true
				break
			}
		}
		if !allowed {
			writeErr(w, http.StatusForbidden, "not a group member")
			return
		}
	}
	a.writeGroupMemberPublicKeys(w, r, sess.TenantID, gid, nil)
}

// handleSecretGroupMemberKeys returns onboarded group member public keys for sharing.
// Requires an access envelope. For initial share, caller must have share capability
// on the secret. For already shared groups this is used to rotate the data key:
// members without access are left out, they need a confirmation (group-share-gaps).
func (a *API) handleSecretGroupMemberKeys(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	id := store.SecretID(r.PathValue("id"))
	if !a.callerHasEnvelope(r, sess.TenantID, id, sess.UserID) {
		writeErr(w, http.StatusForbidden, "no access envelope")
		return
	}
	gid := strings.TrimSpace(r.URL.Query().Get("group_id"))
	if gid == "" {
		writeErr(w, http.StatusBadRequest, "group_id required")
		return
	}
	groupID := store.GroupID(gid)
	if a.secretSharedWithGroup(r, sess.TenantID, id, groupID) {
		envs, err := a.App.Vault.ListKeyEnvelopes(r.Context(), sess.TenantID, id)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		hasAccess := map[store.UserID]bool{}
		for _, e := range envs {
			hasAccess[e.UserID] = true
		}
		a.writeGroupMemberPublicKeys(w, r, sess.TenantID, groupID, func(u store.UserID) bool { return hasAccess[u] })
		return
	}
	if !a.requireSecretCap(r, sess.TenantID, id, sess.UserID, store.CapShare) {
		writeErr(w, http.StatusForbidden, "share capability required")
		return
	}
	a.writeGroupMemberPublicKeys(w, r, sess.TenantID, groupID, nil)
}

// writeGroupMemberPublicKeys lists the members include accepts (nil: all).
func (a *API) writeGroupMemberPublicKeys(w http.ResponseWriter, r *http.Request, tenant store.TenantID, gid store.GroupID, include func(store.UserID) bool) {
	members, err := a.App.Vault.ListGroupMembers(r.Context(), tenant, gid)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	type pk struct {
		UserID      string `json:"user_id"`
		Username    string `json:"username"`
		PublicKey   string `json:"public_key_b64"`
		Fingerprint string `json:"fingerprint"`
	}
	out := []pk{} // clients iterate the list: a group without members must not become null
	for _, uid := range members {
		if include != nil && !include(uid) {
			continue
		}
		u, err := a.App.Vault.GetUser(r.Context(), tenant, uid)
		if err != nil || u.OnboardedAt == nil || len(u.PublicKey) == 0 || u.Status == "disabled" {
			continue
		}
		out = append(out, pk{
			UserID: string(u.ID), Username: u.Username,
			PublicKey:   base64.StdEncoding.EncodeToString(u.PublicKey),
			Fingerprint: publicKeyFingerprint(u.PublicKey),
		})
	}
	writeJSON(w, http.StatusOK, out)
}

// handleGroupShareGaps lists secrets the caller may share that are shared with a group
// whose member still lacks an envelope. The client seals envelopes
// (zero-knowledge) once the caller has confirmed the new member.
// Optional query: group_id, user_id.
func (a *API) handleGroupShareGaps(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	filterGroup := store.GroupID(strings.TrimSpace(r.URL.Query().Get("group_id")))
	filterUser := store.UserID(strings.TrimSpace(r.URL.Query().Get("user_id")))

	var shares []store.SecretGroupShare
	var err error
	if filterGroup != "" {
		shares, err = a.App.Vault.ListSecretGroupSharesByGroup(r.Context(), sess.TenantID, filterGroup)
	} else {
		shares, err = a.App.Vault.ListSecretGroupSharesByTenant(r.Context(), sess.TenantID)
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if len(shares) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"items": []any{}})
		return
	}

	allEnvs, err := a.App.Vault.ListKeyEnvelopesByTenant(r.Context(), sess.TenantID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	envsBySecret := map[store.SecretID][]store.KeyEnvelope{}
	for i := range allEnvs {
		e := allEnvs[i]
		envsBySecret[e.SecretID] = append(envsBySecret[e.SecretID], e)
	}
	versions, err := a.App.Vault.ListSecretKeyVersions(r.Context(), sess.TenantID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	type envOut struct {
		EphemeralPubB64 string `json:"ephemeral_pub_b64"`
		NonceB64        string `json:"nonce_b64"`
		WrappedDKB64    string `json:"wrapped_dk_b64"`
		KeyVersion      uint32 `json:"key_version"`
	}
	type gap struct {
		SecretID     string  `json:"secret_id"`
		GroupID      string  `json:"group_id"`
		GroupName    string  `json:"group_name"`
		UserID       string  `json:"user_id"`
		Username     string  `json:"username"`
		PublicKeyB64 string  `json:"public_key_b64"`
		Fingerprint  string  `json:"fingerprint"`
		KeyVersion   uint32  `json:"key_version"`
		Envelope     *envOut `json:"envelope"`
	}

	live, err := a.liveSecrets(r.Context(), sess.TenantID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	membersCache := map[store.GroupID][]store.UserID{}
	userCache := map[store.UserID]*store.UserRecord{}
	items := []gap{}
	groupNames := map[store.GroupID]string{}
	groups, err := a.App.Vault.ListGroups(r.Context(), sess.TenantID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, g := range groups {
		groupNames[g.ID] = g.Name
	}
	mayShare := map[store.SecretID]bool{}

	for _, sh := range shares {
		if !live[sh.SecretID] {
			continue
		}
		envs := envsBySecret[sh.SecretID]
		var mine *store.KeyEnvelope
		hasUser := map[store.UserID]bool{}
		for i := range envs {
			hasUser[envs[i].UserID] = true
			if envs[i].UserID == sess.UserID {
				mine = &envs[i]
			}
		}
		if mine == nil || len(mine.WrappedDK) < 32+24 {
			continue
		}
		members, ok := membersCache[sh.GroupID]
		if !ok {
			members, err = a.App.Vault.ListGroupMembers(r.Context(), sess.TenantID, sh.GroupID)
			if err != nil {
				continue
			}
			membersCache[sh.GroupID] = members
		}
		kv := versions[sh.SecretID]
		if kv == 0 {
			kv = mine.KeyVersion
		}
		eph, nonce, ct := mine.WrappedDK[:32], mine.WrappedDK[32:56], mine.WrappedDK[56:]
		callerEnv := &envOut{
			EphemeralPubB64: base64.StdEncoding.EncodeToString(eph),
			NonceB64:        base64.StdEncoding.EncodeToString(nonce),
			WrappedDKB64:    base64.StdEncoding.EncodeToString(ct),
			KeyVersion:      mine.KeyVersion,
		}
		for _, mid := range members {
			if filterUser != "" && mid != filterUser {
				continue
			}
			if hasUser[mid] {
				continue
			}
			u, ok := userCache[mid]
			if !ok {
				u, err = a.App.Vault.GetUser(r.Context(), sess.TenantID, mid)
				if err != nil {
					userCache[mid] = nil
					continue
				}
				userCache[mid] = u
			}
			if u == nil || u.OnboardedAt == nil || len(u.PublicKey) == 0 || u.Status == "disabled" {
				continue
			}
			may, known := mayShare[sh.SecretID]
			if !known {
				may = a.requireSecretCap(r, sess.TenantID, sh.SecretID, sess.UserID, store.CapShare)
				mayShare[sh.SecretID] = may
			}
			if !may {
				break
			}
			items = append(items, gap{
				SecretID: string(sh.SecretID), GroupID: string(sh.GroupID), GroupName: groupNames[sh.GroupID],
				UserID: string(mid), Username: u.Username,
				PublicKeyB64: base64.StdEncoding.EncodeToString(u.PublicKey),
				Fingerprint:  publicKeyFingerprint(u.PublicKey),
				KeyVersion:   kv, Envelope: callerEnv,
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (a *API) handleShareGroup(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	id := store.SecretID(r.PathValue("id"))
	if !a.callerHasEnvelope(r, sess.TenantID, id, sess.UserID) {
		writeErr(w, http.StatusForbidden, "no access envelope")
		return
	}
	var body struct {
		GroupID    string       `json:"group_id"`
		Envelopes  []envelopeIn `json:"envelopes"`
		Capability string       `json:"capability"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.GroupID == "" {
		writeErr(w, http.StatusBadRequest, "group_id required")
		return
	}
	gid := store.GroupID(body.GroupID)
	have := a.callerEffectiveCapability(r, sess.TenantID, id, sess.UserID)
	if have == "" {
		writeErr(w, http.StatusNotFound, "secret not found")
		return
	}
	shares, err := a.App.Vault.ListSecretGroupShares(r.Context(), sess.TenantID, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	alreadyShared, current := false, ""
	for _, sh := range shares {
		if sh.GroupID == gid {
			alreadyShared, current = true, store.NormalizeCapability(sh.Capability)
		}
	}
	cap := store.RequestedCapability(body.Capability, a.bundle().Policy.ReadOnlySharesEnabled())
	// Giving a new group member access is sharing, too: being able to read the
	// secret is not enough.
	if !store.CapAtLeast(have, store.CapShare) {
		writeErr(w, http.StatusForbidden, "share capability required")
		return
	}
	// Catch-up must not change what the group may do.
	if alreadyShared && (body.Capability == "" || store.CapRank(store.SharedCapability(current)) == store.CapRank(store.SharedCapability(cap))) {
		cap = current
	} else if !store.CapAtLeast(have, cap) {
		writeErr(w, http.StatusForbidden, "cannot grant capability above own")
		return
	} else if alreadyShared && lowersRights(current, cap) && !store.CapAtLeast(have, store.CapAdmin) {
		writeErr(w, http.StatusForbidden, errLowerRights)
		return
	}
	members, err := a.App.Vault.ListGroupMembers(r.Context(), sess.TenantID, gid)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	allowed := map[string]bool{}
	for _, m := range members {
		allowed[string(m)] = true
	}
	blob, err := a.App.Vault.GetSecretCiphertext(r.Context(), sess.TenantID, id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "secret not found")
		return
	}
	recipientUsernameByID := map[string]string{}
	for _, e := range body.Envelopes {
		if _, ok := recipientUsernameByID[e.UserID]; ok {
			continue
		}
		u, uerr := a.App.Vault.GetUser(r.Context(), sess.TenantID, store.UserID(e.UserID))
		if uerr == nil && u != nil {
			recipientUsernameByID[e.UserID] = u.Username
		}
	}
	recipientIDs := make([]string, 0, len(body.Envelopes))
	recipientUsernames := make([]string, 0, len(body.Envelopes))
	var envs []store.KeyEnvelope
	for _, e := range body.Envelopes {
		if !allowed[e.UserID] {
			writeErr(w, http.StatusBadRequest, "envelope user not in group")
			return
		}
		if !a.recipientShareable(r, sess.TenantID, store.UserID(e.UserID)) {
			writeErr(w, http.StatusBadRequest, "recipient must be onboarded user in tenant")
			return
		}
		packed, err := packEnvelope(e)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid envelope")
			return
		}
		kv := e.KeyVersion
		if kv == 0 {
			kv = 1
		}
		if kv != blob.KeyVersion {
			writeErr(w, http.StatusBadRequest, "key_version must match current secret version")
			return
		}
		envs = append(envs, store.KeyEnvelope{
			SecretID: id, TenantID: sess.TenantID, UserID: store.UserID(e.UserID),
			KeyVersion: kv, WrappedDK: packed,
		})
		recipientIDs = append(recipientIDs, e.UserID)
		if username := strings.TrimSpace(recipientUsernameByID[e.UserID]); username != "" {
			recipientUsernames = append(recipientUsernames, username)
		}
	}
	audit := a.mutationAudit(r, sess, "secret.share_group", "secret", string(id))
	audit.Metadata, _ = json.Marshal(map[string]any{
		"actor_username":      sess.Username,
		"group_id":            body.GroupID,
		"share_mode":          map[bool]string{true: "catch_up", false: "initial_share"}[alreadyShared],
		"recipient_user_ids":  recipientIDs,
		"recipient_usernames": recipientUsernames,
	})
	if err := a.App.Vault.ShareSecretGroup(r.Context(), envs, store.SecretGroupShare{
		TenantID: sess.TenantID, SecretID: id, GroupID: gid, Capability: cap,
	}, &audit); err != nil {
		if errors.Is(err, store.ErrRevokedEnvelope) {
			writeErr(w, http.StatusConflict, "cannot revive revoked envelope")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := a.syncSecretVisibility(r.Context(), sess.TenantID, id, true); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "shared": len(body.Envelopes)})
}
