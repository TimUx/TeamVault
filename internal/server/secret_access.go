package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sort"

	"github.com/teamvault/teamvault/internal/store"
)

type secretShareContext struct {
	usernameByID  map[store.UserID]string
	groupNameByID map[store.GroupID]string
}

func (a *API) loadSecretShareContext(ctx context.Context, tenant store.TenantID) (*secretShareContext, error) {
	users, err := a.App.Vault.ListUsers(ctx, tenant, store.UserQuery{Limit: 10000})
	if err != nil {
		return nil, err
	}
	usernameByID := make(map[store.UserID]string, len(users))
	for _, u := range users {
		usernameByID[u.ID] = u.Username
	}
	groups, err := a.App.Vault.ListGroups(ctx, tenant)
	if err != nil {
		return nil, err
	}
	groupNameByID := make(map[store.GroupID]string, len(groups))
	for _, g := range groups {
		groupNameByID[g.ID] = g.Name
	}
	return &secretShareContext{usernameByID: usernameByID, groupNameByID: groupNameByID}, nil
}

func sharedGroupNames(sc *secretShareContext, shares []store.SecretGroupShare) []string {
	if sc == nil || len(shares) == 0 {
		return nil
	}
	out := make([]string, 0, len(shares))
	for _, sh := range shares {
		if name := sc.groupNameByID[sh.GroupID]; name != "" {
			out = append(out, name)
		} else {
			out = append(out, string(sh.GroupID))
		}
	}
	sort.Strings(out)
	return out
}

func sharedUserNames(sc *secretShareContext, shares []store.SecretDirectShare) []string {
	if sc == nil || len(shares) == 0 {
		return nil
	}
	out := make([]string, 0, len(shares))
	for _, sh := range shares {
		if name := sc.usernameByID[sh.UserID]; name != "" {
			out = append(out, name)
		} else {
			out = append(out, string(sh.UserID))
		}
	}
	sort.Strings(out)
	return out
}

const errEnvelopeWithoutShare = "Ein Empfänger hat keine Freigabe für dieses Secret. Vermutlich haben sich Gruppen oder Freigaben gerade geändert. Es wurde nichts gespeichert; bitte neu laden und wiederholen."

// shareRecipients returns who may hold a key: the creator, the given users and
// the members of the given groups.
func (a *API) shareRecipients(ctx context.Context, tenant store.TenantID, creator store.UserID, users, groups []string) (map[store.UserID]bool, error) {
	out := map[store.UserID]bool{creator: true}
	for _, uid := range users {
		out[store.UserID(uid)] = true
	}
	for _, gid := range groups {
		members, err := a.App.Vault.ListGroupMembers(ctx, tenant, store.GroupID(gid))
		if err != nil {
			return nil, err
		}
		for _, uid := range members {
			out[uid] = true
		}
	}
	return out, nil
}

// rotationRecipients returns who may hold the new key and who loses access,
// given the shares that end with this rotation.
func (a *API) rotationRecipients(ctx context.Context, meta *store.SecretMeta, drop store.ShareDrop) (entitled, dropped map[store.UserID]bool, err error) {
	directs, err := a.App.Vault.ListSecretDirectShares(ctx, meta.TenantID, meta.ID)
	if err != nil {
		return nil, nil, err
	}
	shares, err := a.App.Vault.ListSecretGroupShares(ctx, meta.TenantID, meta.ID)
	if err != nil {
		return nil, nil, err
	}
	var users, groups, endedGroups []string
	for _, sh := range directs {
		if !slices.Contains(drop.Users, sh.UserID) {
			users = append(users, string(sh.UserID))
		}
	}
	for _, sh := range shares {
		if slices.Contains(drop.Groups, sh.GroupID) {
			endedGroups = append(endedGroups, string(sh.GroupID))
		} else {
			groups = append(groups, string(sh.GroupID))
		}
	}
	if entitled, err = a.shareRecipients(ctx, meta.TenantID, meta.CreatedBy, users, groups); err != nil {
		return nil, nil, err
	}
	var ended []string
	for _, uid := range drop.Users {
		ended = append(ended, string(uid))
	}
	if dropped, err = a.shareRecipients(ctx, meta.TenantID, "", ended, endedGroups); err != nil {
		return nil, nil, err
	}
	// Older versions could leave an envelope without a share. Such a holder keeps
	// access until somebody takes it away.
	envs, err := a.App.Vault.ListKeyEnvelopes(ctx, meta.TenantID, meta.ID)
	if err != nil {
		return nil, nil, err
	}
	for _, e := range envs {
		if !dropped[e.UserID] {
			entitled[e.UserID] = true
		}
	}
	return entitled, dropped, nil
}

func (a *API) handleSecretAccess(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	id := store.SecretID(r.PathValue("id"))
	if !a.callerHasEnvelope(r, sess.TenantID, id, sess.UserID) {
		writeErr(w, http.StatusForbidden, "no access envelope")
		return
	}
	meta, err := a.App.Vault.GetSecretMeta(r.Context(), sess.TenantID, id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	shareCtx, err := a.loadSecretShareContext(r.Context(), sess.TenantID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	dShares, err := a.App.Vault.ListSecretDirectShares(r.Context(), sess.TenantID, id)
	if err != nil {
		writeInternal(w, err)
		return
	}
	gShares, err := a.App.Vault.ListSecretGroupShares(r.Context(), sess.TenantID, id)
	if err != nil {
		writeInternal(w, err)
		return
	}
	type namedID struct {
		ID         string `json:"id"`
		Username   string `json:"username,omitempty"`
		Name       string `json:"name,omitempty"`
		Capability string `json:"capability,omitempty"`
	}
	ownerName := shareCtx.usernameByID[meta.CreatedBy]
	sharedUsers := make([]namedID, 0, len(dShares))
	sharedUserSet := map[string]bool{}
	for _, sh := range dShares {
		sharedUserSet[string(sh.UserID)] = true
		sharedUsers = append(sharedUsers, namedID{
			ID: string(sh.UserID), Username: shareCtx.usernameByID[sh.UserID],
			Capability: store.SharedCapability(sh.Capability),
		})
	}
	sharedGroups := make([]namedID, 0, len(gShares))
	sharedGroupSet := map[string]bool{}
	for _, sh := range gShares {
		sharedGroupSet[string(sh.GroupID)] = true
		sharedGroups = append(sharedGroups, namedID{
			ID: string(sh.GroupID), Name: shareCtx.groupNameByID[sh.GroupID],
			Capability: store.SharedCapability(sh.Capability),
		})
	}
	pks, err := a.App.Vault.ListUsers(r.Context(), sess.TenantID, store.UserQuery{Limit: 10000})
	if err != nil {
		writeInternal(w, err)
		return
	}
	ownerHasKey := a.callerHasEnvelope(r, sess.TenantID, id, meta.CreatedBy)
	availUsers := []namedID{}
	for _, u := range pks {
		if (u.ID == meta.CreatedBy && ownerHasKey) || sharedUserSet[string(u.ID)] {
			continue
		}
		if u.OnboardedAt == nil || len(u.PublicKey) == 0 || u.Status == "disabled" {
			continue
		}
		availUsers = append(availUsers, namedID{ID: string(u.ID), Username: u.Username})
	}
	allGroups, err := a.App.Vault.ListGroups(r.Context(), sess.TenantID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	myGroups, _ := a.App.Vault.ListUserGroups(r.Context(), sess.TenantID, sess.UserID)
	mySet := map[store.GroupID]bool{}
	for _, g := range myGroups {
		mySet[g] = true
	}
	isAdmin := hasRole(sess.Roles, "tenant_admin") || hasRole(sess.Roles, "platform_admin")
	availGroups := []namedID{}
	for _, g := range allGroups {
		if sharedGroupSet[string(g.ID)] {
			continue
		}
		if !isAdmin && !mySet[g.ID] {
			continue
		}
		availGroups = append(availGroups, namedID{ID: string(g.ID), Name: g.Name})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"owner":            namedID{ID: string(meta.CreatedBy), Username: ownerName, Capability: store.CapAdmin},
		"owner_active":     a.userActive(r.Context(), sess.TenantID, meta.CreatedBy),
		"visibility":       string(store.NormalizeVisibility(meta.Visibility)),
		"my_capability":    a.callerEffectiveCapability(r, sess.TenantID, id, sess.UserID),
		"shared_users":     sharedUsers,
		"shared_groups":    sharedGroups,
		"available_users":  availUsers,
		"available_groups": availGroups,
	})
}

func (a *API) callerHasEnvelope(r *http.Request, tenant store.TenantID, secret store.SecretID, user store.UserID) bool {
	envs, err := a.App.Vault.ListKeyEnvelopes(r.Context(), tenant, secret)
	if err != nil {
		return false
	}
	for _, e := range envs {
		if e.UserID == user {
			return true
		}
	}
	return false
}

// callerEffectiveCapability returns the caller's max capability on the secret.
// Owners are CapAdmin. Direct + group shares contribute; an envelope alone is
// CapRead on a private secret. Everyone with access to a shared secret may edit
// it unless it was explicitly shared as read-only. Once its creator is inactive,
// everyone who may edit it may share it on and tenant admins with access manage
// it, so the secret never becomes orphaned.
func (a *API) callerEffectiveCapability(r *http.Request, tenant store.TenantID, secret store.SecretID, user store.UserID) string {
	meta, err := a.App.Vault.GetSecretMeta(r.Context(), tenant, secret)
	if err != nil {
		return ""
	}
	return a.capabilityOn(r, meta, user)
}

// capabilityOn also works for secrets in the trash.
func (a *API) capabilityOn(r *http.Request, meta *store.SecretMeta, user store.UserID) string {
	tenant, secret := meta.TenantID, meta.ID
	if meta.CreatedBy == user {
		return store.CapAdmin
	}
	best := ""
	raise := func(c string) {
		if best == "" || store.CapRank(c) > store.CapRank(best) {
			best = store.NormalizeCapability(c)
		}
	}
	if directs, err := a.App.Vault.ListSecretDirectShares(r.Context(), tenant, secret); err == nil {
		for _, sh := range directs {
			if sh.UserID == user {
				raise(store.SharedCapability(sh.Capability))
			}
		}
	}
	if groups, err := a.App.Vault.ListUserGroups(r.Context(), tenant, user); err == nil {
		shares, _ := a.App.Vault.ListSecretGroupShares(r.Context(), tenant, secret)
		inGroup := map[store.GroupID]bool{}
		for _, g := range groups {
			inGroup[g] = true
		}
		for _, sh := range shares {
			if inGroup[sh.GroupID] {
				raise(store.SharedCapability(sh.Capability))
			}
		}
	}
	if !a.callerHasEnvelope(r, tenant, secret, user) {
		return best
	}
	// An envelope without a share record allows reading only.
	raise(store.CapRead)
	if store.NormalizeVisibility(meta.Visibility) != store.VisibilityShared {
		return best
	}
	if !a.userActive(r.Context(), tenant, meta.CreatedBy) {
		if store.CapAtLeast(best, store.CapWrite) {
			raise(store.CapShare)
		}
		if u, err := a.App.Vault.GetUser(r.Context(), tenant, user); err == nil {
			var roles []string
			_ = json.Unmarshal([]byte(u.RolesJSON), &roles)
			if hasRole(roles, "tenant_admin") || hasRole(roles, "platform_admin") {
				raise(store.CapAdmin)
			}
		}
	}
	return best
}

func (a *API) requireSecretCap(r *http.Request, tenant store.TenantID, secret store.SecretID, user store.UserID, want string) bool {
	have := a.callerEffectiveCapability(r, tenant, secret, user)
	return have != "" && store.CapAtLeast(have, want)
}

func (a *API) secretSharedWithGroup(r *http.Request, tenant store.TenantID, secret store.SecretID, group store.GroupID) bool {
	shares, err := a.App.Vault.ListSecretGroupShares(r.Context(), tenant, secret)
	if err != nil {
		return false
	}
	for _, sh := range shares {
		if sh.GroupID == group {
			return true
		}
	}
	return false
}

const errLowerRights = "Rechte anderer kürzen darf nur, wer das Secret verwalten darf."

// lowersRights reports whether a share would take rights away that were
// granted before.
func lowersRights(before, after string) bool {
	return store.CapRank(store.SharedCapability(before)) > store.CapRank(store.SharedCapability(after))
}

func (a *API) handleShareSecret(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	id := store.SecretID(r.PathValue("id"))
	var body struct {
		Envelopes  []envelopeIn `json:"envelopes"`
		Capability string       `json:"capability"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// From the checks until it is stored: a new key in between would leave the
	// recipient with an envelope for the old one.
	a.secretEditMu.Lock()
	defer a.secretEditMu.Unlock()
	if !a.callerHasEnvelope(r, sess.TenantID, id, sess.UserID) {
		writeErr(w, http.StatusForbidden, "no access envelope")
		return
	}
	if !a.requireSecretCap(r, sess.TenantID, id, sess.UserID, store.CapShare) {
		writeErr(w, http.StatusForbidden, "share capability required")
		return
	}
	cap := store.RequestedCapability(body.Capability, a.bundle().Policy.ReadOnlySharesEnabled())
	have := a.callerEffectiveCapability(r, sess.TenantID, id, sess.UserID)
	if !store.CapAtLeast(have, cap) {
		writeErr(w, http.StatusForbidden, "cannot grant capability above own")
		return
	}
	blob, err := a.App.Vault.GetSecretCiphertext(r.Context(), sess.TenantID, id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "secret not found")
		return
	}
	existing, err := a.App.Vault.ListSecretDirectShares(r.Context(), sess.TenantID, id)
	if err != nil {
		writeInternal(w, err)
		return
	}
	granted := map[store.UserID]string{}
	for _, sh := range existing {
		granted[sh.UserID] = sh.Capability
	}
	var envs []store.KeyEnvelope
	var directs []store.SecretDirectShare
	for _, e := range body.Envelopes {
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
		if e.UserID != string(sess.UserID) {
			grant := cap
			if before, ok := granted[store.UserID(e.UserID)]; ok && lowersRights(before, cap) {
				if body.Capability != "" && !store.CapAtLeast(have, store.CapAdmin) {
					writeErr(w, http.StatusForbidden, errLowerRights)
					return
				}
				if body.Capability == "" { // sharing again without naming rights keeps them
					grant = before
				}
			}
			directs = append(directs, store.SecretDirectShare{
				TenantID: sess.TenantID, SecretID: id, UserID: store.UserID(e.UserID),
				Capability: grant,
			})
		}
	}
	audit := a.mutationAudit(r, sess, "secret.share", "secret", string(id))
	if err := a.App.Vault.ShareSecret(r.Context(), envs, directs, &audit); err != nil {
		if errors.Is(err, store.ErrRevokedEnvelope) {
			writeErr(w, http.StatusConflict, "cannot revive revoked envelope")
			return
		}
		writeInternal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (a *API) recipientShareable(r *http.Request, tenant store.TenantID, uid store.UserID) bool {
	return a.userActive(r.Context(), tenant, uid)
}
