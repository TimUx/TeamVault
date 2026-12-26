package server

import (
	"net/http"

	"github.com/teamvault/teamvault/internal/store"
)

// handleLeftoverAccess lists the secrets the caller manages that somebody can
// still open without a share. Up to 1.7.2 removing a share from several secrets
// at once left such keys behind. A rotation with drop_user_ids ends the access.
func (a *API) handleLeftoverAccess(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	ctx, tenant := r.Context(), sess.TenantID
	metas, err := a.App.Vault.ListSecretMetas(ctx, tenant)
	if err != nil {
		writeInternal(w, err)
		return
	}
	envs, err := a.App.Vault.ListKeyEnvelopesByTenant(ctx, tenant)
	if err != nil {
		writeInternal(w, err)
		return
	}
	directs, err := a.App.Vault.ListSecretDirectSharesByTenant(ctx, tenant)
	if err != nil {
		writeInternal(w, err)
		return
	}
	groupShares, err := a.App.Vault.ListSecretGroupSharesByTenant(ctx, tenant)
	if err != nil {
		writeInternal(w, err)
		return
	}
	names, err := a.loadSecretShareContext(ctx, tenant)
	if err != nil {
		writeInternal(w, err)
		return
	}
	type access struct {
		secret store.SecretID
		user   store.UserID
	}
	shared := map[access]bool{}
	for _, sh := range directs {
		shared[access{sh.SecretID, sh.UserID}] = true
	}
	members := map[store.GroupID][]store.UserID{}
	for _, sh := range groupShares {
		if _, ok := members[sh.GroupID]; !ok {
			if members[sh.GroupID], err = a.App.Vault.ListGroupMembers(ctx, tenant, sh.GroupID); err != nil {
				writeInternal(w, err)
				return
			}
		}
		for _, uid := range members[sh.GroupID] {
			shared[access{sh.SecretID, uid}] = true
		}
	}
	holders := map[store.SecretID]map[store.UserID]bool{}
	for _, e := range envs {
		if holders[e.SecretID] == nil {
			holders[e.SecretID] = map[store.UserID]bool{}
		}
		holders[e.SecretID][e.UserID] = true
	}
	type person struct {
		ID       string `json:"id"`
		Username string `json:"username"`
	}
	type item struct {
		SecretID string   `json:"secret_id"`
		Users    []person `json:"users"`
	}
	items := []item{}
	for i := range metas {
		m := &metas[i]
		if !holders[m.ID][sess.UserID] {
			continue
		}
		var left []person
		for uid := range holders[m.ID] {
			if uid != m.CreatedBy && uid != sess.UserID && !shared[access{m.ID, uid}] {
				left = append(left, person{ID: string(uid), Username: names.usernameByID[uid]})
			}
		}
		if len(left) > 0 && a.capabilityOn(r, m, sess.UserID) == store.CapAdmin {
			items = append(items, item{SecretID: string(m.ID), Users: left})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}
