package server

import (
	"net/http"
	"slices"
	"strings"

	"github.com/teamvault/teamvault/internal/store"
)

func (a *API) handleListGroups(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	groups, err := a.App.Vault.ListGroups(r.Context(), sess.TenantID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	type memberRow struct {
		UserID   string `json:"user_id"`
		Username string `json:"username"`
	}
	type g struct {
		ID          string      `json:"id"`
		Name        string      `json:"name"`
		Description string      `json:"description"`
		Members     []memberRow `json:"members"`
	}
	out := make([]g, 0, len(groups))
	for _, gr := range groups {
		mem, _ := a.App.Vault.ListGroupMembers(r.Context(), sess.TenantID, gr.ID)
		ms := make([]memberRow, 0, len(mem))
		for _, uid := range mem {
			row := memberRow{UserID: string(uid), Username: string(uid)}
			if u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, uid); err == nil {
				row.Username = u.Username
			}
			ms = append(ms, row)
		}
		out = append(out, g{ID: string(gr.ID), Name: gr.Name, Description: gr.Description, Members: ms})
	}
	writeJSON(w, http.StatusOK, out)
}

// handleMyGroups returns groups available for share UI (all groups for admins, membership for others).
func (a *API) handleMyGroups(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	all, err := a.App.Vault.ListGroups(r.Context(), sess.TenantID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	type g struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if hasRole(sess.Roles, "tenant_admin") || hasRole(sess.Roles, "platform_admin") {
		out := make([]g, 0, len(all))
		for _, gr := range all {
			out = append(out, g{ID: string(gr.ID), Name: gr.Name})
		}
		writeJSON(w, http.StatusOK, out)
		return
	}
	ids, err := a.App.Vault.ListUserGroups(r.Context(), sess.TenantID, sess.UserID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	want := map[store.GroupID]bool{}
	for _, id := range ids {
		want[id] = true
	}
	out := make([]g, 0, len(ids))
	for _, gr := range all {
		if want[gr.ID] {
			out = append(out, g{ID: string(gr.ID), Name: gr.Name})
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) handleCreateGroup(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var body struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if err := readJSON(r, &body); err != nil || strings.TrimSpace(body.Name) == "" {
		writeErr(w, http.StatusBadRequest, "name required")
		return
	}
	g := store.Group{ID: store.GroupID(newID("grp")), TenantID: sess.TenantID, Name: body.Name, Description: body.Description}
	if err := a.App.Vault.PutGroup(r.Context(), g); err != nil {
		writeInternal(w, err)
		return
	}
	if !a.appendAuditStrict(w, r, a.groupAudit(r, sess, "admin.group.create", g.ID, map[string]any{"group_name": g.Name})) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": string(g.ID)})
}

func (a *API) handleUpdateGroup(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	gid := store.GroupID(r.PathValue("id"))
	groups, err := a.App.Vault.ListGroups(r.Context(), sess.TenantID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	var g *store.Group
	for i := range groups {
		if groups[i].ID == gid {
			g = &groups[i]
			break
		}
	}
	if g == nil {
		writeErr(w, http.StatusNotFound, "group not found")
		return
	}
	var body struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(body.Name) == "" {
		writeErr(w, http.StatusBadRequest, "name required")
		return
	}
	g.Name = strings.TrimSpace(body.Name)
	g.Description = strings.TrimSpace(body.Description)
	if err := a.App.Vault.PutGroup(r.Context(), *g); err != nil {
		writeInternal(w, err)
		return
	}
	if !a.appendAuditStrict(w, r, a.groupAudit(r, sess, "admin.group.update", g.ID, map[string]any{"group_name": g.Name})) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": string(g.ID)})
}

func (a *API) handleDeleteGroup(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	gid := store.GroupID(r.PathValue("id"))
	// No new key for the members may be stored in between. Edits also save the
	// visibility together with the title.
	a.secretEditMu.Lock()
	defer a.secretEditMu.Unlock()
	// Before the change: once it is saved, the rotation IDs must reach the client.
	live, err := a.liveSecrets(r.Context(), sess.TenantID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	audit := a.groupAudit(r, sess, "admin.group.delete", gid, nil)
	rotateIDs, err := a.App.Vault.DeleteGroup(r.Context(), sess.TenantID, gid, &audit)
	if err != nil {
		writeInternal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "deleted", "rotate_secret_ids": liveIDs(rotateIDs, live)})
}

func (a *API) handleAddMember(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var body struct {
		UserID string `json:"user_id"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !a.checkGroups(w, r, sess.TenantID, http.StatusNotFound, r.PathValue("id")) {
		return
	}
	if !a.checkUser(w, r, sess.TenantID, body.UserID) {
		return
	}
	err := a.App.Vault.AddGroupMember(r.Context(), store.GroupMember{
		TenantID: sess.TenantID, GroupID: store.GroupID(r.PathValue("id")), UserID: store.UserID(body.UserID),
	})
	if err != nil {
		writeInternal(w, err)
		return
	}
	if !a.appendAuditStrict(w, r, a.groupAudit(r, sess, "admin.group.member_add", store.GroupID(r.PathValue("id")), map[string]any{"user_id": body.UserID})) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// checkGroups answers with status if one of the groups does not exist in the tenant.
func (a *API) checkGroups(w http.ResponseWriter, r *http.Request, tenant store.TenantID, status int, ids ...string) bool {
	if len(ids) == 0 {
		return true
	}
	groups, err := a.App.Vault.ListGroups(r.Context(), tenant)
	if err != nil {
		writeInternal(w, err)
		return false
	}
	for _, id := range ids {
		if !slices.ContainsFunc(groups, func(g store.Group) bool { return string(g.ID) == id }) {
			writeErr(w, status, "group not found")
			return false
		}
	}
	return true
}

func (a *API) handleRemoveMember(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	gid := store.GroupID(r.PathValue("id"))
	uid := store.UserID(r.PathValue("userId"))
	// No new key for the members may be stored in between.
	a.secretEditMu.Lock()
	defer a.secretEditMu.Unlock()
	// Before the change: once it is saved, the rotation IDs must reach the client.
	live, err := a.liveSecrets(r.Context(), sess.TenantID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	audit := a.mutationAudit(r, sess, "group.member_remove", "group", string(gid))
	rotateIDs, err := a.App.Vault.RemoveGroupMemberWithRevoke(r.Context(), sess.TenantID, gid, uid, &audit)
	if err != nil {
		writeInternal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "rotate_secret_ids": liveIDs(rotateIDs, live)})
}

// liveIDs drops secrets in the trash: access is revoked, nothing to rotate now.
func liveIDs(ids []store.SecretID, live map[store.SecretID]bool) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if live[id] {
			out = append(out, string(id))
		}
	}
	return out
}
