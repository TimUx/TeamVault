package server

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/teamvault/teamvault/internal/auth/ldapauth"
	"github.com/teamvault/teamvault/internal/auth/password"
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

func (a *API) registerPhase5(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/admin/users", a.requireAuth(a.requireAdmin(a.handleListUsers)))
	mux.HandleFunc("POST /api/admin/users", a.requireAuth(a.requireAdmin(a.handleCreateUser)))
	mux.HandleFunc("PUT /api/admin/users/{id}", a.requireAuth(a.requireAdmin(a.handleUpdateUser)))
	mux.HandleFunc("POST /api/admin/users/{id}/disable", a.requireAuth(a.requireAdmin(a.handleDisableUser)))
	mux.HandleFunc("POST /api/admin/users/{id}/enable", a.requireAuth(a.requireAdmin(a.handleEnableUser)))
	mux.HandleFunc("GET /api/admin/users/{id}/accessible-secrets", a.requireAuth(a.requireAdmin(a.handleUserAccessibleSecrets)))
	mux.HandleFunc("GET /api/admin/groups", a.requireAuth(a.requireAdmin(a.handleListGroups)))
	mux.HandleFunc("POST /api/admin/groups", a.requireAuth(a.requireAdmin(a.handleCreateGroup)))
	mux.HandleFunc("PUT /api/admin/groups/{id}", a.requireAuth(a.requireAdmin(a.handleUpdateGroup)))
	mux.HandleFunc("DELETE /api/admin/groups/{id}", a.requireAuth(a.requireAdmin(a.handleDeleteGroup)))
	mux.HandleFunc("POST /api/admin/groups/{id}/members", a.requireAuth(a.requireAdmin(a.handleAddMember)))
	mux.HandleFunc("DELETE /api/admin/groups/{id}/members/{userId}", a.requireAuth(a.requireAdmin(a.handleRemoveMember)))
	mux.HandleFunc("GET /api/users/public-keys", a.requireAuth(a.handleListPublicKeys))
	mux.HandleFunc("GET /api/groups", a.requireAuth(a.requireOnboarded(a.handleMyGroups)))

	mux.HandleFunc("GET /api/secrets", a.requireAuth(a.requireOnboarded(a.handleListSecrets)))
	mux.HandleFunc("POST /api/secrets", a.requireAuth(a.requireOnboarded(a.handleCreateSecret)))
	mux.HandleFunc("GET /api/secrets/{id}", a.requireAuth(a.requireOnboarded(a.handleGetSecret)))
	mux.HandleFunc("GET /api/secrets/{id}/access", a.requireAuth(a.requireOnboarded(a.handleSecretAccess)))
	mux.HandleFunc("PUT /api/secrets/{id}", a.requireAuth(a.requireOnboarded(a.handleUpdateSecret)))
	mux.HandleFunc("POST /api/secrets/{id}/share", a.requireAuth(a.requireOnboarded(a.handleShareSecret)))
	mux.HandleFunc("POST /api/secrets/{id}/rotate", a.requireAuth(a.requireOnboarded(a.handleRotateSecret)))
	mux.HandleFunc("DELETE /api/secrets/{id}", a.requireAuth(a.requireOnboarded(a.handleDeleteSecret)))
	mux.HandleFunc("GET /api/secrets/{id}/versions", a.requireAuth(a.requireOnboarded(a.handleListVersions)))
	mux.HandleFunc("GET /api/trash", a.requireAuth(a.requireOnboarded(a.handleListTrash)))
	mux.HandleFunc("POST /api/trash/{id}/restore", a.requireAuth(a.requireOnboarded(a.handleRestoreSecret)))
	mux.HandleFunc("DELETE /api/trash/{id}", a.requireAuth(a.requireOnboarded(a.handlePurgeSecret)))
}

func (a *API) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, _ := a.sessionFrom(r)
		if !hasRole(sess.Roles, "tenant_admin") && !hasRole(sess.Roles, "platform_admin") {
			writeErr(w, http.StatusForbidden, "admin required")
			return
		}
		next(w, r)
	}
}

func (a *API) requireAdminOrAuditor(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, _ := a.sessionFrom(r)
		if hasRole(sess.Roles, "tenant_admin") || hasRole(sess.Roles, "platform_admin") || hasRole(sess.Roles, "auditor") {
			next(w, r)
			return
		}
		writeErr(w, http.StatusForbidden, "admin or auditor required")
	}
}

func (a *API) requireOnboarded(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, _ := a.sessionFrom(r)
		u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
		if err != nil || u.OnboardedAt == nil {
			writeErr(w, http.StatusForbidden, "vault onboarding required")
			return
		}
		next(w, r)
	}
}

func (a *API) handleListUsers(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	users, err := a.App.Vault.ListUsers(r.Context(), sess.TenantID, store.UserQuery{Limit: 10000})
	if err != nil {
		writeInternal(w, err)
		return
	}
	type row struct {
		ID          string `json:"id"`
		Username    string `json:"username"`
		DisplayName string `json:"display_name"`
		Email       string `json:"email"`
		AuthBackend string `json:"auth_backend"`
		Status      string `json:"status"`
		Onboarded   bool   `json:"onboarded"`
		Roles       string `json:"roles"`
		TOTPEnabled bool   `json:"totp_enabled"`
		SSOLinked   bool   `json:"sso_linked"`
		HasPasskey  bool   `json:"has_passkey"`
	}
	out := make([]row, 0, len(users))
	for _, u := range users {
		out = append(out, row{
			ID: string(u.ID), Username: u.Username, DisplayName: u.DisplayName, Email: u.Email,
			AuthBackend: u.AuthBackend, Status: u.Status, Onboarded: u.OnboardedAt != nil, Roles: u.RolesJSON, TOTPEnabled: u.TotpEnabled,
			SSOLinked: u.SSOSubject != "", HasPasskey: a.hasPasskey(r.Context(), &u),
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var body struct {
		Username    string `json:"username"`
		DisplayName string `json:"display_name"`
		Email       string `json:"email"`
		Password    string `json:"password"`
		AuthBackend string `json:"auth_backend"` // local default
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(body.Username) == "" {
		writeErr(w, http.StatusBadRequest, "username required")
		return
	}
	if u, err := a.App.Vault.GetUserByUsername(r.Context(), sess.TenantID, strings.TrimSpace(body.Username)); err == nil {
		msg := "Diesen Benutzernamen gibt es schon."
		if u.Status == "disabled" {
			msg += " Das Konto ist gesperrt und lässt sich in der Benutzerliste wieder aktivieren."
		}
		writeErr(w, http.StatusConflict, msg)
		return
	}
	backend := body.AuthBackend
	if backend == "" {
		backend = "local"
	}
	if backend != "local" && backend != "ldap" {
		writeErr(w, http.StatusBadRequest, "auth_backend must be local or ldap")
		return
	}
	var hash string
	if backend == "local" {
		if err := a.checkNewPassword(body.Password, body.Username, body.DisplayName, body.Email); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		var err error
		hash, err = password.Hash(body.Password, password.Default)
		if err != nil {
			writeInternal(w, err)
			return
		}
	}
	// API keys may still do this, for scripts that set up new people. The account
	// is a mere member, and more roles need a confirmation.
	if !isAPIKeySession(sess) && !a.confirmRequest(w, r, sess, "Ein Benutzer wird angelegt.") {
		return
	}
	username := strings.TrimSpace(body.Username)
	display := strings.TrimSpace(body.DisplayName)
	email := strings.TrimSpace(body.Email)
	u := store.UserRecord{
		ID: store.UserID(newID("usr")), TenantID: sess.TenantID,
		Username: username, DisplayName: display, Email: email,
		AuthBackend: backend, LocalPasswordHash: hash, MustChangePassword: backend == "local", Status: "pending_onboarding", RolesJSON: `["member"]`,
	}
	if backend == "ldap" {
		cfg, err := a.ldapConfigReady(sess.TenantID)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		du, err := ldapauth.LookupUser(cfg, username)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "Benutzer nicht im LDAP-Verzeichnis gefunden: "+err.Error())
			return
		}
		if display != "" {
			du.DisplayName = display
		}
		if email != "" {
			du.Email = email
		}
		created, err := a.createLDAPUser(r.Context(), sess.TenantID, username, du)
		if errors.Is(err, errLDAPIdentityTaken) {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		if err != nil {
			writeInternal(w, err)
			return
		}
		u = *created
	} else if err := a.App.Vault.UpsertUser(r.Context(), u); err != nil {
		writeInternal(w, err)
		return
	}
	if !a.appendAuditStrict(w, r, a.userAudit(r, sess, "admin.user.create", u, map[string]any{"auth_backend": backend})) {
		return
	}
	a.maybeMailInvite(u, sess.TenantID)
	writeJSON(w, http.StatusOK, map[string]string{"id": string(u.ID)})
}

// handleEnableUser lifts the lock of an account. The user signs in again with
// the same login and master password.
func (a *API) handleEnableUser(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var body struct{ reauthProof }
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	id := store.UserID(r.PathValue("id"))
	target, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "user not found")
		return
	}
	if !actorMayModifyUser(sess.Roles, *target) {
		writeErr(w, http.StatusForbidden, "cannot modify platform_admin")
		return
	}
	if target.Status != "disabled" {
		writeErr(w, http.StatusConflict, "Der Benutzer ist nicht deaktiviert.")
		return
	}
	if !a.confirmAdmin(w, r, sess, body.reauthProof, "Ein gesperrter Benutzer wird wieder aktiviert.") {
		return
	}
	errForbidden := errors.New("cannot modify platform_admin")
	u, err := a.changeUser(r.Context(), sess.TenantID, id, func(u *store.UserRecord) error {
		if !actorMayModifyUser(sess.Roles, *u) {
			return errForbidden
		}
		u.Status = "active"
		if u.OnboardedAt == nil {
			u.Status = "pending_onboarding"
		}
		return nil
	})
	if errors.Is(err, errForbidden) {
		writeErr(w, http.StatusForbidden, err.Error())
		return
	}
	if !a.storeOK(w, err) {
		return
	}
	if !a.appendAuditStrict(w, r, a.userAudit(r, sess, "admin.user.enable", *u, nil)) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": u.Status})
}

func (a *API) handleDisableUser(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	id := store.UserID(r.PathValue("id"))
	if id == sess.UserID {
		writeErr(w, http.StatusConflict, "cannot disable your own account")
		return
	}
	if target, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, id); err != nil {
		writeErr(w, http.StatusNotFound, "user not found")
		return
	} else if !actorMayModifyUser(sess.Roles, *target) {
		writeErr(w, http.StatusForbidden, "cannot modify platform_admin")
		return
	}
	// API keys may still do this, for scripts that lock people who leave.
	if !isAPIKeySession(sess) && !a.confirmRequest(w, r, sess, "Ein Benutzer wird gesperrt.") {
		return
	}
	errForbidden := errors.New("cannot modify platform_admin")
	a.tenantStatusMu.Lock()
	u, err := a.changeUser(r.Context(), sess.TenantID, id, func(u *store.UserRecord) error {
		if !actorMayModifyUser(sess.Roles, *u) {
			return errForbidden
		}
		if err := a.keepsPlatformAdmin(r.Context(), *u); err != nil {
			return err
		}
		u.Status = "disabled"
		return nil
	})
	a.tenantStatusMu.Unlock()
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "user not found")
		return
	}
	if errors.Is(err, errForbidden) {
		writeErr(w, http.StatusForbidden, err.Error())
		return
	}
	if errors.Is(err, errLastPlatformAdmin) {
		a.writeLockout(w, err)
		return
	}
	if !a.storeOK(w, err) {
		return
	}
	a.Sessions.DeleteByUser(u.ID)
	if !a.appendAuditStrict(w, r, a.userAudit(r, sess, "admin.user.disable", *u, nil)) {
		return
	}
	a.maybeMailDisabled(*u, sess.TenantID)
	writeJSON(w, http.StatusOK, map[string]string{"status": "disabled"})
}

func (a *API) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	id := store.UserID(r.PathValue("id"))
	u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "user not found")
		return
	}
	var body struct {
		DisplayName string   `json:"display_name"`
		Email       string   `json:"email"`
		Password    string   `json:"password"`
		Roles       []string `json:"roles"`
		LDAPServer  string   `json:"ldap_server"`
		reauthProof
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !actorMayModifyUser(sess.Roles, *u) {
		writeErr(w, http.StatusForbidden, "cannot modify platform_admin")
		return
	}
	before := *u
	oldRoles := rolesFromJSON(u.RolesJSON)
	u.DisplayName = strings.TrimSpace(body.DisplayName)
	u.Email = strings.TrimSpace(body.Email)
	if body.Password != "" {
		if u.AuthBackend != "local" && u.AuthBackend != "oidc" {
			writeErr(w, http.StatusBadRequest, "only local users can reset password here")
			return
		}
		if err := a.checkNewPassword(body.Password, u.Username, u.DisplayName, u.Email); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		hash, err := password.Hash(body.Password, password.Default)
		if err != nil {
			writeInternal(w, err)
			return
		}
		u.AuthBackend = "local" // see handleResetPassword
		u.LocalPasswordHash = hash
		u.MustChangePassword = u.ID != sess.UserID
		markAccessReset(sess, u)
	}
	if body.Roles != nil {
		if len(body.Roles) == 0 {
			writeErr(w, http.StatusBadRequest, "roles required")
			return
		}
		for _, role := range body.Roles {
			switch role {
			case "member", "tenant_admin", "platform_admin", "auditor":
			default:
				writeErr(w, http.StatusBadRequest, "invalid role")
				return
			}
			if role == "platform_admin" && !hasRole(sess.Roles, "platform_admin") {
				writeErr(w, http.StatusForbidden, "cannot grant platform_admin")
				return
			}
		}
		raw, _ := json.Marshal(body.Roles)
		u.RolesJSON = string(raw)
		noteAppointment(sess, before, u)
	}
	if !a.ldapServerConfirmed(w, before, u, body.LDAPServer) {
		return
	}
	// Warnings about a reset go to the address, and others recognise a person by
	// the name, so neither changes without a proof.
	reason := ""
	switch {
	case body.Password != "" || body.Roles != nil && !sameRoles(oldRoles, body.Roles):
		reason = "Login-Passwort oder Rollen eines Benutzers werden geändert."
	case u.Email != before.Email || u.DisplayName != before.DisplayName:
		reason = "Name oder Mailadresse eines Benutzers werden geändert."
	}
	if reason != "" && !a.confirmAdmin(w, r, sess, body.reauthProof, reason) {
		return
	}
	if !a.saveUserRoles(w, r, before, u, body.LDAPServer) {
		return
	}
	if body.Password != "" {
		a.loginGuard.clear(u)
	}
	if body.Password != "" || body.Roles != nil {
		a.Sessions.DeleteByUser(u.ID)
		if sess.UserID == u.ID {
			var roles []string
			_ = json.Unmarshal([]byte(u.RolesJSON), &roles)
			fresh := a.Sessions.Create(sess.UserID, sess.TenantID, sess.Username, roles)
			a.setSessionCookie(w, r, fresh)
		}
	}
	var changed map[string]any
	if u.Email != before.Email {
		changed = map[string]any{"old_email": before.Email, "email": u.Email}
	}
	events := []store.AuditEvent{a.userAudit(r, sess, "admin.user.update", *u, changed)}
	if body.Password != "" {
		events = append(events, a.userAudit(r, sess, "admin.user.password_reset", *u, nil))
	}
	if body.Roles != nil && !slices.Equal(oldRoles, body.Roles) {
		events = append(events, a.userAudit(r, sess, "admin.user.roles", *u, map[string]any{"old_roles": oldRoles, "roles": body.Roles}))
	}
	for _, e := range events {
		if !a.appendAuditStrict(w, r, e) {
			return
		}
	}
	if body.Password != "" {
		a.mailAccessReset(sess, before, "das Login-Passwort")
	}
	if u.Email != before.Email {
		a.mailAddressChanged(sess, before)
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// handleUserAccessibleSecrets lists secret IDs where the user still has a key envelope (meta only).
// After disable, admins must rotate those secrets client-side (Zero-Knowledge â€” no auto-rotate).
func (a *API) handleUserAccessibleSecrets(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	uid := store.UserID(r.PathValue("id"))
	if _, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, uid); err != nil {
		writeErr(w, http.StatusNotFound, "user not found")
		return
	}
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
	bySecret := make(map[store.SecretID][]store.KeyEnvelope)
	for i := range allEnvs {
		e := allEnvs[i]
		bySecret[e.SecretID] = append(bySecret[e.SecretID], e)
	}
	versions, err := a.App.Vault.ListSecretKeyVersions(r.Context(), sess.TenantID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	type row struct {
		ID         string `json:"id"`
		KeyVersion uint32 `json:"key_version"`
	}
	out := make([]row, 0)
	for _, m := range metas {
		for _, e := range bySecret[m.ID] {
			if e.UserID == uid {
				kv := versions[m.ID]
				if kv == 0 {
					kv = e.KeyVersion
				}
				out = append(out, row{ID: string(m.ID), KeyVersion: kv})
				break
			}
		}
	}
	writeJSON(w, http.StatusOK, out)
}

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
	// Before the change: once it is saved, the rotation IDs must reach the client.
	live, err := a.liveSecrets(r.Context(), sess.TenantID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	audit := a.groupAudit(r, sess, "admin.group.delete", gid, nil)
	a.secretEditMu.Lock() // edits save the visibility together with the title
	defer a.secretEditMu.Unlock()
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

// checkUser refuses a user ID that does not exist in the tenant.
func (a *API) checkUser(w http.ResponseWriter, r *http.Request, tenant store.TenantID, id string) bool {
	_, err := a.App.Vault.GetUser(r.Context(), tenant, store.UserID(id))
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusBadRequest, "unknown user")
		return false
	}
	if err != nil {
		writeInternal(w, err)
		return false
	}
	return true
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

func (a *API) handleListPublicKeys(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	users, err := a.App.Vault.ListUsers(r.Context(), sess.TenantID, store.UserQuery{Limit: 10000})
	if err != nil {
		writeInternal(w, err)
		return
	}
	type pk struct {
		UserID       string `json:"user_id"`
		Username     string `json:"username"`
		PublicKey    string `json:"public_key_b64"`
		Fingerprint  string `json:"fingerprint"`
		KeyChangedAt string `json:"key_changed_at,omitempty"`
		Onboarded    bool   `json:"onboarded"`
	}
	var out []pk
	for _, u := range users {
		if u.OnboardedAt == nil || len(u.PublicKey) == 0 || u.Status == "disabled" {
			continue
		}
		changed := ""
		if at := keyChangedAt(u); at != nil {
			changed = at.UTC().Format(time.RFC3339)
		}
		out = append(out, pk{
			UserID: string(u.ID), Username: u.Username,
			PublicKey:   base64.StdEncoding.EncodeToString(u.PublicKey),
			Fingerprint: publicKeyFingerprint(u.PublicKey), KeyChangedAt: changed, Onboarded: true,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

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
	// Check every recipient before anything is stored.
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

// userActive reports whether the user exists, is enabled and can receive keys.
func (a *API) userActive(ctx context.Context, tenant store.TenantID, id store.UserID) bool {
	u, err := a.App.Vault.GetUser(ctx, tenant, id)
	return err == nil && u.Status != "disabled" && u.OnboardedAt != nil && len(u.PublicKey) > 0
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
	if !checkEntryFormat(w, oldBlob, titleCT, ct) {
		return
	}
	meta.TitleCiphertext, meta.TitleNonce = titleCT, titleN
	keep := a.bundle().Policy.SecretVersionsKeptValue()
	if req.SkipHistory {
		keep = store.NoArchive
	}
	audit := a.mutationAudit(r, sess, "secret.update", "secret", string(id))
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
	if !checkEntryFormat(w, oldBlob, titleCT, ct) {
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
