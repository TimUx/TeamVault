package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/teamvault/teamvault/internal/auth/ldapauth"
	"github.com/teamvault/teamvault/internal/auth/password"
	"github.com/teamvault/teamvault/internal/store"
)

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

// userActive reports whether the user exists, is enabled and can receive keys.
func (a *API) userActive(ctx context.Context, tenant store.TenantID, id store.UserID) bool {
	u, err := a.App.Vault.GetUser(ctx, tenant, id)
	return err == nil && u.Status != "disabled" && u.OnboardedAt != nil && len(u.PublicKey) > 0
}
