package server

import (
	"context"
	"net/http"
	"os"
	"slices"

	"github.com/teamvault/teamvault/internal/auth/session"
	"github.com/teamvault/teamvault/internal/instcfg"
	"github.com/teamvault/teamvault/internal/store"
)

// Steps a signed-in person has to finish, in this order. Until then the session
// reaches only the endpoints of that step.
const (
	stepPassword = "password_change"
	stepTOTP     = "totp_setup"
	stepPasskey  = "passkey_setup"
)

var accountStepErrors = map[string]string{
	stepPassword: "Bitte zuerst im Browser ein eigenes Login-Passwort festlegen.",
	stepTOTP:     "2FA ist jetzt Pflicht. Bitte zuerst im Browser 2FA einrichten.",
	stepPasskey:  "Bitte zuerst im Browser einen Passkey einrichten.",
}

func allowedDuringStep(step, path string) bool {
	switch path {
	case "/api/me", "/api/policy/client":
		return true
	case "/api/me/password":
		return step == stepPassword
	case "/api/totp/setup", "/api/totp/enable":
		return step == stepTOTP
	case "/api/webauthn/register/begin", "/api/webauthn/register/finish":
		return step == stepPasskey
	}
	return false
}

func (a *API) pendingAccountStep(ctx context.Context, sess session.Session, u *store.UserRecord) string {
	switch {
	// API keys wait as well, or a password reset by an admin would not stop them.
	case u.MustChangePassword && (sess.NeedsPasswordChange || isAPIKeySession(sess)):
		return stepPassword
	case a.needsTOTPSetup(ctx, sess, u):
		return stepTOTP
	case a.needsPasskeySetup(ctx, sess, u):
		return stepPasskey
	}
	return ""
}

func (a *API) addPendingSteps(ctx context.Context, out map[string]any, sess session.Session, u *store.UserRecord) {
	out["needs_password_change"] = sess.NeedsPasswordChange && u.MustChangePassword
	out["needs_totp_setup"] = a.needsTOTPSetup(ctx, sess, u)
	out["needs_passkey_setup"] = a.needsPasskeySetup(ctx, sess, u)
}

// needsTOTPSetup asks the current policy, not the one at login, so that a new
// 2FA requirement also reaches sessions that are remembered for months. API
// keys have no second factor.
func (a *API) needsTOTPSetup(ctx context.Context, sess session.Session, u *store.UserRecord) bool {
	if isAPIKeySession(sess) || u.TotpEnabled {
		return false
	}
	tenant, err := a.App.Vault.GetTenant(ctx, u.TenantID)
	return err != nil || a.effectiveTOTPRequired(ctx, tenant) // unknown policy: stay closed
}

func (a *API) needsPasskeySetup(ctx context.Context, sess session.Session, u *store.UserRecord) bool {
	return sess.NeedsPasskeySetup && a.passkeyRequired(u) && !a.hasPasskey(ctx, u)
}

func (a *API) hasPasskey(ctx context.Context, u *store.UserRecord) bool {
	creds, err := a.App.Vault.ListWebAuthnCredentials(ctx, u.TenantID, u.ID)
	return err == nil && len(creds) > 0
}

// passkeyRequired tells whether u may no longer sign in with a password alone.
// The environment variable is the way back in for the last admin without a
// working passkey; it needs access to the server.
func (a *API) passkeyRequired(u *store.UserRecord) bool {
	if os.Getenv("TEAMVAULT_IGNORE_PASSKEY_POLICY") == "1" {
		return false
	}
	return passkeyPolicyCovers(a.bundle().Policy, rolesFromJSON(u.RolesJSON))
}

func passkeyPolicyCovers(p instcfg.Policy, roles []string) bool {
	switch p.PasskeyRequiredValue() {
	case instcfg.PasskeyAll:
		return true
	case instcfg.PasskeyAdmins:
		return slices.Contains(roles, "platform_admin") || slices.Contains(roles, "tenant_admin")
	}
	return false
}

// refusePasswordLogin turns away a correct password if the account has to use
// its passkey. Without one, the session is limited to registering it.
func (a *API) refusePasswordLogin(w http.ResponseWriter, r *http.Request, u *store.UserRecord) bool {
	if !a.passkeyRequired(u) || !a.hasPasskey(r.Context(), u) {
		return false
	}
	a.auditLoginFailed(r, u.TenantID, u, "passkey_required")
	writeJSON(w, http.StatusForbidden, map[string]string{
		"error": "Für dieses Konto ist die Anmeldung mit Passkey vorgeschrieben. Bitte im Browser anmelden und „Passkey“ wählen.",
		"code":  "passkey_required",
	})
	return true
}

// checkPasskeyPolicy keeps admins from locking themselves out.
func (a *API) checkPasskeyPolicy(w http.ResponseWriter, r *http.Request, sess session.Session, p instcfg.Policy) bool {
	switch p.PasskeyRequiredValue() {
	case "", instcfg.PasskeyAdmins, instcfg.PasskeyAll:
	default:
		writeErr(w, http.StatusBadRequest, `passkey_required must be empty, "admins" or "all"`)
		return false
	}
	if p.PasskeyRequired == nil || p.PasskeyRequiredValue() == a.bundle().Policy.PasskeyRequiredValue() || !passkeyPolicyCovers(p, sess.Roles) {
		return true
	}
	u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	if err != nil || !a.hasPasskey(r.Context(), u) {
		writeErr(w, http.StatusBadRequest, "Bitte zuerst für das eigene Konto einen Passkey einrichten (Konto → Passwörter & 2FA → Passkeys), sonst sperren Sie sich aus.")
		return false
	}
	return true
}

// handleResetPasskeys is for users who lost the device with their passkey.
func (a *API) handleResetPasskeys(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var body reauthProof
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, store.UserID(r.PathValue("id")))
	if err != nil {
		writeErr(w, http.StatusNotFound, "user not found")
		return
	}
	if u.ID == sess.UserID {
		writeErr(w, http.StatusBadRequest, "Eigene Passkeys bitte unter Konto verwalten.")
		return
	}
	if !actorMayModifyUser(sess.Roles, *u) {
		writeErr(w, http.StatusForbidden, "cannot modify platform_admin")
		return
	}
	actor, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "user missing")
		return
	}
	if !a.confirmIdentity(w, r, actor, body.Code, body.Password, "Passkeys zurücksetzen.") {
		return
	}
	creds, err := a.App.Vault.ListWebAuthnCredentials(r.Context(), u.TenantID, u.ID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	if len(creds) > 0 {
		if _, err := a.changeUser(r.Context(), u.TenantID, u.ID, func(u *store.UserRecord) error {
			markAccessReset(sess, u)
			return nil
		}); err != nil {
			writeInternal(w, err)
			return
		}
	}
	for _, c := range creds {
		if err := a.App.Vault.DeleteWebAuthnCredential(r.Context(), u.TenantID, c.ID); err != nil {
			writeInternal(w, err)
			return
		}
	}
	a.Sessions.DeleteByUser(u.ID)
	if !a.appendAuditStrict(w, r, a.userAudit(r, sess, "admin.user.passkeys_reset", *u, map[string]any{"count": len(creds)})) {
		return
	}
	if len(creds) > 0 {
		a.mailAccessReset(sess, *u, "die Passkeys")
	}
	writeJSON(w, http.StatusOK, map[string]int{"removed": len(creds)})
}
