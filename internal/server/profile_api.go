package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/teamvault/teamvault/internal/auth/password"
	"github.com/teamvault/teamvault/internal/store"
)

func (a *API) handleMe(w http.ResponseWriter, r *http.Request) {
	sess, ok := a.sessionFrom(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "not authenticated")
		return
	}
	u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "user missing")
		return
	}
	ten, _ := a.App.Vault.GetTenant(r.Context(), sess.TenantID)
	tenantName, tenantSlug := "", ""
	if ten != nil {
		tenantName, tenantSlug = ten.Name, ten.Slug
	}
	out := map[string]any{
		"user_id": sess.UserID, "tenant_id": sess.TenantID, "tenant_name": tenantName, "tenant_slug": tenantSlug,
		"username": sess.Username, "display_name": u.DisplayName, "email": u.Email, "roles": sess.Roles,
		"needs_vault_onboard": u.OnboardedAt == nil, "totp_enabled": u.TotpEnabled,
		"auth_backend": u.AuthBackend,
		"entry_format": 2, // clients choose the ID of new secrets
		"sso_linked":   u.SSOSubject != "",
		"sso_label":    ssoLabel(a.bundle().OIDCForTenant(string(sess.TenantID))),
		"preferences":  userPreferences(u),
		"passkey_count": func() int {
			creds, _ := a.App.Vault.ListWebAuthnCredentials(r.Context(), sess.TenantID, sess.UserID)
			return len(creds)
		}(),
		"kit_pending": kitPending(ten, u),
		"recovery_mode": func() string {
			if ten != nil {
				return ten.RecoveryMode
			}

			return ""
		}(),
	}
	a.addPendingSteps(r.Context(), out, sess, u)
	if sess.FailedLogins > 0 {
		out["failed_logins"] = map[string]any{"count": sess.FailedLogins, "last_at": sess.LastFailedAt}
	}
	if u.AccessResetAt != nil && time.Since(*u.AccessResetAt) < 30*24*time.Hour {
		out["access_reset_at"] = u.AccessResetAt.UTC()
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) handleUpdateProfile(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var body struct {
		DisplayName string `json:"display_name"`
		Email       string `json:"email"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "user not found")
		return
	}
	before := *u
	u.DisplayName = strings.TrimSpace(body.DisplayName)
	u.Email = strings.TrimSpace(body.Email)
	if !a.saveUser(w, r, before, u) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func validThemePref(v string) string {
	if v == "light" || v == "dark" {
		return v
	}
	return "system"
}

func validAccentPref(v string) string {
	switch v {
	case "blue", "indigo", "teal", "graphite", "rose", "amber", "emerald":
		return v
	default:
		return "blue"
	}
}

func userPreferences(u *store.UserRecord) map[string]string {
	out := map[string]string{"theme": "system", "accent": "blue"}
	if u == nil || strings.TrimSpace(u.PreferencesJSON) == "" {
		return out
	}
	var raw map[string]string
	if json.Unmarshal([]byte(u.PreferencesJSON), &raw) != nil {
		return out
	}
	out["theme"] = validThemePref(raw["theme"])
	out["accent"] = validAccentPref(raw["accent"])
	return out
}

func (a *API) handleUpdatePreferences(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var body struct {
		Theme  string `json:"theme"`
		Accent string `json:"accent"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "user not found")
		return
	}
	prefs := userPreferences(u)
	if body.Theme != "" {
		prefs["theme"] = validThemePref(body.Theme)
	}
	if body.Accent != "" {
		prefs["accent"] = validAccentPref(body.Accent)
	}
	raw, _ := json.Marshal(prefs)
	before := *u
	u.PreferencesJSON = string(raw)
	if !a.saveUser(w, r, before, u) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "updated", "preferences": prefs})
}

func (a *API) handleChangeLoginPassword(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var body struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "user not found")
		return
	}
	if u.AuthBackend != "local" && u.AuthBackend != "" {
		writeErr(w, http.StatusBadRequest, "only local login password can be changed here")
		return
	}
	if err := a.checkNewPassword(body.NewPassword, u.Username, u.DisplayName, u.Email); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !a.loginRL.allow("reauth:"+totpSetupKey(u), 10, time.Minute) {
		writeErr(w, http.StatusTooManyRequests, "too many attempts")
		return
	}
	ok, verr := password.Verify(body.CurrentPassword, u.LocalPasswordHash)
	if verr != nil || !ok {
		writeErr(w, http.StatusUnauthorized, "current password incorrect")
		return
	}
	if body.NewPassword == body.CurrentPassword {
		writeErr(w, http.StatusBadRequest, "Bitte ein anderes Passwort als das bisherige wählen.")
		return
	}
	hash, err := password.Hash(body.NewPassword, password.Default)
	if err != nil {
		writeInternal(w, err)
		return
	}
	before := *u
	u.LocalPasswordHash = hash
	u.MustChangePassword = false
	if !a.saveUser(w, r, before, u) {
		return
	}
	a.Sessions.DeleteByUser(sess.UserID)
	fresh := sess // keeps the setup steps that are still open
	fresh.NeedsPasswordChange, fresh.Remembered = false, false
	a.setSessionCookie(w, r, a.Sessions.Start(fresh, 0))
	a.auditAccount(r, sess.TenantID, u, "account.password_change", nil)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}
