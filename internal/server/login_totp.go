package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"image/png"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/teamvault/teamvault/internal/auth/totp"
	"github.com/teamvault/teamvault/internal/store"
)

func (a *API) loadTOTPCounters(path string) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var counters map[store.UserID]int64
	if json.Unmarshal(raw, &counters) == nil {
		a.totpCounters = counters
	}
}

func (a *API) saveTOTPCounters() error {
	raw, err := json.Marshal(a.totpCounters)
	if err != nil {
		return err
	}
	path := filepath.Join(a.App.DataDir, "totp-counters.json")
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (a *API) gateTOTPOrIssueToken(w http.ResponseWriter, r *http.Request, user *store.UserRecord, tenant *store.Tenant, totpCode string, remember bool, method string) bool {
	if method == "" && a.refusePasswordLogin(w, r, user) {
		return false
	}
	if !user.TotpEnabled {
		return true
	}

	code := normalizeTOTPCode(totpCode)
	if code == "" {
		token := a.pendingLogins.issue(user.ID, tenant.ID, remember, method)
		writeJSON(w, http.StatusOK, map[string]any{
			"needs_totp":  true,
			"login_token": token,
		})
		return false
	}
	ip := a.clientIP(r)
	if wait := a.loginGuard.wait(guardKey(user.TenantID, user.Username), ip); wait > 0 {
		writeLoginWait(w, wait)
		return false
	}
	sec, oerr := a.openTOTP(user)
	if oerr != nil || !a.validateTOTP(user.ID, code, sec) {
		a.loginGuard.failed(guardKey(user.TenantID, user.Username), ip, user)
		a.auditLoginFailed(r, user.TenantID, user, "totp")
		writeErr(w, http.StatusUnauthorized, "invalid totp")
		return false
	}
	return true
}

func (a *API) validateTOTP(userID store.UserID, code, secret string) bool {
	counter, ok := totp.ValidateCounter(code, secret, time.Now().UTC())
	if !ok {
		return false
	}
	a.totpMu.Lock()
	defer a.totpMu.Unlock()
	if last, exists := a.totpCounters[userID]; exists && counter <= last {
		return false
	}
	a.totpCounters[userID] = counter
	_ = a.saveTOTPCounters()
	return true
}

func (a *API) handleLoginTOTPStep(w http.ResponseWriter, r *http.Request, loginToken, totpCode, ip string) {
	if !a.loginRL.allow("totp:"+ip, 30, time.Minute) {
		writeErr(w, http.StatusTooManyRequests, "too many login attempts")
		return
	}
	pending, ok := a.pendingLogins.consume(loginToken)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "login expired")
		return
	}
	user, err := a.App.Vault.GetUser(r.Context(), pending.TenantID, pending.UserID)
	if err != nil || user.Status == "disabled" || !user.TotpEnabled {
		writeErr(w, http.StatusUnauthorized, "invalid login")
		return
	}
	code := normalizeTOTPCode(totpCode)
	if code == "" {
		writeErr(w, http.StatusBadRequest, "totp required")
		return
	}
	if wait := a.loginGuard.wait(guardKey(user.TenantID, user.Username), ip); wait > 0 {
		writeLoginWait(w, wait)
		return
	}
	sec, oerr := a.openTOTP(user)
	if oerr != nil || !a.validateTOTP(user.ID, code, sec) {
		a.loginGuard.failed(guardKey(user.TenantID, user.Username), ip, user)
		a.auditLoginFailed(r, user.TenantID, user, "totp")
		writeErr(w, http.StatusUnauthorized, "invalid totp")
		return
	}
	tenant, err := a.App.Vault.GetTenant(r.Context(), pending.TenantID)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "invalid login")
		return
	}
	a.writeLoginSuccess(w, r, user, tenant, pending.Remember, pending.Method)
}

func (a *API) effectiveTOTPRequired(ctx context.Context, tenant *store.Tenant) bool {
	if a.bundle().Policy.TOTPRequired {
		return true
	}
	if tenant == nil {
		return false
	}
	return tenant.TOTPRequired
}

func (a *API) handleTOTPSetup(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	if u.TotpEnabled && !a.confirmTOTPReplacement(w, r, u) {
		return
	}
	key, err := totp.GenerateSecret("TeamVault", u.Username)
	if err != nil {
		writeInternal(w, err)
		return
	}
	// The stored secret stays in force until the new one is confirmed.
	a.putTOTPSetup(u, key.Secret())
	out := map[string]string{
		"secret": key.Secret(), "otpauth_url": key.URL(),
	}
	if img, err := key.Image(200, 200); err == nil {
		var buf bytes.Buffer
		if err := png.Encode(&buf, img); err == nil {
			out["qr_data_url"] = "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes())
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) handleTOTPEnable(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var body struct {
		Code string `json:"code"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	sec, ok := a.pendingTOTPSetup(u)
	if !ok {
		writeErr(w, http.StatusBadRequest, "totp setup unavailable — bitte erneut einrichten")
		return
	}
	counter, ok := totp.ValidateCounter(body.Code, sec, time.Now().UTC())
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid totp code")
		return
	}
	sealed, err := a.sealTOTP(u, sec)
	if err != nil {
		writeInternal(w, err)
		return
	}
	before := *u
	u.TotpSecretEnc = sealed
	u.TotpEnabled = true
	if !a.saveUser(w, r, before, u) {
		return
	}
	a.finishTOTPSetup(u, counter)
	a.auditAccount(r, sess.TenantID, u, "account.totp_enable", nil)
	writeJSON(w, http.StatusOK, map[string]string{"status": "enabled"})
}
