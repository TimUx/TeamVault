package server

import (
	"net/http"
	"time"

	"github.com/teamvault/teamvault/internal/store"
)

const totpSetupTTL = 15 * time.Minute

// totpSetup is a generated secret the user has not confirmed yet. It lives in
// memory only, so an abandoned setup leaves the current second factor intact.
type totpSetup struct {
	secret  string
	expires time.Time
}

func totpSetupKey(u *store.UserRecord) string { return string(u.TenantID) + "/" + string(u.ID) }

func (a *API) putTOTPSetup(u *store.UserRecord, secret string) {
	a.totpMu.Lock()
	defer a.totpMu.Unlock()
	now := time.Now()
	for k, s := range a.totpSetups {
		if now.After(s.expires) {
			delete(a.totpSetups, k)
		}
	}
	a.totpSetups[totpSetupKey(u)] = totpSetup{secret: secret, expires: now.Add(totpSetupTTL)}
}

func (a *API) pendingTOTPSetup(u *store.UserRecord) (string, bool) {
	a.totpMu.Lock()
	defer a.totpMu.Unlock()
	s, ok := a.totpSetups[totpSetupKey(u)]
	if !ok || time.Now().After(s.expires) {
		return "", false
	}
	return s.secret, true
}

// finishTOTPSetup restarts replay protection at the first code of the new
// secret; the last step of the old secret must not block it.
func (a *API) finishTOTPSetup(u *store.UserRecord, counter int64) {
	a.totpMu.Lock()
	defer a.totpMu.Unlock()
	delete(a.totpSetups, totpSetupKey(u))
	a.totpCounters[u.ID] = counter
	_ = a.saveTOTPCounters()
}

// forgetTOTP drops the replay state and any unfinished setup of a user.
func (a *API) forgetTOTP(u *store.UserRecord) {
	a.totpMu.Lock()
	defer a.totpMu.Unlock()
	delete(a.totpSetups, totpSetupKey(u))
	delete(a.totpCounters, u.ID)
	_ = a.saveTOTPCounters()
}

// confirmTOTPReplacement asks for the current code or the login password before
// an active second factor is replaced: a session alone must not be enough.
func (a *API) confirmTOTPReplacement(w http.ResponseWriter, r *http.Request, u *store.UserRecord) bool {
	var body struct {
		Code     string `json:"code"`
		Password string `json:"password"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return false
	}
	return a.confirmIdentity(w, r, u, body.Code, body.Password, "2FA ist bereits aktiv.")
}

// reauthProof is part of requests that change how an account is accessed.
type reauthProof struct {
	Code     string `json:"reauth_code"`
	Password string `json:"reauth_password"`
}

// confirmIdentity requires the current 2FA code or the login password, so that
// a stolen session is not enough for lasting changes to an account.
func (a *API) confirmIdentity(w http.ResponseWriter, r *http.Request, u *store.UserRecord, code, password, reason string) bool {
	deny := func(msg string) bool {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": msg, "code": "reauth_required"})
		return false
	}
	if code == "" && password == "" {
		if sess, ok := a.sessionFrom(r); ok && u.SSOSubject != "" && a.sso.useGrant(sess.ID) {
			return true
		}
		if u.AuthBackend == "oidc" && !u.TotpEnabled {
			return deny(reason + " Bitte über SSO bestätigen.")
		}
		return deny(reason + " Bitte mit dem aktuellen Code oder dem Login-Passwort bestätigen.")
	}
	attempts := "reauth:" + totpSetupKey(u)
	if !a.loginRL.allow(attempts, 10, time.Minute) {
		writeErr(w, http.StatusTooManyRequests, "too many attempts")
		return false
	}
	if code != "" && u.TotpEnabled {
		if sec, err := a.openTOTP(u); err == nil && a.validateTOTP(u.ID, code, sec) {
			a.loginRL.reset(attempts)
			return true
		}
	}
	if password != "" {
		switch a.checkPassword(u.TenantID, u, password) {
		case "":
			a.loginRL.reset(attempts)
			return true
		case "ldap_down":
			hint := " Bitte später erneut versuchen."
			if u.TotpEnabled {
				hint = " Bitte mit dem aktuellen 2FA-Code bestätigen."
			}
			return deny("Der Verzeichnisdienst (LDAP) ist nicht erreichbar, das Login-Passwort lässt sich gerade nicht prüfen." + hint)
		}
	}
	a.auditAccount(r, u.TenantID, u, "account.reauth_failed", nil)
	return deny("Code oder Login-Passwort nicht korrekt. Ein bereits benutzter Code gilt nicht noch einmal.")
}
