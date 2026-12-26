package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/teamvault/teamvault/internal/auth/passkey"
	"github.com/teamvault/teamvault/internal/store"
)

func (a *API) registerPhase7(mux *http.ServeMux) {
	if a.Passkeys == nil {
		a.Passkeys = passkey.NewManager()
	}
	mux.HandleFunc("POST /api/webauthn/register/begin", a.requireAuth(a.handleWARegisterBegin))
	mux.HandleFunc("POST /api/webauthn/register/finish", a.requireAuth(a.handleWARegisterFinish))
	mux.HandleFunc("GET /api/webauthn/credentials", a.requireAuth(a.handleWAList))
	mux.HandleFunc("DELETE /api/webauthn/credentials/{id}", a.requireAuth(a.handleWADelete))
	mux.HandleFunc("POST /api/webauthn/login/begin", a.handleWALoginBegin)
	mux.HandleFunc("POST /api/webauthn/login/finish", a.handleWALoginFinish)
}

func (a *API) rpFromRequest(r *http.Request) (rpID string, origins []string) {
	origin := r.Header.Get("Origin")
	if origin == "" {
		// Same-origin fetch fallback.
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		origin = scheme + "://" + r.Host
	}
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" {
		return "localhost", []string{"http://localhost:8080", "http://127.0.0.1:8080"}
	}
	rpID = u.Hostname()
	origins = []string{origin}
	// Allow both localhost forms in dev.
	if rpID == "localhost" || rpID == "127.0.0.1" {
		origins = []string{"http://localhost:8080", "http://127.0.0.1:8080", origin}
		rpID = "localhost"
	}
	return rpID, origins
}

func (a *API) loadPasskeyUser(r *http.Request, tenant store.TenantID, userID store.UserID) (*passkey.User, error) {
	u, err := a.App.Vault.GetUser(r.Context(), tenant, userID)
	if err != nil {
		return nil, err
	}
	creds, err := a.App.Vault.ListWebAuthnCredentials(r.Context(), tenant, userID)
	if err != nil {
		return nil, err
	}
	return &passkey.User{Record: *u, Credentials: passkey.ToWebAuthnCreds(creds)}, nil
}

type passkeyAccount struct {
	tenant store.Tenant
	user   *passkey.User
}

// passkeyAccounts returns the accounts a passkey login with this name may mean:
// one in the given tenant, or without a tenant those in all active ones. An
// unknown or disabled tenant looks like one without the account.
func (a *API) passkeyAccounts(r *http.Request, slug, username string) ([]passkeyAccount, error) {
	var tenants []store.Tenant
	if slug = strings.TrimSpace(slug); slug != "" {
		t, err := a.App.Vault.GetTenantBySlug(r.Context(), slug)
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		tenants = []store.Tenant{*t}
	} else {
		var err error
		if tenants, err = a.App.Vault.ListTenants(r.Context()); err != nil {
			return nil, err
		}
	}
	var out []passkeyAccount
	for _, t := range tenants {
		if t.Status == "disabled" {
			continue
		}
		u, err := a.App.Vault.GetUserByUsername(r.Context(), t.ID, username)
		if err != nil || u.Status == "disabled" {
			continue
		}
		if known, err := a.loadPasskeyUser(r, t.ID, u.ID); err == nil {
			out = append(out, passkeyAccount{t, known})
		}
	}
	return out, nil
}

func (a *API) handleWARegisterBegin(w http.ResponseWriter, r *http.Request) {
	// Passkeys are login-only — never vault unlock.
	sess, _ := a.sessionFrom(r)
	user, err := a.loadPasskeyUser(r, sess.TenantID, sess.UserID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	var proof reauthProof
	if err := readJSON(r, &proof); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !a.confirmIdentity(w, r, &user.Record, proof.Code, proof.Password, "Ein Passkey erlaubt künftig die Anmeldung ohne Passwort.") {
		return
	}
	rpID, origins := a.rpFromRequest(r)
	creation, key, err := a.Passkeys.BeginRegistration(rpID, origins, user)
	if err != nil {
		log.Printf("passkey: begin registration: %v", err)
		writeErr(w, http.StatusBadRequest, "Der Passkey kann hier nicht eingerichtet werden. TeamVault muss über HTTPS und einen Namen statt einer IP-Adresse geöffnet sein.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"publicKey":     creation.Response,
		"challenge_key": key,
		"note":          "passkey is login-only; vault still requires master password",
	})
}

func (a *API) handleWARegisterFinish(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var body struct {
		ChallengeKey string          `json:"challenge_key"`
		Name         string          `json:"name"`
		Credential   json.RawMessage `json:"credential"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	user, err := a.loadPasskeyUser(r, sess.TenantID, sess.UserID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	rpID, origins := a.rpFromRequest(r)
	cred, err := a.Passkeys.FinishRegistration(rpID, origins, user, body.ChallengeKey, body.Credential)
	if err != nil {
		log.Printf("passkey: finish registration: %v", err)
		writeErr(w, http.StatusBadRequest, "Der Passkey wurde nicht gespeichert. Bitte noch einmal versuchen und dabei PIN oder Biometrie verwenden.")
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		name = "Passkey"
	}
	rec := passkey.FromWebAuthnCred(sess.TenantID, sess.UserID, newID("wak"), name, cred)
	if err := a.App.Vault.PutWebAuthnCredential(r.Context(), rec); err != nil {
		writeInternal(w, err)
		return
	}
	_ = a.App.Vault.AppendAudit(r.Context(), store.AuditEvent{
		ID: newID("aud"), TenantID: sess.TenantID, ActorID: string(sess.UserID),
		Action: "webauthn.register", ResourceType: "webauthn", ResourceID: rec.ID, IP: a.clientIP(r), CreatedAt: time.Now().UTC(),
	})
	writeJSON(w, http.StatusOK, map[string]string{"id": rec.ID, "name": rec.Name})
}

func (a *API) handleWAList(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	creds, err := a.App.Vault.ListWebAuthnCredentials(r.Context(), sess.TenantID, sess.UserID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	type row struct {
		ID        string    `json:"id"`
		Name      string    `json:"name"`
		CreatedAt time.Time `json:"created_at"`
	}
	out := make([]row, 0, len(creds))
	for _, c := range creds {
		out = append(out, row{c.ID, c.Name, c.CreatedAt})
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) handleWADelete(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	id := r.PathValue("id")
	own, err := a.App.Vault.ListWebAuthnCredentials(r.Context(), sess.TenantID, sess.UserID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	if !slices.ContainsFunc(own, func(c store.WebAuthnCredential) bool { return c.ID == id }) {
		writeErr(w, http.StatusNotFound, "passkey not found")
		return
	}
	if len(own) == 1 {
		if u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID); err != nil || a.passkeyRequired(u) {
			writeErr(w, http.StatusConflict, "Für dieses Konto ist ein Passkey vorgeschrieben. Bitte zuerst einen neuen einrichten.")
			return
		}
	}
	if err := a.App.Vault.DeleteWebAuthnCredential(r.Context(), sess.TenantID, id); err != nil {
		writeInternal(w, err)
		return
	}
	if !a.appendAuditStrict(w, r, a.mutationAudit(r, sess, "webauthn.delete", "webauthn", id)) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (a *API) handleWALoginBegin(w http.ResponseWriter, r *http.Request) {
	if !a.App.Config.Initialized {
		writeErr(w, http.StatusConflict, "setup not completed")
		return
	}
	if !a.loginRL.allow("wa:"+a.clientIP(r), 20, time.Minute) {
		writeErr(w, http.StatusTooManyRequests, "too many login attempts")
		return
	}
	var body struct {
		TenantSlug string `json:"tenant_slug"`
		Username   string `json:"username"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	accounts, err := a.passkeyAccounts(r, body.TenantSlug, body.Username)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	// Same answer whether or not the account exists and has passkeys.
	var user *passkey.User
	for _, x := range accounts {
		if user == nil {
			user = x.user
		} else {
			user.Credentials = append(user.Credentials, x.user.Credentials...)
		}
	}
	seed := a.App.ConfigStore.MAC("passkey-login/" + strings.ToLower(strings.TrimSpace(body.TenantSlug)) + "/" + strings.ToLower(strings.TrimSpace(body.Username)))
	rpID, origins := a.rpFromRequest(r)
	assertion, key, err := a.Passkeys.BeginLogin(rpID, origins, user, seed)
	if err != nil {
		log.Printf("passkey: begin login: %v", err)
		writeErr(w, http.StatusBadRequest, "Die Anmeldung mit Passkey ist hier nicht möglich. Bitte TeamVault über die übliche HTTPS-Adresse öffnen.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"publicKey": assertion.Response, "challenge_key": key,
	})
}

func (a *API) handleWALoginFinish(w http.ResponseWriter, r *http.Request) {
	if !a.App.Config.Initialized {
		writeErr(w, http.StatusConflict, "setup not completed")
		return
	}
	if !a.loginRL.allow("wafinish:"+a.clientIP(r), 20, time.Minute) {
		writeErr(w, http.StatusTooManyRequests, "too many login attempts")
		return
	}
	var body struct {
		TenantSlug    string          `json:"tenant_slug"`
		Username      string          `json:"username"`
		ChallengeKey  string          `json:"challenge_key"`
		Credential    json.RawMessage `json:"credential"`
		TOTPCode      string          `json:"totp_code"`
		RememberLogin bool            `json:"remember_login"`
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	r.Body.Close()
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := json.Unmarshal(b, &body); err != nil {
		writeErr(w, http.StatusBadRequest, badRequest(err).Error())
		return
	}
	accounts, err := a.passkeyAccounts(r, body.TenantSlug, body.Username)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	// The passkey belongs to one account and so tells the tenant, too.
	used := passkey.CredentialID(body.Credential)
	i := slices.IndexFunc(accounts, func(x passkeyAccount) bool {
		return slices.ContainsFunc(x.user.Credentials, func(c webauthn.Credential) bool { return bytes.Equal(c.ID, used) })
	})
	if i < 0 && len(accounts) == 1 {
		i = 0 // fails below and is logged there
	}
	if i < 0 {
		writeErr(w, http.StatusUnauthorized, "passkey verification failed")
		return
	}
	tenant, user := &accounts[i].tenant, accounts[i].user
	u := &user.Record
	rpID, origins := a.rpFromRequest(r)
	cred, err := a.Passkeys.FinishLogin(rpID, origins, user, body.ChallengeKey, body.Credential)
	if err != nil {
		// Both are known only after the signature or the device answered; the
		// text helps the owner and says nothing about other accounts.
		reason, msg := "passkey", "passkey verification failed"
		switch {
		case errors.Is(err, passkey.ErrCloned):
			reason, msg = "passkey_cloned", "Dieser Passkey wurde abgelehnt, weil es eine Kopie davon geben könnte. Bitte mit dem Passwort anmelden, den Passkey löschen und neu einrichten."
		case errors.Is(err, passkey.ErrNotVerified):
			reason, msg = "passkey_not_verified", "Der Passkey muss mit PIN, Fingerabdruck oder Gesicht bestätigt werden. Richten Sie dafür am Sicherheitsschlüssel eine PIN ein."
		}
		a.auditLoginFailed(r, tenant.ID, u, reason)
		writeErr(w, http.StatusUnauthorized, msg)
		return
	}
	// Remember the counter, the next login must exceed it.
	creds, _ := a.App.Vault.ListWebAuthnCredentials(r.Context(), tenant.ID, u.ID)
	for _, c := range creds {
		if string(c.CredentialID) == string(cred.ID) {
			_ = a.App.Vault.UpdateWebAuthnSignCount(r.Context(), tenant.ID, c.ID, cred.Authenticator.SignCount)
			break
		}
	}
	if u.TotpEnabled {
		if !a.gateTOTPOrIssueToken(w, r, u, tenant, body.TOTPCode, body.RememberLogin, "passkey") {
			return
		}
	}
	// Concurrent sessions allowed: passkey login keeps existing sessions on other devices.
	sess := a.startSession(w, r, u, tenant, body.RememberLogin, "passkey")
	_ = a.App.Vault.AppendAudit(r.Context(), store.AuditEvent{
		ID: newID("aud"), TenantID: tenant.ID, ActorID: string(u.ID),
		Action: "webauthn.login", ResourceType: "user", ResourceID: string(u.ID), IP: a.clientIP(r), CreatedAt: time.Now().UTC(),
	})
	out := a.loginResponse(r, sess, u, tenant)
	out["auth"] = "passkey"
	out["note"] = "vault unlock still requires master password"
	writeJSON(w, http.StatusOK, out)
}
