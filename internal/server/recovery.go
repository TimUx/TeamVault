package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/teamvault/teamvault/internal/auth/session"
	"github.com/teamvault/teamvault/internal/cryptocore"
	"github.com/teamvault/teamvault/internal/mailer"
	"github.com/teamvault/teamvault/internal/store"
)

// Admin recovery for a forgotten master password (tenant mode admin_escrow):
//
//  1. The user, signed in but locked, creates a one-time key pair. Its private
//     half is sealed with the new master password in the browser.
//  2. An admin compares the check code with the user and approves. Whoever
//     reset the user's sign-in recently cannot, see recovery_involved.go.
//  3. Custodians compare it too and release their escrow shares to that admin,
//     who joins them in the browser, opens the escrow envelope and seals the
//     user's private key for the one-time key. With a legacy escrow key a
//     second admin does this and types the shares in.
//  4. The user opens it with the new master password and stores the result
//     through change-master.
//
// The server only ever holds sealed keys.

const recoveryTTL = 7 * 24 * time.Hour

// An escrow envelope is ephemeral key, nonce and the sealed 32-byte private key.
const escrowEnvelopeLen = 32 + 24 + 32 + 16

type recoveryRequest struct {
	PublicKey      []byte                  `json:"public_key"`
	SealedKey      []byte                  `json:"sealed_key"` // salt|nonce|ciphertext
	Argon2         cryptocore.Argon2Params `json:"argon2"`
	RequestedAt    time.Time               `json:"requested_at"`
	ExpiresAt      time.Time               `json:"expires_at"`
	ApprovedBy     store.UserID            `json:"approved_by,omitempty"`
	ApprovedByName string                  `json:"approved_by_name,omitempty"`
	ApprovedKey    []byte                  `json:"approved_key,omitempty"` // the approving admin's, shares are sealed for it
	Releases       map[store.UserID][]byte `json:"releases,omitempty"`
	Transfer       []byte                  `json:"transfer,omitempty"` // private key sealed for PublicKey
}

func (q recoveryRequest) status() string {
	switch {
	case len(q.Transfer) > 0:
		return "ready"
	case q.ApprovedBy != "":
		return "approved"
	}
	return "requested"
}

// pendingRecovery returns nil if the user has no request or it has expired.
func pendingRecovery(u *store.UserRecord) *recoveryRequest {
	var q recoveryRequest
	if u.RecoveryRequestJSON == "" || json.Unmarshal([]byte(u.RecoveryRequestJSON), &q) != nil || time.Now().After(q.ExpiresAt) {
		return nil
	}
	return &q
}

func (a *API) registerRecovery(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/vault/recovery", a.requireAuth(a.requireOnboarded(a.requirePerson(a.handleRecoveryStatus))))
	mux.HandleFunc("POST /api/vault/recovery", a.requireAuth(a.requireOnboarded(a.requirePerson(a.handleRecoveryRequest))))
	mux.HandleFunc("DELETE /api/vault/recovery", a.requireAuth(a.requireOnboarded(a.requirePerson(a.handleRecoveryCancel))))
	mux.HandleFunc("GET /api/admin/recovery", a.requireAuth(a.requireAdmin(a.requirePerson(a.handleRecoveryList))))
	mux.HandleFunc("POST /api/admin/recovery/{id}/approve", a.requireAuth(a.requireAdmin(a.requirePerson(a.handleRecoveryApprove))))
	mux.HandleFunc("POST /api/admin/recovery/{id}/open", a.requireAuth(a.requireAdmin(a.requirePerson(a.handleRecoveryOpen))))
	mux.HandleFunc("POST /api/admin/recovery/{id}/complete", a.requireAuth(a.requireAdmin(a.requirePerson(a.handleRecoveryComplete))))
	mux.HandleFunc("POST /api/admin/recovery/{id}/reject", a.requireAuth(a.requireAdmin(a.requirePerson(a.handleRecoveryReject))))
}

// requirePerson refuses API keys: one person could otherwise act as two.
func (a *API) requirePerson(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if sess, _ := a.sessionFrom(r); isAPIKeySession(sess) {
			writeErr(w, http.StatusForbidden, "not available for API keys")
			return
		}
		next(w, r)
	}
}

func (a *API) saveRecovery(r *http.Request, u *store.UserRecord, q *recoveryRequest) error {
	before := *u
	u.RecoveryRequestJSON = ""
	if q != nil {
		raw, err := json.Marshal(q)
		if err != nil {
			return err
		}
		u.RecoveryRequestJSON = string(raw)
	}
	return a.App.Vault.UpdateUser(r.Context(), before, *u)
}

func (a *API) handleRecoveryStatus(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "user not found")
		return
	}
	out := map[string]any{"status": "none", "available": len(u.EscrowEnvelope) == escrowEnvelopeLen}
	if t := recoveryNotBefore(u); !t.IsZero() {
		out["not_before"] = t
	}
	if q := pendingRecovery(u); q != nil {
		enc := base64.StdEncoding.EncodeToString
		out["status"] = q.status()
		out["public_key_b64"] = enc(q.PublicKey)
		out["requested_at"], out["expires_at"] = q.RequestedAt, q.ExpiresAt
		if users, err := a.tenantUsers(r.Context(), sess.TenantID); err == nil {
			names := []string{}
			c := custodiansOf(users, u.EscrowEnvelopeKey)
			for _, h := range c.Holders {
				if h.ID != u.ID {
					names = append(names, h.Username)
				}
			}
			out["custodians"], out["k"] = names, c.K
		}
		if len(q.Transfer) > 0 {
			out["salt_b64"] = enc(q.SealedKey[:16])
			out["encrypted_private_key_nonce_b64"] = enc(q.SealedKey[16:40])
			out["encrypted_private_key_b64"] = enc(q.SealedKey[40:])
			out["argon2"] = q.Argon2
			out["transfer_b64"] = enc(q.Transfer)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) handleRecoveryRequest(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var body struct {
		PublicKey string                  `json:"public_key_b64"`
		SealedKey string                  `json:"encrypted_private_key_b64"`
		Nonce     string                  `json:"encrypted_private_key_nonce_b64"`
		Salt      string                  `json:"salt_b64"`
		Argon2    cryptocore.Argon2Params `json:"argon2"`
		reauthProof
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	pub, e1 := b64(body.PublicKey)
	ct, e2 := b64(body.SealedKey)
	nonce, e3 := b64(body.Nonce)
	salt, e4 := b64(body.Salt)
	if errors.Join(e1, e2, e3, e4) != nil || len(pub) != 32 || len(ct) != 32+16 || len(nonce) != 24 || len(salt) != 16 {
		writeErr(w, http.StatusBadRequest, "invalid recovery key")
		return
	}
	if !checkSealParams(w, body.Argon2) {
		return
	}
	a.recoveryMu.Lock()
	defer a.recoveryMu.Unlock()
	u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "user not found")
		return
	}
	ten, err := a.App.Vault.GetTenant(r.Context(), sess.TenantID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	if ten.RecoveryMode != "admin_escrow" || len(u.EscrowEnvelope) != escrowEnvelopeLen {
		writeErr(w, http.StatusConflict, "no escrow copy of the private key for this account")
		return
	}
	if t := recoveryNotBefore(u); !t.IsZero() {
		writeJSON(w, http.StatusConflict, map[string]any{
			"code": "recovery_wait", "not_before": t,
			"error": "Ihre Anmeldung wurde vor Kurzem durch die Administration zurückgesetzt. Ein Antrag ist erst 48 Stunden danach möglich.",
		})
		return
	}
	if !a.confirmIdentity(w, r, u, body.Code, body.Password, "Die Wiederherstellung wird beantragt.") {
		return
	}
	now := time.Now().UTC()
	q := &recoveryRequest{
		PublicKey: pub, SealedKey: append(append(append([]byte{}, salt...), nonce...), ct...), Argon2: body.Argon2,
		RequestedAt: now, ExpiresAt: now.Add(recoveryTTL),
	}
	if !a.storeOK(w, a.saveRecovery(r, u, q)) {
		return
	}
	if !a.appendAuditStrict(w, r, a.userAudit(r, sess, "recovery.request", *u, nil)) {
		return
	}
	a.mailRecovery(*u, "TeamVault: Wiederherstellung beantragt",
		"für Ihr Konto wurde die Wiederherstellung des Master-Passworts beantragt. Waren Sie das nicht, informieren Sie bitte sofort Ihre Administration.")
	writeJSON(w, http.StatusOK, map[string]any{"status": q.status(), "expires_at": q.ExpiresAt})
}

func (a *API) handleRecoveryCancel(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	a.recoveryMu.Lock()
	defer a.recoveryMu.Unlock()
	u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "user not found")
		return
	}
	if u.RecoveryRequestJSON != "" {
		if !a.storeOK(w, a.saveRecovery(r, u, nil)) {
			return
		}
		if !a.appendAuditStrict(w, r, a.userAudit(r, sess, "recovery.cancel", *u, nil)) {
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "none"})
}

func (a *API) handleRecoveryList(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	users, err := a.App.Vault.ListUsers(r.Context(), sess.TenantID, store.UserQuery{Limit: 10000})
	if err != nil {
		writeInternal(w, err)
		return
	}
	items := []map[string]any{}
	for i := range users {
		u := &users[i]
		q := pendingRecovery(u)
		if q == nil || u.Status == "disabled" {
			continue
		}
		c := custodiansOf(users, u.EscrowEnvelopeKey)
		have := c.available(q.ApprovedBy, q.Releases)
		mine := q.ApprovedBy == sess.UserID
		open := q.status() == "requested" && u.ID != sess.UserID
		until := involvedUntil(users, u, sess.UserID)
		item := map[string]any{
			"legacy": c.K == 0, "have": have, "need": c.K, "custodians": userNames(c.Holders),
			"user_id": u.ID, "username": u.Username, "display_name": u.DisplayName,
			"status": q.status(), "requested_at": q.RequestedAt, "expires_at": q.ExpiresAt,
			"approved_by": q.ApprovedByName, "public_key_b64": base64.StdEncoding.EncodeToString(q.PublicKey),
			"can_approve": open && until.IsZero(),
			"can_open":    q.status() == "approved" && u.ID != sess.UserID && ((c.K == 0 && !mine) || (c.K > 0 && mine && have >= c.K)),
		}
		if open && !until.IsZero() {
			item["involved_until"], item["independent_admins"] = until.UTC(), independentAdmins(users, u, c.K > 0)
		}
		items = append(items, item)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

type recoveryAdminReq struct {
	// The key whose check code the admin has compared. A request filed again in
	// the meantime has another one.
	PublicKey string `json:"public_key_b64"`
	Transfer  string `json:"transfer_b64"`
	reauthProof
}

// recoveryCase loads the request an admin acts on; want is the step it must be
// in, empty for any. The caller holds recoveryMu.
// It has answered the request when it returns nil.
func (a *API) recoveryCase(w http.ResponseWriter, r *http.Request, want string) (*store.UserRecord, *recoveryRequest, *recoveryAdminReq) {
	sess, _ := a.sessionFrom(r)
	var body recoveryAdminReq
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return nil, nil, nil
	}
	u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, store.UserID(r.PathValue("id")))
	if err != nil {
		writeErr(w, http.StatusNotFound, "user not found")
		return nil, nil, nil
	}
	q := pendingRecovery(u)
	if q == nil || u.Status == "disabled" {
		writeErr(w, http.StatusNotFound, "no open recovery request")
		return nil, nil, nil
	}
	if u.ID == sess.UserID {
		writeErr(w, http.StatusForbidden, "Den eigenen Antrag müssen andere Admins bearbeiten.")
		return nil, nil, nil
	}
	if pub, err := b64(body.PublicKey); err != nil || !bytes.Equal(pub, q.PublicKey) {
		writeErr(w, http.StatusConflict, "Der Antrag wurde inzwischen neu gestellt. Bitte die Liste neu laden und den Prüfcode erneut vergleichen.")
		return nil, nil, nil
	}
	if want != "" && q.status() != want {
		writeErr(w, http.StatusConflict, "Der Antrag ist inzwischen in einem anderen Schritt. Bitte die Liste neu laden.")
		return nil, nil, nil
	}
	if want == "approved" {
		users, err := a.tenantUsers(r.Context(), sess.TenantID)
		if err != nil {
			writeInternal(w, err)
			return nil, nil, nil
		}
		c := custodiansOf(users, u.EscrowEnvelopeKey)
		mine := q.ApprovedBy == sess.UserID
		switch {
		case c.K == 0 && mine:
			writeErr(w, http.StatusForbidden, "Freigabe und Wiederherstellung müssen zwei verschiedene Admins übernehmen.")
			return nil, nil, nil
		case c.K > 0 && !mine:
			writeErr(w, http.StatusForbidden, "Die Shares sind für den Admin bestimmt, der den Antrag freigegeben hat.")
			return nil, nil, nil
		case c.K > 0 && c.available(q.ApprovedBy, q.Releases) < c.K:
			writeErr(w, http.StatusConflict, "Es sind noch nicht genug Shares freigegeben.")
			return nil, nil, nil
		}
	}
	return u, q, &body
}

func (a *API) confirmAdmin(w http.ResponseWriter, r *http.Request, sess session.Session, proof reauthProof, reason string) bool {
	admin, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "user missing")
		return false
	}
	return a.confirmIdentity(w, r, admin, proof.Code, proof.Password, reason)
}

// confirmRequest is confirmAdmin for changes to the whole instance or tenant.
// The proof comes in the headers X-Reauth-Code and X-Reauth-Password
// (percent-encoded), because some of these requests have no JSON body. An API
// key cannot prove who is using it and is refused.
func (a *API) confirmRequest(w http.ResponseWriter, r *http.Request, sess session.Session, reason string) bool {
	if isAPIKeySession(sess) {
		writeErr(w, http.StatusForbidden, "not available for API keys")
		return false
	}
	code, err1 := url.PathUnescape(r.Header.Get("X-Reauth-Code"))
	pw, err2 := url.PathUnescape(r.Header.Get("X-Reauth-Password"))
	if err1 != nil || err2 != nil {
		writeErr(w, http.StatusBadRequest, "Die Bestätigung in den X-Reauth-Kopfzeilen ist nicht lesbar.")
		return false
	}
	return a.confirmAdmin(w, r, sess, reauthProof{Code: code, Password: pw}, reason)
}

func (a *API) handleRecoveryApprove(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	a.recoveryMu.Lock()
	defer a.recoveryMu.Unlock()
	u, q, body := a.recoveryCase(w, r, "requested")
	if u == nil {
		return
	}
	users, err := a.tenantUsers(r.Context(), sess.TenantID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	if !involvedUntil(users, u, sess.UserID).IsZero() {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"code":  "recovery_involved",
			"error": "Die Anmeldung dieser Person wurde vor Kurzem von Ihnen oder einem mit Ihnen verbundenen Konto zurückgesetzt oder auf einen anderen LDAP-Server umgestellt. Eine unbeteiligte Person aus der Administration muss den Antrag freigeben.",
		})
		return
	}
	if !a.confirmAdmin(w, r, sess, body.reauthProof, "Die Wiederherstellung wird freigegeben.") {
		return
	}
	admin, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "user missing")
		return
	}
	c := custodiansOf(users, u.EscrowEnvelopeKey)
	if c.K > 0 && !canHoldShare(admin) {
		writeErr(w, http.StatusConflict, "Bitte zuerst den eigenen Vault einrichten.")
		return
	}
	q.ApprovedBy, q.ApprovedByName, q.ApprovedKey = sess.UserID, sess.Username, admin.PublicKey
	if !a.storeOK(w, a.saveRecovery(r, u, q)) {
		return
	}
	if !a.appendAuditStrict(w, r, a.userAudit(r, sess, "recovery.approve", *u, nil)) {
		return
	}
	for _, h := range c.Holders {
		if h.ID != admin.ID && h.ID != u.ID {
			a.mailRecovery(h, "TeamVault: Ihr Escrow-Share wird gebraucht",
				u.Username+" hat das Master-Passwort vergessen und die Wiederherstellung beantragt. Bitte melden Sie sich in TeamVault an und geben Sie Ihren Share frei. Den Prüfcode dafür erfragen Sie persönlich oder am Telefon.")
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": q.status()})
}

// handleRecoveryOpen hands out the escrow envelope. It is useless without the shares.
func (a *API) handleRecoveryOpen(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	a.recoveryMu.Lock()
	defer a.recoveryMu.Unlock()
	u, q, body := a.recoveryCase(w, r, "approved")
	if u == nil || !a.confirmAdmin(w, r, sess, body.reauthProof, "Die Escrow-Hülle wird geöffnet.") {
		return
	}
	if len(u.EscrowEnvelope) != escrowEnvelopeLen {
		writeErr(w, http.StatusConflict, "no escrow copy of the private key for this account")
		return
	}
	if !a.appendAuditStrict(w, r, a.userAudit(r, sess, "recovery.open", *u, nil)) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"releases":              releaseList(q.Releases),
		"escrow_public_key_b64": base64.StdEncoding.EncodeToString(u.EscrowEnvelopeKey),
		"escrow_envelope_b64":   base64.StdEncoding.EncodeToString(u.EscrowEnvelope),
		"user_public_key_b64":   base64.StdEncoding.EncodeToString(u.PublicKey),
	})
}

func (a *API) handleRecoveryComplete(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	a.recoveryMu.Lock()
	defer a.recoveryMu.Unlock()
	u, q, body := a.recoveryCase(w, r, "approved")
	if u == nil {
		return
	}
	transfer, err := b64(body.Transfer)
	if err != nil || len(transfer) != escrowEnvelopeLen {
		writeErr(w, http.StatusBadRequest, "invalid transfer")
		return
	}
	q.Transfer, q.Releases = transfer, nil
	if !a.storeOK(w, a.saveRecovery(r, u, q)) {
		return
	}
	if !a.appendAuditStrict(w, r, a.userAudit(r, sess, "recovery.complete", *u, map[string]any{"approved_by": q.ApprovedByName})) {
		return
	}
	a.mailRecovery(*u, "TeamVault: Wiederherstellung bereit",
		"die Wiederherstellung Ihres Vaults ist freigegeben. Bitte melden Sie sich in TeamVault an und schließen Sie sie mit Ihrem neuen Master-Passwort ab.")
	writeJSON(w, http.StatusOK, map[string]string{"status": q.status()})
}

func (a *API) handleRecoveryReject(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	a.recoveryMu.Lock()
	defer a.recoveryMu.Unlock()
	u, _, _ := a.recoveryCase(w, r, "")
	if u == nil {
		return
	}
	if !a.storeOK(w, a.saveRecovery(r, u, nil)) {
		return
	}
	if !a.appendAuditStrict(w, r, a.userAudit(r, sess, "recovery.reject", *u, nil)) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "none"})
}

// mailRecovery runs in the background, a slow relay must not hold up the request.
func (a *API) mailRecovery(u store.UserRecord, subject, text string) {
	b := a.bundle()
	if !b.Mail.Enabled || u.Email == "" {
		return
	}
	go func() {
		_ = mailer.Send(b.Mail, b.CACertPEM, u.Email, subject, "Hallo "+u.Username+",\n\n"+text+"\n")
	}()
}
