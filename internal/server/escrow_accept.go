package server

import (
	"context"
	"encoding/base64"
	"net/http"
	"time"

	"github.com/teamvault/teamvault/internal/auth/session"
	"github.com/teamvault/teamvault/internal/store"
)

// recoveryWait passes between an admin's reset of someone's sign-in and a
// recovery request for that account. The admin could sign in as that person
// meanwhile; the wait gives the real owner time to notice.
const recoveryWait = 48 * time.Hour

// recoveryNotBefore is the zero time if a request is possible now.
func recoveryNotBefore(u *store.UserRecord) time.Time {
	if u.AccessResetAt != nil {
		if t := u.AccessResetAt.Add(recoveryWait); time.Now().Before(t) {
			return t.UTC()
		}
	}
	return time.Time{}
}

// markAccessReset notes that somebody else changed how u signs in.
func markAccessReset(sess session.Session, u *store.UserRecord) {
	if u.ID != sess.UserID {
		now := time.Now().UTC()
		u.AccessResetAt = &now
		noteHandling(sess, u, true)
	}
}

// mailAccessReset informs the owner at the address from before the change.
func (a *API) mailAccessReset(sess session.Session, before store.UserRecord, what string) {
	if before.ID == sess.UserID {
		return
	}
	a.mailRecovery(before, "TeamVault: Ihre Anmeldung wurde zurückgesetzt",
		sess.Username+" hat "+what+" für Ihr Konto zurückgesetzt. Haben Sie das nicht veranlasst, informieren Sie bitte sofort eine andere Person aus der Administration.")
}

// mailAddressChanged tells the old address, the only one that is surely the
// person's own, that messages go elsewhere from now on.
func (a *API) mailAddressChanged(sess session.Session, before store.UserRecord) {
	a.mailRecovery(before, "TeamVault: Ihre Mailadresse wurde geändert",
		sess.Username+" hat die Mailadresse Ihres Kontos geändert. Nachrichten von TeamVault kommen ab jetzt nicht mehr hier an. Haben Sie das nicht veranlasst, informieren Sie bitte sofort eine andere Person aus der Administration.")
}

// tenantWithActiveKey leaves the escrow key out while custodians still have to
// accept it. The result is for reading only.
func (a *API) tenantWithActiveKey(ctx context.Context, id store.TenantID) (*store.Tenant, error) {
	ten, err := a.App.Vault.GetTenant(ctx, id)
	if err != nil || len(ten.EscrowPublicKey) == 0 {
		return ten, err
	}
	users, err := a.tenantUsers(ctx, id)
	if err != nil {
		return nil, err
	}
	if len(custodiansOf(users, ten.EscrowPublicKey).Waiting) > 0 {
		ten.EscrowPublicKey = nil
	}
	return ten, nil
}

// custodianNames is for the people whose vaults depend on the custodians.
func custodianNames(users []store.UserRecord, key []byte) []string {
	out := []string{}
	for i := range users {
		u := &users[i]
		if shareFor(u, key) == nil {
			continue
		}
		if u.DisplayName != "" && u.DisplayName != u.Username {
			out = append(out, u.DisplayName+" ("+u.Username+")")
		} else {
			out = append(out, u.Username)
		}
	}
	return out
}

// handleShareAccept is the custodian's answer. A refusal gives the key up.
func (a *API) handleShareAccept(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var body struct {
		EscrowKey string `json:"escrow_public_key_b64"`
		Accept    *bool  `json:"accept"`
		reauthProof
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.Accept == nil {
		writeErr(w, http.StatusBadRequest, "accept required")
		return
	}
	a.recoveryMu.Lock()
	defer a.recoveryMu.Unlock()
	ten, e1 := a.App.Vault.GetTenant(r.Context(), sess.TenantID)
	u, e2 := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	if e1 != nil || e2 != nil {
		writeErr(w, http.StatusInternalServerError, "escrow shares unavailable")
		return
	}
	s := shareFor(u, ten.EscrowPublicKey)
	if s == nil || !s.Waiting || base64.StdEncoding.EncodeToString(s.Key) != body.EscrowKey {
		writeErr(w, http.StatusConflict, "Diese Anfrage gibt es nicht mehr. Bitte die Seite neu laden.")
		return
	}
	reason := "Sie nehmen die Rolle als Verwahrer an."
	if !*body.Accept {
		reason = "Sie lehnen die Rolle als Verwahrer ab."
	}
	if !a.confirmIdentity(w, r, u, body.Code, body.Password, reason) {
		return
	}
	if !*body.Accept {
		if a.discardEscrowKey(w, r, ten, s.Prev) && a.appendAuditStrict(w, r, a.escrowAudit(r, sess, "escrow.share_decline", map[string]any{"created_by": s.By})) {
			writeJSON(w, http.StatusOK, map[string]string{"status": "declined"})
		}
		return
	}
	before := *u
	shares := escrowShares(u)
	for i := range shares {
		if string(shares[i].Key) == string(s.Key) {
			shares[i].Waiting = false
		}
	}
	setEscrowShares(u, shares)
	if !a.saveUser(w, r, before, u) {
		return
	}
	if err := a.pruneEscrowShares(r.Context(), ten); err != nil {
		writeInternal(w, err)
		return
	}
	if !a.appendAuditStrict(w, r, a.escrowAudit(r, sess, "escrow.share_accept", map[string]any{"created_by": s.By})) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "accepted"})
}

// handleEscrowDiscard gives up a key that is still waiting for custodians.
func (a *API) handleEscrowDiscard(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	a.recoveryMu.Lock()
	defer a.recoveryMu.Unlock()
	ten, e1 := a.App.Vault.GetTenant(r.Context(), sess.TenantID)
	users, e2 := a.tenantUsers(r.Context(), sess.TenantID)
	if e1 != nil || e2 != nil {
		writeErr(w, http.StatusInternalServerError, "escrow shares unavailable")
		return
	}
	c := custodiansOf(users, ten.EscrowPublicKey)
	if len(c.Waiting) == 0 {
		writeErr(w, http.StatusConflict, "Der Escrow-Schlüssel gilt schon und lässt sich nur noch ersetzen.")
		return
	}
	if a.discardEscrowKey(w, r, ten, c.Prev) && a.appendAuditStrict(w, r, a.escrowAudit(r, sess, "escrow.pending_discard", map[string]any{"waiting": userNames(c.Waiting)})) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}
}

// discardEscrowKey returns to the former key, or to none. The caller holds
// recoveryMu and has made sure that the present key is not in use yet.
func (a *API) discardEscrowKey(w http.ResponseWriter, r *http.Request, ten *store.Tenant, former []byte) bool {
	before := *ten
	ten.EscrowPublicKey = former
	if !a.storeOK(w, a.App.Vault.UpdateTenant(r.Context(), before, *ten)) {
		return false
	}
	if err := a.pruneEscrowShares(r.Context(), ten); err != nil {
		writeInternal(w, err)
		return false
	}
	return true
}
