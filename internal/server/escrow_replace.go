package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/teamvault/teamvault/internal/auth/session"
	"github.com/teamvault/teamvault/internal/cryptocore"
	"github.com/teamvault/teamvault/internal/store"
)

// The private escrow key exists only as shares. The browser that creates the
// key seals each share for one custodian, so nobody holds more than one. For a
// recovery or a replacement the custodians open their share and seal it for
// the admin in charge, whose browser joins them.
//
// A new key counts only once every custodian has accepted the share in person.
// Until then nobody seals anything for it and a former key stays in use.
//
// Keys from before this scheme have no stored shares ("legacy"). Theirs are on
// paper or in a file and are typed in.

const escrowReplaceTTL = 24 * time.Hour

const maxSealedShare = 2048

// escrowShare is the custodian's part of one escrow key.
type escrowShare struct {
	Key    []byte `json:"key"` // public escrow key the share belongs to
	K      int    `json:"k"`
	N      int    `json:"n"`
	Sealed []byte `json:"sealed"` // for the custodian's public key
	// Waiting: the custodian has not accepted yet. Shares from before this
	// step lack the field and count as accepted.
	Waiting bool   `json:"waiting,omitempty"`
	By      string `json:"by,omitempty"`   // who created the key
	Prev    []byte `json:"prev,omitempty"` // key to return to if this one is given up
}

// escrowReplacePending is kept in memory, a restart ends the ceremony.
type escrowReplacePending struct {
	Challenge []byte
	Expires   time.Time
	By        store.UserID
	ByName    string
	ByKey     []byte // public key the shares are sealed for
	Releases  map[store.UserID][]byte
}

func (a *API) registerEscrow(mux *http.ServeMux) {
	admin := func(h http.HandlerFunc) http.HandlerFunc {
		return a.requireAuth(a.requireAdmin(a.requirePerson(h)))
	}
	person := func(h http.HandlerFunc) http.HandlerFunc {
		return a.requireAuth(a.requireOnboarded(a.requirePerson(h)))
	}
	mux.HandleFunc("GET /api/admin/tenant/escrow", admin(a.handleEscrowState))
	mux.HandleFunc("POST /api/admin/tenant/escrow-pubkey", admin(a.handleEscrowPubKey))
	mux.HandleFunc("POST /api/admin/tenant/escrow/replace/begin", admin(a.handleEscrowReplaceBegin))
	mux.HandleFunc("POST /api/admin/tenant/escrow/replace/finish", admin(a.handleEscrowReplaceFinish))
	mux.HandleFunc("DELETE /api/admin/tenant/escrow/replace", admin(a.handleEscrowReplaceCancel))
	mux.HandleFunc("DELETE /api/admin/tenant/escrow/pending", admin(a.handleEscrowDiscard))
	mux.HandleFunc("GET /api/vault/directory", a.requireAuth(a.handleDirectory))
	mux.HandleFunc("PUT /api/admin/directory", admin(a.handleDirectoryCreate))
	mux.HandleFunc("POST /api/admin/directory/signatures", admin(a.handleDirectorySign))
	mux.HandleFunc("POST /api/admin/directory/holders", admin(a.handleDirectoryHolder))
	mux.HandleFunc("GET /api/vault/escrow-shares", person(a.handleOwnShares))
	mux.HandleFunc("POST /api/vault/escrow-shares/accept", person(a.handleShareAccept))
	mux.HandleFunc("POST /api/vault/escrow-shares/release", person(a.handleShareRelease))
	mux.HandleFunc("POST /api/vault/escrow-envelope", person(a.handleEscrowDeposit))
}

func escrowShares(u *store.UserRecord) []escrowShare {
	var out []escrowShare
	_ = json.Unmarshal([]byte(u.EscrowSharesJSON), &out)
	return out
}

func setEscrowShares(u *store.UserRecord, shares []escrowShare) {
	u.EscrowSharesJSON = ""
	if len(shares) > 0 {
		raw, _ := json.Marshal(shares)
		u.EscrowSharesJSON = string(raw)
	}
}

func shareFor(u *store.UserRecord, key []byte) *escrowShare {
	for _, s := range escrowShares(u) {
		if len(key) == 32 && string(s.Key) == string(key) {
			return &s
		}
	}
	return nil
}

func canHoldShare(u *store.UserRecord) bool {
	return u.Status != "disabled" && u.OnboardedAt != nil && len(u.PublicKey) == 32
}

// custodians describes who can release shares of key. K is 0 for legacy keys.
type custodians struct {
	K, N      int
	admins    int
	onlyAdmin store.UserID
	Holders   []store.UserRecord // able to act
	Lost      []store.UserRecord // disabled
	Waiting   []store.UserRecord // not accepted yet; one is enough to keep the key out of use
	By        string
	Prev      []byte
}

func custodiansOf(users []store.UserRecord, key []byte) custodians {
	var c custodians
	for i := range users {
		u := &users[i]
		if canHoldShare(u) && (userHasRoleJSON(u.RolesJSON, "tenant_admin") || userHasRoleJSON(u.RolesJSON, "platform_admin")) {
			c.admins++
			c.onlyAdmin = u.ID
		}
		s := shareFor(u, key)
		if s == nil {
			continue
		}
		c.K, c.N, c.By, c.Prev = s.K, s.N, s.By, s.Prev
		if s.Waiting {
			c.Waiting = append(c.Waiting, users[i])
		}
		if canHoldShare(&users[i]) {
			c.Holders = append(c.Holders, users[i])
		} else {
			c.Lost = append(c.Lost, users[i])
		}
	}
	return c
}

// Do not retire a kit if recovery would require the locked user's own
// share or approval. A waiting key is not usable, even with a quorum.
func (c custodians) canRecoverWithout(id store.UserID) bool {
	if c.K < 2 || len(c.Waiting) != 0 {
		return false
	}
	n := 0
	for _, holder := range c.Holders {
		if holder.ID != id {
			n++
		}
	}
	return n >= c.K && (c.admins > 1 || c.admins == 1 && c.onlyAdmin != id)
}

// available counts the shares the admin in charge can join: those released by
// people who may still act, and the admin's own.
func (c custodians) available(admin store.UserID, releases map[store.UserID][]byte) int {
	n := 0
	for _, u := range c.Holders {
		if u.ID == admin || len(releases[u.ID]) > 0 {
			n++
		}
	}
	return n
}

func (a *API) tenantUsers(ctx context.Context, id store.TenantID) ([]store.UserRecord, error) {
	return a.App.Vault.ListUsers(ctx, id, store.UserQuery{Limit: 1<<31 - 1})
}

type newEscrowKey struct {
	PublicKeyB64 string `json:"public_key_b64"`
	K            int    `json:"k"`
	Shares       []struct {
		UserID    string `json:"user_id"`
		PublicKey string `json:"public_key_b64"`
		Sealed    string `json:"sealed_b64"`
	} `json:"shares"`
}

// storeEscrowKey hands the shares to the custodians and makes the key the
// tenant's. It has answered the request when it returns false. The caller
// holds recoveryMu.
func (a *API) storeEscrowKey(w http.ResponseWriter, r *http.Request, sess session.Session, ten *store.Tenant, in newEscrowKey) ([]string, bool) {
	fail := func(status int, msg string) ([]string, bool) {
		writeErr(w, status, msg)
		return nil, false
	}
	pub, err := b64(in.PublicKeyB64)
	if err != nil || len(pub) != 32 {
		return fail(http.StatusBadRequest, "invalid public key")
	}
	n := len(in.Shares)
	if in.K < 2 || n < in.K || n > 255 {
		return fail(http.StatusBadRequest, "Es sind mindestens zwei Shares nötig, und nicht mehr, als es Verwahrer gibt.")
	}
	type holder struct{ before, after store.UserRecord }
	holders := make([]holder, 0, n)
	names := make([]string, 0, n)
	seen := map[string]bool{}
	for _, s := range in.Shares {
		if seen[s.UserID] {
			return fail(http.StatusBadRequest, "Jede Person darf nur einen Share verwahren.")
		}
		seen[s.UserID] = true
		u, err := a.App.Vault.GetUser(r.Context(), ten.ID, store.UserID(s.UserID))
		if err != nil || !canHoldShare(u) {
			return fail(http.StatusBadRequest, "Ein Verwahrer hat keinen eingerichteten Vault.")
		}
		if key, err := b64(s.PublicKey); err != nil || string(key) != string(u.PublicKey) {
			return fail(http.StatusConflict, u.Username+" hat inzwischen einen anderen Schlüssel. Bitte die Seite neu laden.")
		}
		sealed, err := b64(s.Sealed)
		if err != nil || len(sealed) <= 32+24+16 || len(sealed) > maxSealedShare {
			return fail(http.StatusBadRequest, "invalid share")
		}
		before := *u
		setEscrowShares(u, append(escrowShares(u), escrowShare{
			Key: pub, K: in.K, N: n, Sealed: sealed,
			Waiting: u.ID != sess.UserID, By: sess.Username, Prev: ten.EscrowPublicKey,
		}))
		holders = append(holders, holder{before, *u})
		names = append(names, u.Username)
	}
	// Shares first: without the key they are harmless, the key without them is not.
	for _, h := range holders {
		if err := a.App.Vault.UpdateUser(r.Context(), h.before, h.after); err != nil {
			return fail(http.StatusInternalServerError, err.Error())
		}
	}
	before := *ten
	ten.EscrowPublicKey = pub
	if err := a.App.Vault.UpdateTenant(r.Context(), before, *ten); err != nil {
		return fail(http.StatusInternalServerError, err.Error())
	}
	for _, h := range holders {
		if h.after.ID != sess.UserID {
			a.mailRecovery(h.after, "TeamVault: Sie sollen einen Escrow-Share verwahren",
				sess.Username+" hat Sie als Verwahrer für den Escrow-Schlüssel ausgewählt. Bitte melden Sie sich in TeamVault an und nehmen Sie an oder lehnen Sie ab. Der Schlüssel gilt erst, wenn alle Verwahrer angenommen haben.")
		}
	}
	return names, true
}

// pruneEscrowShares drops shares of former keys nobody's envelope needs any more.
func (a *API) pruneEscrowShares(ctx context.Context, ten *store.Tenant) error {
	users, err := a.tenantUsers(ctx, ten.ID)
	if err != nil {
		return err
	}
	if len(custodiansOf(users, ten.EscrowPublicKey).Waiting) > 0 {
		return nil // the former key may come back
	}
	needed := map[string]bool{string(ten.EscrowPublicKey): true}
	for _, u := range users {
		if len(u.EscrowEnvelope) > 0 {
			needed[string(u.EscrowEnvelopeKey)] = true
		}
	}
	keep := func(u *store.UserRecord) []escrowShare {
		var out []escrowShare
		for _, s := range escrowShares(u) {
			if needed[string(s.Key)] {
				out = append(out, s)
			}
		}
		return out
	}
	for i := range users {
		if len(keep(&users[i])) == len(escrowShares(&users[i])) {
			continue
		}
		if _, err := a.changeUser(ctx, ten.ID, users[i].ID, func(u *store.UserRecord) error {
			setEscrowShares(u, keep(u))
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

func (a *API) escrowAudit(r *http.Request, sess session.Session, action string, extra map[string]any) store.AuditEvent {
	e := a.mutationAudit(r, sess, action, "tenant", string(sess.TenantID))
	meta := map[string]any{"actor_username": sess.Username}
	for k, v := range extra {
		meta[k] = v
	}
	e.Metadata, _ = json.Marshal(meta)
	return e
}

// handleEscrowPubKey sets the first escrow key of a tenant.
func (a *API) handleEscrowPubKey(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var body struct {
		newEscrowKey
		reauthProof
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	a.recoveryMu.Lock()
	defer a.recoveryMu.Unlock()
	ten, err := a.App.Vault.GetTenant(r.Context(), sess.TenantID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	if ten.RecoveryMode != "admin_escrow" {
		writeErr(w, http.StatusConflict, "Der Escrow-Schlüssel wird nur im Modus Admin-Escrow verwendet.")
		return
	}
	if len(ten.EscrowPublicKey) > 0 {
		writeErr(w, http.StatusConflict, "escrow public key already set; use replace ceremony")
		return
	}
	if !a.confirmAdmin(w, r, sess, body.reauthProof, "Der Escrow-Schlüssel wird gespeichert.") {
		return
	}
	names, ok := a.storeEscrowKey(w, r, sess, ten, body.newEscrowKey)
	if !ok || !a.appendAuditStrict(w, r, a.escrowAudit(r, sess, "escrow.pubkey_set", map[string]any{"custodians": names, "k": body.K})) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// replacePending returns nil if no ceremony is running. The caller holds recoveryMu.
func (a *API) replacePending(id store.TenantID) *escrowReplacePending {
	p, ok := a.escrowReplace[id]
	if !ok {
		return nil
	}
	if time.Now().After(p.Expires) {
		delete(a.escrowReplace, id)
		return nil
	}
	return &p
}

func userNames(users []store.UserRecord) []string {
	out := []string{}
	for _, u := range users {
		out = append(out, u.Username)
	}
	return out
}

func releaseList(releases map[store.UserID][]byte) []string {
	out := []string{}
	for _, s := range releases {
		out = append(out, base64.StdEncoding.EncodeToString(s))
	}
	return out
}

func (a *API) handleEscrowState(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	a.recoveryMu.Lock()
	defer a.recoveryMu.Unlock()
	ten, err := a.App.Vault.GetTenant(r.Context(), sess.TenantID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	users, err := a.tenantUsers(r.Context(), sess.TenantID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	c := custodiansOf(users, ten.EscrowPublicKey)
	active, trash, err := a.App.Vault.SecretCounts(r.Context(), ten.ID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	total, deposited, pendingKits, blocked, disabled := 0, 0, 0, 0, 0
	limited := 0
	for i := range users {
		u := &users[i]
		if !canHoldShare(u) {
			if u.Status == "disabled" && u.OnboardedAt != nil {
				disabled++
			}
			continue
		}
		total++
		if escrowCurrent(u, ten) {
			deposited++
		}
		pending := kitPending(ten, u)
		if pending {
			pendingKits++
		}
		if c.K > 0 && len(c.Waiting) == 0 && !c.canRecoverWithout(u.ID) {
			limited++
			if pending {
				blocked++
			}
		}
	}
	outdated := 0
	if ten.RecoveryMode == "admin_escrow" {
		outdated = total - deposited
	}
	available := 0
	for _, holder := range c.Holders {
		if !shareFor(&holder, ten.EscrowPublicKey).Waiting {
			available++
		}
	}
	out := map[string]any{
		"escrow_allowed": ten.EscrowAllowed, "active_secrets": active, "trashed_secrets": trash,
		"vaults": total, "deposited": deposited, "disabled_vaults": disabled, "available": available,
		"pending_kits": pendingKits, "blocked_kits": blocked, "limited_vaults": limited,
		"recovery_mode": ten.RecoveryMode, "has_key": len(ten.EscrowPublicKey) > 0,
		"legacy": len(ten.EscrowPublicKey) > 0 && c.K == 0, "k": c.K, "n": c.N,
		"custodians": userNames(c.Holders), "lost": userNames(c.Lost), "outdated": outdated,
		"waiting": userNames(c.Waiting), "by": c.By, "has_former_key": len(c.Prev) > 0,
		"public_key_b64": base64.StdEncoding.EncodeToString(ten.EscrowPublicKey),
		"replace":        nil,
	}
	if p := a.replacePending(sess.TenantID); p != nil {
		rep := map[string]any{
			"by": p.ByName, "mine": p.By == sess.UserID, "expires_at": p.Expires.UTC(),
			"have": c.available(p.By, p.Releases), "need": c.K,
		}
		if p.By == sess.UserID {
			env, err := cryptocore.SealDataKeyForRecipient(p.Challenge, ten.EscrowPublicKey, 1)
			if err != nil {
				writeInternal(w, err)
				return
			}
			rep["challenge"] = challengeOut(env)
			rep["escrow_public_key_b64"] = base64.StdEncoding.EncodeToString(ten.EscrowPublicKey)
			rep["releases"] = releaseList(p.Releases)
			rep["recipient_key_b64"] = base64.StdEncoding.EncodeToString(p.ByKey)
		}
		out["replace"] = rep
	}
	writeJSON(w, http.StatusOK, out)
}

func challengeOut(env cryptocore.Envelope) map[string]any {
	return map[string]any{
		"ephemeral_pub_b64": base64.StdEncoding.EncodeToString(env.EphemeralPub),
		"nonce_b64":         base64.StdEncoding.EncodeToString(env.Nonce),
		"wrapped_dk_b64":    base64.StdEncoding.EncodeToString(env.Ciphertext),
	}
}

// handleEscrowReplaceBegin starts a replacement. It ends with the proof that
// enough shares of the current key were joined.
func (a *API) handleEscrowReplaceBegin(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var body reauthProof
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	a.recoveryMu.Lock()
	defer a.recoveryMu.Unlock()
	ten, err := a.App.Vault.GetTenant(r.Context(), sess.TenantID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	if len(ten.EscrowPublicKey) != 32 {
		writeErr(w, http.StatusConflict, "no escrow public key to replace")
		return
	}
	if p := a.replacePending(sess.TenantID); p != nil && p.By != sess.UserID {
		writeErr(w, http.StatusConflict, p.ByName+" ersetzt den Escrow-Schlüssel gerade.")
		return
	}
	u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "user missing")
		return
	}
	if !a.confirmIdentity(w, r, u, body.Code, body.Password, "Der Escrow-Schlüssel wird ersetzt.") {
		return
	}
	users, err := a.tenantUsers(r.Context(), sess.TenantID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	if len(custodiansOf(users, ten.EscrowPublicKey).Waiting) > 0 {
		writeErr(w, http.StatusConflict, "Es haben noch nicht alle Verwahrer angenommen. Bitte warten oder den neuen Schlüssel zurückziehen.")
		return
	}
	challenge := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, challenge); err != nil {
		writeErr(w, http.StatusInternalServerError, "challenge")
		return
	}
	env, err := cryptocore.SealDataKeyForRecipient(challenge, ten.EscrowPublicKey, 1)
	if err != nil {
		writeInternal(w, err)
		return
	}
	p := escrowReplacePending{
		Challenge: challenge, Expires: time.Now().Add(escrowReplaceTTL),
		By: u.ID, ByName: u.Username, ByKey: u.PublicKey, Releases: map[store.UserID][]byte{},
	}
	a.escrowReplace[sess.TenantID] = p
	if !a.appendAuditStrict(w, r, a.escrowAudit(r, sess, "escrow.replace_begin", nil)) {
		delete(a.escrowReplace, sess.TenantID)
		return
	}
	for _, h := range custodiansOf(users, ten.EscrowPublicKey).Holders {
		if h.ID != u.ID {
			a.mailRecovery(h, "TeamVault: Ihr Escrow-Share wird gebraucht",
				u.Username+" möchte den Escrow-Schlüssel ersetzen. Bitte melden Sie sich in TeamVault an und geben Sie Ihren Share frei, nachdem Sie persönlich oder am Telefon nachgefragt haben.")
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"challenge": challengeOut(env), "expires_at": p.Expires.UTC()})
}

func (a *API) handleEscrowReplaceCancel(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	a.recoveryMu.Lock()
	defer a.recoveryMu.Unlock()
	if a.replacePending(sess.TenantID) != nil {
		delete(a.escrowReplace, sess.TenantID)
		if !a.appendAuditStrict(w, r, a.escrowAudit(r, sess, "escrow.replace_cancel", nil)) {
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (a *API) handleEscrowReplaceFinish(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var body struct {
		ChallengeB64 string `json:"challenge_b64"`
		newEscrowKey
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	opened, err := b64(body.ChallengeB64)
	if err != nil || len(opened) != 32 {
		writeErr(w, http.StatusBadRequest, "invalid challenge")
		return
	}
	a.recoveryMu.Lock()
	defer a.recoveryMu.Unlock()
	p := a.replacePending(sess.TenantID)
	if p == nil || p.By != sess.UserID {
		writeErr(w, http.StatusConflict, "no active replace ceremony")
		return
	}
	if subtle.ConstantTimeCompare(opened, p.Challenge) != 1 {
		writeErr(w, http.StatusForbidden, "challenge mismatch")
		return
	}
	ten, err := a.App.Vault.GetTenant(r.Context(), sess.TenantID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	names, ok := a.storeEscrowKey(w, r, sess, ten, body.newEscrowKey)
	if !ok {
		return
	}
	delete(a.escrowReplace, sess.TenantID)
	if err := a.pruneEscrowShares(r.Context(), ten); err != nil {
		writeInternal(w, err)
		return
	}
	if !a.appendAuditStrict(w, r, a.escrowAudit(r, sess, "escrow.pubkey_replaced", map[string]any{"custodians": names, "k": body.K})) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// shareCase is something the caller is asked to release a share for.
type shareCase struct {
	kind      string // recovery | replace
	id        store.UserID
	name      string
	recipient store.UserID
	recName   string
	recKey    []byte
	checkKey  []byte // its check code is compared in person
	escrowKey []byte
	released  bool
	expires   time.Time
}

// shareCases lists the open cases u has a share for. The caller holds recoveryMu.
func (a *API) shareCases(ten *store.Tenant, users []store.UserRecord, u *store.UserRecord) []shareCase {
	var out []shareCase
	if p := a.replacePending(ten.ID); p != nil && p.By != u.ID && shareFor(u, ten.EscrowPublicKey) != nil {
		out = append(out, shareCase{
			kind: "replace", id: p.By, name: p.ByName, recipient: p.By, recName: p.ByName, recKey: p.ByKey,
			checkKey: p.ByKey, escrowKey: ten.EscrowPublicKey, released: len(p.Releases[u.ID]) > 0, expires: p.Expires,
		})
	}
	for i := range users {
		t := &users[i]
		q := pendingRecovery(t)
		if q == nil || q.status() != "approved" || t.Status == "disabled" || t.ID == u.ID || q.ApprovedBy == u.ID || shareFor(u, t.EscrowEnvelopeKey) == nil {
			continue
		}
		out = append(out, shareCase{
			kind: "recovery", id: t.ID, name: t.Username, recipient: q.ApprovedBy, recName: q.ApprovedByName, recKey: q.ApprovedKey,
			checkKey: q.PublicKey, escrowKey: t.EscrowEnvelopeKey, released: len(q.Releases[u.ID]) > 0, expires: q.ExpiresAt,
		})
	}
	return out
}

func (a *API) handleOwnShares(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	a.recoveryMu.Lock()
	defer a.recoveryMu.Unlock()
	ten, e1 := a.App.Vault.GetTenant(r.Context(), sess.TenantID)
	u, e2 := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	users, e3 := a.tenantUsers(r.Context(), sess.TenantID)
	if e1 != nil || e2 != nil || e3 != nil {
		writeErr(w, http.StatusInternalServerError, "escrow shares unavailable")
		return
	}
	enc := base64.StdEncoding.EncodeToString
	shares, cases := []map[string]any{}, []map[string]any{}
	for _, s := range escrowShares(u) {
		out := map[string]any{"escrow_public_key_b64": enc(s.Key), "sealed_b64": enc(s.Sealed)}
		if s.Waiting && string(s.Key) == string(ten.EscrowPublicKey) {
			out["waiting"], out["by"], out["k"] = true, s.By, s.K
			out["custodians"] = custodianNames(users, s.Key)
		}
		shares = append(shares, out)
	}
	for _, c := range a.shareCases(ten, users, u) {
		cases = append(cases, map[string]any{
			"kind": c.kind, "id": c.id, "name": c.name, "recipient_id": c.recipient, "recipient_name": c.recName,
			"recipient_key_b64": enc(c.recKey), "check_key_b64": enc(c.checkKey), "escrow_public_key_b64": enc(c.escrowKey),
			"released": c.released, "expires_at": c.expires.UTC(),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"shares": shares, "cases": cases})
}

// handleShareRelease passes the caller's share, sealed for the admin in charge, on.
func (a *API) handleShareRelease(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var body struct {
		Kind         string `json:"kind"`
		ID           string `json:"id"`
		CheckKey     string `json:"check_key_b64"`
		RecipientKey string `json:"recipient_key_b64"`
		Sealed       string `json:"sealed_b64"`
		reauthProof
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	sealed, err := b64(body.Sealed)
	if err != nil || len(sealed) <= 32+24+16 || len(sealed) > maxSealedShare {
		writeErr(w, http.StatusBadRequest, "invalid share")
		return
	}
	a.recoveryMu.Lock()
	defer a.recoveryMu.Unlock()
	ten, e1 := a.App.Vault.GetTenant(r.Context(), sess.TenantID)
	u, e2 := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	users, e3 := a.tenantUsers(r.Context(), sess.TenantID)
	if e1 != nil || e2 != nil || e3 != nil {
		writeErr(w, http.StatusInternalServerError, "escrow shares unavailable")
		return
	}
	enc := base64.StdEncoding.EncodeToString
	var found *shareCase
	for _, c := range a.shareCases(ten, users, u) {
		if c.kind == body.Kind && string(c.id) == body.ID && enc(c.checkKey) == body.CheckKey && enc(c.recKey) == body.RecipientKey {
			found = &c
			break
		}
	}
	if found == nil {
		writeErr(w, http.StatusConflict, "Diese Anfrage gibt es nicht mehr, oder sie wurde neu gestellt. Bitte die Seite neu laden.")
		return
	}
	if !a.confirmIdentity(w, r, u, body.Code, body.Password, "Ihr Escrow-Share wird freigegeben.") {
		return
	}
	if found.kind == "replace" {
		a.escrowReplace[ten.ID].Releases[u.ID] = sealed
	} else {
		t, err := a.App.Vault.GetUser(r.Context(), ten.ID, found.id)
		if err != nil {
			writeErr(w, http.StatusNotFound, "user not found")
			return
		}
		q := pendingRecovery(t)
		if q == nil {
			writeErr(w, http.StatusConflict, "no open recovery request")
			return
		}
		if q.Releases == nil {
			q.Releases = map[store.UserID][]byte{}
		}
		q.Releases[u.ID] = sealed
		if !a.storeOK(w, a.saveRecovery(r, t, q)) {
			return
		}
	}
	if !a.appendAuditStrict(w, r, a.escrowAudit(r, sess, "escrow.share_release", map[string]any{
		"kind": found.kind, "target_username": found.name, "recipient": found.recName,
	})) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// handleEscrowDeposit stores the caller's private key for the current escrow
// key. The client calls it after unlocking when the copy is missing or belongs
// to a former key. A current copy cannot be overwritten this way.
func (a *API) handleEscrowDeposit(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var body struct {
		Envelope  string `json:"escrow_envelope_b64"`
		UserKey   string `json:"user_public_key_b64"`
		EscrowKey string `json:"escrow_public_key_b64"`
		reauthProof
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	env, err := b64(body.Envelope)
	if err != nil || len(env) != escrowEnvelopeLen {
		writeErr(w, http.StatusBadRequest, "invalid escrow envelope")
		return
	}
	a.recoveryMu.Lock()
	defer a.recoveryMu.Unlock()
	ten, e1 := a.tenantWithActiveKey(r.Context(), sess.TenantID)
	u, e2 := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	if e1 != nil || e2 != nil {
		writeErr(w, http.StatusInternalServerError, "user missing")
		return
	}
	if ten.RecoveryMode != "admin_escrow" || len(ten.EscrowPublicKey) != 32 || base64.StdEncoding.EncodeToString(ten.EscrowPublicKey) != body.EscrowKey ||
		escrowCurrent(u, ten) || pendingRecovery(u) != nil {
		writeErr(w, http.StatusConflict, "no new escrow copy needed")
		return
	}
	before := *u
	migrating := kitPending(ten, u)
	if (migrating || body.UserKey != "") && (!canHoldShare(u) || body.UserKey != base64.StdEncoding.EncodeToString(u.PublicKey)) {
		writeErr(w, http.StatusConflict, "Der Vault-Schlüssel hat sich geändert. Bitte neu entsperren.")
		return
	}
	if migrating {
		users, err := a.tenantUsers(r.Context(), ten.ID)
		if err != nil {
			writeInternal(w, err)
			return
		}
		if !custodiansOf(users, ten.EscrowPublicKey).canRecoverWithout(u.ID) {
			writeErr(w, http.StatusConflict, "Die Wiederherstellung ist noch nicht möglich. Das Recovery-Kit bleibt gültig.")
			return
		}
		if isAPIKeySession(sess) {
			writeErr(w, http.StatusForbidden, "not available for API keys")
			return
		}
		if !a.confirmIdentity(w, r, u, body.Code, body.Password, "Der Vault-Schlüssel wird hinterlegt. Das bisherige Recovery-Kit wird dadurch ungültig.") {
			return
		}
		u.EncryptedPrivateKeyRecovery = nil
	}
	u.EscrowEnvelope, u.EscrowEnvelopeKey = env, ten.EscrowPublicKey
	event := a.userAudit(r, sess, "escrow.deposit", *u, map[string]any{"kit_replaced": migrating})
	if !a.storeOK(w, a.App.Vault.UpdateUserWithAudit(r.Context(), before, *u, event)) {
		return
	}
	if !migrating {
		if err := a.pruneEscrowShares(r.Context(), ten); err != nil {
			writeInternal(w, err)
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func escrowCurrent(u *store.UserRecord, ten *store.Tenant) bool {
	return len(u.EscrowEnvelope) == escrowEnvelopeLen && len(ten.EscrowPublicKey) == 32 && string(u.EscrowEnvelopeKey) == string(ten.EscrowPublicKey)
}
