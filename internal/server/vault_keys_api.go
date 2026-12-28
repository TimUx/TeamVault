package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"time"

	"github.com/teamvault/teamvault/internal/cryptocore"
	"github.com/teamvault/teamvault/internal/store"
)

// Only existing kit users transition individually. No background job or
// second copy of the user's vault key is needed to start the migration.
func kitPending(ten *store.Tenant, u *store.UserRecord) bool {
	return ten != nil && ten.RecoveryMode == "admin_escrow" && u.OnboardedAt != nil &&
		len(u.EncryptedPrivateKeyRecovery) > 40 && len(u.EscrowEnvelope) == 0
}

func (a *API) handleVaultStatus(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	ten, _ := a.App.Vault.GetTenant(r.Context(), sess.TenantID)
	out := map[string]any{
		"onboarded": u.OnboardedAt != nil, "recovery_mode": "",
		"escrow_allowed": false, "has_escrow_pubkey": false, "escrow_public_key_b64": "",
	}
	if ten != nil {
		out["recovery_mode"] = ten.RecoveryMode
		out["kit_pending"] = kitPending(ten, u)
		out["escrow_allowed"] = ten.EscrowAllowed
		if len(ten.EscrowPublicKey) > 0 {
			users, err := a.tenantUsers(r.Context(), sess.TenantID)
			if err != nil {
				writeInternal(w, err)
				return
			}
			c := custodiansOf(users, ten.EscrowPublicKey)
			if len(c.Waiting) > 0 || (kitPending(ten, u) && !c.canRecoverWithout(u.ID)) {
				ten.EscrowPublicKey = nil // not to be used yet
			} else {
				out["escrow_k"], out["escrow_custodians"] = c.K, custodianNames(users, ten.EscrowPublicKey)
			}
		}
		out["has_escrow_pubkey"] = len(ten.EscrowPublicKey) > 0
		out["escrow_public_key_b64"] = base64.StdEncoding.EncodeToString(ten.EscrowPublicKey)
		out["escrow_deposit_needed"] = ten.RecoveryMode == "admin_escrow" && len(ten.EscrowPublicKey) == 32 && u.OnboardedAt != nil && !escrowCurrent(u, ten)
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) handleCryptoParams(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, newKeyParams(a.bundle().Argon2))
}

type onboardReq struct {
	RecoveryMode                string                  `json:"recovery_mode"`
	PublicKey                   string                  `json:"public_key_b64"`
	EncryptedPrivateKey         string                  `json:"encrypted_private_key_b64"`
	EncryptedPrivateKeyNonce    string                  `json:"encrypted_private_key_nonce_b64"`
	Salt                        string                  `json:"salt_b64"`
	EncryptedPrivateKeyRecovery string                  `json:"encrypted_private_key_recovery_b64"`
	RecoveryNonce               string                  `json:"recovery_nonce_b64"`
	RecoverySalt                string                  `json:"recovery_salt_b64"`
	EscrowEnvelope              string                  `json:"escrow_envelope_b64"`
	EscrowKey                   string                  `json:"escrow_public_key_b64"` // the envelope is sealed for
	Argon2                      cryptocore.Argon2Params `json:"argon2"`
	reauthProof                                         // change-master only
}

func (a *API) handleVaultOnboard(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var req onboardReq
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	a.recoveryMu.Lock()
	defer a.recoveryMu.Unlock()
	u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	if u.OnboardedAt != nil {
		writeErr(w, http.StatusConflict, "already onboarded")
		return
	}
	ten, err := a.tenantWithActiveKey(r.Context(), sess.TenantID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	if req.RecoveryMode != "" && req.RecoveryMode != ten.RecoveryMode {
		writeErr(w, http.StatusConflict, "Der Recovery-Modus hat sich geändert. Bitte neu laden.")
		return
	}
	if !checkSealParams(w, req.Argon2) {
		return
	}
	pub, err := b64(req.PublicKey)
	if err != nil || len(pub) != 32 {
		writeErr(w, http.StatusBadRequest, "invalid public key")
		return
	}
	ct, err := b64(req.EncryptedPrivateKey)
	nonce, err2 := b64(req.EncryptedPrivateKeyNonce)
	salt, err3 := b64(req.Salt)
	if err != nil || err2 != nil || err3 != nil || len(nonce) != 24 || len(salt) != 16 {
		writeErr(w, http.StatusBadRequest, "invalid sealed private key")
		return
	}
	// Pack sealed key as salt|nonce|ciphertext for storage simplicity
	sealed := append(append(append([]byte{}, salt...), nonce...), ct...)
	before := *u
	u.PublicKey = pub
	u.EncryptedPrivateKey = sealed

	switch ten.RecoveryMode {
	case "user_kit", "":
		rct, e1 := b64(req.EncryptedPrivateKeyRecovery)
		rn, e2 := b64(req.RecoveryNonce)
		rs, e3 := b64(req.RecoverySalt)
		if e1 != nil || e2 != nil || e3 != nil {
			writeErr(w, http.StatusBadRequest, "recovery kit material required")
			return
		}
		u.EncryptedPrivateKeyRecovery = append(append(append([]byte{}, rs...), rn...), rct...)
	case "admin_escrow":
		if !setEscrowEnvelope(w, u, ten, req) {
			return
		}
	}
	now := time.Now().UTC()
	u.OnboardedAt = &now
	u.Status = "active"
	u.KdfParamsJSON = argonParamsJSON(req.Argon2)
	if !a.saveUser(w, r, before, u) {
		return
	}
	meta, _ := json.Marshal(map[string]string{"actor_username": u.Username})
	_ = a.App.Vault.AppendAudit(r.Context(), store.AuditEvent{
		ID: newID("aud"), TenantID: u.TenantID, ActorID: string(u.ID), IP: a.clientIP(r),
		Action: "vault.onboard", ResourceType: "user", ResourceID: string(u.ID), CreatedAt: now,
		Metadata: meta,
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (a *API) handleVaultKeys(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	if err != nil || u.OnboardedAt == nil {
		writeErr(w, http.StatusForbidden, "vault onboarding required")
		return
	}
	if len(u.EncryptedPrivateKey) < 16+24 {
		writeErr(w, http.StatusInternalServerError, "corrupt key blob")
		return
	}
	salt, nonce, ct := u.EncryptedPrivateKey[:16], u.EncryptedPrivateKey[16:40], u.EncryptedPrivateKey[40:]
	params, stored := userArgonParams(*u, a.bundle().Argon2)
	out := map[string]any{
		"public_key_b64":                  base64.StdEncoding.EncodeToString(u.PublicKey),
		"salt_b64":                        base64.StdEncoding.EncodeToString(salt),
		"encrypted_private_key_nonce_b64": base64.StdEncoding.EncodeToString(nonce),
		"encrypted_private_key_b64":       base64.StdEncoding.EncodeToString(ct),
		"argon2":                          params,
		"kdf_params_stored":               stored,
	}
	ten, terr := a.App.Vault.GetTenant(r.Context(), sess.TenantID)
	if terr != nil {
		writeInternal(w, terr)
		return
	}
	if ten != nil && (ten.RecoveryMode == "" || ten.RecoveryMode == "user_kit" || kitPending(ten, u)) &&
		len(u.EncryptedPrivateKeyRecovery) >= 16+24 {
		rs, rn, rct := u.EncryptedPrivateKeyRecovery[:16], u.EncryptedPrivateKeyRecovery[16:40], u.EncryptedPrivateKeyRecovery[40:]
		out["recovery_salt_b64"] = base64.StdEncoding.EncodeToString(rs)
		out["recovery_nonce_b64"] = base64.StdEncoding.EncodeToString(rn)
		out["encrypted_private_key_recovery_b64"] = base64.StdEncoding.EncodeToString(rct)
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) handlePersistKDFParams(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	if u.KdfParamsJSON != "" {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "stored": true})
		return
	}
	var body struct {
		Argon2 cryptocore.Argon2Params `json:"argon2"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	js := argonParamsJSON(body.Argon2)
	if js == "" {
		writeErr(w, http.StatusBadRequest, "argon2 params required")
		return
	}
	before := *u
	u.KdfParamsJSON = js
	if !a.saveUser(w, r, before, u) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "stored": true})
}

// setEscrowEnvelope takes over the private key sealed for the escrow key. A
// client leaves it out while there is no key or its user has not confirmed it;
// it then deposits the envelope later, and until then a present one stays.
func setEscrowEnvelope(w http.ResponseWriter, u *store.UserRecord, ten *store.Tenant, req onboardReq) bool {
	if req.EscrowKey == "" && req.EscrowEnvelope == "" {
		return true
	}
	// A page from before the update does not name the key; its envelope may be
	// sealed for a former one.
	if req.EscrowKey != base64.StdEncoding.EncodeToString(ten.EscrowPublicKey) {
		writeErr(w, http.StatusConflict, "Der Escrow-Schlüssel wurde geändert. Bitte die Seite neu laden und noch einmal versuchen.")
		return false
	}
	u.EscrowEnvelope, u.EscrowEnvelopeKey = nil, nil
	if len(ten.EscrowPublicKey) == 0 {
		return true
	}
	env, err := b64(req.EscrowEnvelope)
	if err != nil || len(env) != escrowEnvelopeLen {
		writeErr(w, http.StatusBadRequest, "escrow envelope required")
		return false
	}
	u.EscrowEnvelope, u.EscrowEnvelopeKey = env, ten.EscrowPublicKey
	return true
}

// handleChangeMaster stores newly sealed private-key material after a client-side master-password change.
// Public key stays the same; server never sees the master password or plaintext SK.
// applySealedKeys takes over a private key sealed by the client, together with
// its recovery material. It has answered the request when it returns false.
func applySealedKeys(w http.ResponseWriter, u *store.UserRecord, ten *store.Tenant, req onboardReq) bool {
	if !checkSealParams(w, req.Argon2) {
		return false
	}
	ct, err := b64(req.EncryptedPrivateKey)
	nonce, err2 := b64(req.EncryptedPrivateKeyNonce)
	salt, err3 := b64(req.Salt)
	if err != nil || err2 != nil || err3 != nil || len(nonce) != 24 || len(salt) != 16 {
		writeErr(w, http.StatusBadRequest, "invalid sealed private key")
		return false
	}
	u.EncryptedPrivateKey = append(append(append([]byte{}, salt...), nonce...), ct...)
	u.RecoveryRequestJSON = "" // finished or no longer needed

	// A master-password change or key renewal may not silently retire the
	// fallback kit. Only the dedicated, confirmed deposit can do that.
	pending := kitPending(ten, u)
	switch {
	case pending || ten.RecoveryMode == "user_kit" || ten.RecoveryMode == "":
		rct, e1 := b64(req.EncryptedPrivateKeyRecovery)
		rn, e2 := b64(req.RecoveryNonce)
		rs, e3 := b64(req.RecoverySalt)
		if pending && (len(rct) != 48 || len(rn) != 24 || len(rs) != 16 || req.EscrowEnvelope != "") {
			writeErr(w, http.StatusConflict, "Bis zur Hinterlegung ist ein Recovery-Kit erforderlich. Bitte neu laden.")
			return false
		}
		if e1 != nil || e2 != nil || e3 != nil {
			writeErr(w, http.StatusBadRequest, "recovery kit material required")
			return false
		}
		u.EncryptedPrivateKeyRecovery = append(append(append([]byte{}, rs...), rn...), rct...)
	case ten.RecoveryMode == "admin_escrow":
		if req.EncryptedPrivateKeyRecovery != "" {
			writeErr(w, http.StatusConflict, "Das Recovery-Kit wurde bereits abgelöst. Bitte neu laden.")
			return false
		}
		if !setEscrowEnvelope(w, u, ten, req) {
			return false
		}
	}
	u.KdfParamsJSON = argonParamsJSON(req.Argon2)
	return true
}

func (a *API) handleChangeMaster(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var req onboardReq
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// See handleRenewKeys.
	a.recoveryMu.Lock()
	defer a.recoveryMu.Unlock()
	u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	ten, err := a.tenantWithActiveKey(r.Context(), sess.TenantID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	if !a.confirmIdentity(w, r, u, req.Code, req.Password, "Das Master-Passwort wird geändert.") {
		return
	}
	action := "vault.change_master"
	if q := pendingRecovery(u); q != nil && q.status() == "ready" {
		action = "recovery.finish"
	}
	before := *u
	if !applySealedKeys(w, u, ten, req) {
		return
	}
	event := store.AuditEvent{
		ID: newID("aud"), TenantID: sess.TenantID, ActorID: string(sess.UserID),
		Action: action, ResourceType: "user", ResourceID: string(sess.UserID),
		IP: a.clientIP(r), CreatedAt: time.Now().UTC(),
	}
	if !a.storeOK(w, a.App.Vault.UpdateUserWithAudit(r.Context(), before, *u, event)) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (a *API) handleAdminRecovery(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	if !hasRole(sess.Roles, "tenant_admin") && !hasRole(sess.Roles, "platform_admin") {
		writeErr(w, http.StatusForbidden, "admin required")
		return
	}
	var body struct {
		RecoveryMode  string `json:"recovery_mode"`
		EscrowAllowed bool   `json:"escrow_allowed"`
		Confirm       string `json:"confirm"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ten, err := a.App.Vault.GetTenant(r.Context(), sess.TenantID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	if body.RecoveryMode != "user_kit" && body.RecoveryMode != "admin_escrow" {
		writeErr(w, http.StatusBadRequest, "invalid mode")
		return
	}
	// A separate confirmation keeps stale clients from accidentally opting
	// an existing organization into managed recovery.
	if body.Confirm == "MIGRATE" {
		if ten.RecoveryMode != "user_kit" || body.RecoveryMode != "admin_escrow" {
			writeErr(w, http.StatusConflict, "Migration nur von persönlichen Kits zu Admin-Escrow möglich. Bitte neu laden.")
			return
		}
		if !a.confirmRequest(w, r, sess, "Admin-Escrow wird ohne Zurücksetzen der Vaults eingerichtet.") {
			return
		}
		a.recoveryMu.Lock()
		defer a.recoveryMu.Unlock()
		event := a.escrowAudit(r, sess, "tenant.escrow_migration", nil)
		if !a.storeOK(w, a.App.Vault.MigrateToEscrow(r.Context(), event)) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "re_onboarded": 0, "recovery_mode": "admin_escrow"})
		return
	}
	modeChanged := ten.RecoveryMode != body.RecoveryMode
	if modeChanged && body.Confirm != "REONBOARD" {
		writeErr(w, http.StatusBadRequest, "confirm must be REONBOARD when changing recovery mode")
		return
	}
	reason := "Die Escrow-Erlaubnis wird gespeichert."
	if modeChanged {
		reason = "Der Recovery-Modus wird geändert. Alle Vault-Schlüssel werden zurückgesetzt."
	}
	if !a.confirmRequest(w, r, sess, reason) {
		return
	}
	a.recoveryMu.Lock()
	defer a.recoveryMu.Unlock()
	current, err := a.App.Vault.GetTenant(r.Context(), sess.TenantID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	if current.RecoveryMode != ten.RecoveryMode {
		writeErr(w, http.StatusConflict, "Der Recovery-Modus hat sich geändert. Bitte neu laden.")
		return
	}
	ten = current
	if modeChanged {
		active, trash, err := a.App.Vault.SecretCounts(r.Context(), ten.ID)
		if err != nil {
			writeInternal(w, err)
			return
		}
		if active+trash > 0 {
			writeErr(w, http.StatusConflict, "cannot change recovery mode while tenant has secrets (including the trash)")
			return
		}
	}
	before := *ten
	ten.RecoveryMode = body.RecoveryMode
	ten.EscrowAllowed = body.EscrowAllowed
	if body.RecoveryMode == "admin_escrow" {
		ten.EscrowAllowed = true
	}
	if modeChanged {
		// The custodians lose their vault keys, and with them the shares and the key directory.
		ten.EscrowPublicKey, ten.DirectoryJSON = nil, ""
		delete(a.escrowReplace, ten.ID)
	}
	if !a.storeOK(w, a.App.Vault.UpdateTenant(r.Context(), before, *ten)) {
		return
	}
	reOnboarded := 0
	if modeChanged {
		users, err := a.App.Vault.ListUsers(r.Context(), ten.ID, store.UserQuery{Limit: 10000})
		if err != nil {
			writeInternal(w, err)
			return
		}
		for _, u := range users {
			if _, err := a.changeUser(r.Context(), ten.ID, u.ID, func(u *store.UserRecord) error {
				u.OnboardedAt = nil
				u.Status = "pending_onboarding"
				u.PublicKey = nil
				u.EncryptedPrivateKey = nil
				u.EncryptedPrivateKeyRecovery = nil
				u.EscrowEnvelope, u.EscrowEnvelopeKey, u.EscrowSharesJSON = nil, nil, ""
				u.RecoveryRequestJSON = ""
				return nil
			}); err != nil {
				writeFailure(w, "Ein Benutzer konnte nicht zurückgesetzt werden.", err)
				return
			}
			reOnboarded++
		}
		if !a.appendAuditStrict(w, r, store.AuditEvent{
			TenantID: ten.ID, ActorID: string(sess.UserID),
			Action: "tenant.recovery_mode_change", ResourceType: "tenant", ResourceID: string(ten.ID),
		}) {
			return
		}
	} else {
		if !a.appendAuditStrict(w, r, store.AuditEvent{
			TenantID: ten.ID, ActorID: string(sess.UserID),
			Action: "tenant.recovery_settings", ResourceType: "tenant", ResourceID: string(ten.ID),
		}) {
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "re_onboarded": reOnboarded})
}
