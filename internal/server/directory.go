package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"

	"github.com/teamvault/teamvault/internal/auth/session"
	"github.com/teamvault/teamvault/internal/keydir"
	"github.com/teamvault/teamvault/internal/store"
)

// keyDirectory is a tenant's list of signed vault keys. The server only stores
// it: the signing key is created in an admin's browser and arrives sealed for
// the vaults of the admins who may sign. Clients check the signatures.
type keyDirectory struct {
	PublicKey  string            `json:"public_key_b64"` // Ed25519
	Signatures map[string]string `json:"signatures"`     // user ID → signature
	Holders    map[string]string `json:"holders"`        // user ID → signing key sealed for the user
}

const maxSealedDirectoryKey = 512

func loadDirectory(t *store.Tenant) keyDirectory {
	var d keyDirectory
	_ = json.Unmarshal([]byte(t.DirectoryJSON), &d)
	if d.Signatures == nil {
		d.Signatures = map[string]string{}
	}
	if d.Holders == nil {
		d.Holders = map[string]string{}
	}
	return d
}

func (a *API) handleDirectory(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	t, err := a.App.Vault.GetTenant(r.Context(), sess.TenantID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	d := loadDirectory(t)
	holders := make([]string, 0, len(d.Holders))
	for id := range d.Holders {
		holders = append(holders, id)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"public_key_b64": d.PublicKey, "signatures": d.Signatures, "holders": holders,
		"own_sealed_b64": d.Holders[string(sess.UserID)],
	})
}

// changeDirectory lets change edit the caller's directory and stores it with an
// audit entry. change answers the request itself when it returns false.
func (a *API) changeDirectory(w http.ResponseWriter, r *http.Request, action string, change func(sess session.Session, d *keyDirectory) (map[string]any, bool)) {
	sess, _ := a.sessionFrom(r)
	a.recoveryMu.Lock()
	defer a.recoveryMu.Unlock()
	t, err := a.App.Vault.GetTenant(r.Context(), sess.TenantID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	d := loadDirectory(t)
	meta, ok := change(sess, &d)
	if !ok {
		return
	}
	before := *t
	raw, _ := json.Marshal(d)
	t.DirectoryJSON = string(raw)
	if !a.storeOK(w, a.App.Vault.UpdateTenant(r.Context(), before, *t)) {
		return
	}
	e := a.mutationAudit(r, sess, action, "tenant", string(t.ID))
	meta["actor_username"] = sess.Username
	e.Metadata, _ = json.Marshal(meta)
	if !a.appendAuditStrict(w, r, e) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func validSealedDirectoryKey(s string) bool {
	raw, err := b64(s)
	return err == nil && len(raw) > 32+24+16 && len(raw) <= maxSealedDirectoryKey
}

// handleDirectoryCreate stores a new signing key. Replacing one drops all
// signatures, and everybody has to compare the new key.
func (a *API) handleDirectoryCreate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		PublicKey string `json:"public_key_b64"`
		Sealed    string `json:"sealed_b64"`
		Replace   bool   `json:"replace"`
		Code      string `json:"reauth_code"`
		Password  string `json:"reauth_password"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	pub, err := b64(body.PublicKey)
	if err != nil || len(pub) != 32 || !validSealedDirectoryKey(body.Sealed) {
		writeErr(w, http.StatusBadRequest, "invalid key")
		return
	}
	sess, _ := a.sessionFrom(r)
	u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	if err != nil || !canHoldShare(u) {
		writeErr(w, http.StatusForbidden, "vault onboarding required")
		return
	}
	if !a.confirmIdentity(w, r, u, body.Code, body.Password, "Der Schlüssel des Schlüsselverzeichnisses wird angelegt oder ersetzt.") {
		return
	}
	a.changeDirectory(w, r, "directory.create", func(sess session.Session, d *keyDirectory) (map[string]any, bool) {
		if d.PublicKey != "" && !body.Replace {
			writeErr(w, http.StatusConflict, "Es gibt schon ein Schlüsselverzeichnis. Bitte die Seite neu laden.")
			return nil, false
		}
		meta := map[string]any{"fingerprint": publicKeyFingerprint(pub), "replaced": d.PublicKey != ""}
		*d = keyDirectory{PublicKey: base64.StdEncoding.EncodeToString(pub), Holders: map[string]string{string(sess.UserID): body.Sealed}}
		return meta, true
	})
}

func (a *API) handleDirectorySign(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Signatures map[string]string `json:"signatures"`
	}
	if err := readJSON(r, &body); err != nil || len(body.Signatures) == 0 {
		writeErr(w, http.StatusBadRequest, "signatures required")
		return
	}
	a.changeDirectory(w, r, "directory.sign", func(sess session.Session, d *keyDirectory) (map[string]any, bool) {
		signed := keydir.Directory{TenantID: string(sess.TenantID), PublicKeyB64: d.PublicKey, Signatures: body.Signatures}
		names := []string{}
		if sig, ok := body.Signatures[keydir.EscrowID]; ok {
			t, err := a.App.Vault.GetTenant(r.Context(), sess.TenantID)
			if err != nil || !signed.Valid(keydir.Key{UserID: keydir.EscrowID, PublicKeyB64: base64.StdEncoding.EncodeToString(t.EscrowPublicKey)}) {
				writeErr(w, http.StatusConflict, "Die Signatur passt nicht zum Escrow-Schlüssel. Bitte die Seite neu laden.")
				return nil, false
			}
			d.Signatures[keydir.EscrowID] = sig
			names = append(names, "Escrow-Schlüssel")
			delete(body.Signatures, keydir.EscrowID)
		}
		for id, sig := range body.Signatures {
			u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, store.UserID(id))
			if err != nil || !canHoldShare(u) {
				writeErr(w, http.StatusBadRequest, "user has no vault key")
				return nil, false
			}
			// Also refuses a key that was renewed since the admin compared it.
			if !signed.Valid(keydir.Key{UserID: id, PublicKeyB64: base64.StdEncoding.EncodeToString(u.PublicKey)}) {
				writeErr(w, http.StatusConflict, "Die Signatur passt nicht zum Schlüssel von "+u.Username+". Bitte die Seite neu laden.")
				return nil, false
			}
			d.Signatures[id] = sig
			names = append(names, u.Username)
		}
		return map[string]any{"users": names}, true
	})
}

// handleDirectoryHolder stores the signing key sealed for a further admin, or
// for the caller after their vault key was renewed.
func (a *API) handleDirectoryHolder(w http.ResponseWriter, r *http.Request) {
	var body struct {
		UserID string `json:"user_id"`
		Sealed string `json:"sealed_b64"`
	}
	if err := readJSON(r, &body); err != nil || !validSealedDirectoryKey(body.Sealed) {
		writeErr(w, http.StatusBadRequest, "invalid key")
		return
	}
	a.changeDirectory(w, r, "directory.holder_add", func(sess session.Session, d *keyDirectory) (map[string]any, bool) {
		if d.Holders[string(sess.UserID)] == "" {
			writeErr(w, http.StatusForbidden, "Nur wer selbst signieren darf, kann andere berechtigen.")
			return nil, false
		}
		u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, store.UserID(body.UserID))
		if err != nil || !canHoldShare(u) || !userHasRoleJSON(u.RolesJSON, "tenant_admin") && !userHasRoleJSON(u.RolesJSON, "platform_admin") {
			writeErr(w, http.StatusBadRequest, "Nur Administratoren mit eingerichtetem Vault können signieren.")
			return nil, false
		}
		d.Holders[body.UserID] = body.Sealed
		return map[string]any{"target_username": u.Username}, true
	})
}
