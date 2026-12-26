package server_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"testing"

	"github.com/teamvault/teamvault/internal/cryptocore"
	"github.com/teamvault/teamvault/internal/keydir"
	"github.com/teamvault/teamvault/internal/store"
)

// Audit S-01: the key directory can vouch for the escrow key, but only for the
// one the tenant really uses, and renewed vault keys leave no old escrow copy.
func TestEscrowKeyIsSignedAndRenewalDropsTheCopy(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		e, admin := newPolicyEnv(t, backend)
		enc := base64.StdEncoding.EncodeToString
		escrow, err := cryptocore.GenerateKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		ten, err := e.app.Vault.GetTenant(t.Context(), e.tenant())
		if err != nil {
			t.Fatal(err)
		}
		before := *ten
		ten.RecoveryMode, ten.EscrowPublicKey = "admin_escrow", escrow.Public[:]
		if err := e.app.Vault.UpdateTenant(t.Context(), before, *ten); err != nil {
			t.Fatal(err)
		}
		u, err := e.app.Vault.GetUser(t.Context(), ten.ID, store.UserID(admin.id))
		if err != nil {
			t.Fatal(err)
		}
		old := *u
		u.EscrowEnvelope, u.EscrowEnvelopeKey = make([]byte, 104), escrow.Public[:]
		if err := e.app.Vault.UpdateUser(t.Context(), old, *u); err != nil {
			t.Fatal(err)
		}

		pub, priv, _ := ed25519.GenerateKey(nil)
		if code, res := putJSONCookieStatus(t, e.url+"/api/admin/directory", map[string]any{
			"public_key_b64": enc(pub), "sealed_b64": enc(make([]byte, 120)), "reauth_password": testPW}, e.admin); code != http.StatusOK {
			t.Fatalf("directory: %d %v", code, res)
		}
		sign := func(key []byte) int {
			sig := enc(ed25519.Sign(priv, keydir.SignedMessage(string(ten.ID), keydir.EscrowID, key)))
			return e.post("/api/admin/directory/signatures", map[string]any{"signatures": map[string]string{keydir.EscrowID: sig}}, e.admin)
		}
		if code := sign(make([]byte, 32)); code != http.StatusConflict {
			t.Fatalf("signature for another key: %d", code)
		}
		if code := sign(escrow.Public[:]); code != http.StatusOK {
			t.Fatalf("sign: %d", code)
		}
		dir := getJSONCookie(t, e.url+"/api/vault/directory", e.admin)
		if dir["signatures"].(map[string]any)[keydir.EscrowID] == nil {
			t.Fatal("signature of the escrow key is missing")
		}

		renew := map[string]any{
			"public_key_b64": enc(cryptoRandom(t, 32)), "encrypted_private_key_b64": enc(make([]byte, 48)),
			"encrypted_private_key_nonce_b64": enc(make([]byte, 24)), "salt_b64": enc(make([]byte, 16)),
			"argon2": e.argon, "reauth_password": testPW,
		}
		if code, res := postJSONCookieStatus(t, e.url+"/api/vault/renew-keys", renew, e.admin); code != http.StatusOK {
			t.Fatalf("renew: %d %v", code, res)
		}
		u, err = e.app.Vault.GetUser(t.Context(), ten.ID, store.UserID(admin.id))
		if err != nil {
			t.Fatal(err)
		}
		if len(u.EscrowEnvelope) != 0 {
			t.Fatal("the escrow copy of the former private key is still there")
		}
	})
}

func cryptoRandom(t *testing.T, n int) []byte {
	t.Helper()
	kp, err := cryptocore.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return kp.Public[:n]
}
