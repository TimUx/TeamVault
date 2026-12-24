package server_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"

	"golang.org/x/crypto/nacl/box"

	"github.com/teamvault/teamvault/internal/cryptocore"
	"github.com/teamvault/teamvault/internal/shamir"
	"github.com/teamvault/teamvault/internal/store"
)

func pack(e cryptocore.Envelope) []byte {
	return append(append(append([]byte{}, e.EphemeralPub...), e.Nonce...), e.Ciphertext...)
}

func unpack(t *testing.T, raw, sk []byte) []byte {
	t.Helper()
	var eph, priv [32]byte
	var nonce [24]byte
	copy(eph[:], raw[:32])
	copy(nonce[:], raw[32:56])
	copy(priv[:], sk)
	out, ok := box.Open(nil, raw[56:], &nonce, &eph, &priv)
	if !ok {
		t.Fatal("envelope does not open")
	}
	return out
}

// Audit K-01: with admin escrow, a forgotten master password can be replaced by
// the user and two different admins, and by nobody else. This is the way for
// escrow keys without custodians, see TestEscrowCustodians for the others.
func TestAdminRecovery(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		e, _ := newPolicyEnv(t, backend)
		b64 := base64.StdEncoding.EncodeToString
		const pw = "Tk7#wQz-Lx92mRb4"

		mode := func() int {
			return e.post("/api/admin/tenant/recovery", map[string]any{"recovery_mode": "admin_escrow", "confirm": "REONBOARD"}, e.admin)
		}
		escrow, err := cryptocore.GenerateKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		shares, err := shamir.Split(escrow.Private[:], 5, 3)
		if err != nil {
			t.Fatal(err)
		}
		if code := mode(); code != http.StatusOK {
			t.Fatalf("escrow mode: %d", code)
		}
		// A key from before the custodians: the server knows no shares.
		legacy, err := e.app.Vault.GetTenantBySlug(t.Context(), "tenant")
		if err != nil {
			t.Fatal(err)
		}
		legacy.EscrowPublicKey = bytes.Clone(escrow.Public[:])
		if err := e.app.Vault.PutTenant(t.Context(), *legacy); err != nil {
			t.Fatal(err)
		}

		// People set up their vault in escrow mode.
		join := func(name string) (policyUser, []byte) {
			jar := &cookieJar{m: map[string]string{}}
			if name == "admin" {
				jar = e.admin
			} else {
				postJSONCookie(t, e.url+"/api/admin/users", map[string]string{"username": name, "password": pw}, e.admin)
				postJSON(t, e.url+"/api/auth/login", map[string]string{"tenant_slug": "tenant", "username": name, "password": pw}, jar)
			}
			kp, sealed, err := cryptocore.CreateIdentity([]byte("TEST_ONLY_"+name), e.argon)
			if err != nil {
				t.Fatal(err)
			}
			env, err := cryptocore.SealDataKeyForRecipient(kp.Private[:], escrow.Public[:], 1)
			if err != nil {
				t.Fatal(err)
			}
			postJSONCookie(t, e.url+"/api/vault/onboard", map[string]any{
				"public_key_b64": b64(kp.Public[:]), "encrypted_private_key_b64": b64(sealed.Ciphertext),
				"encrypted_private_key_nonce_b64": b64(sealed.Nonce), "salt_b64": b64(sealed.Salt),
				"escrow_envelope_b64": b64(pack(env)), "escrow_public_key_b64": b64(escrow.Public[:]), "argon2": e.argon,
			}, jar)
			id := getJSONCookie(t, e.url+"/api/me", jar)["user_id"].(string)
			return policyUser{id: id, jar: jar, pub: bytes.Clone(kp.Public[:])}, bytes.Clone(kp.Private[:])
		}
		first, _ := join("admin")
		second, _ := join("berta")
		alice, aliceSK := join("alice")
		bob, _ := join("bob")
		if code, out := e.as("", "", first.jar, http.MethodPost, "/api/admin/users/"+second.id+"/roles", map[string]any{"reauth_password": testPW, "roles": []string{"member", "tenant_admin"}}); code != http.StatusOK {
			t.Fatalf("second admin: %d %v", code, out)
		}
		postJSON(t, e.url+"/api/auth/login", map[string]string{"tenant_slug": "tenant", "username": "berta", "password": pw}, second.jar)
		secret := e.create(alice, "")

		do := func(what string, u policyUser, method, path string, body map[string]any, want int) map[string]any {
			t.Helper()
			code, out := e.as("", "", u.jar, method, path, body)
			if code != want {
				t.Fatalf("%s: got %d, want %d (%v)", what, code, want, out)
			}
			return out
		}
		newPW := []byte("TEST_ONLY_new master")
		request := func(u policyUser) (string, map[string]any) {
			once, sealed, err := cryptocore.CreateIdentity(newPW, e.argon)
			if err != nil {
				t.Fatal(err)
			}
			return b64(once.Public[:]), map[string]any{
				"public_key_b64": b64(once.Public[:]), "encrypted_private_key_b64": b64(sealed.Ciphertext),
				"encrypted_private_key_nonce_b64": b64(sealed.Nonce), "salt_b64": b64(sealed.Salt),
				"argon2": e.argon, "reauth_password": pw,
			}
		}
		admin := "/api/admin/recovery/" + alice.id
		key := func(pub string) map[string]any { return map[string]any{"public_key_b64": pub, "reauth_password": pw} }

		_, noProof := request(alice)
		delete(noProof, "reauth_password")
		do("request without proof", alice, http.MethodPost, "/api/vault/recovery", noProof, http.StatusForbidden)
		oldPub, body := request(alice)
		do("request", alice, http.MethodPost, "/api/vault/recovery", body, http.StatusOK)
		pub, body := request(alice)
		do("second request", alice, http.MethodPost, "/api/vault/recovery", body, http.StatusOK)

		do("member lists", bob, http.MethodGet, "/api/admin/recovery", nil, http.StatusForbidden)
		do("member approves", bob, http.MethodPost, admin+"/approve", key(pub), http.StatusForbidden)
		do("approve replaced request", first, http.MethodPost, admin+"/approve", key(oldPub), http.StatusConflict)
		do("open without approval", second, http.MethodPost, admin+"/open", key(pub), http.StatusConflict)
		do("approve without proof", first, http.MethodPost, admin+"/approve", map[string]any{"public_key_b64": pub}, http.StatusForbidden)
		do("approve", first, http.MethodPost, admin+"/approve", key(pub), http.StatusOK)
		do("same admin opens", first, http.MethodPost, admin+"/open", key(pub), http.StatusForbidden)
		do("same admin completes", first, http.MethodPost, admin+"/complete", map[string]any{"public_key_b64": pub, "transfer_b64": b64(make([]byte, 104))}, http.StatusForbidden)
		if st := do("status", alice, http.MethodGet, "/api/vault/recovery", nil, http.StatusOK); st["status"] != "approved" || st["transfer_b64"] != nil {
			t.Fatalf("status before completion: %v", st)
		}

		// The second admin joins three shares and hands the key over.
		opened := do("open", second, http.MethodPost, admin+"/open", key(pub), http.StatusOK)
		raw, _ := base64.StdEncoding.DecodeString(opened["escrow_envelope_b64"].(string))
		joined, err := shamir.Combine([][]byte{shares[4], shares[0], shares[2]})
		if err != nil {
			t.Fatal(err)
		}
		pubRaw, _ := base64.StdEncoding.DecodeString(pub)
		env, err := cryptocore.SealDataKeyForRecipient(unpack(t, raw, joined), pubRaw, 1)
		if err != nil {
			t.Fatal(err)
		}
		do("complete", second, http.MethodPost, admin+"/complete", map[string]any{"public_key_b64": pub, "transfer_b64": b64(pack(env))}, http.StatusOK)

		// Alice opens it with her new master password and can read her secret again.
		st := do("ready", alice, http.MethodGet, "/api/vault/recovery", nil, http.StatusOK)
		dec := func(k string) []byte { v, _ := base64.StdEncoding.DecodeString(st[k].(string)); return v }
		once, _, err := cryptocore.UnlockIdentity(newPW, cryptocore.SealedPrivateKey{
			Salt: dec("salt_b64"), Nonce: dec("encrypted_private_key_nonce_b64"), Ciphertext: dec("encrypted_private_key_b64"), Params: e.argon,
		})
		if err != nil {
			t.Fatal(err)
		}
		sk := unpack(t, dec("transfer_b64"), once)
		if !bytes.Equal(sk, aliceSK) {
			t.Fatal("recovered key differs")
		}
		got := getJSONCookie(t, e.url+"/api/secrets/"+secret, alice.jar)
		if got["ciphertext_b64"] == nil {
			t.Fatalf("secret: %v", got)
		}
		escrowAgain, _ := cryptocore.SealDataKeyForRecipient(sk, escrow.Public[:], 1)
		do("store new master password", alice, http.MethodPost, "/api/vault/change-master", map[string]any{
			"encrypted_private_key_b64": b64(bytes.Repeat([]byte{1}, 48)), "encrypted_private_key_nonce_b64": b64(make([]byte, 24)),
			"salt_b64": b64(make([]byte, 16)), "escrow_envelope_b64": b64(pack(escrowAgain)), "escrow_public_key_b64": b64(escrow.Public[:]), "argon2": e.argon, "reauth_password": pw,
		}, http.StatusOK)
		if st := do("after", alice, http.MethodGet, "/api/vault/recovery", nil, http.StatusOK); st["status"] != "none" {
			t.Fatalf("request left over: %v", st)
		}

		// Nobody handles their own request; reject and cancel end one.
		pub, body = request(second)
		do("admin asks", second, http.MethodPost, "/api/vault/recovery", body, http.StatusOK)
		do("own request", second, http.MethodPost, "/api/admin/recovery/"+second.id+"/approve", key(pub), http.StatusForbidden)
		// A click on an outdated list must not discard the request that replaced it.
		oldPub = pub
		pub, body = request(second)
		do("admin asks again", second, http.MethodPost, "/api/vault/recovery", body, http.StatusOK)
		reject := "/api/admin/recovery/" + second.id + "/reject"
		do("reject without key", first, http.MethodPost, reject, map[string]any{}, http.StatusConflict)
		do("reject replaced request", first, http.MethodPost, reject, map[string]any{"public_key_b64": oldPub}, http.StatusConflict)
		if st := do("still open", second, http.MethodGet, "/api/vault/recovery", nil, http.StatusOK); st["status"] != "requested" {
			t.Fatalf("replacement request is gone: %v", st)
		}
		do("reject", first, http.MethodPost, reject, map[string]any{"public_key_b64": pub}, http.StatusOK)
		do("approve rejected", first, http.MethodPost, "/api/admin/recovery/"+second.id+"/approve", key(pub), http.StatusNotFound)
		_, body = request(bob)
		do("bob asks", bob, http.MethodPost, "/api/vault/recovery", body, http.StatusOK)
		do("bob cancels", bob, http.MethodDelete, "/api/vault/recovery", nil, http.StatusOK)

		// An expired request counts as none.
		pub, body = request(bob)
		do("bob asks again", bob, http.MethodPost, "/api/vault/recovery", body, http.StatusOK)
		tenant, _ := e.app.Vault.GetTenantBySlug(t.Context(), "tenant")
		u, err := e.app.Vault.GetUser(t.Context(), tenant.ID, store.UserID(bob.id))
		if err != nil {
			t.Fatal(err)
		}
		var q map[string]any
		_ = json.Unmarshal([]byte(u.RecoveryRequestJSON), &q)
		q["expires_at"] = "2020-01-01T00:00:00Z"
		old, _ := json.Marshal(q)
		u.RecoveryRequestJSON = string(old)
		if err := e.app.Vault.UpsertUser(t.Context(), *u); err != nil {
			t.Fatal(err)
		}
		do("approve expired", first, http.MethodPost, "/api/admin/recovery/"+bob.id+"/approve", key(pub), http.StatusNotFound)

		seen := map[any]int{}
		for _, ev := range e.items("/api/admin/audit?limit=1000", first) {
			seen[ev["action"]]++
		}
		for action, want := range map[string]int{
			"recovery.request": 6, "recovery.approve": 1, "recovery.open": 1, "recovery.complete": 1,
			"recovery.finish": 1, "recovery.reject": 1, "recovery.cancel": 1,
		} {
			if seen[action] != want {
				t.Errorf("audit %s: %d, want %d", action, seen[action], want)
			}
		}
	})
}
