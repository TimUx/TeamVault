package server_test

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"reflect"
	"testing"

	"github.com/teamvault/teamvault/internal/cryptocore"
	"github.com/teamvault/teamvault/internal/store"
)

func TestEscrowMigration(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		e, admin := newPolicyEnv(t, backend)
		bob, carl := e.user("bob"), e.user("carl")
		id := e.create(admin, "write", bob)
		old := e.create(bob, "write", admin)
		e.policy(map[string]any{"secret_versions_kept": 3})
		if e.update(old, bob, nil) != http.StatusOK || deleteStatus(t, e.url+"/api/secrets/"+old, bob.jar) != http.StatusOK {
			t.Fatal("prepare trash and history")
		}
		get := func(path string) map[string]any { return getJSONCookie(t, e.url+path, e.admin) }
		state := func() map[string]any { return get("/api/admin/tenant/escrow") }
		user := func(who policyUser) *store.UserRecord {
			t.Helper()
			u, err := e.app.Vault.GetUser(t.Context(), e.tenant(), store.UserID(who.id))
			if err != nil {
				t.Fatal(err)
			}
			return u
		}
		before := user(bob)
		me := func() map[string]any { return getJSONCookie(t, e.url+"/api/me", bob.jar) }
		keys := func() map[string]any { return getJSONCookie(t, e.url+"/api/vault/keys", bob.jar) }
		original := keys()
		kit := before.EncryptedPrivateKeyRecovery
		sk, _, err := cryptocore.UnlockIdentity(bytes.Repeat([]byte("k"), 32), cryptocore.SealedPrivateKey{
			Salt: kit[:16], Nonce: kit[16:40], Ciphertext: kit[40:], Params: e.argon,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer zero(sk)
		const mode = "/api/admin/tenant/recovery"
		migration := map[string]any{"recovery_mode": "admin_escrow", "confirm": "MIGRATE"}
		if e.post(mode, migration, bob.jar) != http.StatusForbidden || e.post(mode, map[string]any{"recovery_mode": "admin_escrow"}, e.admin) != http.StatusBadRequest {
			t.Fatal("missing authorization or confirmation accepted")
		}
		if e.post(mode, map[string]any{"recovery_mode": "admin_escrow", "confirm": "REONBOARD"}, e.admin) != http.StatusConflict {
			t.Fatal("unsafe reset with secrets")
		}
		res := postJSONCookie(t, e.url+mode, migration, e.admin)
		if res["re_onboarded"] != float64(0) || e.post(mode, migration, e.admin) != http.StatusConflict || len(e.audit("tenant.escrow_migration")) != 1 {
			t.Fatal("migration must be a single audited policy change")
		}
		if me()["kit_pending"] != true || me()["needs_vault_onboard"] != false || !reflect.DeepEqual(before, user(bob)) || !reflect.DeepEqual(original, keys()) {
			t.Fatal("migration changed existing user or sealed keys")
		}
		// Old or partially updated clients may not accidentally replace a kit
		// through a normal master-password change.
		change := map[string]any{"reauth_password": testPW, "argon2": e.argon}
		for _, k := range []string{"encrypted_private_key_b64", "encrypted_private_key_nonce_b64", "salt_b64"} {
			change[k] = original[k]
		}
		if e.post("/api/vault/change-master", change, bob.jar) != http.StatusConflict || !reflect.DeepEqual(original, keys()) {
			t.Fatal("master change without kit accepted during migration")
		}
		st := state()
		if st["active_secrets"] != float64(1) || st["trashed_secrets"] != float64(1) || st["pending_kits"] != float64(3) || st["escrow_allowed"] != true || st["has_key"] != false {
			t.Fatal("wrong inventory after migration")
		}
		if e.post(mode, map[string]any{"recovery_mode": "user_kit", "confirm": "REONBOARD"}, e.admin) != http.StatusConflict {
			t.Fatal("reverse reset not blocked")
		}

		enc := base64.StdEncoding.EncodeToString
		seal := func(data, pub []byte) string {
			env, err := cryptocore.SealDataKeyForRecipient(data, pub, 1)
			if err != nil {
				t.Fatal(err)
			}
			return enc(pack(env))
		}
		escrow, err := cryptocore.GenerateKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		key := enc(escrow.Public[:])
		shares := []map[string]any{}
		for _, u := range []policyUser{admin, bob, carl} {
			shares = append(shares, map[string]any{"user_id": u.id, "public_key_b64": enc(u.pub), "sealed_b64": seal(cryptoRandom(t, 32), u.pub)})
		}
		postJSONCookie(t, e.url+"/api/admin/tenant/escrow-pubkey", map[string]any{
			"k": 2, "public_key_b64": key, "shares": shares, "reauth_password": testPW,
		}, e.admin)
		st = state()
		if st["available"] != float64(1) || len(st["waiting"].([]any)) != 2 {
			t.Fatal("unconfirmed shares counted")
		}
		const deposit = "/api/vault/escrow-envelope"
		body := map[string]any{"escrow_public_key_b64": key, "user_public_key_b64": enc(bob.pub), "escrow_envelope_b64": seal(sk, escrow.Public[:])}
		if e.post(deposit, body, bob.jar) != http.StatusConflict {
			t.Fatal("unaccepted key used")
		}
		for _, u := range []policyUser{bob, carl} {
			postJSONCookie(t, e.url+"/api/vault/escrow-shares/accept", map[string]any{"escrow_public_key_b64": key, "accept": true, "reauth_password": testPW}, u.jar)
		}
		if get("/api/vault/status")["escrow_deposit_needed"] != false || state()["blocked_kits"] != float64(1) {
			t.Fatal("sole admin must retain their kit")
		}
		if e.post(deposit, body, bob.jar) != http.StatusForbidden {
			t.Fatal("deposit without identity check")
		}
		body["reauth_password"] = testPW
		body["user_public_key_b64"] = enc(carl.pub)
		if e.post(deposit, body, bob.jar) != http.StatusConflict || !reflect.DeepEqual(original, keys()) {
			t.Fatal("stale deposit retired kit")
		}
		body["user_public_key_b64"] = enc(bob.pub)
		postJSONCookie(t, e.url+deposit, body, bob.jar)
		if e.post(deposit, body, bob.jar) != http.StatusConflict || len(e.audit("escrow.deposit")) != 1 {
			t.Fatal("second deposit should not replace a confirmed one")
		}
		for _, k := range []string{"encrypted_private_key_recovery_b64", "recovery_nonce_b64", "recovery_salt_b64"} {
			change[k] = original[k]
		}
		if e.post("/api/vault/change-master", change, bob.jar) != http.StatusConflict {
			t.Fatal("old tab restored a retired kit")
		}
		after := user(bob)
		if len(after.EncryptedPrivateKeyRecovery) != 0 || keys()["encrypted_private_key_recovery_b64"] != nil || me()["kit_pending"] != false ||
			!bytes.Equal(before.EncryptedPrivateKey, after.EncryptedPrivateKey) || !bytes.Equal(before.PublicKey, after.PublicKey) {
			t.Fatal("unexpected key change")
		}
		st = state()
		if st["pending_kits"] != float64(2) || st["deposited"] != float64(1) || st["outdated"] != float64(2) || st["available"] != float64(3) {
			t.Fatal("wrong coverage")
		}
		recovered := unpack(t, after.EscrowEnvelope, escrow.Private[:])
		defer zero(recovered)
		if !bytes.Equal(recovered, sk) {
			t.Fatal("different vault key after recovery")
		}
		got := getJSONCookie(t, e.url+"/api/secrets/"+id, bob.jar)
		env := got["envelope"].(map[string]any)
		dk, err := cryptocore.OpenDataKeyEnvelope(cryptocore.Envelope{
			EphemeralPub: mustB64(t, env["ephemeral_pub_b64"].(string)), Nonce: mustB64(t, env["nonce_b64"].(string)), Ciphertext: mustB64(t, env["wrapped_dk_b64"].(string)),
		}, recovered)
		if err != nil {
			t.Fatal(err)
		}
		defer zero(dk)
		pt, err := openTest(cryptocore.Ciphertext{Nonce: mustB64(t, got["nonce_b64"].(string)), Ciphertext: mustB64(t, got["ciphertext_b64"].(string)), KeyVersion: 1}, dk, nil)
		if err != nil || !bytes.Equal(pt, []byte(`{"n":1}`)) || e.capability(id, bob) != store.CapWrite {
			t.Fatal("shared secret or permissions changed")
		}
		if e.post("/api/trash/"+old+"/restore", map[string]any{}, bob.jar) != http.StatusOK || len(e.items("/api/secrets/"+old+"/versions", bob)) != 1 {
			t.Fatal("trash or version history lost")
		}
	})
}

func TestEscrowMigrationTrashOnly(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		e, admin := newPolicyEnv(t, backend)
		id := e.create(admin, "write")
		if deleteStatus(t, e.url+"/api/secrets/"+id, admin.jar) != http.StatusOK {
			t.Fatal("prepare trash")
		}
		const mode = "/api/admin/tenant/recovery"
		const state = "/api/admin/tenant/escrow"
		postJSONCookie(t, e.url+mode, map[string]any{"recovery_mode": "user_kit", "escrow_allowed": true, "confirm": "SETTINGS"}, e.admin)
		s := getJSONCookie(t, e.url+state, e.admin)
		if s["escrow_allowed"] != true || s["recovery_mode"] != "user_kit" || s["active_secrets"] != float64(0) || s["trashed_secrets"] != float64(1) {
			t.Fatal("saved permission or trash not reflected in status")
		}
		if e.post(mode, map[string]any{"recovery_mode": "admin_escrow", "confirm": "REONBOARD"}, e.admin) != http.StatusConflict {
			t.Fatal("trash must prevent re-onboarding")
		}
		postJSONCookie(t, e.url+mode, map[string]any{"recovery_mode": "admin_escrow", "confirm": "MIGRATE"}, e.admin)
		if e.post(mode, map[string]any{"recovery_mode": "user_kit", "confirm": "REONBOARD"}, e.admin) != http.StatusConflict {
			t.Fatal("trash must prevent resetting escrow")
		}
		if e.post("/api/trash/"+id+"/restore", map[string]any{}, admin.jar) != http.StatusOK {
			t.Fatal("could not restore after migration")
		}
	})
}
