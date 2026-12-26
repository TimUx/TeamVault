package server_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/teamvault/teamvault/internal/cryptocore"
	"github.com/teamvault/teamvault/internal/store"
)

// Audit K-05: nobody holds more than one share of the escrow key, and no admin
// can use or replace it without the custodians.
func TestEscrowCustodians(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		e, _ := newPolicyEnv(t, backend)
		enc := base64.StdEncoding.EncodeToString
		const pw = "Tk7#wQz-Lx92mRb4"
		if code := e.post("/api/admin/tenant/recovery", map[string]any{"recovery_mode": "admin_escrow", "confirm": "REONBOARD"}, e.admin); code != http.StatusOK {
			t.Fatalf("escrow mode: %d", code)
		}
		seal := func(data, pub []byte) string {
			env, err := cryptocore.SealDataKeyForRecipient(data, pub, 1)
			if err != nil {
				t.Fatal(err)
			}
			return enc(pack(env))
		}
		do := func(what string, u policyUser, method, path string, body map[string]any, want int) map[string]any {
			t.Helper()
			code, out := e.as("", "", u.jar, method, path, body)
			if code != want {
				t.Fatalf("%s: got %d, want %d (%v)", what, code, want, out)
			}
			return out
		}
		identity := func() (pub, sk []byte, body map[string]any) {
			kp, sealed, err := cryptocore.CreateIdentity([]byte("TEST_ONLY_x"), e.argon)
			if err != nil {
				t.Fatal(err)
			}
			return bytes.Clone(kp.Public[:]), bytes.Clone(kp.Private[:]), map[string]any{
				"public_key_b64": enc(kp.Public[:]), "encrypted_private_key_b64": enc(sealed.Ciphertext),
				"encrypted_private_key_nonce_b64": enc(sealed.Nonce), "salt_b64": enc(sealed.Salt), "argon2": e.argon,
			}
		}

		// Vaults can be set up before there is an escrow key.
		sks := map[string][]byte{}
		join := func(name string) policyUser {
			jar := e.admin
			login := func() {
				postJSON(t, e.url+"/api/auth/login", map[string]string{"tenant_slug": "tenant", "username": name, "password": pw}, jar)
			}
			if name != "admin" {
				jar = &cookieJar{m: map[string]string{}}
				postJSONCookie(t, e.url+"/api/admin/users", map[string]string{"username": name, "password": pw}, e.admin)
				login()
			}
			pub, sk, body := identity()
			postJSONCookie(t, e.url+"/api/vault/onboard", body, jar)
			id := getJSONCookie(t, e.url+"/api/me", jar)["user_id"].(string)
			sks[id] = sk
			if name == "berta" {
				postJSONCookie(t, e.url+"/api/admin/users/"+id+"/roles", map[string]any{"reauth_password": testPW, "roles": []string{"member", "tenant_admin"}}, e.admin)
				login()
			}
			return policyUser{id: id, jar: jar, pub: pub}
		}
		admin, berta, alice, bob, carl := join("admin"), join("berta"), join("alice"), join("bob"), join("carl")

		newKey := func(k int, people ...policyUser) (*cryptocore.KeyPair, map[string]any) {
			kp, err := cryptocore.GenerateKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			shares := []map[string]any{}
			for i, p := range people {
				shares = append(shares, map[string]any{"user_id": p.id, "public_key_b64": enc(p.pub), "sealed_b64": seal(bytes.Repeat([]byte{byte(i + 1)}, 32), p.pub)})
			}
			return &kp, map[string]any{"public_key_b64": enc(kp.Public[:]), "k": k, "shares": shares, "reauth_password": pw}
		}
		const set = "/api/admin/tenant/escrow-pubkey"
		_, bad := newKey(1, admin, bob)
		do("one share is enough", berta, http.MethodPost, set, bad, http.StatusBadRequest)
		_, bad = newKey(2, bob, bob)
		do("two shares for one person", berta, http.MethodPost, set, bad, http.StatusBadRequest)
		_, bad = newKey(3, admin, bob)
		do("more shares needed than there are", berta, http.MethodPost, set, bad, http.StatusBadRequest)
		_, bad = newKey(2, admin, policyUser{id: bob.id, pub: carl.pub})
		do("foreign key", berta, http.MethodPost, set, bad, http.StatusConflict)
		_, bad = newKey(2, admin, bob)
		delete(bad, "reauth_password")
		do("without proof", admin, http.MethodPost, set, bad, http.StatusForbidden)
		do("no shares at all", admin, http.MethodPost, set, map[string]any{"public_key_b64": enc(make([]byte, 32)), "reauth_password": pw}, http.StatusBadRequest)
		escrow, body := newKey(2, admin, bob, carl)
		do("member sets the key", bob, http.MethodPost, set, body, http.StatusForbidden)
		do("set", admin, http.MethodPost, set, body, http.StatusOK)
		const accept, pending = "/api/vault/escrow-shares/accept", "/api/admin/tenant/escrow/pending"
		answer := func(u policyUser, kp *cryptocore.KeyPair, yes bool, want int) {
			t.Helper()
			do("answer", u, http.MethodPost, accept, map[string]any{"escrow_public_key_b64": enc(kp.Public[:]), "accept": yes, "reauth_password": pw}, want)
		}
		// Audit S-03: the key counts only once every custodian has accepted.
		unused := func(what string) {
			t.Helper()
			if st := do("status", alice, http.MethodGet, "/api/vault/status", nil, http.StatusOK); st["has_escrow_pubkey"] != false || st["escrow_public_key_b64"] != "" || st["escrow_deposit_needed"] != false {
				t.Fatalf("%s: %v", what, st)
			}
			do(what, alice, http.MethodPost, "/api/vault/escrow-envelope", map[string]any{
				"escrow_public_key_b64": enc(escrow.Public[:]), "escrow_envelope_b64": seal(sks[alice.id], escrow.Public[:]),
			}, http.StatusConflict)
		}
		unused("nobody accepted")
		do("accept without proof", bob, http.MethodPost, accept, map[string]any{"escrow_public_key_b64": enc(escrow.Public[:]), "accept": true}, http.StatusForbidden)
		answer(berta, escrow, true, http.StatusConflict)
		answer(bob, escrow, true, http.StatusOK)
		unused("one still missing")
		answer(carl, escrow, false, http.StatusOK)
		if st := do("state", berta, http.MethodGet, "/api/admin/tenant/escrow", nil, http.StatusOK); st["has_key"] != false {
			t.Fatalf("refused key is still there: %v", st)
		}
		do("nothing to give up", berta, http.MethodDelete, pending, nil, http.StatusConflict)
		escrow, body = newKey(2, admin, bob, carl)
		do("set once more", berta, http.MethodPost, set, body, http.StatusOK)
		answer(admin, escrow, true, http.StatusOK) // berta created it this time
		answer(bob, escrow, true, http.StatusOK)
		answer(carl, escrow, true, http.StatusOK)
		do("a key in use", berta, http.MethodDelete, pending, nil, http.StatusConflict)
		_, again := newKey(2, admin, berta)
		do("set again", admin, http.MethodPost, set, again, http.StatusConflict)

		// Everybody sees at most their own share.
		own := func(u policyUser) []any {
			return do("own shares", u, http.MethodGet, "/api/vault/escrow-shares", nil, http.StatusOK)["shares"].([]any)
		}
		if len(own(admin)) != 1 || len(own(bob)) != 1 || len(own(carl)) != 1 || len(own(berta)) != 0 || len(own(alice)) != 0 {
			t.Fatal("shares went to the wrong people")
		}

		// Vaults from before the key are added after unlocking, once.
		deposit := func(u policyUser, kp *cryptocore.KeyPair, want int) {
			t.Helper()
			do("deposit", u, http.MethodPost, "/api/vault/escrow-envelope", map[string]any{
				"escrow_public_key_b64": enc(kp.Public[:]), "escrow_envelope_b64": seal(sks[u.id], kp.Public[:]),
			}, want)
		}
		if st := do("status", alice, http.MethodGet, "/api/vault/status", nil, http.StatusOK); st["escrow_deposit_needed"] != true || st["escrow_k"] != 2.0 || len(st["escrow_custodians"].([]any)) != 3 {
			t.Fatalf("status: %v", st)
		}
		stranger, _ := newKey(2, admin, bob)
		deposit(alice, stranger, http.StatusConflict)
		deposit(alice, escrow, http.StatusOK)
		deposit(alice, escrow, http.StatusConflict)

		// Recovery: the admin in charge needs the custodians.
		pub, onceSK, req := identity()
		req["reauth_password"] = pw
		do("request", alice, http.MethodPost, "/api/vault/recovery", req, http.StatusOK)
		path := "/api/admin/recovery/" + alice.id
		key := map[string]any{"public_key_b64": enc(pub), "reauth_password": pw}
		do("approve", admin, http.MethodPost, path+"/approve", key, http.StatusOK)
		do("admin alone", admin, http.MethodPost, path+"/open", key, http.StatusConflict)
		do("admin alone completes", admin, http.MethodPost, path+"/complete", map[string]any{"public_key_b64": enc(pub), "transfer_b64": enc(make([]byte, 104))}, http.StatusConflict)
		release := func(kind, id string, check, recipient []byte) map[string]any {
			return map[string]any{"kind": kind, "id": id, "check_key_b64": enc(check), "recipient_key_b64": enc(recipient),
				"sealed_b64": seal(bytes.Repeat([]byte{7}, 32), recipient), "reauth_password": pw}
		}
		const rel = "/api/vault/escrow-shares/release"
		do("release without a share", berta, http.MethodPost, rel, release("recovery", alice.id, pub, admin.pub), http.StatusConflict)
		do("release for another request", bob, http.MethodPost, rel, release("recovery", alice.id, carl.pub, admin.pub), http.StatusConflict)
		do("release to another key", bob, http.MethodPost, rel, release("recovery", alice.id, pub, berta.pub), http.StatusConflict)
		noProof := release("recovery", alice.id, pub, admin.pub)
		delete(noProof, "reauth_password")
		do("release without proof", bob, http.MethodPost, rel, noProof, http.StatusForbidden)
		if cases := do("cases", bob, http.MethodGet, "/api/vault/escrow-shares", nil, http.StatusOK)["cases"].([]any); len(cases) != 1 {
			t.Fatalf("cases: %v", cases)
		}
		do("release", bob, http.MethodPost, rel, release("recovery", alice.id, pub, admin.pub), http.StatusOK)
		do("other admin opens", berta, http.MethodPost, path+"/open", key, http.StatusForbidden)
		opened := do("open", admin, http.MethodPost, path+"/open", key, http.StatusOK)
		if r := opened["releases"].([]any); len(r) != 1 {
			t.Fatalf("releases: %v", r)
		}
		raw, _ := base64.StdEncoding.DecodeString(opened["escrow_envelope_b64"].(string))
		sk := unpack(t, raw, escrow.Private[:])
		do("complete", admin, http.MethodPost, path+"/complete", map[string]any{"public_key_b64": enc(pub), "transfer_b64": seal(sk, pub)}, http.StatusOK)
		st := do("ready", alice, http.MethodGet, "/api/vault/recovery", nil, http.StatusOK)
		raw, _ = base64.StdEncoding.DecodeString(st["transfer_b64"].(string))
		if !bytes.Equal(unpack(t, raw, onceSK), sks[alice.id]) {
			t.Fatal("recovered key differs")
		}
		do("cancel", alice, http.MethodDelete, "/api/vault/recovery", nil, http.StatusOK)

		// Renewing vault keys takes the share along.
		pub, sk, renew := identity()
		renew["reauth_password"], renew["envelopes"] = pw, []any{}
		renew["escrow_envelope_b64"], renew["escrow_public_key_b64"] = seal(sk, escrow.Public[:]), enc(escrow.Public[:])
		do("renew without the share", bob, http.MethodPost, "/api/vault/renew-keys", renew, http.StatusConflict)
		renew["escrow_shares"] = []any{map[string]any{"escrow_public_key_b64": enc(escrow.Public[:]), "sealed_b64": seal(bytes.Repeat([]byte{2}, 32), pub)}}
		do("renew", bob, http.MethodPost, "/api/vault/renew-keys", renew, http.StatusOK)
		bob.pub, sks[bob.id] = pub, sk
		postJSON(t, e.url+"/api/auth/login", map[string]string{"tenant_slug": "tenant", "username": "bob", "password": pw}, bob.jar) // the renewal ended the session
		if len(own(bob)) != 1 {
			t.Fatal("share lost with the key renewal")
		}

		// Replacing needs the custodians as well.
		const replace = "/api/admin/tenant/escrow/replace"
		begin := do("begin", admin, http.MethodPost, replace+"/begin", map[string]any{"reauth_password": pw}, http.StatusOK)
		do("second ceremony", berta, http.MethodPost, replace+"/begin", map[string]any{"reauth_password": pw}, http.StatusConflict)
		do("release for the replacement", carl, http.MethodPost, rel, release("replace", admin.id, admin.pub, admin.pub), http.StatusOK)
		rep := do("state", admin, http.MethodGet, "/api/admin/tenant/escrow", nil, http.StatusOK)["replace"].(map[string]any)
		if rep["have"] != 2.0 || rep["need"] != 2.0 {
			t.Fatalf("state: %v", rep)
		}
		if other := do("state for others", berta, http.MethodGet, "/api/admin/tenant/escrow", nil, http.StatusOK)["replace"].(map[string]any); other["releases"] != nil || other["challenge"] != nil {
			t.Fatalf("shares leaked: %v", other)
		}
		next, finish := newKey(2, berta, bob, carl)
		finish["challenge_b64"] = enc(make([]byte, 32))
		do("wrong challenge", admin, http.MethodPost, replace+"/finish", finish, http.StatusForbidden)
		ch := begin["challenge"].(map[string]any)
		part := func(k string) []byte { v, _ := base64.StdEncoding.DecodeString(ch[k].(string)); return v }
		proof, err := cryptocore.OpenDataKeyEnvelope(cryptocore.Envelope{EphemeralPub: part("ephemeral_pub_b64"), Nonce: part("nonce_b64"), Ciphertext: part("wrapped_dk_b64")}, escrow.Private[:])
		if err != nil {
			t.Fatal(err)
		}
		finish["challenge_b64"] = enc(proof)
		do("somebody else finishes", berta, http.MethodPost, replace+"/finish", finish, http.StatusConflict)

		// Giving up the new key brings the former one back, with its shares.
		ceremony := func() {
			begin := do("begin again", admin, http.MethodPost, replace+"/begin", map[string]any{"reauth_password": pw}, http.StatusOK)
			ch = begin["challenge"].(map[string]any)
			proof, err := cryptocore.OpenDataKeyEnvelope(cryptocore.Envelope{EphemeralPub: part("ephemeral_pub_b64"), Nonce: part("nonce_b64"), Ciphertext: part("wrapped_dk_b64")}, escrow.Private[:])
			if err != nil {
				t.Fatal(err)
			}
			finish["challenge_b64"] = enc(proof)
		}
		do("finish", admin, http.MethodPost, replace+"/finish", finish, http.StatusOK)
		do("replace while waiting", admin, http.MethodPost, replace+"/begin", map[string]any{"reauth_password": pw}, http.StatusConflict)
		do("give up", admin, http.MethodDelete, pending, nil, http.StatusOK)
		if st := do("status", alice, http.MethodGet, "/api/vault/status", nil, http.StatusOK); st["escrow_public_key_b64"] != enc(escrow.Public[:]) || st["escrow_deposit_needed"] != false {
			t.Fatalf("former key did not come back: %v", st)
		}
		if len(own(admin)) != 1 || len(own(bob)) != 1 || len(own(berta)) != 0 {
			t.Fatal("wrong shares after giving up the new key")
		}
		ceremony()

		// berta receives her share while her new master password is still uploading.
		_, _, change := identity()
		change["reauth_password"], change["escrow_envelope_b64"], change["escrow_public_key_b64"] = pw, seal(sks[berta.id], next.Public[:]), enc(next.Public[:])
		raw, _ = json.Marshal(change)
		slow, upload := io.Pipe()
		slowReq, _ := http.NewRequest(http.MethodPost, e.url+"/api/vault/change-master", slow)
		slowReq.Header.Set("Content-Type", "application/json")
		setTestOrigin(slowReq)
		slowReq.AddCookie(&http.Cookie{Name: "tv_session", Value: berta.jar.m["tv_session"]})
		changed := make(chan int, 1)
		go func() {
			res, err := http.DefaultClient.Do(slowReq)
			if err != nil {
				changed <- 0
				return
			}
			_ = res.Body.Close()
			changed <- res.StatusCode
		}()
		_, _ = upload.Write(raw[:1])
		time.Sleep(300 * time.Millisecond)
		do("finish", admin, http.MethodPost, replace+"/finish", finish, http.StatusOK)
		for _, u := range []policyUser{berta, bob, carl} {
			answer(u, next, true, http.StatusOK)
		}
		_, _ = upload.Write(raw[1:])
		_ = upload.Close()
		if code := <-changed; code != http.StatusOK {
			t.Fatalf("slow change of the master password: %d", code)
		}
		if len(own(berta)) != 1 {
			t.Fatal("share lost with a simultaneous change of the master password")
		}

		// Without a new envelope the present one stays: the user may not have confirmed the key.
		envelope := func(id string) (store.UserRecord, bool) {
			ten, _ := e.app.Vault.GetTenantBySlug(t.Context(), "tenant")
			u, err := e.app.Vault.GetUser(t.Context(), ten.ID, store.UserID(id))
			if err != nil {
				t.Fatal(err)
			}
			return *u, len(u.EscrowEnvelope) > 0
		}
		before, _ := envelope(berta.id)
		_, _, keep := identity()
		keep["reauth_password"] = pw
		do("change without an envelope", berta, http.MethodPost, "/api/vault/change-master", keep, http.StatusOK)
		if after, ok := envelope(berta.id); !ok || !bytes.Equal(after.EscrowEnvelope, before.EscrowEnvelope) || !bytes.Equal(after.EscrowEnvelopeKey, before.EscrowEnvelopeKey) {
			t.Fatal("the escrow envelope did not survive a change of the master password")
		}

		// A page from before the update does not say which key it sealed for.
		_, _, stale := identity()
		stale["reauth_password"], stale["escrow_envelope_b64"] = pw, seal(sks[alice.id], escrow.Public[:])
		do("envelope without its key", alice, http.MethodPost, "/api/vault/change-master", stale, http.StatusConflict)
		stale["escrow_public_key_b64"] = enc(escrow.Public[:])
		do("envelope for the former key", alice, http.MethodPost, "/api/vault/change-master", stale, http.StatusConflict)

		// The former shares stay until no vault depends on them.
		if len(own(admin)) != 1 || len(own(bob)) != 2 {
			t.Fatalf("former shares: %d %d", len(own(admin)), len(own(bob)))
		}
		deposit(alice, next, http.StatusOK)
		deposit(bob, next, http.StatusOK)
		if len(own(admin)) != 0 || len(own(bob)) != 1 || len(own(berta)) != 1 {
			t.Fatal("former shares were not removed")
		}

		// Changing the mode resets all vaults, so the key is gone as well.
		do("mode", admin, http.MethodPost, "/api/admin/tenant/recovery", map[string]any{"recovery_mode": "user_kit", "confirm": "REONBOARD"}, http.StatusOK)
		tenant, err := e.app.Vault.GetTenantBySlug(t.Context(), "tenant")
		if err != nil {
			t.Fatal(err)
		}
		u, err := e.app.Vault.GetUser(t.Context(), tenant.ID, store.UserID(bob.id))
		if err != nil {
			t.Fatal(err)
		}
		if len(tenant.EscrowPublicKey) != 0 || u.EscrowSharesJSON != "" || len(u.EscrowEnvelopeKey) != 0 {
			t.Fatal("escrow key survived the mode change")
		}
	})
}
