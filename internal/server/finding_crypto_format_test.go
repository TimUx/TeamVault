package server_test

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/teamvault/teamvault/internal/cryptocore"
	"github.com/teamvault/teamvault/internal/instcfg"
	"github.com/teamvault/teamvault/internal/keydir"
	"github.com/teamvault/teamvault/internal/server"
	"github.com/teamvault/teamvault/internal/store"
)

// bound is e.sealed in format 2.
func (e *policyEnv) bound(id string, kv uint32, users ...policyUser) map[string]any {
	e.t.Helper()
	m := e.sealed(kv, users...)
	dk, _ := cryptocore.GenerateDataKey()
	title, body, err := cryptocore.SealEntry([]byte("Doc"), []byte(`{"n":2}`), dk, cryptocore.EntryRef{TenantID: string(e.tenant()), SecretID: id, KeyVersion: kv})
	if err != nil {
		e.t.Fatal(err)
	}
	enc := base64.StdEncoding.EncodeToString
	m["title_ciphertext_b64"], m["title_nonce_b64"] = enc(title.Ciphertext), enc(title.Nonce)
	m["ciphertext_b64"], m["nonce_b64"] = enc(body.Ciphertext), enc(body.Nonce)
	return m
}

// Audit K-03: the client chooses the ID the ciphertext is bound to.
func TestBoundEntriesKeepTheirIDAndFormat(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		e, admin := newPolicyEnv(t, backend)
		id, _ := cryptocore.NewSecretID()
		m := e.bound(id, 1, admin)
		m["id"] = ""
		create := func() (int, map[string]any) {
			return postJSONCookieStatus(t, e.url+"/api/secrets", m, e.admin)
		}
		if code, _ := create(); code != http.StatusBadRequest {
			t.Fatalf("bound entry without id: %d", code)
		}
		for _, bad := range []string{"sec_1", "x", "sec_" + strings.Repeat("G", 32), id + "/.."} {
			m["id"] = bad
			if code, _ := create(); code != http.StatusBadRequest {
				t.Fatalf("id %q: %d", bad, code)
			}
		}
		m["id"] = id
		if code, res := create(); code != http.StatusOK || res["id"] != id {
			t.Fatalf("create: %d %v", code, res)
		}
		if code, _ := create(); code != http.StatusConflict {
			t.Fatalf("second secret with the same id: %d", code)
		}
		if code, res := putJSONCookieStatus(t, e.url+"/api/secrets/"+id, e.unbound(1, admin), e.admin); code != http.StatusConflict {
			t.Fatalf("outdated client: %d %v", code, res)
		}
		if code := e.post("/api/secrets/"+id+"/rotate", e.unbound(2, admin), e.admin); code != http.StatusConflict {
			t.Fatalf("outdated client rotates: %d", code)
		}
		mixed := e.bound(id, 1, admin)
		mixed["ciphertext_b64"] = e.unbound(1, admin)["ciphertext_b64"]
		if code, _ := putJSONCookieStatus(t, e.url+"/api/secrets/"+id, mixed, e.admin); code != http.StatusBadRequest {
			t.Fatalf("mixed formats: %d", code)
		}
		putJSONCookie(t, e.url+"/api/secrets/"+id, e.bound(id, 1, admin), e.admin)
		if code := e.post("/api/secrets/"+id+"/rotate", e.bound(id, 2, admin), e.admin); code != http.StatusOK {
			t.Fatalf("rotate: %d", code)
		}
		if code := deleteStatus(t, e.url+"/api/secrets/"+id, e.admin); code != http.StatusOK {
			t.Fatalf("delete: %d", code)
		}
		if code, _ := create(); code != http.StatusConflict {
			t.Fatalf("id of a secret in the trash: %d", code)
		}

		m = e.unbound(1, admin)
		m["id"] = ""
		if code, _ := create(); code != http.StatusConflict {
			t.Fatalf("outdated client creates: %d", code)
		}
	})
}

// Audit K-07: a 2FA secret works only for the account it was made for.
func TestTOTPSecretIsBoundToItsAccount(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		e, _ := newPolicyEnv(t, backend)
		ctx := context.Background()
		bob, eve := e.user("bob"), e.user("eve")
		secrets := map[string]string{}
		for _, u := range []policyUser{bob, eve} {
			s := postJSONCookie(t, e.url+"/api/totp/setup", map[string]any{}, u.jar)["secret"].(string)
			code, _ := totp.GenerateCode(s, time.Now())
			postJSONCookie(t, e.url+"/api/totp/enable", map[string]string{"code": code}, u.jar)
			secrets[u.id] = s
		}
		get := func(id string) store.UserRecord {
			t.Helper()
			u, err := e.app.Vault.GetUser(ctx, e.tenant(), store.UserID(id))
			if err != nil {
				t.Fatal(err)
			}
			return *u
		}
		set := func(id string, sealed []byte) {
			t.Helper()
			u := get(id)
			before := u
			u.TotpSecretEnc = sealed
			if err := e.app.Vault.UpdateUser(ctx, before, u); err != nil {
				t.Fatal(err)
			}
		}
		url := e.url
		login := func(name, secret string) int {
			t.Helper()
			code, _ := totp.GenerateCode(secret, time.Now().Add(30*time.Second))
			st, _ := postJSONCookieStatus(t, url+"/api/auth/login", map[string]string{
				"tenant_slug": "tenant", "username": name, "password": testPW, "totp_code": code}, newJar())
			return st
		}
		// The attacker writes their own secret into the victim's account.
		own := get(bob.id).TotpSecretEnc
		set(bob.id, get(eve.id).TotpSecretEnc)
		if st := login("bob", secrets[eve.id]); st != http.StatusUnauthorized {
			t.Fatalf("login with a swapped secret: %d", st)
		}
		set(bob.id, own)

		// A database of version 1.6.11: unbound blobs, converted at the start.
		legacy := func(secret string) []byte {
			t.Helper()
			key, err := hkdf.Key(sha256.New, bytes.Repeat([]byte("s"), 32), nil, "teamvault-config-v1", 32)
			if err != nil {
				t.Fatal(err)
			}
			block, _ := aes.NewCipher(key)
			gcm, _ := cipher.NewGCM(block)
			blob := append([]byte{1}, make([]byte, gcm.NonceSize())...)
			blob = gcm.Seal(blob, blob[1:], []byte(secret), []byte("teamvault-blob-v1"))
			return blob
		}
		b := instcfg.Load(e.app.Config)
		b.TOTPBound = false
		if err := instcfg.Save(e.app.Config, e.app.ConfigStore, b); err != nil {
			t.Fatal(err)
		}
		set(bob.id, legacy(secrets[bob.id]))
		set(eve.id, []byte(base64.StdEncoding.EncodeToString([]byte(secrets[eve.id]))))
		restart := func() {
			ts := httptest.NewServer(server.New(e.app).Handler())
			t.Cleanup(ts.Close)
			url = ts.URL
		}
		restart()
		for _, u := range []policyUser{bob, eve} {
			if enc := get(u.id).TotpSecretEnc; len(enc) == 0 || enc[0] != 2 {
				t.Fatalf("not converted: %v", enc)
			}
		}
		if st := login("bob", secrets[bob.id]); st != http.StatusOK {
			t.Fatalf("login after conversion: %d", st)
		}
		// Later an unbound secret does not count any more, not even after a restart.
		set(bob.id, legacy(secrets[eve.id]))
		restart()
		if st := login("bob", secrets[eve.id]); st != http.StatusUnauthorized {
			t.Fatalf("unbound secret accepted: %d", st)
		}
	})
}

// Audit K-02: the server stores the signed keys but cannot sign itself.
func TestKeyDirectory(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		e, admin := newPolicyEnv(t, backend)
		bob := e.user("bob")
		tenant := string(e.tenant())
		enc := base64.StdEncoding.EncodeToString
		pub, priv, _ := ed25519.GenerateKey(nil)
		sealed := enc(make([]byte, 32+24+48))
		sign := func(key ed25519.PrivateKey, tenant string, u policyUser) string {
			return enc(ed25519.Sign(key, keydir.SignedMessage(tenant, u.id, u.pub)))
		}
		put := func(jar *cookieJar, extra map[string]any) int {
			body := map[string]any{"public_key_b64": enc(pub), "sealed_b64": sealed, "reauth_password": testPW}
			for k, v := range extra {
				body[k] = v
			}
			code, _ := putJSONCookieStatus(t, e.url+"/api/admin/directory", body, jar)
			return code
		}
		signatures := func(jar *cookieJar, m map[string]string) int {
			code, _ := postJSONCookieStatus(t, e.url+"/api/admin/directory/signatures", map[string]any{"signatures": m}, jar)
			return code
		}
		state := func(u policyUser) map[string]any { return getJSONCookie(t, e.url+"/api/vault/directory", u.jar) }

		if code := signatures(e.admin, map[string]string{bob.id: sign(priv, tenant, bob)}); code != http.StatusConflict {
			t.Fatalf("signature without a directory: %d", code)
		}
		if code := put(bob.jar, nil); code != http.StatusForbidden {
			t.Fatalf("member creates the directory: %d", code)
		}
		if code := put(e.admin, map[string]any{"reauth_password": ""}); code != http.StatusForbidden {
			t.Fatalf("without confirmation: %d", code)
		}
		if code := put(e.admin, nil); code != http.StatusOK {
			t.Fatalf("create: %d", code)
		}
		if code := put(e.admin, nil); code != http.StatusConflict {
			t.Fatalf("silently replaced: %d", code)
		}
		if state(admin)["own_sealed_b64"] != sealed || state(bob)["own_sealed_b64"] != "" {
			t.Fatal("the signing key belongs to its holder only")
		}

		_, foreign, _ := ed25519.GenerateKey(nil)
		for name, sig := range map[string]string{
			"foreign key": sign(foreign, tenant, bob), "other tenant": sign(priv, "x", bob), "other user": sign(priv, tenant, admin),
		} {
			if code := signatures(e.admin, map[string]string{bob.id: sig}); code != http.StatusConflict {
				t.Errorf("%s: %d", name, code)
			}
		}
		if code := signatures(e.admin, map[string]string{bob.id: sign(priv, tenant, bob)}); code != http.StatusOK {
			t.Fatalf("sign: %d", code)
		}
		if got := state(bob)["signatures"].(map[string]any); got[bob.id] != sign(priv, tenant, bob) {
			t.Fatalf("signatures: %v", got)
		}

		holder := func(jar *cookieJar, id string) int {
			code, _ := postJSONCookieStatus(t, e.url+"/api/admin/directory/holders", map[string]string{"user_id": id, "sealed_b64": sealed}, jar)
			return code
		}
		if code := holder(e.admin, bob.id); code != http.StatusBadRequest {
			t.Fatalf("a member may sign: %d", code)
		}
		putJSONCookie(t, e.url+"/api/admin/users/"+bob.id, map[string]any{"reauth_password": testPW, "roles": []string{"tenant_admin"}}, e.admin)
		bobJar, _ := e.signIn("bob", testPW)
		if code := holder(bobJar, bob.id); code != http.StatusForbidden {
			t.Fatalf("an admin allows himself: %d", code)
		}
		if code := holder(e.admin, bob.id); code != http.StatusOK {
			t.Fatalf("allow: %d", code)
		}
		if code := put(e.admin, map[string]any{"replace": true}); code != http.StatusOK {
			t.Fatalf("replace: %d", code)
		}
		if st := state(admin); len(st["signatures"].(map[string]any)) != 0 || len(st["holders"].([]any)) != 1 {
			t.Fatalf("after replacing: %v", st)
		}
		for action, n := range map[string]int{"directory.create": 2, "directory.sign": 1, "directory.holder_add": 1} {
			if got := len(e.audit(action)); got != n {
				t.Errorf("audit %s: %d", action, got)
			}
		}
	})
}
