package server_test

import (
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/teamvault/teamvault/internal/breach"
	"github.com/teamvault/teamvault/internal/cryptocore"
)

func sha1Hex(s string) string {
	sum := sha1.Sum([]byte(s))
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

func TestLeakCheckSources(t *testing.T) {
	e, admin := newPolicyEnv(t, "sqlite")
	const leaked = "Zr4!mLp9-Wq6tXc1" // strong enough, but on the list
	h := sha1Hex(leaked)
	source := func() any { return getJSONCookie(t, e.url+"/api/policy/client", admin.jar)["breach_check"] }
	get := func() (int, map[string]any) {
		return getJSONCookieStatus(t, e.url+"/api/breach/range/"+h[:5], admin.jar)
	}

	if code, _ := get(); source() != "off" || code != http.StatusNotFound {
		t.Fatal("must be off by default", source(), code)
	}
	calls := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		_, _ = w.Write([]byte(h[5:] + ":3\r\n"))
	}))
	defer ts.Close()
	defer func(old string) { breach.OnlineURL = old }(breach.OnlineURL)
	breach.OnlineURL = ts.URL + "/"
	e.policy(map[string]any{"breach_check_online": true})
	if code, body := get(); source() != "online" || code != http.StatusOK || body["suffixes"].([]any)[0] != h[5:] || calls != 1 {
		t.Fatal(source(), code, body, calls)
	}

	dir := filepath.Join(e.app.DataDir, "breach")
	_ = os.MkdirAll(dir, 0o700)
	if err := os.WriteFile(filepath.Join(dir, "pwned-passwords.txt"), []byte(h+":9\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, body := get(); source() != "local" || code != http.StatusOK || len(body["suffixes"].([]any)) != 1 || calls != 1 {
		t.Fatal("the own list must win", source(), code, body, calls)
	}
	code, body := postJSONCookieStatus(t, e.url+"/api/admin/users", map[string]string{"username": "berta", "password": leaked}, admin.jar)
	if code != http.StatusBadRequest || !strings.Contains(body["error"].(string), "Datenlecks") {
		t.Fatal("leaked login password accepted", code, body)
	}
}

func TestRenewKeys(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		e, admin := newPolicyEnv(t, backend)
		berta := e.user("berta")
		id := e.create(berta, "", admin)
		e.create(admin, "admin", berta)
		// A second key version: the first one becomes an archived envelope.
		det := getJSONCookie(t, e.url+"/api/secrets/"+id, berta.jar)
		rot := e.sealed(2, berta, admin)
		rot["base_revision"], rot["skip_history"] = det["revision"], true
		postJSONCookie(t, e.url+"/api/secrets/"+id+"/rotate", rot, berta.jar)
		if n := len(e.items("/api/secrets/"+id+"/versions", berta)); n != 0 {
			t.Fatalf("skip_history kept %d versions", n)
		}

		kp, sealed, err := cryptocore.CreateIdentity([]byte("TEST_ONLY_new"), e.argon)
		if err != nil {
			t.Fatal(err)
		}
		b64 := base64.StdEncoding.EncodeToString
		body := map[string]any{
			"public_key_b64": b64(kp.Public[:]), "encrypted_private_key_b64": b64(sealed.Ciphertext),
			"encrypted_private_key_nonce_b64": b64(sealed.Nonce), "salt_b64": b64(sealed.Salt), "argon2": e.argon,
			"encrypted_private_key_recovery_b64": b64([]byte("x")), "recovery_nonce_b64": b64(make([]byte, 24)), "recovery_salt_b64": b64(make([]byte, 16)),
			"reauth_password": "Tk7#wQz-Lx92mRb4",
		}
		dk := bytes.Repeat([]byte{7}, 32)
		envs := []map[string]any{}
		for _, it := range e.items("/api/vault/key-envelopes", berta) {
			kv := uint32(it["key_version"].(float64))
			env, err := cryptocore.SealDataKeyForRecipient(dk, kp.Public[:], kv)
			if err != nil {
				t.Fatal(err)
			}
			m := envAPI(berta.id, env)
			m["key_version"], m["secret_id"] = kv, it["secret_id"]
			envs = append(envs, m)
		}
		if len(envs) != 3 {
			t.Fatalf("%d envelopes, want 2 current and 1 archived", len(envs))
		}
		body["envelopes"] = envs[:2]
		if code, res := postJSONCookieStatus(t, e.url+"/api/vault/renew-keys", body, berta.jar); code != http.StatusConflict || res["code"] != "envelopes_changed" {
			t.Fatalf("incomplete renewal: %d %v", code, res)
		}
		old := getJSONCookie(t, e.url+"/api/vault/keys", berta.jar)["public_key_b64"]
		if old != b64(berta.pub) {
			t.Fatal("a refused renewal changed the key")
		}
		wrong := map[string]any{}
		for k, v := range body {
			wrong[k] = v
		}
		wrong["envelopes"], wrong["reauth_password"] = envs, "falsch"
		if code := e.post("/api/vault/renew-keys", wrong, berta.jar); code == http.StatusOK {
			t.Fatal("renewed without proof of identity")
		}
		other := &cookieJar{m: map[string]string{}}
		postJSON(t, e.url+"/api/auth/login", map[string]string{"tenant_slug": "tenant", "username": "berta", "password": "Tk7#wQz-Lx92mRb4"}, other)
		// One envelope is reported as unreadable and stays.
		body["envelopes"], body["unreadable"] = envs[:2], []map[string]any{{"secret_id": envs[2]["secret_id"], "key_version": envs[2]["key_version"]}}
		before := e.items("/api/vault/key-envelopes", berta)
		postJSONCookie(t, e.url+"/api/vault/renew-keys", body, berta.jar)
		after := e.items("/api/vault/key-envelopes", berta)
		for i := range after {
			b, a := before[i]["envelope"].(map[string]any)["wrapped_dk_b64"], after[i]["envelope"].(map[string]any)["wrapped_dk_b64"]
			if (a == b) != (i == 2) {
				t.Fatalf("envelope %d replaced: %v", i, a != b)
			}
		}
		if code, _ := getJSONCookieStatus(t, e.url+"/api/me", other); code != http.StatusUnauthorized {
			t.Fatal("other session survived", code)
		}
		for _, pk := range getJSONListCookie(t, e.url+"/api/users/public-keys", admin.jar) {
			if pk["user_id"] == berta.id && pk["public_key_b64"] != b64(kp.Public[:]) {
				t.Fatal("others still get the old key")
			}
		}
	})
}
