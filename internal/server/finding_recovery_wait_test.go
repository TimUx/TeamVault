package server_test

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"testing"
	"time"

	"github.com/teamvault/teamvault/internal/cryptocore"
	"github.com/teamvault/teamvault/internal/store"
)

// Audit S-03: an admin who resets somebody's sign-in cannot file a recovery
// request in that person's name right away.
func TestRecoveryWaitsAfterReset(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		e, _ := newPolicyEnv(t, backend)
		const pw = "Tk7#wQz-Lx92mRb4"
		enc := base64.StdEncoding.EncodeToString
		if code := e.post("/api/admin/tenant/recovery", map[string]any{"recovery_mode": "admin_escrow", "confirm": "REONBOARD"}, e.admin); code != http.StatusOK {
			t.Fatalf("escrow mode: %d", code)
		}
		id := postJSONCookie(t, e.url+"/api/admin/users", map[string]string{"username": "opfer", "password": pw}, e.admin)["id"].(string)
		ten, err := e.app.Vault.GetTenantBySlug(t.Context(), "tenant")
		if err != nil {
			t.Fatal(err)
		}
		change := func(f func(u *store.UserRecord)) {
			t.Helper()
			u, err := e.app.Vault.GetUser(t.Context(), ten.ID, store.UserID(id))
			if err != nil {
				t.Fatal(err)
			}
			before := *u
			f(u)
			if err := e.app.Vault.UpdateUser(t.Context(), before, *u); err != nil {
				t.Fatal(err)
			}
		}
		now := time.Now().UTC()
		change(func(u *store.UserRecord) {
			u.Status, u.OnboardedAt, u.PublicKey = "active", &now, bytes.Repeat([]byte{5}, 32)
			u.EscrowEnvelope, u.EscrowEnvelopeKey = make([]byte, 104), bytes.Repeat([]byte{6}, 32)
		})
		request := func(password string) (int, map[string]any) {
			t.Helper()
			jar := &cookieJar{m: map[string]string{}}
			postJSON(t, e.url+"/api/auth/login", map[string]string{"tenant_slug": "tenant", "username": "opfer", "password": password}, jar)
			kp, sealed, err := cryptocore.CreateIdentity([]byte("TEST_ONLY_x"), e.argon)
			if err != nil {
				t.Fatal(err)
			}
			return e.as("", "", jar, http.MethodPost, "/api/vault/recovery", map[string]any{
				"public_key_b64": enc(kp.Public[:]), "encrypted_private_key_b64": enc(sealed.Ciphertext),
				"encrypted_private_key_nonce_b64": enc(sealed.Nonce), "salt_b64": enc(sealed.Salt), "argon2": e.argon, "reauth_password": password,
			})
		}
		if code, out := request(pw); code != http.StatusOK {
			t.Fatalf("without a reset: %d %v", code, out)
		}

		base := "/api/admin/users/" + id
		const chosen = "Vm4!kRt-Pz81nXc6"
		steps := []struct {
			what, method, path string
			body               map[string]any
			password           string
		}{
			{"password reset", http.MethodPost, base + "/password", map[string]any{"password": chosen}, chosen},
			{"password in the user form", http.MethodPut, base, map[string]any{"password": pw}, pw},
			{"2FA reset", http.MethodPost, base + "/totp/reset", map[string]any{}, pw},
			{"passkey reset", http.MethodPost, base + "/passkeys/reset", map[string]any{}, pw},
		}
		for _, s := range steps {
			change(func(u *store.UserRecord) { u.AccessResetAt, u.TotpEnabled = nil, s.what == "2FA reset" })
			if s.what == "passkey reset" {
				if err := e.app.Vault.PutWebAuthnCredential(t.Context(), store.WebAuthnCredential{ID: "pk1", TenantID: ten.ID, UserID: store.UserID(id), CredentialID: []byte("c1"), PublicKey: []byte("k")}); err != nil {
					t.Fatal(err)
				}
			}
			s.body["reauth_password"] = testPW
			if code, out := e.as("", "", e.admin, s.method, s.path, s.body); code != http.StatusOK {
				t.Fatalf("%s: %d %v", s.what, code, out)
			}
			change(func(u *store.UserRecord) { u.MustChangePassword = false })
			if code, out := request(s.password); code != http.StatusConflict || out["code"] != "recovery_wait" || out["not_before"] == nil {
				t.Fatalf("request after %s: %d %v", s.what, code, out)
			}
			// Two days later it works.
			change(func(u *store.UserRecord) { at := now.Add(-49 * time.Hour); u.AccessResetAt = &at })
			if code, out := request(s.password); code != http.StatusOK {
				t.Fatalf("two days after %s: %d %v", s.what, code, out)
			}
		}
	})
}
