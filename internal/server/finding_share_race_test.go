package server_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/teamvault/teamvault/internal/instcfg"
	"github.com/teamvault/teamvault/internal/store"
)

// pausingVault calls hook once, after the secret was read for the nth time.
type pausingVault struct {
	store.VaultStore
	reads int
	hook  func()
}

func (v *pausingVault) GetSecretCiphertext(ctx context.Context, t store.TenantID, id store.SecretID) (*store.CiphertextBlob, error) {
	out, err := v.VaultStore.GetSecretCiphertext(ctx, t, id)
	if v.reads--; v.reads == 0 {
		v.hook()
	}
	return out, err
}

// Audit Q-03: a new key between the check and the storing of a share left the
// recipient with an envelope for the old key, and the server reported success.
func TestFindingShareDuringRotation(t *testing.T) {
	for _, path := range []string{"share", "share-group"} {
		t.Run(path, func(t *testing.T) {
			paused := 0
			for at := 1; at <= 4; at++ {
				e, admin := newPolicyEnv(t, "sqlite")
				bob, carl := e.user("bob"), e.user("carl")
				id := e.create(admin, "write", bob)
				share := map[string]any{"envelopes": e.sealed(1, carl)["envelopes"]}
				if path == "share-group" {
					gid := postJSONCookie(t, e.url+"/api/admin/groups", map[string]string{"name": "Team"}, e.admin)["id"].(string)
					postJSONCookie(t, e.url+"/api/admin/groups/"+gid+"/members", map[string]string{"user_id": carl.id}, e.admin)
					share["group_id"] = gid
				}
				rotate := withRevision(t, e.url+"/api/secrets/"+id+"/rotate", e.sealed(2, admin, bob), admin.jar)
				done := make(chan int, 1)
				started := false
				plain := e.app.Vault
				e.app.Vault = &pausingVault{VaultStore: plain, reads: at, hook: func() {
					started = true
					go func() { done <- e.post("/api/secrets/"+id+"/rotate", rotate, admin.jar) }()
					select {
					case code := <-done:
						done <- code
					case <-time.After(500 * time.Millisecond): // waits for the share
					}
				}}
				shared := e.post("/api/secrets/"+id+"/"+path, share, admin.jar)
				rotated := 0
				if started {
					paused++
					rotated = <-done
				}
				e.app.Vault = plain
				code, got := getJSONCookieStatus(t, e.url+"/api/secrets/"+id, carl.jar)
				if code != http.StatusOK {
					continue
				}
				env, _ := got["envelope"].(map[string]any)
				if env["key_version"] != got["key_version"] {
					t.Errorf("read %d: share %d, rotation %d: key version %v, envelope %v", at, shared, rotated, got["key_version"], env["key_version"])
				}
			}
			if paused == 0 {
				t.Fatal("the rotation never ran in between")
			}
		})
	}
}

// Audit S-16: whoever changes the address of a person first also redirects the
// warning about a reset.
func TestFindingAddressChangeNeedsConfirmation(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		e, _ := newPolicyEnv(t, backend)
		port, mails := fakeSMTP(t)
		bob := e.user("bob")
		url := e.url + "/api/admin/users/" + bob.id
		putJSONCookie(t, e.url+"/api/me/profile", map[string]string{"display_name": "Bob", "email": "alt@example.test"}, bob.jar)
		putJSONCookie(t, e.url+"/api/admin/mail", instcfg.MailConfig{Enabled: true, Host: "127.0.0.1", Port: port, From: "vault@example.test", Username: "vault", Password: "right"}, e.admin)

		stored := func() *store.UserRecord {
			u, err := e.app.Vault.GetUser(t.Context(), e.tenant(), store.UserID(bob.id))
			if err != nil {
				t.Fatal(err)
			}
			return u
		}
		for _, c := range []map[string]any{
			{"display_name": "Bob", "email": "neu@example.test"},
			{"display_name": "Anderer Name", "email": "alt@example.test"},
			{"display_name": "Bob", "email": "neu@example.test", "reauth_password": "falsch"},
		} {
			code, res := putJSONCookieStatus(t, url, c, e.admin)
			if u := stored(); code != http.StatusForbidden || res["code"] != "reauth_required" || u.Email != "alt@example.test" || u.DisplayName != "Bob" {
				t.Errorf("%v: %d %v, stored %q %q", c, code, res, u.DisplayName, u.Email)
			}
		}
		if code, res := putJSONCookieStatus(t, url, map[string]any{"display_name": "Bob", "email": "alt@example.test", "roles": []string{"member"}}, e.admin); code != http.StatusOK {
			t.Errorf("nothing changed: %d %v", code, res)
		}
		time.Sleep(200 * time.Millisecond)
		if m := mails(); strings.Contains(m, "Mailadresse") {
			t.Fatalf("mail without a change: %s", m)
		}

		putJSONCookie(t, url, map[string]any{"display_name": "Bob", "email": "neu@example.test", "reauth_password": testPW}, e.admin)
		if got := stored().Email; got != "neu@example.test" {
			t.Fatalf("stored %q", got)
		}
		for end := time.Now().Add(5 * time.Second); !strings.Contains(mails(), "alt@example.test"); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("no mail to the old address: %q", mails())
			}
		}
		if strings.Contains(mails(), "neu@example.test") {
			t.Error("the mail must not name the new address")
		}
		found := false
		for _, ev := range e.audit("admin.user.update") {
			meta, _ := ev["metadata"].(map[string]any)
			found = found || meta["old_email"] == "alt@example.test" && meta["email"] == "neu@example.test"
		}
		if !found {
			t.Error("the audit log does not name both addresses")
		}
	})
}
