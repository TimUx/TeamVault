package server_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/teamvault/teamvault/internal/store"
)

// Audit S-11: a key without a share gives access that nobody sees in the list.
func TestFindingNoKeyWithoutShare(t *testing.T) {
	for _, backend := range []string{"sqlite", "json"} {
		t.Run(backend, func(t *testing.T) {
			e, admin := newPolicyEnv(t, backend)
			bob, carl, dora := e.user("bob"), e.user("carl"), e.user("dora")
			gid := postJSONCookie(t, e.url+"/api/admin/groups", map[string]string{"name": "Team"}, e.admin)["id"].(string)
			postJSONCookie(t, e.url+"/api/admin/groups/"+gid+"/members", map[string]string{"user_id": carl.id}, e.admin)
			can := func(id string, u policyUser) bool {
				code, _ := getJSONCookieStatus(t, e.url+"/api/secrets/"+id, u.jar)
				return code == http.StatusOK
			}

			body := e.sealed(1, admin, bob, carl, dora)
			body["share_user_ids"], body["share_group_ids"] = []string{bob.id}, []string{gid}
			if code := e.post("/api/secrets", body, admin.jar); code != http.StatusBadRequest {
				t.Fatalf("create with a key for somebody without a share: %d, want 400", code)
			}
			body = e.sealed(1, admin, bob, carl)
			body["share_user_ids"], body["share_group_ids"] = []string{bob.id}, []string{gid}
			body["share_capability"] = "admin"
			id := postJSONCookie(t, e.url+"/api/secrets", body, admin.jar)["id"].(string)
			if !can(id, bob) || !can(id, carl) {
				t.Fatal("recipients cannot open the new secret")
			}

			// A new recipient needs a share first.
			if code := e.post("/api/secrets/"+id+"/rotate", e.sealed(2, admin, bob, carl, dora), admin.jar); code != http.StatusConflict {
				t.Fatalf("rotate with a key for a stranger: %d, want 409", code)
			}
			// Nobody keeps the key while the share ends.
			rotate := e.sealed(2, admin, bob, carl)
			rotate["drop_group_ids"] = []string{gid}
			if code := e.post("/api/secrets/"+id+"/rotate", rotate, admin.jar); code != http.StatusConflict {
				t.Fatalf("rotate with a key for a dropped group member: %d, want 409", code)
			}
			if !can(id, carl) {
				t.Fatal("a refused rotation took the access away")
			}
			rotate = e.sealed(2, admin, bob)
			rotate["drop_group_ids"] = []string{gid}
			if code := e.post("/api/secrets/"+id+"/rotate", rotate, admin.jar); code != http.StatusOK {
				t.Fatalf("rotate: %d", code)
			}
			if can(id, carl) || !can(id, bob) {
				t.Fatal("wrong access after the rotation")
			}

			// Whoever gives up the own share loses access, although clients include their key.
			rotate = e.sealed(3, admin, bob)
			rotate["drop_user_ids"] = []string{bob.id}
			if code := e.post("/api/secrets/"+id+"/rotate", rotate, bob.jar); code != http.StatusOK {
				t.Fatalf("giving up the own share: %d", code)
			}
			if can(id, bob) || !can(id, admin) {
				t.Fatal("wrong access after giving up the own share")
			}
			if got := getJSONCookie(t, e.url+"/api/secrets/"+id+"/access", admin.jar)["visibility"]; got != string(store.VisibilityPrivate) {
				t.Errorf("visibility without shares: %v", got)
			}

			// A key left over from an older version does not block a renewal.
			envs, err := e.app.Vault.ListKeyEnvelopes(context.Background(), e.tenant(), store.SecretID(id))
			if err != nil || len(envs) != 1 {
				t.Fatalf("envelopes: %v %v", envs, err)
			}
			envs[0].UserID = store.UserID(dora.id)
			if err := e.app.Vault.PutKeyEnvelope(context.Background(), envs[0]); err != nil {
				t.Fatal(err)
			}
			// It is reported to those who manage the secret, and only to them.
			left := e.items("/api/secrets/leftover-access", admin)
			if len(left) != 1 || left[0]["secret_id"] != id || left[0]["users"].([]any)[0].(map[string]any)["username"] != "dora" {
				t.Fatalf("leftover access: %v", left)
			}
			if got := e.items("/api/secrets/leftover-access", dora); len(got) != 0 {
				t.Fatalf("leftover access shown to a reader: %v", got)
			}
			if code := e.post("/api/secrets/"+id+"/rotate", e.sealed(4, admin, dora), admin.jar); code != http.StatusOK {
				t.Fatalf("renewal with a leftover key: %d", code)
			}
			rotate = e.sealed(5, admin)
			rotate["drop_user_ids"] = []string{dora.id}
			if code := e.post("/api/secrets/"+id+"/rotate", rotate, admin.jar); code != http.StatusOK || can(id, dora) {
				t.Fatalf("removing the leftover key: %d", code)
			}
			if got := e.items("/api/secrets/leftover-access", admin); len(got) != 0 {
				t.Fatalf("leftover access after the removal: %v", got)
			}
		})
	}
}
