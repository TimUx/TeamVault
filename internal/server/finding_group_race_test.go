package server_test

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/teamvault/teamvault/internal/store"
)

// raceStore runs during right before new keys are stored, when all recipients
// have been checked already.
type raceStore struct {
	store.VaultStore
	during func()
}

func (s *raceStore) CreateSecret(ctx context.Context, meta store.SecretMeta, blob store.CiphertextBlob, envs []store.KeyEnvelope, shares store.ShareSet, audit *store.AuditEvent) error {
	s.during()
	return s.VaultStore.CreateSecret(ctx, meta, blob, envs, shares, audit)
}

func (s *raceStore) RotateSecret(ctx context.Context, tenant store.TenantID, id store.SecretID, old uint32, meta store.SecretMeta, blob store.CiphertextBlob, envs []store.KeyEnvelope, drop store.ShareDrop, by store.UserID, keep int, audit *store.AuditEvent) error {
	s.during()
	return s.VaultStore.RotateSecret(ctx, tenant, id, old, meta, blob, envs, drop, by, keep, audit)
}

// Somebody leaves the group, or the group is deleted, while a secret shared with
// it is created or gets a new key. The former member must not keep that key.
func TestFindingLeavingGroupDuringNewKey(t *testing.T) {
	for _, action := range []string{"create", "rotate"} {
		for _, leave := range []string{"member", "group"} {
			t.Run(action+"/"+leave, func(t *testing.T) {
				eachBackend(t, func(t *testing.T, backend string) {
					e, admin := newPolicyEnv(t, backend)
					carl := e.user("carl")
					gid := postJSONCookie(t, e.url+"/api/admin/groups", map[string]string{"name": "Team"}, e.admin)["id"].(string)
					postJSONCookie(t, e.url+"/api/admin/groups/"+gid+"/members", map[string]string{"user_id": carl.id}, e.admin)
					path := "/api/admin/groups/" + gid
					if leave == "member" {
						path += "/members/" + carl.id
					}

					create := func() string {
						body := e.sealed(1, admin, carl)
						body["share_group_ids"] = []string{gid}
						return postJSONCookie(t, e.url+"/api/secrets", body, admin.jar)["id"].(string)
					}
					var id string
					if action == "rotate" {
						id = create()
					}

					left := make(chan string, 1)
					e.app.Vault = &raceStore{VaultStore: e.app.Vault, during: func() {
						done := make(chan struct{})
						go func() {
							defer close(done)
							defer close(left)
							code, res := deleteJSONCookie(t, e.url+path, e.admin)
							left <- fmt.Sprint(code, res["rotate_secret_ids"])
						}()
						select { // it has to wait for the new key; without the lock it gets ahead
						case <-done:
						case <-time.After(300 * time.Millisecond):
						}
					}}
					if action == "create" {
						id = create()
					} else if code := e.post("/api/secrets/"+id+"/rotate", e.sealed(2, admin, carl), admin.jar); code != http.StatusOK {
						t.Fatalf("rotate: HTTP %d", code)
					}
					if got, want := <-left, fmt.Sprint(http.StatusOK, []string{id}); got != want {
						t.Fatalf("status and secrets that need a new key: %s, want %s", got, want)
					}

					envs, err := e.app.Vault.ListKeyEnvelopes(t.Context(), e.tenant(), store.SecretID(id))
					if err != nil || len(envs) != 1 || string(envs[0].UserID) != admin.id {
						t.Fatalf("%d keys after leaving, want only the owner's: %v", len(envs), err)
					}
					if code, _ := getJSONCookieStatus(t, e.url+"/api/secrets/"+id, carl.jar); code != http.StatusForbidden {
						t.Fatalf("former member opens the secret: HTTP %d", code)
					}
				})
			})
		}
	}
}
