package server_test

import (
	"net/http"
	"testing"

	"github.com/teamvault/teamvault/internal/store"
)

// Audit S-05: whoever may share a secret must not break or cut the access of
// others by sharing it again.
func TestSharingAgainKeepsTheAccessOfOthers(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		e, admin := newPolicyEnv(t, backend)
		bob, eve, mia := e.user("bob"), e.user("eve"), e.user("mia")
		id := e.create(admin, store.CapShare, bob, eve)
		wrapped := func(u policyUser) any {
			return getJSONCookie(t, e.url+"/api/secrets/"+id, u.jar)["envelope"].(map[string]any)["wrapped_dk_b64"]
		}
		share := func(by policyUser, capability string, to ...policyUser) (int, map[string]any) {
			body := map[string]any{"envelopes": e.sealed(1, to...)["envelopes"]} // sealed for a wrong data key
			if capability != "" {
				body["capability"] = capability
			}
			return postJSONCookieStatus(t, e.url+"/api/secrets/"+id+"/share", body, by.jar)
		}
		want := func(u policyUser, capability string) {
			t.Helper()
			if got := e.capability(id, u); got != capability {
				t.Fatalf("capability %q, want %q", got, capability)
			}
		}
		owner, bobs := wrapped(admin), wrapped(bob)
		if owner == nil || bobs == nil {
			t.Fatal("no envelopes to compare")
		}

		if code, res := share(eve, "", admin, bob, mia); code != http.StatusOK {
			t.Fatalf("share again: %d %v", code, res)
		}
		if wrapped(admin) != owner || wrapped(bob) != bobs {
			t.Fatal("envelope of another person replaced")
		}
		want(bob, store.CapShare)
		want(mia, store.CapWrite) // new access still works
		if code, _ := share(eve, store.CapWrite, bob); code != http.StatusForbidden {
			t.Fatalf("cut rights of another person: %d", code)
		}
		want(bob, store.CapShare)
		if code, _ := share(eve, store.CapShare, mia); code != http.StatusOK {
			t.Fatalf("raise up to the own rights: %d", code)
		}
		want(mia, store.CapShare)
		if code, _ := share(admin, store.CapWrite, bob); code != http.StatusOK {
			t.Fatalf("owner cuts rights: %d", code)
		}
		want(bob, store.CapWrite)

		// The same through a group.
		gid := postJSONCookie(t, e.url+"/api/admin/groups", map[string]string{"name": "team"}, e.admin)["id"].(string)
		for _, u := range []policyUser{admin, bob} {
			postJSONCookie(t, e.url+"/api/admin/groups/"+gid+"/members", map[string]string{"user_id": u.id}, e.admin)
		}
		group := func(by policyUser, capability string) int {
			return e.post("/api/secrets/"+id+"/share-group", map[string]any{"group_id": gid, "capability": capability, "envelopes": e.sealed(1, admin, bob)["envelopes"]}, by.jar)
		}
		if code := group(admin, store.CapShare); code != http.StatusOK {
			t.Fatalf("share with group: %d", code)
		}
		if code := group(eve, store.CapWrite); code != http.StatusForbidden {
			t.Fatalf("cut rights of a group: %d", code)
		}
		want(bob, store.CapShare)
		if wrapped(admin) != owner || wrapped(bob) != bobs {
			t.Fatal("envelope replaced through the group")
		}
		if code := group(admin, store.CapWrite); code != http.StatusOK {
			t.Fatalf("owner cuts rights of the group: %d", code)
		}
		want(bob, store.CapWrite)
	})
}
