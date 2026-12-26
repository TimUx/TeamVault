package jsonfile_test

import (
	"context"
	"slices"
	"testing"

	"github.com/teamvault/teamvault/internal/store"
)

func TestDeleteGroupRevokesAccess(t *testing.T) {
	s := openTestStore(t)
	defer s.Close()
	ctx := context.Background()
	tid := store.TenantID("t")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(s.PutTenant(ctx, store.Tenant{ID: tid, Name: "T", Slug: "t", RecoveryMode: "user_kit", Status: "active"}))
	for _, g := range []store.GroupID{"gone", "stays"} {
		must(s.PutGroup(ctx, store.Group{ID: g, TenantID: tid, Name: string(g)}))
	}
	for _, m := range []store.GroupMember{
		{TenantID: tid, GroupID: "gone", UserID: "owner"},
		{TenantID: tid, GroupID: "gone", UserID: "only-group"},
		{TenantID: tid, GroupID: "gone", UserID: "direct"},
		{TenantID: tid, GroupID: "gone", UserID: "other-group"},
		{TenantID: tid, GroupID: "stays", UserID: "other-group"},
	} {
		must(s.AddGroupMember(ctx, m))
	}
	secrets := []store.SecretID{"live", "trashed"}
	for _, id := range secrets {
		var envs []store.KeyEnvelope
		for _, u := range []store.UserID{"owner", "only-group", "direct", "other-group"} {
			envs = append(envs, store.KeyEnvelope{SecretID: id, TenantID: tid, UserID: u, KeyVersion: 1, WrappedDK: []byte{1}})
		}
		must(s.CreateSecret(ctx, store.SecretMeta{
			ID: id, TenantID: tid, TitleCiphertext: []byte{1}, TitleNonce: []byte{2}, CreatedBy: "owner", Visibility: store.VisibilityShared,
		}, store.CiphertextBlob{Ciphertext: []byte{3}, Nonce: []byte{4}, KeyVersion: 1}, envs, store.ShareSet{}, nil))
		must(s.PutSecretDirectShare(ctx, store.SecretDirectShare{TenantID: tid, SecretID: id, UserID: "direct", Capability: store.CapRead}))
		for _, g := range []store.GroupID{"gone", "stays"} {
			must(s.PutSecretGroupShare(ctx, store.SecretGroupShare{TenantID: tid, SecretID: id, GroupID: g, Capability: store.CapRead}))
		}
	}
	must(s.TrashSecret(ctx, tid, "trashed", "owner", nil))

	// Without a valid audit event nothing may change.
	if _, err := s.DeleteGroup(ctx, tid, "gone", &store.AuditEvent{Action: "x"}); err == nil {
		t.Fatal("expected audit validation error")
	}
	if m, err := s.ListGroupMembers(ctx, tid, "gone"); err != nil || len(m) != 4 {
		t.Fatalf("members after failed delete: %v %v", m, err)
	}

	rotate, err := s.DeleteGroup(ctx, tid, "gone", &store.AuditEvent{
		ID: "aud", TenantID: tid, ActorID: "admin", Action: "admin.group.delete", ResourceType: "group", ResourceID: "gone",
	})
	must(err)
	slices.Sort(rotate)
	if !slices.Equal(rotate, secrets) {
		t.Fatalf("rotate = %v, want %v", rotate, secrets)
	}
	for _, id := range secrets {
		envs, err := s.ListKeyEnvelopes(ctx, tid, id)
		must(err)
		var users []string
		for _, e := range envs {
			users = append(users, string(e.UserID))
		}
		slices.Sort(users)
		if want := []string{"direct", "other-group", "owner"}; !slices.Equal(users, want) {
			t.Errorf("%s: access after delete = %v, want %v", id, users, want)
		}
	}
	shares, err := s.ListSecretGroupSharesByGroup(ctx, tid, "gone")
	must(err)
	members, err := s.ListGroupMembers(ctx, tid, "gone")
	must(err)
	if len(shares)+len(members) != 0 {
		t.Errorf("left over: shares %v, members %v", shares, members)
	}
	events, err := s.ListAudit(ctx, tid, store.AuditQuery{Limit: 10})
	must(err)
	if len(events) != 1 || events[0].Action != "admin.group.delete" {
		t.Errorf("audit = %+v", events)
	}
}
