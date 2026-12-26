package sqlite_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/teamvault/teamvault/internal/store"
	"github.com/teamvault/teamvault/internal/store/sqlite"
)

func openPath(t *testing.T) (*sqlite.Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vault.db")
	s, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, path
}

// Audit S-11: entry, keys, shares and visibility are saved together or not at all.
func TestSharesAreSavedWithTheSecret(t *testing.T) {
	s, path := openPath(t)
	ctx := context.Background()
	const tid, sid = store.TenantID("t1"), store.SecretID("s1")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(s.PutTenant(ctx, store.Tenant{ID: tid, Name: "A", Slug: "a", RecoveryMode: "user_kit", Status: "active"}))
	env := func(u store.UserID, version uint32) store.KeyEnvelope {
		return store.KeyEnvelope{SecretID: sid, TenantID: tid, UserID: u, KeyVersion: version, WrappedDK: []byte{1}}
	}
	direct := func(u store.UserID) store.SecretDirectShare {
		return store.SecretDirectShare{TenantID: tid, SecretID: sid, UserID: u, Capability: store.CapWrite}
	}
	group := store.SecretGroupShare{TenantID: tid, SecretID: sid, GroupID: "g1", Capability: store.CapWrite}
	meta := store.SecretMeta{ID: sid, TenantID: tid, TitleCiphertext: []byte{1}, TitleNonce: []byte{2}, CreatedBy: "owner", Visibility: store.VisibilityShared}
	blob := func(version uint32) store.CiphertextBlob {
		return store.CiphertextBlob{Ciphertext: []byte{byte(version)}, Nonce: []byte{4}, KeyVersion: version}
	}
	// state describes everything the calls below may change.
	state := func() string {
		t.Helper()
		m, err := s.GetSecretMeta(ctx, tid, sid)
		if errors.Is(err, store.ErrNotFound) {
			m = &store.SecretMeta{Visibility: "none"}
		} else {
			must(err)
		}
		envs, err := s.ListKeyEnvelopes(ctx, tid, sid)
		must(err)
		users, err := s.ListSecretDirectShares(ctx, tid, sid)
		must(err)
		groups, err := s.ListSecretGroupShares(ctx, tid, sid)
		must(err)
		var parts []string
		for _, e := range envs {
			parts = append(parts, fmt.Sprintf("key:%s/%d", e.UserID, e.KeyVersion))
		}
		for _, u := range users {
			parts = append(parts, "user:"+string(u.UserID))
		}
		for _, g := range groups {
			parts = append(parts, "group:"+string(g.GroupID))
		}
		slices.Sort(parts)
		return string(m.Visibility) + " " + strings.Join(parts, " ")
	}
	// step runs the change once with a failure at its end, then for real.
	step := func(name, table, want string, change func() error) {
		t.Helper()
		before := state()
		repair := func() func() {
			db, err := sql.Open("sqlite", path)
			must(err)
			defer db.Close()
			for _, event := range []string{"INSERT", "DELETE"} {
				_, err = db.Exec("CREATE TRIGGER fail_" + event + " BEFORE " + event + " ON " + table + " BEGIN SELECT RAISE(ABORT, 'disk full'); END")
				must(err)
			}
			return func() {
				db, err := sql.Open("sqlite", path)
				must(err)
				defer db.Close()
				_, err = db.Exec("DROP TRIGGER fail_INSERT; DROP TRIGGER fail_DELETE")
				must(err)
			}
		}()
		err := change()
		repair()
		if err == nil {
			t.Fatalf("%s: the prepared failure did not occur", name)
		}
		if got := state(); got != before {
			t.Fatalf("%s failed but left a part behind: %s, before %s", name, got, before)
		}
		must(change())
		if got := state(); got != want {
			t.Fatalf("%s: %s, want %s", name, got, want)
		}
	}
	step("create", "secret_group_shares", "shared group:g1 key:bob/1 key:owner/1 user:bob", func() error {
		return s.CreateSecret(ctx, meta, blob(1), []store.KeyEnvelope{env("owner", 1), env("bob", 1)},
			store.ShareSet{Users: []store.SecretDirectShare{direct("bob")}, Groups: []store.SecretGroupShare{group}}, nil)
	})
	step("rotate", "secret_group_shares", "private key:owner/2", func() error {
		return s.RotateSecret(ctx, tid, sid, 1, meta, blob(2), []store.KeyEnvelope{env("owner", 2)},
			store.ShareDrop{Users: []store.UserID{"bob"}, Groups: []store.GroupID{"g1"}}, "owner", 10, nil)
	})
	step("share", "secret_direct_shares", "shared key:carl/2 key:owner/2 user:carl", func() error {
		return s.ShareSecret(ctx, []store.KeyEnvelope{env("carl", 2)}, []store.SecretDirectShare{direct("carl")}, nil)
	})
	step("share with group", "secret_group_shares", "shared group:g1 key:carl/2 key:dora/2 key:owner/2 user:carl", func() error {
		return s.ShareSecretGroup(ctx, []store.KeyEnvelope{env("dora", 2)}, group, nil)
	})

	// A step in the middle that is refused takes the earlier ones with it.
	before := state()
	err := s.ShareSecret(ctx, []store.KeyEnvelope{env("eva", 2), env("bob", 1)}, []store.SecretDirectShare{direct("eva")}, nil)
	if !errors.Is(err, store.ErrRevokedEnvelope) {
		t.Fatalf("revoked envelope: %v", err)
	}
	if got := state(); got != before {
		t.Fatalf("refused share left a part behind: %s", got)
	}
}
