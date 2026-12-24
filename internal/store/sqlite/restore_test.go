package sqlite_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/teamvault/teamvault/internal/store"
	"github.com/teamvault/teamvault/internal/store/sqlite"
)

func snapshotOf(t *testing.T, rec store.SnapshotRecords) store.StoreSnapshot {
	t.Helper()
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return store.StoreSnapshot{FormatVersion: 1, Records: raw, ChecksumSHA256: hex.EncodeToString(sum[:])}
}

func seedForRestore(t *testing.T, s *sqlite.Store) {
	t.Helper()
	ctx := context.Background()
	for _, err := range []error{
		s.PutTenant(ctx, store.Tenant{ID: "t1", Name: "T", Slug: "t", RecoveryMode: "user_kit", Status: "active"}),
		s.UpsertUser(ctx, store.UserRecord{ID: "u1", TenantID: "t1", Username: "alice", AuthBackend: "local", Status: "active"}),
		s.PutSecretMeta(ctx, store.SecretMeta{ID: "s1", TenantID: "t1", TitleCiphertext: []byte("t"), TitleNonce: []byte("n"), CreatedBy: "u1"}),
		s.PutSecretCiphertext(ctx, "t1", "s1", store.CiphertextBlob{Ciphertext: []byte("c"), Nonce: []byte("n"), KeyVersion: 1}),
		s.PutKeyEnvelope(ctx, store.KeyEnvelope{SecretID: "s1", TenantID: "t1", UserID: "u1", KeyVersion: 1, WrappedDK: []byte("k")}),
		s.AppendAudit(ctx, store.AuditEvent{ID: "a1", TenantID: "t1", ActorID: "u1", Action: "test"}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
}

// checkSeed reports whether the seeded user, secret and audit entry exist.
func checkSeed(t *testing.T, s *sqlite.Store, wantData bool) {
	t.Helper()
	ctx := context.Background()
	_, userErr := s.GetUser(ctx, "t1", "u1")
	blob, _ := s.GetSecretCiphertext(ctx, "t1", "s1")
	envs, _ := s.ListKeyEnvelopes(ctx, "t1", "s1")
	if got := userErr == nil && blob != nil && len(envs) == 1; got != wantData {
		t.Fatalf("data present = %v, want %v (user: %v, blob: %v, envelopes: %d)", got, wantData, userErr, blob != nil, len(envs))
	}
	if audit, err := s.ListAudit(ctx, "t1", store.AuditQuery{Limit: 10}); err != nil || len(audit) != 1 || audit[0].ID != "a1" {
		t.Fatalf("audit = %+v, %v", audit, err)
	}
}

// Audit B-02: a snapshot that fails halfway must leave everything as it was.
func TestFailedRestoreChangesNothing(t *testing.T) {
	s := open(t)
	defer s.Close()
	seedForRestore(t, s)
	tenant := store.Tenant{ID: "t2", Name: "X", Slug: "x", RecoveryMode: "user_kit", Status: "active"}
	twice := []store.UserRecord{
		{ID: "x1", TenantID: "t2", Username: "same", AuthBackend: "local", Status: "active"},
		{ID: "x2", TenantID: "t2", Username: "same", AuthBackend: "local", Status: "active"},
	}
	own := store.TenantID("t1")
	for name, snap := range map[string]store.StoreSnapshot{
		"duplicate user": snapshotOf(t, store.SnapshotRecords{Tenants: []store.Tenant{tenant}, Users: twice}),
		"late failure": snapshotOf(t, store.SnapshotRecords{Tenants: []store.Tenant{tenant}, Users: twice[:1],
			GroupShares: []store.SecretGroupShare{{TenantID: "t2"}}}),
		"no tenants": snapshotOf(t, store.SnapshotRecords{}),
	} {
		for _, filter := range []*store.TenantID{nil, &own} {
			snap.TenantFilter = filter
			if err := s.ImportSnapshot(context.Background(), snap, store.ImportReplace); err == nil {
				t.Fatalf("%s: accepted", name)
			}
			checkSeed(t, s, true)
			if _, err := s.GetTenant(context.Background(), "t2"); err != store.ErrNotFound {
				t.Fatalf("%s: partly imported: %v", name, err)
			}
		}
	}
}

func TestRestoreKeepsAuditLog(t *testing.T) {
	own := store.TenantID("t1")
	for _, filter := range []*store.TenantID{nil, &own} {
		s := open(t)
		defer s.Close()
		seedForRestore(t, s)
		snap := snapshotOf(t, store.SnapshotRecords{Tenants: []store.Tenant{
			{ID: "t1", Name: "Old", Slug: "t", RecoveryMode: "user_kit", Status: "active"}}})
		snap.TenantFilter = filter
		if err := s.ImportSnapshot(context.Background(), snap, store.ImportReplace); err != nil {
			t.Fatal(err)
		}
		checkSeed(t, s, false) // replaced data gone, audit entry kept
	}
}
