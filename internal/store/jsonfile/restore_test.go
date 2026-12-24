package jsonfile_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/teamvault/teamvault/internal/store"
	"github.com/teamvault/teamvault/internal/store/jsonfile"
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

func seedForRestore(t *testing.T, s *jsonfile.Store) {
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
func checkSeed(t *testing.T, s *jsonfile.Store, wantData bool) {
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

// Audit B-02: a restore that cannot be saved must leave everything as it was.
func TestFailedRestoreChangesNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.json")
	s, err := jsonfile.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	seedForRestore(t, s)
	other := snapshotOf(t, store.SnapshotRecords{Tenants: []store.Tenant{{ID: "t2", Name: "X", Slug: "x", Status: "active"}}})
	own := store.TenantID("t1")
	if err := os.Mkdir(path+".tmp", 0o700); err != nil { // the new file cannot be written
		t.Fatal(err)
	}
	for _, filter := range []*store.TenantID{nil, &own} {
		other.TenantFilter = filter
		if err := s.ImportSnapshot(context.Background(), other, store.ImportReplace); err == nil {
			t.Fatal("unsaved restore reported as done")
		}
		checkSeed(t, s, true)
		if _, err := s.GetTenant(context.Background(), "t2"); err != store.ErrNotFound {
			t.Fatalf("partly imported: %v", err)
		}
	}
	if err := os.Remove(path + ".tmp"); err != nil {
		t.Fatal(err)
	}
	if err := s.ImportSnapshot(context.Background(), snapshotOf(t, store.SnapshotRecords{}), store.ImportReplace); err == nil {
		t.Fatal("snapshot without tenants accepted")
	}
	checkSeed(t, s, true)
}

func TestRestoreKeepsAuditLog(t *testing.T) {
	own := store.TenantID("t1")
	for _, filter := range []*store.TenantID{nil, &own} {
		s := openTestStore(t)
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
