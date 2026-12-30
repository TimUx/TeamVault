package sqlite_test

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/teamvault/teamvault/internal/store"
	"github.com/teamvault/teamvault/internal/store/sqlite"
)

func TestOfflineKeyPolicyMigrationAndPersistence(t *testing.T) {
	dsn := filepath.Join(t.TempDir(), "legacy.db")
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`
CREATE TABLE tenants (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, slug TEXT NOT NULL UNIQUE,
  recovery_mode TEXT NOT NULL, escrow_allowed INTEGER NOT NULL DEFAULT 1,
  totp_required INTEGER NOT NULL DEFAULT 0, escrow_public_key BLOB,
  status TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
INSERT INTO tenants VALUES ('t1', 'Tenant', 'tenant', 'user_kit', 1, 0, NULL,
  'active', '2025-01-01T00:00:00Z', '2025-01-01T00:00:00Z');
`)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := sqlite.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	tenant, err := s.GetTenant(ctx, "t1")
	if err != nil || tenant.OfflineKeyRequirement != "" || tenant.BlockPlainExports || tenant.ExportPublicKey != "" {
		t.Fatalf("legacy tenant: %+v, %v", tenant, err)
	}
	stale := *tenant
	requirement := "HARDWARE"
	block, recipient := true, "tenant export key"
	if err := s.SetTenantSecurityPolicy(ctx, tenant.ID, store.TenantSecurityPolicy{
		OfflineKeyRequirement: &requirement, BlockPlainExports: &block, ExportPublicKey: &recipient,
	}); err != nil {
		t.Fatal(err)
	}
	stale.Name = "Tenant renamed"
	if err := s.PutTenant(ctx, stale); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = sqlite.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	tenant, err = s.GetTenantBySlug(ctx, "tenant")
	if err != nil || tenant.OfflineKeyRequirement != "HARDWARE" ||
		!tenant.BlockPlainExports || tenant.ExportPublicKey != recipient {
		t.Fatalf("persisted tenant: %+v, %v", tenant, err)
	}
	tenants, err := s.ListTenants(ctx)
	if err != nil || len(tenants) != 1 || tenants[0].OfflineKeyRequirement != "HARDWARE" {
		t.Fatalf("listed tenants: %+v, %v", tenants, err)
	}
	snapshot, err := s.ExportSnapshot(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	weaker := "ANY"
	allow, empty := false, ""
	if err := s.SetTenantSecurityPolicy(ctx, "t1", store.TenantSecurityPolicy{
		OfflineKeyRequirement: &weaker, BlockPlainExports: &allow, ExportPublicKey: &empty,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.ImportSnapshot(ctx, *snapshot, store.ImportMerge); err != nil {
		t.Fatal(err)
	}
	tenant, err = s.GetTenant(ctx, "t1")
	if err != nil || tenant.OfflineKeyRequirement != "HARDWARE" ||
		!tenant.BlockPlainExports || tenant.ExportPublicKey != recipient {
		t.Fatalf("restored tenant: %+v, %v", tenant, err)
	}
}

func TestTenantIsolationAndOpaqueRoundTrip(t *testing.T) {
	s := open(t)
	defer s.Close()
	ctx := context.Background()
	if _, err := s.ListUsers(ctx, "", store.UserQuery{}); err != store.ErrTenantRequired {
		t.Fatalf("got %v", err)
	}

	tid := store.TenantID("tenant-a")
	if err := s.PutTenant(ctx, store.Tenant{
		ID: tid, Name: "A", Slug: "a", RecoveryMode: "user_kit", EscrowAllowed: true, Status: "active",
	}); err != nil {
		t.Fatal(err)
	}
	uid := store.UserID("user-1")
	if err := s.UpsertUser(ctx, store.UserRecord{
		ID: uid, TenantID: tid, Username: "alice", AuthBackend: "local", Status: "active",
		RolesJSON: `["tenant_admin"]`, PublicKey: []byte{1, 2, 3}, EncryptedPrivateKey: []byte{9, 9, 9},
	}); err != nil {
		t.Fatal(err)
	}
	sid := store.SecretID("sec-1")
	titleCT := []byte{0xde, 0xad}
	if err := s.PutSecretMeta(ctx, store.SecretMeta{
		ID: sid, TenantID: tid, TitleCiphertext: titleCT, TitleNonce: []byte{1}, CreatedBy: uid,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutSecretCiphertext(ctx, tid, sid, store.CiphertextBlob{
		Ciphertext: []byte{0xca}, Nonce: []byte{0xfe}, KeyVersion: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutKeyEnvelope(ctx, store.KeyEnvelope{
		SecretID: sid, TenantID: tid, UserID: uid, KeyVersion: 1, WrappedDK: []byte{0x11},
	}); err != nil {
		t.Fatal(err)
	}
	meta, err := s.GetSecretMeta(ctx, tid, sid)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(meta.TitleCiphertext, titleCT) {
		t.Fatal("ciphertext mismatch")
	}
	_ = s.InvalidateKeyVersion(ctx, tid, sid, 1)
	envs, _ := s.ListKeyEnvelopes(ctx, tid, sid)
	if len(envs) != 0 {
		t.Fatalf("revoked still listed: %d", len(envs))
	}

	other := store.TenantID("t-b")
	_ = s.PutTenant(ctx, store.Tenant{ID: other, Name: "B", Slug: "b", RecoveryMode: "user_kit", Status: "active"})
	if _, err := s.GetSecretMeta(ctx, other, sid); err != store.ErrNotFound {
		t.Fatalf("cross-tenant: %v", err)
	}

	snap, err := s.ExportSnapshot(ctx, &tid)
	if err != nil {
		t.Fatal(err)
	}
	s2 := open(t)
	defer s2.Close()
	if err := s2.ImportSnapshot(ctx, *snap, store.ImportMerge); err != nil {
		t.Fatal(err)
	}
	u, err := s2.GetUser(ctx, tid, uid)
	if err != nil || u.Username != "alice" {
		t.Fatalf("import user: %v %+v", err, u)
	}
	h, err := s.Health(ctx)
	if err != nil || !h.OK {
		t.Fatal(h, err)
	}
	_ = s.AppendAudit(ctx, store.AuditEvent{
		ID: "a1", TenantID: tid, ActorID: "u", Action: "test", ResourceType: "x", ResourceID: "y",
		CreatedAt: time.Now().UTC(),
	})
}

func TestFullInstanceSnapshotIncludesAllTenants(t *testing.T) {
	s := open(t)
	defer s.Close()
	ctx := context.Background()
	tid := store.TenantID("tenant-a")
	if err := s.PutTenant(ctx, store.Tenant{
		ID: tid, Name: "A", Slug: "a", RecoveryMode: "user_kit", Status: "active",
	}); err != nil {
		t.Fatal(err)
	}
	uid := store.UserID("user-1")
	if err := s.UpsertUser(ctx, store.UserRecord{
		ID: uid, TenantID: tid, Username: "alice", AuthBackend: "local", Status: "active",
		RolesJSON: `["member"]`,
	}); err != nil {
		t.Fatal(err)
	}
	gid := store.GroupID("grp-1")
	if err := s.PutGroup(ctx, store.Group{ID: gid, TenantID: tid, Name: "ops"}); err != nil {
		t.Fatal(err)
	}
	if err := s.AddGroupMember(ctx, store.GroupMember{TenantID: tid, GroupID: gid, UserID: uid}); err != nil {
		t.Fatal(err)
	}
	sid := store.SecretID("sec-full")
	if err := s.PutSecretMeta(ctx, store.SecretMeta{
		ID: sid, TenantID: tid, TitleCiphertext: []byte{1}, TitleNonce: []byte{2}, CreatedBy: uid,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutSecretCiphertext(ctx, tid, sid, store.CiphertextBlob{
		Ciphertext: []byte{3}, Nonce: []byte{4}, KeyVersion: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutKeyEnvelope(ctx, store.KeyEnvelope{
		SecretID: sid, TenantID: tid, UserID: uid, KeyVersion: 1, WrappedDK: []byte{5, 6},
	}); err != nil {
		t.Fatal(err)
	}

	snap, err := s.ExportSnapshot(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if snap.TenantFilter != nil {
		t.Fatal("full snapshot must not set tenant_filter")
	}
	dst := open(t)
	defer dst.Close()
	if err := dst.ImportSnapshot(ctx, *snap, store.ImportReplace); err != nil {
		t.Fatal(err)
	}
	u, err := dst.GetUser(ctx, tid, uid)
	if err != nil || u.Username != "alice" {
		t.Fatalf("user: %v %+v", err, u)
	}
	groups, err := dst.ListGroups(ctx, tid)
	if err != nil || len(groups) != 1 || groups[0].Name != "ops" {
		t.Fatalf("groups: %v %+v", err, groups)
	}
	members, err := dst.ListGroupMembers(ctx, tid, gid)
	if err != nil || len(members) != 1 || members[0] != uid {
		t.Fatalf("members: %v %+v", err, members)
	}
	meta, err := dst.GetSecretMeta(ctx, tid, sid)
	if err != nil || !bytes.Equal(meta.TitleCiphertext, []byte{1}) {
		t.Fatalf("secret: %v %+v", err, meta)
	}
}

func open(t *testing.T) *sqlite.Store {
	t.Helper()
	s, err := sqlite.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestDatabaseReadableByOwnerOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no file modes")
	}
	for name, spell := range map[string]func(string) string{
		"path":         func(p string) string { return p },
		"with options": func(p string) string { return p + "?_pragma=foreign_keys(1)" },
		"URI":          func(p string) string { return "file:" + p + "?mode=rwc" },
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "t.db")
			check := func(when string) {
				t.Helper()
				s, err := sqlite.Open(spell(path))
				if err != nil {
					t.Fatal(err)
				}
				defer s.Close()
				files, _ := filepath.Glob(path + "*")
				if len(files) == 0 {
					t.Fatalf("%s: no database at %s", when, path)
				}
				for _, f := range files {
					if st, err := os.Stat(f); err != nil || st.Mode().Perm() != 0o600 {
						t.Errorf("%s: %s: %v, %v", when, filepath.Base(f), st, err)
					}
				}
			}
			check("new")
			if err := os.Chmod(path, 0o644); err != nil {
				t.Fatal(err)
			}
			check("from an older version")
		})
	}
	mem, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	_ = mem.Close()
}
