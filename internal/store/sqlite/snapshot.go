package sqlite

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/teamvault/teamvault/internal/store"
)

func (s *Store) ExportSnapshot(ctx context.Context, tenant *store.TenantID) (*store.StoreSnapshot, error) {
	var rec store.SnapshotRecords
	var tenants []store.Tenant
	if tenant != nil {
		if err := requireTenant(*tenant); err != nil {
			return nil, err
		}
		t, err := s.GetTenant(ctx, *tenant)
		if err != nil {
			return nil, err
		}
		tenants = []store.Tenant{*t}
	} else {
		all, err := s.ListTenants(ctx)
		if err != nil {
			return nil, err
		}
		tenants = all
	}
	for i := range tenants {
		if err := s.appendTenantSnapshot(ctx, &rec, tenants[i]); err != nil {
			return nil, err
		}
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	return &store.StoreSnapshot{
		FormatVersion:  1,
		ExportedAt:     time.Now().UTC(),
		TenantFilter:   tenant,
		Records:        raw,
		ChecksumSHA256: hex.EncodeToString(sum[:]),
	}, nil
}

func (s *Store) appendTenantSnapshot(ctx context.Context, rec *store.SnapshotRecords, t store.Tenant) error {
	tid := t.ID
	rec.Tenants = append(rec.Tenants, t)
	users, err := s.ListUsers(ctx, tid, store.UserQuery{Limit: 100000})
	if err != nil {
		return err
	}
	rec.Users = append(rec.Users, users...)

	groups, err := s.ListGroups(ctx, tid)
	if err != nil {
		return err
	}
	rec.Groups = append(rec.Groups, groups...)
	for _, g := range groups {
		uids, err := s.ListGroupMembers(ctx, tid, g.ID)
		if err != nil {
			return err
		}
		for _, uid := range uids {
			rec.Members = append(rec.Members, store.GroupMember{TenantID: tid, GroupID: g.ID, UserID: uid})
		}
	}

	wa, err := s.listWebAuthnByTenant(ctx, tid)
	if err != nil {
		return err
	}
	rec.WebAuthn = append(rec.WebAuthn, wa...)

	metas, err := s.ListSecretMetas(ctx, tid)
	if err != nil {
		return err
	}
	snapshotSecret := func(meta store.SecretMeta) (store.SnapshotSecret, error) {
		blob, _ := s.GetSecretCiphertext(ctx, tid, meta.ID)
		envs, err := s.ListKeyEnvelopes(ctx, tid, meta.ID)
		return store.SnapshotSecret{Meta: meta, Blob: blob, Envs: envs}, err
	}
	for _, meta := range metas {
		sec, err := snapshotSecret(meta)
		if err != nil {
			return err
		}
		rec.Secrets = append(rec.Secrets, sec)
	}
	trash, err := s.ListTrashedSecrets(ctx, tid)
	if err != nil {
		return err
	}
	for _, t := range trash {
		sec, err := snapshotSecret(t.Meta)
		if err != nil {
			return err
		}
		rec.Trash = append(rec.Trash, store.SnapshotTrashed{SnapshotSecret: sec, DeletedAt: t.DeletedAt, DeletedBy: t.DeletedBy})
	}
	if err := s.appendHistorySnapshot(ctx, rec, tid); err != nil {
		return err
	}
	ds, err := s.ListSecretDirectSharesByTenant(ctx, tid)
	if err != nil {
		return err
	}
	rec.DirectShares = append(rec.DirectShares, ds...)
	gs, err := s.ListSecretGroupSharesByTenant(ctx, tid)
	if err != nil {
		return err
	}
	rec.GroupShares = append(rec.GroupShares, gs...)
	return nil
}

func (s *Store) listWebAuthnByTenant(ctx context.Context, tenant store.TenantID) ([]store.WebAuthnCredential, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT id, tenant_id, user_id, credential_id, public_key, attestation, transport, sign_count, name, aaguid, created_at
FROM webauthn_credentials WHERE tenant_id = ?`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.WebAuthnCredential
	for rows.Next() {
		var c store.WebAuthnCredential
		var cAt string
		if err := rows.Scan(&c.ID, &c.TenantID, &c.UserID, &c.CredentialID, &c.PublicKey, &c.Attestation, &c.Transport,
			&c.SignCount, &c.Name, &c.AAGUID, &cAt); err != nil {
			return nil, err
		}
		c.CreatedAt, _ = time.Parse(time.RFC3339Nano, cAt)
		out = append(out, c)
	}
	return out, rows.Err()
}

// wipeTenant and wipeAll keep the audit log: a restore must not erase traces.
func (s *Store) wipeTenant(ctx context.Context, tid store.TenantID) error {
	for _, q := range []string{
		`DELETE FROM secret_direct_shares WHERE tenant_id = ?`,
		`DELETE FROM secret_group_shares WHERE tenant_id = ?`,
		`DELETE FROM group_members WHERE tenant_id = ?`,
		`DELETE FROM groups WHERE tenant_id = ?`,
		`DELETE FROM webauthn_credentials WHERE tenant_id = ?`,
		`DELETE FROM key_envelopes WHERE tenant_id = ?`,
		`DELETE FROM secret_versions WHERE tenant_id = ?`,
		`DELETE FROM secret_ciphertext WHERE tenant_id = ?`,
		`DELETE FROM secrets WHERE tenant_id = ?`,
		`DELETE FROM users WHERE tenant_id = ?`,
		`DELETE FROM tenants WHERE id = ?`,
	} {
		if _, err := s.q.ExecContext(ctx, q, tid); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) wipeAll(ctx context.Context) error {
	for _, q := range []string{
		`DELETE FROM secret_direct_shares`,
		`DELETE FROM secret_group_shares`,
		`DELETE FROM group_members`,
		`DELETE FROM groups`,
		`DELETE FROM webauthn_credentials`,
		`DELETE FROM key_envelopes`,
		`DELETE FROM secret_versions`,
		`DELETE FROM secret_ciphertext`,
		`DELETE FROM secrets`,
		`DELETE FROM users`,
		`DELETE FROM tenants`,
	} {
		if _, err := s.q.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	return nil
}

// ImportSnapshot runs in one transaction: it applies completely or not at all.
func (s *Store) ImportSnapshot(ctx context.Context, snap store.StoreSnapshot, mode store.ImportMode) error {
	rec, err := snap.OpenFor(mode)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := (&Store{db: s.db, q: tx}).importRecords(ctx, rec, snap.TenantFilter, mode); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) importRecords(ctx context.Context, rec store.SnapshotRecords, tenant *store.TenantID, mode store.ImportMode) error {
	if mode == store.ImportReplace {
		if tenant != nil {
			if err := s.wipeTenant(ctx, *tenant); err != nil {
				return err
			}
		} else {
			if err := s.wipeAll(ctx); err != nil {
				return err
			}
		}
	}
	for _, t := range rec.Tenants {
		if err := s.PutTenant(ctx, t); err != nil {
			return err
		}
		if err := s.SetTenantSecurityPolicy(ctx, t.ID, store.TenantSecurityPolicy{
			TOTPRequired: &t.TOTPRequired, OfflineKeyRequirement: &t.OfflineKeyRequirement,
			BlockPlainExports: &t.BlockPlainExports, ExportPublicKey: &t.ExportPublicKey,
		}); err != nil {
			return err
		}
	}
	for _, u := range rec.Users {
		if err := s.UpsertUser(ctx, u); err != nil {
			return err
		}
	}
	for _, g := range rec.Groups {
		if err := s.PutGroup(ctx, g); err != nil {
			return err
		}
	}
	for _, m := range rec.Members {
		if err := s.AddGroupMember(ctx, m); err != nil {
			return err
		}
	}
	for _, c := range rec.WebAuthn {
		if err := s.PutWebAuthnCredential(ctx, c); err != nil {
			return err
		}
	}
	secrets := rec.Secrets
	for _, t := range rec.Trash {
		secrets = append(secrets, t.SnapshotSecret)
	}
	for _, sec := range secrets {
		if err := s.PutSecretMeta(ctx, sec.Meta); err != nil {
			return err
		}
		if err := s.keepUpdatedAt(ctx, sec.Meta); err != nil {
			return err
		}
		if sec.Blob != nil {
			if err := s.PutSecretCiphertext(ctx, sec.Meta.TenantID, sec.Meta.ID, *sec.Blob); err != nil {
				return err
			}
		}
		for _, env := range sec.Envs {
			if err := s.PutKeyEnvelope(ctx, env); err != nil {
				return err
			}
		}
	}
	for _, sh := range rec.DirectShares {
		if err := s.PutSecretDirectShare(ctx, sh); err != nil {
			return err
		}
	}
	for _, sh := range rec.GroupShares {
		if err := s.PutSecretGroupShare(ctx, sh); err != nil {
			return err
		}
	}
	return s.importHistory(ctx, rec)
}
