package sqlite

import (
	"context"
	"database/sql"
	"errors"

	"github.com/teamvault/teamvault/internal/store"
)

// putKeyEnvelopeTx keeps an envelope that is already there: it holds the same
// data key, and whoever shares must not be able to break the access of others.
func putKeyEnvelopeTx(ctx context.Context, tx *sql.Tx, env store.KeyEnvelope) error {
	if err := requireTenant(env.TenantID); err != nil {
		return err
	}
	var revoked int
	err := tx.QueryRowContext(ctx, `
SELECT revoked FROM key_envelopes
WHERE tenant_id = ? AND secret_id = ? AND user_id = ? AND key_version = ?`,
		env.TenantID, env.SecretID, env.UserID, env.KeyVersion).Scan(&revoked)
	if err == nil && revoked != 0 {
		return store.ErrRevokedEnvelope
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	_, err = tx.ExecContext(ctx, `
INSERT INTO key_envelopes(secret_id, tenant_id, user_id, key_version, wrapped_dk, revoked)
VALUES(?,?,?,?,?,0)
ON CONFLICT(tenant_id, secret_id, user_id, key_version) DO NOTHING
`, env.SecretID, env.TenantID, env.UserID, env.KeyVersion, env.WrappedDK)
	return err
}

func putDirectShare(ctx context.Context, q execer, share store.SecretDirectShare) error {
	if err := requireTenant(share.TenantID); err != nil {
		return err
	}
	if share.SecretID == "" || share.UserID == "" {
		return errors.New("secret_id and user_id required")
	}
	_, err := q.ExecContext(ctx, `
INSERT INTO secret_direct_shares(tenant_id, secret_id, user_id, capability) VALUES(?,?,?,?)
ON CONFLICT(tenant_id, secret_id, user_id) DO UPDATE SET capability=excluded.capability`,
		share.TenantID, share.SecretID, share.UserID, store.NormalizeCapability(share.Capability))
	return err
}

func putGroupShare(ctx context.Context, q execer, share store.SecretGroupShare) error {
	if err := requireTenant(share.TenantID); err != nil {
		return err
	}
	if share.SecretID == "" || share.GroupID == "" {
		return errors.New("secret_id and group_id required")
	}
	_, err := q.ExecContext(ctx, `
INSERT INTO secret_group_shares(tenant_id, secret_id, group_id, capability) VALUES(?,?,?,?)
ON CONFLICT(tenant_id, secret_id, group_id) DO UPDATE SET capability=excluded.capability`,
		share.TenantID, share.SecretID, share.GroupID, store.NormalizeCapability(share.Capability))
	return err
}

// syncVisibilityTx derives the visibility of a secret from its shares.
func syncVisibilityTx(ctx context.Context, tx *sql.Tx, tenant store.TenantID, id store.SecretID) error {
	_, err := tx.ExecContext(ctx, `
UPDATE secrets SET visibility = CASE
  WHEN EXISTS (SELECT 1 FROM secret_direct_shares WHERE tenant_id = ?1 AND secret_id = ?2)
    OR EXISTS (SELECT 1 FROM secret_group_shares WHERE tenant_id = ?1 AND secret_id = ?2)
  THEN ?3 ELSE ?4 END
WHERE tenant_id = ?1 AND id = ?2`, tenant, id, string(store.VisibilityShared), string(store.VisibilityPrivate))
	return err
}

func (s *Store) ShareSecret(ctx context.Context, envelopes []store.KeyEnvelope, directs []store.SecretDirectShare, audit *store.AuditEvent) error {
	if err := store.ValidateAudit(audit); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, env := range envelopes {
		if err := putKeyEnvelopeTx(ctx, tx, env); err != nil {
			return err
		}
	}
	for _, share := range directs {
		if err := putDirectShare(ctx, tx, share); err != nil {
			return err
		}
		if err := syncVisibilityTx(ctx, tx, share.TenantID, share.SecretID); err != nil {
			return err
		}
	}
	if err := s.insertAuditTx(ctx, tx, audit); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ShareSecretGroup(ctx context.Context, envelopes []store.KeyEnvelope, group store.SecretGroupShare, audit *store.AuditEvent) error {
	if err := store.ValidateAudit(audit); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, env := range envelopes {
		if err := putKeyEnvelopeTx(ctx, tx, env); err != nil {
			return err
		}
	}
	if err := putGroupShare(ctx, tx, group); err != nil {
		return err
	}
	if err := syncVisibilityTx(ctx, tx, group.TenantID, group.SecretID); err != nil {
		return err
	}
	if err := s.insertAuditTx(ctx, tx, audit); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) RemoveGroupMemberWithRevoke(ctx context.Context, tenant store.TenantID, group store.GroupID, user store.UserID, audit *store.AuditEvent) ([]store.SecretID, error) {
	return s.leaveGroup(ctx, tenant, group, audit, func(tx *sql.Tx) ([]store.UserID, error) {
		_, err := tx.ExecContext(ctx, `DELETE FROM group_members WHERE tenant_id = ? AND group_id = ? AND user_id = ?`, tenant, group, user)
		return []store.UserID{user}, err
	})
}

func (s *Store) DeleteGroup(ctx context.Context, tenant store.TenantID, id store.GroupID, audit *store.AuditEvent) ([]store.SecretID, error) {
	return s.leaveGroup(ctx, tenant, id, audit, func(tx *sql.Tx) ([]store.UserID, error) {
		members, err := queryIDs[store.UserID](ctx, tx, `SELECT user_id FROM group_members WHERE tenant_id = ? AND group_id = ?`, tenant, id)
		if err != nil {
			return nil, err
		}
		for _, q := range []string{
			`DELETE FROM group_members WHERE tenant_id = ? AND group_id = ?`,
			`DELETE FROM secret_group_shares WHERE tenant_id = ? AND group_id = ?`,
			`DELETE FROM groups WHERE tenant_id = ? AND id = ?`,
		} {
			if _, err := tx.ExecContext(ctx, q, tenant, id); err != nil {
				return nil, err
			}
		}
		return members, nil
	})
}

// leaveGroup runs remove, which takes users out of the group, and revokes their
// envelopes on its secrets unless they created the secret or another share remains.
func (s *Store) leaveGroup(ctx context.Context, tenant store.TenantID, group store.GroupID, audit *store.AuditEvent, remove func(*sql.Tx) ([]store.UserID, error)) ([]store.SecretID, error) {
	if err := requireTenant(tenant); err != nil {
		return nil, err
	}
	if err := store.ValidateAudit(audit); err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	secrets, err := queryIDs[store.SecretID](ctx, tx,
		`SELECT DISTINCT secret_id FROM secret_group_shares WHERE tenant_id = ? AND group_id = ?`, tenant, group)
	if err != nil {
		return nil, err
	}
	users, err := remove(tx)
	if err != nil {
		return nil, err
	}
	var rotate []store.SecretID
	for _, sid := range secrets {
		if err := syncVisibilityTx(ctx, tx, tenant, sid); err != nil {
			return nil, err
		}
		revoked := false
		for _, user := range users {
			var n int
			err := tx.QueryRowContext(ctx, `
SELECT (SELECT COUNT(*) FROM secret_direct_shares
  WHERE tenant_id = ?1 AND secret_id = ?2 AND user_id = ?3)
+ (SELECT COUNT(*) FROM secrets
  WHERE tenant_id = ?1 AND id = ?2 AND created_by = ?3)
+ (SELECT COUNT(*) FROM secret_group_shares gs
  JOIN group_members gm ON gm.tenant_id = gs.tenant_id AND gm.group_id = gs.group_id
  WHERE gs.tenant_id = ?1 AND gs.secret_id = ?2 AND gm.user_id = ?3 AND gs.group_id <> ?4)`,
				tenant, sid, user, group).Scan(&n)
			if err != nil {
				return nil, err
			}
			if n > 0 {
				continue
			}
			res, err := tx.ExecContext(ctx, `
UPDATE key_envelopes SET revoked = 1
WHERE tenant_id = ? AND secret_id = ? AND user_id = ? AND revoked = 0`, tenant, sid, user)
			if err != nil {
				return nil, err
			}
			changed, err := res.RowsAffected()
			if err != nil {
				return nil, err
			}
			revoked = revoked || changed > 0
		}
		if revoked {
			rotate = append(rotate, sid)
		}
	}
	if err := s.insertAuditTx(ctx, tx, audit); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return rotate, nil
}

func queryIDs[T ~string](ctx context.Context, tx *sql.Tx, query string, args ...any) ([]T, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []T
	for rows.Next() {
		var id T
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
