package sqlite

import (
	"context"

	"github.com/teamvault/teamvault/internal/store"
)

func (s *Store) PutSecretDirectShare(ctx context.Context, share store.SecretDirectShare) error {
	return putDirectShare(ctx, s.q, share)
}

func (s *Store) DeleteSecretDirectShare(ctx context.Context, tenant store.TenantID, secret store.SecretID, user store.UserID) error {
	if err := requireTenant(tenant); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM secret_direct_shares WHERE tenant_id = ? AND secret_id = ? AND user_id = ?`,
		tenant, secret, user)
	return err
}

func (s *Store) ListSecretDirectShares(ctx context.Context, tenant store.TenantID, secret store.SecretID) ([]store.SecretDirectShare, error) {
	if err := requireTenant(tenant); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT tenant_id, secret_id, user_id, capability FROM secret_direct_shares WHERE tenant_id = ? AND secret_id = ? ORDER BY user_id`,
		tenant, secret)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.SecretDirectShare
	for rows.Next() {
		var sh store.SecretDirectShare
		if err := rows.Scan(&sh.TenantID, &sh.SecretID, &sh.UserID, &sh.Capability); err != nil {
			return nil, err
		}
		sh.Capability = store.NormalizeCapability(sh.Capability)
		out = append(out, sh)
	}
	return out, rows.Err()
}

func (s *Store) ListSecretDirectSharesByTenant(ctx context.Context, tenant store.TenantID) ([]store.SecretDirectShare, error) {
	if err := requireTenant(tenant); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT tenant_id, secret_id, user_id, capability FROM secret_direct_shares WHERE tenant_id = ?`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.SecretDirectShare
	for rows.Next() {
		var sh store.SecretDirectShare
		if err := rows.Scan(&sh.TenantID, &sh.SecretID, &sh.UserID, &sh.Capability); err != nil {
			return nil, err
		}
		sh.Capability = store.NormalizeCapability(sh.Capability)
		out = append(out, sh)
	}
	return out, rows.Err()
}

func (s *Store) PutSecretGroupShare(ctx context.Context, share store.SecretGroupShare) error {
	return putGroupShare(ctx, s.q, share)
}

func (s *Store) DeleteSecretGroupShare(ctx context.Context, tenant store.TenantID, secret store.SecretID, group store.GroupID) error {
	if err := requireTenant(tenant); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM secret_group_shares WHERE tenant_id = ? AND secret_id = ? AND group_id = ?`,
		tenant, secret, group)
	return err
}

func (s *Store) ListSecretGroupShares(ctx context.Context, tenant store.TenantID, secret store.SecretID) ([]store.SecretGroupShare, error) {
	if err := requireTenant(tenant); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT tenant_id, secret_id, group_id, capability FROM secret_group_shares WHERE tenant_id = ? AND secret_id = ? ORDER BY group_id`,
		tenant, secret)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.SecretGroupShare
	for rows.Next() {
		var sh store.SecretGroupShare
		if err := rows.Scan(&sh.TenantID, &sh.SecretID, &sh.GroupID, &sh.Capability); err != nil {
			return nil, err
		}
		sh.Capability = store.NormalizeCapability(sh.Capability)
		out = append(out, sh)
	}
	return out, rows.Err()
}

func (s *Store) ListSecretGroupSharesByTenant(ctx context.Context, tenant store.TenantID) ([]store.SecretGroupShare, error) {
	if err := requireTenant(tenant); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT tenant_id, secret_id, group_id, capability FROM secret_group_shares WHERE tenant_id = ?`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.SecretGroupShare
	for rows.Next() {
		var sh store.SecretGroupShare
		if err := rows.Scan(&sh.TenantID, &sh.SecretID, &sh.GroupID, &sh.Capability); err != nil {
			return nil, err
		}
		sh.Capability = store.NormalizeCapability(sh.Capability)
		out = append(out, sh)
	}
	return out, rows.Err()
}

func (s *Store) ListSecretGroupSharesByGroup(ctx context.Context, tenant store.TenantID, group store.GroupID) ([]store.SecretGroupShare, error) {
	if err := requireTenant(tenant); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT tenant_id, secret_id, group_id, capability FROM secret_group_shares WHERE tenant_id = ? AND group_id = ?`,
		tenant, group)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.SecretGroupShare
	for rows.Next() {
		var sh store.SecretGroupShare
		if err := rows.Scan(&sh.TenantID, &sh.SecretID, &sh.GroupID, &sh.Capability); err != nil {
			return nil, err
		}
		sh.Capability = store.NormalizeCapability(sh.Capability)
		out = append(out, sh)
	}
	return out, rows.Err()
}
