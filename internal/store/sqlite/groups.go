package sqlite

import (
	"context"
	"time"

	"github.com/teamvault/teamvault/internal/store"
)

func (s *Store) PutGroup(ctx context.Context, g store.Group) error {
	if err := requireTenant(g.TenantID); err != nil {
		return err
	}
	now := time.Now().UTC()
	if g.CreatedAt.IsZero() {
		g.CreatedAt = now
	}
	g.UpdatedAt = now
	_, err := s.q.ExecContext(ctx, `
INSERT INTO groups(id, tenant_id, name, description, created_at, updated_at)
VALUES(?,?,?,?,?,?)
ON CONFLICT(tenant_id, id) DO UPDATE SET name=excluded.name, description=excluded.description, updated_at=excluded.updated_at
`, g.ID, g.TenantID, g.Name, g.Description, g.CreatedAt.Format(time.RFC3339Nano), g.UpdatedAt.Format(time.RFC3339Nano))
	return err
}

func (s *Store) ListGroups(ctx context.Context, tenant store.TenantID) ([]store.Group, error) {
	if err := requireTenant(tenant); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, tenant_id, name, description, created_at, updated_at FROM groups WHERE tenant_id = ? ORDER BY name`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.Group
	for rows.Next() {
		var g store.Group
		var cAt, uAt string
		if err := rows.Scan(&g.ID, &g.TenantID, &g.Name, &g.Description, &cAt, &uAt); err != nil {
			return nil, err
		}
		g.CreatedAt, _ = time.Parse(time.RFC3339Nano, cAt)
		g.UpdatedAt, _ = time.Parse(time.RFC3339Nano, uAt)
		out = append(out, g)
	}
	return out, rows.Err()
}

func (s *Store) AddGroupMember(ctx context.Context, m store.GroupMember) error {
	if err := requireTenant(m.TenantID); err != nil {
		return err
	}
	_, err := s.q.ExecContext(ctx, `
INSERT INTO group_members(tenant_id, group_id, user_id) VALUES(?,?,?)
ON CONFLICT(tenant_id, group_id, user_id) DO NOTHING`, m.TenantID, m.GroupID, m.UserID)
	return err
}

func (s *Store) RemoveGroupMember(ctx context.Context, tenant store.TenantID, group store.GroupID, user store.UserID) error {
	if err := requireTenant(tenant); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM group_members WHERE tenant_id = ? AND group_id = ? AND user_id = ?`, tenant, group, user)
	return err
}

func (s *Store) ListGroupMembers(ctx context.Context, tenant store.TenantID, group store.GroupID) ([]store.UserID, error) {
	if err := requireTenant(tenant); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT user_id FROM group_members WHERE tenant_id = ? AND group_id = ?`, tenant, group)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.UserID
	for rows.Next() {
		var id store.UserID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func (s *Store) ListUserGroups(ctx context.Context, tenant store.TenantID, user store.UserID) ([]store.GroupID, error) {
	if err := requireTenant(tenant); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT group_id FROM group_members WHERE tenant_id = ? AND user_id = ?`, tenant, user)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.GroupID
	for rows.Next() {
		var id store.GroupID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
