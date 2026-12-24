package jsonfile

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/teamvault/teamvault/internal/store"
)

func (s *Store) putEnvelopeLocked(env store.KeyEnvelope) error {
	if err := requireTenant(env.TenantID); err != nil {
		return err
	}
	for i, e := range s.data.Envelopes {
		if e.TenantID == env.TenantID && e.SecretID == env.SecretID && e.UserID == env.UserID && e.KeyVersion == env.KeyVersion {
			if e.Revoked {
				return store.ErrRevokedEnvelope
			}
			s.data.Envelopes[i] = envelopeRec{KeyEnvelope: env, Revoked: false}
			return nil
		}
	}
	s.data.Envelopes = append(s.data.Envelopes, envelopeRec{KeyEnvelope: env})
	return nil
}

func (s *Store) appendAuditLocked(e *store.AuditEvent) {
	if e == nil {
		return
	}
	ev := *e
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now().UTC()
	}
	s.data.Audit = append(s.data.Audit, ev)
}

func (s *Store) ShareSecret(_ context.Context, envelopes []store.KeyEnvelope, directs []store.SecretDirectShare, audit *store.AuditEvent) error {
	if err := store.ValidateAudit(audit); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, env := range envelopes {
		if err := s.putEnvelopeLocked(env); err != nil {
			return err
		}
	}
	for _, share := range directs {
		if err := requireTenant(share.TenantID); err != nil {
			return err
		}
		if share.SecretID == "" || share.UserID == "" {
			return errors.New("secret_id and user_id required")
		}
		share.Capability = store.NormalizeCapability(share.Capability)
		updated := false
		for i, sh := range s.data.DirectShares {
			if sh.TenantID == share.TenantID && sh.SecretID == share.SecretID && sh.UserID == share.UserID {
				s.data.DirectShares[i] = share
				updated = true
				break
			}
		}
		if !updated {
			s.data.DirectShares = append(s.data.DirectShares, share)
		}
	}
	s.appendAuditLocked(audit)
	return s.flush()
}

func (s *Store) ShareSecretGroup(_ context.Context, envelopes []store.KeyEnvelope, group store.SecretGroupShare, audit *store.AuditEvent) error {
	if err := store.ValidateAudit(audit); err != nil {
		return err
	}
	if err := requireTenant(group.TenantID); err != nil {
		return err
	}
	if group.SecretID == "" || group.GroupID == "" {
		return errors.New("secret_id and group_id required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, env := range envelopes {
		if err := s.putEnvelopeLocked(env); err != nil {
			return err
		}
	}
	exists := false
	group.Capability = store.NormalizeCapability(group.Capability)
	for i, sh := range s.data.GroupShares {
		if sh.TenantID == group.TenantID && sh.SecretID == group.SecretID && sh.GroupID == group.GroupID {
			s.data.GroupShares[i] = group
			exists = true
			break
		}
	}
	if !exists {
		s.data.GroupShares = append(s.data.GroupShares, group)
	}
	s.appendAuditLocked(audit)
	return s.flush()
}

func (s *Store) RemoveGroupMemberWithRevoke(_ context.Context, tenant store.TenantID, group store.GroupID, user store.UserID, audit *store.AuditEvent) ([]store.SecretID, error) {
	if err := requireTenant(tenant); err != nil {
		return nil, err
	}
	if err := store.ValidateAudit(audit); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	rotate := s.revokeGroupAccessLocked(tenant, group, []store.UserID{user})
	s.data.Members = slices.DeleteFunc(s.data.Members, func(m store.GroupMember) bool {
		return m.TenantID == tenant && m.GroupID == group && m.UserID == user
	})
	s.appendAuditLocked(audit)
	if err := s.flush(); err != nil {
		return nil, err
	}
	return rotate, nil
}

func (s *Store) DeleteGroup(_ context.Context, tenant store.TenantID, id store.GroupID, audit *store.AuditEvent) ([]store.SecretID, error) {
	if err := requireTenant(tenant); err != nil {
		return nil, err
	}
	if err := store.ValidateAudit(audit); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	var members []store.UserID
	for _, m := range s.data.Members {
		if m.TenantID == tenant && m.GroupID == id {
			members = append(members, m.UserID)
		}
	}
	rotate := s.revokeGroupAccessLocked(tenant, id, members)
	s.data.Members = slices.DeleteFunc(s.data.Members, func(m store.GroupMember) bool {
		return m.TenantID == tenant && m.GroupID == id
	})
	s.data.GroupShares = slices.DeleteFunc(s.data.GroupShares, func(sh store.SecretGroupShare) bool {
		return sh.TenantID == tenant && sh.GroupID == id
	})
	delete(s.data.Groups, groupKey(tenant, id))
	s.appendAuditLocked(audit)
	if err := s.flush(); err != nil {
		return nil, err
	}
	return rotate, nil
}

// revokeGroupAccessLocked revokes the users' envelopes on secrets of the group,
// unless they created the secret or another share remains.
func (s *Store) revokeGroupAccessLocked(tenant store.TenantID, group store.GroupID, users []store.UserID) []store.SecretID {
	var rotate []store.SecretID
	seen := map[store.SecretID]bool{}
	for _, sh := range s.data.GroupShares {
		if sh.TenantID != tenant || sh.GroupID != group || seen[sh.SecretID] {
			continue
		}
		seen[sh.SecretID] = true
		revoked := false
		for _, user := range users {
			if s.keepsAccessLocked(tenant, group, sh.SecretID, user) {
				continue
			}
			for i, e := range s.data.Envelopes {
				if e.TenantID == tenant && e.SecretID == sh.SecretID && e.UserID == user && !e.Revoked {
					s.data.Envelopes[i].Revoked = true
					revoked = true
				}
			}
		}
		if revoked {
			rotate = append(rotate, sh.SecretID)
		}
	}
	return rotate
}

// keepsAccessLocked reports whether the user may open the secret without the group.
func (s *Store) keepsAccessLocked(tenant store.TenantID, group store.GroupID, secret store.SecretID, user store.UserID) bool {
	key := secretKey(tenant, secret)
	if s.data.Secrets[key].CreatedBy == user || s.data.Trash[key].Meta.CreatedBy == user {
		return true
	}
	for _, d := range s.data.DirectShares {
		if d.TenantID == tenant && d.SecretID == secret && d.UserID == user {
			return true
		}
	}
	for _, other := range s.data.GroupShares {
		if other.TenantID != tenant || other.SecretID != secret || other.GroupID == group {
			continue
		}
		for _, m := range s.data.Members {
			if m.TenantID == tenant && m.GroupID == other.GroupID && m.UserID == user {
				return true
			}
		}
	}
	return false
}
