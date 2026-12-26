package jsonfile

import (
	"context"
	"errors"
	"slices"

	"github.com/teamvault/teamvault/internal/store"
)

// putEnvelopeLocked keeps an envelope that is already there: it holds the same
// data key, and whoever shares must not be able to break the access of others.
func (s *Store) putEnvelopeLocked(env store.KeyEnvelope) error {
	if err := requireTenant(env.TenantID); err != nil {
		return err
	}
	for _, e := range s.data.Envelopes {
		if e.TenantID == env.TenantID && e.SecretID == env.SecretID && e.UserID == env.UserID && e.KeyVersion == env.KeyVersion {
			if e.Revoked {
				return store.ErrRevokedEnvelope
			}
			return nil
		}
	}
	s.data.Envelopes = append(s.data.Envelopes, envelopeRec{KeyEnvelope: env})
	return nil
}

func (s *Store) putDirectShareLocked(share store.SecretDirectShare) error {
	if err := requireTenant(share.TenantID); err != nil {
		return err
	}
	if share.SecretID == "" || share.UserID == "" {
		return errors.New("secret_id and user_id required")
	}
	share.Capability = store.NormalizeCapability(share.Capability)
	for i, sh := range s.data.DirectShares {
		if sh.TenantID == share.TenantID && sh.SecretID == share.SecretID && sh.UserID == share.UserID {
			s.data.DirectShares[i] = share
			return nil
		}
	}
	s.data.DirectShares = append(s.data.DirectShares, share)
	return nil
}

func (s *Store) putGroupShareLocked(share store.SecretGroupShare) error {
	if err := requireTenant(share.TenantID); err != nil {
		return err
	}
	if share.SecretID == "" || share.GroupID == "" {
		return errors.New("secret_id and group_id required")
	}
	share.Capability = store.NormalizeCapability(share.Capability)
	for i, sh := range s.data.GroupShares {
		if sh.TenantID == share.TenantID && sh.SecretID == share.SecretID && sh.GroupID == share.GroupID {
			s.data.GroupShares[i] = share
			return nil
		}
	}
	s.data.GroupShares = append(s.data.GroupShares, share)
	return nil
}

// syncVisibilityLocked derives the visibility of a secret from its shares.
func (s *Store) syncVisibilityLocked(tenant store.TenantID, id store.SecretID) {
	vis := store.VisibilityPrivate
	if slices.ContainsFunc(s.data.DirectShares, func(sh store.SecretDirectShare) bool { return sh.TenantID == tenant && sh.SecretID == id }) ||
		slices.ContainsFunc(s.data.GroupShares, func(sh store.SecretGroupShare) bool { return sh.TenantID == tenant && sh.SecretID == id }) {
		vis = store.VisibilityShared
	}
	key := secretKey(tenant, id)
	if meta, ok := s.data.Secrets[key]; ok {
		meta.Visibility = vis
		s.data.Secrets[key] = meta
	}
	if trashed, ok := s.data.Trash[key]; ok {
		trashed.Meta.Visibility = vis
		s.data.Trash[key] = trashed
	}
}

func (s *Store) ShareSecret(_ context.Context, envelopes []store.KeyEnvelope, directs []store.SecretDirectShare, audit *store.AuditEvent) error {
	if err := store.ValidateAudit(audit); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.changeLocked(func() error {
		for _, env := range envelopes {
			if err := s.putEnvelopeLocked(env); err != nil {
				return err
			}
		}
		for _, share := range directs {
			if err := s.putDirectShareLocked(share); err != nil {
				return err
			}
			s.syncVisibilityLocked(share.TenantID, share.SecretID)
		}
		s.appendAuditLocked(audit)
		return nil
	})
}

func (s *Store) ShareSecretGroup(_ context.Context, envelopes []store.KeyEnvelope, group store.SecretGroupShare, audit *store.AuditEvent) error {
	if err := store.ValidateAudit(audit); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.changeLocked(func() error {
		for _, env := range envelopes {
			if err := s.putEnvelopeLocked(env); err != nil {
				return err
			}
		}
		if err := s.putGroupShareLocked(group); err != nil {
			return err
		}
		s.syncVisibilityLocked(group.TenantID, group.SecretID)
		s.appendAuditLocked(audit)
		return nil
	})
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

	var rotate []store.SecretID
	err := s.changeLocked(func() error {
		rotate = s.revokeGroupAccessLocked(tenant, group, []store.UserID{user})
		s.data.Members = slices.DeleteFunc(s.data.Members, func(m store.GroupMember) bool {
			return m.TenantID == tenant && m.GroupID == group && m.UserID == user
		})
		s.appendAuditLocked(audit)
		return nil
	})
	if err != nil {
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

	var rotate []store.SecretID
	err := s.changeLocked(func() error {
		var members []store.UserID
		for _, m := range s.data.Members {
			if m.TenantID == tenant && m.GroupID == id {
				members = append(members, m.UserID)
			}
		}
		rotate = s.revokeGroupAccessLocked(tenant, id, members)
		s.data.Members = slices.DeleteFunc(s.data.Members, func(m store.GroupMember) bool {
			return m.TenantID == tenant && m.GroupID == id
		})
		var secrets []store.SecretID
		s.data.GroupShares = slices.DeleteFunc(s.data.GroupShares, func(sh store.SecretGroupShare) bool {
			if sh.TenantID != tenant || sh.GroupID != id {
				return false
			}
			secrets = append(secrets, sh.SecretID)
			return true
		})
		for _, sid := range secrets {
			s.syncVisibilityLocked(tenant, sid)
		}
		delete(s.data.Groups, groupKey(tenant, id))
		s.appendAuditLocked(audit)
		return nil
	})
	if err != nil {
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
