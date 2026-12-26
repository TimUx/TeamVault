package jsonfile

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"slices"
	"time"

	"github.com/teamvault/teamvault/internal/store"
)

func (s *Store) dropVersionsLocked(drop func(store.SecretVersion) bool) {
	s.data.Versions = slices.DeleteFunc(s.data.Versions, drop)
}

// trimVersionsLocked keeps the newest versions of each secret selected by match.
func (s *Store) trimVersionsLocked(keep int, match func(store.SecretVersion) bool) {
	seen := map[string]int{}
	var kept []store.SecretVersion
	for i := len(s.data.Versions) - 1; i >= 0; i-- {
		v := s.data.Versions[i]
		if match(v) {
			key := secretKey(v.TenantID, v.SecretID)
			if seen[key]++; seen[key] > keep {
				continue
			}
		}
		kept = append(kept, v)
	}
	slices.Reverse(kept)
	s.data.Versions = kept
}

// archiveVersionLocked copies the current state into the history, then trims it.
func (s *Store) archiveVersionLocked(tenant store.TenantID, id store.SecretID, by store.UserID, keep int) error {
	if keep < 0 {
		return nil
	}
	key := secretKey(tenant, id)
	meta, ok := s.data.Secrets[key]
	blob, hasBlob := s.data.Blobs[key]
	if keep > 0 && ok && hasBlob {
		b := make([]byte, 8)
		if _, err := rand.Read(b); err != nil {
			return err
		}
		s.data.Versions = append(s.data.Versions, store.SecretVersion{
			ID: "ver_" + hex.EncodeToString(b), TenantID: tenant, SecretID: id,
			TitleCiphertext: meta.TitleCiphertext, TitleNonce: meta.TitleNonce,
			Ciphertext: blob.Ciphertext, Nonce: blob.Nonce, KeyVersion: blob.KeyVersion, ContentType: blob.ContentType,
			SavedAt: meta.UpdatedAt, ReplacedAt: time.Now().UTC(), ReplacedBy: by,
		})
	}
	s.trimVersionsLocked(keep, func(v store.SecretVersion) bool { return v.TenantID == tenant && v.SecretID == id })
	return nil
}

func (s *Store) UpdateSecret(_ context.Context, meta store.SecretMeta, blob store.CiphertextBlob, by store.UserID, keep int, audit *store.AuditEvent) error {
	if err := requireTenant(meta.TenantID); err != nil {
		return err
	}
	if err := store.ValidateAudit(audit); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := secretKey(meta.TenantID, meta.ID)
	cur, ok := s.data.Secrets[key]
	if !ok {
		return store.ErrNotFound
	}
	if err := s.archiveVersionLocked(meta.TenantID, meta.ID, by, keep); err != nil {
		return err
	}
	if meta.UpdatedAt.IsZero() {
		meta.UpdatedAt = time.Now()
	}
	cur.TitleCiphertext, cur.TitleNonce, cur.UpdatedAt = meta.TitleCiphertext, meta.TitleNonce, meta.UpdatedAt.UTC()
	s.data.Secrets[key] = cur
	s.data.Blobs[key] = blob
	s.appendAuditLocked(audit)
	return s.flush()
}

func (s *Store) ListSecretVersions(_ context.Context, tenant store.TenantID, id store.SecretID) ([]store.SecretVersion, error) {
	if err := requireTenant(tenant); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []store.SecretVersion
	for _, v := range s.data.Versions {
		if v.TenantID == tenant && v.SecretID == id {
			out = append(out, v)
		}
	}
	slices.Reverse(out)
	return out, nil
}

func (s *Store) TrimSecretVersions(_ context.Context, keep int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	before := len(s.data.Versions)
	s.trimVersionsLocked(max(keep, 0), func(store.SecretVersion) bool { return true })
	if len(s.data.Versions) == before {
		return nil
	}
	return s.flush()
}

func (s *Store) GetArchivedKeyEnvelope(_ context.Context, tenant store.TenantID, secret store.SecretID, user store.UserID, version uint32) (*store.KeyEnvelope, error) {
	if err := requireTenant(tenant); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.data.Envelopes {
		if e.TenantID == tenant && e.SecretID == secret && e.UserID == user && e.KeyVersion == version {
			env := e.KeyEnvelope
			return &env, nil
		}
	}
	return nil, store.ErrNotFound
}

func (s *Store) TrashSecret(_ context.Context, tenant store.TenantID, id store.SecretID, by store.UserID, audit *store.AuditEvent) error {
	if err := requireTenant(tenant); err != nil {
		return err
	}
	if err := store.ValidateAudit(audit); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := secretKey(tenant, id)
	meta, ok := s.data.Secrets[key]
	if !ok {
		return store.ErrNotFound
	}
	delete(s.data.Secrets, key)
	s.data.Trash[key] = store.TrashedSecret{Meta: meta, DeletedAt: time.Now().UTC(), DeletedBy: by}
	s.appendAuditLocked(audit)
	return s.flush()
}

func (s *Store) RestoreSecret(_ context.Context, tenant store.TenantID, id store.SecretID, audit *store.AuditEvent) error {
	if err := requireTenant(tenant); err != nil {
		return err
	}
	if err := store.ValidateAudit(audit); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := secretKey(tenant, id)
	t, ok := s.data.Trash[key]
	if !ok {
		return store.ErrNotFound
	}
	delete(s.data.Trash, key)
	s.data.Secrets[key] = t.Meta
	s.appendAuditLocked(audit)
	return s.flush()
}

func (s *Store) ListTrashedSecrets(_ context.Context, tenant store.TenantID) ([]store.TrashedSecret, error) {
	if err := requireTenant(tenant); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []store.TrashedSecret
	for _, t := range s.data.Trash {
		if t.Meta.TenantID == tenant {
			out = append(out, t)
		}
	}
	slices.SortFunc(out, func(a, b store.TrashedSecret) int { return b.DeletedAt.Compare(a.DeletedAt) })
	return out, nil
}

func (s *Store) appendHistorySnapshotLocked(rec *store.SnapshotRecords, tid store.TenantID) {
	type keyRef struct {
		id      store.SecretID
		version uint32
	}
	needed := map[keyRef]bool{}
	for _, v := range s.data.Versions {
		if v.TenantID == tid {
			rec.Versions = append(rec.Versions, v)
			needed[keyRef{v.SecretID, v.KeyVersion}] = true
		}
	}
	for _, e := range s.data.Envelopes {
		if e.TenantID == tid && e.Revoked && needed[keyRef{e.SecretID, e.KeyVersion}] {
			rec.ArchivedEnvelopes = append(rec.ArchivedEnvelopes, e.KeyEnvelope)
		}
	}
}

func (s *Store) importHistoryLocked(rec store.SnapshotRecords) {
	for _, t := range rec.Trash {
		key := secretKey(t.Meta.TenantID, t.Meta.ID)
		delete(s.data.Secrets, key)
		s.data.Trash[key] = store.TrashedSecret{Meta: t.Meta, DeletedAt: t.DeletedAt, DeletedBy: t.DeletedBy}
		if t.Blob != nil {
			s.data.Blobs[key] = *t.Blob
		}
		for _, env := range t.Envs {
			s.data.Envelopes = append(s.data.Envelopes, envelopeRec{KeyEnvelope: env})
		}
	}
	s.data.Versions = append(s.data.Versions, rec.Versions...)
	for _, env := range rec.ArchivedEnvelopes {
		s.data.Envelopes = append(s.data.Envelopes, envelopeRec{KeyEnvelope: env, Revoked: true})
	}
}

func (s *Store) userEnvelopesLocked(tenant store.TenantID, user store.UserID) []store.KeyEnvelope {
	var out []store.KeyEnvelope
	for _, e := range s.data.Envelopes {
		if e.TenantID == tenant && e.UserID == user {
			out = append(out, e.KeyEnvelope)
		}
	}
	return out
}

func (s *Store) ListUserKeyEnvelopes(_ context.Context, tenant store.TenantID, user store.UserID) ([]store.KeyEnvelope, error) {
	if err := requireTenant(tenant); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.userEnvelopesLocked(tenant, user), nil
}

func (s *Store) ReplaceUserKeys(_ context.Context, before, u store.UserRecord, envelopes, keep []store.KeyEnvelope, audit *store.AuditEvent) error {
	if err := requireTenant(u.TenantID); err != nil {
		return err
	}
	if err := store.ValidateAudit(audit); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !store.SameEnvelopes(s.userEnvelopesLocked(u.TenantID, u.ID), envelopes, keep) {
		return store.ErrConflict
	}
	current, ok := s.data.Users[userKey(u.TenantID, u.ID)]
	if !ok {
		return store.ErrNotFound
	}
	u, err := store.MergeUser(current, before, u)
	if err != nil {
		return err
	}
	wrapped := map[store.EnvelopeID][]byte{}
	for _, e := range envelopes {
		wrapped[store.EnvelopeID{Secret: e.SecretID, Version: e.KeyVersion}] = e.WrappedDK
	}
	for i, e := range s.data.Envelopes {
		if e.TenantID != u.TenantID || e.UserID != u.ID {
			continue
		}
		if dk, ok := wrapped[store.EnvelopeID{Secret: e.SecretID, Version: e.KeyVersion}]; ok {
			s.data.Envelopes[i].WrappedDK = dk
		}
	}
	u.UpdatedAt = time.Now().UTC()
	s.data.Users[userKey(u.TenantID, u.ID)] = u
	s.appendAuditLocked(audit)
	return s.flush()
}
