package jsonfile

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/teamvault/teamvault/internal/store"
)

// StartAuditChain links all later entries. The entries of a log without a chain
// are linked now, in their order.
func (s *Store) StartAuditChain(_ context.Context, c *store.AuditChain, started bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.chain = c
	if s.data.AuditHead != nil {
		return nil
	}
	sealed := started || slices.ContainsFunc(s.data.Audit, func(e store.AuditEvent) bool { return e.Seq != 0 })
	head := c.Start(sealed)
	if !sealed {
		for i := range s.data.Audit {
			head = c.Append(head, &s.data.Audit[i])
		}
	}
	s.data.AuditHead = head
	return s.flush()
}

func (s *Store) EachAudit(_ context.Context, after int64, f func(store.AuditEvent) error) (*store.AuditHead, error) {
	s.mu.Lock()
	events, head := slices.Clone(s.data.Audit), s.data.AuditHead
	s.mu.Unlock()
	for _, e := range events {
		if after > 0 && e.Seq <= after {
			continue
		}
		if err := f(e); err != nil {
			return nil, err
		}
	}
	return head, nil
}

// ImportAudit replaces the log with that of src, chain included.
func (s *Store) ImportAudit(ctx context.Context, src store.VaultStore) error {
	var events []store.AuditEvent
	head, err := src.EachAudit(ctx, 0, func(e store.AuditEvent) error {
		events = append(events, e)
		return nil
	})
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data.Audit, s.data.AuditHead = events, head
	return s.flush()
}

func (s *Store) appendAuditLocked(e *store.AuditEvent) {
	if e == nil {
		return
	}
	ev := *e
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now().UTC()
	}
	if s.chain != nil {
		s.data.AuditHead = s.chain.Append(s.data.AuditHead, &ev)
	}
	s.data.Audit = append(s.data.Audit, ev)
}

func (s *Store) AppendAudit(_ context.Context, e store.AuditEvent) error {
	if err := store.ValidateAudit(&e); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.appendAuditLocked(&e)
	return s.flush()
}

func (s *Store) ListAudit(_ context.Context, tenant store.TenantID, q store.AuditQuery) ([]store.AuditEvent, error) {
	if err := requireTenant(tenant); err != nil {
		return nil, err
	}
	action, skip, limit := strings.ToLower(q.ActionContains), max(q.Offset, 0), q.PageLimit()
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []store.AuditEvent
	for i := len(s.data.Audit) - 1; i >= 0 && len(out) < limit; i-- {
		e := s.data.Audit[i]
		if e.TenantID != tenant || q.ActorID != "" && e.ActorID != q.ActorID || !strings.Contains(strings.ToLower(e.Action), action) {
			continue
		}
		if skip > 0 {
			skip--
			continue
		}
		out = append(out, e)
	}
	return out, nil
}
