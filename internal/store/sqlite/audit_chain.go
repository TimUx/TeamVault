package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/teamvault/teamvault/internal/store"
)

func (s *Store) migrateAuditChain() error {
	if _, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS audit_chain (id INTEGER PRIMARY KEY CHECK (id = 1), head TEXT NOT NULL)`); err != nil {
		return err
	}
	// NULL: written by a version that does not know the chain.
	if err := s.addColumns("audit_events", []column{{"seq", "INTEGER"}, {"mac", "BLOB"}}); err != nil {
		return err
	}
	_, err := s.db.Exec(`
CREATE INDEX IF NOT EXISTS idx_audit_seq ON audit_events(seq);
CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_events(tenant_id, created_at);`)
	return err
}

func auditHead(ctx context.Context, q querier) (*store.AuditHead, error) {
	var raw string
	err := q.QueryRowContext(ctx, `SELECT head FROM audit_chain WHERE id = 1`).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var h store.AuditHead
	_ = json.Unmarshal([]byte(raw), &h) // unreadable: fails the signature check
	return &h, nil
}

func putAuditHead(ctx context.Context, tx *sql.Tx, h *store.AuditHead) error {
	raw, err := json.Marshal(h)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO audit_chain(id, head) VALUES(1, ?) ON CONFLICT(id) DO UPDATE SET head = excluded.head`, string(raw))
	return err
}

const auditColumns = `id, tenant_id, actor_id, action, resource_type, resource_id, ip, user_agent, metadata, created_at, COALESCE(seq, 0), mac`

func scanAudit(rows *sql.Rows) (e store.AuditEvent, err error) {
	var meta, at string
	err = rows.Scan(&e.ID, &e.TenantID, &e.ActorID, &e.Action, &e.ResourceType, &e.ResourceID,
		&e.IP, &e.UserAgent, &meta, &at, &e.Seq, &e.MAC)
	e.Metadata = json.RawMessage(meta)
	if !json.Valid(e.Metadata) { // altered; must stay readable
		e.Metadata, _ = json.Marshal(meta)
	}
	e.CreatedAt, _ = time.Parse(time.RFC3339Nano, at)
	return e, err
}

// StartAuditChain links all later entries. The entries of a log without a chain
// are linked now, in their order.
func (s *Store) StartAuditChain(ctx context.Context, c *store.AuditChain, started bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	head, err := auditHead(ctx, tx)
	if err != nil {
		return err
	}
	if head == nil {
		var sealed bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM audit_events WHERE seq IS NOT NULL)`).Scan(&sealed); err != nil {
			return err
		}
		sealed = sealed || started
		head = c.Start(sealed)
		if !sealed {
			ids, err := queryIDs[string](ctx, tx, `SELECT id FROM audit_events ORDER BY created_at, rowid`)
			if err != nil {
				return err
			}
			for _, id := range ids {
				if head, err = sealAudit(ctx, tx, c, head, id); err != nil {
					return err
				}
			}
		}
		if err := putAuditHead(ctx, tx, head); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.chain = c
	return nil
}

func sealAudit(ctx context.Context, tx *sql.Tx, c *store.AuditChain, head *store.AuditHead, id string) (*store.AuditHead, error) {
	rows, err := tx.QueryContext(ctx, `SELECT `+auditColumns+` FROM audit_events WHERE id = ?`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, errors.Join(rows.Err(), sql.ErrNoRows)
	}
	e, err := scanAudit(rows)
	if err != nil {
		return nil, err
	}
	_ = rows.Close()
	head = c.Append(head, &e)
	_, err = tx.ExecContext(ctx, `UPDATE audit_events SET seq = ?, mac = ? WHERE id = ?`, e.Seq, e.MAC, id)
	return head, err
}

// EachAudit reads one consistent state without blocking writers.
func (s *Store) EachAudit(ctx context.Context, after int64, f func(store.AuditEvent) error) (*store.AuditHead, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	head, err := auditHead(ctx, tx)
	if err != nil {
		return nil, err
	}
	query, args := `SELECT `+auditColumns+` FROM audit_events ORDER BY seq, rowid`, []any{}
	if after > 0 {
		query, args = `SELECT `+auditColumns+` FROM audit_events WHERE seq > ? ORDER BY seq, rowid`, []any{after}
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		e, err := scanAudit(rows)
		if err != nil {
			return nil, err
		}
		if err := f(e); err != nil {
			return nil, err
		}
	}
	return head, rows.Err()
}

// ImportAudit replaces the log with that of src, chain included.
func (s *Store) ImportAudit(ctx context.Context, src store.VaultStore) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, q := range []string{`DELETE FROM audit_events`, `DELETE FROM audit_chain`} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	head, err := src.EachAudit(ctx, 0, func(e store.AuditEvent) error { return putAudit(ctx, tx, e) })
	if err != nil {
		return err
	}
	if head != nil {
		if err := putAuditHead(ctx, tx, head); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func putAudit(ctx context.Context, tx *sql.Tx, e store.AuditEvent) error {
	meta := e.Metadata
	if len(meta) == 0 {
		meta = json.RawMessage(`{}`)
	}
	seq := sql.NullInt64{Int64: e.Seq, Valid: e.Seq != 0}
	_, err := tx.ExecContext(ctx, `
INSERT INTO audit_events(id, tenant_id, actor_id, action, resource_type, resource_id, ip, user_agent, metadata, created_at, seq, mac)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, e.ID, e.TenantID, e.ActorID, e.Action, e.ResourceType, e.ResourceID,
		e.IP, e.UserAgent, string(meta), e.CreatedAt.Format(time.RFC3339Nano), seq, e.MAC)
	return err
}

// insertAuditTx adds an entry within the transaction of the change it describes.
func (s *Store) insertAuditTx(ctx context.Context, tx *sql.Tx, event *store.AuditEvent) error {
	if event == nil {
		return nil
	}
	if err := store.ValidateAudit(event); err != nil {
		return err
	}
	e := *event
	if e.CreatedAt.IsZero() {
		e.CreatedAt = time.Now().UTC()
	}
	if s.chain != nil {
		head, err := auditHead(ctx, tx)
		if err != nil {
			return err
		}
		if err := putAuditHead(ctx, tx, s.chain.Append(head, &e)); err != nil {
			return err
		}
	}
	return putAudit(ctx, tx, e)
}

func (s *Store) AppendAudit(ctx context.Context, e store.AuditEvent) error {
	if err := requireTenant(e.TenantID); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := s.insertAuditTx(ctx, tx, &e); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ListAudit(ctx context.Context, tenant store.TenantID, q store.AuditQuery) ([]store.AuditEvent, error) {
	if err := requireTenant(tenant); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT `+auditColumns+` FROM audit_events
WHERE tenant_id = ?1 AND (?2 = '' OR instr(lower(action), lower(?2)) > 0) AND (?3 = '' OR actor_id = ?3)
ORDER BY created_at DESC, rowid DESC LIMIT ?4 OFFSET ?5`, tenant, q.ActionContains, q.ActorID, q.PageLimit(), max(q.Offset, 0))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.AuditEvent
	for rows.Next() {
		e, err := scanAudit(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
