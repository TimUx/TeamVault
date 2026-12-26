package sqlite

import (
	"context"
	"database/sql"
	"os"
	"strings"

	"github.com/teamvault/teamvault/internal/store"
	_ "modernc.org/sqlite"
)

type Store struct {
	db *sql.DB
	q  querier // db, or the open transaction while a snapshot is imported

	chain *store.AuditChain // nil until StartAuditChain
}

// querier is what *sql.DB and *sql.Tx have in common.
type querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// restrictFiles makes the database readable by its owner only. SQLite itself
// names the file, so any spelling of the DSN is covered; in-memory databases
// have none.
func restrictFiles(db *sql.DB) error {
	var path string
	if err := db.QueryRow(`SELECT file FROM pragma_database_list WHERE name = 'main'`).Scan(&path); err != nil {
		return err
	}
	if path == "" {
		return nil
	}
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		if err := os.Chmod(p, 0o600); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// withSettings adds the settings to the DSN, because the driver applies them to
// every connection it opens; a PRAGMA statement reaches only one of them.
func withSettings(dsn string) string {
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	return dsn + sep + "_txlock=immediate&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)"
}

func Open(dsn string) (*Store, error) {
	db, err := sql.Open("sqlite", withSettings(dsn))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(4)
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := restrictFiles(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	s := &Store{db: db, q: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// Close keeps s.db set: background work that still uses the store then gets
// an error instead of a nil pointer, which would end the whole server.
func (s *Store) Close() error { return s.db.Close() }

func requireTenant(id store.TenantID) error {
	if id == "" {
		return store.ErrTenantRequired
	}
	return nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// atomically runs f with a store bound to one transaction. Transactions take
// the write lock at once (see withSettings), so nothing changes between
// reading and writing.
func (s *Store) atomically(ctx context.Context, f func(t *Store) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := f(&Store{db: s.db, q: tx}); err != nil {
		return err
	}
	return tx.Commit()
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func (s *Store) Health(ctx context.Context) (store.Health, error) {
	var one int
	if err := s.db.QueryRowContext(ctx, `SELECT 1`).Scan(&one); err != nil {
		return store.Health{Backend: "sqlite", OK: false, Detail: err.Error()}, err
	}
	return store.Health{Backend: "sqlite", OK: true, Detail: "ok"}, nil
}

var _ store.VaultStore = (*Store)(nil)
