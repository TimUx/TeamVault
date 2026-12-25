package store_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/teamvault/teamvault/internal/store"
	"github.com/teamvault/teamvault/internal/store/jsonfile"
	"github.com/teamvault/teamvault/internal/store/sqlite"
)

var chain = store.NewAuditChain([]byte("test key"))

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func appendN(t *testing.T, s store.VaultStore, prefix string, n int) {
	t.Helper()
	for i := range n {
		must(t, s.AppendAudit(context.Background(), store.AuditEvent{
			ID: fmt.Sprint(prefix, i), TenantID: "t", ActorID: "u", Action: "a", Metadata: json.RawMessage(`{ "x": "<&>ä" }`),
		}))
	}
}

func problem(t *testing.T, s store.VaultStore) string {
	t.Helper()
	st, err := store.VerifyAudit(context.Background(), s, chain)
	must(t, err)
	return st.Problem
}

func TestAuditChainSQLite(t *testing.T) {
	cases := map[string]struct {
		tamper []string
		want   string
	}{
		"untouched":      {nil, ""},
		"changed":        {[]string{`UPDATE audit_events SET actor_id = 'x' WHERE id = 'new1'`}, store.AuditEntry},
		"old changed":    {[]string{`UPDATE audit_events SET action = 'x' WHERE id = 'old1'`}, store.AuditEntry},
		"bad metadata":   {[]string{`UPDATE audit_events SET metadata = '{' WHERE id = 'new1'`}, store.AuditEntry},
		"removed":        {[]string{`DELETE FROM audit_events WHERE id = 'new0'`}, store.AuditEntry},
		"swapped":        {[]string{`UPDATE audit_events SET seq = 9 - seq WHERE seq IN (4, 5)`}, store.AuditEntry},
		"newest removed": {[]string{`DELETE FROM audit_events WHERE id = 'new2'`}, store.AuditTruncated},
		"inserted":       {[]string{`INSERT INTO audit_events(id, tenant_id, actor_id, action, resource_type, resource_id, created_at) VALUES('z','t','u','a','','','2026-01-01T00:00:00Z')`}, store.AuditUnchained},
		"head removed":   {[]string{`DELETE FROM audit_chain`}, store.AuditHeadMissing},
		"cut and rewound": {[]string{`DELETE FROM audit_events WHERE id = 'new2'`,
			`UPDATE audit_chain SET head = json_set(head, '$.seq', 5)`}, store.AuditHeadChanged},
		"chain stripped": {[]string{`UPDATE audit_events SET seq = NULL, mac = NULL, actor_id = 'x'`,
			`DELETE FROM audit_chain`}, store.AuditHeadMissing},
		"everything removed": {[]string{`DELETE FROM audit_events`, `DELETE FROM audit_chain`}, store.AuditHeadMissing},
		"head unreadable":    {[]string{`UPDATE audit_chain SET head = 'x'`}, store.AuditHeadChanged},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			path := filepath.Join(t.TempDir(), "v.db")
			s, err := sqlite.Open(path)
			must(t, err)
			defer func() { _ = s.Close() }()
			appendN(t, s, "old", 3)
			must(t, s.StartAuditChain(ctx, chain, false))
			appendN(t, s, "new", 3)
			db, err := sql.Open("sqlite", path)
			must(t, err)
			defer db.Close()
			for _, q := range c.tamper {
				_, err := db.Exec(q)
				must(t, err)
			}
			if got := problem(t, s); got != c.want {
				t.Fatalf("problem %q, want %q", got, c.want)
			}
			// Neither more entries nor a restart cover it up.
			appendN(t, s, "later", 1)
			must(t, s.Close())
			s, err = sqlite.Open(path)
			must(t, err)
			must(t, s.StartAuditChain(ctx, chain, true))
			appendN(t, s, "restarted", 1)
			if got := problem(t, s); (got == "") != (c.want == "") {
				t.Fatalf("after restart: %q", got)
			}
			// The state survives a change of the backend.
			j, err := jsonfile.Open(filepath.Join(t.TempDir(), "v.json"))
			must(t, err)
			must(t, j.ImportAudit(ctx, s))
			if got := problem(t, j); (got == "") != (c.want == "") {
				t.Fatalf("after migration: %q", got)
			}
		})
	}
}

func TestAuditChainJSON(t *testing.T) {
	type file = map[string]any
	entry := func(f file, i int) map[string]any { return f["audit"].([]any)[i].(map[string]any) }
	cases := map[string]struct {
		tamper func(file)
		want   string
	}{
		"untouched":      {func(file) {}, ""},
		"changed":        {func(f file) { entry(f, 4)["ActorID"] = "x" }, store.AuditEntry},
		"newest removed": {func(f file) { f["audit"] = f["audit"].([]any)[:5] }, store.AuditTruncated},
		"swapped":        {func(f file) { a := f["audit"].([]any); a[1], a[2] = a[2], a[1] }, store.AuditEntry},
		"head removed":   {func(f file) { delete(f, "audit_head") }, store.AuditHeadMissing},
		"chain stripped": {func(f file) {
			delete(f, "audit_head")
			for i := range f["audit"].([]any) {
				delete(entry(f, i), "Seq")
				delete(entry(f, i), "MAC")
			}
		}, store.AuditHeadMissing},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			path := filepath.Join(t.TempDir(), "v.json")
			s, err := jsonfile.Open(path)
			must(t, err)
			appendN(t, s, "old", 3)
			must(t, s.StartAuditChain(ctx, chain, false))
			appendN(t, s, "new", 3)
			raw, err := os.ReadFile(path)
			must(t, err)
			var f file
			must(t, json.Unmarshal(raw, &f))
			c.tamper(f)
			raw, _ = json.Marshal(f)
			must(t, os.WriteFile(path, raw, 0o600))
			s, err = jsonfile.Open(path)
			must(t, err)
			must(t, s.StartAuditChain(ctx, chain, true))
			appendN(t, s, "later", 1)
			got := problem(t, s)
			if c.want == store.AuditTruncated {
				c.want = store.AuditEntry // the next entry leaves a gap
			}
			if got != c.want {
				t.Fatalf("problem %q, want %q", got, c.want)
			}
			q, err := sqlite.Open(filepath.Join(t.TempDir(), "v.db"))
			must(t, err)
			defer q.Close()
			must(t, q.ImportAudit(ctx, s))
			if name == "swapped" {
				c.want = "" // SQLite sorts by position
			}
			if got := problem(t, q); (got == "") != (c.want == "") {
				t.Fatalf("after migration: %q", got)
			}
		})
	}
}
