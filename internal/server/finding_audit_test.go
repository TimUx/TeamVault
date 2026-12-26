package server_test

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/teamvault/teamvault/internal/server"
	"github.com/teamvault/teamvault/internal/store"
)

// Audit A-09: reading leaves a trace, once a day per user and secret, and an
// entry is found behind any number of newer ones.
func TestAuditLogIsCompleteAndSearchable(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		e, admin := newPolicyEnv(t, backend)
		berta := e.user("berta")
		id := e.create(admin, "write", berta)
		for range 3 {
			if code, _ := getJSONCookieStatus(t, e.url+"/api/secrets/"+id, berta.jar); code != http.StatusOK {
				t.Fatal(code)
			}
		}
		if code, _ := e.send(http.MethodPut, "/api/admin/mail/templates", []byte(`{"invite_subject":"x"}`)); code != http.StatusOK {
			t.Fatal(code)
		}
		n := 1200
		if backend == "json" {
			n = 30 // every entry rewrites the file
		}
		for i := range n {
			if err := e.app.Vault.AppendAudit(context.Background(), store.AuditEvent{
				ID: fmt.Sprint("x", i), TenantID: store.TenantID(getTenant(e)), Action: "filler",
			}); err != nil {
				t.Fatal(err)
			}
		}
		for _, action := range []string{"secret.read", "admin.mail.templates"} {
			ev := e.items("/api/admin/audit?limit=5&action="+action, admin)
			if len(ev) != 1 || ev[0]["ip"] == nil {
				t.Fatalf("%s: %v", action, ev)
			}
		}
		page := getJSONCookie(t, e.url+"/api/admin/audit?limit=5&offset="+fmt.Sprint(n-3), e.admin)
		items := page["items"].([]any)
		if len(items) != 5 || page["has_more"] != true || items[2].(map[string]any)["action"] != "filler" || items[3].(map[string]any)["action"] == "filler" {
			t.Fatalf("page: %v", page)
		}
		if st := getJSONCookie(t, e.url+"/api/admin/audit/verify", e.admin); st["ok"] != true {
			t.Fatalf("verify: %v", st)
		}
		if code, _ := getJSONCookieStatus(t, e.url+"/api/admin/audit/verify", berta.jar); code != http.StatusForbidden {
			t.Fatalf("member may verify: %d", code)
		}
		var out bytes.Buffer
		last, err := server.New(e.app).StreamAudit(&out, int64(n))
		if err != nil || last <= int64(n) || !strings.Contains(out.String(), `"mac":"`) || strings.Count(out.String(), "\n") != int(last)-n {
			t.Fatalf("stream to %d: %v\n%s", last, err, out.String())
		}
	})
}

func getTenant(e *policyEnv) string {
	return getJSONCookie(e.t, e.url+"/api/me", e.admin)["tenant_id"].(string)
}

// Nothing that was confirmed during a change of the backend may be lost.
func TestMigrationKeepsConcurrentWrites(t *testing.T) {
	e, _ := newPolicyEnv(t, "sqlite")
	ctx := context.Background()
	tenant := store.TenantID(getTenant(e))
	group := postJSONCookie(t, e.url+"/api/admin/groups", map[string]any{"name": "g"}, e.admin)["id"].(string)
	for i := range 300 { // makes the copying take a while
		if err := e.app.Vault.AppendAudit(ctx, store.AuditEvent{ID: fmt.Sprint("x", i), TenantID: tenant, Action: "filler"}); err != nil {
			t.Fatal(err)
		}
	}
	stop, done := make(chan struct{}), make(chan int)
	for range 4 {
		go func() {
			n := 0
			for {
				select {
				case <-stop:
					done <- n
					return
				default:
				}
				req, _ := http.NewRequest(http.MethodPut, e.url+"/api/admin/groups/"+group, strings.NewReader(`{"name":"x"}`))
				req.AddCookie(&http.Cookie{Name: "tv_session", Value: e.admin.m["tv_session"]})
				req.Header.Set("Origin", e.url)
				res, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Error(err)
					continue
				}
				_ = res.Body.Close()
				if res.StatusCode == http.StatusOK {
					n++
				} else {
					t.Errorf("status %d", res.StatusCode)
				}
			}
		}()
	}
	for _, backend := range []string{"json", "sqlite"} {
		if code, raw := e.send(http.MethodPost, "/api/admin/storage/migrate", []byte(`{"backend":"`+backend+`","confirm":"MIGRATE"}`)); code != http.StatusOK {
			t.Errorf("migrate: %d %s", code, raw)
		}
	}
	close(stop)
	want, got := 0, 0
	for range 4 {
		want += <-done
	}
	if _, err := e.app.Vault.EachAudit(ctx, 0, func(ev store.AuditEvent) error {
		if ev.Action == "admin.group.update" {
			got++
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if want == 0 || got != want {
		t.Fatalf("%d events confirmed, %d in the log", want, got)
	}
}
