package server_test

import (
	"bufio"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/teamvault/teamvault/internal/instcfg"
)

// Audit A-10: unknown users and groups were accepted.
func TestFindingUnknownRecipientsAreRefused(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		e, admin := newPolicyEnv(t, backend)
		bob := e.user("bob")
		gid := postJSONCookie(t, e.url+"/api/admin/groups", map[string]string{"name": "Ops"}, e.admin)["id"].(string)
		members := "/api/admin/groups/" + gid + "/members"
		if code := e.post(members, map[string]string{"user_id": "usr_nobody"}, e.admin); code != http.StatusBadRequest {
			t.Errorf("unknown member: %d", code)
		}
		if code := e.post("/api/admin/groups/grp_none/members", map[string]string{"user_id": bob.id}, e.admin); code != http.StatusNotFound {
			t.Errorf("unknown group: %d", code)
		}
		if code := e.post(members, map[string]string{"user_id": bob.id}, e.admin); code != http.StatusOK {
			t.Errorf("known member: %d", code)
		}

		ghost := bob
		ghost.id = "usr_nobody"
		count := func() int {
			list, err := e.app.Vault.ListSecretMetas(t.Context(), e.tenant())
			if err != nil {
				t.Fatal(err)
			}
			return len(list)
		}
		before := count()
		for name, change := range map[string]func(m map[string]any){
			"envelope": func(m map[string]any) { m["envelopes"] = e.sealed(1, admin, ghost)["envelopes"] },
			"user":     func(m map[string]any) { m["share_user_ids"] = []string{ghost.id} },
			"group":    func(m map[string]any) { m["share_group_ids"] = []string{"grp_none"} },
		} {
			m := e.sealed(1, admin)
			change(m)
			if code := e.post("/api/secrets", m, e.admin); code != http.StatusBadRequest {
				t.Errorf("%s: %d", name, code)
			}
		}
		if n := count(); n != before {
			t.Errorf("%d secrets stored by refused requests", n-before)
		}
		id := e.create(admin, "write")
		if code := e.post("/api/secrets/"+id+"/rotate", e.sealed(2, admin, ghost), e.admin); code != http.StatusBadRequest {
			t.Errorf("rotate: %d", code)
		}
	})
}

// fakeSMTP offers AUTH and refuses every password but "right".
func fakeSMTP(t *testing.T) (port int, mails func() string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	var mu sync.Mutex
	var got strings.Builder
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			say := func(s string) { _, _ = c.Write([]byte(s + "\r\n")) }
			say("220 test")
			data := false
			for in := bufio.NewScanner(c); in.Scan(); {
				line := in.Text()
				switch {
				case data:
					mu.Lock()
					got.WriteString(line + "\n")
					mu.Unlock()
					if line == "." {
						data = false
						say("250 ok")
					}
				case strings.HasPrefix(line, "EHLO"):
					say("250-test")
					say("250 AUTH PLAIN")
				case strings.HasPrefix(line, "AUTH"):
					if strings.HasSuffix(line, " AHZhdWx0AHJpZ2h0") { // \0vault\0right
						say("235 ok")
					} else {
						say("535 wrong password")
					}
				case line == "DATA":
					data = true
					say("354 go")
				case line == "QUIT":
					say("221 bye")
				default:
					say("250 ok")
				}
			}
			_ = c.Close()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, func() string { mu.Lock(); defer mu.Unlock(); return got.String() }
}

// Audit Q-04: the test reported success although signing in had failed.
func TestFindingMailTestReportsErrors(t *testing.T) {
	e, _ := newPolicyEnv(t, "sqlite")
	port, mails := fakeSMTP(t)
	set := func(pw string) {
		t.Helper()
		putJSONCookie(t, e.url+"/api/admin/mail", instcfg.MailConfig{Host: "127.0.0.1", Port: port, From: "vault@example.com", Username: "vault", Password: pw}, e.admin)
	}
	email := func(addr string) {
		t.Helper()
		putJSONCookie(t, e.url+"/api/me/profile", map[string]string{"display_name": "Admin", "email": addr}, e.admin)
	}
	try := func() (int, string) {
		code, out := postJSONCookieStatus(t, e.url+"/api/admin/mail/test", map[string]any{}, e.admin)
		msg, _ := out["error"].(string)
		if note, ok := out["note"].(string); ok {
			msg = note
		}
		return code, msg
	}
	email("root@example.com")
	set("TEST_ONLY_wrong")
	if code, msg := try(); code != http.StatusBadGateway || !strings.Contains(msg, "535") {
		t.Errorf("wrong password: %d %s", code, msg)
	}
	set("right")
	if code, msg := try(); code != http.StatusOK || !strings.Contains(msg, "root@example.com") {
		t.Errorf("right password: %d %s", code, msg)
	}
	if !strings.Contains(mails(), "To: root@example.com") {
		t.Errorf("no mail arrived: %q", mails())
	}
	email("")
	if code, _ := try(); code != http.StatusBadRequest {
		t.Errorf("account without address: %d", code)
	}
}

// Audit D-02: the server must describe the same API as the documentation.
func TestOpenAPIMatchesTheDocumentation(t *testing.T) {
	docs, err := os.ReadFile("../../docs/openapi.yaml")
	if os.IsNotExist(err) {
		t.Skip("docs are not part of this build")
	}
	own, err2 := os.ReadFile("openapi.yaml")
	if err != nil || err2 != nil {
		t.Fatal(err, err2)
	}
	if string(docs) != string(own) {
		t.Error("copy docs/openapi.yaml to internal/server/openapi.yaml")
	}
}
