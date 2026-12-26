package server_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/teamvault/teamvault/internal/instcfg"
)

// Audit S-07: the stored mail password must not go to another server.
func TestStoredMailPasswordStaysWithItsServer(t *testing.T) {
	e, _ := newPolicyEnv(t, "sqlite")
	port, _ := fakeSMTP(t)
	evil, seen := fakeSMTP(t)
	base := instcfg.MailConfig{Host: "127.0.0.1", Port: port, From: "vault@example.com", Username: "vault", Password: "right"}
	put := func(change func(c *instcfg.MailConfig)) (int, map[string]any) {
		c := base
		c.Password = "***"
		change(&c)
		return putJSONCookieStatus(t, e.url+"/api/admin/mail", c, e.admin)
	}
	putJSONCookie(t, e.url+"/api/me/profile", map[string]string{"display_name": "Admin", "email": "root@example.com"}, e.admin)
	putJSONCookie(t, e.url+"/api/admin/mail", base, e.admin)

	for name, change := range map[string]func(c *instcfg.MailConfig){
		"host": func(c *instcfg.MailConfig) { c.Host = "localhost" },
		"port": func(c *instcfg.MailConfig) { c.Port, c.Password = evil, "" },
		"user": func(c *instcfg.MailConfig) { c.Username = "other" },
	} {
		code, res := put(change)
		if msg, _ := res["error"].(string); code != http.StatusBadRequest || !strings.Contains(msg, "Passwort neu eingeben") {
			t.Errorf("%s changed: %d %v", name, code, res)
		}
	}
	if code := e.post("/api/admin/mail/test", map[string]any{}, e.admin); code != http.StatusOK || seen() != "" {
		t.Fatalf("old settings must stay: %d", code)
	}
	if code, res := put(func(c *instcfg.MailConfig) { c.From = "neu@example.com" }); code != http.StatusOK {
		t.Fatalf("sender changed: %d %v", code, res)
	}
	if code := e.post("/api/admin/mail/test", map[string]any{}, e.admin); code != http.StatusOK {
		t.Fatalf("password lost: %d", code)
	}
	if code, res := put(func(c *instcfg.MailConfig) { c.Port, c.Password = evil, "new" }); code != http.StatusOK {
		t.Fatalf("with a new password: %d %v", code, res)
	}

	base.UseTLS = true
	putJSONCookie(t, e.url+"/api/admin/mail", base, e.admin)
	if code, _ := put(func(c *instcfg.MailConfig) { c.UseTLS = false }); code != http.StatusBadRequest {
		t.Errorf("TLS turned off: %d", code)
	}
}
