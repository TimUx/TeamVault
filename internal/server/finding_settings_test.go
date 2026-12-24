package server_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/teamvault/teamvault/internal/cryptocore"
	"github.com/teamvault/teamvault/internal/instcfg"
	"github.com/teamvault/teamvault/internal/server"

	"github.com/teamvault/teamvault/internal/auth/ldapauth"
)

func TestBindPasswordStaysWithItsServer(t *testing.T) {
	stored := ldapauth.Config{Host: "dc.example", Port: 636, UseTLS: true, BindDN: "cn=svc", BindPassword: "geheim"}
	for name, tc := range map[string]struct {
		change func(*ldapauth.Config)
		ok     bool
		want   string
	}{
		"unchanged":     {func(c *ldapauth.Config) { c.BaseDN = "dc=neu" }, true, "geheim"},
		"default port":  {func(c *ldapauth.Config) { c.Port = 0 }, true, "geheim"},
		"other host":    {func(c *ldapauth.Config) { c.Host = "evil.example" }, false, ""},
		"other port":    {func(c *ldapauth.Config) { c.Port = 1636 }, false, ""},
		"other account": {func(c *ldapauth.Config) { c.BindDN = "cn=other" }, false, ""},
		"other case":    {func(c *ldapauth.Config) { c.BindDN = "cn=SVC" }, false, ""},
		"without TLS":   {func(c *ldapauth.Config) { c.UseTLS = false }, false, ""},
		"without check": {func(c *ldapauth.Config) { c.InsecureSkipVerify = true }, false, ""},
		"anonymous":     {func(c *ldapauth.Config) { c.Host, c.BindDN = "evil.example", "" }, true, ""},
		"entered again": {func(c *ldapauth.Config) { c.Host, c.BindPassword = "neu.example", "neu" }, true, "neu"},
	} {
		cfg := stored
		cfg.BindPassword = "***"
		tc.change(&cfg)
		ok, code := server.KeepBindPassword(&cfg, stored)
		if ok != tc.ok || (!ok && code != http.StatusBadRequest) || (ok && cfg.BindPassword != tc.want) {
			t.Errorf("%s: ok=%v code=%d password=%q", name, ok, code, cfg.BindPassword)
		}
	}
	// A form that sends the placeholder without a stored password must not save it.
	cfg := ldapauth.Config{Host: "dc.example", BindDN: "cn=svc", BindPassword: "***"}
	if ok, _ := server.KeepBindPassword(&cfg, ldapauth.Config{}); !ok || cfg.BindPassword != "" {
		t.Fatalf("placeholder kept: %+v", cfg)
	}
}

func TestInsecureLDAPIsReported(t *testing.T) {
	secure := ldapauth.Config{Enabled: true, Host: "dc", UseTLS: true}
	plain := ldapauth.Config{Enabled: true, Host: "dc"}
	for name, tc := range map[string]struct {
		b    instcfg.Bundle
		want bool
	}{
		"none":   {instcfg.Bundle{}, false},
		"secure": {instcfg.Bundle{LDAP: secure}, false},
		"plain":  {instcfg.Bundle{LDAP: plain}, true},
		"tenant": {instcfg.Bundle{LDAP: secure, LDAPConnections: []instcfg.LDAPConnection{{Config: plain}}}, true},
	} {
		if got := server.LDAPInsecure(tc.b); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestWeakKeyParamsAreRefused(t *testing.T) {
	weak := cryptocore.Argon2Params{Time: 1, Memory: 8192, Threads: 1, KeyLen: 32}
	if p := server.NewKeyParams(weak); p != cryptocore.DefaultArgon2 {
		t.Fatalf("weak setting is handed out: %+v", p)
	}
	if _, _, err := cryptocore.CreateIdentity([]byte("x"), weak); err == nil || !strings.Contains(err.Error(), "too weak") {
		t.Fatalf("weak identity created: %v", err)
	}
	// Keys sealed earlier still open.
	if _, err := cryptocore.DeriveMasterKey([]byte("x"), make([]byte, 16), weak); err != nil {
		t.Fatal(err)
	}
}
