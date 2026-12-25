package ldapauth_test

import (
	"errors"
	"testing"

	"github.com/teamvault/teamvault/internal/auth/ldapauth"
	"github.com/teamvault/teamvault/internal/auth/ldapauth/ldaptest"
)

const (
	base    = "dc=example,dc=com"
	annaDN  = "cn=Anna Alt,ou=people,dc=example,dc=com"
	service = "cn=reader,dc=example,dc=com"
)

func directory(t *testing.T) (*ldaptest.Server, ldapauth.Config) {
	t.Helper()
	s := ldaptest.New(t, map[string]ldapauth.DirectoryUser{"anna": {DN: annaDN, Username: "anna"}})
	s.Passwords = map[string]string{annaDN: "geheim", service: "dienst", "uid=anna," + base: "direkt"}
	return s, ldapauth.Config{Enabled: true, Host: "127.0.0.1", Port: s.Port, BaseDN: base, BindDN: service, BindPassword: "dienst"}
}

func TestAuthenticateWithServiceAccount(t *testing.T) {
	_, cfg := directory(t)
	if dn, err := ldapauth.Authenticate(cfg, "anna", "geheim"); err != nil || dn != annaDN {
		t.Fatalf("dn=%q err=%v", dn, err)
	}
	for name, try := range map[string][2]string{
		"wrong password": {"anna", "falsch"},
		"unknown user":   {"berta", "geheim"},
		// An empty password would be an anonymous bind, which directories accept.
		"empty password": {"anna", ""},
		"empty user":     {"", "geheim"},
		// Must be escaped, otherwise it would match anna.
		"filter syntax": {"*)(uid=anna", "geheim"},
	} {
		if dn, err := ldapauth.Authenticate(cfg, try[0], try[1]); err == nil {
			t.Errorf("%s: accepted as %q", name, dn)
		}
	}
	cfg.BindPassword = "falsch"
	if _, err := ldapauth.Authenticate(cfg, "anna", "geheim"); err == nil {
		t.Error("wrong service password accepted")
	}
	cfg.Enabled = false
	if _, err := ldapauth.Authenticate(cfg, "anna", "geheim"); err == nil {
		t.Error("disabled connection accepted")
	}
}

func TestAuthenticateDirectBind(t *testing.T) {
	_, cfg := directory(t)
	cfg.BindDN, cfg.BindPassword = "", ""
	if dn, err := ldapauth.Authenticate(cfg, "anna", "direkt"); err != nil || dn != "uid=anna,"+base {
		t.Fatalf("dn=%q err=%v", dn, err)
	}
	if dn, err := ldapauth.Authenticate(cfg, annaDN, "geheim"); err != nil || dn != annaDN {
		t.Fatalf("typed DN: dn=%q err=%v", dn, err)
	}
	// A comma in the name must not change which entry is meant.
	if dn, err := ldapauth.Authenticate(cfg, "x,y", "egal"); err != nil || dn != `uid=x\,y,`+base {
		t.Fatalf("dn=%q err=%v", dn, err)
	}
}

func TestLookupAndExists(t *testing.T) {
	s, cfg := directory(t)
	u, err := ldapauth.LookupUser(cfg, "anna")
	if err != nil || u.DN != annaDN || u.Username != "anna" || u.DisplayName != "anna" {
		t.Fatalf("%+v %v", u, err)
	}
	if ok, err := ldapauth.UserExists(cfg, "anna"); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if ok, err := ldapauth.UserExists(cfg, "berta"); ok || err != nil {
		t.Fatal(ok, err)
	}
	// The sync disables users that do not exist. An unreachable directory must
	// therefore be an error, never "does not exist".
	s.Close()
	if ok, err := ldapauth.UserExists(cfg, "anna"); ok || err == nil {
		t.Fatal(ok, err)
	}
}

func TestSearchUsersKeepsPartialResults(t *testing.T) {
	s, cfg := directory(t)
	for _, limited := range []bool{false, true} {
		s.SizeLimited = limited
		got, err := ldapauth.SearchUsers(cfg, "anna", 1)
		if err != nil || len(got) != 1 || got[0].DN != annaDN {
			t.Fatalf("limited=%v: %+v %v", limited, got, err)
		}
	}
	if got, err := ldapauth.SearchUsers(cfg, "berta", 0); err != nil || len(got) != 0 {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestServiceBind(t *testing.T) {
	_, cfg := directory(t)
	if err := ldapauth.TestServiceBind(cfg); err != nil {
		t.Fatal(err)
	}
	cfg.BindPassword = "falsch"
	if err := ldapauth.TestServiceBind(cfg); err == nil {
		t.Fatal("wrong service password accepted")
	}
}

func TestAuthenticateTellsOutageFromWrongPassword(t *testing.T) {
	s, cfg := directory(t)
	kind := func(cfg ldapauth.Config, name, pw string) string {
		_, err := ldapauth.Authenticate(cfg, name, pw)
		switch {
		case err == nil:
			return "ok"
		case errors.Is(err, ldapauth.ErrUnavailable):
			return "unavailable"
		case errors.Is(err, ldapauth.ErrMisconfigured):
			return "misconfigured"
		}
		return "refused"
	}
	if got := kind(cfg, "anna", "falsch"); got != "refused" {
		t.Error("wrong password:", got)
	}
	if got := kind(cfg, "berta", "geheim"); got != "refused" {
		t.Error("unknown user:", got)
	}
	bad := cfg
	bad.BindPassword = "falsch"
	if got := kind(bad, "anna", "geheim"); got != "unavailable" {
		t.Error("service account refused:", got)
	}
	s.SizeLimited = true
	if got := kind(cfg, "anna", "geheim"); got != "misconfigured" {
		t.Error("failed search:", got)
	}
	s.Close()
	if got := kind(cfg, "anna", "geheim"); got != "unavailable" {
		t.Error("directory down:", got)
	}
}
