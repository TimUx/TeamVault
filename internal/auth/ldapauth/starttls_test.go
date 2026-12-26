package ldapauth_test

import (
	"crypto/tls"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/teamvault/teamvault/internal/auth/ldapauth"
	"github.com/teamvault/teamvault/internal/auth/ldapauth/ldaptest"
)

func TestStartTLSBeforeTheBind(t *testing.T) {
	web := httptest.NewTLSServer(http.NotFoundHandler()) // only for its certificate
	defer web.Close()
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: web.Certificate().Raw}))
	dir := ldaptest.New(t, map[string]ldapauth.DirectoryUser{"alice": {Username: "alice", DN: "uid=alice,dc=x"}})
	cfg := ldapauth.Config{Enabled: true, Host: "127.0.0.1", Port: dir.Port, StartTLS: true, BaseDN: "dc=x", CACertPEM: ca}

	if _, err := ldapauth.Authenticate(cfg, "alice", "TEST_ONLY_a"); err == nil || dir.SawPassword("TEST_ONLY_a") {
		t.Fatalf("server without StartTLS: %v", err)
	}
	dir = ldaptest.New(t, dir.Entries)
	dir.TLS = &tls.Config{Certificates: web.TLS.Certificates}
	cfg.Port = dir.Port
	if _, err := ldapauth.Authenticate(cfg, "alice", "TEST_ONLY_b"); err != nil || !dir.SawPassword("TEST_ONLY_b") {
		t.Fatalf("StartTLS: %v", err)
	}
	cfg.CACertPEM = ""
	if _, err := ldapauth.Authenticate(cfg, "alice", "TEST_ONLY_c"); err == nil || dir.SawPassword("TEST_ONLY_c") {
		t.Fatalf("unknown certificate: %v", err)
	}
}
