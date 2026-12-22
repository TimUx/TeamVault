package backend

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func pemKey(t *testing.T, key any, passphrase string) string {
	t.Helper()
	var (
		block *pem.Block
		err   error
	)
	if passphrase == "" {
		block, err = ssh.MarshalPrivateKey(key, "")
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(key, "", []byte(passphrase))
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block))
}

func edKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func sshBody(values ...string) map[string]any {
	extra := []any{map[string]any{"type": "text", "value": "other"}}
	for _, v := range values {
		extra = append(extra, map[string]any{"type": "ssh_private_key", "label": "Key", "value": v})
	}
	return map[string]any{"extra": extra}
}

// testAgent listens on TCP instead of the Windows pipe.
func testAgent(t *testing.T, confirm func(net.Conn, string) bool) (*SSHAgent, func() agent.ExtendedAgent) {
	t.Helper()
	var addr string
	s := NewSSHAgent(func() {})
	s.confirm = confirm
	s.listen = func() (net.Listener, error) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err == nil {
			addr = ln.Addr().String()
		}
		return ln, err
	}
	s.Reopen("acme/alice")
	t.Cleanup(s.Clear)
	return s, func() agent.ExtendedAgent {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return agent.NewClient(conn)
	}
}

func yes(net.Conn, string) bool { return true }

func TestSSHAgentSignsWithReleasedKeysOnly(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var asked string
	agree := true
	s, dial := testAgent(t, func(_ net.Conn, title string) bool { asked = title; return agree })
	if err := s.Release("sec_1", "Server", sshBody(pemKey(t, edKey(t), ""), pemKey(t, rsaKey, ""))); err != nil {
		t.Fatal(err)
	}
	c := dial()
	keys, err := c.List()
	if err != nil || len(keys) != 2 || keys[0].Comment != "TeamVault: Server" {
		t.Fatalf("list = %v, %v", keys, err)
	}
	data := []byte("challenge")
	for _, k := range keys {
		sig, err := c.SignWithFlags(k, data, agent.SignatureFlagRsaSha512)
		if err != nil {
			t.Fatal(err)
		}
		if err := k.Verify(data, sig); err != nil {
			t.Fatal(err)
		}
		if k.Format == ssh.KeyAlgoRSA && sig.Format != ssh.KeyAlgoRSASHA512 {
			t.Fatalf("RSA signature uses %s", sig.Format)
		}
	}
	if asked != "Server" {
		t.Fatalf("asked for %q", asked)
	}
	agree = false
	if _, err := c.Sign(keys[0], data); err == nil {
		t.Fatal("signed although the user refused")
	}
	agree = true
	foreign, _ := ssh.NewSignerFromKey(edKey(t))
	if _, err := c.Sign(foreign.PublicKey(), data); err == nil {
		t.Fatal("signed with an unknown key")
	}
	if err := c.Add(agent.AddedKey{PrivateKey: edKey(t)}); err == nil {
		t.Fatal("a program could add a key")
	}
	if err := c.RemoveAll(); err == nil || len(s.Released()) != 1 {
		t.Fatal("a program could remove the keys")
	}
	s.Remove("sec_1")
	if _, err := c.List(); err == nil {
		t.Fatal("connection still open without keys")
	}
}

func TestSSHAgentRefusesKeyTakenBackDuringQuestion(t *testing.T) {
	var s *SSHAgent
	s, dial := testAgent(t, func(net.Conn, string) bool { s.Clear(); return true })
	if err := s.Release("sec_1", "Server", sshBody(pemKey(t, edKey(t), ""))); err != nil {
		t.Fatal(err)
	}
	c := dial()
	keys, err := c.List()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Sign(keys[0], []byte("x")); err == nil {
		t.Fatal("signed with a key that was taken back")
	}
}

func TestSSHAgentGracePeriod(t *testing.T) {
	s, dial := testAgent(t, yes)
	release := func() {
		t.Helper()
		if err := s.Release("sec_1", "Server", sshBody(pemKey(t, edKey(t), ""))); err != nil {
			t.Fatal(err)
		}
	}
	held := func(want bool, when string) {
		t.Helper()
		if got := len(s.Released()) == 1; got != want {
			t.Fatalf("%s: keys held = %v, want %v", when, got, want)
		}
	}
	now := time.Now().Round(0)
	release()
	s.Expire(now.Add(24 * time.Hour))
	held(true, "open vault")
	s.KeepFor(time.Hour, now)
	s.Expire(now.Add(59 * time.Minute))
	held(true, "within the period")
	s.Reopen("acme/alice")
	s.Expire(now.Add(24 * time.Hour))
	held(true, "unlocked again")
	s.KeepFor(time.Hour, now)
	s.Expire(now.Add(time.Hour))
	held(false, "after the period")
	release()
	s.Expire(now.Add(24 * time.Hour))
	held(true, "released again")
	s.Reopen("acme/bob")
	held(false, "other account")
	release()
	s.KeepFor(0, now)
	held(false, "no period")

	// The period also holds before the next check removes the keys.
	release()
	s.KeepFor(time.Hour, now.Add(-2*time.Hour))
	if keys, err := dial().List(); err != nil || len(keys) != 0 {
		t.Fatalf("expired keys listed: %v, %v", keys, err)
	}
	s.Reopen("acme/bob")
	held(false, "unlocked after the period")
	release()
	s.Expire(now.Add(24 * time.Hour))
	held(true, "released after a late unlock")
}

func TestSSHKeyFormatsAreExplained(t *testing.T) {
	good := pemKey(t, edKey(t), "")
	for name, tc := range map[string]struct{ value, want string }{
		"openssh":       {good, ""},
		"pasted":        {"\n " + strings.ReplaceAll(strings.TrimSpace(good), "\n", "\r\n") + " ", ""},
		"ppk":           {"PuTTY-User-Key-File-3: ssh-ed25519\n", "PuTTYgen"},
		"passphrase":    {pemKey(t, edKey(t), "TEST_ONLY_pw"), "Passphrase"},
		"pkcs8 encrypt": {"-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----", "Passphrase"},
		"public key":    {"ssh-ed25519 AAAA alice", "nicht lesbar"},
		"empty":         {"  ", "kein Feld"},
	} {
		_, err := sshKeysOf("id", "Server", sshBody(tc.value))
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
}
