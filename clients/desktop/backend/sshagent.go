package backend

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

var (
	errAgentReadOnly = errors.New("keys are managed in TeamVault")
	errAgentRefused  = errors.New("signature refused")
	errPipeInUse     = errors.New("Es läuft bereits ein anderer SSH-Agent (z. B. Pageant). Bitte dort beenden und erneut freigeben.")
)

type agentKey struct {
	secretID string
	title    string
	label    string
	signer   ssh.Signer
}

// SSHAgent offers released SSH keys to PuTTY and compatible programs. It only
// signs; the keys never leave the process. It listens only while it holds keys.
type SSHAgent struct {
	listen    func() (net.Listener, error)
	confirm   func(conn net.Conn, title string) bool
	onChange  func()
	confirmMu sync.Mutex // one question at a time

	mu       sync.Mutex // guards the fields below
	owner    string     // account that released the keys
	keys     []agentKey
	deadline time.Time // zero while the vault is open
	ln       net.Listener
	conns    map[net.Conn]struct{}
}

// NewSSHAgent calls onChange whenever the set of released keys changes.
func NewSSHAgent(onChange func()) *SSHAgent {
	return &SSHAgent{listen: listenSSHAgent, confirm: confirmSSHUse, onChange: onChange, conns: map[net.Conn]struct{}{}}
}

// Release adds all SSH private keys found in a decrypted secret.
func (s *SSHAgent) Release(secretID, title string, body map[string]any) error {
	keys, err := sshKeysOf(secretID, title, body)
	if err != nil {
		return err
	}
	s.mu.Lock()
	if s.ln == nil {
		ln, err := s.listen()
		if err != nil {
			s.mu.Unlock()
			return err
		}
		s.ln = ln
		go s.serve(ln)
	}
	s.keys = append(s.without(secretID), keys...)
	s.mu.Unlock()
	s.onChange()
	return nil
}

// Released returns the IDs of the secrets whose keys are offered.
func (s *SSHAgent) Released() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := []string{}
	for _, k := range s.keys {
		if len(ids) == 0 || ids[len(ids)-1] != k.secretID {
			ids = append(ids, k.secretID)
		}
	}
	return ids
}

// Remove takes back the keys of one secret.
func (s *SSHAgent) Remove(secretID string) {
	s.change(func() []agentKey { return s.without(secretID) })
}

// Clear takes back all keys.
func (s *SSHAgent) Clear() { s.change(func() []agentKey { return nil }) }

// KeepFor starts the grace period after an idle or minimize lock.
func (s *SSHAgent) KeepFor(d time.Duration, now time.Time) {
	if d <= 0 {
		s.Clear()
		return
	}
	s.mu.Lock()
	s.deadline = now.Add(d)
	s.mu.Unlock()
}

// Expire takes back all keys once the grace period is over.
func (s *SSHAgent) Expire(now time.Time) {
	s.mu.Lock()
	over := !s.deadline.IsZero() && !now.Before(s.deadline)
	s.mu.Unlock()
	if over {
		s.Clear()
	}
}

// Reopen ends the grace period after an unlock. Keys released by another
// account, or whose period is already over, are taken back.
func (s *SSHAgent) Reopen(owner string) {
	s.mu.Lock()
	stale := s.owner != owner || s.expired()
	s.owner = owner
	if !stale {
		s.deadline = time.Time{}
	}
	s.mu.Unlock()
	if stale {
		s.Clear()
	}
}

// without must be called with mu held.
func (s *SSHAgent) without(secretID string) []agentKey {
	var rest []agentKey
	for _, k := range s.keys {
		if k.secretID != secretID {
			rest = append(rest, k)
		}
	}
	return rest
}

func (s *SSHAgent) change(next func() []agentKey) {
	s.mu.Lock()
	before := len(s.keys)
	s.keys = next()
	changed := len(s.keys) != before
	if len(s.keys) == 0 {
		s.deadline = time.Time{}
		if s.ln != nil {
			_ = s.ln.Close()
			s.ln = nil
		}
		for c := range s.conns {
			_ = c.Close()
		}
	}
	s.mu.Unlock()
	if changed {
		s.onChange()
	}
}

func (s *SSHAgent) serve(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		if s.ln != ln {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.conns[conn] = struct{}{}
		s.mu.Unlock()
		go func() {
			_ = agent.ServeAgent(&agentConn{s: s, conn: conn}, conn)
			_ = conn.Close()
			s.mu.Lock()
			delete(s.conns, conn)
			s.mu.Unlock()
		}()
	}
}

// find returns the key only while it is released and in its period.
func (s *SSHAgent) find(pub []byte) (agentKey, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.expired() {
		return agentKey{}, false
	}
	for _, k := range s.keys {
		if bytes.Equal(k.signer.PublicKey().Marshal(), pub) {
			return k, true
		}
	}
	return agentKey{}, false
}

// expired must be called with mu held. The wall clock also counts standby.
func (s *SSHAgent) expired() bool {
	return !s.deadline.IsZero() && !time.Now().Round(0).Before(s.deadline)
}

// agentConn serves one connected program.
type agentConn struct {
	s    *SSHAgent
	conn net.Conn
}

var _ agent.ExtendedAgent = (*agentConn)(nil)

func (c *agentConn) List() ([]*agent.Key, error) {
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	var out []*agent.Key
	if c.s.expired() {
		return out, nil
	}
	for _, k := range c.s.keys {
		pub := k.signer.PublicKey()
		out = append(out, &agent.Key{Format: pub.Type(), Blob: pub.Marshal(), Comment: k.label})
	}
	return out, nil
}

func (c *agentConn) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return c.SignWithFlags(key, data, 0)
}

func (c *agentConn) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	pub := key.Marshal()
	k, ok := c.s.find(pub)
	if !ok {
		return nil, errAgentRefused
	}
	c.s.confirmMu.Lock()
	agreed := c.s.confirm(c.conn, k.title)
	c.s.confirmMu.Unlock()
	if !agreed {
		return nil, errAgentRefused
	}
	// The key may have been taken back while the question was open.
	if k, ok = c.s.find(pub); !ok {
		return nil, errAgentRefused
	}
	algorithm := ""
	switch {
	case k.signer.PublicKey().Type() != ssh.KeyAlgoRSA:
	case flags&agent.SignatureFlagRsaSha512 != 0:
		algorithm = ssh.KeyAlgoRSASHA512
	case flags&agent.SignatureFlagRsaSha256 != 0:
		algorithm = ssh.KeyAlgoRSASHA256
	}
	if algorithm == "" {
		return k.signer.Sign(rand.Reader, data)
	}
	as, ok := k.signer.(ssh.AlgorithmSigner)
	if !ok {
		return nil, errAgentRefused
	}
	return as.SignWithAlgorithm(rand.Reader, data, algorithm)
}

func (c *agentConn) Extension(string, []byte) ([]byte, error) {
	return nil, agent.ErrExtensionUnsupported
}
func (c *agentConn) Add(agent.AddedKey) error       { return errAgentReadOnly }
func (c *agentConn) Remove(ssh.PublicKey) error     { return errAgentReadOnly }
func (c *agentConn) RemoveAll() error               { return errAgentReadOnly }
func (c *agentConn) Lock([]byte) error              { return errAgentReadOnly }
func (c *agentConn) Unlock([]byte) error            { return errAgentReadOnly }
func (c *agentConn) Signers() ([]ssh.Signer, error) { return nil, errAgentReadOnly }

// sshKeysOf reads the "SSH Private Key" fields of a secret.
func sshKeysOf(secretID, title string, body map[string]any) ([]agentKey, error) {
	extra, _ := body["extra"].([]any)
	var out []agentKey
	for _, e := range extra {
		field, _ := e.(map[string]any)
		value := strings.TrimSpace(str(field["value"]))
		if str(field["type"]) != "ssh_private_key" || value == "" {
			continue
		}
		name := str(field["label"])
		if name == "" {
			name = "SSH Private Key"
		}
		signer, err := parseSSHKey(value)
		if err != nil {
			return nil, fmt.Errorf("Feld „%s“: %w", name, err)
		}
		out = append(out, agentKey{secretID: secretID, title: title, label: "TeamVault: " + title, signer: signer})
	}
	if len(out) == 0 {
		return nil, errors.New("Dieses Secret enthält kein Feld „SSH Private Key“.")
	}
	return out, nil
}

func parseSSHKey(value string) (ssh.Signer, error) {
	if strings.HasPrefix(value, "PuTTY-User-Key-File-") {
		return nil, errors.New("Das PuTTY-Format (.ppk) wird nicht unterstützt. Bitte in PuTTYgen über „Conversions → Export OpenSSH key“ umwandeln.")
	}
	signer, err := ssh.ParsePrivateKey([]byte(value + "\n"))
	var missing *ssh.PassphraseMissingError
	if errors.As(err, &missing) || strings.HasPrefix(value, "-----BEGIN ENCRYPTED PRIVATE KEY-----") {
		return nil, errors.New("Schlüssel mit Passphrase werden nicht unterstützt. Bitte ohne Passphrase speichern; der Vault verschlüsselt ihn.")
	}
	if err != nil {
		// The cause is left out: it could quote parts of the key.
		return nil, errors.New("Der Schlüssel ist nicht lesbar. Erwartet wird ein privater Schlüssel im OpenSSH- oder PEM-Format (RSA, ECDSA, Ed25519).")
	}
	return signer, nil
}
