package passkey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/teamvault/teamvault/internal/store"
)

const (
	rpID   = "vault.example.com"
	origin = "https://vault.example.com"

	flagUP, flagUV, flagBE, flagBS, flagAT = 0x01, 0x04, 0x08, 0x10, 0x40
)

var origins = []string{origin}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// authenticator is a software security key.
type authenticator struct {
	key    *ecdsa.PrivateKey
	id     []byte
	flags  byte
	count  uint32
	origin string
	rpID   string
}

func newAuthenticator(t *testing.T, flags byte) *authenticator {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	return &authenticator{key: key, id: id, flags: flags | flagUP, origin: origin, rpID: rpID}
}

func (a *authenticator) authData(flags byte) []byte {
	h := sha256.Sum256([]byte(a.rpID))
	a.count++
	return binary.BigEndian.AppendUint32(append(h[:], flags), a.count)
}

func (a *authenticator) clientData(typ string, challenge []byte) []byte {
	raw, _ := json.Marshal(map[string]any{"type": typ, "challenge": b64(challenge), "origin": a.origin})
	return raw
}

func (a *authenticator) create(t *testing.T, challenge []byte) []byte {
	t.Helper()
	pub, err := a.key.PublicKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	xy := pub.Bytes()[1:]
	cose, err := webauthncbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: xy[:32], -3: xy[32:]})
	if err != nil {
		t.Fatal(err)
	}
	data := append(a.authData(a.flags|flagAT), make([]byte, 16)...)
	data = binary.BigEndian.AppendUint16(data, uint16(len(a.id)))
	data = append(append(data, a.id...), cose...)
	att, err := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": data})
	if err != nil {
		t.Fatal(err)
	}
	return a.response(map[string]any{
		"clientDataJSON": b64(a.clientData("webauthn.create", challenge)), "attestationObject": b64(att),
	})
}

func (a *authenticator) get(t *testing.T, challenge []byte) []byte {
	t.Helper()
	data, client := a.authData(a.flags), a.clientData("webauthn.get", challenge)
	ch := sha256.Sum256(client)
	digest := sha256.Sum256(append(append([]byte{}, data...), ch[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return a.response(map[string]any{
		"clientDataJSON": b64(client), "authenticatorData": b64(data), "signature": b64(sig),
	})
}

func (a *authenticator) response(r map[string]any) []byte {
	raw, _ := json.Marshal(map[string]any{"id": b64(a.id), "rawId": b64(a.id), "type": "public-key", "response": r})
	return raw
}

func newUser() *User {
	return &User{Record: store.UserRecord{ID: "usr_anna", TenantID: "ten", Username: "anna"}}
}

// register runs the ceremony and returns the user as loaded from the store.
func register(t *testing.T, m *Manager, a *authenticator) *User {
	t.Helper()
	u := newUser()
	opts, key, err := m.BeginRegistration(rpID, origins, u)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := m.FinishRegistration(rpID, origins, u, key, a.create(t, opts.Response.Challenge))
	if err != nil {
		t.Fatal(detail(err))
	}
	u.Credentials = ToWebAuthnCreds([]store.WebAuthnCredential{
		FromWebAuthnCred("ten", u.Record.ID, "wak_1", "Key", cred),
	})
	return u
}

func detail(err error) string {
	if e, ok := err.(*protocol.Error); ok {
		return e.Details + ": " + e.DevInfo
	}
	return err.Error()
}

func TestRegisterAndLogin(t *testing.T) {
	for name, flags := range map[string]byte{
		"synchronised passkey": flagUV | flagBE | flagBS,
		// Regression: these could be registered but never used to sign in.
		"security key":             flagUV,
		"security key without PIN": 0,
	} {
		t.Run(name, func(t *testing.T) {
			m, a := NewManager(), newAuthenticator(t, flags)
			u := register(t, m, a)
			opts, key, err := m.BeginLogin(rpID, origins, u)
			if err != nil {
				t.Fatal(err)
			}
			body := a.get(t, opts.Response.Challenge)
			cred, err := m.FinishLogin(rpID, origins, u, key, body)
			if err != nil {
				t.Fatal(detail(err))
			}
			if cred.Authenticator.SignCount != 2 {
				t.Errorf("sign count = %d", cred.Authenticator.SignCount)
			}
			if _, err := m.FinishLogin(rpID, origins, u, key, body); err == nil {
				t.Error("the same response was accepted twice")
			}
		})
	}
}

func TestLoginRejects(t *testing.T) {
	m := NewManager()
	a := newAuthenticator(t, flagUV)
	u := register(t, m, a)
	for name, forge := range map[string]func(challenge []byte) []byte{
		"other site": func(c []byte) []byte {
			b := *a
			b.origin = "https://evil.example"
			return b.get(t, c)
		},
		"other relying party": func(c []byte) []byte {
			b := *a
			b.rpID = "evil.example"
			return b.get(t, c)
		},
		"other key": func(c []byte) []byte {
			b := newAuthenticator(t, flagUV)
			b.id = a.id
			return b.get(t, c)
		},
		"unknown credential": func(c []byte) []byte { return newAuthenticator(t, flagUV).get(t, c) },
		"other challenge":    func([]byte) []byte { return a.get(t, make([]byte, 32)) },
		"no JSON":            func([]byte) []byte { return []byte("x") },
	} {
		opts, key, err := m.BeginLogin(rpID, origins, u)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.FinishLogin(rpID, origins, u, key, forge(opts.Response.Challenge)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestChallengesExpire(t *testing.T) {
	m, a := NewManager(), newAuthenticator(t, flagUV)
	u := register(t, m, a)
	opts, key, err := m.BeginLogin(rpID, origins, u)
	if err != nil {
		t.Fatal(err)
	}
	c := m.challenges.data[key]
	c.expires = time.Now().Add(-time.Second)
	m.challenges.data[key] = c
	if _, err := m.FinishLogin(rpID, origins, u, key, a.get(t, opts.Response.Challenge)); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("err = %v", err)
	}
	m.challenges.data["old"] = c
	if _, _, err := m.BeginLogin(rpID, origins, u); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.challenges.data["old"]; ok {
		t.Error("expired challenge was kept")
	}
}

func TestIncompleteInput(t *testing.T) {
	m := NewManager()
	if _, _, err := m.BeginLogin(rpID, origins, newUser()); err == nil {
		t.Error("login without passkeys")
	}
	if _, _, err := m.BeginRegistration("", origins, newUser()); err == nil {
		t.Error("registration without relying party")
	}
	if _, _, err := m.BeginRegistration(rpID, nil, newUser()); err == nil {
		t.Error("registration without origin")
	}
	if _, err := m.FinishRegistration(rpID, origins, newUser(), "missing", nil); err == nil {
		t.Error("registration without a challenge")
	}
}
