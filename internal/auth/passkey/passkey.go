// Package passkey implements WebAuthn/Passkeys for LOGIN ONLY (OQ-04 / OQ-20).
//
// Security: Passkeys never unlock the vault. Master-password material is never
// stored behind a passkey (Zero-Knowledge Prinzip 1).
package passkey

import (
	"bytes"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/teamvault/teamvault/internal/store"
)

var (
	// ErrNotVerified: the device asked for neither PIN nor biometrics.
	ErrNotVerified = errors.New("passkey was used without PIN or biometrics")
	// ErrCloned: the signature counter did not increase, so a copy may exist.
	ErrCloned = errors.New("passkey counter did not increase, it may have been copied")
)

type User struct {
	Record      store.UserRecord
	Credentials []webauthn.Credential
}

func (u *User) WebAuthnID() []byte   { return []byte(u.Record.ID) }
func (u *User) WebAuthnName() string { return u.Record.Username }
func (u *User) WebAuthnDisplayName() string {
	if u.Record.DisplayName != "" {
		return u.Record.DisplayName
	}
	return u.Record.Username
}
func (u *User) WebAuthnCredentials() []webauthn.Credential { return u.Credentials }

func ToWebAuthnCreds(list []store.WebAuthnCredential) []webauthn.Credential {
	out := make([]webauthn.Credential, 0, len(list))
	for _, c := range list {
		var transports []protocol.AuthenticatorTransport
		_ = json.Unmarshal([]byte(c.Transport), &transports)
		out = append(out, webauthn.Credential{
			ID:              c.CredentialID,
			PublicKey:       c.PublicKey,
			AttestationType: c.Attestation,
			Transport:       transports,
			Flags: webauthn.CredentialFlags{
				UserPresent: true, UserVerified: true, BackupEligible: true, BackupState: true,
			},
			Authenticator: webauthn.Authenticator{
				AAGUID:    c.AAGUID,
				SignCount: c.SignCount,
			},
		})
	}
	return out
}

func FromWebAuthnCred(tenant store.TenantID, user store.UserID, id, name string, cred *webauthn.Credential) store.WebAuthnCredential {
	tr, _ := json.Marshal(cred.Transport)
	return store.WebAuthnCredential{
		ID: id, TenantID: tenant, UserID: user,
		CredentialID: cred.ID, PublicKey: cred.PublicKey,
		Attestation: cred.AttestationType, Transport: string(tr),
		SignCount: cred.Authenticator.SignCount, Name: name,
		AAGUID: cred.Authenticator.AAGUID, CreatedAt: time.Now().UTC(),
	}
}

type challengeStore struct {
	mu   sync.Mutex
	data map[string]challenge
}

type challenge struct {
	session webauthn.SessionData
	expires time.Time
}

func newChallengeStore() *challengeStore {
	return &challengeStore{data: map[string]challenge{}}
}

func (s *challengeStore) put(key string, sess webauthn.SessionData) {
	s.mu.Lock()
	now := time.Now()
	for k, v := range s.data {
		if !now.Before(v.expires) {
			delete(s.data, k)
		}
	}
	s.data[key] = challenge{session: sess, expires: now.Add(5 * time.Minute)}
	s.mu.Unlock()
}

func (s *challengeStore) take(key string) (webauthn.SessionData, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.data[key]
	if ok && !time.Now().Before(v.expires) {
		delete(s.data, key)
		return webauthn.SessionData{}, false
	}
	if ok {
		delete(s.data, key)
	}
	return v.session, ok
}

// Manager wraps go-webauthn with in-memory ceremony sessions.
type Manager struct {
	challenges *challengeStore
}

func NewManager() *Manager {
	return &Manager{challenges: newChallengeStore()}
}

func (m *Manager) webauthn(rpID string, origins []string) (*webauthn.WebAuthn, error) {
	if rpID == "" {
		return nil, fmt.Errorf("rp_id required")
	}
	if len(origins) == 0 {
		return nil, fmt.Errorf("origins required")
	}
	return webauthn.New(&webauthn.Config{
		RPDisplayName: "TeamVault",
		RPID:          rpID,
		RPOrigins:     origins,
		// A passkey replaces the password, so holding it must not be enough.
		AuthenticatorSelection: protocol.AuthenticatorSelection{UserVerification: protocol.VerificationRequired},
	})
}

func (m *Manager) BeginRegistration(rpID string, origins []string, user *User) (*protocol.CredentialCreation, string, error) {
	wa, err := m.webauthn(rpID, origins)
	if err != nil {
		return nil, "", err
	}
	creation, sess, err := wa.BeginRegistration(user)
	if err != nil {
		return nil, "", err
	}
	key := "reg:" + string(user.Record.ID) + ":" + string(sess.Challenge)
	m.challenges.put(key, *sess)
	return creation, key, nil
}

func (m *Manager) FinishRegistration(rpID string, origins []string, user *User, challengeKey string, body []byte) (*webauthn.Credential, error) {
	wa, err := m.webauthn(rpID, origins)
	if err != nil {
		return nil, err
	}
	sess, ok := m.challenges.take(challengeKey)
	if !ok {
		return nil, fmt.Errorf("registration session expired")
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(body)
	if err != nil {
		return nil, err
	}
	return wa.CreateCredential(user, sess, parsed)
}

// BeginLogin starts a login. The answer is public, so it must not tell whether
// the account exists or how many passkeys it has: every list is filled up with
// placeholders to the same length, without transports and in no telling order.
// seed is secret and belongs to the login name; it keeps the answer the same
// when asked again. user is nil or has no credentials if nobody can log in.
func (m *Manager) BeginLogin(rpID string, origins []string, user *User, seed []byte) (*protocol.CredentialAssertion, string, error) {
	wa, err := m.webauthn(rpID, origins)
	if err != nil {
		return nil, "", err
	}
	var allowed []protocol.CredentialDescriptor
	if user != nil {
		for _, c := range user.Credentials {
			allowed = append(allowed, protocol.CredentialDescriptor{Type: protocol.PublicKeyCredentialType, CredentialID: c.ID})
		}
	}
	if len(allowed) == 0 {
		user = &User{
			Record:      store.UserRecord{ID: "decoy", Username: "decoy"},
			Credentials: []webauthn.Credential{{ID: placeholderID(seed, 0)}},
		}
	}
	// The session keeps the real credentials only; go-webauthn checks them.
	assertion, sess, err := wa.BeginLogin(user, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, "", err
	}
	for i := 0; len(allowed) == 0 || len(allowed)%loginListStep != 0; i++ {
		allowed = append(allowed, protocol.CredentialDescriptor{Type: protocol.PublicKeyCredentialType, CredentialID: placeholderID(seed, i)})
	}
	slices.SortFunc(allowed, func(a, b protocol.CredentialDescriptor) int {
		x, y := seeded(seed, "order", a.CredentialID), seeded(seed, "order", b.CredentialID)
		return bytes.Compare(x[:], y[:])
	})
	assertion.Response.AllowedCredentials = allowed
	key := "login:" + string(sess.Challenge) // public: must not name the account
	m.challenges.put(key, *sess)
	return assertion, key, nil
}

// loginListStep is the length login lists are filled up to (or a multiple).
const loginListStep = 8

// placeholderID looks like a credential ID, in one of the lengths that common
// authenticators use.
func placeholderID(seed []byte, i int) []byte {
	lengths := []int{16, 20, 32, 32, 48, 64}
	n := []byte{byte(i)}
	id, size := seeded(seed, "id", n), seeded(seed, "length", n)
	return id[:lengths[int(size[0])%len(lengths)]]
}

func seeded(seed []byte, label string, data []byte) [sha512.Size]byte {
	return sha512.Sum512(slices.Concat(seed, []byte(label+"/"), data))
}

// CredentialID returns the credential an unverified login response names.
func CredentialID(body []byte) []byte {
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		return nil
	}
	return parsed.RawID
}

func (m *Manager) FinishLogin(rpID string, origins []string, user *User, challengeKey string, body []byte) (*webauthn.Credential, error) {
	wa, err := m.webauthn(rpID, origins)
	if err != nil {
		return nil, err
	}
	sess, ok := m.challenges.take(challengeKey)
	if !ok {
		return nil, fmt.Errorf("login session expired")
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		return nil, err
	}
	// The store does not keep the "backup eligible" flag of the registration.
	// Take it from the response, otherwise go-webauthn rejects every credential
	// that cannot be synchronised (security keys, most Windows Hello devices).
	for i := range user.Credentials {
		if bytes.Equal(user.Credentials[i].ID, parsed.RawID) {
			user.Credentials[i].Flags.BackupEligible = parsed.Response.AuthenticatorData.Flags.HasBackupEligible()
		}
	}
	// A login without a tenant may have offered the passkeys of several accounts.
	// Only those of this one count, and only if they were offered.
	offered := sess.AllowedCredentialIDs
	sess.UserID, sess.AllowedCredentialIDs = user.WebAuthnID(), nil
	for _, c := range user.Credentials {
		if slices.ContainsFunc(offered, func(id []byte) bool { return bytes.Equal(id, c.ID) }) {
			sess.AllowedCredentialIDs = append(sess.AllowedCredentialIDs, c.ID)
		}
	}
	if len(sess.AllowedCredentialIDs) == 0 {
		return nil, fmt.Errorf("passkey was not offered")
	}
	cred, err := wa.ValidateLogin(user, sess, parsed)
	if err != nil {
		if !parsed.Response.AuthenticatorData.Flags.HasUserVerified() {
			return nil, ErrNotVerified
		}
		return nil, err
	}
	if cred.Authenticator.CloneWarning {
		return nil, ErrCloned
	}
	return cred, nil
}
