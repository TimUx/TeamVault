package backend

import (
	"encoding/json"
	"errors"
	"path/filepath"

	"github.com/teamvault/teamvault/internal/keydir"
)

func knownKeys() (*keydir.Dir, error) {
	dir, err := configDir()
	if err != nil {
		return nil, err
	}
	return keydir.Open(filepath.Join(dir, "known-keys.json")), nil
}

func (s *Session) keyScope() string { return s.Client.BaseURL() + "|" + str(s.Me["tenant_id"]) }

// directory loads the tenant's signed vault keys.
func (s *Session) directory() (keydir.Directory, error) {
	raw, err := s.Client.GetRaw("/api/vault/directory")
	if err != nil {
		return keydir.Directory{}, err
	}
	var in struct {
		PublicKey  string            `json:"public_key_b64"`
		Signatures map[string]string `json:"signatures"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return keydir.Directory{}, errNotTeamVault
	}
	return keydir.Directory{TenantID: str(s.Me["tenant_id"]), PublicKeyB64: in.PublicKey, Signatures: in.Signatures}, nil
}

// checkRecipients refuses to encrypt for a key that neither the user nor the
// key directory has confirmed. AcceptKeys confirms exactly the refused keys.
func (s *Session) checkRecipients(recipients ...PublicKeyInfo) error {
	known, err := knownKeys()
	if err != nil {
		return err
	}
	keys := make([]keydir.Key, 0, len(recipients))
	for _, r := range recipients {
		if r.UserID != str(s.Me["user_id"]) {
			keys = append(keys, keydir.Key{UserID: r.UserID, Username: r.Username, PublicKeyB64: r.PublicKeyB64})
		}
	}
	if len(keys) == 0 {
		return nil
	}
	signed, err := s.directory()
	if err != nil {
		return err
	}
	err = known.Check(s.keyScope(), signed, keys)
	var open *keydir.UnconfirmedError
	if errors.As(err, &open) {
		s.keysMu.Lock()
		s.pendingKeys = open.Keys
		s.keysMu.Unlock()
	}
	return err
}

// AcceptKeys remembers the keys named in the last refusal.
func (s *Session) AcceptKeys() error {
	known, err := knownKeys()
	if err != nil {
		return err
	}
	s.keysMu.Lock()
	defer s.keysMu.Unlock()
	if err := known.Accept(s.keyScope(), s.pendingKeys); err != nil {
		return err
	}
	s.pendingKeys = nil
	return nil
}
