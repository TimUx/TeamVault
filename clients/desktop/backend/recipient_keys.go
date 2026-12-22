package backend

import (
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

// checkRecipients refuses to encrypt for a key that differs from the one used
// before. The user can accept exactly these keys with AcceptChangedKeys.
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
	err = known.Check(s.keyScope(), keys)
	var changed *keydir.ChangedError
	if errors.As(err, &changed) {
		s.keysMu.Lock()
		s.pendingKeys = changed.Keys
		s.keysMu.Unlock()
	}
	return err
}

// AcceptChangedKeys remembers the keys named in the last refusal.
func (s *Session) AcceptChangedKeys() error {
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
