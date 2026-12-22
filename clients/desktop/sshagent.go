package main

import (
	"errors"

	"github.com/teamvault/teamvault/clients/desktop/backend"
)

// SSHAgentState tells the frontend what the SSH agent offers.
type SSHAgentState struct {
	Available bool `json:"available"` // supported here and allowed by the policy
	Minutes   int  `json:"minutes"`
	// Released holds the IDs of the secrets whose keys are in use.
	Released []string `json:"released"`
}

func (a *App) SSHAgentState() SSHAgentState {
	minutes := a.ClientPolicy().SSHAgentMinutes
	return SSHAgentState{
		Available: backend.SSHAgentSupported && minutes > 0,
		Minutes:   minutes,
		Released:  a.ssh.Released(),
	}
}

// ReleaseSSHKeys offers the SSH keys of a secret to PuTTY and other programs.
func (a *App) ReleaseSSHKeys(id string) error {
	if a.ClientPolicy().SSHAgentMinutes <= 0 {
		return errors.New("Der SSH-Agent ist vom Administrator nicht freigegeben.")
	}
	sess, _, err := a.current()
	if err != nil {
		return err
	}
	det, err := a.GetSecret(id)
	if err != nil {
		return err
	}
	if err := a.ssh.Release(id, det.Title, det.Body); err != nil {
		return err
	}
	// A lock or a new policy may have come while the secret was loading.
	if now, _, err := a.current(); err != nil || now != sess || a.ClientPolicy().SSHAgentMinutes <= 0 {
		a.ssh.Remove(id)
		return backend.ErrLocked
	}
	return nil
}

// RevokeSSHKeys takes the SSH keys of a secret back.
func (a *App) RevokeSSHKeys(id string) { a.ssh.Remove(id) }
