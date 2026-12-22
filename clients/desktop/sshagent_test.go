package main

import (
	"testing"

	"github.com/teamvault/teamvault/clients/desktop/backend"
)

func TestReleaseSSHKeysNeedsPolicyAndOpenVault(t *testing.T) {
	a := NewApp()
	if a.SSHAgentState().Available {
		t.Fatal("SSH agent must be off by default")
	}
	if err := a.ReleaseSSHKeys("sec_1"); err == nil || backend.ErrorCode(err) == "locked" {
		t.Fatalf("release without policy: %v", err)
	}
	a.policy.SSHAgentMinutes = 60
	if err := a.ReleaseSSHKeys("sec_1"); backend.ErrorCode(err) != "locked" {
		t.Fatalf("release on locked vault: %v", err)
	}
}
