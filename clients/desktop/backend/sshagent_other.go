//go:build !windows

package backend

import (
	"errors"
	"net"
)

// SSHAgentSupported: only Windows has the PuTTY agent interface.
const SSHAgentSupported = false

func listenSSHAgent() (net.Listener, error) {
	return nil, errors.New("Der SSH-Agent ist nur unter Windows verfügbar.")
}

func confirmSSHUse(net.Conn, string) bool { return false }
