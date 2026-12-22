//go:build windows

package backend

import (
	"errors"
	"strings"
	"testing"

	"github.com/Microsoft/go-winio"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/sys/windows"
)

func TestSSHAgentOnPageantPipe(t *testing.T) {
	name, err := pageantPipeName()
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := pageantPipeName(); again != name || !strings.HasPrefix(name, `\\.\pipe\pageant.`) {
		t.Fatalf("unstable or wrong pipe name %q / %q", name, again)
	}
	s := NewSSHAgent(func() {})
	s.confirm = yes
	defer s.Clear()
	if err := s.Release("sec_1", "Server", sshBody(pemKey(t, edKey(t), ""))); err != nil {
		t.Fatal(err)
	}
	if _, err := listenSSHAgent(); !errors.Is(err, errPipeInUse) {
		t.Fatalf("second agent: %v", err)
	}
	conn, err := winio.DialPipe(name, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// PuTTY refuses a pipe that its own user does not own.
	sd, err := windows.GetSecurityInfo(windows.Handle(conn.(interface{ Fd() uintptr }).Fd()), windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := sd.Owner()
	user, uerr := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || uerr != nil || !owner.Equals(user.User.Sid) {
		t.Fatalf("pipe owner = %v (%v, %v)", owner, err, uerr)
	}
	c := agent.NewClient(conn)
	keys, err := c.List()
	if err != nil || len(keys) != 1 {
		t.Fatalf("list = %v, %v", keys, err)
	}
	sig, err := c.Sign(keys[0], []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if err := keys[0].Verify([]byte("x"), sig); err != nil {
		t.Fatal(err)
	}
}
