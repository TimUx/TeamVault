//go:build windows

package backend

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// SSHAgentSupported: PuTTY looks for its agent at a well-known named pipe.
const SSHAgentSupported = true

const cryptProtectMemoryCrossProcess = 1

var procCryptProtectMemory = windows.NewLazySystemDLL("crypt32.dll").NewProc("CryptProtectMemory")

// listenSSHAgent opens the pipe of Pageant. PuTTY only talks to a pipe owned
// by its own user; the access list admits nobody else and no network access.
func listenSSHAgent() (net.Listener, error) {
	name, err := pageantPipeName()
	if err != nil {
		return nil, fmt.Errorf("SSH-Agent kann nicht gestartet werden: %w", err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("SSH-Agent kann nicht gestartet werden: %w", err)
	}
	// Pageant or a similar program would answer here.
	probe := 200 * time.Millisecond
	if conn, err := winio.DialPipe(name, &probe); err == nil {
		_ = conn.Close()
		return nil, errPipeInUse
	}
	sid := user.User.Sid.String()
	ln, err := winio.ListenPipe(name, &winio.PipeConfig{
		SecurityDescriptor: "O:" + sid + "D:P(D;;GA;;;NU)(A;;GA;;;" + sid + ")",
	})
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_PIPE_BUSY) || errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return nil, errPipeInUse
	}
	if err != nil {
		return nil, fmt.Errorf("SSH-Agent kann nicht gestartet werden: %w", err)
	}
	return ln, nil
}

// pageantPipeName builds the name like PuTTY's agent_named_pipe_name.
func pageantPipeName() (string, error) {
	user, err := puttyUserName()
	if err != nil {
		return "", err
	}
	// "Pageant" with its final NUL, padded to one CryptProtectMemory block.
	block := make([]byte, 16)
	copy(block, "Pageant")
	// Like PuTTY, go on with the plain block if the call fails.
	procCryptProtectMemory.Call(uintptr(unsafe.Pointer(&block[0])), uintptr(len(block)), cryptProtectMemoryCrossProcess)
	hash := sha256.New()
	_ = binary.Write(hash, binary.BigEndian, uint32(len(block)))
	hash.Write(block)
	return `\\.\pipe\pageant.` + user + "." + hex.EncodeToString(hash.Sum(nil)), nil
}

// puttyUserName returns the principal without domain, else the local name.
func puttyUserName() (string, error) {
	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	if err := windows.GetUserNameEx(windows.NameUserPrincipal, &buf[0], &size); err == nil {
		name, _, _ := strings.Cut(windows.UTF16ToString(buf), "@")
		return name, nil
	}
	size = uint32(len(buf))
	r, _, err := procGetUserName.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if r == 0 {
		return "", err
	}
	return windows.UTF16ToString(buf), nil
}

var procGetUserName = windows.NewLazySystemDLL("advapi32.dll").NewProc("GetUserNameW")

// confirmSSHUse asks before every signature. A native dialog also works while
// the vault is locked or its window is in the tray. "No" is preselected, so
// that typing in a terminal does not agree by accident.
func confirmSSHUse(conn net.Conn, title string) bool {
	text := fmt.Sprintf("%s möchte sich mit dem SSH-Schlüssel aus „%s“ anmelden.\n\nErlauben?", clientProgram(conn), title)
	message, err := windows.UTF16PtrFromString(strings.ReplaceAll(text, "\x00", ""))
	if err != nil {
		return false
	}
	caption := windows.StringToUTF16Ptr("TeamVault – SSH-Agent")
	const flags = windows.MB_YESNO | windows.MB_ICONQUESTION | windows.MB_DEFBUTTON2 | windows.MB_SETFOREGROUND | windows.MB_TOPMOST
	answer, err := windows.MessageBox(0, message, caption, flags)
	const idYes = 6
	return err == nil && answer == idYes
}

// clientProgram names the program at the other end of the pipe.
func clientProgram(conn net.Conn) string {
	const unknown = "Ein unbekanntes Programm"
	pipe, ok := conn.(interface{ Fd() uintptr })
	if !ok {
		return unknown
	}
	var pid uint32
	if err := windows.GetNamedPipeClientProcessId(windows.Handle(pipe.Fd()), &pid); err != nil {
		return unknown
	}
	proc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return unknown
	}
	defer windows.CloseHandle(proc)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(proc, 0, &buf[0], &size); err != nil {
		return unknown
	}
	return filepath.Base(windows.UTF16ToString(buf[:size]))
}
