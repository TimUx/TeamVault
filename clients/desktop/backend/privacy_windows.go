//go:build windows

package backend

import (
	"errors"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	windowDisplayAffinityNone               = 0
	windowDisplayAffinityMonitor            = 1
	windowDisplayAffinityExcludeFromCapture = 0x11
)

var (
	user32                       = syscall.NewLazyDLL("user32.dll")
	procEnumWindows              = user32.NewProc("EnumWindows")
	procGetWindowTextW           = user32.NewProc("GetWindowTextW")
	procGetWindowThreadProcessID = user32.NewProc("GetWindowThreadProcessId")
	procSetWindowDisplayAffinity = user32.NewProc("SetWindowDisplayAffinity")
)

func ApplyWindowCaptureProtection(enabled bool) error {
	hwnd, err := findMainWindow(3 * time.Second)
	if err != nil {
		return err
	}
	if !enabled {
		return setWindowDisplayAffinity(hwnd, windowDisplayAffinityNone)
	}
	if err := setWindowDisplayAffinity(hwnd, windowDisplayAffinityExcludeFromCapture); err == nil {
		return nil
	}
	return setWindowDisplayAffinity(hwnd, windowDisplayAffinityMonitor)
}

func findMainWindow(timeout time.Duration) (uintptr, error) {
	deadline := time.Now().Add(timeout)
	for {
		if hwnd := enumProcessWindow(); hwnd != 0 {
			return hwnd, nil
		}
		if time.Now().After(deadline) {
			return 0, errors.New("TeamVault-Fenster für Bildschirmaufnahme-Schutz nicht gefunden")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

var (
	enumMu    sync.Mutex
	enumFound uintptr
	// Windows callbacks are never freed and limited in number, so one is
	// shared by all searches.
	enumCallback = syscall.NewCallback(func(hwnd uintptr, _ uintptr) uintptr {
		var winPID uint32
		procGetWindowThreadProcessID.Call(hwnd, uintptr(unsafe.Pointer(&winPID)))
		if winPID != uint32(os.Getpid()) {
			return 1
		}
		title := windowText(hwnd)
		if title == "" || !strings.HasPrefix(strings.ToLower(title), "teamvault") {
			return 1
		}
		enumFound = hwnd
		return 0
	})
)

func enumProcessWindow() uintptr {
	enumMu.Lock()
	defer enumMu.Unlock()
	enumFound = 0
	procEnumWindows.Call(enumCallback, 0)
	return enumFound
}

func windowText(hwnd uintptr) string {
	buf := make([]uint16, 256)
	n, _, _ := procGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 {
		return ""
	}
	return syscall.UTF16ToString(buf[:n])
}

func setWindowDisplayAffinity(hwnd uintptr, affinity uintptr) error {
	r1, _, err := procSetWindowDisplayAffinity.Call(hwnd, affinity)
	if r1 != 0 {
		return nil
	}
	if err != syscall.Errno(0) {
		return err
	}
	return errors.New("SetWindowDisplayAffinity fehlgeschlagen")
}
