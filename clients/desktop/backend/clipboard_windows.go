//go:build windows

package backend

import (
	"errors"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	cfUnicodeText = 13
	gmemMoveable  = 0x0002
)

var (
	kernel32               = windows.NewLazySystemDLL("kernel32.dll")
	procGlobalAlloc        = kernel32.NewProc("GlobalAlloc")
	procGlobalFree         = kernel32.NewProc("GlobalFree")
	procGlobalLock         = kernel32.NewProc("GlobalLock")
	procGlobalUnlock       = kernel32.NewProc("GlobalUnlock")
	procRtlMoveMemory      = kernel32.NewProc("RtlMoveMemory")
	procOpenClipboard      = user32.NewProc("OpenClipboard")
	procCloseClipboard     = user32.NewProc("CloseClipboard")
	procEmptyClipboard     = user32.NewProc("EmptyClipboard")
	procSetClipboardData   = user32.NewProc("SetClipboardData")
	procRegisterClipFormat = user32.NewProc("RegisterClipboardFormatW")
)

// SetClipboardSecret copies text and keeps it out of the Windows clipboard
// history (Win+V), the cloud clipboard and clipboard monitors. Clearing the
// clipboard later would not remove the text from those.
func SetClipboardSecret(text string) error {
	value, err := windows.UTF16FromString(text)
	if err != nil {
		return err
	}
	// The clipboard is owned by the thread that opened it.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	opened := false
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if r, _, _ := procOpenClipboard.Call(0); r != 0 {
			opened = true
			break
		}
	}
	if !opened {
		return errors.New("Zwischenablage ist durch ein anderes Programm belegt")
	}
	defer procCloseClipboard.Call()
	if r, _, err := procEmptyClipboard.Call(); r == 0 {
		return err
	}
	no := []uint16{0, 0} // DWORD 0
	for _, name := range []string{"ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"} {
		format, _, _ := procRegisterClipFormat.Call(uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(name))))
		if format == 0 {
			continue
		}
		if err := putClipboardData(format, no); err != nil {
			return err
		}
	}
	return putClipboardData(cfUnicodeText, value)
}

func putClipboardData(format uintptr, data []uint16) error {
	size := uintptr(len(data)) * unsafe.Sizeof(data[0])
	h, _, err := procGlobalAlloc.Call(gmemMoveable, size)
	if h == 0 {
		return err
	}
	p, _, err := procGlobalLock.Call(h)
	if p == 0 {
		procGlobalFree.Call(h)
		return err
	}
	procRtlMoveMemory.Call(p, uintptr(unsafe.Pointer(&data[0])), size)
	procGlobalUnlock.Call(h)
	// On success the system owns the memory.
	if r, _, err := procSetClipboardData.Call(format, h); r == 0 {
		procGlobalFree.Call(h)
		return err
	}
	return nil
}
