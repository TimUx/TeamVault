//go:build windows

package backend

import (
	"context"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	wmClose           = 0x0010
	wmDestroy         = 0x0002
	wmPowerBroadcast  = 0x0218
	wmWTSSession      = 0x02B1
	pbtSuspend        = 0x0004
	wtsConsoleLeave   = 0x2
	wtsRemoteLeave    = 0x4
	wtsLogoff         = 0x6
	wtsLock           = 0x7
	notifyThisSession = 0
)

var (
	wtsapi32             = windows.NewLazySystemDLL("wtsapi32.dll")
	procRegisterClassEx  = user32.NewProc("RegisterClassExW")
	procCreateWindowEx   = user32.NewProc("CreateWindowExW")
	procDefWindowProc    = user32.NewProc("DefWindowProcW")
	procDestroyWindow    = user32.NewProc("DestroyWindow")
	procGetMessage       = user32.NewProc("GetMessageW")
	procDispatchMessage  = user32.NewProc("DispatchMessageW")
	procPostMessage      = user32.NewProc("PostMessageW")
	procPostQuitMessage  = user32.NewProc("PostQuitMessage")
	procRegisterSuspend  = user32.NewProc("RegisterSuspendResumeNotification")
	procWTSRegister      = wtsapi32.NewProc("WTSRegisterSessionNotification")
	procWTSUnregister    = wtsapi32.NewProc("WTSUnRegisterSessionNotification")
	procGetModuleHandleW = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetModuleHandleW")
)

type wndClassEx struct {
	size, style                        uint32
	wndProc                            uintptr
	clsExtra, wndExtra                 int32
	instance, icon, cursor, background uintptr
	menuName, className                *uint16
	iconSm                             uintptr
}

type winMsg struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	x, y    int32
	private uint32
}

// WatchSessionLock calls onLock when Windows is locked, the user session is
// left or the computer goes to standby. It must be started at most once.
func WatchSessionLock(ctx context.Context, onLock func()) {
	go func() {
		// Window and message loop belong to one OS thread.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		// A hidden top-level window: message-only windows get no power events.
		proc := syscall.NewCallback(func(hwnd, msg, wParam, lParam uintptr) uintptr {
			switch uint32(msg) {
			case wmWTSSession:
				switch wParam {
				case wtsLock, wtsLogoff, wtsConsoleLeave, wtsRemoteLeave:
					go onLock()
				}
				return 0
			case wmPowerBroadcast:
				if wParam == pbtSuspend {
					go onLock()
				}
				return 1
			case wmClose:
				procWTSUnregister.Call(hwnd)
				procDestroyWindow.Call(hwnd)
				return 0
			case wmDestroy:
				procPostQuitMessage.Call(0)
				return 0
			}
			r, _, _ := procDefWindowProc.Call(hwnd, msg, wParam, lParam)
			return r
		})
		instance, _, _ := procGetModuleHandleW.Call(0)
		className := windows.StringToUTF16Ptr("TeamVaultLockWatch")
		class := wndClassEx{wndProc: proc, instance: instance, className: className}
		class.size = uint32(unsafe.Sizeof(class))
		if atom, _, _ := procRegisterClassEx.Call(uintptr(unsafe.Pointer(&class))); atom == 0 {
			return
		}
		hwnd, _, _ := procCreateWindowEx.Call(0, uintptr(unsafe.Pointer(className)), 0, 0, 0, 0, 0, 0, 0, 0, instance, 0)
		if hwnd == 0 {
			return
		}
		procWTSRegister.Call(hwnd, notifyThisSession)
		if procRegisterSuspend.Find() == nil { // needed for modern standby
			procRegisterSuspend.Call(hwnd, 0)
		}
		stop := context.AfterFunc(ctx, func() { procPostMessage.Call(hwnd, wmClose, 0, 0) })
		defer stop()

		var m winMsg
		for {
			r, _, _ := procGetMessage.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
			if int32(r) <= 0 {
				return
			}
			procDispatchMessage.Call(uintptr(unsafe.Pointer(&m)))
		}
	}()
}
