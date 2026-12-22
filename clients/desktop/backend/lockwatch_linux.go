//go:build linux

package backend

import (
	"context"
	"os"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
)

var screenSaverInterfaces = []string{
	"org.freedesktop.ScreenSaver", "org.gnome.ScreenSaver", "org.cinnamon.ScreenSaver",
	"org.mate.ScreenSaver", "org.xfce.ScreenSaver",
}

// WatchSessionLock calls onLock when the desktop session is locked or the
// computer goes to standby. It returns when ctx ends.
func WatchSessionLock(ctx context.Context, onLock func()) {
	go watchBus(ctx, func() (*dbus.Conn, error) { return dbus.ConnectSessionBus(dbus.WithContext(ctx)) }, subscribeScreenSavers, onLock)
	go watchBus(ctx, func() (*dbus.Conn, error) { return dbus.ConnectSystemBus(dbus.WithContext(ctx)) }, subscribeLogind, onLock)
}

func watchBus(ctx context.Context, connect func() (*dbus.Conn, error), subscribe func(*dbus.Conn) dbus.ObjectPath, onLock func()) {
	for ctx.Err() == nil {
		if conn, err := connect(); err == nil {
			signals := make(chan *dbus.Signal, 16)
			conn.Signal(signals)
			session := subscribe(conn)
			for sig := range signals { // closed when the bus connection ends
				if isLockSignal(sig, session) {
					onLock()
				}
			}
			conn.Close()
		}
		select {
		case <-ctx.Done():
		case <-time.After(30 * time.Second):
		}
	}
}

func subscribeScreenSavers(conn *dbus.Conn) dbus.ObjectPath {
	for _, iface := range screenSaverInterfaces {
		_ = conn.AddMatchSignal(dbus.WithMatchInterface(iface), dbus.WithMatchMember("ActiveChanged"))
	}
	return ""
}

func subscribeLogind(conn *dbus.Conn) dbus.ObjectPath {
	_ = conn.AddMatchSignal(dbus.WithMatchInterface("org.freedesktop.login1.Manager"), dbus.WithMatchMember("PrepareForSleep"))
	manager := conn.Object("org.freedesktop.login1", "/org/freedesktop/login1")
	var session dbus.ObjectPath
	if err := manager.Call("org.freedesktop.login1.Manager.GetSessionByPID", 0, uint32(os.Getpid())).Store(&session); err != nil {
		// Apps started by the systemd user manager have no session of their own.
		if id := os.Getenv("XDG_SESSION_ID"); id != "" {
			_ = manager.Call("org.freedesktop.login1.Manager.GetSession", 0, id).Store(&session)
		}
	}
	if session == "" {
		return ""
	}
	_ = conn.AddMatchSignal(dbus.WithMatchObjectPath(session), dbus.WithMatchInterface("org.freedesktop.login1.Session"), dbus.WithMatchMember("Lock"))
	_ = conn.AddMatchSignal(dbus.WithMatchObjectPath(session), dbus.WithMatchInterface("org.freedesktop.DBus.Properties"), dbus.WithMatchMember("PropertiesChanged"))
	return session
}

func isLockSignal(sig *dbus.Signal, session dbus.ObjectPath) bool {
	if sig == nil {
		return false
	}
	flag := func() bool {
		if len(sig.Body) == 0 {
			return false
		}
		on, _ := sig.Body[0].(bool)
		return on
	}
	switch {
	case sig.Name == "org.freedesktop.login1.Manager.PrepareForSleep", strings.HasSuffix(sig.Name, ".ScreenSaver.ActiveChanged"):
		return flag()
	case session == "" || sig.Path != session:
		return false
	case sig.Name == "org.freedesktop.login1.Session.Lock":
		return true
	case sig.Name == "org.freedesktop.DBus.Properties.PropertiesChanged" && len(sig.Body) > 1:
		changed, _ := sig.Body[1].(map[string]dbus.Variant)
		locked, _ := changed["LockedHint"].Value().(bool)
		return locked
	}
	return false
}
