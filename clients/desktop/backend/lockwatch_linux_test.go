//go:build linux

package backend

import (
	"testing"

	"github.com/godbus/dbus/v5"
)

func TestIsLockSignal(t *testing.T) {
	const mine, other = dbus.ObjectPath("/org/freedesktop/login1/session/_31"), dbus.ObjectPath("/org/freedesktop/login1/session/_32")
	hint := func(v bool) []any {
		return []any{"org.freedesktop.login1.Session", map[string]dbus.Variant{"LockedHint": dbus.MakeVariant(v)}, []string{}}
	}
	for name, tc := range map[string]struct {
		sig  *dbus.Signal
		want bool
	}{
		"nil":              {nil, false},
		"sleep":            {&dbus.Signal{Name: "org.freedesktop.login1.Manager.PrepareForSleep", Body: []any{true}}, true},
		"wake":             {&dbus.Signal{Name: "org.freedesktop.login1.Manager.PrepareForSleep", Body: []any{false}}, false},
		"screensaver on":   {&dbus.Signal{Name: "org.gnome.ScreenSaver.ActiveChanged", Body: []any{true}}, true},
		"screensaver off":  {&dbus.Signal{Name: "org.freedesktop.ScreenSaver.ActiveChanged", Body: []any{false}}, false},
		"empty body":       {&dbus.Signal{Name: "org.gnome.ScreenSaver.ActiveChanged"}, false},
		"my lock":          {&dbus.Signal{Name: "org.freedesktop.login1.Session.Lock", Path: mine}, true},
		"other lock":       {&dbus.Signal{Name: "org.freedesktop.login1.Session.Lock", Path: other}, false},
		"my locked hint":   {&dbus.Signal{Name: "org.freedesktop.DBus.Properties.PropertiesChanged", Path: mine, Body: hint(true)}, true},
		"my unlocked hint": {&dbus.Signal{Name: "org.freedesktop.DBus.Properties.PropertiesChanged", Path: mine, Body: hint(false)}, false},
	} {
		if got := isLockSignal(tc.sig, mine); got != tc.want {
			t.Errorf("%s = %v, want %v", name, got, tc.want)
		}
	}
}
