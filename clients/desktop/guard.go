package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"sync"
	"time"

	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"

	"github.com/teamvault/teamvault/clients/desktop/backend"
)

// Reasons sent to the frontend with the "vault:locked" event.
const (
	lockManual   = "manual"
	lockIdle     = "idle"
	lockMinimize = "minimize"
	lockSystem   = "system"
	lockOutdated = "outdated"
)

const (
	watchInterval  = time.Second
	policyInterval = 10 * time.Minute
	purgeInterval  = time.Hour
	// A gap this long between two ticks means that the computer was asleep.
	standbyGap = 30 * time.Second
)

// wallClock drops the monotonic reading, which stands still during standby.
func wallClock() time.Time { return time.Now().Round(0) }

// Activity records user input; the frontend calls it (throttled).
func (a *App) Activity() {
	a.mu.Lock()
	a.activity = wallClock()
	a.mu.Unlock()
}

// lockVault locks an open vault and tells the frontend to clear its content.
func (a *App) lockVault(reason string) {
	open := a.dropSession()
	switch {
	case reason != lockIdle && reason != lockMinimize:
		a.ssh.Clear()
	case open:
		a.ssh.KeepFor(a.ClientPolicy().SSHAgentGrace(), wallClock())
	}
	if !open {
		return
	}
	if ctx := a.appContext(); ctx != nil {
		wailsruntime.EventsEmit(ctx, "vault:locked", reason)
	}
}

// lockReason decides whether an open vault must be locked now.
func lockReason(p backend.ClientPolicy, now, lastTick, lastInput time.Time, minimized bool) string {
	switch {
	case p.LockOnScreenLock && now.Sub(lastTick) > standbyGap:
		return lockSystem
	case now.Sub(lastInput) >= time.Duration(p.IdleSeconds)*time.Second:
		return lockIdle
	case p.LockOnMinimize && minimized:
		return lockMinimize
	}
	return ""
}

// startWatch enforces the company policy while the app runs. The timers live
// here because a web view throttles its own timers in the background.
func (a *App) startWatch(parent context.Context) {
	ctx, cancel := context.WithCancel(parent)
	a.stopWatch = cancel
	backend.WatchSessionLock(ctx, func() {
		a.ssh.Clear() // whatever the policy says about the vault itself
		if a.ClientPolicy().LockOnScreenLock {
			a.lockVault(lockSystem)
		}
	})
	go func() {
		ticker := time.NewTicker(watchInterval)
		defer ticker.Stop()
		last := wallClock()
		lastPolicy, lastPurge := last, last
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			now := wallClock()
			if now.Sub(last) > standbyGap {
				a.ssh.Clear()
			}
			a.ssh.Expire(now)
			a.mu.Lock()
			policy, input, sess := a.policy, a.activity, a.session
			a.mu.Unlock()
			if sess != nil {
				minimized := policy.LockOnMinimize && wailsruntime.WindowIsMinimised(parent)
				if reason := lockReason(policy, now, last, input, minimized); reason != "" {
					a.lockVault(reason)
				} else if !sess.Offline && now.Sub(lastPolicy) >= policyInterval {
					lastPolicy = now
					go a.refreshPolicy(sess.Client)
				}
			}
			if now.Sub(lastPurge) >= purgeInterval {
				lastPurge = now
				if err := backend.PurgeExpiredOfflineCaches(); err != nil {
					wailsruntime.LogErrorf(parent, "delete expired offline copies: %v", err)
				}
			}
			last = now
		}
	}()
}

// refreshPolicy takes over the server policy; without an answer the last
// known one stays in force.
func (a *App) refreshPolicy(c *backend.Client) {
	p, err := backend.FetchClientPolicy(c)
	if backend.IsOutdated(err) {
		a.lockVault(lockOutdated)
		return
	}
	if p == (backend.ClientPolicy{}) {
		return
	}
	if err != nil {
		if ctx := a.appContext(); ctx != nil {
			wailsruntime.LogErrorf(ctx, "store client policy: %v", err)
		}
	}
	a.mu.Lock()
	current := a.client == c
	if current {
		a.policy = p
	}
	a.mu.Unlock()
	if current && p.SSHAgentMinutes == 0 {
		a.ssh.Clear()
	}
	if ctx := a.appContext(); ctx != nil {
		wailsruntime.EventsEmit(ctx, "policy:changed", p)
	}
}

// --- Clipboard --------------------------------------------------------------

// clipboardGuard clears a copied secret unless something else was copied since.
type clipboardGuard struct {
	mu    sync.Mutex
	sum   [sha256.Size]byte
	timer *time.Timer
}

// CopySecret copies text and returns after how many seconds it is cleared.
func (a *App) CopySecret(text string) (int, error) {
	ctx := a.appContext()
	if ctx == nil || text == "" {
		return 0, errors.New("Nichts zu kopieren.")
	}
	if err := backend.SetClipboardSecret(text); err != nil {
		if err := wailsruntime.ClipboardSetText(ctx, text); err != nil {
			return 0, errors.New("Die Zwischenablage ist nicht verfügbar. Bitte erneut versuchen.")
		}
	}
	seconds := a.ClientPolicy().ClipboardSeconds
	a.clip.schedule(ctx, text, time.Duration(seconds)*time.Second)
	return seconds, nil
}

func (g *clipboardGuard) schedule(ctx context.Context, text string, after time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.timer != nil {
		g.timer.Stop()
	}
	g.sum = sha256.Sum256([]byte(text))
	g.timer = time.AfterFunc(after, func() { g.clear(ctx, g.take()) })
}

// take ends the pending job and returns the checksum of its text.
func (g *clipboardGuard) take() *[sha256.Size]byte {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.timer == nil {
		return nil
	}
	g.timer.Stop()
	g.timer = nil
	sum := g.sum
	return &sum
}

func (g *clipboardGuard) clear(ctx context.Context, sum *[sha256.Size]byte) {
	if sum == nil {
		return
	}
	for try := 0; try < 5; try++ {
		current, err := wailsruntime.ClipboardGetText(ctx)
		if err == nil {
			if sha256.Sum256([]byte(current)) != *sum {
				return
			}
			if wailsruntime.ClipboardSetText(ctx, "") == nil {
				return
			}
		}
		time.Sleep(200 * time.Millisecond) // held by another program
	}
}

// clearNow clears a pending secret before the app ends. It is bounded in time:
// reading the clipboard needs the main loop, which may already be stopping.
func (g *clipboardGuard) clearNow(ctx context.Context) {
	sum := g.take()
	if sum == nil {
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		g.clear(ctx, sum)
	}()
	select {
	case <-done:
	case <-time.After(1500 * time.Millisecond):
	}
}
