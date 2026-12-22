//go:build !windows && !linux

package backend

import "context"

// WatchSessionLock is not available here; idle and minimize locks still apply.
func WatchSessionLock(context.Context, func()) {}
