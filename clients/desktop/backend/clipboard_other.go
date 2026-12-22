//go:build !windows

package backend

import "errors"

// SetClipboardSecret has no special handling here; use the normal clipboard.
func SetClipboardSecret(string) error { return errors.ErrUnsupported }
