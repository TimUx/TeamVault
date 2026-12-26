package main

import (
	"fmt"
	"os"
	"strings"
	"unicode"

	"golang.org/x/term"
)

// Entries may come from other people. Control characters in them could move the
// cursor, clear the screen or hide text, so a terminal shows them as \x1b.
// Files and pipes get the data unchanged.

func forTerminal(f *os.File, s string, keep string) string {
	if !term.IsTerminal(int(f.Fd())) {
		return s
	}
	return maskControls(s, keep)
}

// maskControls replaces control characters and invisible formatting such as a
// change of the writing direction, except those in keep.
func maskControls(s, keep string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == 0x200c || r == 0x200d: // joiners, in emoji and some scripts
			b.WriteRune(r)
		case strings.ContainsRune(keep, r) || !unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp):
			b.WriteRune(r)
		case r < 0x100:
			fmt.Fprintf(&b, `\x%02x`, r)
		case r < 0x10000:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			fmt.Fprintf(&b, `\U%08x`, r)
		}
	}
	return b.String()
}
