package main

import "testing"

// Audit S-12: a shared title could rewrite the terminal.
func TestMaskControls(t *testing.T) {
	for in, want := range map[string]string{
		"Bank Köln 🔑":       "Bank Köln 🔑",
		"a\x1b[2Jb":         `a\x1b[2Jb`,
		"a\u009b2Jb":        `a\x9b2Jb`,
		"a\tb\r\nc\x7f\x00": `a\x09b\x0d\x0ac\x7f\x00`,
		"abc\u202etxt":      `abc\u202etxt`,
		"\u2028":            `\u2028`,
		"\U000e0041":        `\U000e0041`,
	} {
		if got := maskControls(in, ""); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
	if got := maskControls("a\n\tb\x1b", "\n\t"); got != "a\n\tb\\x1b" {
		t.Errorf("%q", got)
	}
}
