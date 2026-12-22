package password

import (
	_ "embed"
	"math"
	"strings"
	"unicode"
)

// The estimate exists twice: here for login passwords and in
// web/static/secret-check.js for everything only the browser may see.
// strength_test.go and web/tests/secret-check.test.mjs run the same examples.

//go:embed common-words.txt
var commonWordsFile string

var commonWords = strings.Fields(commonWordsFile) // longest first

const (
	// MinBits is the estimate below which a password counts as easy to guess.
	MinBits     = 55
	wordBits    = 10
	covered     = rune(0)
	minWordRune = 4
)

const sequences = "abcdefghijklmnopqrstuvwxyz 01234567890 qwertzuiop asdfghjkl yxcvbnm qwertyuiop zxcvbnm"

var leet = map[rune]rune{'@': 'a', '4': 'a', '0': 'o', '1': 'i', '!': 'i', '3': 'e', '5': 's', '$': 's', '7': 't'}

// repeatedUnit returns the part a password consists of when it is repeated.
func repeatedUnit(s []rune) []rune {
	for p := 1; p*2 <= len(s); p++ {
		same := true
		for i := p; i < len(s) && same; i++ {
			same = s[i] == s[i-p]
		}
		if same {
			return s[:p]
		}
	}
	return s
}

func alnumPair(a, b rune) bool {
	ok := func(r rune) bool { return r >= 'a' && r <= 'z' || r >= '0' && r <= '9' }
	return ok(a) && ok(b)
}

// informativeLen leaves out characters that only continue a run or sequence.
func informativeLen(s []rune) int {
	n := 0
	for i, r := range s {
		if r == covered {
			continue
		}
		if i > 0 && s[i-1] != covered {
			if s[i-1] == r {
				continue
			}
			if alnumPair(s[i-1], r) && strings.Contains(sequences, string(s[i-1:i+1])) &&
				(i < 2 || strings.Contains(sequences, string(s[i-2:i+1]))) {
				continue
			}
		}
		n++
	}
	return n
}

// Strength words the estimate for display, like strength() in the browser.
func Strength(pw string) string {
	switch bits := EstimateBits(pw); {
	case pw == "":
		return ""
	case len([]rune(pw)) < 10 || bits < MinBits:
		return "schwach (leicht zu erraten)"
	case bits < 80:
		return "mittel"
	}
	return "stark"
}

// contextWords splits names such as "anna.meier@example.com".
func contextWords(names []string) []string {
	var out []string
	for _, n := range names {
		for _, w := range strings.FieldsFunc(strings.ToLower(n), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
			if len([]rune(w)) >= minWordRune {
				out = append(out, w)
			}
		}
	}
	return out
}

// EstimateBits is a rough upper estimate. Common words, names of the account,
// years, repetitions and keyboard sequences count little.
func EstimateBits(pw string, names ...string) float64 {
	var lower, upper, digit, other bool
	text := []rune(pw)
	for _, r := range text {
		switch {
		case r >= 'a' && r <= 'z':
			lower = true
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= '0' && r <= '9':
			digit = true
		default:
			other = true
		}
	}
	pool := 0
	for _, p := range []struct {
		on bool
		n  int
	}{{lower, 26}, {upper, 26}, {digit, 10}, {other, 33}} {
		if p.on {
			pool += p.n
		}
	}
	if pool == 0 {
		return 0
	}
	for i, r := range text {
		text[i] = unicode.ToLower(r)
	}
	text = repeatedUnit(text)
	plain := append([]rune{}, text...)
	leeted := make([]rune, len(text))
	for i, r := range text {
		leeted[i] = r
		if m, ok := leet[r]; ok {
			leeted[i] = m
		}
	}
	found := 0
	hide := func(at, n int) {
		for i := at; i < at+n; i++ {
			text[i], plain[i], leeted[i] = covered, covered, covered
		}
		found++
	}
	for _, w := range append(contextWords(names), commonWords...) {
		word := []rune(w)
		for i := 0; i+len(word) <= len(text); i++ {
			if string(plain[i:i+len(word)]) == w || string(leeted[i:i+len(word)]) == w {
				hide(i, len(word))
			}
		}
	}
	for i := 0; i+4 <= len(text); i++ {
		if y := string(text[i : i+4]); (strings.HasPrefix(y, "19") || strings.HasPrefix(y, "20")) &&
			text[i+2] >= '0' && text[i+2] <= '9' && text[i+3] >= '0' && text[i+3] <= '9' {
			hide(i, 4)
		}
	}
	return float64(informativeLen(text))*math.Log2(float64(pool)) + float64(found*wordBits)
}
