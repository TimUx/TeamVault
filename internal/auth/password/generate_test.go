package password

import "testing"

func TestGenerate(t *testing.T) {
	seen := map[string]bool{}
	for range 200 {
		pw := Generate()
		if err := ValidateLocal(pw, "nora"); err != nil || seen[pw] {
			t.Fatalf("%q: %v", pw, err)
		}
		seen[pw] = true
	}
}
