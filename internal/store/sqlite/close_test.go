package sqlite

import (
	"context"
	"path/filepath"
	"testing"
)

// Background work may still use the store while the server switches to another
// one. It must get an error, not a panic.
func TestUseAfterClose(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "v.db"))
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.ListTenants(context.Background()); err == nil {
		t.Fatal("closed store still answers")
	}
}
