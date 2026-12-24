package clients

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type fileSum struct {
	size int64
	mod  time.Time
	sum  string
}

// Checksums remembers the SHA-256 of files, so that a public request does not
// hash the same large file again and again.
type Checksums struct {
	mu   sync.Mutex
	seen map[string]fileSum
}

func (c *Checksums) of(path string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", os.ErrNotExist
	}
	if s, ok := c.seen[path]; ok && s.size == fi.Size() && s.mod.Equal(fi.ModTime()) {
		return s.sum, nil
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	if c.seen == nil {
		c.seen = map[string]fileSum{}
	}
	sum := hex.EncodeToString(h.Sum(nil))
	c.seen[path] = fileSum{fi.Size(), fi.ModTime(), sum}
	return sum, nil
}

// List returns the known client files in dir in the format of sha256sum.
func (c *Checksums) List(dir string) ([]byte, error) {
	var out bytes.Buffer
	for _, name := range BundledArtifactNames {
		if strings.HasSuffix(name, ".version") {
			continue
		}
		sum, err := c.of(filepath.Join(dir, name))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&out, "%s  %s\n", sum, name)
	}
	return out.Bytes(), nil
}

// Differing names files in dir that are not the ones shipped with the image:
// own builds, leftovers of another version, or files somebody has tampered with.
func (c *Checksums) Differing(bundledDir, dir string) []string {
	var out []string
	for _, name := range BundledArtifactNames {
		if strings.HasSuffix(name, ".version") {
			continue
		}
		want, err := c.of(filepath.Join(bundledDir, name))
		if err != nil {
			continue
		}
		if got, err := c.of(filepath.Join(dir, name)); err == nil && got != want {
			out = append(out, name)
		}
	}
	return out
}
