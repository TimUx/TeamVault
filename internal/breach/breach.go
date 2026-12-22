// Package breach looks up passwords in lists of known data leaks.
//
// Callers only pass the first five characters of the SHA-1 hash and get back
// every matching remainder, so the lookup never sees a password or its full
// hash ("k-anonymity", the scheme of Have I Been Pwned).
package breach

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1" // #nosec G505 -- format of the public leak lists, not used for protection
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	prefixLen = 5
	hashLen   = 40
	listName  = "pwned-passwords.txt"
	maxAnswer = 4 << 20
)

// OnlineURL is the range service that is asked when no own list exists.
var OnlineURL = "https://api.pwnedpasswords.com/range/"

var (
	ErrNoList = errors.New("no leak list")
	// ErrUnsorted: a list ordered by frequency would report every password as safe.
	ErrUnsorted = errors.New("Die Datenleck-Liste ist nicht nach Hash sortiert und wird nicht verwendet.") //nolint:staticcheck // shown to the user

	prefixRE = regexp.MustCompile(`^[0-9A-F]{5}$`)
	suffixRE = regexp.MustCompile(`^[0-9A-F]{35}$`)
)

// List is a leak list on the own server: either one file with lines
// "HASH:COUNT" sorted by hash, or a folder with one file per prefix.
type List struct {
	path string

	mu      sync.Mutex
	checked string // file state the last check belongs to
	err     error
}

// Open uses path, or <dataDir>/breach if path is empty. Nothing has to exist yet.
func Open(path, dataDir string) *List {
	if path == "" {
		path = filepath.Join(dataDir, "breach")
	}
	return &List{path: path}
}

// file returns the single sorted file, or "" for a folder of prefix files.
func (l *List) file() (string, error) {
	st, err := os.Stat(l.path)
	if errors.Is(err, os.ErrNotExist) {
		return "", ErrNoList
	}
	if err != nil {
		return "", err
	}
	if !st.IsDir() {
		return l.path, nil
	}
	single := filepath.Join(l.path, listName)
	if _, err := os.Stat(single); err == nil {
		return single, nil
	}
	if _, err := os.Stat(filepath.Join(l.path, "00000.txt")); err == nil {
		return "", nil
	}
	return "", ErrNoList
}

// Available reports nil if the list can be used, ErrNoList if there is none.
func (l *List) Available() error {
	name, err := l.file()
	if err != nil || name == "" {
		return err
	}
	st, err := os.Stat(name)
	if err != nil {
		return err
	}
	state := fmt.Sprint(name, st.Size(), st.ModTime())
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.checked != state {
		l.checked, l.err = state, checkSorted(name, st.Size())
	}
	return l.err
}

func checkSorted(name string, size int64) error {
	f, err := os.Open(name) // #nosec G304 -- configured by the operator
	if err != nil {
		return err
	}
	defer f.Close()
	last := ""
	const samples = 64
	for i := int64(0); i < samples; i++ {
		line, _, err := lineAt(f, size/samples*i, size)
		if err != nil {
			return err
		}
		if line == "" {
			break
		}
		hash := hashOf(line)
		if hash == "" || hash < last {
			return ErrUnsorted
		}
		last = hash
	}
	if last == "" {
		return ErrNoList
	}
	return nil
}

func hashOf(line string) string {
	if len(line) < hashLen {
		return ""
	}
	h := strings.ToUpper(line[:hashLen])
	if !prefixRE.MatchString(h[:prefixLen]) || !suffixRE.MatchString(h[prefixLen:]) {
		return ""
	}
	return h
}

// lineAt returns the first line that starts at or after off, and its position.
func lineAt(f io.ReaderAt, off, size int64) (string, int64, error) {
	start := max(off-1, 0)
	r := bufio.NewReaderSize(io.NewSectionReader(f, start, size-start), 256)
	pos := start
	if off > 0 { // skips the rest of the line before, or just its line break
		skipped, err := r.ReadString('\n')
		pos += int64(len(skipped))
		if errors.Is(err, io.EOF) {
			return "", size, nil
		}
		if err != nil {
			return "", 0, err
		}
	}
	line, err := r.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", 0, err
	}
	return strings.TrimRight(line, "\r\n"), pos, nil
}

// Range returns the remaining 35 characters of all leaked hashes with prefix.
func (l *List) Range(prefix string) ([]string, error) {
	if !prefixRE.MatchString(prefix) {
		return nil, errors.New("invalid prefix")
	}
	if err := l.Available(); err != nil {
		return nil, err
	}
	name, err := l.file()
	if err != nil {
		return nil, err
	}
	if name == "" {
		raw, err := os.ReadFile(filepath.Join(l.path, prefix+".txt")) // #nosec G304 -- prefix is checked above
		if err != nil {
			return nil, err // a gap in the list must not look like "not leaked"
		}
		return suffixes(raw), nil
	}
	f, err := os.Open(name) // #nosec G304 -- configured by the operator
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	size := st.Size()
	lo, hi := int64(0), size // first line with hash >= prefix starts in [lo, hi]
	for lo < hi {
		mid := lo + (hi-lo)/2
		line, _, err := lineAt(f, mid, size)
		if err != nil {
			return nil, err
		}
		if line == "" || strings.ToUpper(line) >= prefix {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	_, pos, err := lineAt(f, lo, size)
	if err != nil {
		return nil, err
	}
	out := []string{}
	sc := bufio.NewScanner(io.NewSectionReader(f, pos, size-pos))
	for sc.Scan() {
		hash := hashOf(sc.Text())
		if !strings.HasPrefix(hash, prefix) {
			break
		}
		out = append(out, hash[prefixLen:])
	}
	return out, sc.Err()
}

func suffixes(raw []byte) []string {
	out := []string{}
	for _, line := range bytes.Split(raw, []byte("\n")) {
		suffix, count, _ := strings.Cut(strings.ToUpper(strings.TrimSpace(string(line))), ":")
		if suffixRE.MatchString(suffix) && count != "0" { // 0 = padding
			out = append(out, suffix)
		}
	}
	return out
}

var onlineClient = &http.Client{Timeout: 10 * time.Second}

// OnlineRange asks the public service. Only the prefix leaves the server.
func OnlineRange(ctx context.Context, prefix string) ([]string, error) {
	if !prefixRE.MatchString(prefix) {
		return nil, errors.New("invalid prefix")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, OnlineURL+prefix, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Add-Padding", "true") // hides the number of matches from observers
	req.Header.Set("User-Agent", "TeamVault")
	res, err := onlineClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("leak service: %s", res.Status)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer))
	if err != nil {
		return nil, err
	}
	return suffixes(raw), nil
}

// Contains reports whether the own list knows password.
func (l *List) Contains(password string) (bool, error) {
	sum := sha1.Sum([]byte(password)) // #nosec G401 -- see import
	hash := strings.ToUpper(hex.EncodeToString(sum[:]))
	found, err := l.Range(hash[:prefixLen])
	if err != nil {
		return false, err
	}
	for _, s := range found {
		if s == hash[prefixLen:] {
			return true, nil
		}
	}
	return false, nil
}
