// Command notices collects the license texts of everything that is part of the
// TeamVault downloads: Go, the linked modules and the copied libraries. It
// fails if a text is missing, so that no download goes out without it.
//
//	go run ./internal/tools/notices -out web/static/licenses.txt [-desktop]
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
)

// target is one program and the systems it is built for.
type target struct {
	dir, pkgs string
	tags      string
	cgo       string
	systems   []string
}

var (
	server  = target{dir: ".", pkgs: "./cmd/...", cgo: "0", systems: []string{"linux", "windows", "darwin"}}
	desktop = target{dir: "clients/desktop", pkgs: ".", cgo: "1", tags: "desktop,production,webkit2_41", systems: []string{"linux", "windows"}}
)

const ownModule = "github.com/teamvault/teamvault"

var licenseName = regexp.MustCompile(`(?i)^(licen[sc]e|copying|notice|unlicense|patents)([-._].*)?$`)

func main() {
	log.SetFlags(0)
	out := flag.String("out", "", "file to write")
	withDesktop := flag.Bool("desktop", false, "include the desktop app")
	flag.Parse()
	targets := []target{server}
	if *withDesktop {
		targets = append(targets, desktop)
	}
	text, err := collect(targets)
	if err == nil {
		err = os.WriteFile(*out, text, 0o644)
	}
	if err != nil {
		log.Fatal("notices: ", err)
	}
}

// texts maps a component to its license texts.
type texts map[string][]string

func collect(targets []target) ([]byte, error) {
	found := texts{}
	goText, err := os.ReadFile(filepath.Join(runtime.GOROOT(), "LICENSE"))
	if err != nil {
		return nil, err
	}
	found["Go "+runtime.Version()] = []string{string(goText)}
	for _, t := range targets {
		for _, goos := range t.systems {
			if err := found.addModules(t, goos); err != nil {
				return nil, err
			}
		}
	}
	if err := found.addCopied(); err != nil {
		return nil, err
	}

	var names []string
	var missing []error
	for name, list := range found {
		names = append(names, name)
		if len(list) == 0 {
			missing = append(missing, fmt.Errorf("no license text for %s", name))
		}
	}
	if len(missing) > 0 {
		return nil, errors.Join(missing...)
	}
	slices.SortFunc(names, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })

	var b bytes.Buffer
	b.WriteString("TeamVault is licensed under the GNU Affero General Public License, version 3.\n" +
		"Source code: https://github.com/TimUx/TeamVault\n\n" +
		"It contains the following software under the licenses printed below:\n\n")
	for _, name := range names {
		fmt.Fprintf(&b, "  - %s\n", name)
	}
	for _, name := range names {
		fmt.Fprintf(&b, "\n%s\n%s\n", strings.Repeat("=", 78), name)
		for _, text := range found[name] {
			fmt.Fprintf(&b, "%s\n\n%s\n", strings.Repeat("-", 78), strings.TrimSpace(strings.ReplaceAll(text, "\r\n", "\n")))
		}
	}
	return b.Bytes(), nil
}

// addModules adds the modules linked into t on one system.
func (found texts) addModules(t target, goos string) error {
	cmd := exec.Command("go", "list", "-deps", "-json=Dir,ImportPath,Standard,Module", "-tags", t.tags, t.pkgs)
	cmd.Dir, cmd.Stderr = t.dir, os.Stderr
	cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH=amd64", "CGO_ENABLED="+t.cgo)
	raw, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("go list for %s: %w", goos, err)
	}
	for dec := json.NewDecoder(bytes.NewReader(raw)); ; {
		var p struct {
			Dir, ImportPath string
			Standard        bool
			Module          *struct {
				Path, Version string
			}
		}
		if err := dec.Decode(&p); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return err
		}
		if p.Standard || p.Module == nil || p.Module.Path == ownModule || strings.HasPrefix(p.Module.Path, ownModule+"/") {
			continue
		}
		// The package's directory and its parents up to the module: some
		// packages contain code under a license of their own.
		name := p.Module.Path + " " + p.Module.Version
		if _, ok := found[name]; !ok {
			found[name] = nil // stays empty and is reported if there is no text
		}
		dir, up := p.Dir, strings.TrimPrefix(strings.TrimPrefix(p.ImportPath, p.Module.Path), "/")
		for steps := len(strings.FieldsFunc(up, func(r rune) bool { return r == '/' })); steps >= 0; steps-- {
			if err := found.addDir(name, dir); err != nil {
				return err
			}
			dir = filepath.Dir(dir)
		}
	}
}

func (found texts) addDir(name, dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !e.Type().IsRegular() || !licenseName.MatchString(e.Name()) || strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return err
		}
		if !slices.Contains(found[name], string(raw)) {
			found[name] = append(found[name], string(raw))
		}
	}
	return nil
}

// addCopied adds the code that lies in this repository.
func (found texts) addCopied() error {
	raw, err := os.ReadFile("web/vendor.json")
	if err != nil {
		return err
	}
	var libs []struct{ Package, Version string }
	if err := json.Unmarshal(raw, &libs); err != nil {
		return err
	}
	files := map[string]string{"HashiCorp Vault v1.14.0, package shamir (source: internal/shamir)": "internal/shamir/LICENSE"}
	for _, l := range libs {
		files[l.Package+" "+l.Version] = "web/licenses/" + l.Package + ".txt"
	}
	for name, file := range files {
		text, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		found[name] = []string{string(text)}
	}
	return nil
}
