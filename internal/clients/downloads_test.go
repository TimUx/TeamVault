package clients

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSeedDownloadsCopiesMissing(t *testing.T) {
	bundled := t.TempDir()
	target := t.TempDir()
	if err := os.WriteFile(filepath.Join(bundled, "tvcli-linux-amd64"), []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := SeedDownloads(bundled, target); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(target, "tvcli-linux-amd64"))
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "bin" {
		t.Fatalf("got %q", b)
	}
}

func TestSeedDownloadsReplacesOnUpgrade(t *testing.T) {
	const cli, desktop = "tvcli-linux-amd64", "teamvault-desktop-windows-amd64.exe"
	bundled, target := t.TempDir(), t.TempDir()
	write := func(dir, name, content string, age time.Duration) {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		stamp := time.Now().Add(-age)
		if err := os.Chtimes(p, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	seed := func(step string, want map[string]string) {
		t.Helper()
		if err := SeedDownloads(bundled, target); err != nil {
			t.Fatal(err)
		}
		for name, content := range want {
			got, err := os.ReadFile(filepath.Join(target, name))
			if content == "" {
				if !os.IsNotExist(err) {
					t.Fatalf("%s: %s should be gone, got %q", step, name, got)
				}
			} else if err != nil || string(got) != content {
				t.Fatalf("%s: %s = %q, want %q (%v)", step, name, got, content, err)
			}
		}
	}

	// Files of a version without a record, copied after the new image was built.
	write(target, cli, "cli 1", 0)
	write(target, desktop, "desktop 1", 0)
	write(target, desktop+".version", "v1", 0)
	write(bundled, cli, "cli 2", 24*time.Hour)
	write(bundled, desktop, "desktop 2", 24*time.Hour)
	write(bundled, desktop+".version", "v2", 24*time.Hour)
	seed("upgrade", map[string]string{cli: "cli 2", desktop: "desktop 2", desktop + ".version": "v2"})

	// An own build survives restarts, however old it is.
	write(target, desktop, "own", 48*time.Hour)
	write(target, desktop+".version", "own", 48*time.Hour)
	seed("restart", map[string]string{cli: "cli 2", desktop: "own", desktop + ".version": "own"})

	// The next image replaces it. Without a version file the old one must go.
	write(bundled, desktop, "desktop 3", 24*time.Hour)
	if err := os.Remove(filepath.Join(bundled, desktop+".version")); err != nil {
		t.Fatal(err)
	}
	seed("next upgrade", map[string]string{cli: "cli 2", desktop: "desktop 3", desktop + ".version": ""})

	// Same binary, but its version file is stale.
	write(bundled, desktop+".version", "v3", 24*time.Hour)
	write(target, desktop+".version", "stale", 0)
	write(target, shippedRecord, "{}", 0)
	seed("same binary", map[string]string{desktop: "desktop 3", desktop + ".version": "v3"})

	// A deleted file comes back, a damaged record does no harm.
	if err := os.Remove(filepath.Join(target, cli)); err != nil {
		t.Fatal(err)
	}
	seed("deleted", map[string]string{cli: "cli 2"})
	write(target, shippedRecord, "null", 0)
	write(target, cli, "cli 1", 0)
	seed("damaged record", map[string]string{cli: "cli 2", desktop: "desktop 3"})
}

func TestBuildManifest(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "tvcli-windows-amd64.exe"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	m := BuildManifest(dir, "https://vault.example/vault")
	if len(m.CLI) != 1 || m.CLI[0].Platform != "windows" {
		t.Fatalf("cli: %+v", m.CLI)
	}
	if m.CLI[0].URL != "/downloads/tvcli-windows-amd64.exe" {
		t.Fatalf("url: %s", m.CLI[0].URL)
	}
	if len(m.Desktop) != 0 {
		t.Fatalf("expected no desktop artifacts: %+v", m.Desktop)
	}
	if m.Install.CLIWindows == "" {
		t.Fatal("install scripts missing")
	}
}

func TestBuildManifestDesktop(t *testing.T) {
	dir := t.TempDir()
	names := []string{
		"teamvault-desktop-linux-amd64",
		"teamvault-desktop-linux-amd64.AppImage",
		"teamvault-desktop-windows-amd64.exe",
		"teamvault-desktop-windows-amd64-setup.exe",
	}

	for _, n := range names {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	m := BuildManifest(dir, "https://vault.example")
	if len(m.CLI) != 0 {
		t.Fatalf("expected no CLI artifacts leaking into desktop-only dir: %+v", m.CLI)
	}
	if len(m.Desktop) != 4 {
		t.Fatalf("expected 4 desktop artifacts, got %+v", m.Desktop)
	}
	byName := map[string]Artifact{}
	for _, a := range m.Desktop {
		byName[a.Name] = a
	}
	cases := map[string]struct{ platform, kind string }{
		"teamvault-desktop-linux-amd64":             {"linux", "portable"},
		"teamvault-desktop-linux-amd64.AppImage":    {"linux", "appimage"},
		"teamvault-desktop-windows-amd64.exe":       {"windows", "portable"},
		"teamvault-desktop-windows-amd64-setup.exe": {"windows", "installer"},
	}
	for name, want := range cases {
		got, ok := byName[name]
		if !ok {
			t.Fatalf("missing artifact %s", name)
		}
		if got.Platform != want.platform || got.Kind != want.kind {
			t.Fatalf("%s: got platform=%s kind=%s, want platform=%s kind=%s", name, got.Platform, got.Kind, want.platform, want.kind)
		}
		if got.URL != "/downloads/"+name {
			t.Fatalf("%s: url=%s", name, got.URL)
		}
	}
}

func TestDesktopDownloadName(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name, version, want string
	}{
		{"teamvault-desktop-windows-amd64.exe", "v1.5.34\n", "teamvault-desktop-windows-amd64-v1.5.34.exe"},
		{"teamvault-desktop-windows-amd64-setup.exe", "v1.5.34\r\n", "teamvault-desktop-windows-amd64-v1.5.34-setup.exe"},
		{"teamvault-desktop-linux-amd64", "v1.5.34", "teamvault-desktop-linux-amd64-v1.5.34"},
		{"teamvault-desktop-linux-amd64.AppImage", "v1.5.34", "teamvault-desktop-linux-amd64-v1.5.34.AppImage"},
		{"teamvault-desktop-windows-amd64.exe", "v1.5.35-rc.1", "teamvault-desktop-windows-amd64-v1.5.35-rc.1.exe"},
		{"teamvault-desktop-windows-amd64.exe", "v1.5.34-2-gabcdef-dirty", "teamvault-desktop-windows-amd64-v1.5.34-2-gabcdef-dirty.exe"},
		{"teamvault-desktop-windows-amd64.exe", "dev", "teamvault-desktop-windows-amd64-dev.exe"},
		{"teamvault-desktop-windows-amd64.exe", "", "teamvault-desktop-windows-amd64.exe"},
		{"teamvault-desktop-windows-amd64.exe", "../bad", "teamvault-desktop-windows-amd64.exe"},
		{"teamvault-desktop-windows-amd64.exe", "v1\r\nInjected: header", "teamvault-desktop-windows-amd64.exe"},
		{"tvcli-windows-amd64.exe", "v1.5.34", "tvcli-windows-amd64.exe"},
	} {
		t.Run(tc.name+"/"+tc.version, func(t *testing.T) {
			if err := os.WriteFile(filepath.Join(dir, tc.name+".version"), []byte(tc.version), 0o644); err != nil {
				t.Fatal(err)
			}
			if got := DesktopDownloadName(dir, tc.name); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
	if got := DesktopDownloadName(t.TempDir(), "teamvault-desktop-windows-amd64.exe"); got != "teamvault-desktop-windows-amd64.exe" {
		t.Fatalf("missing metadata changed legacy name: %s", got)
	}
}

func TestSeedDownloadsAndManifestDesktopVersions(t *testing.T) {
	bundled, target := t.TempDir(), t.TempDir()
	versions := map[string]string{
		"teamvault-desktop-linux-amd64":             "v1.5.33",
		"teamvault-desktop-linux-amd64.AppImage":    "v1.5.33",
		"teamvault-desktop-windows-amd64.exe":       "v1.5.34",
		"teamvault-desktop-windows-amd64-setup.exe": "v1.5.34",
	}
	for name, version := range versions {
		if err := os.WriteFile(filepath.Join(bundled, name), []byte("binary"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(bundled, name+".version"), []byte(version+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := SeedDownloads(bundled, target); err != nil {
		t.Fatal(err)
	}
	m := BuildManifest(target, "https://vault.example")
	if len(m.Desktop) != 4 || len(m.CLI) != 0 {
		t.Fatalf("metadata exposed as downloadable artifact: %+v", m)
	}
	for _, artifact := range m.Desktop {
		storageName := filepath.Base(artifact.URL)
		version := versions[storageName]
		if version == "" || artifact.Name != DesktopDownloadName(target, storageName) || artifact.Name == storageName {
			t.Fatalf("incorrect versioned artifact: %+v", artifact)
		}
		if artifact.Arch != "amd64" || artifact.Size != 6 {
			t.Fatalf("version metadata changed platform/size: %+v", artifact)
		}
	}
}

func TestSeedDownloadsRemovesBrowserExtension(t *testing.T) {
	bundled, target := t.TempDir(), t.TempDir()
	put := func(name string) {
		t.Helper()
		p := filepath.Join(target, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	exists := func(name string) bool {
		_, err := os.Stat(filepath.Join(target, name))
		return err == nil
	}
	put("teamvault-extension.crx")
	put("extension/updates.xml")
	put("extension/own-note.txt")
	put("own.zip")
	for range 2 {
		if err := SeedDownloads(bundled, target); err != nil {
			t.Fatal(err)
		}
		if exists("teamvault-extension.crx") || exists("extension/updates.xml") {
			t.Fatal("files of the removed extension are still served")
		}
		if !exists("own.zip") || !exists("extension/own-note.txt") {
			t.Fatal("removed a file that is not ours")
		}
	}
	if err := os.Remove(filepath.Join(target, "extension/own-note.txt")); err != nil {
		t.Fatal(err)
	}
	if err := SeedDownloads(bundled, target); err != nil || exists("extension") {
		t.Fatalf("empty folder left behind: %v", err)
	}
}

func TestSeedDownloadsRemovesBrowserExtensionWithoutBundle(t *testing.T) {
	for name, bundled := range map[string]string{
		"not set": "",
		"missing": filepath.Join(t.TempDir(), "missing"),
	} {
		t.Run(name, func(t *testing.T) {
			target := t.TempDir()
			old := filepath.Join(target, "teamvault-extension.crx")
			own := filepath.Join(target, "own.zip")
			for _, p := range []string{old, own} {
				if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if err := SeedDownloads(bundled, target); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(old); !os.IsNotExist(err) {
				t.Fatal("file of the removed extension is still served")
			}
			if _, err := os.Stat(own); err != nil {
				t.Fatal("removed a file that is not ours")
			}
		})
	}
}
