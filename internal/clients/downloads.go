package clients

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// BundledArtifactNames are copied from the image bundle into <data-dir>/downloads/.
var BundledArtifactNames = []string{
	"tvcli-linux-amd64",
	"tvcli-linux-arm64",
	"tvcli-windows-amd64.exe",
	"tvcli-windows-arm64.exe",
	"teamvault-desktop-linux-amd64",
	"teamvault-desktop-linux-amd64.AppImage",
	"teamvault-desktop-windows-amd64.exe",
	"teamvault-desktop-windows-amd64-setup.exe",
	"teamvault-desktop-linux-amd64.version",
	"teamvault-desktop-linux-amd64.AppImage.version",
	"teamvault-desktop-windows-amd64.exe.version",
	"teamvault-desktop-windows-amd64-setup.exe.version",
}

// retiredArtifacts belonged to the browser extension. Earlier versions copied
// them into the downloads folder, from where they would still be served.
var retiredArtifacts = []string{
	"teamvault-extension.zip",
	"teamvault-extension.crx",
	"teamvault-extension.xpi",
	"extension/updates.xml",
	"extension/extension-id.txt",
	"extension/version.txt",
	"extension/chrome-policy.json",
	"extension/chrome-install-sources.json",
	"extension/firefox-policy.json",
	"extension", // only if nothing else is in there
}

// Artifact describes one downloadable client file.
type Artifact struct {
	Name     string `json:"name"`
	Platform string `json:"platform,omitempty"`
	Arch     string `json:"arch,omitempty"`
	Kind     string `json:"kind,omitempty"` // e.g. "portable", "appimage", "installer" (desktop only)
	Size     int64  `json:"size"`
	URL      string `json:"url"`
}

// IntegrationFeatures controls whether CLI/Desktop UI is exposed to end users.
type IntegrationFeatures struct {
	CLI     bool `json:"cli"`
	Desktop bool `json:"desktop"`
}

// Manifest is returned by GET /api/client-downloads.
type Manifest struct {
	Features IntegrationFeatures `json:"features"`
	CLI      []Artifact          `json:"cli"`
	Desktop  []Artifact          `json:"desktop"`
	Install  struct {
		CLIWindows string `json:"cli_windows"`
		CLIUnix    string `json:"cli_unix"`
	} `json:"install"`
}

// ResolveBundledDir returns the directory with image-shipped client artifacts.
func ResolveBundledDir() string {
	if v := strings.TrimSpace(os.Getenv("TEAMVAULT_BUNDLED_DOWNLOADS")); v != "" {
		return v
	}
	return "/opt/teamvault/bundled-downloads"
}

// SeedDownloads copies bundled client artifacts into the runtime downloads folder
// when the target is missing or the bundle has changed since the last copy (image
// upgrade). File times say nothing about that: a copy is as new as the first start
// of the old image. An own build stays until the next upgrade. It also removes
// files of retired clients, with or without a bundle.
func SeedDownloads(bundledDir, targetDir string) error {
	// Before the bundle checks: servers without a bundle serve this folder too.
	for _, name := range retiredArtifacts {
		_ = os.Remove(filepath.Join(targetDir, filepath.FromSlash(name)))
	}
	if strings.TrimSpace(bundledDir) == "" {
		return nil
	}
	if _, err := os.Stat(bundledDir); err != nil {
		return nil
	}
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		return err
	}
	shipped := readShipped(targetDir)
	var sums Checksums
	for _, name := range BundledArtifactNames {
		if strings.HasSuffix(name, ".version") {
			continue
		}
		src := filepath.Join(bundledDir, filepath.FromSlash(name))
		dst := filepath.Join(targetDir, filepath.FromSlash(name))
		want, err := sums.of(src)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		_, err = os.Stat(dst)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		if err == nil && shipped[name] == want {
			continue
		}
		// Even if the file is the same: its version file may be missing or stale.
		if err := copyArtifact(src, dst, strings.HasPrefix(name, "teamvault-desktop-")); err != nil {
			return err
		}
		// Only after the copy: an interrupted one is repeated at the next start.
		shipped[name] = want
		if err := writeShipped(targetDir, shipped); err != nil {
			return err
		}
	}
	return nil
}

func copyArtifact(src, dst string, withVersion bool) error {
	info, err := os.Stat(src)
	if err != nil {
		return err
	}
	if err := copyFile(src, dst, info.Mode().Perm()); err != nil {
		return err
	}
	if !withVersion {
		return nil
	}
	// The version file must follow the binary.
	if err := os.Remove(dst + ".version"); err != nil && !os.IsNotExist(err) {
		return err
	}
	info, err = os.Stat(src + ".version")
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return copyFile(src+".version", dst+".version", info.Mode().Perm())
}

// shippedRecord remembers which bundled files were copied last, by SHA-256.
const shippedRecord = ".shipped.json"

func readShipped(dir string) map[string]string {
	shipped := map[string]string{}
	raw, err := os.ReadFile(filepath.Join(dir, shippedRecord))
	if err != nil || json.Unmarshal(raw, &shipped) != nil || shipped == nil {
		return map[string]string{}
	}
	return shipped
}

func writeShipped(dir string, shipped map[string]string) error {
	raw, err := json.Marshal(shipped)
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, shippedRecord+".tmp")
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, shippedRecord))
}

func copyFile(src, dst string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	defer out.Close()
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Chmod(mode)
}

// BuildManifest lists known client artifacts present in dir with public URLs.
func BuildManifest(dir, publicBase string) Manifest {
	publicBase = strings.TrimRight(strings.TrimSpace(publicBase), "/")
	var m Manifest
	for _, name := range BundledArtifactNames {
		if strings.HasPrefix(name, "teamvault-desktop-") {
			continue
		}
		path := filepath.Join(dir, filepath.FromSlash(name))
		fi, err := os.Stat(path)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		plat, arch := parseCLIPlatform(name)
		m.CLI = append(m.CLI, Artifact{
			Name: name, Platform: plat, Arch: arch, Size: fi.Size(),
			URL: "/downloads/" + name,
		})
	}
	for _, name := range BundledArtifactNames {
		if !strings.HasPrefix(name, "teamvault-desktop-") || strings.HasSuffix(name, ".version") {
			continue
		}
		path := filepath.Join(dir, filepath.FromSlash(name))
		fi, err := os.Stat(path)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		plat, arch, kind := parseDesktopPlatform(name)
		m.Desktop = append(m.Desktop, Artifact{
			Name: DesktopDownloadName(dir, name), Platform: plat, Arch: arch, Kind: kind, Size: fi.Size(),
			URL: "/downloads/" + name,
		})
	}
	m.Install.CLIWindows = `$env:TEAMVAULT_URL='` + publicBase + `'; irm "$env:TEAMVAULT_URL/help/install/tvcli.ps1" | iex`
	m.Install.CLIUnix = `curl -fsSL "` + publicBase + `/help/install/tvcli.sh" | TEAMVAULT_URL="` + publicBase + `" bash`
	return m
}

var desktopVersionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// DesktopDownloadName uses the artifact's build version, not the server version.
// The storage filename and public URL stay stable for existing download links.
func DesktopDownloadName(dir, name string) string {
	if !strings.HasPrefix(name, "teamvault-desktop-") {
		return name
	}
	if platform, _, _ := parseDesktopPlatform(name); platform == "" {
		return name
	}
	version, err := os.ReadFile(filepath.Join(dir, name+".version"))
	if err != nil {
		return name
	}
	v := strings.TrimSpace(string(version))
	if !desktopVersionPattern.MatchString(v) {
		return name
	}
	for _, suffix := range []string{"-setup.exe", ".exe", ".AppImage"} {
		if strings.HasSuffix(name, suffix) {
			return strings.TrimSuffix(name, suffix) + "-" + v + suffix
		}
	}
	return name + "-" + v
}

func parseCLIPlatform(name string) (platform, arch string) {
	switch {
	case strings.HasPrefix(name, "tvcli-windows-"):
		platform = "windows"
	case strings.HasPrefix(name, "tvcli-linux-"):
		platform = "linux"
	default:
		return "", ""
	}
	rest := strings.TrimPrefix(strings.TrimPrefix(name, "tvcli-windows-"), "tvcli-linux-")
	rest = strings.TrimSuffix(rest, ".exe")
	return platform, rest
}

// parseDesktopPlatform derives platform/arch/kind from a
// teamvault-desktop-<os>-<arch>[.AppImage|.exe|-setup.exe] filename.
func parseDesktopPlatform(name string) (platform, arch, kind string) {
	rest := strings.TrimPrefix(name, "teamvault-desktop-")
	switch {
	case strings.HasPrefix(rest, "windows-"):
		platform = "windows"
		rest = strings.TrimPrefix(rest, "windows-")
	case strings.HasPrefix(rest, "linux-"):
		platform = "linux"
		rest = strings.TrimPrefix(rest, "linux-")
	default:
		return "", "", ""
	}
	switch {
	case strings.HasSuffix(rest, "-setup.exe"):
		kind = "installer"
		rest = strings.TrimSuffix(rest, "-setup.exe")
	case strings.HasSuffix(rest, ".exe"):
		kind = "portable"
		rest = strings.TrimSuffix(rest, ".exe")
	case strings.HasSuffix(rest, ".AppImage"):
		kind = "appimage"
		rest = strings.TrimSuffix(rest, ".AppImage")
	default:
		kind = "portable"
	}
	return platform, rest, kind
}
