package server

import (
	"mime"
	"net/http"
	"path/filepath"
	"slices"
	"strings"

	"github.com/teamvault/teamvault/internal/clients"
)

var downloadSums clients.Checksums

func (a *API) handleDownloads(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	rel := strings.TrimPrefix(r.URL.Path, "/downloads/")
	if rel == "SHA256SUMS" { // always about the files as they are served now
		sums, err := downloadSums.List(filepath.Join(a.App.DataDir, "downloads"))
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "checksums unavailable")
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(sums)
		return
	}
	// Only publish client binaries, even if the directory contains older files.
	if !slices.Contains(clients.BundledArtifactNames, rel) || strings.HasSuffix(rel, ".version") {
		http.NotFound(w, r)
		return
	}
	full := filepath.Join(a.App.DataDir, "downloads", rel)
	if name := clients.DesktopDownloadName(filepath.Dir(full), filepath.Base(full)); name != filepath.Base(full) {
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	}
	http.ServeFile(w, r, full)
}
