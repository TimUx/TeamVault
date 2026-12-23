package server

import (
	"mime"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/teamvault/teamvault/internal/clients"
)

func (a *API) handleDownloads(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	rel := strings.TrimPrefix(r.URL.Path, "/downloads/")
	rel = filepath.Clean(filepath.FromSlash(rel))
	if rel == "." || strings.HasPrefix(rel, "..") {
		http.NotFound(w, r)
		return
	}
	full := filepath.Join(a.App.DataDir, "downloads", rel)
	if name := clients.DesktopDownloadName(filepath.Dir(full), filepath.Base(full)); name != filepath.Base(full) {
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	}
	http.ServeFile(w, r, full)
}
