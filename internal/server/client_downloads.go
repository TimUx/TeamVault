package server

import (
	"log"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/teamvault/teamvault/internal/clients"
)

func (a *API) seedClientDownloads() {
	bundled := clients.ResolveBundledDir()
	target := filepath.Join(a.App.DataDir, "downloads")
	if err := clients.SeedDownloads(bundled, target); err != nil {
		log.Printf("client downloads: %v", err)
	}
	if names := downloadSums.Differing(bundled, target); len(names) > 0 {
		log.Printf("client downloads: not the files shipped with this version: %s (own build? otherwise delete them in %s and restart)",
			strings.Join(names, ", "), target)
	}
}

func (a *API) handleClientDownloads(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	dir := filepath.Join(a.App.DataDir, "downloads")
	m := clients.BuildManifest(dir, a.effectivePublicURL(r))
	p := a.bundle().Policy
	m.Features = clients.IntegrationFeatures{
		CLI:     p.ShowCLIIntegration(),
		Desktop: p.ShowDesktopIntegration(),
	}
	writeJSON(w, http.StatusOK, m)
}
