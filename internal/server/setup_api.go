package server

import (
	"net/http"
	"strings"

	"github.com/teamvault/teamvault/internal/bootstrap"
	"github.com/teamvault/teamvault/internal/setup"
)

func (a *API) handleSetupStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"initialized":          a.App.Config.Initialized,
		"storage":              map[string]string{"backend": a.App.Config.Storage.Backend},
		"setup_token_required": !a.App.Config.Initialized,
		"setup_token_header":   bootstrap.SetupTokenHeader,
	})
}

func (a *API) handleSetupCommit(w http.ResponseWriter, r *http.Request) {
	if a.App.Config.Initialized {
		writeErr(w, http.StatusConflict, "already initialized")
		return
	}
	var req setup.CommitRequest
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	token := strings.TrimSpace(r.Header.Get(bootstrap.SetupTokenHeader))
	if token == "" {
		token = strings.TrimSpace(req.SetupToken)
	}
	if !bootstrap.SetupTokenValid(a.App.DataDir, token) {
		writeErr(w, http.StatusUnauthorized, "invalid setup token")
		return
	}
	// Serialize setup with other requests, background jobs and store swaps.
	defer a.lockVault()()
	if a.App.Config.Initialized || !bootstrap.SetupTokenValid(a.App.DataDir, token) {
		writeErr(w, http.StatusConflict, "Die Einrichtung ist nicht mehr verfügbar.")
		return
	}
	a.configMu.Lock()
	res, err := setup.Commit(r.Context(), a.App, req)
	a.configMu.Unlock()
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	bootstrap.ClearSetupToken(a.App.DataDir)
	writeJSON(w, http.StatusOK, res)
}
