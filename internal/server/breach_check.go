package server

import (
	"errors"
	"log"
	"net/http"

	"github.com/teamvault/teamvault/internal/auth/password"
	"github.com/teamvault/teamvault/internal/breach"
)

// Where hash prefixes are looked up. The own list always wins.
const (
	breachOff    = "off"
	breachLocal  = "local"
	breachOnline = "online"
)

func (a *API) breachSource() string {
	if a.leaks.Available() == nil {
		return breachLocal
	}
	if a.bundle().Policy.BreachCheckOnlineEnabled() {
		return breachOnline
	}
	return breachOff
}

// handleBreachRange answers which leaked SHA-1 hashes start with five given
// characters. The browser compares the rest itself.
func (a *API) handleBreachRange(w http.ResponseWriter, r *http.Request) {
	prefix := r.PathValue("prefix")
	var found []string
	var err error
	switch a.breachSource() {
	case breachLocal:
		found, err = a.leaks.Range(prefix)
	case breachOnline:
		found, err = breach.OnlineRange(r.Context(), prefix)
	default:
		writeErr(w, http.StatusNotFound, "Der Abgleich mit Datenlecks ist nicht eingerichtet.")
		return
	}
	if err != nil {
		log.Printf("leak check: %v", err) // never contains the prefix of a single user's password
		writeErr(w, http.StatusBadGateway, "Die Datenleck-Liste ist nicht erreichbar.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"suffixes": found})
}

var errLeakedPassword = errors.New("Dieses Passwort steht in einer Liste bekannter Datenlecks. Bitte ein anderes wählen.") //nolint:staticcheck // shown to the user

// checkNewPassword also refuses leaked login passwords if an own list exists.
// The online service is never asked for them.
func (a *API) checkNewPassword(pw string, names ...string) error {
	if err := password.ValidateLocal(pw, names...); err != nil {
		return err
	}
	leaked, err := a.leaks.Contains(pw)
	if err != nil && !errors.Is(err, breach.ErrNoList) {
		log.Printf("leak check: %v", err) // a broken list must not block password changes
	}
	if leaked {
		return errLeakedPassword
	}
	return nil
}
