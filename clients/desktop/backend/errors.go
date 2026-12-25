package backend

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
)

// UnreachableError means that no usable answer came from the server. Only
// this error may lead to the offline copy being used automatically.
type UnreachableError struct {
	Msg   string
	Cause error
}

func (e *UnreachableError) Error() string { return e.Msg }
func (e *UnreachableError) Unwrap() error { return e.Cause }

// APIError is an answer of the server with an error status.
type APIError struct {
	Status int
	Msg    string
}

func (e *APIError) Error() string { return e.Msg }

var (
	// ErrLocked is returned for every vault operation on a locked session.
	ErrLocked = errors.New("Der Vault ist gesperrt. Bitte entsperren.")

	errNotTeamVault = errors.New("Unter dieser Adresse antwortet kein TeamVault-Server. Bitte die Server-URL prüfen (auch ein Proxy oder eine Anmeldeseite im Netzwerk kann die Ursache sein).")
)

// IsUnreachable reports whether err means "no connection to the server".
func IsUnreachable(err error) bool {
	var u *UnreachableError
	return errors.As(err, &u)
}

// IsUnauthorized reports whether the login session is missing or expired.
func IsUnauthorized(err error) bool {
	var a *APIError
	return errors.As(err, &a) && a.Status == http.StatusUnauthorized
}

// OutdatedError means that this app is older than the server allows.
type OutdatedError struct{ Min string }

func (e *OutdatedError) Error() string {
	return fmt.Sprintf("Diese TeamVault-Version (%s) ist veraltet und nicht mehr zugelassen. Benötigt wird mindestens Version %s.", ClientVersion, e.Min)
}

// IsOutdated reports whether this app must be updated before further use.
func IsOutdated(err error) bool {
	var o *OutdatedError
	return errors.As(err, &o)
}

// ErrorCode is the machine-readable category shown to the frontend.
func ErrorCode(err error) string {
	var key *KeyError
	switch {
	case errors.As(err, &key) && key.Missing: // also if the server was tried first
		return "key_required"
	case errors.As(err, &key):
		return "key_invalid"
	case errors.Is(err, ErrLocked):
		return "locked"
	case IsUnreachable(err):
		return "unreachable"
	case IsUnauthorized(err):
		return "unauthorized"
	case IsOutdated(err):
		return "outdated"
	default:
		return ""
	}
}

// FormatError encodes err for the frontend. It must be a string: the Wails
// runtime passes it to new Error(), which turns an object into
// "[object Object]" and loses the code.
func FormatError(err error) string {
	raw, _ := json.Marshal(map[string]string{"message": err.Error(), "code": ErrorCode(err)})
	return string(raw)
}

func transportError(base string, err error) error {
	host := base
	if u, perr := url.Parse(base); perr == nil && u.Host != "" {
		host = u.Host
	}
	msg := fmt.Sprintf("Der Server %s ist nicht erreichbar. Bitte Netzwerk bzw. VPN prüfen.", host)
	var (
		dns     *net.DNSError
		verify  *tls.CertificateVerificationError
		unknown x509.UnknownAuthorityError
		record  tls.RecordHeaderError
		netErr  net.Error
	)
	switch {
	case errors.As(err, &verify), errors.As(err, &unknown):
		msg = fmt.Sprintf("Dem Zertifikat des Servers %s wird nicht vertraut. Bitte die IT informieren (Firmen-CA installiert, Zertifikat gültig?).", host)
	case errors.As(err, &record):
		msg = fmt.Sprintf("Der Server %s antwortet nicht über HTTPS. Bitte die Server-URL prüfen.", host)
	case errors.As(err, &dns) && !dns.IsTimeout:
		msg = fmt.Sprintf("Die Server-Adresse %s wurde nicht gefunden. Bitte Server-URL und Netzwerk bzw. VPN prüfen.", host)
	case errors.As(err, &netErr) && netErr.Timeout():
		msg = fmt.Sprintf("Der Server %s antwortet nicht (Zeitüberschreitung). Bitte Netzwerk bzw. VPN prüfen.", host)
	}
	return &UnreachableError{Msg: msg, Cause: err}
}

func statusError(path string, status int, body []byte) error {
	detail := apiErrMessage(body, status)
	var api struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(body, &api)
	switch api.Code { // these messages already say what to do
	case "login_wait", "ldap_down", "passkey_required", "password_change_required", "passkey_setup_required", "totp_setup_required":
		return &APIError{Status: status, Msg: detail}
	}
	switch status {
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return &UnreachableError{Msg: fmt.Sprintf("Der TeamVault-Dienst ist derzeit nicht verfügbar (HTTP %d).", status)}
	case http.StatusUnauthorized:
		if path == "/api/auth/login" {
			detail = "Anmeldung fehlgeschlagen: Benutzername, Passwort oder Code ist falsch oder das Konto ist gesperrt."
		} else {
			detail = "Die Anmeldung ist abgelaufen. Bitte erneut anmelden."
		}
	case http.StatusForbidden:
		detail = "Keine Berechtigung für diese Aktion (" + detail + ")."
	case http.StatusTooManyRequests:
		detail = "Zu viele Versuche. Bitte kurz warten und erneut versuchen."
	default:
		detail = fmt.Sprintf("Der Server meldet einen Fehler (HTTP %d): %s", status, detail)
	}
	return &APIError{Status: status, Msg: detail}
}
