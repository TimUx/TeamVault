package server

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log"
	"net/http"
	"regexp"
	"runtime"
	"strconv"
	"strings"
)

// writeErr answers with a message for people. msg is a German sentence or a key
// of germanErrors; for a key the answer also carries a fixed code for programs.
// Unexpected errors go through writeInternal instead.
func writeErr(w http.ResponseWriter, status int, msg string) {
	body := map[string]string{"error": msg}
	if text, ok := germanErrors[msg]; ok {
		body["error"], body["code"] = text, errorCode(msg)
	}
	writeJSON(w, status, body)
}

var notCode = regexp.MustCompile(`[^a-z0-9]+`)

func errorCode(msg string) string {
	return strings.Trim(notCode.ReplaceAllString(strings.ToLower(msg), "_"), "_")
}

// writeInternal hides an unexpected error: details of the database or the file
// system belong in the log. The reference connects the two.
func writeInternal(w http.ResponseWriter, err error) {
	writeFailure(w, "Auf dem Server ist ein unerwarteter Fehler aufgetreten.", err)
}

// writeFailure is writeInternal with a sentence that tells what failed.
func writeFailure(w http.ResponseWriter, text string, err error) {
	raw := make([]byte, 4)
	_, _ = rand.Read(raw)
	ref := strings.ToUpper(hex.EncodeToString(raw))
	where := ""
	for skip := 1; skip < 4; skip++ { // the handler, not the helpers here
		pc, _, line, ok := runtime.Caller(skip)
		if !ok {
			break
		}
		name := runtime.FuncForPC(pc).Name()
		name = name[strings.LastIndex(name, ".")+1:]
		if name != "writeInternal" && name != "storeOK" && name != "editBundle" {
			where = name + ":" + strconv.Itoa(line)
			break
		}
	}
	log.Printf("error %s in %s: %v", ref, where, err)
	writeJSON(w, http.StatusInternalServerError, map[string]string{
		"error": text + " Bitte dem Administrator diese Kennnummer nennen: " + ref + ". Sie steht mit den Einzelheiten im Server-Log.",
		"code":  "internal", "ref": ref,
	})
}

// badRequest wraps what a JSON decoder says about a request.
func badRequest(err error) error {
	return errors.New("Die Anfrage ist ungültig (" + err.Error() + ").")
}

// germanErrors translates the fixed messages. TestErrorsAreGerman finds
// messages missing here.
var germanErrors = map[string]string{
	// Login and session
	"account disabled":            "Dieses Konto ist gesperrt. Bitte an einen Administrator wenden.",
	"account is not linked":       "Dieses Konto ist nicht mit SSO verknüpft.",
	"api key scope denied":        "Der API-Key hat dieses Recht nicht.",
	"challenge mismatch":          "Die Bestätigung gehört zu einem anderen Konto. Bitte noch einmal versuchen.",
	"current password incorrect":  "Das bisherige Login-Passwort ist nicht korrekt.",
	"invalid challenge":           "Die Bestätigung ist ungültig oder abgelaufen. Bitte noch einmal versuchen.",
	"invalid credentials":         "Organisation, Benutzername oder Passwort ist nicht korrekt.",
	"invalid login":               "Die Anmeldung ist ungültig oder abgelaufen. Bitte neu anmelden.",
	"invalid totp":                "Der 2FA-Code ist nicht korrekt oder wurde schon benutzt.",
	"invalid totp code":           "Der 2FA-Code ist nicht korrekt. Bitte auch die Uhrzeit des Geräts prüfen.",
	"login expired":               "Die Anmeldung ist abgelaufen. Bitte von vorn beginnen.",
	"not authenticated":           "Sie sind nicht angemeldet, oder Ihre Anmeldung ist abgelaufen. Bitte neu anmelden.",
	"origin check failed":         "Die Anfrage kam von einer fremden Adresse und wurde abgelehnt. Bitte TeamVault direkt öffnen; besteht das Problem weiter, muss ein Administrator die öffentliche URL prüfen.",
	"passkey not found":           "Diesen Passkey gibt es nicht mehr.",
	"passkey verification failed": "Der Passkey wurde nicht akzeptiert.",
	"sso disabled":                "SSO ist für diese Organisation nicht eingeschaltet.",
	"tenant disabled":             "Diese Organisation ist gesperrt. Bitte an einen Administrator wenden.",
	"too many attempts":           "Zu viele Versuche. Bitte eine Minute warten.",
	"too many login attempts":     "Zu viele Anmeldeversuche. Bitte eine Minute warten.",
	"too many open logins":        "Gerade sind zu viele Anmeldungen offen. Bitte in ein paar Minuten erneut versuchen.",
	"totp required":               "Bitte den 2FA-Code eingeben.",
	"totp setup unavailable — bitte erneut einrichten": "Die 2FA-Einrichtung ist abgelaufen. Bitte neu beginnen.",
	"user missing":              "Ihr Konto wurde nicht gefunden. Bitte neu anmelden.",
	"vault onboarding required": "Bitte zuerst den eigenen Vault einrichten.",

	// Rights
	"admin or auditor required":                     "Dafür sind Administrator- oder Auditor-Rechte nötig.",
	"admin required":                                "Dafür sind Administrator-Rechte nötig.",
	"cannot grant platform_admin":                   "Nur ein Plattform-Admin kann diese Rolle vergeben.",
	"cannot modify platform_admin":                  "Nur ein Plattform-Admin kann das Konto eines Plattform-Admins ändern.",
	"forbidden":                                     "Dafür fehlt die Berechtigung.",
	"not available for API keys":                    "Mit einem API-Key ist das nicht möglich. Bitte im Browser anmelden.",
	"not available with an api key":                 "Mit einem API-Key ist das nicht möglich. Bitte im Browser anmelden.",
	"platform_admin required":                       "Das darf nur ein Plattform-Admin.",
	"tenant mismatch":                               "Das gehört zu einer anderen Organisation.",
	"only local login password can be changed here": "Das Login-Passwort dieses Kontos wird nicht in TeamVault verwaltet. Bitte dort ändern, wo es herkommt (LDAP oder SSO).",
	"only local users can reset password here":      "Das geht nur bei lokalen Konten. Das Passwort dieses Kontos verwaltet LDAP oder SSO.",
	"only local users":                              "Das geht nur bei lokalen Konten.",

	// Users, groups and tenants
	"admin username required":            "Bitte einen Benutzernamen für den Administrator angeben.",
	"already initialized":                "TeamVault ist schon eingerichtet.",
	"already onboarded":                  "Der Vault dieses Kontos ist schon eingerichtet.",
	"auth_backend must be local or ldap": "Die Anmeldeart muss lokal oder LDAP sein.",
	"cannot change recovery mode while tenant has secrets (including the trash)": "Der Recovery-Modus lässt sich nur ändern, solange es keine Secrets gibt, auch nicht im Papierkorb.",
	"cannot disable your own account":                                            "Das eigene Konto lässt sich nicht deaktivieren. Das muss ein anderer Administrator tun.",
	"last platform admin":                                                        "Das ist der letzte aktive Plattform-Administrator. Bitte zuerst einen weiteren ernennen, der sich schon einmal angemeldet hat.",
	"cannot disable your own tenant":                                             "Die eigene Organisation lässt sich nicht deaktivieren.",
	"confirm must be REONBOARD when changing recovery mode":                      "Zum Bestätigen bitte genau REONBOARD eingeben.",
	"directory user already has an account":                                      "Für diese Person im Verzeichnis gibt es schon ein Konto.",
	"group not found":                                                            "Diese Gruppe gibt es nicht mehr.",
	"group_id required":                                                          "Bitte eine Gruppe angeben.",
	"invalid id":                                                                 "Die Kennung ist ungültig.",
	"invalid mode":                                                               "Dieser Recovery-Modus ist unbekannt.",
	"invalid recovery_mode":                                                      "Dieser Recovery-Modus ist unbekannt.",
	"invalid role":                                                               "Diese Rolle gibt es nicht.",
	"invalid setup token":                                                        "Der Setup-Token ist nicht korrekt. Er steht im Server-Log.",
	"max 100 usernames per import":                                               "Bitte höchstens 100 Benutzer auf einmal importieren.",
	"name required":                                                              "Bitte einen Namen angeben.",
	"not a group member":                                                         "Diese Person gehört nicht zur Gruppe.",
	"not found":                                                                  "Diesen Eintrag gibt es nicht mehr.",
	"password must be at least 16 characters with uppercase, lowercase, digit, special character, and no umlauts": "Das Passwort braucht mindestens 16 Zeichen mit Großbuchstaben, Kleinbuchstaben, Ziffer und Sonderzeichen und darf keine Umlaute enthalten.",
	"platform policy requires totp":                               "Die Plattform schreibt 2FA vor. Das lässt sich hier nicht abschalten.",
	"postgres storage is not implemented yet; use sqlite or json": "PostgreSQL wird noch nicht unterstützt. Bitte SQLite oder JSON wählen.",
	"recovery_mode must be user_kit or admin_escrow":              "Der Recovery-Modus muss user_kit oder admin_escrow sein.",
	"roles required":       "Bitte mindestens eine Rolle wählen.",
	"setup not completed":  "TeamVault ist noch nicht eingerichtet.",
	"tenant name required": "Bitte einen Namen für die Organisation angeben.",
	"tenant not found":     "Diese Organisation gibt es nicht.",
	"tenant slug must be lowercase alphanumeric with hyphens": "Der Slug darf nur Kleinbuchstaben, Ziffern und Bindestriche enthalten.",
	"unknown user":          "Diesen Benutzer gibt es nicht.",
	"user has no vault key": "Diese Person hat ihren Vault noch nicht eingerichtet.",
	"user not found":        "Diesen Benutzer gibt es nicht mehr.",
	"username required":     "Bitte einen Benutzernamen angeben.",
	"usernames required":    "Bitte mindestens einen Benutzer auswählen.",

	// Secrets and sharing
	"admin capability required":                             "Dafür müssen Sie das Secret verwalten dürfen.",
	"cannot grant capability above own":                     "Sie können keine Rechte vergeben, die Sie selbst nicht haben.",
	"cannot revive revoked envelope":                        "Dieser Person wurde der Zugriff entzogen. Bitte zuerst den Schlüssel des Secrets erneuern, dann neu teilen.",
	"envelope user not in group":                            "Mindestens ein Empfänger gehört nicht mehr zur Gruppe. Bitte neu laden.",
	"envelopes required":                                    "Es fehlt ein Empfänger für das Secret.",
	"envelopes: recipient must be onboarded user in tenant": "Mindestens ein Empfänger hat seinen Vault noch nicht eingerichtet oder ist gesperrt.",
	"id already in use":                                     "Diese Kennung ist schon vergeben. Bitte noch einmal versuchen.",
	"key_version must increase":                             "Der Schlüssel wurde inzwischen erneuert. Bitte das Secret neu öffnen.",
	"key_version must match current secret version":         "Der Schlüssel wurde inzwischen erneuert. Bitte das Secret neu öffnen.",
	"meta missing":                                          "Dieses Secret gibt es nicht mehr.",
	"missing ciphertext":                                    "Der Inhalt dieses Secrets fehlt.",
	"no access envelope":                                    "Sie haben keinen Zugriff auf dieses Secret.",
	"owner envelope required":                               "Der eigene Zugriff auf das Secret fehlt in der Anfrage.",
	"recipient must be onboarded user in tenant":            "Diese Person hat ihren Vault noch nicht eingerichtet oder ist gesperrt.",
	"secret not found":                                      "Dieses Secret gibt es nicht mehr, oder Sie haben keinen Zugriff.",
	"share capability required":                             "Sie dürfen dieses Secret nicht teilen.",
	"share_user_ids: recipient must be onboarded":           "Mindestens ein Empfänger hat seinen Vault noch nicht eingerichtet oder ist gesperrt.",
	"shared secrets require at least one user or group":     "Bitte mindestens eine Person oder Gruppe zum Teilen wählen.",
	"write capability required":                             "Sie dürfen dieses Secret nicht ändern.",

	// Keys and recovery; most of these mean a broken or outdated client
	"argon2 params required":   "Die Angaben zur Schlüsselableitung fehlen. Bitte die Seite neu laden.",
	"corrupt envelope":         "Der gespeicherte Schlüssel ist beschädigt. Bitte an einen Administrator wenden.",
	"corrupt key blob":         "Der gespeicherte Schlüssel ist beschädigt. Bitte an einen Administrator wenden.",
	"challenge":                "Die Bestätigung konnte nicht vorbereitet werden. Bitte noch einmal versuchen.",
	"accept required":          "Bitte annehmen oder ablehnen.",
	"escrow envelope required": "Die Wiederherstellungskopie fehlt. Bitte die Seite neu laden.",
	"escrow public key already set; use replace ceremony":      "Es gibt schon einen Escrow-Schlüssel. Bitte „Ersetzen“ verwenden.",
	"escrow public key not configured":                         "Es ist noch kein Escrow-Schlüssel eingerichtet.",
	"escrow shares unavailable":                                "Die Escrow-Shares sind gerade nicht verfügbar.",
	"invalid ciphertext":                                       "Die verschlüsselten Daten sind unvollständig. Bitte die Seite neu laden.",
	"invalid envelope":                                         "Die verschlüsselten Daten sind unvollständig. Bitte die Seite neu laden.",
	"invalid escrow envelope":                                  "Die Wiederherstellungskopie ist ungültig. Bitte die Seite neu laden.",
	"invalid key":                                              "Der Schlüssel ist ungültig.",
	"invalid nonce":                                            "Die verschlüsselten Daten sind unvollständig. Bitte die Seite neu laden.",
	"invalid public key":                                       "Der öffentliche Schlüssel ist ungültig.",
	"invalid recovery key":                                     "Der Wiederherstellungsschlüssel ist ungültig.",
	"invalid sealed private key":                               "Der verschlüsselte private Schlüssel ist ungültig. Bitte die Seite neu laden.",
	"invalid share":                                            "Der Escrow-Share ist ungültig.",
	"invalid title ciphertext":                                 "Der verschlüsselte Titel ist unvollständig. Bitte die Seite neu laden.",
	"invalid title nonce":                                      "Der verschlüsselte Titel ist unvollständig. Bitte die Seite neu laden.",
	"invalid transfer":                                         "Die Übergabe der Wiederherstellung ist ungültig. Bitte neu beginnen.",
	"new public key required":                                  "Der neue öffentliche Schlüssel fehlt. Bitte die Seite neu laden.",
	"no active replace ceremony":                               "Der Escrow-Schlüssel wird gerade nicht ersetzt.",
	"no escrow copy of the private key for this account":       "Für dieses Konto gibt es keine Wiederherstellungskopie.",
	"no escrow public key to replace":                          "Es gibt noch keinen Escrow-Schlüssel, der sich ersetzen ließe.",
	"no new escrow copy needed":                                "Eine neue Wiederherstellungskopie ist nicht nötig.",
	"no open recovery request":                                 "Es gibt keinen offenen Antrag auf Wiederherstellung.",
	"recovery kit material required":                           "Die Angaben für das Recovery-Kit fehlen. Bitte die Seite neu laden.",
	"signatures required":                                      "Es fehlen Signaturen. Bitte die Seite neu laden.",
	"title and body need the same format":                      "Titel und Inhalt passen nicht zusammen. Bitte den Client aktualisieren.",
	"title and body need the same format, format 2 also an id": "Titel und Inhalt passen nicht zusammen. Bitte den Client aktualisieren.",

	// Settings
	"accounts.google.com accepts every Google account: allowed_domains required": "Bei Google könnte sich sonst jedes Google-Konto anmelden. Bitte erlaubte E-Mail-Domains angeben.",
	"allowed required":                                                       "Bitte angeben, ob die Verbindung erlaubt ist.",
	"api key not found":                                                      "Diesen API-Key gibt es nicht.",
	"backend must be sqlite or json":                                         "Der Speicher muss SQLite oder JSON sein.",
	"backup contains no records":                                             "Das Backup enthält keine Daten.",
	"backup is not encrypted, so its origin cannot be verified":              "Das Backup ist nicht verschlüsselt, seine Herkunft lässt sich nicht prüfen.",
	"backup was altered or belongs to another unlock key":                    "Das Backup wurde verändert oder gehört zu einem anderen Unlock-Keyfile.",
	"bind password required when testing a different LDAP host":              "Der Test geht an einen anderen Server als gespeichert. Bitte das Bind-Passwort neu eingeben.",
	"checksums unavailable":                                                  "Die Prüfsummen sind gerade nicht verfügbar.",
	`confirm must be exactly "MIGRATE"`:                                      "Zum Bestätigen bitte genau MIGRATE eingeben.",
	`confirm must be exactly "RESTORE"`:                                      "Zum Bestätigen bitte genau RESTORE eingeben.",
	"expires_in_days must be between 0 (never) and 3650":                     "Die Gültigkeit muss zwischen 0 (unbegrenzt) und 3650 Tagen liegen.",
	"invalid offline key policy":                                             "Die gespeicherte Offline-Richtlinie ist ungültig. Bitte an einen Administrator wenden.",
	"issuer and client_id required":                                          "Bitte Issuer-URL und Client-ID angeben.",
	"ldap disabled":                                                          "LDAP ist nicht eingeschaltet.",
	"ldap host and base_dn required":                                         "Bitte Host und Base DN der LDAP-Verbindung angeben.",
	"method not allowed":                                                     "Diese Anfrage ist hier nicht möglich.",
	`min_client_version must be empty, "server" or a version such as 1.5.42`: "Die Mindestversion muss leer, „server“ oder eine Version wie 1.5.42 sein.",
	`passkey_required must be empty, "admins" or "all"`:                      "Die Passkey-Pflicht muss leer, „admins“ oder „all“ sein.",
	"provision failed":                                                       "Das Konto konnte nicht angelegt werden. Einzelheiten stehen im Server-Log.",
	"scopes required: read, vault, and/or admin":                             "Bitte mindestens einen Scope wählen: read, vault oder admin.",
	"snapshot contains no tenants":                                           "Das Backup enthält keine Organisation.",
	"snapshot too large":                                                     "Das Backup ist zu groß.",
	"tenant lookup failed":                                                   "Die Organisationen konnten nicht geladen werden. Bitte noch einmal versuchen.",
	"tenant policy unavailable":                                              "Die Richtlinien konnten nicht geladen werden. Bitte noch einmal versuchen.",
}
