# TeamVault – Admin Guide

Betrieb und Verwaltung der Instanz. Für den Alltag der Endanwender: [User Guide](user-guide.md).

Für Sicherheitsbewertung und Freigabe: [Technische Sicherheitsdokumentation](security-architecture.md) mit implementierten Verfahren, Speicherorten, Zertifikaten und bekannten Grenzen.

**Entwickler:** Timo Braun · Version der laufenden Instanz: `GET /api/version` oder `teamvault -version` (auch in der Web-UI Sidebar/Footer).

## Inhaltsverzeichnis

- [Rollen](#1-rollen)
- [Erstinstallation](#2-erstinstallation)
- [Admin-UI](#3-admin-ui-nach-vault-entsperren)
- [Docker & Package](#4-docker--package)
- [Backup](#5-backup)
- [Netzwerk & TLS](#6-netzwerk--tls)
- [Troubleshooting](#7-troubleshooting)
- [Weiterführend](#8-weiterführend)

## 1. Rollen

| Rolle (technisch) | Anzeige in der UI | Rechte (Auszug) |
|-------------------|-------------------|-----------------|
| `member` | Mitglied | Vault nur für eigene/geteilte Secrets |
| `tenant_admin` | Organisations-Administrator | User, Gruppen, LDAP (eigenen Tenant), Recovery, Audit (Tenant), Tenant-2FA-Pflicht |
| `platform_admin` | Plattform-Administrator | Instanz: Firmen-CA, Proxy, SMTP, Krypto/Policy, API-Keys, System, Tenants, Migration |
| `auditor` | Auditor (nur Lesen) | Audit-Log einsehen, keine Schreibaktionen |

Der erste User aus dem Setup-Wizard erhält **beide** Admin-Rollen (`tenant_admin` + `platform_admin`).

## 2. Erstinstallation

Ausführlich inkl. One-Liner: [**Installationsanleitung**](install-guide.md).

### 2.1 Voraussetzungen

- **Docker** + Compose v2 und für den Release-Installer **Cosign** oder Go für die Direktinstallation
- Vor Inbetriebnahme [Speicher, HTTPS, Wiederanlauf und Recovery abnehmen](operations-acceptance.md)
- Persistentes Datenverzeichnis / Volume
- Unlock-Keyfile ≥ **32 Byte** hohe Entropie (kein Passwort)

### 2.2 One-Liner

Docker: nur Compose/Env + Unlock-Keyfile (kein Repo-Clone). Go: schlanke Installation mit Release-Binary (kein Repo-Clone). Details: [Installationsanleitung](install-guide.md).

```bash
# Docker (empfohlen)
curl -fsSL https://raw.githubusercontent.com/TimUx/TeamVault/main/scripts/install-docker.sh | bash

# Go (ohne Container)
curl -fsSL https://raw.githubusercontent.com/TimUx/TeamVault/main/scripts/install-go.sh | bash
```

```powershell
# Docker
irm https://raw.githubusercontent.com/TimUx/TeamVault/main/scripts/install-docker.ps1 | iex

# Go
irm https://raw.githubusercontent.com/TimUx/TeamVault/main/scripts/install-go.ps1 | iex
```

### 2.3 Unlock-Key und `.env`

Aus dem Unlock-Key leitet TeamVault getrennte Schlüssel für die Konfiguration, Instanzsicherungen und das Auditprotokoll ab. Für die Entschlüsselung der Tresoreinträge werden zusätzlich die persönlichen Schlüssel benötigt.

**Empfohlen:** Keyfile + `.env` (Compose lädt `.env` automatisch; Key-Bytes nie in die `.env` schreiben).

```bash
cp .env.example .env
mkdir -m 700 -p secrets
openssl rand -out secrets/teamvault_unlock 48
chmod 644 secrets/teamvault_unlock   # Image = nonroot (UID 65532); Verzeichnis bleibt 700
# .env enthält z. B.:
#   TEAMVAULT_UNLOCK_KEY_HOST=./secrets/teamvault_unlock
#   TEAMVAULT_PUBLISH_PORT=8080
#   TEAMVAULT_IMAGE=ghcr.io/timux/teamvault@sha256:b520afe67a84685dfa8567e18e56100bddb84f8ebdbcad9fea2fa2e9666c1973
```

```powershell
Copy-Item .env.example .env
New-Item -ItemType Directory -Force secrets | Out-Null
# openssl rand -out secrets/teamvault_unlock 48
```

| Variable | Verwendung |
|----------|------------|
| `TEAMVAULT_MASTER_UNLOCK_KEY_FILE` | Pfad zum Keyfile (Prod / Go) |
| `TEAMVAULT_MASTER_UNLOCK_KEY` | Nur Dev/Test-Fallback (Key-Bytes in Env) |
| `TEAMVAULT_PUBLISH_PORT` / `TEAMVAULT_UNLOCK_KEY_HOST` | Docker Compose via `.env` |
| `TEAMVAULT_IMAGE` | GHCR-Image mit festem Digest wie im Beispiel oben |
| `TEAMVAULT_PUBLISH_BIND` | Host-Adresse des Ports, Default `127.0.0.1` (nur dieser Rechner) |
| `TEAMVAULT_PULL_POLICY` | Default `missing` (Update nur mit `docker compose pull`) |

### 2.4 Start

```bash
# Docker
docker compose pull && docker compose up -d

# Go: .env laden
set -a; source .env; set +a
go run ./cmd/teamvault
# bzw. ./bin/teamvault nach go build
```

Browser: `/setup` — solange `initialized=false`. Beim ersten Start schreibt die Instanz ein **einmaliges Setup-Token** nach `{data-dir}/setup.token` (Datei 0600) und loggt es auf stderr. Der Wizard und `POST /api/setup/commit` verlangen Header `X-TeamVault-Setup-Token` (oder JSON-Feld `setup_token`). Ohne Token kein Setup-Takeover über den offenen Port (Default `:8080`). Nach erfolgreichem Commit wird die Datei gelöscht.

### 2.5 Setup-Wizard

| Schritt | Inhalt |
|---------|--------|
| Willkommen | Kurzinfo Zero-Knowledge |
| Speicher | SQLite (Standard) oder JSON-Datei |
| Organisation | Erste Organisation + lokaler Admin (Login-Passwort: mindestens 16 Zeichen, Groß-/Kleinbuchstaben, Ziffer, Sonderzeichen, keine Umlaute) |
| Schlüsselschutz | Argon2id für den Tresorschlüssel |
| Wiederherstellung | Persönliches Kit oder Wiederherstellung durch die Administration |
| Abschluss | 2FA-Pflicht und tägliche automatische Backups sind vorausgewählt. |

#### Wiederanlauf bei unterbrochener Einrichtung

Vor dem ersten Speichern kann die Einrichtung mit dem Setup-Token erneut gestartet werden. Danach enthält die verschlüsselte Konfiguration den Auftrag mit festen IDs und dem Hash des Anmeldepassworts. Organisation, Admin-Konto und Audit-Eintrag werden gemeinsam gespeichert. Erst nach erfolgreicher Prüfung der Auditkette wird die Anmeldung freigegeben.

Bei einem Schreibfehler Speicherplatz und Schreibrechte prüfen und den Server mit demselben Datenverzeichnis und Entsperrschlüssel neu starten. Der Server setzt den vorgemerkten Auftrag automatisch fort. Bei abweichenden Daten bricht er ab. Dann den Bestand einschließlich Konfiguration sichern und die Zuordnung von Speicher und Konfiguration prüfen. Keine Dateien löschen oder einen zweiten Admin anlegen.

#### Datenspeicher wählen

![Setup Storage](images/setup-storage.png)

#### Organisation und lokales Administratorkonto

![Tenant & Admin](images/setup-tenant.png)

#### Schutz des Master-Passworts

![Krypto / Argon2id](images/setup-crypto.png)

Mindestwerte: 19456 KiB Memory und 2 Iterationen. Schwächere Werte lehnt TeamVault ab.

#### Zugang wiederherstellen

![Recovery](images/setup-recovery.png)

#### Einrichtung prüfen und abschließen

![Review & Commit](images/setup-commit.png)

Nach dem Commit: Login → **Vault-Onboarding** (Master-Passwort) → App.

## 3. Admin-UI (nach Vault-Entsperren)

In der **Sidebar** unter **Administration** (sichtbar für `tenant_admin` / `platform_admin`; Auditoren nur **Audit**). Die Bereiche **Vault**, **Konto & Sicherheit** und **Administration** sind einklappbar. Administration ist in **Tenant-Administration** und **Plattform-Administration** getrennt; darunter gibt es vier Untergruppen:

| Untergruppe | Menüpunkte |
|-------------|------------|
| **Benutzer & Gruppen** | Benutzer, Gruppen |
| **Verbindungen** | LDAP, SSO (Tenant-Admin); Firmen-CA, Zugriff & Proxy, SMTP (nur Plattform-Admin) |
| **Sicherheit** | Recovery & Escrow, Exportvorgaben und Tenant-2FA-Pflicht (Tenant-Admin); Krypto & Policy, API-Keys (nur Plattform-Admin) |
| **Plattform** | Audit (Tenant-Admin); Tenants & Migration, **System** (nur Plattform-Admin) |

Topbar-Theme nutzt flache Inline-SVG-Icons (kein externes Icon-CDN). Jeder Unterpunkt öffnet den jeweiligen Abschnitt. Storage-Übersicht und Versionsinfo stehen unter **Plattform → System** (nicht mehr oben in jedem Admin-Panel).

### 3.1 Benutzer

![Benutzer (Tabelle)](images/admin-users.png)

![User bearbeiten](images/admin-user-edit.png)

- **Benutzer anlegen** öffnet ein **Modal** (nicht mehr am Seitenende): Auth-Backend (lokal / LDAP), Benutzername, Anzeigename, E-Mail; bei **lokal** Login-Passwort (Policy wie Setup-Admin). LDAP-User ohne Passwort in TeamVault.
- **Ansicht:** Tabelle (Standard), Liste oder Kacheln — Umschalter in der Toolbar
- **Bearbeiten:** Anzeigename, E-Mail, Rollen (deutsche Bezeichnungen in der UI); für lokale User optional neues Login-Passwort (gleiche Policy). Jede Änderung bestätigt der Admin mit dem eigenen 2FA-Code oder Login-Passwort. Ändert sich die E-Mail-Adresse, geht eine Nachricht an die **bisherige** Adresse (mit eingerichtetem SMTP), und das Audit-Log nennt beide Adressen
- Status und Auth-Backend mit **deutschen Labels** (z. B. *Aktiv*, *Lokal*, *LDAP/AD*)
- **LDAP-Verzeichnis** (wenn LDAP aktiv): Verzeichnis durchsuchen und User **vor der ersten Anmeldung importieren** — danach Gruppen zuweisen ohne JIT-Login

![LDAP-User importieren](images/admin-ldap-import.png)

- Disable statt Löschen (LDAP-Sync deaktiviert fehlende Accounts). Das Sperren verlangt eine Rückfrage und eine [erneute Bestätigung](#312-erneute-bestätigung)
- **Schutz vor dem Aussperren:** Das eigene Konto lässt sich nicht deaktivieren. Der letzte aktive Plattform-Admin behält Konto und Rolle, auch beim LDAP-Abgleich (`admin.ldap.sync_kept` im Audit-Log). Gezählt werden nur Konten, die schon benutzt wurden, in aktiven Tenants. Empfohlen sind mindestens zwei Plattform-Admins mit lokalem Konto und 2FA
- **Aktivieren** hebt die Sperre wieder auf, nach Bestätigung mit 2FA-Code oder Login-Passwort. Die Person meldet sich mit den bisherigen Passwörtern an. Secrets, die während der Sperre neu verschlüsselt wurden, müssen neu geteilt werden.
- **Mit LDAP abgleichen** zeigt vor dem Deaktivieren, wer im Verzeichnis fehlt. Fehlen alle oder mindestens drei und mehr als ein Fünftel, sind meist Base DN oder Filter falsch: Der automatische Abgleich sperrt dann niemanden und schreibt `admin.ldap.sync_refused` ins Audit-Log. Sind die Personen wirklich ausgeschieden, den Abgleich von Hand bestätigen.
- **Geteilte Secrets bleiben erhalten**, auch wenn ihr Ersteller gesperrt oder gelöscht wird. Empfänger können sie weiter lesen, bearbeiten und teilen; Admins mit eigenem Schlüssel können sie auch verwalten und löschen. Private Secrets kann ohne Recovery niemand sonst öffnen.
- Nach dem Deaktivieren nennt ein Hinweis die Secrets, auf die der Benutzer Zugriff hatte (Titel nur bei eigenem Zugriff, sonst die Kennung). Dort bitte die Freigabe entfernen und das Passwort ändern; automatisch geht das wegen der Zero-Knowledge-Verschlüsselung nicht.

Kein Zugriff auf Master-Passwort, Private Keys oder Recovery-Kit-Klartext.

**Login-Passwörter, die Sie vergeben, gelten nur einmal.** Beim Anlegen und beim Zurücksetzen muss die Person bei der nächsten Anmeldung im Browser ein eigenes festlegen. Vorher funktionieren auch Desktop und CLI nicht. Auch API-Keys der Person ruhen so lange. Dienstkonten daher einmal im Browser anmelden.

**Passkeys zurücksetzen:** Hat jemand seinen einzigen Passkey verloren, entfernt der Knopf in der Benutzerliste alle Passkeys der Person. Es gelten dieselben Regeln wie beim Zurücksetzen der 2FA.

**2FA zurücksetzen:** Hat jemand sein 2FA-Gerät verloren, entfernt der Knopf in der Benutzerliste die 2FA. Zuerst prüfen, dass die Anfrage wirklich von dieser Person kommt. Der Admin bestätigt mit eigenem 2FA-Code oder Login-Passwort; offene Sitzungen der Person enden, und der Vorgang steht im Audit-Log. Für das eigene Konto geht das nicht, und Organisations-Admins können Plattform-Admins nicht zurücksetzen. Das Master-Passwort bleibt unverändert.

**Wartezeit für die Wiederherstellung (Admin-Escrow):** Setzt ein Admin bei jemandem Login-Passwort, 2FA oder Passkeys zurück, kann dieses Konto erst 48 Stunden danach die Wiederherstellung des Master-Passworts beantragen. So lange hat die Person Zeit, einen unberechtigten Reset zu bemerken: Sie bekommt eine E-Mail (mit eingerichtetem SMTP) und nach der nächsten Anmeldung einen Hinweis. Die Frist lässt sich nicht abkürzen. Bereits gestellte Anträge laufen weiter. Hat jemand Login- und Master-Passwort zugleich vergessen, planen Sie diese zwei Tage ein.

### 3.2 System

Sidebar **Administration → Plattform → System**:

![System & Instanz](images/admin-system.png)

- Storage-Backend, Vault-Gesundheit, LDAP/SMTP-Status
- Produktversion und Commit (SemVer) — ergänzend zu `GET /api/version`

### 3.3 Gruppen

Sidebar **Administration → Benutzer & Gruppen → Gruppen**:

![Gruppen](images/admin-groups.png)

- **Zwei Bereiche:** links aktive User (ziehbar), rechts Gruppen-Karten mit Drop-Zone
- User per **Drag & Drop** in eine Gruppe ziehen; aus Gruppe zurück in den Pool ziehen = Mitgliedschaft entfernen; zwischen Gruppen ziehen = zusätzliche Mitgliedschaft. Ohne Maus: in der Gruppe unter **Mitglied hinzufügen** auswählen, mit **×** am Namen entfernen
- Gruppe anlegen; **Name** und **Beschreibung** in der Karte bearbeiten (Speichern beim Verlassen des Feldes); **Löschen** mit Bestätigung. Die Mitglieder verlieren dabei den Zugriff auf Secrets, die nur über diese Gruppe geteilt sind; danach die Schlüssel dieser Secrets erneuern und die Passwörter im Zielsystem ändern
- Rechte/Sharing bleiben über lokale Zuordnung — **keine** LDAP-Gruppen-Autorisierung
- Secrets können an Gruppen geteilt werden (pro Mitglied eigener Envelope) — siehe User Guide
- **Zugriff ohne Freigabe:** Bis Version 1.7.2 behielt eine Person den Zugriff, wenn ihre Freigabe in der Web-App über die Mehrfachauswahl entfernt wurde. Nach dem Entsperren zeigt ein Hinweis solche Einträge allen, die sie verwalten dürfen; **Zugriff entziehen** verschlüsselt sie neu. Danach die betroffenen Passwörter im Zielsystem ändern.
- **Neue Gruppenmitglieder** erhalten bestehende Gruppen-Secrets nicht automatisch. Eine Person mit dem Recht **Teilen** muss den Zugriff bestätigen (`GET /api/secrets/group-share-gaps` listet die offenen Fälle). Vorher muss der Schlüssel der Person verglichen oder im [Schlüsselverzeichnis](#schlüsselverzeichnis) signiert sein; Grenzen in der [Sicherheitsdokumentation](security-architecture.md#63-vertrauen-in-öffentliche-empfängerschlüssel).

### 3.4 Zugriff & Proxy

Sidebar **Administration → Zugriff & Proxy**:

![Zugriff & Proxy](images/admin-access.png)

Instanzweite Einstellungen für öffentliche URL und Reverse Proxy — unabhängig von Domain, Subdomain oder Unterpfad:

| Feld | Standalone (`:8080`) | Hinter TLS-Proxy |
|------|----------------------|------------------|
| URL-Pfad-Präfix | leer | z. B. `/vault` |
| Öffentliche URL | optional | z. B. `https://storage.firma.de/vault` |
| Proxy-Header vertrauen | aus | **an** |
| X-Forwarded-Prefix | aus | optional |

Änderungen wirken sofort, nach [erneuter Bestätigung](#312-erneute-bestätigung). Env-Variablen `TEAMVAULT_PUBLIC_URL` / `TEAMVAULT_BASE_PATH` / `TEAMVAULT_TRUST_FORWARDED` überschreiben die Admin-Werte (Hinweis in der UI).

**Andere Adresse als die gerade benutzte:** TeamVault nimmt Anmeldungen und Änderungen nur über den Host der öffentlichen URL an. Passt er nicht zur Adresse im Browser, wird nichts gespeichert; für einen geplanten Wechsel den neuen Namen im Dialog eintippen. Kommt danach niemand mehr hinein: [§6.3](#63-unterpfad-domain--reverse-proxy). Details: [§6.3](#63-unterpfad-domain--reverse-proxy).

### 3.5 Firmen-CA

Sidebar **Administration → Firmen-CA**:

![Firmen-CA](images/admin-trust.png)

- Instanzweites Root-/Zwischen-CA-Bundle (PEM), verschlüsselt in der Config
- Wird für **LDAPS**, **SMTP** und künftige TLS-Clients (interne Dienste) verwendet
- Behebt `certificate signed by unknown authority` bei eigener PKI, ohne die Prüfung zu deaktivieren
- PEM-Datei hochladen oder einfügen; **CA speichern** / **Zertifikat entfernen**

### 3.6 LDAP / AD

Sidebar **Administration → LDAP**:

![LDAP](images/admin-ldap.png)

- Optional, **nur Login-Bind** (nie Autorisierung)
- Felder: Host, Port, Base DN, Bind DN/Passwort, User-Filter
- **Verschlüsselung:** LDAPS (üblich Port 636) oder StartTLS (üblich Port 389). Der Hostname muss zum Zertifikat (CN/SAN) passen.
- **Ohne Verschlüsselung** gehen alle Anmeldepasswörter im Klartext durchs Netz. TeamVault speichert und testet eine solche Verbindung nicht mehr. Bestehende arbeiten nach dem Update weiter, lassen sich aber nur verschlüsselt neu speichern; Plattform-Admins sehen einen Hinweis über dem Vault. Geht es übergangsweise nicht anders, `TEAMVAULT_LDAP_ALLOW_PLAINTEXT=1` setzen.
- **Plattform-Admins** möglichst als lokale Konten mit 2FA führen. Meldet sich einer über LDAP an, kann der Tenant-Admin dieser Organisation die LDAP-Verbindung nicht mehr ändern. Prüfen Sie die Verbindung, bevor Sie einem LDAP-Konto diese Rolle geben: Wer den LDAP-Server betreibt, kann sich als dieses Konto anmelden. Hat die Organisation eine eigene Verbindung, zeigt TeamVault den Server an und fragt nach.
- TLS-Vertrauen über die zentrale Firmen-CA (nicht hier hochladen); Hinweis zeigt, ob eine CA hinterlegt ist
- **TLS-Zertifikatsfehler ignorieren:** unsichere Notlösung, wenn keine CA hinterlegt werden kann (Hostname und Signatur werden nicht geprüft).
- **Folge für Admin-Escrow:** Wer Server, Port, Verschlüsselung, Base DN oder Filter ändert oder LDAP wieder einschaltet, kann 30 Tage lang keine Wiederherstellung von LDAP-Konten ohne TeamVault-2FA freigeben. Das muss ein anderer Admin tun. Bind-Konto und Name der Verbindung sind davon nicht betroffen.
- Test-Bind (nutzt die aktuellen Formularwerte, auch ungespeicherte), Speichern, LDAP-Sync (fehlende → lokal disabled)
- **Kein Passwort-Reuse gegen fremde Hosts:** Weicht Host, Port oder Bind-DN vom gespeicherten Stand ab oder wird TLS oder die Zertifikatsprüfung abgeschaltet, muss das Bind-Passwort beim Test **und beim Speichern** neu eingegeben werden. Leer oder `***` fällt dann nicht auf das gespeicherte Passwort zurück. Tenant-LDAP-Save übernimmt nicht das globale Bind-Passwort.
- **Vorab-Import:** Unter **Benutzer** → Block *LDAP-Verzeichnis* Verzeichnis durchsuchen (`GET /api/admin/ldap/users`) und ausgewählte Accounts importieren (`POST /api/admin/ldap/users/import`) — Gruppenzuweisung ohne vorherigen JIT-Login
- Just-in-Time bleibt möglich: erster erfolgreicher LDAP-Login legt lokalen User an (`auth_backend=ldap`), falls noch nicht importiert. Die Benutzer-ID wird aus dem vollständigen DN gebildet; ein vorhandenes Konto wird dabei nie überschrieben
- **Globale Verbindung:** Sie gilt für Mandanten ohne eigene Verbindung, denen ein `platform_admin` das zentrale LDAP erlaubt hat (**Tenants & Migration**, Knopf **Zentrales LDAP erlauben/sperren**), und ist nur durch `platform_admin` änderbar. Neue Mandanten haben die Erlaubnis nicht; beim Update behalten alle vorhandenen sie. Mit der Erlaubnis kann sich jede Person, die der Verzeichnisfilter zulässt, bei diesem Mandanten anmelden und wird dort Mitglied. Nach dem Update deshalb die Liste durchgehen und die Erlaubnis entziehen, wo sie nicht gewollt ist. Beim Sperren werden die LDAP-Benutzer des Mandanten abgemeldet; bereits angelegte Konten bleiben bestehen. Speichert ein `tenant_admin` LDAP-Einstellungen, betrifft das ausschließlich den eigenen Mandanten
- **Nach dem Update von 1.5.42 oder älter prüfen:** (1) Zeigt die globale Verbindung noch auf den richtigen Server? Bis 1.5.42 konnte ein `tenant_admin` sie über die API überschreiben. (2) Fehlen LDAP-Benutzer oder müssen sie sich unerwartet neu einrichten? Bis 1.5.42 konnten sich Benutzer mit gleichem DN-Anfang (z. B. gleichem Vornamen) ein Konto teilen und dessen Schlüssel überschreiben; diese lassen sich nur aus einem Backup wiederherstellen

#### LDAP-Anmeldung eingrenzen

Bei mehreren Organisationen zuerst das Kürzel unter **Organisation angeben** eintragen. Das ist bei einem eigenen Verzeichnis vor der ersten Anmeldung erforderlich und hilft auch bei gleichnamigen Konten in verschiedenen Organisationen. TeamVault probiert das Passwort nicht automatisch bei allen Verzeichnissen aus.

Im Audit-Log der betroffenen Organisation nach `auth.login_failed` zum Zeitpunkt des Versuchs suchen. Die Login-Seite bleibt bei fehlendem Treffer und abgelehntem Benutzer-Bind bewusst allgemein. Bei unbekannten Konten wird der eingegebene Name nicht im Audit gespeichert. Ohne eindeutige Organisationszuordnung kann ein Eintrag fehlen.

| Grund | Was prüfen? |
|---|---|
| `ldap_not_found` | Die Suche ergab keinen Treffer. Base DN, Suchrechte des Dienstkontos und den Benutzer-Filter für den eingegebenen Namen prüfen. Für einen AD-Kurznamen kommt etwa `(sAMAccountName=%s)` infrage. |
| `ldap_bind_rejected` | Der Verzeichnisdienst hat den Benutzer-Bind abgelehnt. Kontostatus, Anmeldeformat und serverseitige Meldung am tatsächlich verwendeten LDAP-Server zum selben Zeitpunkt prüfen. Bei direktem Bind ohne Dienstkonto verwendet TeamVault bei gesetzter Base DN für Kurznamen `uid=<Name>,<Base DN>`. |
| `ldap_error` | Die Suche ist fehlgeschlagen. Suchbasis, Filter und Eindeutigkeit des Treffers prüfen. |
| `ldap_down` | Erreichbarkeit, TLS-Vertrauen und Dienstkonto prüfen. Bei wechselnden Verzeichnisservern die betroffenen Server und Uhrzeiten abgleichen. |
| `password` oder `ldap_off` | Das Anmeldeverfahren des bestehenden TeamVault-Kontos und die LDAP-Freigabe der Organisation prüfen. |

Der **Test-Bind** prüft die Verbindung und gegebenenfalls das Dienstkonto. Für die Benutzeranmeldung folgen je nach Konfiguration noch die Suche und die Prüfung des Benutzerpassworts. Für die Diagnose reichen Uhrzeit, Version, Organisationszuordnung und Fehlergrund. Keine Passwörter oder Bind-Geheimnisse weitergeben.

#### Single Sign-on (OpenID Connect)

Sidebar **Administration → SSO**. Gilt nur für den eigenen Mandanten und ersetzt nur das Login-Passwort: Master-Passwort, Rollen und TeamVault-2FA bleiben unverändert.

1. Beim Anbieter (z. B. Entra ID, Keycloak, Authentik, Google Workspace) eine **Web-Anwendung** mit Authorization-Code-Flow anlegen und die angezeigte **Redirect-URI** eintragen. Stimmt die Adresse nicht, zuerst unter **Zugriff & Proxy** die öffentliche URL setzen.
2. **Issuer-URL**, **Client-ID** und **Client-Secret** eintragen → **Verbindung testen** → **Aktiv** → **SSO speichern**.
3. In einem privaten Fenster einmal anmelden. Client-ID und Secret prüft erst diese echte Anmeldung.

| Einstellung | Bedeutung |
|---|---|
| **Unbekannte Personen … anlegen** | Aus: Nur verknüpfte Benutzer können sich anmelden. An: Wer beim Anbieter zugelassen ist, bekommt ein Konto als Mitglied. Den Kreis der Personen beim Anbieter begrenzen |
| **Nur diese E-Mail-Domains** | Verlangt eine vom Anbieter **bestätigte** Adresse (`email_verified`). Für `accounts.google.com` Pflicht. Entra ID liefert `email_verified` in der Regel nicht; dort das Feld leer lassen und die Personen in Entra zuweisen |
| **Claim für den Benutzernamen** | Nur für neue Konten. Standard: `preferred_username`, sonst `email` |

- **Bestehende Benutzer** (lokal oder LDAP) verknüpfen SSO selbst unter **Konto & Sicherheit → Passwörter & 2FA → SSO**. Ein gleicher Name reicht bewusst nicht.
- **Entra ID:** Issuer ist `https://login.microsoftonline.com/<Mandanten-ID>/v2.0`. Damit Konten ohne 2FA heikle Änderungen über SSO bestätigen können, den optionalen Claim `auth_time` zum ID-Token hinzufügen. Alternativ richten diese Personen TeamVault-2FA ein.
- **Anbieterwechsel:** Eine neue Issuer-URL macht alle Verknüpfungen ungültig, je nach Anbieter auch eine neue Client-ID.
- **Desktop-App und CLI** melden sich mit Benutzername und Passwort an, nicht über SSO. Dafür unter **Benutzer** ein Login-Passwort setzen; ein durch SSO angelegtes Konto wird dadurch lokal und bleibt verknüpft. Dasselbe hilft, wenn der Anbieter ausfällt.
- **Austritt:** Benutzer auch in TeamVault sperren. Laufende Sitzungen, Passkeys und Login-Passwort gelten sonst weiter.

### 3.7 SMTP

Sidebar **Administration → SMTP**:

![SMTP](images/admin-smtp.png)

- Outbound-Mail (Einladungen/Hinweise je nach Ausbau)
- Host, Port, From, Credentials. Wer Host, Port oder Benutzername ändert oder TLS ausschaltet, muss das Passwort neu eingeben. So lässt sich das gespeicherte Passwort nicht an einen fremden Server leiten.
- **SMTP testen** schickt eine Testmail an die eigene E-Mail-Adresse, mit denselben Einstellungen wie echte Mails. Schlagen TLS, Anmeldung oder Versand fehl, erscheint die Fehlermeldung des Mailservers. Zuerst speichern; der Test geht auch, solange der Versand noch ausgeschaltet ist.
- SMTP-TLS nutzt dieselbe Firmen-CA
- Mit aktiviertem TLS muss der Mailserver STARTTLS anbieten, sonst wird nichts gesendet (bis 1.5.42 ging die Mail dann unverschlüsselt hinaus)

### 3.8 Krypto & Policy

Sidebar **Administration → Krypto & Policy**:

![Krypto & Policy](images/admin-crypto.png)

- Argon2-Defaults / Presets für neue Onboardings. Mindestens 19456 KiB Memory und 2 Iterationen; ist noch ein schwächerer Wert gespeichert, gilt für neue Schlüssel der Standard (64 MiB, 3 Iterationen).
- Bestehende Konten mit schwächeren Werten lassen sich weiter entsperren. Sie erhalten die aktuellen Werte, sobald die Person ihr Master-Passwort ändert oder ihre Schlüssel erneuert.
- TOTP-Pflicht auf **Plattform-Ebene** (erzwingt 2FA für alle Tenants)
- Wenn Plattform-TOTP aus ist: Tenant-Admins können die 2FA-Pflicht je Tenant unter **Recovery & Escrow** individuell aktivieren/deaktivieren.
- Die 2FA-Pflicht (Plattform oder Tenant) gilt **sofort, auch für bereits angemeldete User** und gemerkte Anmeldungen. Wer noch kein 2FA hat, sieht beim nächsten Zugriff einen Hinweis und richtet es im Browser ein; bis dahin ist alles andere gesperrt, auch in Desktop und CLI. Nicht gespeicherte Eingaben gehen dabei verloren. API-Keys sind nicht betroffen. Neue User richten zuerst 2FA und danach ihr Master-Passwort ein.
- **Bestehende Installationen** behalten beim Update ihre Einstellungen. Plattform-Admins sehen über dem Vault einen Hinweis, wenn die 2FA-Pflicht oder automatische Backups fehlen, das letzte automatische Backup fehlschlug oder eine LDAP-Verbindung unsicher ist.
- **Zu den Einstellungen** öffnet bei fehlenden Backups direkt **Krypto & Policy → Policy** und setzt den Fokus auf das Backup-Intervall. Bei einem fehlgeschlagenen Backup öffnet sich **Tenants & Migration → Instanz-Backup** mit der Fehlermeldung. Bei mehreren Warnungen hat jede ein eigenes Ziel.
- **Anmeldung nur mit Passkey** (Standard: freiwillig): für Administratoren oder alle Benutzer. Wer noch keinen Passkey hat, richtet ihn bei der nächsten Anmeldung ein.
  - Betroffene können Desktop und CLI nicht mehr nutzen, denn diese kennen keine Passkeys. API-Keys und SSO bleiben möglich.
  - Voraussetzung sind HTTPS und eine funktionierende Passkey-Anmeldung. Vorher mit dem eigenen Konto testen.
  - Ausgesperrt? Server mit `TEAMVAULT_IGNORE_PASSKEY_POLICY=1` starten, Policy ändern, Variable wieder entfernen.
- **Datenlecks:** siehe unten.
- **Offline-Vault-Cache erlauben:** Opt-in für clientseitige Offline-Kopien (Lebensdauer siehe Firmen-Policies unten). STANDARD verlangt Master-Passwort und Software-Key; im Web sind außerdem HARDWARE (FIDO2-PRF) und COMBINED (Software-Key und FIDO2) wählbar. Ältere master-only Kopien müssen neu synchronisiert werden. Aus verhindert neue Kopien oder Updates; bereits kopierte Caches können nicht aus der Ferne gesperrt werden.
- **Offline-Mindestanforderung:** Auf Plattform-Ebene sind Benutzerwahl, Software-Key, FIDO2-Key oder beide gemeinsam einstellbar. Tenant-Admins können unter **Recovery & Escrow** zusätzliche Faktoren verlangen; Plattform- und Tenant-Vorgaben werden vereinigt. Beispiel: Plattform verlangt Software, Tenant verlangt FIDO2 → nur COMBINED ist zulässig. Die WebUI lässt nur zulässige Profile zu und prüft die aktuelle Vorgabe vor dem Speichern erneut.
- Der aktuelle Desktop-Client unterstützt nur STANDARD und verweigert Offline-Sync, wenn FIDO2 vorgeschrieben ist. Aktualisierte Clients verweigern den Sync auch bei fehlender oder unbekannter Schlüsselrichtlinie; Server und Clients müssen daher gemeinsam aktualisiert werden. Ältere oder manipulierte Clients können Vorgaben ignorieren; der Server kann ein lokales Speichern bereits autorisierter Ciphertexts nicht verhindern. FIDO2 wird nicht hardware-attestiert. Bereits kopierte Caches und die clientseitige TTL sind kein manipulationssicherer Fernentzug. Desktop-FIDO2, TPM, Offline-TOTP sowie Richtlinien für zugelassene Clienttypen sind noch nicht implementiert.

![Firmen-Policies](images/admin-policy.png)

- **Firmen-Policies** im Tab **Policy** (gelten für alle Mandanten, nur `platform_admin` kann sie ändern; Benutzer und Mandanten-Admins sehen sie, können sie aber nicht verstellen):

  | Einstellung | Standard | Bereich | Web | Desktop |
  |---|---|---|---|---|
  | Lokale Offline-Daten löschen, wenn nicht synchronisiert seit | 30 Tage | 1–365 | ja | ja |
  | Zwischenablage leeren nach | 12 s | 5–300 | ja¹ | ja |
  | Vault sperren nach Inaktivität | 5 min | 1–1440 | ja | ja |
  | Beim Minimieren sperren | an | | nicht erkennbar | ja² |
  | Bei Standby und Sperren des Arbeitsplatzes sperren | an | | nur Standby | ja |
  | Drucken verhindern | an | | ja | ja |
  | SSH-Agent: Schlüssel nach dem Sperren nutzbar | 0 (aus) | 0–480 min | – | nur Windows³ |

  ¹ Die Web-App vergleicht nach Fristablauf bei aktivem Fenster den aktuellen Text mit einem kurzzeitig im Arbeitsspeicher gehaltenen Prüfwert. Sie leert nur bei Übereinstimmung und bereits erteilter Leseberechtigung. Fehlt diese, erscheint eine Aufforderung zum manuellen Leeren. Bei Fokusverlust verzögert sich die Prüfung. Browser bieten keine atomare Operation für Vergleich und Löschen. Identische Kopien und Änderungen im kurzen Zeitfenster dazwischen lassen sich nicht sicher unterscheiden. Verlauf und Synchronisierung der Zwischenablage separat regeln.
  ² Unter nativem Wayland meldet der Fenstermanager das Minimieren nicht; dort greift die Inaktivitätssperre.
  ³ Mit einem Wert über 0 können Benutzer SSH-Schlüssel für PuTTY und kompatible Programme freigeben ([Desktop Guide](desktop-guide.md#ssh-agent-für-putty-windows)). Die Frist lockert die Sperre bewusst: Nach Inaktivität oder Minimieren ist der Vault gesperrt, freigegebene Schlüssel bleiben aber so lange nutzbar. Bei Arbeitsplatzsperre, Standby, manuellem Sperren und Abmelden entfernt der Client sie sofort.
- **Firmenstandard eintragen** füllt die Maske mit 5 min / 12 s / allen Sperren; danach speichern. **Bestehende Installationen** behalten beim Update ihren gespeicherten Inaktivitätswert (früher 15 min), bis er hier geändert wird.
- Die Löschfrist zählt ab der letzten Synchronisierung. Eine Verkürzung gilt auch für vorhandene Kopien, sobald der Client die Policy abgerufen hat; eine Verlängerung verlängert vorhandene Kopien nicht. Gelöscht wird, wenn ein Client läuft (beim Start und stündlich) — ein ausgeschaltetes Gerät löscht beim nächsten Start.
- Die Policies werden von den Clients durchgesetzt. Ein manipulierter oder alter Client kann sie umgehen; Server und Clients daher gemeinsam aktualisieren und veraltete Clients sperren (nächster Punkt).
- **Veraltete Clients sperren** (Standard: aus): Der Server lehnt Clients unterhalb der gewählten Version ab, bei der Anmeldung und bei jedem weiteren Zugriff.

  | Auswahl | Wirkung |
  |---|---|
  | Nein | Alle Versionen zugelassen |
  | Unterhalb einer Mindestversion | Empfohlen: nach sicherheitsrelevanten Updates anheben, auf jeden Fall nach dem Wechsel von v1.6.11 oder älter: Diese Clients können neu gespeicherte Einträge nicht öffnen. Höchstens die Serverversion |
  | Alles unterhalb der Serverversion | Nach jedem Server-Update müssen alle Clients sofort nachziehen |

  - Gesperrte Clients zeigen „Update erforderlich“ mit dem Download vom eigenen Server; die Web-UI bittet um Neuladen. Der Desktop merkt sich die Vorgabe und öffnet dann auch die Offline-Kopie nicht mehr. Clients bis 1.5.41 melden keine Version, gelten immer als veraltet und zeigen nur die Fehlermeldung; ihre Offline-Kopie bleibt bis zum Ablauf der Löschfrist lesbar.
  - **Vor dem Anheben prüfen**, ob die neue Version überall verfügbar ist.
  - **Alte Einträge umstellen:** Einträge aus v1.6.11 oder älter haben ein schwächer geschütztes Format. Steht die Mindestversion auf 1.7.0 oder höher, stellt die Web-App sie nach dem Entsperren selbst um, jeweils bei Personen mit Schreibrecht. Vorher das Datenvolume sichern (§4.2). Inhalt, Freigaben und Änderungsdatum bleiben gleich. Wie viele noch fehlen und wessen Einträge niemand Aktives umstellen kann, steht unter der Einstellung.
    Hat jemand einen solchen Eintrag gerade geöffnet, kann das Speichern einmal mit „inzwischen geändert“ scheitern; dann neu öffnen. Einträge im Papierkorb folgen erst nach dem Wiederherstellen.
  - **Clients bis v1.6.11 können nichts mehr speichern**, auch ohne Mindestversion. Eigene Skripte müssen Einträge in Format 2 schreiben (`docs/security-architecture.md`).
  - **Secrets ändern oder rotieren** können nur Clients, die den Stand mitsenden, auf dem die Änderung beruht (`base_revision`, aus `revision` beim Lesen). Clients bis 1.5.42 und eigene Skripte ohne diese Angabe erhalten den Fehler 428, gespeichert wird dann nichts.
  - **API-Keys ohne Versionsangabe** (eigene Skripte, CLI bis 1.5.41) bleiben zugelassen und erscheinen je Key einmal täglich als `client.version.missing` im Audit-Log. Mit **Auch API-Keys ohne Versionsangabe sperren** werden sie abgelehnt; Skripte senden dann den Header `X-TeamVault-Client: script/<Version>`.
  - Die Versionsangabe ist nicht fälschungssicher. Die Sperre schützt vor Fehlern in alten Clients, nicht vor Angreifern.
  - Auf einem Server ohne Release-Versionsnummer (`dev`, z. B. das Image `latest` nach einem Push auf `main`) ist die Sperre unwirksam. Produktiv ein Release-Image festlegen (§ 4).
- **Admins sehen in der Liste nur Secrets, auf die sie selbst Zugriff haben** (`admin_secrets_envelope_only`): Wenn aktiv, sehen Tenant-Admins in der Secret-Liste nur Einträge, für die sie selbst ein Envelope haben (Inventar-Metadaten anderer Secrets ausgeblendet). Default: aus — Admins sehen alle Secret-Metadaten (IDs, Title-Ciphertext), Klartext bleibt Zero-Knowledge-geschützt.

**Aufbewahrung, Nur-Lesen und Backups** (gleiches Formular, gilt für alle Mandanten):

| Einstellung | Standard | Wirkung |
|---|---|---|
| Freigaben „Nur lesen“ erlauben | aus | Bietet das Recht beim Teilen an. Bestehende Freigaben ändern sich nicht |
| Papierkorb leeren nach | 30 Tage | Danach löscht der Server endgültig |
| Frühere Versionen je Secret | 10 | 0 schaltet den Verlauf ab. Weniger löscht überzählige Versionen sofort |
| Automatisches Instanz-Backup | Neuinstallation: 24 h, sonst aus | Abstand in Stunden, z. B. 24 |
| Backups aufbewahren | 7 | Ältere automatische Backups werden gelöscht |

### 3.9 Client-Integrationen

Sidebar **Administration → Client-Integrationen** (nur Plattform-Administratoren):

![Client-Integrationen](images/admin-clients.png)

- **CLI-Integration** und **Desktop-App** steuern, welche Client-Downloads in **Konto & Sicherheit → Clients** und in der Hilfe angezeigt werden.
- Sind alle Optionen deaktiviert, wird der Menüpunkt **Konto → Clients** vollständig ausgeblendet; die direkten Artefakte unter `/downloads/` bleiben für IT unabhängig davon erreichbar.
- Änderungen mit **Client-Einstellungen speichern** übernehmen. Bereits installierte Clients werden dadurch nicht entfernt oder deaktiviert.

### 3.10 Escrow & Shamir

Mit **Admin-Escrow** können ein Admin und mehrere Verwahrer gemeinsam bei einem vergessenen Master-Passwort helfen. Der Browser verschlüsselt dafür eine Kopie des persönlichen Vault-Schlüssels für den Escrow-Schlüssel. Dessen private Anteile (Shares) liegen verschlüsselt in den Vaults der Verwahrer. Genügend Anteile zusammen ermöglichen den Zugriff auf alle hinterlegten Vaults. Escrow ersetzt kein Instanz-Backup.

#### Bestehende Organisation auf Admin-Escrow umstellen

1. **Vorbereiten.** Vor dem Wechsel ein aktuelles Instanz-Backup prüfen und das Unlock-Keyfile getrennt sichern. Die Benutzer über den neuen Zugriff und den Fingerabdruckvergleich informieren. Für vollständige Abdeckung mindestens zwei einsatzfähige Admins und mehr Verwahrer als nötige Anteile einplanen, beispielsweise drei von fünf. Während der Umstellung die aktualisierte Web-App verwenden.
2. **Recovery & Escrow → Recovery-Modus.** Aktive Secrets und Einträge im Papierkorb werden getrennt gezählt. **Escrow erlauben** zeigt die gespeicherte Erlaubnis an. Im Kit-Modus ändert die Erlaubnis allein das Wiederherstellungsverfahren nicht. Bei Auswahl von **Admin-Escrow** ist sie verpflichtend.
3. **Admin-Escrow** wählen, `MIGRATE` eingeben, **Admin-Escrow einrichten** anklicken und die Identität bestätigen. Die Umstellung betrifft nur diese Organisation. Vaults, Kontostatus, Schlüsselverzeichnis, Freigaben, Einträge, Versionen und Papierkorb bleiben erhalten. Es ist keine Neueinrichtung erforderlich. Im Audit erscheint `tenant.escrow_migration`.
4. **Escrow-Schlüssel** öffnen, den Schlüssel wie unten beschrieben erzeugen und alle Zusagen abwarten. Bei Ablehnung bleiben vorhandene Kits nutzbar. Neue Konten erhalten ab dem Moduswechsel kein persönliches Kit. Bis zur Hinterlegung ist für sie keine Wiederherstellung möglich.
5. **Hinterlegen.** Bestehende Benutzer entsperren ihren Vault online im Browser, wählen **Prüfen und hinterlegen**, prüfen den Fingerabdruck und bestätigen die Hinterlegung. Erst mit dem Speichern der verschlüsselten Kopie endet die Nutzung des jeweiligen Kits in dieser Installation. Ein Abbruch lässt das Kit gültig. Im Audit steht `escrow.deposit` mit `kit_replaced`. Bei einem normalen Master-Passwortwechsel vor der Hinterlegung das neu erzeugte Kit sichern.
6. **Kontrollieren.** Mit **Aktualisieren** den Stand prüfen. Erst wenn alle aktiven Vaults hinterlegt sind, ist die Umstellung für sie vollständig. Die Wiederherstellung an einem Testkonto erproben. Deaktivierte Konten nach erneuter Aktivierung gesondert prüfen.

| Anzeige | Bedeutung und nächster Schritt |
|---|---|
| Deaktiviert | Die Organisation verwendet persönliche Kits. |
| Schlüssel fehlt / Zustimmungen offen | Schlüssel erzeugen oder auf alle Verwahrer warten. Bei einem Ersatz bleibt währenddessen der bisherige Schlüssel für bestehende Hinterlegungen nutzbar. |
| Hinterlegung läuft | **Vaults hinterlegt** und **Hinterlegung offen** beziehen sich auf aktive, eingerichtete Vaults und den aktuellen Schlüssel. Persönliche Kits bleiben bei ausstehender Migration gültig. Für den Wechsel braucht jede Person einen anderen Admin und ausreichend andere Verwahrer. |
| Eingeschränkt | Die Hinterlegungen sind vollständig, doch einzelnen Konten fehlen ein weiterer Admin oder genügend andere Verwahrer. |
| Zu wenige Verwahrer / Alter Schlüssel | Verfügbarkeit der Verwahrer prüfen oder die Ablösung des bisherigen Schlüssels planen. |
| Betriebsbereit | Alle erfassten Vaults sind hinterlegt. Die konkrete Freigabe hängt zusätzlich von der Verfügbarkeit und Berechtigung der Beteiligten ab. |

**Rückwechsel:** `REONBOARD` ist ein Zurücksetzen. Sobald aktive Secrets oder Einträge im Papierkorb vorhanden sind, sperren Oberfläche und Server den Rückwechsel. Bei leerer Organisation verwirft er alle Vault-Schlüssel, Escrow-Anteile, laufenden Wiederherstellungsanträge und das Schlüsselverzeichnis. Alle Benutzer müssen ihren Vault neu einrichten. Für eine Migration zu Admin-Escrow keine Einträge löschen.

#### Escrow-Schlüssel erzeugen

1. Zuerst richten die künftigen Verwahrer ihren Vault ein. Das geht auch ohne Escrow-Schlüssel, eine Wiederherstellung ist bis dahin aber nicht möglich.
2. **Recovery & Escrow → Escrow-Schlüssel:** Verwahrer auswählen und festlegen, wie viele Shares nötig sind (mindestens 2, Vorgabe aus der Plattform-Policy). Verwahrer müssen keine Admins sein.
3. **Escrow-Schlüssel erzeugen.** Die Ansicht zeigt den Fingerabdruck des Schlüssels und wie viele Vaults noch nicht dafür hinterlegt sind.
4. **Verwahrer nehmen an.** Jede ausgewählte Person sieht nach dem Entsperren einen Hinweis und bestätigt mit 2FA-Code oder Login-Passwort. Der Schlüssel gilt erst, wenn alle angenommen haben. Lehnt jemand ab, wird er verworfen und Sie wählen neu. Reagiert jemand nicht: **Neuen Schlüssel zurückziehen**. Wer den Schlüssel erzeugt und selbst Verwahrer ist, hat damit schon angenommen.
5. **Fingerabdruck weitergeben**, persönlich, am Telefon oder als Aushang, nicht über TeamVault. Nach dem Entsperren in der Web-App bittet TeamVault jede Person, ihn einmal je Gerät zu vergleichen. Bei der Migration eines persönlichen Kits muss die Person zusätzlich die Hinterlegung bestätigen. Führt die Organisation ein Schlüsselverzeichnis, signiert ein Admin mit Signierrecht den Escrow-Schlüssel mit (beim Erzeugen automatisch, sonst **Vergleichen und signieren**). Wer das Verzeichnis bestätigt hat, wird dann nicht mehr gefragt.

- **Meldet sich jemand wegen dieser Frage, ohne dass Sie einen Schlüssel erzeugt haben, nicht bestätigen lassen** und das Audit-Log sowie den Zugriff auf Server und Datenbank prüfen.

- **Jeder Verwahrer muss eine andere Person sein.** TeamVault prüft nur, dass es verschiedene Konten sind. Wer zwei Konten hat, kann zwei Shares halten. Alle Benutzer sehen deshalb die Namen der Verwahrer, wenn ihr Vault hinterlegt wird, und sollen bei Unbekannten nachfragen.
- **Mehr Verwahrer als nötige Shares wählen**, zum Beispiel 3 von 5. Vergisst ein Verwahrer selbst das Master-Passwort oder wird das Konto deaktiviert, fällt dessen Share aus. Sind zu wenige übrig, lässt sich niemand mehr wiederherstellen und der Schlüssel auch nicht mehr ersetzen. TeamVault warnt vorher.
- Vor dem Deaktivieren oder Löschen eines Verwahrers den Escrow-Schlüssel ersetzen.
- Den Schlüssel erzeugt der Browser eines Admins. Mit manipulierter Software könnte diese Person ihn abgreifen. Erzeugen Sie ihn deshalb am besten zu zweit an einem vertrauenswürdigen Gerät.

#### Escrow-Schlüssel ersetzen

1. **Ersetzen und Shares anfragen.** TeamVault zeigt einen Prüfcode, die Anfrage gilt 24 Stunden (ein Neustart des Servers beendet sie).
2. Die Verwahrer sehen nach dem Entsperren einen Hinweis, fragen den Prüfcode persönlich oder am Telefon ab und geben ihren Share frei.
3. Sind genug Shares da, neue Verwahrer auswählen und **Escrow-Schlüssel ersetzen**. Auch hier müssen die neuen Verwahrer annehmen. Bis dahin sind Wiederherstellungen mit dem bisherigen Schlüssel möglich, neue Vaults werden aber noch nicht hinterlegt.

Alte Shares bleiben in den Vaults der bisherigen Verwahrer, bis kein Konto sie mehr braucht. Danach löscht TeamVault sie.

**Update von einer Version bis 1.6.6:** Der bisherige Schlüssel gilt weiter, seine Shares liegen aber als Datei oder Ausdruck vor. Ersetzen Sie ihn unter **Escrow-Schlüssel**, dafür geben Sie die alten Shares ein letztes Mal ein. Heben Sie sie auf, bis die Ansicht keine ausstehenden Vaults mehr zeigt, und vernichten Sie sie dann. Für alte Backups gilt: Wer ein Backup und genug alte Shares hat, kann die Vaults darin weiterhin öffnen.

![Escrow / Recovery](images/admin-recovery.png)

#### Vergessenes Master-Passwort wiederherstellen (Admin-Escrow)

Beteiligt sind die betroffene Person, **ein Admin** und so viele **Verwahrer**, wie Shares nötig sind. Der Admin darf selbst Verwahrer sein. Den eigenen Antrag kann niemand bearbeiten: Ein Admin, der sein Master-Passwort vergisst, braucht also einen zweiten Admin.

**Freigabe nur durch Unbeteiligte:** Wer bei der Person in den letzten 30 Tagen Login-Passwort, 2FA oder Passkeys zurückgesetzt hat, kann ihren Antrag nicht freigeben. Das gilt auch für Admins, die diese Person in dieser Zeit selbst zum Admin gemacht oder deren Anmeldung sie zurückgesetzt hat, und umgekehrt. Bei LDAP-Konten ohne TeamVault-2FA zählt auch eine Änderung der LDAP-Verbindung als Reset (§3.6). TeamVault nennt unter **Anträge**, wer freigeben darf. Als Verwahrer dürfen Beteiligte ihren Share weiterhin beisteuern. Planen Sie deshalb **mindestens zwei Admins** je Organisation ein und ernennen Sie den zweiten rechtzeitig: Hat jemand Login- **und** Master-Passwort vergessen und der einzige Admin setzt das Login-Passwort zurück, ist die Freigabe erst nach 30 Tagen möglich.

1. Die Person meldet sich an, öffnet im Entsperrbildschirm **Recovery-Optionen anzeigen**, wählt ein neues Master-Passwort und stellt den Antrag. TeamVault zeigt ihr einen Prüfcode und die Namen der Verwahrer.
2. **Admin:** **Recovery & Escrow → Anträge → Freigeben**. Den Prüfcode persönlich oder am Telefon erfragen und eingeben. Stimmt er nicht, nicht freigeben: Der Antrag könnte von jemandem stammen, der nur das Login-Passwort kennt.
3. **Verwahrer:** Nach dem Entsperren erscheint ein Hinweis. Ebenfalls den Prüfcode erfragen und **Share freigeben**. Der Share geht verschlüsselt an den Admin aus Schritt 2.
4. **Admin:** Sind genug Shares da, **Wiederherstellen**. Der Browser öffnet die Escrow-Hülle und versiegelt den Schlüssel für die Person. Der Server sieht ihn nicht.
5. Die Person meldet sich erneut an und schließt mit dem neuen Master-Passwort ab.

- Ein Antrag gilt 7 Tage. Jeder Schritt steht im Audit-Log. Mit eingerichtetem SMTP bekommen die Person und die Verwahrer E-Mails, wenn sie etwas tun müssen.
- Antrag, Freigabe und Öffnen verlangen 2FA-Code oder Login-Passwort. API-Keys sind ausgeschlossen.
- Ist ein Konto noch für einen Escrow-Schlüssel aus einer früheren Version hinterlegt, gibt ein zweiter Admin die alten Shares ein. Shares aus `tvcli escrow-split` haben ein anderes Format und funktionieren hier nicht.

#### Schlüsselverzeichnis

Vor dem ersten Teilen muss jede Person den Fingerabdruck der anderen vergleichen. Mit dem Schlüsselverzeichnis erledigt das die Administration einmal für alle.

1. **Recovery & Escrow → Schlüsselverzeichnis → Schlüsselverzeichnis anlegen**, mit 2FA-Code oder Login-Passwort bestätigen.
2. Bei jeder Person **Vergleichen und signieren**. Den Fingerabdruck persönlich oder am Telefon erfragen; er steht bei der Person unter **Passwörter & 2FA → Schlüssel**.
3. Den Fingerabdruck des Verzeichnisses an alle weitergeben, nicht über TeamVault selbst, sondern persönlich, am Telefon oder als Aushang. Jede Person bestätigt ihn beim ersten Teilen einmal je Gerät.
4. Einem zweiten Admin **Signieren erlauben**, sonst kann bei einem Ausfall niemand mehr signieren.

- Neue Personen und erneuerte Schlüssel stehen als offen in der Liste und müssen neu verglichen werden. Admins mit Signierrecht signieren ihren eigenen erneuerten Schlüssel automatisch.
- **Verzeichnis ersetzen**, wenn niemand mehr signieren kann, ein Admin mit Signierrecht ausscheidet oder ein Schlüssel gestohlen wurde. Danach alle Schlüssel neu signieren, und alle vergleichen den neuen Fingerabdruck.
- Bei der Migration zu Admin-Escrow bleibt das Schlüsselverzeichnis erhalten. Ein Zurücksetzen mit `REONBOARD` löscht es. Den neuen Escrow-Schlüssel wie oben beschrieben signieren.
- Warnt die Seite vor einem fremden Verzeichnis, den Fingerabdruck nicht weitergeben und zuerst klären, wer es ersetzt hat (Audit-Log: `directory.create`).

#### Exporte pro Organisation

Unter **Administration → Recovery & Escrow → Recovery-Modus → Exporte** können Organisations-Admins **Nur verschlüsselte Exporte erlauben** aktivieren. Standardmäßig bleibt der Klartext-Export möglich. **Tenant-Policy speichern** übernimmt die Änderung für die eigene Organisation.

Für Übergaben per OpenPGP fügen Sie den öffentlichen Schlüssel im ASCII-Format ein. Vergleichen Sie den angezeigten Fingerabdruck mit dem Empfänger über einen unabhängigen Kanal. Zum Entfernen leeren Sie das Feld und speichern erneut. Der private Schlüssel bleibt beim Empfänger.

Die Web-App fordert vor dem Download eine Freigabe an. Das Audit-Log verzeichnet `vault.export` oder `vault.export.blocked` mit Konto, Zeitpunkt, Format, Anzahl und Verschlüsselungsstatus. `tenant.policy.export` protokolliert Änderungen an den Vorgaben. Die Freigabe belegt keinen erfolgreichen Schreibvorgang auf dem Endgerät. Die Richtlinie betrifft die Exportfunktion der aktuellen Web-App. Wer Einträge lesen darf, kann sie weiterhin kopieren oder mit einem anderen Client speichern.

### 3.11 Audit & API-Keys

![API-Keys](images/admin-apikeys.png)

- Audit-Liste (Tenant-Ereignisse) — Fehlerhinweise erscheinen oben im Admin-Bereich; kritische Vault-Mutationen (Create/Share/Rotate/Delete) sowie Escrow-Migration, Recovery-Reset und zentrale Admin-Mutationen scheitern, wenn der Audit-Schreibvorgang fehlschlägt
- **Suche:** Der Filter nach der Aktion durchsucht das ganze Protokoll. **Ältere laden** blättert weiter.
- **Lesezugriffe** stehen als `secret.read` im Protokoll, je Benutzer und Secret einmal am Tag. Die Clients laden Einträge auch von selbst, zum Beispiel nach dem Entsperren oder für die Offline-Kopie. Ein Eintrag heißt also: Der Inhalt wurde verschlüsselt an den Client ausgeliefert, nicht: Jemand hat ihn angesehen.
- **Prüfung auf Änderungen:** Die Einträge sind mit einem Schlüssel aus dem Unlock-Keyfile verkettet. Beim Öffnen der Audit-Seite prüft TeamVault die Kette über alle Mandanten, außerdem einmal täglich mit einer Warnung im Server-Log. So fällt auf, wenn jemand Einträge direkt in der Datenbank ändert, löscht oder einfügt. Beim Update werden vorhandene Einträge in die Kette aufgenommen; Änderungen davor lassen sich nicht erkennen. Eine Warnung bleibt dauerhaft stehen.
- **Grenzen:** Wer auch das Unlock-Keyfile hat, kann die Kette fälschen. Wird die ganze Datenbank durch eine ältere Kopie ersetzt, zeigt die Prüfung keinen Fehler. Dagegen hilft nur eine Kopie außerhalb des Servers.
- **Externe Kopie:** `TEAMVAULT_AUDIT_STDOUT=1` in der `.env` schreibt jedes neue Ereignis aller Mandanten zusätzlich als JSON-Zeile in die Container-Ausgabe. Von dort lässt es sich mit dem Docker-Logging-Treiber (z. B. `syslog`) an einen anderen Server leiten. Die Zeilen enthalten Benutzernamen und IP-Adressen. Ereignisse der letzten zwei Sekunden vor einem Absturz können fehlen, im Protokoll selbst stehen sie.
- Nach dem Betrieb mit einer älteren TeamVault-Version meldet die Prüfung die dort geschriebenen Einträge als „ohne Prüfsumme“.
- Protokolliert werden auch An- und Fehlanmeldungen (`auth.login`, `auth.login_failed` mit IP und Grund), Benutzeranlage, Sperren, Passwort-Reset und Rollenwechsel (`admin.user.*`), Gruppenänderungen (`admin.group.*`), LDAP-Verbindungen (`admin.ldap.*`) sowie Passwort- und 2FA-Änderungen am eigenen Konto (`account.*`). Hinter einem Reverse Proxy stimmt die IP nur, wenn die Proxy-Header als vertrauenswürdig eingestellt sind (siehe [§6.1](#61-reverse-proxy-checkliste)). Bei unbekannten Benutzern wird der eingegebene Name bewusst nicht gespeichert
- API-Keys für Automation/CLI (`Authorization: Bearer …` / `TEAMVAULT_API_KEY`) — Token nur einmal anzeigen
- **Gültigkeit:** 30 Tage, 90 Tage, 1 Jahr (Vorgabe) oder unbegrenzt. Die Key-Liste zeigt das Ablaufdatum. Keys aus Version 1.5.42 oder älter laufen weiterhin nie ab; bei Bedarf neu ausstellen und den alten widerrufen
- Scopes (**Pflicht** bei Neuanlage, mind. einer; UI-Checkboxen):

  | Scope | Wirkung |
  |-------|---------|
  | `read` | GET-Allowlist: me, Vault-Status/Keys, Secrets Liste/Detail, `GET /api/groups`, Presets/Policy |
  | `vault` | Secret-/Vault-Schreibaktionen (Create/Share/Rotate/Delete, …) |
  | `admin` | `/api/admin/*` — zusätzlich müssen die **User-Rollen** Admin erlauben |

- Cookie-Sessions ohne Scope-Einschränkung. **Legacy-Keys ohne Scopes** (`legacy_no_scopes` in der Key-Liste): nur **read-only** GET-Allowlist — keine Schreib- oder Admin-Aktionen. Key mit expliziten Scopes neu ausstellen und alten Key widerrufen.
- **Sitzungswiderruf:** Cookie-Sessions des Users werden nach Login-Passwortwechsel/-reset, Rollenänderung und User-Disable gelöscht; Tenant-Disable widerruft alle Sessions des Tenants, ein Restore die Sessions aller Benutzer. Jede Cookie-Session wird zusätzlich gegen aktuellen User-/Tenant-Status geprüft (`disabled` → 401). API-Key-Sessions liegen nicht im Cookie-Store.
- Nach User-Disable: Secrets mit Envelope dieses Users rotieren (Hinweis + Liste `accessible-secrets` in Admin-UI; kein Auto-Rotate wegen ZK)
- Tenant-Admins sehen standardmäßig in der Secret-Liste **Metadaten** (IDs, Title-Ciphertext) auch ohne eigenen Envelope — optional einschränkbar über Policy (siehe §3.8)

### 3.11 Tenants, Storage-Migration & Instanz-Backup (`platform_admin`)

- **Tenant anlegen:** Name, Slug (Kleinbuchstaben, Ziffern, einzelne Bindestriche), Recovery-Modus und Benutzername des ersten Administrators angeben. TeamVault zeigt dessen **Einmalpasswort einmal** an; es muss bei der ersten Anmeldung geändert werden. Übergeben Sie es auf einem sicheren Weg, zusammen mit dem Slug. Der neue `tenant_admin` verwaltet nur den eigenen Tenant
- **Administrator nachträglich anlegen:** Der Knopf erscheint, solange sich in einem Tenant noch kein Administrator angemeldet hat, auch bei Tenants aus älteren Versionen. Ist das Einmalpasswort verloren, erzeugt derselbe Benutzername ein neues. Der Vorgang verlangt den eigenen 2FA-Code oder das Login-Passwort und steht im Audit-Log beider Tenants. In Tenants mit aktivem Administrator kann der Plattform-Admin so kein Konto anlegen
- **Zentrales LDAP** je Tenant erlauben oder sperren: siehe „Globale Verbindung“ in §3.6
- **Tenant deaktivieren:** Meldet alle Benutzer dieses Tenants ab und sperrt ihre Anmeldung; die Daten bleiben erhalten. Zur Bestätigung ist der Slug einzugeben. **Aktivieren** hebt die Sperre auf, danach melden sich die Benutzer neu an. Der eigene Tenant lässt sich nicht deaktivieren (API: 409), damit immer ein Plattform-Admin Zugang behält.
- Migration SQLite ↔ JSON: nur Ciphertext; Bestätigung `MIGRATE`
- **Instanz-Backup** herunterladen / wiederherstellen (`GET /api/admin/backup`, `POST /api/admin/backup/restore` mit `confirm=RESTORE`) — siehe §5

### 3.12 Erneute Bestätigung

Damit eine offene oder übernommene Sitzung nicht reicht, verlangt TeamVault den aktuellen 2FA-Code oder das Login-Passwort, bei reinen SSO-Konten eine neue Anmeldung beim Anbieter, vor:

- Backup herunterladen oder wiederherstellen, Speicher umziehen
- API-Key anlegen
- Benutzer anlegen, bearbeiten, deaktivieren oder aktivieren
- Tenant anlegen, deaktivieren oder aktivieren, zentrales LDAP für einen Tenant erlauben oder sperren
- Recovery-Modus, Mailvorlagen sowie Zugriff & Proxy ändern
- LDAP, SSO, Mail, Firmen-CA, Richtlinien und Sicherheitsvorgaben der Organisation speichern

**API-Keys** können diese Aktionen nicht mehr ausführen. Ausnahmen: Backups herunterladen sowie Benutzer anlegen (nur mit der Rolle Mitglied) und deaktivieren, damit Skripte zum Sichern und für neue oder ausgeschiedene Personen weiter laufen. Skripte, die Einstellungen per API-Key ändern, müssen Sie nach dem Update ersetzen.

### 3.13 Besonders schützenswerte Konten

Wer den TeamVault-Server übernimmt, kann eine veränderte Web-App ausliefern und beim Entsperren Master-Passwörter mitlesen. Technisch lässt sich das in der Web-App nicht verhindern. Legen Sie deshalb fest, wer besonders wichtige Zugänge verwaltet (Domänen-Admins, Backup, Firewall, Notfallkonten), und schreiben Sie für diese Personen vor:

1. **Nur die Desktop-App** für den täglichen Zugriff. Das Master-Passwort nicht in der Web-App eingeben.
2. **App und Updates aus geprüfter Quelle.** Die IT lädt die Datei vom [GitHub-Release](https://github.com/TimUx/TeamVault/releases), prüft die Signatur auf einem Rechner mit Internetzugang ([Anleitung](release-verification.md)) und verteilt sie über Softwareverteilung oder ein schreibgeschütztes Netzlaufwerk. Nicht aus **Konto → Clients** oder `/downloads/` installieren und nicht dem Update-Link in der App folgen: Beides führt zum TeamVault-Server, ebenso die Prüfsummen dort.
3. **Getrennte Konten.** Recovery, Escrow und Schlüsselverzeichnis gibt es nur in der Web-App, und Admins müssen dafür den Vault im Browser entsperren. Das Admin-Konto sollte deshalb keine wichtigen Secrets enthalten. Diese gehören in ein persönliches Konto ohne Admin-Rolle mit eigenem Master-Passwort.
4. **Anmeldung mit Passwort und 2FA.** Die Desktop-App kennt weder Passkeys noch SSO. Diese Konten brauchen ein Login-Passwort und dürfen nicht unter die Passkey-Pflicht fallen.
5. **Geteilte Secrets** nur mit Personen teilen, für die dieselbe Vorgabe gilt.

Was bleibt: Die Einrichtung des Vaults, ein neues Master-Passwort und das Erneuern der Schlüssel gehen nur im Browser. Erledigen Sie das möglichst selten und nur, wenn der Server unauffällig ist, am besten direkt nach der Installation oder einem Update mit geprüftem Image.

TeamVault kann diese Vorgabe nicht erzwingen. Bei Verdacht auf einen übernommenen Server gilt [Abschnitt 17 der Sicherheitsdokumentation](security-architecture.md#17-vorgehen-bei-verlust-oder-kompromittierung).

## 4. Docker & Package

Siehe [Installationsanleitung](install-guide.md) und Root-[README](../README.md#docker). Compose nutzt `.env` und mountet:

- Volume `/data` — Vault/Config
- Unlock-Datei → `/run/secrets/teamvault_unlock` (read-only), Host-Pfad über `TEAMVAULT_UNLOCK_KEY_HOST`

Die Compose-Vorlage bindet das Image von Release 1.8.3 über seinen Digest. Der Release-Installer trägt standardmäßig den geprüften Image-Digest in `.env` ein. Bestehende Installationen behalten beim Austausch der Compose-Datei die Angaben in `.env`. Dort vor dem Update `TEAMVAULT_IMAGE` auf den geprüften Digest des Ziel-Releases setzen. Ein Pull allein wechselt die festgelegte Version nicht.

Der Container läuft ohne Root, mit schreibgeschütztem Dateisystem, ohne Capabilities und mit eigenem Healthcheck (`docker ps` zeigt `healthy`). Der Port liegt nur auf `127.0.0.1`; siehe [Installationsanleitung](install-guide.md#env-und-unlock-key) für den HTTPS-Proxy und Server ohne Internet.

```bash
docker compose pull && docker compose up -d
```

**Vor jedem Update sichern**, siehe [4.2](#42-update-und-rückweg).

Die [Signatur des Ziel-Images](release-verification.md#container-image) vor dem Wechsel prüfen.
Lokaler Build nur bei Bedarf: `docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build` bzw. Install-Skript mit `TEAMVAULT_BUILD=1`.

Unlock-Key nie ins Image legen.

### 4.1 Client-Downloads (CLI & Desktop)

**Docker-Image:** `tvcli` (vier Plattformen) und in Release-Images auch die Desktop-App sind unter `/opt/teamvault/bundled-downloads/` enthalten. Beim Serverstart kommen fehlende Dateien nach **`<data-dir>/downloads/`**, nach einem Update werden dort alle durch die des neuen Images ersetzt. Ein eigener Build an dieser Stelle übersteht Neustarts, aber kein Update: danach neu ablegen. Unter **`/downloads/`** sind nur die vorgesehenen CLI- und Desktop-Dateien sowie die Prüfsummen öffentlich abrufbar. Andere Dateien bleiben im Verzeichnis und werden nicht ausgeliefert. `/downloads/SHA256SUMS` nennt die Prüfsummen der gerade ausgelieferten Dateien. Weicht eine Datei von der im Image ab, steht das beim Start im Log. Haben Sie dort keinen eigenen Build abgelegt, löschen Sie die Datei und starten den Server neu.

**Web-App:** Nutzer finden Downloads unter **Konto & Sicherheit → Clients**; die Hilfe unter **`/help/cli`** und **`/help/desktop`** zeigt dieselben Buttons und Installations-Einzeiler.

![Hilfe Übersicht](images/help.png)

**Manuell / Dev ohne Image-Bundle** — nach `scripts/pack-clients.ps1`:

```powershell
New-Item -ItemType Directory -Force data\downloads | Out-Null
Copy-Item dist\tvcli-* data\downloads\
```

Optional: `TEAMVAULT_BUNDLED_DOWNLOADS` auf ein anderes Quellverzeichnis setzen.

Danach funktionieren z. B.:

```powershell
$env:TEAMVAULT_URL='https://vault.example'; irm "$env:TEAMVAULT_URL/help/install/tvcli.ps1" | iex
```

**Abgleich mit Datenlecks**

Ohne Einrichtung gibt es keinen Abgleich. Es gibt zwei Wege:

1. **Eigene Liste (empfohlen):** Die Hash-Liste von Have I Been Pwned (SHA-1, **nach Hash sortiert**, mehrere zehn GB) als `<data>/breach/pwned-passwords.txt` ablegen. Der offizielle Downloader erzeugt sie. Ein Ordner mit einer Datei je Hash-Anfang (`00000.txt` bis `FFFFF.txt`) geht auch. Einen anderen Ort setzt die Umgebungsvariable `TEAMVAULT_BREACH_LIST`. Ein Neustart ist nicht nötig. Neue Login-Passwörter prüft der Server dann ebenfalls gegen die Liste. Zum Aktualisieren die fertige Datei austauschen, nicht direkt hineinschreiben.
2. **Online-Dienst (ab Werk aus):** Option **Passwort-Check darf Datenlecks online abfragen**. Der TeamVault-Server fragt dann `api.pwnedpasswords.com` und überträgt nur die ersten 5 von 40 Zeichen des Hash-Werts. Er braucht dafür ausgehendes HTTPS.

Liegt eine eigene Liste vor, wird der Online-Dienst nie gefragt. Eine unsortierte Liste verwendet der Server nicht und schreibt das ins Log.

### 4.2 Update und Rückweg

Ein Update stellt gespeicherte Daten um, die ältere Versionen danach nicht mehr lesen. Zurück geht es deshalb **nur mit einer Sicherung des Datenvolumes von vor dem Update**. Ein Instanz-Backup reicht dafür nicht: Es enthält kein Audit-Log, und ältere Versionen können `.tvsnap` nicht lesen.

Die Befehle im Installationsordner ausführen (dort liegt `docker-compose.yml`). Die PowerShell verfälscht Binärdaten beim Umleiten, dort gelten die eigens genannten Befehle.

**1. Stoppen und sichern**

```bash
docker compose stop
(umask 077; docker compose cp teamvault:/data/. - > data-vor-update.tar)
tar -tf data-vor-update.tar ./config/config.sealed
```

Windows (PowerShell):

```powershell
docker compose stop
cmd /c "docker compose cp teamvault:/data/. - > data-vor-update.tar"
tar -tf data-vor-update.tar ./config/config.sealed
```

Der letzte Befehl muss `./config/config.sealed` ausgeben, sonst ist die Sicherung unbrauchbar. Sie enthält Passwort-Hashes und Sitzungen: nur für Admins lesbar ablegen, getrennt vom Unlock-Keyfile, und löschen, sobald der Rückweg nicht mehr gebraucht wird. Die bisherige Version notieren, sie steht unten auf der Anmeldeseite.

**2. Aktualisieren:** Bei fester Version zuerst `TEAMVAULT_IMAGE` in `.env` anheben.

```bash
docker compose pull && docker compose up -d
docker compose logs --tail 20
```

**3. Prüfen:** Anmelden, Vault entsperren, einen Eintrag öffnen. Danach Desktop-App und CLI auf allen Geräten aktualisieren: Clients bis v1.6.11 können neu gespeicherte Einträge nicht lesen. Die CLI verlangt danach eine neue Anmeldung.

**Zurück zur alten Version:** Alles, was seit dem Update gespeichert wurde, geht dabei verloren.

1. Prüfen, dass `data-vor-update.tar` vorhanden und lesbar ist (`tar -tf`, wie oben) und das Unlock-Keyfile unverändert in `secrets/` liegt.
2. In `.env` die alte Version eintragen, zum Beispiel `TEAMVAULT_IMAGE=ghcr.io/timux/teamvault:1.6.6`. Ohne Internet muss ihr Image noch auf dem Server liegen.
3. Das Datenvolume löschen und aus der Sicherung füllen:

   ```bash
   docker compose down -v
   docker compose create
   docker compose cp - teamvault:/data < data-vor-update.tar
   docker compose up -d
   ```

   In der PowerShell statt der dritten Zeile: `cmd /c "docker compose cp - teamvault:/data < data-vor-update.tar"`

   `down -v` löscht alle Daten dieser Installation. Einfach darüberkopieren genügt nicht, weil sonst Dateien der neuen Version übrig bleiben.

**Ohne Docker:** Server stoppen, das Datenverzeichnis kopieren (Linux/macOS: `cp -a data data-vor-update`, PowerShell: `Copy-Item -Recurse data data-vor-update`), dann das neue Programm starten. Zurück: Server stoppen, das Datenverzeichnis durch die Kopie ersetzen und das alte Programm starten.

Wer nur das alte Image startet, ohne die Daten zurückzuspielen, sperrt alle Konten mit 2FA aus: Die alte Version meldet „invalid totp“. Mit der neuen Version funktioniert die Anmeldung wieder.

## 5. Backup

| Was | Hinweis |
|-----|---------|
| **Instanz-Backup** (`.tvsnap`) | Alle Daten der Instanz und ihre Konfiguration, verschlüsselt mit einem Schlüssel aus dem Unlock-Keyfile. Das Audit-Log ist nicht enthalten. |
| Datenverzeichnis / Volume | Konsistente Sicherung von SQLite/JSON + Config; kann zusätzlich unverschlüsselte Sitzungstoken enthalten. Zugriffsschutz und Backup-Verschlüsselung erforderlich. |
| Unlock-Keyfile | Separat sichern und streng schützen. **Ohne das Keyfile lassen sich weder Konfiguration noch Instanz-Backups öffnen.** |
| User-`.tvbak` | Clientseitige verschlüsselte Secrets-Sicherung (User-Guide); kein Ersatz für Instanz-Backup |
| User-Recovery-Kits, Escrow-Shares aus Versionen bis 1.6.6 | Offline, nie zusammen mit Unlock-Key lagern |

### 5.1 Backup über die Admin-UI

1. Als `platform_admin` anmelden, Vault entsperren.
2. **Tenants & Migration → Instanz-Backup → Backup herunterladen** (`GET /api/admin/backup`).
3. Unlock-Keyfile und User-Recovery-Kits **nicht** in derselben Ablage wie das Backup.
4. Restore: Backup-Datei wählen, `RESTORE` tippen → **Wiederherstellen**. Alle Benutzer werden dabei abgemeldet, auch Sie. Danach neu anmelden und prüfen. Die Konfiguration samt API-Keys bleibt, wie sie ist.

**Automatisch auf dem Server:** In **Krypto & Policy → Policy** den Abstand in Stunden eintragen. Die Dateien heißen `teamvault-auto-<Zeit>.tvsnap` und liegen mit Docker Compose im eigenen Volume `teamvault_backups` (`/backups`), sonst unter `<data>/backups`. Ein anderer Ort lässt sich mit der Umgebungsvariable `TEAMVAULT_BACKUP_DIR` setzen, mit Compose als Ordner auf dem Server über `TEAMVAULT_BACKUP_HOST` in der `.env` (Eigentümer UID 65532). Unter **Tenants & Migration → Instanz-Backup** lassen sie sich ansehen, sofort anlegen, herunterladen und wiederherstellen; dort steht auch ein Fehler des letzten Laufs.

- Auch ein eigenes Volume liegt auf demselben Server. Die Dateien deshalb regelmäßig auf ein anderes System kopieren, z. B. mit `docker cp teamvault:/backups/. ./backups-kopie/`.
- Bestehende Installationen behalten ihre alte `docker-compose.yml`; die Administration zeigt dann einen Hinweis. Zum Umstellen die neue Datei übernehmen (`TEAMVAULT_BACKUP_DIR` und das Volume `teamvault_backups`) und `docker compose up -d` ausführen. Ältere Backups in `<data>/backups` bleiben in der Liste und werden mit aufgeräumt.
- Unlock-Keyfile und Audit-Log sind nicht enthalten und getrennt zu sichern.
- Der Server nimmt nur Backups an, die mit seinem Unlock-Keyfile verschlüsselt und unverändert sind.
- **Backups aus Versionen bis 1.6.11** sind unverschlüsselt (`.json`). Sie enthalten Benutzernamen, E-Mail-Adressen und Passwort-Hashes im Klartext: nach dem Update ein neues Backup anlegen und alte Kopien löschen. Hochladen lassen sie sich nicht mehr, weil ihre Herkunft nicht prüfbar ist. Wird eines noch gebraucht, legt der Betreiber es als `teamvault-auto-<JJJJMMTT>T<HHMMSS>Z.json` in den Backup-Ordner; dann lässt es sich in der Liste wiederherstellen. Im Audit-Log steht dabei, dass die Herkunft nicht geprüft ist.
- Ältere TeamVault-Versionen können `.tvsnap` nicht lesen.
- Ein Restore ersetzt alle Vault-Daten, aber **nicht das Audit-Log**. Er gilt ganz oder gar nicht: Bei einem Fehler bleibt der bisherige Stand erhalten.
- Vor jedem Restore legt der Server den aktuellen Stand als weiteres Backup in denselben Ordner, auch wenn automatische Backups aus sind. Gelingt das nicht (z. B. Datenträger voll), wird nicht wiederhergestellt. So lässt sich ein falscher Restore rückgängig machen. Die Datei zählt zu den aufbewahrten Backups und wird vom nächsten Backup-Lauf mit aufgeräumt; bei Bedarf vorher herunterladen.
- Über 64 MiB große Dateien lassen sich nicht hochladen, wohl aber direkt vom Server wiederherstellen.
- Zurück auf eine ältere TeamVault-Version geht es nur mit einer Sicherung des Datenvolumes von vor dem Update, siehe [4.2](#42-update-und-rückweg).

### 5.2 Verlorene Instanz neu aufbauen

Nötig sind nur ein `.tvsnap`-Backup und das Unlock-Keyfile der alten Instanz. Das Datenverzeichnis muss leer sein oder zu einer noch nicht eingerichteten Instanz gehören.

1. **Zuerst das alte Unlock-Keyfile hinlegen**, noch vor der Installation. Sonst erzeugt der Installer ein neues, und das Backup lässt sich nicht einspielen. Mit Docker liegt es im Installationsordner:

   ```bash
   mkdir -p ~/teamvault/secrets && cp /pfad/zum/alten/teamvault_unlock ~/teamvault/secrets/teamvault_unlock
   ```

2. TeamVault in diesen Ordner installieren ([Installationsanleitung](install-guide.md)). Der Installer meldet „Unlock-Keyfile vorhanden“. Den Server danach stoppen (`docker compose stop`) und **nicht** einrichten.
3. Backup in den Installationsordner kopieren und dort einspielen:

   ```bash
   docker compose run --rm -v "$PWD/backup.tvsnap:/restore.tvsnap:ro" teamvault -restore /restore.tvsnap
   ```

   Ohne Docker: `teamvault -data ./data -restore backup.tvsnap`. Die Datei muss für den Benutzer im Container lesbar sein (`chmod 644 backup.tvsnap`).
4. Server starten (`docker compose up -d`), anmelden, Vault entsperren und Einstellungen prüfen.

**Der neue Server lief schon mit einem anderen Keyfile?** Dann meldet `-restore`: „backup and unlock key are fine, but the configuration in /data cannot be read“. Das alte Keyfile einsetzen, das Datenvolume mit `docker compose down -v` löschen und Schritt 3 wiederholen. Der Befehl löscht alle Daten dieser Installation, also nur auf dem neuen, noch leeren Server ausführen. Enthielt das Verzeichnis schon Daten, ist womöglich nur die Konfiguration beschädigt: Dann nichts löschen, sondern das Verzeichnis zuerst sichern.

Meldet `-restore` stattdessen „backup was altered or belongs to another unlock key“, liegt noch das falsche Keyfile im Ordner oder die Backup-Datei ist beschädigt.

Die Datenbank liegt danach immer im Datenverzeichnis, auch wenn sie vorher woanders lag. Das Audit-Log beginnt neu.

### 5.3 Wiederherstellung und Freigabe prüfen

Für die Abnahme zwei Testorganisationen und einen eindeutig benannten Testeintrag ohne echte Zugangsdaten verwenden. Das Testsystem von produktiven Verzeichnissen, E-Mail-Versand und Sicherungszielen trennen. Die folgende Übung für jedes freigegebene Speicherformat wiederholen.

1. **Berechtigungen festlegen.** Den Eintrag für eine zweite Person freigeben. Ein drittes Konto ohne Freigabe und ein Konto der anderen Organisation dürfen den Eintrag nicht lesen. Prüfen, dass ein Organisationsadministrator keine Plattformeinstellungen ändern kann.
2. **Personenzugang wiederherstellen.** Je nach Verfahren das persönliche Kit oder die vorgesehenen Genehmigungen und Verwahrer einsetzen. Das Testkonto mit dem neuen Master-Passwort entsperren. Der Eintrag muss lesbar sein. Im Auditprotokoll den Abschluss des Vorgangs prüfen. Geheimnisse, Prüfcodes und Schlüsselanteile gehören nicht ins Abnahmeprotokoll.
3. **Instanz sichern.** Den Sicherungszeitpunkt festhalten, Sicherung und Unlock-Keyfile getrennt aufbewahren. Anschließend den Testeintrag ändern, damit der gesicherte Stand eindeutig erkennbar ist.
4. **Auf einem leeren Testsystem nach 5.2 neu aufbauen.** Neu anmelden, entsperren und den Eintragsstand zum Sicherungszeitpunkt prüfen. Den Berechtigungstest aus Schritt 1 wiederholen, die neue Auditkette prüfen und den Zugriff der zweiten Person entziehen. Nach erneuter Anmeldung darf diese Person den aktuellen Eintrag nicht mehr öffnen.
5. **Betriebsumgebung abnehmen.** Die Proxy-Checkliste in 6.1 auf allen zugelassenen Clients durchgehen. Die Verschlüsselung der Datenträger und die Zugriffsrechte auf Daten, Logs und Sicherungen prüfen. Namen, Adressen und Gruppenzugehörigkeiten liegen im Speicher außerhalb der verschlüsselten Eintragsinhalte.

Datum, Verantwortliche, Image-Digest, Speicherformat, Sicherungszeitpunkt, Dauer bis zum erfolgreichen Zugriff, Abweichungen und Freigabeentscheidung festhalten. Die gemessene Wiederanlaufzeit und das Alter der Sicherung mit den betrieblichen Vorgaben vergleichen.

## 6. Netzwerk & TLS

- App lauscht typischerweise hinter Reverse-Proxy mit TLS
- Bind: `TEAMVAULT_ADDR` / `-addr` (Default `:8080`)
- Passkeys brauchen HTTPS (bzw. `localhost`) und korrekte Relying-Party-URL
- Server-Timeouts: `ReadHeaderTimeout` 10s, `ReadTimeout` 60s, `WriteTimeout`/`IdleTimeout` 120s

### 6.1 Reverse-Proxy-Checkliste

- [ ] TLS am Proxy; App nur intern erreichbar
- [ ] `Origin` / `Referer` an die App durchreichen (Cookie-Mutationen prüfen Origin; leerer Origin bei Cookie → 403)
- [ ] `X-Forwarded-Proto` / `X-Forwarded-Host` nur setzen, wenn `TEAMVAULT_TRUST_FORWARDED=1` (Default: aus — nicht blind vertrauen). Bei Aktivierung loggt der Server beim Start `WARN: TEAMVAULT_TRUST_FORWARDED is enabled …` — nur hinter vertrauenswürdigem Edge-Proxy verwenden.
- [ ] **Proxy-Header vertrauen einschalten**, sonst sieht TeamVault für alle Benutzer nur die IP des Proxys. Dann teilen sich alle das Limit von 20 Anmeldungen pro Minute, und im Audit-Log steht die falsche IP. Der Server loggt in diesem Fall einmalig `WARN: X-Forwarded-For received …`.
- [ ] Der Proxy muss die Client-IP an `X-Forwarded-For` **anhängen** oder den Header neu setzen (Caddy und Traefik tun das von selbst; nginx: `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`). TeamVault wertet nur den letzten Eintrag aus, weil Clients die vorderen fälschen können. Bei mehreren Proxys hintereinander muss der letzte die echte Client-IP als letzten Eintrag liefern.
- [ ] HSTS am Proxy oder App (bei HTTPS)
- [ ] WebAuthn RP-ID/Origin passen zur öffentlichen URL

### 6.3 Unterpfad, Domain & Reverse Proxy

TeamVault passt sich pro Installation an — **Standalone** (direkt auf `:8080`, nur lokal), **Subdomain** (`https://vault.firma.de/`) oder **Unterpfad** (`https://storage.firma.de/vault/`). Domain und Subdomain erfordern keine Sonderkonfiguration; nur ein URL-Pfad-Präfix und ggf. Proxy-Header.

**Wichtig:** Am Proxy **kein** `uri strip_prefix` — der volle Pfad muss bei TeamVault ankommen.

#### Konfiguration (Admin-UI, empfohlen)

Administration → **Zugriff & Proxy**:

| Feld | Standalone | Hinter Proxy (HTTPS) |
|------|------------|----------------------|
| URL-Pfad-Präfix | leer | z. B. `/vault` |
| Öffentliche URL | optional | z. B. `https://vault.example.com/vault`; Host genau wie im Browser |
| Proxy-Header vertrauen | aus | **an** (X-Forwarded-Proto/Host/For) |
| X-Forwarded-Prefix | aus | optional, wenn der Proxy den Pfad per Header meldet |

Änderungen wirken **sofort** (ohne Neustart). Env-Variablen überschreiben die Admin-Werte (siehe unten).

#### Container-Bootstrap (optional, überschreibt Admin)

```env
TEAMVAULT_PUBLIC_URL=https://vault.example.com/vault
TEAMVAULT_BASE_PATH=/vault
TEAMVAULT_TRUST_FORWARDED=1
```

Nützlich, wenn die Einstellung schon vor dem ersten Setup per Compose gesetzt werden soll. Die Werte kommen in die `.env`. Ältere `docker-compose.yml` reichen sie nicht weiter: Datei ersetzen oder die Variablen dort unter `environment` eintragen.

#### Niemand kommt mehr hinein: falsche öffentliche URL

Jede Anmeldung endet mit „Die Anfrage kam von einer fremden Adresse“, zum Beispiel nach einem Domainwechsel oder nach dem Restore eines Backups von einer anderen Adresse. So kommen Sie zurück:

1. In der `.env` `TEAMVAULT_PUBLIC_URL` auf die Adresse setzen, die im Browser steht.
2. `docker compose up -d`
3. Anmelden, unter **Zugriff & Proxy** die öffentliche URL berichtigen und speichern.
4. Die Variable wieder entfernen und `docker compose up -d` wiederholen.

**Caddy (Beispiel Unterpfad):**

```caddy
vault.example.com {
    handle /vault/* {
        reverse_proxy teamvault:8080 {
            header_up X-Forwarded-Proto {scheme}
            header_up X-Forwarded-Host {host}
        }
    }
}
```

Öffentliche URLs: Setup `https://…/vault/setup`, Login `…/vault/login`, App `…/vault/app`. Session-Cookie `Path=/vault`. PWA/Offline-Cache nutzen dasselbe Präfix automatisch.

### 6.2 Single-Node / Sessions

Sessions, Login-Rate-Limits und Passkey-Challenges liegen **im Prozessspeicher** (Sessions zusätzlich optional in `sessions.json` unter Data-Dir). Mehrere Replicas ohne Sticky Sessions / gemeinsames Challenge-Store: Login und Passkeys können fehlschlagen. Empfehlung: **eine Replica** oder Sticky Sessions am Load-Balancer.

## 7. Troubleshooting

| Symptom | Check |
|---------|--------|
| Start schlägt fehl „found vault.db but no configuration“ | Der Ordner `config` im Datenverzeichnis fehlt. Aus dem Backup zurückholen, nicht neu einrichten |
| Start schlägt fehl „missing unlock key“ | `TEAMVAULT_MASTER_UNLOCK_KEY_FILE` / Compose-Mount `TEAMVAULT_UNLOCK_KEY_HOST` gesetzt und lesbar? |
| Meldung mit „Kennnummer“ | Im Server-Log nach der Nummer suchen (`docker compose logs teamvault \| grep <Kennnummer>`); dort stehen die Einzelheiten |
| Setup erscheint erneut | Falsches Data-Dir/Volume oder anderes Unlock-Keyfile? |
| Start schlägt fehl „permission denied“ Unlock-Key | Datei von Container-UID lesbar? `chmod 700 secrets && chmod 644 secrets/teamvault_unlock` (Image = nonroot) |
| GHCR-Pull fehlgeschlagen | `docker login ghcr.io`; Image `ghcr.io/timux/teamvault` sichtbar? Sonst lokal bauen (`docker-compose.build.yml`) |
| LDAP-Login fehlgeschlagen | [LDAP-Anmeldung eingrenzen](#ldap-anmeldung-eingrenzen) und Kontostatus prüfen |
| Meldung „Der Verzeichnisdienst (LDAP) ist nicht erreichbar“ | Der LDAP-Server antwortet nicht oder lehnt das Bind-Konto ab. Die Ursache steht im Server-Log (`WARN: ldap …`), im Audit-Log steht „LDAP nicht erreichbar“. Lokale Konten können sich weiter anmelden; bei falschem Passwort sehen auch sie solange diese Meldung, damit niemand lokale Konten erkennen kann |
| LDAP TLS `unknown authority` | Firmen-Root-CA unter Administration → Firmen-CA hochladen; Host = Zertifikatsname; nur notfalls „TLS-Zertifikatsfehler ignorieren“ |
| SSO: „nicht verfügbar“ oder „fehlgeschlagen“ | Server-Log (Zeilen mit `sso:`); Issuer-URL exakt wie beim Anbieter; Redirect-URI eingetragen; Client-Secret gültig; Uhrzeit des Servers |
| SSO: „Benutzername ist schon vergeben“ | Vorhandenes Konto im eigenen Konto-Bereich mit SSO verknüpfen |
| Sicherheitsschlüssel registriert, Anmeldung scheitert | Bis 1.5.42 funktionierten nur synchronisierte Passkeys; Server aktualisieren, neu registrieren ist nicht nötig |
| „Zu viele fehlgeschlagene Anmeldungen“ | Nach 5 Fehlversuchen wächst die Wartezeit von 30 Sekunden bis 15 Minuten. Abwarten; ein Serverneustart setzt sie zurück |
| Neuer Benutzer kommt in Desktop oder CLI nicht hinein | Einmal im Browser anmelden: eigenes Passwort, ggf. 2FA und Passkey einrichten |
| „Für dieses Konto ist die Anmeldung mit Passkey vorgeschrieben“ | Im Browser mit Passkey anmelden; Passkey verloren: Passkeys zurücksetzen (§ 3.1) |
| Passkey funktioniert nicht | HTTPS, RP-ID, Browser-Support |
| „Der Passkey muss mit PIN, Fingerabdruck oder Gesicht bestätigt werden“ | Am Sicherheitsschlüssel eine PIN einrichten. Geht das nicht, mit dem Passwort anmelden oder die Passkeys zurücksetzen (§ 3.1) |
| Passkey abgelehnt, „weil es eine Kopie davon geben könnte“ | Der Signaturzähler ist nicht gestiegen. Passkey löschen und neu einrichten; im Audit-Log steht `passkey_cloned`. Ohne Erklärung als Sicherheitsvorfall behandeln |
| Vault „Idle gesperrt“ | Erneut Master-Passwort; Frist unter **Krypto & Policy → Vault sperren nach Inaktivität** |
| „Die Anfrage kam von einer fremden Adresse“ (`origin_check_failed`) | Öffentliche URL falsch? Rückweg in [§6.3](#63-unterpfad-domain--reverse-proxy). Sonst: Leitet der Proxy `Host` und `Origin` durch? |
| Restore: „Backup wurde verändert oder gehört zu einem anderen Unlock-Keyfile“ | Datei unverändert hochladen. Stammt sie von einer anderen Instanz, mit deren Keyfile nach 5.2 neu aufbauen |
| 404 unter `/vault/…` | Administration → **Zugriff & Proxy**: Pfad `/vault`? Proxy **ohne** `strip_prefix`? Oder `TEAMVAULT_BASE_PATH=/vault` |
| Offline-Sync schlägt fehl | Policy „Offline-Vault-Cache erlauben“ aktiv? HTTPS/localhost? Browser erlaubt IndexedDB |

## 8. Weiterführend

- Installation: [install-guide.md](install-guide.md)
- Technische Sicherheitsdokumentation: [security-architecture.md](security-architecture.md)
- Sicherheitsregeln: [`.cursor/rules/security-principles.mdc`](../.cursor/rules/security-principles.mdc)
- Admin-UI Scope (Planung): [planning/admin-ui-scope.md](planning/admin-ui-scope.md)
- OpenAPI: [openapi.yaml](openapi.yaml)
- Checkliste: [SECURITY-REVIEW-CHECKLIST.md](../SECURITY-REVIEW-CHECKLIST.md)

### Screenshots & Online-Hilfe (Maintainer)

**Empfohlen:** GitHub Actions Workflow [`.github/workflows/docs.yml`](../.github/workflows/docs.yml) — läuft auf `ubuntu-latest` mit Playwright-Chromium, ohne Firmenproxy.

| Auslöser | Verhalten |
|----------|-----------|
| Push auf `main` mit Änderungen unter `web/static/` (auch Online-Hilfe) | Screenshots neu erzeugen und im Branch `docs/screenshots` ablegen |
| Nur Bilder unter `web/static/help/img/` | Keine neuen Screenshots |
| Nur `docs/*.md` (Markdown-Guides) | Keine neuen Screenshots |
| `workflow_dispatch` | Manuell: Screenshots ja/nein |

Der Workflow schreibt nicht auf `main`. Haben sich Bilder geändert, liegt danach ein Commit im Branch `docs/screenshots`; der Link zum Anlegen des Pull Requests steht in der Zusammenfassung des Laufs. Den PR legt ein Mensch an, damit die Prüfungen laufen. Ist schon einer offen, wird sein Branch überschrieben: den PR einmal schließen und wieder öffnen, damit die Prüfungen für den neuen Stand starten.

**Releases** entstehen nur von Hand: Auf GitHub ein Release mit neuem Tag `vX.Y.Z` auf `main` veröffentlichen. Der Workflow [`release.yml`](../.github/workflows/release.yml) baut und signiert dann Downloads und Container-Image. Der Doku-Workflow legt keine Tags an.

Dokumentations-Screenshots liegen unter `docs/images/` (Spiegel: `web/static/help/img/`). Lokal neu erzeugen (Playwright + Dev-Server):

**Hinweis:** CLI- und Desktop-Hilfeseiten zeigen keine Vollseiten-Screenshots mehr (vermeidet verschachtelte „Hilfe-in-Hilfe“-Bilder). Stattdessen interaktive Download-Widgets auf `/help/cli` und `/help/desktop`; für Markdown-Guides wird `account-clients.png` (Ausschnitt **Konto → Clients**) erzeugt.

```bash
./scripts/capture-docs-screenshots.sh
```

Windows (ohne Docker) — **wenn `.ps1` lokal durch Antimalware blockiert wird**, Server und Screenshots manuell:

```bash
# Client-Artefakte (ohne PowerShell)
./scripts/build-tvcli.sh   # oder nur Linux-Binaries im CI

# Server starten (eigenes Terminal)
export TEAMVAULT_ADDR=:8099 TEAMVAULT_DATA_DIR=./data
export TEAMVAULT_MASTER_UNLOCK_KEY_FILE=./secrets/unlock
export TEAMVAULT_BUNDLED_DOWNLOADS=./dist
go run ./cmd/teamvault

# Screenshots (zweites Terminal)
TV_URL=http://127.0.0.1:8099 node scripts/capture-docs-screenshots.mjs
```

Alternativ mit Docker (empfohlen, kein lokales `.ps1`):

```bash
./scripts/capture-docs-screenshots.sh
```

Windows mit PowerShell (nur wenn nicht blockiert):

```powershell
./scripts/capture-docs-screenshots.ps1
```

Voraussetzungen: Docker, Node.js/npm. Das Skript startet temporär `go run ./cmd/teamvault` in einem Container auf Port **8099**, führt Setup/Login/Onboarding durch und überschreibt die PNGs in `docs/images/` und `web/static/help/img/`. Die Desktop-App nimmt `scripts/capture-desktop-screenshots.mjs` auf (echte Oberfläche, simuliertes Backend, kein Server nötig).

Ohne Docker (Windows): Dev-Server lokal auf `:8099` starten (`go run ./cmd/teamvault` mit `TEAMVAULT_ADDR=:8099`), dann:

```powershell
$env:TV_URL = "http://127.0.0.1:8099"
$env:TV_BROWSER_CHANNEL = "msedge"
node scripts/capture-docs-screenshots.mjs
node scripts/capture-desktop-screenshots.mjs
```

Neu seit den Firmen-Policies: `admin-policy.png`, `app-no-connection.png`, `pwa-mobile.png`, `desktop-settings.png`, `desktop-no-connection.png`, `desktop-outdated.png`. Falls Playwright-Chromium nicht geladen werden kann (z. B. hinter Firmenproxy), einen installierten Browser über `TV_BROWSER_CHANNEL=msedge` oder `TV_BROWSER_EXECUTABLE` verwenden.
