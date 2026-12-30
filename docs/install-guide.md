# TeamVault – Installationsanleitung

Schnelle Erstinstallation (Unlock-Keyfile, `.env`, Start).  
Betrieb und Admin-Themen danach: [Admin Guide](admin-guide.md).

**Entwickler:** Timo Braun · Repo: [github.com/TimUx/TeamVault](https://github.com/TimUx/TeamVault) · [Releases](https://github.com/TimUx/TeamVault/releases)

## Welche Variante?

| Variante | Voraussetzung | Wann |
|----------|---------------|------|
| **Docker** (empfohlen) | Docker + Compose v2 und Cosign für den Release-Installer | Produktion / einfacher Betrieb |
| **Go** | Go 1.25+ | Entwicklung / ohne Container |

**Docker-One-Liner** fragt nach dem Installationspfad (Enter = `~/teamvault`) und legt dort nur Betriebdateien an (`docker-compose.yml`, `.env`, Unlock-Keyfile) — **kein** vollständiger Git-Clone. Das Image kommt von **GHCR**.  
**Go-One-Liner** nutzt dieselben Prinzipien: Pfad-Abfrage, freier Port, schlanke Installation (`bin/teamvault`, `.env`, `secrets/`, `data/`) — **kein** Repo-Clone. Binary von GitHub Release (Fallback: einmaliger Build aus Quell-Archiv). Unlock-Key nur in der Keyfile.

## One-Liner: Docker

### Linux / macOS

```bash
curl -fsSL https://raw.githubusercontent.com/TimUx/TeamVault/main/scripts/install-docker.sh | bash
```

### Windows (PowerShell)

```powershell
irm https://raw.githubusercontent.com/TimUx/TeamVault/main/scripts/install-docker.ps1 | iex
```

Der Installer fragt nach dem **Installationspfad** (Enter = `~/teamvault`), lädt nur Compose/Env von GitHub Raw, wählt den **ersten freien Host-Port ab 8080** und schreibt ihn in `.env` (`TEAMVAULT_PUBLISH_PORT`). Setup-URL steht am Ende der Ausgabe, z. B. `http://127.0.0.1:8081/setup`.

Optional:

| Variable | Bedeutung | Default |
|----------|-----------|---------|
| `TEAMVAULT_DIR` | Installationsverzeichnis (überspringt die Abfrage) | Prompt, Vorschlag `~/teamvault` |
| `TEAMVAULT_PORT` | Host-Port festsetzen (muss frei sein) | erster freier Port ab `8080` |
| `TEAMVAULT_REF` | Release-Tag für Docker-Dateien | neuester Release-Tag, sonst Abbruch bei aktiver Prüfung |
| `TEAMVAULT_BUILD=1` | Lokal bauen (braucht Quellcode / Clone) statt GHCR-Pull | aus |
| `TEAMVAULT_VERIFY_SIGNATURE` | `1` prüft Manifest und Image. `0` schaltet die Prüfung ausdrücklich für Entwicklung ab. | `1` bei Release-Downloads |

Die Docker-Installer prüfen mit Cosign das signierte Prüfsummenmanifest und das Image für genau den Release-Tag. Sie vergleichen Compose und Env-Vorlage mit dem Manifest und speichern den geprüften Image-Digest in `.env`. Fehlende Nachweise, ein mehrdeutiger Digest oder eine ungültige Signatur stoppen die Installation. Das gilt auch beim Rückfall auf `main`, für externe Raw-Quellen und Releases bis einschließlich v1.6.11 ohne signiertes Manifest. Bei gestörter Release-Abfrage einen freigegebenen Tag explizit über `TEAMVAULT_REF` auswählen.

Bei `TEAMVAULT_BUILD=1` entsteht ein eigenes Image ohne Release-Prüfung. Das Installationsskript selbst vor Ausführung aus einer geprüften Quelle beziehen. Für die Übernahme ins Firmennetz gilt die [Betriebsabnahme](operations-acceptance.md).

Ohne Prompt (Automation):

```bash
TEAMVAULT_DIR=/opt/teamvault bash -c 'curl -fsSL https://raw.githubusercontent.com/TimUx/TeamVault/main/scripts/install-docker.sh | bash'
```

Beispiel Port festsetzen:

```bash
TEAMVAULT_PORT=9090 bash -c 'curl -fsSL https://raw.githubusercontent.com/TimUx/TeamVault/main/scripts/install-docker.sh | bash'
```

Stoppen / Logs / Update:

```bash
cd ~/teamvault
# Update: vorher sichern (siehe unten). Compose-Datei + Image: One-Liner erneut, oder:
docker compose pull && docker compose up -d
docker compose logs -f
docker compose down
```

**Vor jedem Update das Datenvolume sichern.** Ohne diese Sicherung gibt es keinen Weg zurück auf die alte Version: [Update und Rückweg](admin-guide.md#42-update-und-rückweg).

## One-Liner: Go (ohne Docker)

### Linux / macOS

```bash
curl -fsSL https://raw.githubusercontent.com/TimUx/TeamVault/main/scripts/install-go.sh | bash
```

### Windows (PowerShell)

```powershell
irm https://raw.githubusercontent.com/TimUx/TeamVault/main/scripts/install-go.ps1 | iex
```

Der Installer fragt nach dem **Installationspfad**, lädt `.env.example`, holt `bin/teamvault` vom **neuesten GitHub-Release** (oder baut einmalig aus einem Quell-Archiv — ohne Git-Clone), vergleicht es mit `SHA256SUMS` des Releases und wählt den **ersten freien Port ab 8080**. Go ≥ 1.23 nur nötig, wenn kein passendes Release-Binary existiert.

Optional:

| Variable | Bedeutung | Default |
|----------|-----------|---------|
| `TEAMVAULT_DIR` | Installationsverzeichnis (überspringt die Abfrage) | Prompt, Vorschlag `~/teamvault` |
| `TEAMVAULT_REF` | Release-Tag oder Branch | neuester Release-Tag, sonst `main` |
| `TEAMVAULT_PORT` | Listen-Port festsetzen | erster freier Port ab `8080` |
| `TEAMVAULT_BUILD=1` | Vollständiger Quell-Checkout im Installationsverzeichnis (Dev) | aus |
| `TEAMVAULT_SKIP_RUN=1` | Nur vorbereiten, nicht starten | aus |

Nur vorbereiten, nicht starten:

```bash
TEAMVAULT_SKIP_RUN=1 curl -fsSL https://raw.githubusercontent.com/TimUx/TeamVault/main/scripts/install-go.sh | bash
cd ~/teamvault
set -a; source .env; set +a
./bin/teamvault
```

## Was die Skripte anlegen

| Pfad | Docker | Go |
|------|--------|-----|
| Installationsverzeichnis | `docker-compose.yml`, `.env`, `secrets/` | `bin/teamvault`, `.env`, `secrets/`, `data/` |
| `secrets/teamvault_unlock` | Unlock-Keyfile — **separat sichern**. Docker: Datei `644`, Verzeichnis `700` (Container = nonroot). Go: `600` reicht |
| `.env` | Ports, Image-Digest, Keyfile-Pfad | Ports, `TEAMVAULT_ADDR`, Data-Dir |
| Persistenz | Docker-Volumes `teamvault_data` und `teamvault_backups` (automatische Backups) | `./data/` |

Kein vollständiger Git-Clone in der Standard-Installation. `TEAMVAULT_BUILD=1` lädt den Quellcode für lokale Builds (Docker-Image bzw. Go-Entwicklung).

## `.env` und Unlock-Key

Für Docker ist eine `.env` sinnvoll: Compose liest sie automatisch (Port, Image, Keyfile-Pfad).

```bash
cp .env.example .env
mkdir -m 700 -p secrets
openssl rand -out secrets/teamvault_unlock 48
chmod 644 secrets/teamvault_unlock   # Container läuft als nonroot; secrets/ bleibt 700
docker compose pull && docker compose up -d
```

| Variable | Rolle |
|----------|--------|
| `TEAMVAULT_PUBLISH_PORT` | Host-Port (Compose) |
| `TEAMVAULT_PUBLISH_BIND` | Host-Adresse, auf der der Port erreichbar ist, Default `127.0.0.1` |
| `TEAMVAULT_UNLOCK_KEY_HOST` | Host-Pfad zum Keyfile (Compose-Mount) |
| `TEAMVAULT_BACKUP_HOST` | Optional: Ordner auf dem Host statt des Volumes `teamvault_backups`; muss UID 65532 gehören |
| `TEAMVAULT_IMAGE` | Manuell und bei Branch-Installation der Digest aus `.env.example`. Der Release-Installer setzt die zugehörige feste Versionsnummer. |
| `TEAMVAULT_PULL_POLICY` | Compose-Pull, Default `missing`: Updates nur mit `docker compose pull` |
| `TEAMVAULT_MASTER_UNLOCK_KEY_FILE` | Pfad für den Go-Prozess (`.env` sourcen) |
| `TEAMVAULT_ADDR` / `TEAMVAULT_DATA_DIR` | Bind-Adresse / Datenverzeichnis (Go) |
| `TEAMVAULT_PUBLIC_URL` / `TEAMVAULT_BASE_PATH` / `TEAMVAULT_TRUST_FORWARDED` | Optional: öffentliche URL / Unterpfad / Proxy-Header (überschreibt Admin-UI); siehe [Admin Guide §6.3](admin-guide.md#63-unterpfad-domain--reverse-proxy) |

TeamVault spricht selbst nur HTTP. Der Container veröffentlicht den Port deshalb nur auf `127.0.0.1`; davor gehört ein Reverse Proxy mit HTTPS auf demselben Rechner, z. B. Caddy mit interner CA:

```caddy
vault.firma.local {
    tls internal            # oder: tls /pfad/cert.pem /pfad/key.pem
    reverse_proxy 127.0.0.1:8080
}
```

Danach Administration → **Zugriff & Proxy → Proxy-Header vertrauen** einschalten. Läuft der Proxy auf einem anderen Rechner, `TEAMVAULT_PUBLISH_BIND` auf die Adresse dieses Rechners setzen und den Port per Firewall auf den Proxy beschränken.

**Image für v1.8.3 festlegen**

Die Compose-Vorlage und `.env.example` verwenden den folgenden Digest. Bei einem Update nur die Zeile `TEAMVAULT_IMAGE` in der bestehenden `.env` ersetzen.

```bash
# in .env
TEAMVAULT_IMAGE=ghcr.io/timux/teamvault@sha256:b520afe67a84685dfa8567e18e56100bddb84f8ebdbcad9fea2fa2e9666c1973
```

**Ohne Internet:** Image auf einem Rechner mit Internet holen und übertragen:

```bash
docker pull ghcr.io/timux/teamvault:<version>
docker save ghcr.io/timux/teamvault:<version> -o teamvault.tar
# auf dem Server:
docker load -i teamvault.tar     # Version in .env eintragen, dann:
docker compose up -d
```

CI-Tags:

| Event | Beispiel-Tags |
|-------|----------------|
| Push `main` (`docker.yml`) | `main`, `sha-…` — Entwicklungsstand, nicht für den Betrieb |
| Release `v1.8.3` (`release.yml`) | `1.8.3`, `1.8`, `latest` — mit Cosign signiert, siehe [release-verification.md](release-verification.md#container-image) |

**Prod:** Unlock immer als Keyfile/Secret-Mount. Die Env-Variable `TEAMVAULT_MASTER_UNLOCK_KEY` (Key-Bytes direkt) ist nur Dev/Test-Fallback — die Install-Skripte setzen sie bewusst nicht.

## Nach dem Start

1. Im Browser `/setup` öffnen und Speicher, Organisation, Administratorkonto, Schlüsselschutz und Wiederherstellung einrichten.
2. Login → Vault-Onboarding (Master-Passwort + Recovery-Kit)  
3. Hinter Reverse Proxy: Administration → **Zugriff & Proxy** (oder Env, siehe Admin Guide §6.3)  
4. Weiter: [User Guide](user-guide.md) · [Admin Guide](admin-guide.md)

## Manuell (ohne One-Liner)

### Docker

```bash
git clone https://github.com/TimUx/TeamVault.git
cd TeamVault
cp .env.example .env
mkdir -p secrets
openssl rand -out secrets/teamvault_unlock 48
chmod 644 secrets/teamvault_unlock   # Docker nonroot; secrets/ auf 700 halten
docker compose pull && docker compose up -d
# lokaler Build: docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build
```

### Go

```bash
git clone https://github.com/TimUx/TeamVault.git
cd TeamVault
mkdir -p data secrets bin
openssl rand -out secrets/teamvault_unlock 48
cp .env.example .env
# TEAMVAULT_MASTER_UNLOCK_KEY_FILE in .env zeigt auf ./secrets/teamvault_unlock
set -a; source .env; set +a
go build -o bin/teamvault ./cmd/teamvault
./bin/teamvault
```

## Offline-Vault / PWA (optional)

Für **Offline-Lesen** im Browser (verschlüsselte lokale Kopie, Löschfrist per Policy, Standard 30 Tage) und **App-Shell ohne Netz** nach einmaligem Besuch:

- **HTTPS** oder `localhost` (Secure Context) — reines HTTP ohne TLS lädt keinen Service Worker
- Nach Online-Login: Vault entsperren → unter **Konto & Sicherheit → Offline-Vault** STANDARD (Software-Key), HARDWARE (FIDO2-Key) oder COMBINED (beide) einrichten → Opt-in „Offline vorhalten“ → **Jetzt synchronisieren**. Software-Keys werden nicht mit dem Cache gespeichert und müssen separat aufbewahrt werden.
- FIDO2 erfordert einen externen Security-Key und einen Browser mit WebAuthn-PRF und Benutzerverifikation. Verwenden Sie für die Serveradresse einen DNS-Namen oder `localhost`, nicht `127.0.0.1` oder eine andere IP-Adresse.
- Hardwareprofile sind derzeit nur im Web verfügbar. Die Plattform oder ein Tenant kann FIDO2 vorschreiben; der aktuelle Desktop verweigert dann einen neuen Offline-Sync, da er nur STANDARD unterstützt. TPM ist noch nicht verfügbar. Verwenden Sie aktuelle Server- und Client-Versionen: Ältere Clients können die Profilvorgabe ignorieren und bereits kopierte Caches lassen sich nicht aus der Ferne widerrufen.
- **Als App installieren:** Unter **Einstellungen → App installieren** bzw. über das Browsermenü (iPhone/iPad: Teilen → „Zum Home-Bildschirm“). Das Zertifikat muss auf dem Gerät vertrauenswürdig sein; eine Firmen-CA dafür auch auf Mobilgeräten verteilen. Anleitung: [User Guide](user-guide.md#als-app-installieren-handy-tablet-pc).
- **Nach einem Update:** Server und Clients gemeinsam aktualisieren und die Firmen-Policies unter **Krypto & Policy → Policy** prüfen; ein früher gespeicherter Inaktivitätswert (15 min) bleibt sonst bestehen. Sind alle Clients verteilt, dort unter **Veraltete Clients sperren** die Mindestversion anheben.
- Ohne Netz: Login-Seite **Offline entsperren** oder `/app` mit gespeicherter Kopie
- Details: [`docs/planning/offline-vault.md`](planning/offline-vault.md)

## Troubleshooting

| Symptom | Check |
|---------|--------|
| `missing unlock key` | Keyfile existiert? Pfad in `.env` / Compose-Mount korrekt? |
| Port belegt | One-Liner wählt automatisch den nächsten freien Port ab 8080; Pin: `TEAMVAULT_PORT=…` |
| `permission denied` auf Unlock-Key | Container = nonroot: `chmod 700 secrets && chmod 644 secrets/teamvault_unlock` |
| GHCR-Pull fehlgeschlagen | `docker login ghcr.io`; Package öffentlich/sichtbar? Sonst `TEAMVAULT_BUILD=1` / `docker-compose.build.yml` |
| Go zu alt | Go 1.25+ von [go.dev/dl](https://go.dev/dl/) |
| Setup erscheint erneut | Anderes Data-Dir oder anderes Unlock-Keyfile |
| Altes Image | [Daten sichern](admin-guide.md#42-update-und-rückweg), dann `docker compose pull && docker compose up -d`; bei fester Version zuerst `TEAMVAULT_IMAGE` in `.env` anheben |
| Von anderen Rechnern nicht erreichbar | Gewollt: Port liegt auf `127.0.0.1`. Reverse Proxy mit HTTPS davorschalten oder `TEAMVAULT_PUBLISH_BIND` setzen |

## Verwandte Doku

- [Admin Guide](admin-guide.md) — Betrieb, LDAP, Backup, Proxy  
- [User Guide](user-guide.md) — Vault, Import/Export, Sicherung  
- [README](../README.md) — Überblick  
- [SECURITY-REVIEW-CHECKLIST](../SECURITY-REVIEW-CHECKLIST.md) — Prod-Checkliste  
