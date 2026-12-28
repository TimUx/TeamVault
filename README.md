# TeamVault

Self-hosted Passwortmanager für Firmennetze (Multi-Tenant) mit Ende-zu-Ende-Verschlüsselung.  
Secrets und Titel werden nur auf dem Gerät der Benutzer entschlüsselt, der Server speichert ausschließlich Ciphertext. **Grenze:** Die Web-App kommt vom Server. Wer ihn übernimmt, kann eine veränderte Web-App ausliefern und beim Entsperren mitlesen ([Einzelheiten](docs/security-architecture.md#11-was-zero-knowledge-hier-bedeutet)).

![Login](docs/images/login.png)

## Was die App kann

| Bereich | Funktionen |
|---------|------------|
| **Vault** | Secrets anlegen/öffnen (Titel, User, Passwort, Extra-Felder, TOTP), Suche/Tags, Import aus anderen Tools, Export einzeln/mehrere/alle, verschlüsselte Sicherung |
| **Sharing** | Pro berechtigtem User eigene Schlüsselhülle (asymmetrisch); alle Empfänger dürfen bearbeiten; Entzug mit Pflicht-Rotation; Secrets bleiben nutzbar, wenn der Ersteller gesperrt oder gelöscht ist |
| **Auth** | Lokales Login immer; optional LDAP/AD nur für Bind und Single Sign-on (OpenID Connect, Web); TOTP (Web: zweistufig); Passkeys (nur Login); Self-Service Passwort-Wechsel |
| **Vault-UX** | Favoriten (im verschlüsselten Secret-Payload), Sortierung A–Z/Z–A/Recent, Suche/Tags, flache App-Shell mit abgesetzter Sidebar/Header und wählbarem Farbdesign |
| **Onboarding und Recovery** | Master-Passwort und Schlüsselpaar mit persönlichem Recovery-Kit oder Admin-Escrow (Shamir). [Auf Admin-Escrow umstellen](docs/admin-guide.md#bestehende-organisation-auf-admin-escrow-umstellen) auch mit vorhandenen Secrets. |
| **Firmen-Policies** | Plattformweit für alle Mandanten: Zwischenablage leeren, Sperre bei Inaktivität/Minimieren/Standby/Arbeitsplatzsperre, Löschfrist für Offline-Daten, Drucksperre |
| **Offline** | Verschlüsselte Kopie zum Lesen ohne Netz in Web-App und Desktop; Web-UI als App installierbar (PWA: Windows, Linux, macOS, Android, iOS) |
| **Admin** | User/Gruppen, Firmen-CA, LDAP, SSO, SMTP, Krypto/Policy, Audit, API-Keys (`read`/`vault`/`admin`), Tenants, Storage-Migration, Instanz-Backup/Restore |
| **Clients** | Web-UI, CLI (`tvcli`), Desktop-App (Linux/Windows, reine Vault-Funktionen, Offline-Cache, Tray, Autostart) |
| **Datenspeicher** | SQLite (Standard) oder JSON. PostgreSQL ist optional vorgesehen und derzeit nicht implementiert. |

![Vault mit Sidebar und Secrets](docs/images/vault-secrets.png)

## Sicherheitsprinzipien (kurz)

1. Zero-Knowledge für gespeicherte Daten — kein Klartext-Secret auf dem Server; kein Schutz der Web-App vor einem übernommenen Server ([Grenzen](docs/security-architecture.md#11-was-zero-knowledge-hier-bedeutet))  
2. Client-Crypto — WebCrypto / NaCl / Argon2id  
3. Hybrid-Auth — LDAP nur Login, Rechte immer lokal  
4. Ein externes Bootstrap-Secret: Unlock-Keyfile (≥32 Byte Entropie)

Details: [`.cursor/rules/security-principles.mdc`](.cursor/rules/security-principles.mdc)

## Dokumentation

| Guide | Zielgruppe |
|-------|------------|
| [**Installationsanleitung**](docs/install-guide.md) | One-Liner Docker / Go, `.env`, Unlock-Key |
| [**User Guide**](docs/user-guide.md) | Alltag: Login, Onboarding, Vault, Sharing, Import/Export, Hilfe (`/help`, `/help/vault`) |
| [**CLI Guide**](docs/cli-guide.md) | tvcli installieren & nutzen (auch in der App: `/help/cli`) |
| [**Desktop Guide**](docs/desktop-guide.md) | Native Desktop-App (Linux/Windows): Installation ohne Adminrechte, Offline-Vault, Tray, Autostart |
| [**Admin Guide**](docs/admin-guide.md) | Betrieb: Setup, LDAP/SMTP, Escrow, Proxy/TLS, Instanz-Backup, CI |
| [**Technische Sicherheitsdokumentation**](docs/security-architecture.md) | IT-Security: Kryptografie, Schlüssel, Anmeldung, Zertifikate, Online-/Offline-Speicherung, Betriebsanforderungen und Grenzen |
| [**Roadmap**](docs/planning/roadmap-phase9plus.md) | Weitere Ausbaupfade (Hardening, UX, Perf, Features) |
| [**Vergleich Password Manager**](docs/planning/competitive-comparison.md) | TeamVault vs. Bitwarden, Vaultwarden, Passbolt, … |
| [Clients](clients/README.md) | CLI-Binaries & Desktop-App |
| [OpenAPI](docs/openapi.yaml) | REST-API (`GET /openapi.yaml` am Server) |
| [Planung](docs/planning/) | Architektur, Crypto, Entscheidungen |

## Lizenz

TeamVault steht unter der [GNU Affero General Public License, Version 3](LICENSE) (`AGPL-3.0-only`). Wer eine geänderte Fassung weitergibt oder anderen über das Netz anbietet, muss deren Quellcode ebenfalls anbieten.

Ausnahmen: [`internal/shamir`](internal/shamir/NOTICE.md) stammt von HashiCorp und steht unter MPL-2.0, die Bibliotheken in `web/static/vendor` behalten [ihre Lizenzen](web/licenses). Die Lizenztexte aller Bestandteile liegen jedem Release als `THIRD_PARTY_NOTICES.txt` bei und stehen auf jeder Instanz unter `/licenses.txt`.

## Entwickler & Version

**Entwickler:** Timo Braun  

Die laufende Version liefert `GET /api/version` bzw. `teamvault -version` (Build-Infos per `-ldflags`). In der Web-UI erscheinen Version (SemVer) und Mandantenname im kompakten Footer; Entwickler in Sidebar/Hilfe.

## Stack

| Schicht | Technologie |
|---------|-------------|
| Backend | Go (`cmd/teamvault`) |
| Web-UI | Vanilla JS eingebettet (`web/static`) |
| Client-Crypto | `web/static/cryptocore.js` / `internal/cryptocore` (Argon2id, NaCl) |
| Storage | SQLite (Default) oder JSON-File |
| Clients | `tvcli` (standalone Win/Linux), Desktop-App (Wails, Win/Linux) |

## Schnellstart

### One-Liner (empfohlen)

Die Docker-Installer benötigen **Cosign** für die Signaturprüfung von Release-Dateien und Image. Sie speichern den geprüften Digest in `.env`. Für Firmeninstallationen das Skript vor Ausführung prüfen und die [Betriebsabnahme](docs/operations-acceptance.md) dokumentieren.

**Docker** (Linux/macOS):

```bash
curl -fsSL https://raw.githubusercontent.com/TimUx/TeamVault/main/scripts/install-docker.sh | bash
```

**Docker** (Windows PowerShell):

```powershell
irm https://raw.githubusercontent.com/TimUx/TeamVault/main/scripts/install-docker.ps1 | iex
```

**Go** ohne Container (Go 1.25+):

```bash
curl -fsSL https://raw.githubusercontent.com/TimUx/TeamVault/main/scripts/install-go.sh | bash
```

```powershell
irm https://raw.githubusercontent.com/TimUx/TeamVault/main/scripts/install-go.ps1 | iex
```

Die **Docker**-Skripte fragen nach dem Installationspfad, legen dort nur Compose/Env + Unlock-Keyfile an (kein Git-Clone), wählen den **ersten freien Port ab 8080** und starten das GHCR-Image. **Go** nutzt dieselben Prinzipien (schlanke Installation, Release-Binary). Setup-URL steht in der Installer-Ausgabe. Details: [Installationsanleitung](docs/install-guide.md).

Danach: Wizard → Login → Onboarding → Vault.

![Setup: Tenant & Admin](docs/images/setup-tenant.png)

### Manuell (Entwicklung)

```bash
cp .env.example .env
mkdir -p secrets data
openssl rand -out secrets/teamvault_unlock 48
set -a; source .env; set +a
go test ./...
go run ./cmd/teamvault
```

## Docker

Die manuelle Compose-Installation verwendet einen festen GHCR-Digest. Die Installationsskripte wählen für Release-Tags die zugehörige Versionsnummer. Der Port ist nur auf `127.0.0.1` erreichbar; für den Zugriff aus dem Netz gehört ein Reverse Proxy mit HTTPS davor ([Anleitung](docs/install-guide.md#env-und-unlock-key)).

Unlock-Key **nicht** ins Image legen — als Keyfile mounten. Compose liest `.env` (Vorlage: `.env.example`):

```bash
cp .env.example .env
mkdir -p secrets
openssl rand -out secrets/teamvault_unlock 48
docker compose pull && docker compose up -d
# Vor einem Versionswechsel TEAMVAULT_IMAGE in .env aktualisieren.
# → http://127.0.0.1:8080/setup

# Nur bei Bedarf lokal bauen:
# docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build
```

Dateien: `Dockerfile`, `docker-compose.yml`, `docker-compose.build.yml`, `.env.example`, `.dockerignore`. Persistenz: Volumes `teamvault_data` und `teamvault_backups`. Vor jedem Update sichern: [Update und Rückweg](docs/admin-guide.md#42-update-und-rückweg).

## CLI

```powershell
.\scripts\build-tvcli.ps1
# → dist/tvcli-windows-amd64.exe, dist/tvcli-linux-amd64, …
.\dist\tvcli-windows-amd64.exe -base http://127.0.0.1:8080 login -tenant demo -user admin
```

## Desktop-App (Linux/Windows)

Native, reine Vault-App (Wails v2/Go) mit Offline-Cache, Tray-Icon, Autostart und konsistenten Icon+Text-Detailaktionen — ohne Adminrechte installier-/ausführbar. Details: [Desktop Guide](docs/desktop-guide.md).

```bash
./scripts/build-desktop.sh          # Linux: Binary + AppImage
```

```powershell
.\scripts\build-desktop.ps1 -Installer   # Windows: portable .exe + Pro-Benutzer-Installer
```

## CI (GitHub Actions)

Workflow [`.github/workflows/docker.yml`](.github/workflows/docker.yml): Unit-Tests im Docker-Target `test`, danach Image-Build und Push nach **GHCR**.

| Trigger | Tags (Auszug) |
|---------|----------------|
| `main` | `main`, `sha-…` |
| Release `v1.8.2` | `1.8.2`, `1.8`, `latest` (signiert) |

```bash
docker pull ghcr.io/timux/teamvault@sha256:8e4d3adfbeb2f65cfa78d7495927e5e4419a71091837d83a42eba4fca323b335
```

Die Compose-Vorlage und `.env.example` verwenden den Digest von Release 1.8.2. Bei bestehenden Installationen den Wert von `TEAMVAULT_IMAGE` in `.env` aktualisieren.

### Gitea Actions (lokal, Firmenproxy)

Die [Hinweise für eine lokale Gitea-Instanz](docs/gitea-ci.md) beschreiben einen optionalen Eigenbau. Die Workflow-Datei dafür muss lokal bereitgestellt werden. Für diese Images ist ein eigener Signatur- und Freigabeprozess erforderlich.

## Bootstrap-Unlock

| Umgebung | Variable |
|----------|----------|
| Prod | `TEAMVAULT_MASTER_UNLOCK_KEY_FILE` (Keyfile; bei Docker Pfad in `.env` → Compose-Mount) |
| Dev | `TEAMVAULT_MASTER_UNLOCK_KEY` (Fallback, Key-Bytes in Env — nicht in Install-Skripten) |

Vorlage: [`.env.example`](.env.example). Der Key entsperrt nur die **verschlüsselte Config** — keine Vault-Klartexte.

## Überblick

TeamVault umfasst Setup-Wizard, clientseitig verschlüsselten Vault, Sharing mit Envelope-Rotation, Import/Export und verschlüsselte Sicherung, Admin (User/LDAP/SMTP/Policy/Escrow/API-Keys/Instanz-Backup), Passkeys (nur Login), OpenAPI, CLI und Desktop-App.

Betriebs-Checkliste: [`SECURITY-REVIEW-CHECKLIST.md`](SECURITY-REVIEW-CHECKLIST.md) · Installation: [`docs/install-guide.md`](docs/install-guide.md)

![Dark Theme](docs/images/theme-dark.png)
