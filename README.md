# TeamVault

Self-hosted, **Zero-Knowledge** Passwortmanager für Firmennetze (Multi-Tenant).  
Secrets und Titel werden nur im Browser entschlüsselt — Server und Storage sehen ausschließlich Ciphertext.

![Login](docs/images/login.png)

## Was die App kann

| Bereich | Funktionen |
|---------|------------|
| **Vault** | Secrets anlegen/öffnen (Titel, User, Passwort, Extra-Felder, TOTP), Suche/Tags, Import aus anderen Tools, Export einzeln/mehrere/alle, verschlüsselte Sicherung |
| **Sharing** | Pro berechtigtem User eigene Schlüsselhülle (asymmetrisch); alle Empfänger dürfen bearbeiten; Entzug mit Pflicht-Rotation; Secrets bleiben nutzbar, wenn der Ersteller gesperrt oder gelöscht ist |
| **Auth** | Lokales Login immer; optional LDAP/AD nur für Bind und Single Sign-on (OpenID Connect, Web); TOTP (Web: zweistufig); Passkeys (nur Login); Self-Service Passwort-Wechsel |
| **Vault-UX** | Favoriten (im verschlüsselten Secret-Payload), Sortierung A–Z/Z–A/Recent, Suche/Tags, flache App-Shell mit abgesetzter Sidebar/Header und wählbarem Farbdesign |
| **Onboarding** | Erzwungenes Master-Passwort + Schlüsselpaar; Recovery-Kit oder Admin-Escrow (Shamir) |
| **Firmen-Policies** | Plattformweit für alle Mandanten: Zwischenablage leeren, Sperre bei Inaktivität/Minimieren/Standby/Arbeitsplatzsperre, Löschfrist für Offline-Daten, Drucksperre |
| **Offline** | Verschlüsselte Kopie zum Lesen ohne Netz in Web-App und Desktop; Web-UI als App installierbar (PWA: Windows, Linux, macOS, Android, iOS) |
| **Admin** | User/Gruppen, Firmen-CA, LDAP, SSO, SMTP, Krypto/Policy, Audit, API-Keys (`read`/`vault`/`admin`), Tenants, Storage-Migration, Instanz-Backup/Restore |
| **Clients** | Web-UI, CLI (`tvcli`), Browser-Extension (Chrome/Edge/Firefox; Ausfüllen/Kopieren mit Origin-Match; Sichtbarkeit per Policy), Desktop-App (Linux/Windows, reine Vault-Funktionen, Offline-Cache, Tray, Autostart) |

![Vault mit Sidebar und Secrets](docs/images/vault-secrets.png)

## Sicherheitsprinzipien (kurz)

1. Zero-Knowledge — kein Klartext-Secret auf dem Server  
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
| [**Extension Guide**](docs/extension-guide.md) | Browser-Extension (auch: `/help/extension`) |
| [Extension Store-Vorbereitung](docs/extension-store/) | Chrome Web Store / Firefox AMO: Listing, Privacy Policy, Permissions, Store-Readiness |
| [**Admin Guide**](docs/admin-guide.md) | Betrieb: Setup, LDAP/SMTP, Escrow, Proxy/TLS, Instanz-Backup, CI |
| [**Technische Sicherheitsdokumentation**](docs/security-architecture.md) | IT-Security: Kryptografie, Schlüssel, Anmeldung, Zertifikate, Online-/Offline-Speicherung, Betriebsanforderungen und Grenzen |
| [**Roadmap**](docs/planning/roadmap-phase9plus.md) | Weitere Ausbaupfade (Hardening, UX, Perf, Features) |
| [**Vergleich Password Manager**](docs/planning/competitive-comparison.md) | TeamVault vs. Bitwarden, Vaultwarden, Passbolt, … |
| [Clients](clients/README.md) | CLI-Binaries & Extension |
| [OpenAPI](docs/openapi.yaml) | REST-API (`GET /openapi.yaml` am Server) |
| [Planung](docs/planning/) | Architektur, Crypto, Entscheidungen |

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
| Clients | `tvcli` (standalone Win/Linux), Browser-Extension, Desktop-App (Wails, Win/Linux) |

## Schnellstart

### One-Liner (empfohlen)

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

Compose zieht standardmäßig die von CI nach **GHCR** gepushten Images (`main` → `:latest`, Tags `v*` → SemVer), kein lokaler Build.

Unlock-Key **nicht** ins Image legen — als Keyfile mounten. Compose liest `.env` (Vorlage: `.env.example`):

```bash
cp .env.example .env
mkdir -p secrets
openssl rand -out secrets/teamvault_unlock 48
docker compose pull && docker compose up -d
# Image: ghcr.io/timux/teamvault:latest  (Prod: :1.5.18 in .env pinnen)
# → http://127.0.0.1:8080/setup

# Nur bei Bedarf lokal bauen:
# docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build
```

Dateien: `Dockerfile`, `docker-compose.yml`, `docker-compose.build.yml`, `.env.example`, `.dockerignore`. Persistenz: Volume `teamvault_data`.

## CLI & Extension

```powershell
.\scripts\build-tvcli.ps1
# → dist/tvcli-windows-amd64.exe, dist/tvcli-linux-amd64, …
.\dist\tvcli-windows-amd64.exe -base http://127.0.0.1:8080 login -tenant demo -user admin
```

Extension: Ordner `clients/extension` in Chrome/Edge (Entwicklermodus) laden — siehe [clients/README.md](clients/README.md).

## Browser Extension

Die Browser-Extension (Chrome, Edge, Firefox) ist ein reiner Client für
Ihren **eigenen** TeamVault-Server. Es gibt keinen zentralen,
TeamVault-betriebenen Cloud-Dienst — jede Installation läuft unter der
vom Kunden gewählten Adresse.

> The TeamVault browser extension connects to the TeamVault server
> configured by the user. TeamVault is self-hosted and can be operated
> under any customer-controlled URL.

- **Self-Hosted Server:** Server-URL wird im Popup selbst konfiguriert —
  `https://vault.company.de`, `https://passwords.example`, interne
  DNS-Namen, private IPs, `http://127.0.0.1:8080` (lokaler
  Entwicklungs-Default) oder beliebige weitere selbst gehostete Adresse.
  Kein fester Produktions-Server ist im Code hinterlegt.
- **Autofill:** Füllt Login-Formulare nur nach exaktem Origin-Match
  (Schema, Host, Port) und prüft die aktuelle Navigation unmittelbar vor
  dem Ausfüll-Vorgang erneut (Phishing-/Navigations-Schutz), siehe
  [Security-Architektur](docs/extension-store/security-architecture.md).
- **TOTP:** RFC-6238-konforme 6-stellige Codes, lokal aus dem
  entschlüsselten Vault-Eintrag berechnet.
- **Security:** Zero-Knowledge (Master-Passwort/private Key verlassen nie
  das Gerät), keine externen CDNs, keine Analytics/Tracking/Telemetrie.
- **Installation — Store:** Chrome Web Store / Firefox AMO (sobald
  veröffentlicht) — Store übernimmt Signierung und Auto-Update.
  Jedes Release liefert fertige Upload-Pakete
  (`teamvault-extension-chrome-<version>.zip`,
  `teamvault-extension-firefox-<version>.zip`) sowie
  `teamvault-extension-store-assets-<version>.zip` mit automatisch
  erzeugten Store-Screenshots und Listing-Texten
  (`scripts/pack-extension-stores.mjs`,
  `scripts/capture-extension-screenshots.mjs`).
  Store-Vorbereitung: [docs/extension-store/](docs/extension-store/)
  (Listing-Texte, Privacy Policy, Permission-Begründung, Store-Readiness).
- **Installation — Enterprise/Self-Hosted:** weiterhin über
  `scripts/pack-extension.mjs` / `cmd/pack-extension` als CRX/XPI/ZIP +
  Update-Manifest + Chrome/Firefox-Policy-Vorlagen, siehe
  [Extension Guide](docs/extension-guide.md).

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
| `main` | `latest`, `main`, `sha-…` |
| `v1.5.18` | `1.5.18`, `1.5` |

```bash
docker pull ghcr.io/timux/teamvault:latest
docker pull ghcr.io/timux/teamvault:1.5.18
```

Compose nutzt diese Images standardmäßig (`TEAMVAULT_IMAGE` in `.env`).

### Gitea Actions (lokal, Firmenproxy)

Workflow [`.gitea/workflows/build.yml`](.gitea/workflows/build.yml): baut die Binaries (`teamvault`, `tvcli`) und das Docker-Image in einer **lokalen Gitea-Instanz** inkl. Push in deren Registry. Hosts für Registry, Gruppe, Firmenproxy usw. werden über **Repository-Variablen/Secrets** konfiguriert — siehe [docs/gitea-ci.md](docs/gitea-ci.md).

## Bootstrap-Unlock

| Umgebung | Variable |
|----------|----------|
| Prod | `TEAMVAULT_MASTER_UNLOCK_KEY_FILE` (Keyfile; bei Docker Pfad in `.env` → Compose-Mount) |
| Dev | `TEAMVAULT_MASTER_UNLOCK_KEY` (Fallback, Key-Bytes in Env — nicht in Install-Skripten) |

Vorlage: [`.env.example`](.env.example). Der Key entsperrt nur die **verschlüsselte Config** — keine Vault-Klartexte.

## Überblick

TeamVault umfasst Setup-Wizard, Zero-Knowledge-Vault, Sharing mit Envelope-Rotation, Import/Export und verschlüsselte Sicherung, Admin (User/LDAP/SMTP/Policy/Escrow/API-Keys/Instanz-Backup), Passkeys (nur Login), OpenAPI, CLI und Browser-Extension.

Betriebs-Checkliste: [`SECURITY-REVIEW-CHECKLIST.md`](SECURITY-REVIEW-CHECKLIST.md) · Installation: [`docs/install-guide.md`](docs/install-guide.md)

![Dark Theme](docs/images/theme-dark.png)
