# TeamVault Clients

**Endnutzer-Anleitungen:** [CLI](../docs/cli-guide.md) · [Desktop](../docs/desktop-guide.md) · [User Guide](../docs/user-guide.md)  
**Server-Installation:** [Installationsanleitung](../docs/install-guide.md)  
Auf der laufenden Instanz: **`/help`**, **`/help/cli`**, **`/help/desktop`**.

## Crypto (geteilt)

| Client | Modul |
|--------|--------|
| WebUI | `web/static/cryptocore.js` |
| CLI | `internal/cryptocore` (Go, Phase 2) |
| Desktop | `internal/cryptocore` (Go, direkt referenziert via nested Go-Modul, kein JS-Crypto) |

Keine eigene Kryptologik in CLI/Desktop — nur die Phase-2-Primitive.

Bei Änderungen an der JS-Crypto: `web/static/cryptocore.js` ist die Quelle; nach `clients/js/` kopieren. CI prüft die SHA-256-Gleichheit beider Dateien. Ebenso ist `docs/openapi.yaml` die Quelle für `internal/server/openapi.yaml`.

## CLI (`tvcli`)

Standalone-Binaries (kein Go/Laufzeit nötig): **Windows** und **Linux**, amd64 + arm64.

```powershell
# Release-Build (CGO_ENABLED=0, Cross-Compile)
.\scripts\build-tvcli.ps1
# → dist/tvcli-windows-amd64.exe
# → dist/tvcli-linux-amd64
# → dist/tvcli-windows-arm64.exe
# → dist/tvcli-linux-arm64
```

CI (Tag `v*`): `.github/workflows/tvcli.yml` baut die Artefakte und veröffentlicht sie am GitHub-Release.

```bash
./scripts/build-tvcli.sh
```

Auslieferung: passende Datei kopieren und ausführen (Windows: `.exe`, Linux: `chmod +x`).

```powershell
# Dev
go run ./cmd/tvcli -base http://127.0.0.1:8080 login -tenant t1 -user admin
go run ./cmd/tvcli whoami
go run ./cmd/tvcli secrets list
go run ./cmd/tvcli secrets get -id sec_…
go run ./cmd/tvcli secrets create -title "VPN" -username alice
go run ./cmd/tvcli secrets update -id sec_… -title "VPN neu" -notes "…"
go run ./cmd/tvcli secrets create -title "Git" -username git `
  -url https://git.example.local -ssh-private-file .\id_ed25519 -tags infra,git
go run ./cmd/tvcli secrets create -title "S3" -s3-access AKIA… -s3-secret-file .\s3.key `
  -cert-file .\tls.crt -extra-file secret=AppToken:.\token.txt
go run ./cmd/tvcli version
# oder API-Key:
$env:TEAMVAULT_API_KEY = "tvk_…"
go run ./cmd/tvcli whoami
```

`secrets create` Flags (Auswahl): `-urls`, `-url` (wiederholbar), `-notes`, `-totp-file`, `-tags`, `-favorite`, `-folder`, `-visibility private|shared`, `-share-user` / `-share-group` (wiederholbar), `-ssh-private-file`, `-ssh-public[-file]`, `-s3-access`, `-s3-secret-file`, `-cert[-file]`, `-extra` (`text=label:value`) / `-extra-file` (`type=label:path`). `secrets update -id …` ändert nur gesetzte Felder. `secrets list` nutzt paginierte API-Antworten. `secrets get` gibt den Payload als JSON aus.

## Desktop-App (`clients/desktop`)

Native Vault-App (Wails v2/Go) für Linux/Windows — eigenständige, schlanke Oberfläche (kein Reuse der Web-UI), reine Vault-Funktionen (kein Konto-/Backup-/Admin-Bereich), Offline-Ciphertext-Cache, Tray-Icon, Autostart ohne Adminrechte und konsistente Icon+Text-Detailaktionen. Details: [Desktop Guide](../docs/desktop-guide.md).

Eigenes, nested Go-Modul (`clients/desktop/go.mod`, `replace … => ../..`), referenziert `internal/cryptocore` des Hauptmoduls direkt — kein separater Krypto-Code, gesamte Netzwerk-/Krypto-Logik läuft im Go-Backend (nicht im WebView-JS).

```bash
./scripts/build-desktop.sh          # Linux: Binary + AppImage (linuxdeploy)
```

```powershell
.\scripts\build-desktop.ps1              # Windows: portable .exe
.\scripts\build-desktop.ps1 -Installer   # zusätzlich Pro-Benutzer-NSIS-Installer
```

CI (Tag `v*`): `.github/workflows/release.yml`, Jobs `desktop-linux` / `desktop-windows` bauen und veröffentlichen die Artefakte am GitHub-Release.

## Shamir Escrow

```powershell
# nach Escrow-Keypair in der Admin-UI, oder:
go run ./cmd/tvcli escrow-split -k 3 -n 5 -in escrow.sk
go run ./cmd/tvcli escrow-combine share1.hex share2.hex share3.hex
```

Browser: Admin-UI „Escrow-Keypair + Shares“ (vendored `secrets.js-grempe`).
