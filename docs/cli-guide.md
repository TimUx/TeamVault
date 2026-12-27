# TeamVault CLI (`tvcli`) – Kurzanleitung

Step-by-step für Endanwender. Interaktive Fassung auf der laufenden Instanz: **`/help/cli`**.

![Konto & Sicherheit → Clients](images/account-clients.png)

## Installation

### Einzeiler

**Windows (PowerShell):**

```powershell
$env:TEAMVAULT_URL='https://IHRE-VAULT-URL'; irm "$env:TEAMVAULT_URL/help/install/tvcli.ps1" | iex
```

**Linux:**

```bash
curl -fsSL "https://IHRE-VAULT-URL/help/install/tvcli.sh" | TEAMVAULT_URL="https://IHRE-VAULT-URL" bash
```

Die Skripte laden das Binary von `https://…/downloads/` (im Docker-Image automatisch bereitgestellt) und vergleichen es mit `https://…/downloads/SHA256SUMS`. Passt es nicht, wird nichts installiert, eine vorhandene Version bleibt. Das erkennt beschädigte Downloads, aber keinen manipulierten Server. Dagegen hilft eine Prüfsumme aus anderer Quelle, zum Beispiel vom Administrator: vorher `TEAMVAULT_SHA256` setzen.

In der Web-App: **Konto & Sicherheit → Clients** oder Hilfe **`/help/cli`** — Download und Installations-Einzeiler für Ihre Instanz (sichtbar nur, wenn der Plattform-Administrator die CLI-Integration unter **Administration → Client-Integrationen** aktiviert hat; `/downloads/` bleibt immer verfügbar).

### Manuell

1. Passende Datei von `/downloads/` holen (`tvcli-windows-amd64.exe`, `tvcli-linux-amd64`, …).
2. Ausführbar machen / in den PATH legen.

Admin-Build: `scripts/build-tvcli.ps1` bzw. `scripts/pack-clients.ps1` → nach `<data-dir>/downloads/` kopieren. Ein Update des Servers ersetzt die Dateien dort durch die aus dem Image; eigene Builds danach neu ablegen.

CI (Tag `v*`): `.github/workflows/tvcli.yml` baut die vier Standalone-Binaries und veröffentlicht sie am GitHub-Release.

## Einrichten

### Woher kommen URL, Tenant, Benutzername und API-Key?

Nach der Anmeldung finden Sie unter **Konto & Sicherheit → Clients** eine persönliche CLI-Übersicht. Dort stehen oben die passenden Downloads und darunter die Server-URL, der Tenant-Slug und Ihr Benutzername. Ein fertiger Login-Befehl kann direkt per Kopier-Icon übernommen werden.

- **URL:** die URL Ihrer geöffneten TeamVault-Instanz
- **Tenant-Slug:** wird in der Clients-Übersicht für Ihre aktuelle Organisation angezeigt
- **Benutzername:** Ihr TeamVault-Benutzername, ebenfalls in der Clients-Übersicht
- **API-Key:** optional; ein Plattform-Administrator erstellt ihn unter **Administration → API-Keys**. Der Token wird nur bei der Erstellung angezeigt und muss sofort sicher gespeichert werden. Für Vault-Zugriff den Scope `vault` verwenden.

```powershell
tvcli -base https://IHRE-VAULT-URL login -tenant IHR-TENANT -user IHR-USER
```

Bei aktivem TOTP wird der Code interaktiv abgefragt (optional leer lassen, wenn kein TOTP eingerichtet). Alternativ kann der Code im selben Login-Request mitgegeben werden — die Web-App nutzt dagegen einen **zweiten Schritt** nach Passwort/Passkey.

Oder API-Key (Admin → API-Keys, Scope `read` / `vault`):

```powershell
$env:TEAMVAULT_API_KEY = "tvk_…"
tvcli -base https://IHRE-VAULT-URL whoami
```

Statt der Umgebungsvariable geht auch eine Datei: `tvcli -api-key-file PFAD whoami`.

Die Sitzung gilt nur für die Server-Adresse, an der Sie sich angemeldet haben, und wird an keine andere gesendet. `tvcli -base https://IHRE-VAULT-URL logout` beendet sie. Mit API-Key wird die gespeicherte Sitzung nicht benutzt. Nach dem Update von einer Version bis 1.6.11 ist einmal eine neue Anmeldung nötig.

## Nutzen

```powershell
tvcli secrets list
tvcli secrets get -id sec_…
tvcli secrets create -title "VPN" -username alice
tvcli secrets update -id sec_… -title "VPN neu" -notes "…"
```

**Geheimnisse nicht als Argument übergeben.** Argumente stehen in der Prozessliste und in der Shell-Historie. Ohne Angabe fragt `create` das Passwort verdeckt ab. Für alles andere gibt es Dateien:

| Statt | Verwenden |
|-------|-----------|
| `-password` | `-password-file PFAD` |
| `-totp` | `-totp-file PFAD` |
| `-s3-secret` | `-s3-secret-file PFAD` |
| `-ssh-private` | `-ssh-private-file PFAD` |
| `-extra secret=…` | `-extra-file secret=Label:PFAD` |
| `-api-key` | `-api-key-file PFAD` oder `TEAMVAULT_API_KEY` |

`-` als Pfad liest die Standardeingabe (nur für einen Wert je Aufruf). Bei Passwort, TOTP, S3- und API-Key fragt `tvcli` im Terminal stattdessen verdeckt nach. Das Master-Passwort wird immer am Terminal abgefragt:

```bash
pwgen -s 24 1 | tvcli secrets create -title "VPN" -username alice -password-file -
tvcli secrets update -id sec_… -password-file -
```

Die bisherigen Argumente für Geheimnisse sind entfernt. Vor dem Update alle Skripte auf die rechte Spalte umstellen. `-extra` akzeptiert ausschließlich `text=Bezeichnung:Wert` für öffentliche Felder. Für andere Felder `-extra-file` verwenden. `escrow-combine` liest jeden Anteil aus einer eigenen Datei. Die Dateien nur für das ausführende Konto lesbar machen.

Ist der Vault-Schlüssel eines Empfängers (`-share-user`, `-share-group`) auf diesem Gerät noch nicht bestätigt oder hat er sich geändert, bricht der Befehl ab und zeigt den Fingerabdruck. Führt die Organisation ein Schlüsselverzeichnis, ist es einmalig dessen Fingerabdruck. Nach dem Vergleich den Befehl mit `-accept-changed-keys` wiederholen. In Skripten die Option nicht dauerhaft setzen, sonst entfällt die Prüfung.

Master-Passwort wird bei Bedarf **nur lokal** abgefragt.

Meldet `tvcli`, die Version sei veraltet und nicht mehr zugelassen, das Programm wie unter [Installation](#installation) durch die aktuelle Version ersetzen. Eigene Skripte mit API-Key können ihre Version im Header `X-TeamVault-Client: script/<Version>` angeben; nötig ist das nur, wenn der Administrator API-Keys ohne Versionsangabe sperrt.
