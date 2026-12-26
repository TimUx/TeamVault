# TeamVault Desktop – Kurzanleitung

Native Desktop-App für Linux und Windows (Wails v2 / Go). **Reine Vault-Funktionen** — keine Konto-&-Sicherung- oder Administrations-Screens; diese bleiben der Web-UI vorbehalten. Nutzt denselben Zero-Knowledge-Server (REST-API) wie Web-UI und `tvcli`: Entschlüsselung findet ausschließlich lokal im Desktop-Prozess statt, niemals auf dem Server.

Interaktive Fassung auf der laufenden Instanz: **`/help/desktop`**.

![Konto & Sicherheit → Clients](images/account-clients.png)

Download: In der Web-App unter **Konto & Sicherheit → Clients** oder Hilfe **`/help/desktop`** — im oberen Download-Bereich das empfohlene Artefakt für die erkannte Plattform, darunter alternative Artefakte (AppImage/Installer) sowie alle Downloads (sichtbar nur, wenn der Plattform-Administrator die Desktop-Integration unter **Administration → Client-Integrationen** aktiviert hat; `/downloads/` bleibt immer verfügbar).

Desktop-Downloads enthalten die jeweilige Build-/Release-Version im angebotenen und gespeicherten Dateinamen, z. B. `teamvault-desktop-windows-amd64-v1.5.34.exe` oder `teamvault-desktop-windows-amd64-v1.5.34-setup.exe`. Die Download-URLs bleiben unverändert. Ältere Builds ohne Versionsmetadaten behalten ihren bisherigen Dateinamen.

![Hilfe → Desktop-App](images/help-desktop-download.png)

> **Besonders wichtige Konten:** Der Download von der TeamVault-Instanz ist nur so vertrauenswürdig wie der Server. Soll die App auch vor einem übernommenen Server schützen, müssen App und Updates aus einer geprüften Quelle kommen; siehe [Admin Guide 3.13](admin-guide.md#313-besonders-schützenswerte-konten).

## Was die App kann

| Bereich | Funktion |
|---------|----------|
| Vault | Secrets ansehen/anlegen/bearbeiten/löschen, Suche, Tag-Filter, Favoriten, TOTP-Code-Anzeige |
| Sharing | Eigene und mit mir geteilte Secrets werden unterschieden (Filter „Eigene“/„Geteilt“); Freigaben an Nutzer/Gruppen verwalten (hinzufügen, Rechtestufe wählen, entziehen), fehlende Gruppen-Schlüssel nachschlüsseln |
| Darstellung | Theme in den Einstellungen wählbar: **Systemeinstellung** (folgt automatisch der Betriebssystem-Präferenz, live), **Hell** oder **Dunkel**; Farbdesign: **Blau** (Standard), **Indigo**, **Teal**, **Graphit**, **Rose**, **Amber**, **Emerald** — Palette/Radius/Schrift analog zur Web-UI |
| Datenschutz | Optionaler Windows-Schalter, der das Hauptfenster von Bildschirmaufnahmen/Screensharing ausschließt; das Tray-Icon bleibt davon unberührt |
| Offline | Ciphertext-Snapshot lokal zwischengespeichert (Löschfrist per Firmen-Policy, Standard 30 Tage) — Lesen ohne Netzwerk möglich; Anlegen/Ändern/Löschen/Freigabe-Verwaltung nur online |
| Tray | Icon in der Systemleiste: Öffnen / Sperren / Beenden; Fenster schließen minimiert optional in den Tray statt zu beenden |
| SSH-Agent (Windows) | SSH-Schlüssel aus Secrets in PuTTY und kompatiblen Programmen nutzen, wenn der Administrator es erlaubt |
| Autostart | Ein/Aus in den Einstellungen — ganz ohne Admin-/Root-Rechte |

**Nicht enthalten** (bewusst — dafür Web-UI nutzen): Onboarding/Registrierung, Passwort-/2FA-Selbstverwaltung, jegliche Tenant- oder Plattform-Administration.

> Hinweis: Die frühere Ordner-Navigation der Desktop-App wurde entfernt und durch das Tag-Modell der Web-App ersetzt (mehrere Tags pro Secret, UND-verknüpfter Tag-Filter in der Seitenleiste).

## Installation (ohne Adminrechte)

### Windows

1. `teamvault-desktop-windows-amd64.exe` vom Release herunterladen.
2. Direkt ausführen (portable — kein Installer nötig, kein UAC-Prompt).
3. Optional: `teamvault-desktop-windows-amd64-setup.exe` — Installer im **Pro-Benutzer-Modus** (schreibt nur ins Benutzerprofil `%LOCALAPPDATA%`, keine Adminrechte erforderlich).

### Linux

1. Portables Binary: `teamvault-desktop-linux-amd64` herunterladen, `chmod +x`, ausführen.
2. **Oder** AppImage: `teamvault-desktop-linux-amd64.AppImage` herunterladen, `chmod +x`, ausführen — keine Installation, kein root nötig.

WebKitGTK (`libwebkit2gtk-4.1`) muss auf dem System vorhanden sein (auf den meisten Desktop-Distributionen bereits installiert); die AppImage-Variante bündelt keine System-Bibliotheken wie GTK/WebKit selbst.

## Erste Schritte

1. **Server-URL** eingeben → „Weiter“.
2. **Login** (Benutzername/Passwort).
3. Bei mehreren Tenant-Zuordnungen den Tenant im Dropdown auswählen; bei genau einem Tenant wird er automatisch verwendet. Gelingt die Anmeldung trotz richtigem Passwort nicht, unter **Organisation angeben** den Tenant-Slug eintragen (etwa bei eigenem LDAP-Verzeichnis des Tenants).
4. Falls aktiviert, den TOTP-Code in einem eigenen zweiten Schritt eingeben.
5. **Master-Passwort** zum Entsperren des Vaults (verlässt nie das Gerät).
6. Vault-Liste: Suche, Tag-Filter als Chips, Favoriten, Filter „Eigene“/„Geteilt“, Secret öffnen zum Ansehen/Kopieren/TOTP/Freigabe-Verwaltung; Detailaktionen nutzen dieselben flachen Inline-Icons wie die Web-UI.
7. Optional unter **Einstellungen** Theme und Farbdesign anpassen; die App übernimmt die Änderung sofort und speichert sie lokal.
8. Master-Passwort-Recovery läuft über die Web-App: im Unlock-Schritt auf **Recovery im Web öffnen** klicken und dort den Recovery-Ablauf nutzen.

![Desktop-App – Vault-Ansicht](images/help-desktop.png)

Ist der Server nicht erreichbar und keine Offline-Kopie vorhanden, meldet die App das auf dem Verbinden-Bildschirm:

![Desktop-App – Server nicht erreichbar](images/desktop-no-connection.png)

Offline-Snapshots werden nur nach explizitem Klick auf **Offline-Sync** aktualisiert. Beim ersten Mal fragt die App nach dem Software-Key: vorhandene Key-Datei laden oder einen neuen Key erzeugen und herunterladen. Zum Online-Entsperren wird kein Software-Key benötigt.

**Login merken:** Unter Windows ist die gemerkte Anmeldung an das Windows-Konto gebunden. Unter Linux liegt sie im Schlüsselbund (GNOME Keyring, KWallet). Dafür braucht die App das Programm `secret-tool`; unter Debian und Ubuntu steckt es im Paket `libsecret-tools`. Fehlt es, weist die App darauf hin, und Sie melden sich bei jedem Start neu an. Das Master-Passwort ist immer nötig.

## Offline nutzen

- Ohne Netzwerkverbindung: „Offline öffnen“ auf dem Verbinden-Bildschirm und Master-Passwort eingeben. Nach dem Software-Key fragt die App nur, wenn auf diesem Gerät keiner gemerkt ist oder der gemerkte nicht passt.
- Es wird ein gelber **Offline-Modus**-Hinweis angezeigt; Anlegen/Ändern/Löschen/Freigabe-Verwaltung ist deaktiviert (die Knöpfe sind ausgegraut), bis wieder online entsperrt wurde.
- Löschfrist: Ohne erneuten Sync wird die Kopie nach der vom Administrator vorgegebenen Zeit gelöscht (Standard 30 Tage, siehe [`offline-vault.md`](planning/offline-vault.md)). Das Datum steht in den Einstellungen.
- **Windows:** Die Offline-Datei ist zusätzlich an das Windows-Konto gebunden (DPAPI). Auf einem anderen Konto oder Gerät lässt sie sich auch mit Master-Passwort und Software-Key nicht öffnen. Unter Linux gibt es keine Entsprechung; dort schützen Dateirechte (`0600`), Software-Key und Master-Passwort.
- Ist weder der Server erreichbar noch eine Offline-Kopie vorhanden, zeigt die App beides mit Grund an und bietet **Erneut versuchen**.
- **Software-Key merken (nur Windows, freiwillig):** Mit **Auf diesem Gerät merken** speichert die App den Key an das Windows-Konto gebunden (DPAPI). Die Offline-Kopie lässt sich in diesem Konto dann allein mit dem Master-Passwort öffnen. Löschen: **Einstellungen → Gemerkten Software-Key löschen**; auch das Löschen der Offline-Kopie entfernt ihn. Unter Linux wird der Key nie gespeichert.
- Der Software-Key wird nur clientseitig erzeugt und ohne diese Auswahl nicht gespeichert. Eine Key-Datei auf demselben Gerät wie der Cache ist nicht unabhängig geschützt: vollständiger Dateisystemzugriff kann beide Dateien offenlegen.
- Die FIDO2-Profile HARDWARE und COMBINED sind bislang nur in der WebUI/PWA verfügbar; der Desktop-Client unterstützt noch keine FIDO2- oder TPM-Offline-Keys.
- Schreibt die Plattform oder der Tenant FIDO2 vor, wird ein neuer Desktop-Offline-Sync verweigert. Auch eine fehlende oder unbekannte Schlüsselrichtlinie blockiert den Sync; aktualisieren Sie in diesem Fall Server und Client. Bereits vorhandene oder kopierte Caches werden nicht aus der Ferne widerrufen.
- In den Einstellungen kann die lokale Offline-Kopie jederzeit gelöscht werden.

## Firmen-Policies

![Desktop-Einstellungen mit Firmen-Policies](images/desktop-settings.png)

Diese Werte kommen vom Server (**Administration → Krypto & Policy**) und sind in den Einstellungen nur lesbar: Sperren nach Inaktivität, beim Minimieren, bei Standby und Arbeitsplatzsperre, Leeren der Zwischenablage, Löschfrist der Offline-Daten, Druckverbot. Der zuletzt abgerufene Stand gilt auch ohne Netz.

- Die Zwischenablage wird nur geleert, wenn darin noch der kopierte Wert steht. Unter Windows landet er nicht im Zwischenablageverlauf und nicht in der Cloud-Zwischenablage.
- **Update erforderlich:** Lässt der Server die installierte Version nicht mehr zu, sperrt die App und zeigt den Download der neuen Version. Das gilt auch für die Offline-Kopie; nach dem Update ist sie wieder lesbar.
- Linux: Standby und Arbeitsplatzsperre werden über D-Bus (logind bzw. ScreenSaver) erkannt. Unter nativem Wayland ist das Minimieren nicht erkennbar.

## SSH-Agent für PuTTY (Windows)

Die App kann SSH-Schlüssel aus Secrets für PuTTY und Programme bereitstellen, die mit Pageant zusammenarbeiten. Der private Schlüssel verlässt TeamVault dabei nicht.

**Voraussetzungen**

- Der Administrator hat unter **Krypto & Policy** eine Frist für den SSH-Agent eingestellt (Standard: aus).
- Der Schlüssel steht im Secret in einem Feld **SSH Private Key** (Anlegen in der Web-UI), im OpenSSH- oder PEM-Format, RSA, ECDSA oder Ed25519, **ohne Passphrase**.
- `.ppk`-Dateien vorher in PuTTYgen über **Conversions → Export OpenSSH key** umwandeln.
- Der öffentliche Schlüssel ist auf dem Zielserver hinterlegt. Host und Benutzername kommen weiter aus der PuTTY-Sitzung.
- Pageant läuft nicht. PuTTY kennt nur einen Agent.

**Benutzen**

1. Secret öffnen und **Für SSH freigeben** klicken. Die Freigabe gilt, bis sie endet; nach einem Neustart der App ist sie erneut nötig.
2. In PuTTY verbinden. Die Option **Attempt authentication using Pageant** muss aktiv sein (Standard).
3. Die Rückfrage von TeamVault mit **Ja** bestätigen. Sie erscheint bei jeder Anmeldung.

Nur die gerade benötigten Schlüssel freigeben: Viele Server brechen nach etwa sechs angebotenen Schlüsseln ab.

**Wann die Freigabe endet**

| Ereignis | Schlüssel |
|---|---|
| Sperre durch Inaktivität oder Minimieren | bleiben bis zum Ablauf der Frist nutzbar; Entsperren hebt die Frist auf |
| Arbeitsplatzsperre, Standby, manuelles Sperren, Abmelden, Beenden | sofort entfernt |
| **SSH-Freigabe beenden** oder Secret gelöscht | sofort entfernt |

Bestehende SSH-Verbindungen laufen weiter.

## Tags & Sharing

- **Tags** ersetzen die frühere Ordner-Ablage: In der Seitenleiste listet die App alle im Vault verwendeten Tags auf; ein Klick aktiviert/deaktiviert den jeweiligen Filter (UND-Verknüpfung bei mehreren aktiven Tags), „Filter leeren“ setzt die Auswahl zurück. Tags werden beim Anlegen/Bearbeiten eines Secrets kommagetrennt eingegeben.
- **Eigene vs. geteilte Secrets**: Wie in der Web-UI zeigt „Eigene“ private und „Geteilt“ freigegebene Secrets; „Alle“ kombiniert beide. In allen Ansichten erscheinen nur Einträge mit eigenem Entschlüsselungszugriff. Administrative Inventar-Einträge ohne Zugriff werden nicht als Secrets angezeigt. Geteilte Einträge anderer Nutzer zeigen zusätzlich den Ersteller in der Liste an.
- **Freigabe verwalten**: In der Secret-Detailansicht öffnet der Icon+Text-Button „Freigabe verwalten“ eine eigene Ansicht mit den aktuellen Nutzer-/Gruppen-Freigaben (inkl. Rechtestufe: Bearbeiten/Freigeben/Admin), einem Formular zum Hinzufügen weiterer Freigaben sowie der Möglichkeit, bestehende Freigaben zu entziehen. Neu beigetretene Gruppenmitglieder ohne eigenen Schlüssel werden unter „Fehlende Gruppen-Schlüssel“ angezeigt und können dort direkt nachgeschlüsselt werden. Ist der Schlüssel eines Empfängers noch nicht bestätigt oder geändert, zeigt die App den Fingerabdruck und fragt nach (mit Schlüsselverzeichnis nur einmal für das Verzeichnis); nur nach einem persönlichen Vergleich bestätigen.
- Diese Funktionen benötigen eine Online-Verbindung (Server-API-Aufrufe wie in der Web-App) und sind im Offline-Modus deaktiviert.

## Autostart & Tray

- **Einstellungen → Autostart**: registriert einen reinen Pro-Benutzer-Eintrag (Windows: `HKCU\...\Run`; Linux: `~/.config/autostart/*.desktop`) — kein root/Admin nötig, wirkt nur für den aktuellen Benutzer.
- **Tray-Icon**: Rechtsklick/Klick → Öffnen, Sperren, Beenden. „Schließen minimiert in den Tray“ ist in den Einstellungen umschaltbar.
- **Windows**: Das Tray wird in die Wails/WebView2-Hauptschleife registriert; „Beenden“ über das Tray beendet Icon und Prozess gemeinsam.
- **Bildschirmaufnahme-Schutz (Windows)**: In den Einstellungen kann das Hauptfenster permanent von Screen-Capture/Screensharing ausgeschlossen werden. Das gilt nur für das App-Fenster, nicht für das Tray-Icon oder Linux-Desktops.
- **Linux**: Das Tray-Icon nutzt dieselbe GTK-Hauptschleife wie das App-Fenster (AppIndicator). Auf Desktops ohne AppIndicator-Unterstützung kann es mit `TEAMVAULT_NO_TRAY=1` deaktiviert werden — die App startet dann ohne Tray-Symbol.
- **Design**: In den Einstellungen zwischen **Systemeinstellung**, **Hell** und **Dunkel** wählen; die Auswahl wird sofort angewendet und dauerhaft gespeichert. Bei „Systemeinstellung“ reagiert die App live auf Änderungen der Betriebssystem-Theme-Einstellung. Zusätzlich ist das Farbdesign **Blau** (Standard), **Indigo**, **Teal**, **Graphit**, **Rose**, **Amber** oder **Emerald** wählbar — dieselben Vorgaben wie in der Web-UI.

## Selbst bauen

```bash
./scripts/build-desktop.sh        # Linux: Binary + AppImage
```

```powershell
.\scripts\build-desktop.ps1              # Windows: portable .exe
.\scripts\build-desktop.ps1 -Installer   # zusätzlich Pro-Benutzer-NSIS-Installer
```

Quellcode: [`clients/desktop`](../clients/desktop) (eigenes Go-Modul, referenziert `internal/cryptocore` des Hauptmoduls). CI (Tag `v*`): `.github/workflows/release.yml`, Jobs `desktop-linux` / `desktop-windows`.

Die Build-Skripte erzeugen pro Desktop-Artefakt eine gleichnamige `.version`-Begleitdatei in `dist/`. Bei manueller Bereitstellung unter `downloads/` diese mitkopieren; sie bestimmt den Download-Dateinamen unabhängig von der Server-Version. Ein Server-Update ersetzt eigene Builds dort durch die aus dem Image, danach neu ablegen.
