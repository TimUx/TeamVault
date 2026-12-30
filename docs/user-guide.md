# TeamVault – User Guide

Anleitung für den Alltag: Anmelden, Vault nutzen, teilen, Absichern.  
Installation: [Installationsanleitung](install-guide.md) · Betrieb: [Admin Guide](admin-guide.md).

Version und Entwickler (Timo Braun) sehen Sie unten in der App bzw. unter Login.

## Inhaltsverzeichnis

- [Zwei Passwörter — warum?](#1-zwei-passwörter--warum)
- [Erste Anmeldung](#2-erste-anmeldung)
- [Vault-Onboarding](#3-vault-onboarding-einmalig)
- [Vault entsperren](#4-vault-entsperren)
- [Secrets](#5-secrets)
- [Konto & Sicherheit](#6-konto--sicherheit-tabs-für-sicherheit-und-konto)
- [CLI](#7-cli-tvcli)
- [Desktop-App](#8-desktop-app)
- [Gute Praxis](#9-gute-praxis)
- [Hilfe](#10-hilfe)

![Login](images/login.png)

## 1. Zwei Passwörter — warum?

| Geheimnis | Zweck |
|-----------|--------|
| **Login-Passwort** (oder Passkey; bei TOTP: zweiter Login-Schritt) | Session beim Server |
| **Master-Passwort** | Entschlüsselt Ihren privaten Schlüssel **nur im Browser** |

Der Server sieht niemals Ihr Master-Passwort und niemals Klartext-Secrets (Zero-Knowledge). Das gilt, solange der Server unverändert ist: Wer ihn kontrolliert, könnte eine manipulierte Web-App ausliefern. Für besonders kritische Konten eignet sich deshalb die Desktop-App aus der geprüften Quelle Ihrer IT. Geben Sie Ihr Master-Passwort dann nicht mehr in der Web-App ein.

## 2. Erste Anmeldung

1. URL Ihrer Instanz öffnen → **Login**
2. **Schritt 1:** Benutzername und Login-Passwort; optional **Passkey** statt Passwort oder, falls eingerichtet, der Knopf für die Anmeldung mit dem Firmenkonto (SSO)
3. **Schritt 2 (nur bei aktivem TOTP):** Nach erfolgreicher Prüfung von Passwort oder Passkey erscheint ein zweiter Schritt mit **sechs Einzelfeldern** für den Authenticator-Code. Ohne eingerichtetes TOTP entfällt dieser Schritt.
4. **Login-Passwort (lokal):** mindestens 16 Zeichen, Groß- und Kleinbuchstaben, Ziffer, Sonderzeichen, **keine Umlaute** (LDAP-User nutzen ihr AD-Passwort). Leicht zu erratende Passwörter wie „Willkommen-2026!“ werden abgelehnt; die Anzeige unter dem Feld zeigt die Stärke.
5. **Erste Anmeldung mit einem Passwort vom Administrator:** Es gilt nur einmal. TeamVault führt Sie zuerst zu einem eigenen Passwort, danach je nach Vorgabe zu 2FA und Passkey.

Nach mehreren falschen Eingaben müssen Sie kurz warten. Gab es Fehlversuche mit Ihrem Konto, sehen Sie das nach der nächsten Anmeldung. **Waren Sie das nicht, ändern Sie Ihr Login-Passwort und informieren Sie die IT.**

Passen Ihre Zugangsdaten zu mehreren Organisationen, folgt nach dem Passwort eine Auswahl; die zuletzt gewählte ist voreingestellt.

Bei mehreren Organisationen mit aktiviertem LDAP erscheint **Organisation angeben**. Tragen Sie dort das Kürzel Ihrer Organisation ein, wenn Sie sich zum ersten Mal anmelden und die automatische Zuordnung fehlschlägt. Das gilt auch bei einem gemeinsamen Verzeichnis, etwa wenn derselbe Benutzername bereits in einer anderen Organisation vergeben ist. Der Browser übernimmt das Kürzel bei der nächsten Anmeldung nicht automatisch.

Oben rechts: **Hilfe** (ohne Login) öffnet die Client-Anleitungen unter `/help`. Hinweis unter dem Formular: Version und Entwickler. Optional **Offline entsperren**, wenn bereits eine lokale Ciphertext-Kopie auf dem Gerät liegt (siehe §6). Passkeys betreffen nur den Login — der Vault braucht weiterhin das Master-Passwort.

Nach dem Login (oder nach Onboarding) erscheint **Vault entsperren**:

![Vault entsperren](images/vault-unlock.png)

## 3. Vault-Onboarding (einmalig)

Beim ersten Vault-Zugriff führt ein **zweistufiger Assistent** durch die Einrichtung:

1. **Schritt 1 — Master-Passwort:** mindestens 16 Zeichen, mit Groß- und Kleinbuchstaben, Ziffer und Sonderzeichen; **Umlaute und Leerzeichen sind erlaubt** → **Schlüssel erzeugen** (läuft lokal im Browser)
2. **Schritt 2 — Recovery-Kit** (bei Modus *User Recovery-Kit*): Kit **kopieren** oder **herunterladen**, Checkliste abarbeiten, Häkchen **Ich habe das Recovery-Kit außerhalb von TeamVault gesichert** setzen → **Weiter zur App**
3. Bei **Admin-Escrow** entfällt das Kit — nach der Schlüsselerzeugung direkt **Weiter zur App**. Nach dem ersten Entsperren bittet TeamVault Sie, den Fingerabdruck des Escrow-Schlüssels mit der Administration zu vergleichen, persönlich oder am Telefon. Erst danach ist ein vergessenes Master-Passwort wiederherstellbar. Hat niemand die Hinterlegung angekündigt, nicht bestätigen, sondern nachfragen: Wer diesen Schlüssel besitzt, kann Ihren ganzen Vault öffnen.

![Onboarding Schritt 1](images/onboard.png)

![Recovery-Kit](images/onboard-recovery-kit.png)

Ohne Master-Passwort **und** ohne Recovery-Kit (bzw. ohne Admin-Escrow-Prozess) sind Ihre Secrets **nicht wiederherstellbar**. Bewahren Sie das Kit außerhalb von TeamVault auf, am besten ausgedruckt an einem verschlossenen Ort.

## 4. Vault entsperren

Am Sperrbildschirm führt **Master-Passwort vergessen?** online zur Wiederherstellung. Offline zuerst die Verbindung wiederherstellen. Das Kit bleibt verdeckt, bis **Kit anzeigen** gewählt wird.

Nach dem Login erscheint **Vault entsperren**. Master-Passwort eingeben → **Entsperren** (auch mit **Enter**).

- Bei Inaktivität (Default ca. 15 Minuten) sperrt die App den Vault erneut (opakes Overlay).
- Beim Sperren entfernt die Web-App alle entschlüsselten Daten aus Seite und Arbeitsspeicher. **Nicht gespeicherte Eingaben gehen dabei verloren**, ebenso ein gerade angezeigtes Recovery-Kit. Ein Hinweis nach dem Entsperren sagt das. Danach öffnet sich **Meine Secrets**.
- Logout beendet die Server-Session; der Schlüssel im Speicher wird gelöscht.

Oben rechts: Theme-Umschalter als **Sonne/Mond-Icon** (schneller manueller Wechsel), Sicherheitsstatus und **Sperren**. Unter **Konto & Sicherheit → Einstellungen → Darstellung** lässt sich das Theme dauerhaft auf **Systemeinstellung** (folgt automatisch der Betriebssystem-Präferenz und reagiert live auf deren Änderung), **Hell** oder **Dunkel** setzen; die Wahl wird lokal gespeichert. Zusätzlich wählen Sie dort das **Farbdesign**: **Blau** (Standard), **Indigo**, **Teal**, **Graphit**, **Rose**, **Amber** oder **Emerald**. Web-UI und Desktop-App verwenden dieselben Vorgaben. Die Web-App nutzt eine flache App-Shell mit farblich abgesetzter Sidebar und Header sowie kompaktem Footer; Sidebar und Primäraktionen nutzen flache Inline-Icons. Die Hauptbereiche **Vault**, **Konto & Sicherheit** und **Administration** sind einklappbar (Zustand wird im Browser gemerkt). Unter **Konto & Sicherheit** sind **Passwörter & 2FA**, **Offline-Vault**, **Clients** und **Einstellungen** getrennte Menüpunkte. Administration ist zusätzlich in **Tenant-Administration** und **Plattform-Administration** getrennt. Auf schmalen Viewports: Menü-Taste öffnet die Sidebar (Schließen mit Backdrop oder **Escape**).

![Dark Theme](images/theme-dark.png)

## 5. Secrets

Nach dem Entsperren: linke **Sidebar** mit Icons. Unter Vault getrennt:

| Menü | Inhalt |
|------|--------|
| **Meine Secrets** | Private Secrets (nur Sie) — `visibility=private` |
| **Geteilte Secrets** | Team-Secrets mit User-/Gruppen-Freigabe — `visibility=shared` (auch wenn Sie der Anleger sind) |
| **Favoriten** | Von Ihnen markierte Einträge (Stern in der Liste; im verschlüsselten Secret-Payload gespeichert) |
| **Neu anlegen** | Formular für einen neuen Eintrag |
| **Import** | Dateien aus anderen Passwortmanagern übernehmen |
| **Sicherung** | Verschlüsselte `.tvbak`-Backup / Wiederherstellen |

Kein vermischter „Alle“-Eintrag. Die **Suche** steht direkt über der Liste, auch auf dem Smartphone. In der rechten Steuerleiste (mobil: unter der Liste) sind **Ansicht** (Liste/Tabelle/Kacheln) und **Sortierung**; **Optionen ausblenden** schafft Platz für die Liste. **Tags** erscheinen als immer sichtbare, abgerundete Filter-Chips (Mehrfachauswahl, UND). Der Bereich **Export** zeigt die Formate als beschriftete Schaltflächen. Auf schmalen Bildschirmen erscheint jeder Eintrag als Karte mit beschrifteten Kopierknöpfen.

**Ansicht:** Standard ist **Tabelle**; Umschalter Liste / Tabelle / Kacheln (Preference lokal im Browser) oben in der rechten Steuerleiste. **Sortierung** direkt daneben als eigene Icon-Gruppe: A–Z, Z–A oder zuletzt bearbeitet. Tabelle und Kacheln laden zusätzlich Benutzer, Tags, **freigegebene Gruppen** und Favorit; Liste zeigt Titel, Benutzer, Tags und Gruppen kompakt. Favoriten erscheinen in allen Listen oben in einer Gruppe **Favoriten** (Stern-Toggle pro Zeile).

![Meine Secrets – Tabelle (Standard)](images/vault-secrets-table.png)

![Meine Secrets – Liste](images/vault-secrets.png)

![Meine Secrets – Kacheln](images/vault-secrets-tiles.png)

![Navigation](images/nav-sidebar.png)

![Geteilte Secrets](images/vault-shared.png)

### Anlegen

Sidebar **Neu anlegen**: Titel, Tags, Benutzername und Passwort sind immer sichtbar. Weitere Felder über **Feld hinzufügen**:

| Typ | Inhalt |
|-----|--------|
| Website (URL) | Mehrfach möglich |
| TOTP-Seed | base32 oder `otpauth://` |
| Notizen / Tags / Favorit | wie bisher |
| SSH Private/Public Key | Paste oder **Datei laden**. Für den SSH-Agent der Desktop-App: OpenSSH- oder PEM-Format ohne Passphrase, siehe [Desktop Guide](desktop-guide.md#ssh-agent-für-putty-windows) |
| S3 Access / Secret Key | Zugangsdaten |
| Zertifikat (PEM) | Paste oder Datei |
| Freitext / Geheimnis | Custom-Felder |

Beim Anlegen zuerst **Privat** oder **Geteilt** wählen:

- **Privat** — erscheint nur unter **Meine Secrets**; nur Sie haben Zugriff.
- **Geteilt** — erscheint unter **Geteilte Secrets** (auch für den Anleger, nicht unter Meine Secrets). Mindestens ein User oder eine Gruppe ist Pflicht; alle Berechtigten können den Eintrag bearbeiten.

Titel und Payload werden vor dem Upload verschlüsselt; der Server speichert nur Ciphertext.

**Generator:** Länge und Symbole einstellen → **Generator** füllt das Passwortfeld (CSPRNG im Browser).

![Secret anlegen](images/vault-create.png)

### Öffnen & Bearbeiten

In der Liste **Öffnen** — Detail erscheint als **Modal** über der Liste (Schließen mit Button, Backdrop oder **Escape**). Klartext nur im Browser. Felder mit **Kopieren** / **Anzeigen**; Key/Zertifikat zusätzlich **Download**. Live-**TOTP** erscheint, wenn ein Seed hinterlegt ist. Mehrere Websites werden einzeln angezeigt.

**Bearbeiten** im Modal: dieselben Kernfelder wie beim Anlegen (Titel, Tags, Benutzername, Passwort inkl. Generator) sowie **Feld hinzufügen** für Website/URL, TOTP-Seed, Notizen, Favorit, SSH-Keys, S3, Zertifikat, Freitext/Geheimnis. Speichern verschlüsselt clientseitig (`PUT /api/secrets/{id}`). Bei geteilten Secrets kann jeder mit Envelope speichern.

Hat jemand anderes das Secret in der Zwischenzeit geändert, warnt TeamVault beim Speichern, statt die andere Änderung stillschweigend zu überschreiben. In der Web-App entscheiden Sie dann, ob Ihre Fassung gelten soll. Desktop-App und CLI speichern in diesem Fall nichts und melden den Konflikt.

![Secret bearbeiten](images/vault-secret-edit.png)

![Secret-Detail (Modal)](images/vault-secret-detail.png)

**Zwischenablage im Browser.** TeamVault versucht nach der eingestellten Frist, den eigenen unveränderten Text zu entfernen. Ohne erteilte Leseberechtigung bitte selbst leeren. Auch nach dem Schließen des Tabs oder bei aktiver Zwischenablagehistorie können Kopien erhalten bleiben.

### Teilen

Im Secret-Detail unter **Zugriff** verfügbare User und Gruppen auswählen (Klick, Leertaste oder nach rechts ziehen), die Rechte prüfen und mit **Mit … teilen** bestätigen. Erst dann wird geteilt. Wer nur das Recht **Teilen** hat, kann die Rechte anderer erweitern, aber nicht kürzen. Entfernen rotiert den Datenschlüssel (alter Schlüssel wird ungültig).  
Jeder Empfänger erhält einen eigenen Umschlag um den Datenschlüssel (kein gemeinsames Gruppenpasswort). Empfänger müssen im gleichen Tenant **onboarded** sein.

Ein privates Secret wird durch Teilen zum **geteilten** Secret und wandert in die Liste **Geteilte Secrets**. Entfernen aller Freigaben macht es wieder privat.

| Recht | Erlaubt |
|---|---|
| **Bearbeiten** | Öffnen und ändern — das hat jeder Empfänger |
| **Teilen** | zusätzlich an weitere User und Gruppen freigeben |
| **Verwalten** | zusätzlich Zugriff entziehen und löschen |

Wird der Anleger gesperrt oder gelöscht, bleibt das Secret für alle Empfänger nutzbar; sie können es dann auch weiter teilen.

Die Tabelle **Geteilte Secrets** zeigt Anleger, User- und Gruppen-Freigaben. **Meine Secrets** bleibt ohne Freigabe-Spalten (nur Teilen-Aktion).

Wird ein User **neu in eine Gruppe** aufgenommen oder später erst onboardet, erhält er bestehende Gruppen-Secrets erst nach einer Zustimmung. Wer ein Secret teilen darf (Eigentümer oder Recht **Teilen**), sieht nach dem Entsperren einen Hinweis, prüft Name und Fingerabdruck und wählt **Zugriff geben**. Der Server erzeugt keine Umschläge (Zero-Knowledge).

**„Schlüssel vergleichen“:** Bevor Sie zum ersten Mal etwas mit einer Person teilen, fragt TeamVault nach ihrem Fingerabdruck. Führt Ihre Organisation ein Schlüsselverzeichnis, vergleichen Sie stattdessen nur einmal dessen Fingerabdruck mit der Administration. **„Schlüssel hat sich geändert“** erscheint, wenn ein bekannter Schlüssel ein anderer ist. Lassen Sie sich den Fingerabdruck persönlich oder am Telefon vorlesen (**Passwörter & 2FA → Schlüssel**) und bestätigen Sie nur, wenn er übereinstimmt. Im Zweifel **Abbrechen** wählen und die IT fragen.

**Import** legt Secrets immer als **privat** an.

**Nur lesen:** Ist dieses Recht vom Plattform-Admin erlaubt, können Empfänger das Secret ansehen und kopieren, aber nicht ändern, teilen oder löschen. Es ist dann für neue Freigaben vorausgewählt. Das Passwort selbst kennen sie trotzdem.

### Tags & Suche

Beim Anlegen **Tags** setzen (Komma-getrennt). Der Tag-Filter in der rechten Steuerleiste zeigt die Tags der bisher angezeigten Einträge (**Alle Tags laden** ergänzt die übrigen) als klickbare Chips und filtert nach **einem oder mehreren Tags mit UND-Logik** (z.&nbsp;B. Storage **und** Block **und** Prod); die Suche trifft **Titel, Tags, Benutzername, Ersteller und Gruppen** (clientseitig bzw. aus der API).

![Tag-Filter](images/vault-tag-filter.png)

### TOTP im Eintrag

Über **Feld hinzufügen → TOTP-Seed** (base32 oder `otpauth://`). In der Detailansicht erscheint der aktuelle 6-stellige Code mit Countdown und **Kopieren**.

### Mehrere Websites

Mehrfach **Website (URL)** hinzufügen. Import aus Bitwarden übernimmt alle `uris`.

### Import

Sidebar **Import**: Datei wählen. Unterstützte Formate:

- TeamVault JSON / verschlüsselte `.tvbak`
- Unverschlüsseltes Bitwarden JSON (Login-Einträge)
- Passwortgeschützte KeePass-Datenbank (`.kdbx`), KeePass XML, KeePassXC-CSV
- Chrome/Edge- und Firefox-CSV
- LastPass-CSV, 1Password-CSV, 1Password 1PUX (`export.data`)
- Proton Pass JSON
- generisches CSV (`title,username,password,url,…`), auch mit mehrzeiligen Notizen in Anführungszeichen

Wählen Sie für **KeePass** unter **Import** die `.kdbx`-Datei und geben Sie das Datenbankpasswort ein. **Datei entsperren** öffnet die Vorschau. Gruppenpfade werden zu Tags. TeamVault übernimmt die aktuellen Einträge einschließlich zusätzlicher Textfelder, URLs und TOTP aus den Feldern `otp` oder `TOTP`. Der Import lässt Anhänge, den Papierkorb und frühere Versionen aus. Unterstützt werden Dateien bis 64 MiB mit Passwort ohne zusätzliche Schlüsseldatei.

Nach dem Parsen erscheint eine **Vorschau** — einzelne, mehrere oder alle Einträge anhaken, dann **Auswahl importieren**. Verschlüsselte `.tvbak` erst mit Backup-Passwort entsperren. Parsing und Verschlüsselung laufen nur im Browser; der Server sieht nur Ciphertext. Import legt Secrets **nur für Sie** an (keine automatische Gruppen-Freigabe).

![Import](images/vault-import.png)

### Export

Markieren Sie die gewünschten Einträge in der Liste und wählen Sie rechts unter **Export** ein Format. Ohne Auswahl umfasst der Export alle Einträge, die zur aktuellen Suche und zu den Tag-Filtern passen. Für einen einzelnen Eintrag finden Sie dieselbe Auswahl unter **Exportieren** in der Detailansicht.

| Schutz | Format | Verwendung |
|---|---|---|
| Verschlüsselt | TeamVault `.tvbak` | Sicherung zur Wiederherstellung in TeamVault, einschließlich Zusatzfeldern |
| Verschlüsselt | KeePass `.kdbx` | Passwortgeschützte Datenbank zum Öffnen in KeePass oder KeePassXC |
| Verschlüsselt | Bitwarden `.json` | Passwortgeschützter Import in Bitwarden |
| Verschlüsselt | OpenPGP `.gpg` | TeamVault JSON mit Passwort oder dem öffentlichen Schlüssel der Organisation verschlüsseln |
| Verschlüsselt | ZIP (AES-256) `.zip` | TeamVault JSON mit Zusatzfeldern oder CSV, z. B. für 7-Zip |
| Unverschlüsselt | TeamVault `.json` | Einträge einschließlich Zusatzfeldern |
| Unverschlüsselt | Bitwarden `.json` | Login-Daten für den Import in Bitwarden |
| Unverschlüsselt | KeePass `.xml` | Import in Programme, die KeePass-XML lesen |
| Unverschlüsselt | Tabelle `.csv` | Bearbeitung in einer Tabellenkalkulation |

Bei **Passwortschutz** wählen Sie ein eigenes Passwort mit mindestens zwölf Zeichen. Die Stärkeanzeige hilft bei der Auswahl. **Generieren** erstellt ein zufälliges Passwort mit 28 Zeichen. Bewahren Sie es getrennt von der Datei auf und wiederholen Sie es vor dem Download. Für die spätere Wiederherstellung in TeamVault empfiehlt sich `.tvbak`.

Bei **OpenPGP** können Sie alternativ den öffentlichen Schlüssel Ihrer Organisation wählen, falls die Administration ihn hinterlegt hat. Prüfen Sie den angezeigten Fingerabdruck mit dem Empfänger. Zum Öffnen ist der passende private Schlüssel erforderlich.

**Unverschlüsselt** ist anfangs eingeklappt. Wenn die Organisation nur verschlüsselte Exporte erlaubt, entfällt die Auswahl. Unverschlüsselte Exporte und entpackte ZIP-Inhalte enthalten Passwörter im Klartext. Legen Sie die Dateien sicher ab und löschen Sie sie nach dem Import.

Lange Listen zeigen zuerst 50 Einträge, am Listenende folgen mit **Weitere anzeigen** die nächsten. Suche, Filter, **Alle auswählen** und Export erfassen immer alle Einträge der Ansicht, auch noch nicht angezeigte. Fehlen im Export Einträge, weil sie nicht gelesen werden konnten, fragt TeamVault vor dem Speichern nach.

Der Browser erstellt die Datei lokal und berücksichtigt nur Einträge, die Sie entschlüsseln können.

![Export-Buttons](images/vault-export.png)

### Sicherung (Backup / Restore)

Sidebar **Sicherung**: alle für Sie entschlüsselbaren Secrets als verschlüsselte `.tvbak` herunterladen. Wiederherstellen legt die Einträge **neu** an (bestehende bleiben). Backup-Passwort mindestens 12 Zeichen, getrennt vom Master-Passwort und Unlock-Key aufbewahren.

Instanz-weites Ciphertext-Backup (Tenants, User, Secrets): siehe [Admin Guide](admin-guide.md#5-backup).

### Zugriff entziehen

**Zugriff entziehen + rotieren** — Datenschlüssel wird neu erzeugt; alte Versionen sind ungültig. Die Rotation schreibt Ciphertext und neue Envelopes atomar (kein Zwischenzustand ohne gültige Umschläge).

### Löschen

**Löschen** verschiebt den Eintrag in den **Papierkorb** (Sidebar). Alle Empfänger verlieren sofort den Zugriff. Löschen und wiederherstellen darf, wer das Secret verwalten darf.

Im Papierkorb lässt sich ein Eintrag samt Freigaben **wiederherstellen** oder **endgültig löschen**. Nach der Aufbewahrungsfrist (Standard 30 Tage, legt der Plattform-Admin fest) löscht der Server ihn selbst.

### Frühere Versionen

Jede Bearbeitung und jede neue Verschlüsselung hebt den bisherigen Stand auf (Standard: 10 Versionen je Secret). Im geöffneten Secret zeigt **Frühere Versionen**, was sich gegenüber heute unterscheidet; von dort lässt sich ein Stand ansehen, kopieren oder wiederherstellen. Der heutige Stand wird dabei selbst zur früheren Version.

Alte Passwörter sieht nur, wer das Secret bearbeiten darf. **Achtung:** Dazu gehören auch Personen, die erst später Zugriff bekommen haben, solange das Secret seitdem nicht neu verschlüsselt wurde.

### Passwort-Check

Sidebar **Passwort-Check** prüft alle lesbaren Einträge im Browser auf schwache und mehrfach verwendete Passwörter, auf Einträge, die seit über einem Jahr nicht geändert wurden, und auf abgelaufene oder bald ablaufende Einträge. Der Server erfährt davon nichts. Ein geänderter Favorit oder eine entzogene Freigabe zählt nicht als Änderung des Eintrags.

**Mit Datenlecks abgleichen** erscheint, wenn der Administrator das eingerichtet hat. Es zeigt Passwörter, die in bekannten Datenlecks stehen. Übertragen wird nur ein kurzer Teil des Hash-Werts, nie das Passwort. Gefundene Passwörter sofort im jeweiligen Dienst ändern.

### Ablaufdatum

Über **Feld hinzufügen → Ablaufdatum** erhält ein Eintrag ein Datum. Ab 14 Tage vorher erscheint nach dem Entsperren ein Hinweis über der Liste. Eine E-Mail gibt es nicht, weil der Server das Datum nicht lesen kann. Der Hinweis prüft bis zu 500 Einträge, der Passwort-Check alle.

## 6. Konto & Sicherheit: Tabs für Sicherheit und Konto

Sidebar **Konto & Sicherheit**:

![Konto](images/account.png)

**Passwörter & 2FA** öffnet eine eigene Tab-Leiste mit **2FA**, **Passkeys**, **SSO** (nur wenn eingerichtet), **Login-Passwort** (nur lokale Benutzer), **Master-Passwort** und **Schlüssel**. Die übrigen Themen **Offline-Vault**, **Clients** und **Einstellungen** sind separate Menüpunkte.

Die persönlichen Angaben ändern Sie unter **Einstellungen**. Dort können Name und E-Mail-Adresse angepasst werden; der Benutzername bleibt unveränderlich — insbesondere auch bei LDAP-Benutzern.

### Einstellungen

Unter **Einstellungen** bearbeiten Sie Ihre persönlichen Kontodaten und die Darstellung:

- Anzeigename
- E-Mail-Adresse
- unveränderlicher Benutzername (nur Anzeige)
- Theme: Systemeinstellung, Hell oder Dunkel
- Farbdesign: Blau (Standard), Indigo, Teal, Graphit, Rose, Amber oder Emerald

![Einstellungen](images/account-settings.png)

Der Menüpunkt **Clients** erscheint nur, wenn mindestens eine Client-Integration durch den Plattform-Administrator aktiviert wurde. Ist keine aktiviert, werden auch die zugehörigen Hinweise nicht angezeigt.

### Login-2FA (TOTP)

1. **TOTP einrichten** → QR scannen (lokal im Browser erzeugt, kein CDN) oder otpauth-URL/**Secret** in die Authenticator-App übernehmen  
2. Code bestätigen → **Aktivieren**  
   Ist 2FA schon aktiv (z. B. neues Smartphone), verlangt **TOTP einrichten** zuerst den aktuellen Code oder das Login-Passwort. Der bisherige Authenticator gilt weiter, bis der neue Code bestätigt ist.  
3. Beim nächsten Login: zuerst Benutzername und Passwort (oder Passkey), danach — **nur wenn TOTP aktiv ist** — der zweite Schritt mit sechs Ziffernfeldern (Auto-Weiter, Einfügen per Paste möglich)

Online-Hilfe mit Beispiel-QR: `/help/account`. TOTP schützt das Login, **nicht** die Vault-Entschlüsselung.

### Passkeys

1. **Passkeys** → Namen vergeben → **Registrieren** → mit 2FA-Code oder Login-Passwort bestätigen → Browser/OS-Dialog  
2. Beim Login: Tenant + Benutzername → **Passkey**  

Jede Anmeldung mit Passkey verlangt PIN, Fingerabdruck oder Gesicht. Ein Sicherheitsschlüssel braucht dafür eine PIN.

Passkeys ersetzen nur das Login — das Master-Passwort bleibt für den Vault nötig. Schreibt der Administrator Passkeys vor, ist die Anmeldung mit Passwort gesperrt und der letzte Passkey nicht löschbar; registrieren Sie am besten zwei. TeamVault erzeugt **keinen** eigenen Passkey-QR; ggf. zeigt der Browser bei geräteübergreifender Anmeldung selbst einen QR.

### Anmeldung mit dem Firmenkonto (SSO)

Hat Ihre Organisation SSO eingerichtet, zeigt die Login-Seite dafür einen eigenen Knopf.

- **Sie haben schon ein TeamVault-Konto:** wie bisher anmelden → **SSO** → **Verknüpfen** → mit 2FA-Code oder Login-Passwort bestätigen → im neuen Fenster beim Firmenkonto anmelden. Danach geht beides.
- **Sie haben noch keins:** Je nach Einstellung legt die erste SSO-Anmeldung Ihr Konto an, und Sie vergeben Ihr Master-Passwort.
- **Bestätigung ohne Passwort und 2FA:** Vor heiklen Änderungen melden Sie sich in einem neuen Fenster noch einmal beim Firmenkonto an und klicken danach auf **Weiter**.

Das Master-Passwort brauchen Sie weiterhin. Desktop-App und CLI kennen SSO nicht; dafür brauchen Sie ein Login-Passwort von Ihrem Administrator.

### Login-Passwort ändern

Nur bei **lokalem** Auth-Backend: aktuelles + neues Login-Passwort (mindestens 16 Zeichen, Groß-/Kleinbuchstaben, Ziffer, Sonderzeichen, keine Umlaute) → **Login-Passwort speichern**. LDAP-User ändern das Passwort in AD — für sie entfällt der Tab **Login-Passwort** im Konto.

### Master-Passwort ändern

Aktuelles und neues Master-Passwort eingeben → **Master-Passwort speichern** → mit 2FA-Code oder Login-Passwort bestätigen. Das neue Passwort unterliegt derselben Regel wie beim Onboarding (mindestens 16 Zeichen, Groß-/Kleinbuchstaben, Ziffer, Sonderzeichen; Umlaute und Leerzeichen sind erlaubt). Der Private Key wird **nur im Browser** neu versiegelt; der Server speichert neue Ciphertexte. Bei Recovery-Modus `user_kit` erscheint ein neues Recovery-Kit (einmalig sichern).

### Schlüssel erneuern

Nötig, wenn jemand Ihr Master-Passwort oder Recovery-Kit **und** eine Kopie Ihrer Vault-Daten haben könnte, zum Beispiel nach dem Verlust eines Geräts. Nur das Master-Passwort zu ändern reicht dann nicht, denn der Schlüssel dahinter bleibt gleich.

1. **Passwörter & 2FA → Schlüssel** → Master-Passwort eingeben → **Schlüssel erneuern** → mit 2FA-Code oder Login-Passwort bestätigen.
2. Das **neue Recovery-Kit sofort speichern**, das alte ist ungültig.
3. Seite geöffnet lassen, bis die Secrets neu verschlüsselt sind. Bei einem Abbruch einfach wiederholen.
4. Danach die **gespeicherten Passwörter in den jeweiligen Diensten ändern**, denn die kann ein Angreifer schon kennen.

Ihr Master-Passwort bleibt gleich; ändern Sie es bei Verdacht zuerst. Andere Sitzungen enden, Desktop und CLI brauchen eine neue Anmeldung, Offline-Kopien neu synchronisieren. Secrets, die andere verwalten, können nur diese neu verschlüsseln. Beim nächsten Teilen werden Ihre Kollegen nach Ihrem neuen Fingerabdruck gefragt, bis die Administration ihn im Schlüsselverzeichnis signiert hat.

### Master-Passwort wiederherstellen (Recovery-Kit)

Wenn das aktuelle Master-Passwort nicht mehr bekannt ist (Modus `user_kit`):

1. Normal **online** anmelden (Benutzername, Login-Passwort; ggf. Organisation und TOTP). Eine Recovery mit Recovery-Kit setzt eine aktive Online-Sitzung voraus.  
2. Im Panel **Vault entsperren** den Bereich **Recovery** öffnen (**Recovery-Optionen anzeigen**) und **Master-Passwort wiederherstellen** wählen.  
3. Recovery-Kit (Base64) einfügen und neues Master-Passwort setzen.  
4. **Mit Recovery-Kit wiederherstellen** ausführen und mit 2FA-Code oder Login-Passwort bestätigen.

Falls Sie gerade **Offline entsperren** gewählt haben, nutzen Sie darunter **Online anmelden für Recovery**; nach erfolgreichem Login öffnet TeamVault den Recovery-Bereich automatisch. Ist der Vault bereits offline geöffnet, zuerst **Abmelden** und dann normal online anmelden.

**Ihre Organisation stellt auf Admin-Escrow um?** Ihre Einträge und Ihr Master-Passwort bleiben erhalten. Solange TeamVault Ihr persönliches Recovery-Kit als gültig anzeigt, können Sie es wie oben verwenden. Bewahren Sie es weiterhin sicher auf. Wenn Sie vor der Hinterlegung das Master-Passwort regulär ändern, sichern Sie das neue Kit.

Nach dem Entsperren im Browser erscheint **Prüfen und hinterlegen**, sobald die Hinterlegung für Sie möglich ist. Vergleichen Sie den Fingerabdruck persönlich oder telefonisch mit der Administration. Bei einer unerwarteten Anfrage oder einer Abweichung brechen Sie ab und fragen nach. Erst nach Ihrer Bestätigung und erfolgreicher Speicherung ersetzt Admin-Escrow Ihr bisheriges Kit. Dann können die Administration und die Verwahrer gemeinsam Ihren Vault-Zugang wiederherstellen. Mit genügend Schlüsselanteilen können hinterlegte Vaults geöffnet werden. Ältere Backups können weiterhin mit den damaligen Kits nutzbar sein.

**Modus Admin-Escrow (kein Recovery-Kit):** Unter **Recovery-Optionen anzeigen** ein neues Master-Passwort wählen und **Wiederherstellung beantragen**. TeamVault nennt Ihnen einen Prüfcode und die Personen, die helfen können. Nennen Sie ihnen den Code persönlich oder am Telefon, nicht per E-Mail. Haben alle zugestimmt, melden Sie sich erneut an und schließen mit dem neuen Master-Passwort ab. Der Antrag gilt 7 Tage. Merken Sie sich das neue Passwort gut, es ist für den Abschluss nötig.

**Antrag noch nicht möglich:** Hat die Administration Ihr Login-Passwort, Ihre 2FA oder Ihre Passkeys zurückgesetzt, können Sie den Antrag erst 48 Stunden danach stellen. TeamVault nennt den Zeitpunkt. Haben Sie das Zurücksetzen nicht veranlasst, informieren Sie sofort eine andere Person aus der Administration.

**Sie sollen Verwahrer werden:** Nach dem Entsperren fragt TeamVault, ob Sie einen Escrow-Share verwahren möchten, und nennt alle Verwahrer. Nehmen Sie nur an, wenn Sie alle kennen und jede Person ein eigenes Konto hat. Lehnen Sie ab, wird der neue Schlüssel verworfen.

**Sie verwahren einen Escrow-Share:** Erscheint nach dem Entsperren der Hinweis, dass Ihr Share gebraucht wird, rufen Sie die genannte Person an und lassen sich den Prüfcode nennen. Geben Sie den Share nur frei, wenn der Code stimmt und Sie sicher sind, mit wem Sie sprechen. Mit genug Shares lassen sich alle hinterlegten Vaults öffnen.

In der Desktop-App läuft Recovery ebenfalls über die Web-App: im Unlock-Schritt **Recovery im Web öffnen** und dort dem Recovery-Ablauf folgen.

Der private Schlüssel wird dabei nur im Browser entschlüsselt und direkt mit dem neuen Master-Passwort neu versiegelt. Ohne Master-Passwort und ohne Recovery-Kit ist im Modus `user_kit` keine Wiederherstellung möglich.

![Vault entsperren](images/vault-unlock.png)

### Offline-Vault (optional)

Wenn der Administrator den Offline-Cache erlaubt, können Sie unter **Konto** eine verschlüsselte lokale Kopie (nur Ciphertext; Löschfrist per Firmen-Policy, Standard 30 Tage) vorhalten:

![Konto – Offline-Kopie](images/account-offline.png)

1. Online anmelden und Vault entsperren.
2. Unter **Konto → Offline-Vault** ein Profil wählen: **STANDARD** benötigt einen Software-Key; **HARDWARE** einen FIDO2-Key; **COMBINED** beide. Das Master-Passwort bleibt immer erforderlich.
3. Für STANDARD oder COMBINED einen Software-Key erzeugen und herunterladen oder eine vorhandene Key-Datei laden. Den Key unabhängig und möglichst nicht auf demselben Gerät wie den Cache aufbewahren.
4. Für HARDWARE oder COMBINED einen externen FIDO2-Security-Key mit WebAuthn-PRF und Benutzerverifikation (PIN oder Biometrie) registrieren. Weitere Keys können als unabhängig nutzbare Backups hinzugefügt und getestet werden.
5. **Offline-Kopie auf diesem Gerät erlauben (Opt-in)** aktivieren und **Jetzt synchronisieren** wählen. Ohne Netz die gespeicherte Kopie, das Master-Passwort und die zum Profil gehörenden Keys bereitstellen.

Beim Entfernen eines FIDO2-Keys müssen alle verbleibenden Keys nacheinander bestätigt werden; der Cache-Schlüssel wird dabei neu erzeugt. Sind nicht alle verfügbar, bleibt die bisherige Kopie unverändert. Bereits kopierte ältere Caches lassen sich nicht nachträglich sperren.

TeamVault speichert den Software-Key nicht in IndexedDB, localStorage oder Anwendungseinstellungen; Sperren löscht ihn aus dem Arbeitsspeicher. Liegen Key-Datei und Cache auf demselben Gerät, kann Dateisystemzugriff beide offenlegen. Der Browser prüft keine Hardware-Attestation: Ein manipulierter Browser oder emulierter Authentikator kann physische Hardware vortäuschen. Die Löschfrist wird vom Client anhand der lokalen Uhr durchgesetzt und ist kein manipulationssicherer Fernentzug.

Administratoren können Software-Key, FIDO2 oder beide vorgeben. Die Profilwahl lässt nur zulässige Kombinationen zu. Entspricht eine ältere Kopie nicht mehr der aktuellen Vorgabe, richten Sie online eine neue Kopie ein; bereits kopierte alte Caches bleiben verwendbar. Die Vorgabe setzt aktuelle Clients voraus und kann von manipulierten oder alten Clients ignoriert werden.

FIDO2-Offlineprofile sind bislang nur in der WebUI/PWA verfügbar, nicht im Desktop-Client. Bei einer FIDO2-Pflicht verweigert der aktuelle Desktop den Offline-Sync. TPM/Windows Hello und Offline-TOTP sind noch nicht implementiert; Login-TOTP schützt nur den Online-Login.

Im Offline-Modus gilt **nur Lesen**; Admin-Bereich und Schreibaktionen sind ausgeblendet. Recovery mit Recovery-Kit sowie Passwort-/Vault-Änderungen bleiben **nur online** möglich. **Logout** und das Deaktivieren des Opt-ins löschen eine vorhandene Kopie nicht; dafür unter Konto **Offline-Kopie löschen** wählen.

Voraussetzungen: HTTPS oder `localhost` (Service Worker / PWA). FIDO2 benötigt außerdem Browser- und Key-Unterstützung für WebAuthn-PRF und einen DNS-Namen bzw. `localhost`; eine IP-Adresse als Servername wird nicht unterstützt. Details: [Installationsanleitung – Offline/PWA](install-guide.md#offline-vault--pwa-optional).

### Als App installieren (Handy, Tablet, PC)

Voraussetzung ist HTTPS mit einem Zertifikat, dem das Gerät vertraut. Bei einer Firmen-CA muss deren Zertifikat auch auf dem Handy installiert sein.

| Gerät | Weg |
|---|---|
| Windows, Linux, macOS (Chrome/Edge) | **Einstellungen → App installieren** oder Installationssymbol in der Adresszeile |
| Android (Chrome) | **Einstellungen → App installieren** oder Browsermenü → „App installieren“ |
| iPhone/iPad (Safari) | Teilen → „Zum Home-Bildschirm“ |

![Web-UI auf dem Smartphone](images/pwa-mobile.png)

Danach in der installierten App anmelden und unter **Offline-Vault** synchronisieren. Auf iPhone und iPad hat die App einen eigenen Speicher; eine Offline-Kopie aus Safari gilt dort nicht. Beim Synchronisieren bittet TeamVault den Browser um dauerhaften Speicher; ob er zugesagt wurde, steht unter **Offline-Vault**.

Offline ist nur Lesen möglich, synchronisiert wird nur von Hand. Minimieren und Gerätesperre erkennt die App nicht zuverlässig; dafür auf PCs den Desktop-Client verwenden.

## 7. CLI (`tvcli`)

Kurzanleitung: **Hilfe → CLI** bzw. `/help/cli`. Markdown: [`docs/cli-guide.md`](cli-guide.md).

![Konto → Clients](images/account-clients.png)

In der App: **Konto → Clients** — plattformgerechter Download, PowerShell/Bash-Einzeiler und persönliche Verbindungsdaten (Server-URL, Tenant-Slug, Benutzername) mit kopierbarem Login-Befehl, sofern die CLI-Integration aktiviert ist (Standard: ausgeblendet).

Einzeiler und Alltagsbefehle stehen dort. API-Keys werden nicht angezeigt; ein Plattform-Administrator erstellt sie unter **Administration → API-Keys** und muss den Token bei der Erstellung sicher übergeben. API-Keys brauchen mindestens einen Scope:

| Scope | Erlaubt |
|-------|---------|
| `read` | GET-Allowlist (me, Vault-Status/Keys, Secrets Liste/Detail, eigene Gruppen) |
| `vault` | Secret-/Vault-Schreibaktionen (zusätzlich zu lesenden GETs) |
| `admin` | `/api/admin/*` (zusätzlich User-Rollen nötig) |

Nur `read` → keine Admin- oder Schreibaktionen. Cookie-Login ohne API-Key ist nicht scope-beschränkt.

**Legacy-Keys** (vor Scope-Pflicht angelegt, ohne `scopes`): nur lesende GET-Requests — für Automation/CLI neuen Key mit passenden Scopes ausstellen lassen.

## 8. Desktop-App

Native, eigenständige App für Linux und Windows — reine Vault-Funktionen (kein Konto-/Backup-/Admin-Bereich), inklusive Offline-Modus, Tray-Icon, Autostart, kompakten Icon-Aktionen und demselben Theme-/Farbdesign-System wie die Web-UI, ohne Adminrechte installier-/ausführbar. Kurzanleitung: **Hilfe → Desktop-App** bzw. `/help/desktop`. Markdown: [`docs/desktop-guide.md`](desktop-guide.md).

![Konto → Clients](images/account-clients.png)

In der App: **Konto → Clients** — empfohlener Download für die erkannte Plattform (Linux/Windows), plus AppImage bzw. Pro-Benutzer-Installer als Alternative, sofern der Plattform-Administrator die Desktop-Integration aktiviert hat (Standard: ausgeblendet; Downloads unter `/downloads/` bleiben für IT verfügbar).

## 9. Gute Praxis

- Master-Passwort einzigartig (mindestens 16 Zeichen, Groß-/Klein, Ziffer, Sonderzeichen; Umlaute und Leerzeichen sind erlaubt); Recovery-Kit offline sichern  
- Login-Passwort ≠ Master-Passwort  
- Nach Teilen nur notwendige Personen; bei Austritt Admin um Entzug/Rotation bitten  
- Öffentliche/geteilte Rechner: nach Nutzung **Logout** und Browser schließen  
- Phishing: nur die bekannte Firmen-URL verwenden
- Klartext-Export (JSON, CSV oder XML) sicher ablegen und zeitnah löschen
- Für `.tvbak` und `.kdbx` ein eigenes Passwort verwenden und getrennt von der jeweiligen Datei aufbewahren

## 10. Hilfe

Übersicht Web-App / Vault / Konto (TOTP & Passkeys) / CLI / Desktop-App auf der Instanz unter **`/help`** (auch Sidebar **Hilfe** oder Login-Header):

![Hilfe Übersicht](images/help.png)

**Vault** — Anlegen, Teilen, Import:

![Vault-Kurzanleitungen](images/help-vault.png)

**Konto** — TOTP (inkl. QR) und Passkeys: **`/help/account`**

![Konto-Hilfe](images/help-account.png)

| Problem | Tipp |
|---------|------|
| Login ok, Vault nicht | Master-Passwort / Caps-Lock; Idle-Sperre |
| TOTP-Schritt erscheint nicht | TOTP erst unter Konto einrichten und aktivieren |
| TOTP-Code abgelehnt | Uhrzeit synchronisieren; Code erneut eingeben; **Zurück** und neu anmelden wenn abgelaufen (ca. 5 Min.) |
| Recovery nötig | Kit + Anleitung des Admins (Escrow vs. User-Kit) |
| Passkey fehlt | Neu registrieren; Gerät/OS-Support prüfen |
| Secret „kein Zugriff“ | Noch nicht geteilt oder Rechte entzogen |
| Import leer / Format? | Für `.kdbx` und `.tvbak` das Dateipasswort prüfen. Bei KeePass werden zusätzliche Schlüsseldateien nicht unterstützt. |
| CLI/Desktop in App fehlt | Plattform-Admin → Client-Integrationen; Downloads weiter unter `/downloads/` |
| CLI/Desktop-Install | **Konto → Clients** (wenn aktiv) oder `/help/cli` / `/help/desktop` |
| Offline-Kopie abgelaufen | Erneut online anmelden und synchronisieren (Frist gibt der Administrator vor, Standard 30 Tage) |
| „Server nicht erreichbar“ | Netzwerk/VPN prüfen, **Erneut versuchen**; ist eine Offline-Kopie vorhanden, wird sie angeboten |
| „Offline vom Administrator deaktiviert“ | Admin → Krypto & Policy → Offline-Cache erlauben |

So sieht die Meldung aus, wenn weder Server noch Offline-Kopie verfügbar sind:

![Keine Verbindung zum Server](images/app-no-connection.png)

Technische API: [openapi.yaml](openapi.yaml) · Installation: [install-guide.md](install-guide.md) · Admin: [admin-guide.md](admin-guide.md)
