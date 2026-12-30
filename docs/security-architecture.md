# TeamVault – Technische Sicherheitsdokumentation

**Zielgruppe:** IT-Security, Informationssicherheitsbeauftragte, IT-Betrieb und technische Prüfer.
**Stand:** 22. Dezember 2026; Implementierung im aktuellen Repository einschließlich der Web-FIDO2- und Offline-Funktionen sowie der Firmen-Policies.
**Geltungsbereich:** Server, WebUI/PWA, Desktop-Client und CLI.

Dieses Dokument beschreibt den **implementierten Ist-Zustand**, nicht nur das angestrebte Sicherheitsmodell. Eine installierte Release-Version kann davon abweichen; für eine Freigabe müssen deren Version, Build-Herkunft und konkrete Konfiguration separat erfasst werden. Die Beschreibung ist weder eine Zertifizierung noch ein unabhängiger Penetrationstest oder ein Nachweis vollständiger Fehlerfreiheit.

Die Begriffe **implementiert**, **Betriebsanforderung** und **Grenze** werden bewusst unterschieden. Empfehlungen sind keine automatisch erzwungenen Produkteigenschaften. Historische Planungsdokumente sind bei abweichenden Aussagen nicht als Sicherheitszusicherung zu verstehen.

## Inhaltsverzeichnis

1. [Sicherheitsmodell und Vertrauensgrenzen](#1-sicherheitsmodell-und-vertrauensgrenzen)
2. [Daten- und Schlüsselhierarchie](#2-daten--und-schlüsselhierarchie)
3. [Kryptografische Verfahren und Parameter](#3-kryptografische-verfahren-und-parameter)
4. [Passwörter, Anmeldung und Mehrfaktor-Authentifizierung](#4-passwörter-anmeldung-und-mehrfaktor-authentifizierung)
5. [Sitzungen und API-Schlüssel](#5-sitzungen-und-api-schlüssel)
6. [Berechtigungen, Teilen und Rechteentzug](#6-berechtigungen-teilen-und-rechteentzug)
7. [Recovery und Schlüsselwechsel](#7-recovery-und-schlüsselwechsel)
8. [Serverseitige Speicherung](#8-serverseitige-speicherung)
9. [Transportverschlüsselung und Zertifikate](#9-transportverschlüsselung-und-zertifikate)
10. [WebUI und Browser-Schutzmaßnahmen](#10-webui-und-browser-schutzmaßnahmen)
11. [Offline-Vault und lokale Speicherung](#11-offline-vault-und-lokale-speicherung)
12. [Besonderheiten der Clients](#12-besonderheiten-der-clients)
13. [Exporte, Backups und Wiederherstellung](#13-exporte-backups-und-wiederherstellung)
14. [Audit, Protokollierung und Nachvollziehbarkeit](#14-audit-protokollierung-und-nachvollziehbarkeit)
15. [Builds, Updates und Lieferkette](#15-builds-updates-und-lieferkette)
16. [Betriebsanforderungen und Freigabe-Checkliste](#16-betriebsanforderungen-und-freigabe-checkliste)
17. [Vorgehen bei Verlust oder Kompromittierung](#17-vorgehen-bei-verlust-oder-kompromittierung)
18. [Abgleich mit BSI-Vorgaben](#18-abgleich-mit-bsi-vorgaben)
19. [Implementierungsnachweise](#19-implementierungsnachweise)

## 1. Sicherheitsmodell und Vertrauensgrenzen

### 1.1 Was „Zero-Knowledge“ hier bedeutet

TeamVault trennt **Authentifizierung am Server** von **Entschlüsselung des Vaults**:

- Die Anmeldung erlaubt API-Zugriffe entsprechend Konto, Tenant, Rolle und Freigaben.
- Das Master-Passwort entsperrt den privaten Benutzerschlüssel ausschließlich im jeweiligen Client.
- Titel und Secret-Inhalte werden clientseitig verschlüsselt. Der Server erhält diese Inhalte nur als Ciphertext sowie verschlüsselte Datenschlüssel.
- Ein gültiges Login, ein API-Schlüssel, das Server-Unlock-Keyfile oder eine administrative Rolle allein liefern keinen unverschlüsselten privaten Vault-Schlüssel.

Der Schutz bezieht sich insbesondere auf gespeicherte Vault-Inhalte und Datenbankkopien. Er bedeutet **nicht**, dass der Server keinerlei vertrauliche Informationen verarbeitet: Login-Passwörter werden zur Prüfung übertragen; LDAP-/SMTP-Zugangsdaten, Login-TOTP-Seeds und Sitzungstoken gehören zur serverseitigen Vertrauensdomäne.

**Wer den Server vollständig kontrolliert**, kann den gespeicherten Bestand nicht lesen. Er kann aber eine veränderte Web-App ausliefern, die beim Entsperren das Master-Passwort abgreift. Gegen diesen Angreifer schützt die Web-App nicht. Das trifft jede Web-App dieser Art; eine Prüfung oder Sperre in der Web-App selbst hilft nicht, weil der Angreifer sie weglassen kann.

Für besonders kritische Konten deshalb die separat installierte Desktop-App oder CLI verwenden: Ihr Programmcode kommt nicht bei jedem Aufruf vom Server. Das schützt nur unter drei Bedingungen:

- **Geprüfte Datei:** App und jedes Update stammen aus dem signierten Release, nicht ungeprüft vom TeamVault-Server. Auch der Update-Hinweis der Desktop-App verlinkt auf den Server, und `/downloads/SHA256SUMS` kommt aus derselben Quelle wie die Dateien.
- **Kein Master-Passwort im Browser:** Eine einzige Eingabe in einer veränderten Web-App genügt. Einrichtung, Wechsel des Master-Passworts, Recovery, Schlüsselerneuerung, Schlüsselverzeichnis und Escrow gibt es aber nur in der Web-App. Es bleibt also ein Restrisiko, das sich verkleinern, aber nicht vermeiden lässt.
- **Geteilte Secrets:** Öffnet ein anderer Empfänger sie in der Web-App, sind sie dort genauso angreifbar.

Vorgabe für den Betrieb: [Admin Guide 3.13](admin-guide.md#313-besonders-schützenswerte-konten).

### 1.2 Welche Systeme vertrauenswürdig sein müssen

1. **Endgerät und Client-Laufzeit:** Browser, WebView, Betriebssystem und ausführbare Client-Dateien dürfen nicht kompromittiert sein.
2. **Auslieferung des Web-Clients:** Ein kompromittierter Server oder ein manipuliertes Release kann JavaScript ausliefern, das beim Entsperren Passwörter oder Schlüssel ausliest. Die reine Datenbankverschlüsselung verhindert das nicht.
3. **TLS-Endpunkt und Zertifikatsprüfung:** Ohne vertrauenswürdigen Transport können Anmeldedaten und Client-Code verändert oder mitgelesen werden.
4. **Schlüsselverzeichnis:** Für Freigaben werden öffentliche Empfängerschlüssel vom Server bezogen. Vor der ersten Verwendung muss ein Mensch den Fingerabdruck vergleichen, einzeln oder einmal für das signierte Verzeichnis; siehe [Abschnitt 6.3](#63-vertrauen-in-öffentliche-empfängerschlüssel).
5. **Recovery-Verantwortliche:** Bei Admin-Escrow ermöglichen ausreichend viele Shares die Rekonstruktion des Escrow-Private-Keys. Gegen diese berechtigte Rekonstruktion besteht keine Zero-Knowledge-Garantie.

**Nicht abgedeckt:** Schutz vor einem bereits entsperrten kompromittierten Endgerät, Kameras, vollständigen Speicherabbildern, vom Empfänger angefertigten Klartextkopien oder einem Angreifer mit Kontrolle über die aktive Client-Ausführung. Verfügbarkeit, Integrität des gesamten Servers und Datenschutz der Metadaten benötigen zusätzliche Betriebsmaßnahmen.

### 1.3 Welche Informationen nicht geheim verschlüsselt sind

Die Vault-Verschlüsselung verbirgt nicht die vollständige Organisationsstruktur. Serverseitig liegen unter anderem Tenant-/Benutzernamen, Anzeigenamen, E-Mail-Adressen, Rollen, Gruppen, Mitgliedschaften, Freigabebeziehungen, Secret-IDs, Ersteller, Zeitstempel, Sichtbarkeit, Schlüsselversionen und gegebenenfalls `collection_id` als Metadaten vor. Ciphertext-Längen bleiben ebenfalls sichtbar.

Titel, Passwörter, Benutzernamen **innerhalb eines Secrets**, URLs, Notizen, Secret-TOTP-Seeds und Extra-Felder gehören dagegen zum verschlüsselten Titel beziehungsweise Payload. Tags und das im Payload geführte Favoritenmerkmal werden clientseitig verarbeitet. Zusätzliche UI-Indizes, etwa favorisierte Secret-IDs im Browser, sind hiervon zu unterscheiden.

## 2. Daten- und Schlüsselhierarchie

### 2.1 Online-Ablauf

```text
Anmeldung:
  Login-Passwort / LDAP-Bind oder Login-Passkey
      + Login-TOTP, sofern eingerichtet bzw. vorgeschrieben
      -> Server-Sitzung -> autorisierte API-Zugriffe

Lokale Entschlüsselung:
  Master-Passwort + Benutzer-Salt + Argon2id-Parameter
      -> Master-Key (MK)
      -> NaCl-secretbox öffnen -> privater Benutzerschlüssel (SK)
      -> eigenen NaCl-box-Envelope öffnen -> Datenschlüssel (DK)
      -> AES-256-GCM -> Secret-Titel und Secret-Payload
```

Diese beiden Pfade sind unabhängig: Der Server kann eine Sitzung ausstellen, ohne das Master-Passwort zu kennen. Umgekehrt ist eine vorhandene Offline-Kopie ohne aktuelle Server-Anmeldung nutzbar, wenn ihre lokalen Entschlüsselungsfaktoren vorliegen.

### 2.2 Wichtige Schlüssel und Geheimnisse

| Material | Erzeugung und Zweck | Aufbewahrung |
|---|---|---|
| Login-Passwort | Vom Benutzer beziehungsweise Administrator festgelegt; nur Server-Anmeldung | Lokal: Argon2id-Hash im User-Store. LDAP: Prüfung am Verzeichnisdienst |
| Master-Passwort | Vom Benutzer festgelegt; Ableitung des MK | Bei bestimmungsgemäßer Nutzung nur im Client; kein Upload als Vault-Master-Passwort |
| MK | Argon2id aus Master-Passwort und Salt | Temporär im Client; öffnet den verschlüsselten SK |
| Benutzer-Schlüsselpaar | Zufälliges X25519/NaCl-box-Schlüsselpaar, je 32 Byte | Public Key auf dem Server; SK nur verschlüsselt persistent, nach Unlock im Client-RAM |
| DK je Secret/Schlüsselversion | Zufällige 32 Byte | Nur verschlüsselt in Empfänger-Envelopes; geöffnet temporär im Client |
| User-Recovery-Kit | Zufälliges 32-Byte-Geheimnis | Anzeige/Export beim Benutzer; serverseitig nur die damit geschützte SK-Hülle |
| Escrow-Schlüsselpaar | Clientseitig erzeugtes X25519-Schlüsselpaar | Public Key auf dem Server; privater Schlüssel nur als Shamir-Shares, je einer für den Vault eines Verwahrers versiegelt |
| Server-Unlock-Key | Extern bereitgestelltes hochentropisches Keyfile, mindestens 32 Byte nach Einlesen | Secret-Mount/Keyfile; im laufenden Server zur Config-Verarbeitung verfügbar |
| API-Schlüssel | 32 Zufallsbytes, als `tvk_` plus Hex ausgegeben | Klartext einmal an den Ersteller; SHA-256-Hash in der verschlüsselten Config |
| Software-Key für Offline | Unabhängig erzeugte 32 Zufallsbytes | Externe Key-Datei/manuelle Bereitstellung; nicht automatisch neben dem Cache speichern. Desktop unter Windows: auf Wunsch des Benutzers DPAPI-gebunden gespeichert |
| FIDO2-PRF-Ergebnis | 32 Byte aus dem registrierten Authentikator und Slot-PRF-Salt | Nur temporär im Web-Client, nicht im Cache oder auf dem Server |
| Offline-Root-Key | Zufällige 32 Byte bei HARDWARE/COMBINED | Je Hardware-Keyslot verschlüsselt; geöffnet im Client-RAM |
| Offline-Snapshot-DEK | Zufällige 32 Byte | Verschlüsselt unter Software-Key-KEK oder Offline-Root-Key; verschlüsselt den gesamten Snapshot |

**Begriffe:** Ein Salt ist nicht geheim; er verhindert identische Ableitungen und trennt Kontexte. Eine Nonce muss für den jeweiligen Schlüssel eindeutig sein und wird hier zufällig erzeugt. Base64 und Hex sind ausschließlich Kodierungen, **keine Verschlüsselung**.

## 3. Kryptografische Verfahren und Parameter

### 3.1 Verwendete Primitive

| Einsatz | Verfahren und wesentliche Parameter | Implementierung |
|---|---|---|
| Lokaler Login-Passwort-Hash | Argon2id; Default `t=3`, `m=65536 KiB` (64 MiB), `p=1`, Ergebnis 32 Byte; Salt 16 Byte | Go `golang.org/x/crypto/argon2` |
| Vault-Master-Passwort → MK | Argon2id; Default ebenfalls `t=3`, 64 MiB, `p=1`, 32 Byte; Salt 16 Byte | Web: `hash-wasm`; Go-Clients: `x/crypto/argon2` |
| SK unter MK bzw. Recovery-Key | NaCl `secretbox`: XSalsa20-Poly1305; Schlüssel 32 Byte, Nonce 24 Byte, MAC 16 Byte | Web: TweetNaCl; Go: `x/crypto/nacl/secretbox` |
| Secret-Titel und Payload | AES-256-GCM; DK 32 Byte, Nonce 12 Byte, Authentifizierungstag 128 Bit | WebCrypto bzw. Go `crypto/aes`/`crypto/cipher` |
| Schlüsselverzeichnis | Ed25519; signiert werden Tenant, Benutzer und Public Key | TweetNaCl bzw. Go `crypto/ed25519` |
| Datenschlüssel an Empfänger | NaCl `box`: X25519, XSalsa20-Poly1305; ephemeres Schlüsselpaar pro Envelope, Nonce 24 Byte | TweetNaCl bzw. `x/crypto/nacl/box` |
| Server-Config und kleine serverseitige Geheimnisse | AES-256-GCM; Schlüssel aus HKDF-SHA-256 über dem Server-Unlock-Key; Nonce 12 Byte | Go-Standardbibliothek, HKDF nach RFC 5869 |
| STANDARD-Offline-Keyslot | HKDF-SHA-256 über 32-Byte-Software-Key; Salt 32 Byte; AES-256-GCM zum Wrappen des DEK | WebCrypto bzw. Go `x/crypto/hkdf` |
| FIDO2-Offline-Keyslot | HKDF-SHA-256 über PRF beziehungsweise PRF + Software-Key; Wrap-Salt 32 Byte; AES-256-GCM für Root-Key | WebCrypto und WebAuthn-PRF |
| Offline-Snapshot | AES-256-GCM; zufälliger 32-Byte-DEK, Nonce 12 Byte, Tag 128 Bit | WebCrypto beziehungsweise Go |
| Benutzer-Backup `.tvbak` | Argon2id → 32-Byte-Key; AES-256-GCM; Salt 16 Byte, Nonce 12 Byte | `vault-io.js` und `cryptocore.js` |
| Login-TOTP | RFC-6238-Verfahren, HMAC-SHA-1, sechs Ziffern, 30 Sekunden | Go `pquerna/otp` |
| Fingerprints, API-Key-Hash, Snapshot-Prüfsummen | SHA-256 | WebCrypto bzw. Go |

HMAC-SHA-1 kommt hier für das interoperable TOTP-Verfahren zum Einsatz, **nicht** als Passwort-Hash oder Vault-KDF. Die Algorithmen sind keine Aussage über FIPS-Validierung oder eine Produktzertifizierung.

### 3.2 Zufall und Integrität

- Kryptografische Schlüssel und Nonces werden über `crypto/rand`, WebCrypto `crypto.getRandomValues()` oder die entsprechende NaCl-Zufallsfunktion erzeugt.
- Der Web-Passwortgenerator verwendet `crypto.getRandomValues()` und berücksichtigt die angebotenen Zeichenklassen; seine erzeugten Passwörter sind keine separat gespeicherten Anwendungsschlüssel.
- AES-GCM und NaCl authentifizieren ihre jeweiligen Ciphertexte. Falsche Schlüssel oder veränderte authentifizierte Daten führen zur fehlgeschlagenen Entschlüsselung.
- Beim Secret-AES-GCM im älteren Format 1 ist `key_version` als vier Byte im Big-Endian-Format die Additional Authenticated Data (**AAD**). Hier wird **nicht** pauschal behauptet, dass jedes API-Metadatenfeld Teil dieses kryptografischen Kontexts ist.
- **Eintragsformat 2** (Kennung `TVENTRY2`) bindet Titel und Inhalt zusätzlich an Tenant, Secret-ID, Feld, Schlüsselversion und eine zufällige Ausgabe-Kennung je Speichervorgang. Der Server kann Einträge damit nicht untereinander vertauschen, Titel und Inhalt nicht tauschen und keinen alten Inhalt mit einem neuen Titel mischen. Die ID vergibt der Client.
- **Format 1** (bis v1.6.11) bindet nur `key_version`. Der Server nimmt es nicht mehr an, Clients lesen es noch. Die Web-App stellt alte Einträge nach dem Entsperren um, sobald die Mindestversion der Clients auf 1.7.0 oder höher steht: gleicher Datenschlüssel, Kontrolle durch erneutes Öffnen vor dem Speichern, alter Stand unter „Frühere Versionen“, Änderungsdatum unverändert, Audit-Eintrag `secret.convert`. Solange Clients Format 1 lesen, kann ein bösartiger Server auch für umgestellte Einträge alte Daten in Format 1 ausliefern.
- **Grenzen:** Ein vollständiger älterer Stand desselben Eintrags (Titel und Inhalt zusammen) ist gültig verschlüsselt und fällt nicht auf. Einträge sind nicht vom Absender signiert: Wer den Datenschlüssel hat, kann einen Eintrag schreiben, und wer nur einen Public Key kennt, kann dafür einen neuen Datenschlüssel versiegeln. Ein bösartiger Server könnte so einen Eintrag durch einen selbst erfundenen ersetzen, aber keinen vorhandenen lesen.
- Offline-Formate binden wesentlich mehr Kontext als AAD ein; siehe [Abschnitt 11](#11-offline-vault-und-lokale-speicherung).
- Eine SHA-256-Prüfsumme ohne geheimen Schlüssel oder Signatur erkennt Beschädigungen, beweist aber keine Herkunft gegenüber absichtlicher Manipulation.

### 3.3 Argon2-Parameter und Änderungen

Die administrierbaren Vault-Argon2-Parameter sind von den festen Defaults des **serverseitigen Login-Passwort-Hashings** zu unterscheiden. Die zum privaten Benutzerschlüssel gehörenden KDF-Parameter werden accountbezogen gespeichert und beim Unlock verwendet. Bei älteren Datensätzen bestehen Fallback-Pfade für bekannte Parameterquellen.

Eine administrative Parameteränderung verschlüsselt nicht automatisch alle bestehenden privaten Schlüssel neu. Maßgeblich sind die tatsächlich am Key-Blob gespeicherten beziehungsweise für dessen Erzeugung verwendeten Werte. Für eine Betriebsfreigabe sind reale Konten und Backups zu prüfen, nicht nur der aktuelle Wert der globalen Einstellungsseite. Reduzierte Testparameter sind keine Produktionsempfehlung. Neue Schlüssel nehmen Server und Web-Client nur mit mindestens 19 MiB Memory und 2 Iterationen an; ältere, schwächer versiegelte Schlüssel lassen sich noch öffnen und werden beim Wechsel des Master-Passworts angehoben.

## 4. Passwörter, Anmeldung und Mehrfaktor-Authentifizierung

### 4.1 Lokale Anmeldung

1. Der Client überträgt Benutzer, Login-Passwort und optional den Tenant an `/api/auth/login`. Ohne Tenant sucht der Server die passenden Konten; bei mehreren Treffern wählt der Benutzer nach der Passwortprüfung. Die Namen der Tenants sind ohne Anmeldung nicht abrufbar: `/api/auth/options` nennt nur, ob es mehrere gibt, und Slug und Beschriftung derer mit SSO-Knopf.
   Das Passwort geht dabei nicht an das LDAP-Verzeichnis eines fremden Tenants: Den Server einer tenant-eigenen Verbindung bestimmt dessen `tenant_admin`. Er erhält das Passwort ohne Tenant-Angabe nur, wenn es den Benutzernamen in keinem anderen aktiven Tenant gibt und nichts anderes passt. Die zentrale Verbindung nutzen nur Tenants, denen ein `platform_admin` das erlaubt hat; neue Tenants sind zunächst gesperrt.
2. Der Server prüft das Passwort gegen den accountbezogenen Argon2id-Hash.
3. Der Hash enthält Algorithmus, Parameter, Salt und Ergebnis im kodierten Argon2id-Format; der Ergebnisvergleich erfolgt konstantzeitlich.
4. Bei eingerichtetem TOTP folgt dessen Prüfung; danach wird die Sitzung ausgestellt.
5. Ein noch nicht onboardeter Benutzer muss anschließend im Web ein Master-Passwort und die Vault-Identität einrichten.

Das Login-Passwort liegt während der Prüfung im Serverprozess vor. „Zero-Knowledge“ macht HTTP für diesen Pfad nicht sicher. **HTTPS ist für produktive Anmeldungen zwingende Betriebsanforderung.**

Für lokale Login-Passwörter erzwingt der Server mindestens 16 Zeichen, Groß- und Kleinbuchstaben, Ziffer und Sonderzeichen; zugelassen sind druckbare ASCII-Zeichen ohne Leerzeichen. Umlaute und `ß` sind ausgeschlossen. Dies gilt auch für lokale Neuanlage, Passwortänderung und administrative Passwortzurücksetzung.

**Leicht zu erratende Passwörter** lehnt der Server zusätzlich ab: Er schätzt die Stärke und wertet dabei häufige Wörter, Namen des Kontos, Jahreszahlen, Tastaturfolgen und Wiederholungen ab (`internal/auth/password/strength.go`, mindestens 55 Bit). Die Oberflächen zeigen die Stärke beim Eintippen. Liegt eine eigene Datenleck-Liste auf dem Server, weist er auch dort enthaltene Login-Passwörter ab. Bestehende Passwörter prüft er nicht nachträglich.

**Vom Admin vergebene Login-Passwörter gelten nur einmal:** Bis zum Wechsel sind für die Sitzung nur die Einrichtungsschritte frei. Die Reihenfolge ist eigenes Passwort, 2FA, Passkey, Vault-Onboarding; der Server erzwingt sie. API-Keys des Kontos sind bis zum Wechsel ebenfalls gesperrt. SSO-Anmeldungen sind vom Einmalpasswort und von der Passkey-Pflicht ausgenommen.

### 4.2 LDAP/Active Directory

LDAP/AD dient der **Authentifizierung**, nicht der Freigabe von Vault-Secrets:

- TeamVault verwendet je nach Konfiguration einen Service-Bind zur Suche des Benutzer-DN und danach einen Bind mit dem Benutzerpasswort.
- Das Benutzerpasswort wird nicht als lokaler TeamVault-Passwort-Hash gespeichert. Der TeamVault-Server verarbeitet es für den Bind trotzdem transient.
- Service-Bind-DN und Service-Bind-Passwort liegen in der verschlüsselten Server-Config.
- Rechte, Rollen, Gruppen und Secret-Freigaben werden im lokalen TeamVault-Store verwaltet.
- JIT-Anlage oder Vorab-Import legen einen lokalen Kontodatensatz an. Verzeichnis-Sync kann nicht mehr vorhandene LDAP-Konten deaktivieren; dies ersetzt keine kryptografische Rotation geteilter Secrets.
- LDAP-Passwortregeln sind Sache des Verzeichnisdienstes.

**Transportgrenze:** `UseTLS=true` verwendet LDAPS. `StartTLS=true` baut die Verbindung im Klartext auf und stellt sie vor dem ersten Bind auf TLS um; lehnt der Server das ab, bricht die Anmeldung ab. Eine aktive Verbindung ohne beides lässt sich nicht mehr speichern oder testen, außer zum eigenen Rechner oder mit `TEAMVAULT_LDAP_ALLOW_PLAINTEXT=1`. Vorhandene Klartext-Verbindungen arbeiten nach dem Update weiter, bis sie geändert werden; Plattform-Admins sehen dazu einen Hinweis. Für den Produktivbetrieb vollständige Zertifikatsprüfung verlangen.

**Plattform-Admins über LDAP:** Hat in einem Tenant ein LDAP-Konto die Rolle `platform_admin`, dürfen Tenant-Admins die Verbindung dieses Tenants weder ändern noch löschen. Sonst könnten sie einen eigenen Server eintragen, der jedes Passwort annimmt. Eine schon vorher vom Tenant-Admin eingetragene Verbindung prüft TeamVault nicht. Plattform-Admins daher möglichst als lokale Konten mit 2FA führen.

#### Single Sign-on (OpenID Connect)

SSO ist wie LDAP reine **Anmeldung**. Rollen, Gruppen und Freigaben kommen nie vom Anbieter, und das Master-Passwort bleibt nötig.

- Verwendet wird der Authorization-Code-Flow mit PKCE, `state` und `nonce`. Geprüft werden Signatur (nur asymmetrische Verfahren), Aussteller, Empfänger und Ablauf des ID-Tokens.
- Eine Anmeldung lässt sich nur einmal, innerhalb von zehn Minuten und nur in dem Browser abschließen, der sie begonnen hat (eigenes Cookie).
- Ein Konto ist an Aussteller und `sub` gebunden. Gleicher Benutzername oder gleiche E-Mail-Adresse öffnen nie ein vorhandenes Konto; dessen Inhaber verknüpft SSO selbst und bestätigt das mit 2FA-Code oder Login-Passwort.
- Eingerichtetes TeamVault-2FA gilt auch nach SSO. Konten ohne Login-Passwort und ohne 2FA bestätigen heikle Änderungen durch erneute Anmeldung beim Anbieter. TeamVault verlangt dafür ein frisches `auth_time`.
- Anbieteradressen müssen HTTPS verwenden (Ausnahme: derselbe Rechner); Weiterleitungen werden nicht verfolgt. Das Client-Secret liegt in der verschlüsselten Server-Config und wird nicht an eine geänderte Issuer-URL gesendet.

**Grenzen:** Wer beim Anbieter gesperrt wird, behält laufende TeamVault-Sitzungen bis zum Ablauf und kann sich mit einem vorhandenen Passkey oder Login-Passwort weiter anmelden; deshalb auch in TeamVault sperren. Abmelden in TeamVault beendet nicht die Sitzung beim Anbieter. Ein `tenant_admin` bestimmt den Anbieter des eigenen Mandanten, und der Server ruft die eingetragene Adresse auf.

### 4.3 Master-Passwort

Das Master-Passwort wird lokal mit Argon2id in den MK überführt. Der MK öffnet den privaten Benutzerschlüssel; er ist weder Login-Passwort-Hash noch API-Token.

Die aktuelle WebUI verlangt bei Onboarding beziehungsweise Neusetzen mindestens 16 Unicode-Zeichen, Groß-/Kleinbuchstaben, eine Zahl und ein nicht alphanumerisches Zeichen. Umlaute und Leerzeichen sind im Unterschied zum lokalen Login-Passwort erlaubt. Leicht zu erratende Master-Passwörter weist sie nach denselben Regeln wie beim Login-Passwort ab. Diese Prüfung ist **clientseitig**: Der Server kennt das Master-Passwort nicht und kann dessen tatsächliche Stärke bei einem fremden oder manipulierten Client nicht beurteilen.

**Betriebsanforderung:** Login- und Master-Passwort müssen unterschiedlich sein. Bei Wiederverwendung desselben Geheimnisses kennt der Login-Server auch einen möglichen Entschlüsselungswert; die beabsichtigte Trennung verliert damit ihre Wirkung.

### 4.4 Login-TOTP und Secret-TOTP sind verschiedene Dinge

**Login-TOTP:**

- Sechs Ziffern, 30-Sekunden-Zeitschritt, HMAC-SHA-1.
- Akzeptiertes Zeitfenster: aktueller Schritt sowie je zwei Schritte davor/danach. Verlässliche Zeitsynchronisation bleibt erforderlich.
- Ein bereits akzeptierter oder älterer Zeitschritt wird über den gespeicherten letzten Counter pro Benutzer abgewiesen.
- Die Persistierung dieses Counters ist nicht in allen Fehlerpfaden strikt erzwungen. Schreibfehler, Neustart oder Restore können den dauerhaften Replay-Schutz beeinträchtigen; die Counter-Datei ist keine unveränderliche Sicherheits-Historie.
- Der Web-Login verwendet bei Bedarf ein kurzlebiges, einmal verbrauchtes `login_token` mit fünf Minuten Laufzeit für den zweiten Schritt.
- Der TOTP-Seed wird mit dem Config-Unlock-abgeleiteten AES-GCM-Schlüssel serverseitig verschlüsselt, nicht mit dem Vault-Master-Key. Der Server muss ihn vor dem Vault-Unlock lesen können.
- Der verschlüsselte Seed ist an Tenant und Benutzer gebunden; in ein anderes Konto kopiert ist er ungültig. Ältere Seeds (ungebunden oder nur Base64-kodiert) stellt der Server beim ersten Start nach dem Update um, ebenso nach dem Einspielen eines Backups. Danach akzeptiert er sie nicht mehr.
- Eine globale oder Tenant-TOTP-Pflicht verlangt die Einrichtung. Der Server prüft das bei jeder Anfrage gegen die aktuelle Policy, eine neu eingeschaltete Pflicht erreicht also auch laufende und gemerkte Sitzungen. Bis zur Einrichtung sind reguläre API-Zugriffe gesperrt. API-Keys haben keinen zweiten Faktor und sind ausgenommen.

**TOTP in einem gespeicherten Secret:** Der Seed gehört zum verschlüsselten Secret-Payload. Ein entsperrter Client berechnet daraus Codes für den jeweiligen fremden Dienst. Dieser Seed ist nicht der serverseitige Login-TOTP-Seed.

**Grenze:** Login-TOTP ist kein kryptografischer Faktor des Offline-Vaults. Ein Offline-Unlock führt keine Server-TOTP-Prüfung durch. Offline-TOTP als zusätzlicher lokaler Faktor ist nicht implementiert.

### 4.5 Login-Passkeys

Die Online-Anmeldung unterstützt WebAuthn über `go-webauthn`. Registrierung und Anmeldung verwenden Challenges mit fünf Minuten Lebensdauer und einmaligem Verbrauch; die Bibliothek prüft die WebAuthn-Antwort im jeweiligen RP-/Origin-Kontext. Gespeichert werden unter anderem Credential-ID, öffentlicher Schlüssel, AAGUID, Transportinformationen und Signaturzähler.

Registrierung und Anmeldung verlangen eine Nutzerprüfung (PIN, Fingerabdruck oder Gesicht); ein gefundener Sicherheitsschlüssel allein genügt nicht. Steigt der Signaturzähler nicht, lehnt der Server die Anmeldung ab und protokolliert `passkey_cloned`. Synchronisierte Passkeys melden immer null, bei ihnen lassen sich Kopien so nicht erkennen.

Ein Login-Passkey ersetzt das Login-Passwort im entsprechenden Anmeldepfad. Eingerichtetes Login-TOTP wird danach weiterhin berücksichtigt. **Der Passkey ersetzt nicht das Vault-Master-Passwort.**

Davon getrennt sind die ausschließlich lokal verwendeten **Offline-FIDO2-PRF-Credentials** aus Abschnitt 11. Die Registrierung eines Login-Passkeys richtet nicht automatisch einen Offline-Keyslot ein. Eine gerätegebundene Hardware- oder Hersteller-Attestation ist nicht pauschal für den Login zugesichert.

**Passkey-Pflicht (Policy, Default: aus):** Für Administratoren oder alle Benutzer lehnt der Server dann die Anmeldung mit Login-Passwort ab, sobald ein Passkey registriert ist; vorher erzwingt er die Einrichtung. Desktop und CLI können keine Passkeys und sind für Betroffene nicht nutzbar, ausgenommen API-Keys. Für den Notfall setzt die Umgebungsvariable `TEAMVAULT_IGNORE_PASSKEY_POLICY=1` die Pflicht aus.

## 5. Sitzungen und API-Schlüssel

### 5.1 Cookie-Sitzungen

- Sitzungs-IDs werden aus 32 Zufallsbytes erzeugt und als Hex kodiert.
- Cookie-Name: `tv_session`.
- Attribute: `HttpOnly`, `SameSite=Lax`, passende `Path`-Beschränkung und Ablaufdatum.
- `Secure` wird gesetzt, wenn die Anfrage direkt oder über vertrauenswürdig konfigurierte Forwarded-Header als HTTPS erkannt wird. Bei reinem HTTP ist das Cookie **nicht** Secure.
- Standardlaufzeit: acht Stunden. Die konfigurierbare Policy steuert neue Sitzungen; eine allgemeine harte Obergrenze beträgt 90 Tage.
- „Angemeldet bleiben“ verwendet 90 Tage und überspringt die serverseitige Idle-Ablaufprüfung. Dies ist eine Sicherheits-/Komfortentscheidung, kein Fortbestehen des entschlüsselten Vaults.
- Nicht gemerkte Sitzungen unterliegen zusätzlich dem konfigurierten Idle-Timeout; es folgt der Policy, beträgt aber mindestens 15 Minuten.
- Parallele Sitzungen auf mehreren Geräten sind erlaubt.
- Eine Sitzung allein genügt nicht, um eine aktive 2FA zu ersetzen, das Master-Passwort neu zu setzen, einen Passkey zu registrieren oder als Admin Login-Passwort und Rollen anderer zu ändern: Dafür verlangt der Server den aktuellen 2FA-Code oder das Login-Passwort.
- Logout entfernt die betreffende Sitzung. Login-Passwort- oder Rollenänderungen widerrufen Benutzersitzungen in den dafür vorgesehenen Pfaden. Bei API-Zugriffen wird außerdem auf deaktivierte Benutzer/Tenants geprüft.

Der Server hält Sitzungen im RAM und zusätzlich in `<data-dir>/sessions.json`. **Die Datei enthält nur SHA-256-Hashes der Sitzungstoken;** eine Kopie reicht daher nicht, um Sitzungen zu übernehmen. Metadaten wie Benutzer, Rollen und Ablaufzeit stehen dort unverschlüsselt, der Dateimodus ist `0600`. Dateien aus Version 1.5.42 oder älter enthalten verwendbare Token und werden beim ersten Start umgeschrieben; ältere Backups davon bleiben bis zum Ablauf der Sitzungen (höchstens 90 Tage) schützenswert.

Sitzungsverwaltung, WebAuthn-Challenges und Login-Zwischenzustände besitzen keinen verteilten Cluster-Koordinationsmechanismus. Mehrere Replicas sind nicht automatisch gleichwertig zu einer einzelnen konsistenten Authentifizierungsinstanz.

### 5.2 API-Schlüssel

API-Schlüssel werden über `Authorization: Bearer tvk_…` verwendet. Ihre Geheimnisse werden nur einmal ausgegeben; persistent wird der SHA-256-Hash im verschlüsselten Config-Bundle gespeichert. Für zufällige 256-Bit-Tokens ist dieser Hashzweck von einer langsamen Passwort-KDF zu unterscheiden.

Scopes beschränken den API-Zugriff zusätzlich zu Benutzerrollen und Secret-Berechtigungen:

- `read`: eingeschränkte GET-Allowlist; keine allgemeinen Schreibrechte.
- `vault`: Vault-/Secret-Operationen im vorgesehenen Allowlist-Modell.
- `admin`: administrative Endpunkte zusätzlich zum übrigen Scope-Modell, aber nur soweit die Rolle des hinterlegten Benutzers berechtigt.
- Konto-Authentifizierungsoperationen wie Login-Passwort-, TOTP- und WebAuthn-Verwaltung sind für API-Schlüssel gesperrt.
- Legacy-Keys ohne Scopes werden auf die Read-Allowlist beschränkt.

Neue Schlüssel laufen nach 365 Tagen ab, sofern bei der Erstellung keine andere Dauer oder „unbegrenzt“ gewählt wird. Schlüssel aus Version 1.5.42 oder älter haben kein Ablaufdatum. Expliziter Widerruf, Inventarisierung und regelmäßiger Austausch sind Betriebsaufgaben.

Ein API-Schlüssel allein öffnet keine Vault-Ciphertexte. Ein gestohlener Schlüssel kann dennoch Metadatenzugriffe oder je nach Scope weitreichende Änderungen ermöglichen und ist entsprechend hoch zu schützen. Er erfordert bei jeder Nutzung keine interaktive Login-TOTP-Eingabe.

### 5.3 Begrenzung von Online-Anmeldeversuchen

Der aktuelle Server begrenzt im Prozessspeicher:

| Pfad | Grenze |
|---|---|
| Passwort-Login und Beginn der SSO-Anmeldung (gemeinsam) | 20 Requests pro Minute und Remote-IP |
| Passwort-Login, Benutzerkontext | 10 Requests pro Minute und normalisierter Kombination Tenant/Benutzer |
| Zweiter TOTP-Login-Schritt | 30 Requests pro Minute und Remote-IP |
| WebAuthn-Login-Beginn | 20 Requests pro Minute und Remote-IP |

**Wachsende Wartezeit je Konto:** Nach 5 Fehlversuchen wartet das Konto 30 Sekunden, danach jeweils doppelt so lange, höchstens 15 Minuten. Eine Dauersperre gibt es nicht. Adressen, von denen sich das Konto schon angemeldet hat, zählen getrennt, damit Fremde den Inhaber nicht aussperren. Unbekannte Benutzernamen verhalten sich gleich: gleiche Antwort, gleiche Wartezeit und ähnliche Dauer; auch der Passkey-Start antwortet für jeden Namen. Ist LDAP aktiv, kann die Dauer noch zeigen, ob ein Name zu einem lokalen Konto gehört. Bei der nächsten Anmeldung erfährt der Inhaber Anzahl und Zeitpunkt der Fehlversuche (`login-failures.json`).

**Unbekannte und gesperrte Organisationen** beantwortet die Anmeldung wie ein falsches Passwort, auch bei Wartezeit und Passkeys. Dass eine Organisation gesperrt ist, erfährt nur, wer das richtige Passwort kennt. Ist ihr LDAP-Server gestört oder SSO eingerichtet, bleibt sie erkennbar.

Diese Grenzen sind pfadbezogen, nicht als universeller Schutz aller API-Endpunkte zu verstehen. Sie sind nicht zwischen Replicas synchronisiert und gehen bei Neustart verloren. Hinter einem Proxy kann `RemoteAddr` dessen Adresse sein; dann teilen sich Benutzer ein IP-Limit. Ergänzende Edge-Rate-Limits, Monitoring und eine passende Proxy-Topologie sind erforderlich. Gegen Offline-Passwortversuche an gestohlenen Key-Blobs wirken diese Limits nicht; dort ist Argon2id maßgeblich.

## 6. Berechtigungen, Teilen und Rechteentzug

### 6.1 Zwei Schutzebenen

**Server-Autorisierung:** Tenant-Isolation, Kontostatus, Rollen und Secret-Capabilities begrenzen die verfügbaren API-Operationen.

**Kryptografische Autorisierung:** Für jeden berechtigten Benutzer wird derselbe DK der aktuellen Secret-Version separat an dessen Public Key verschlüsselt. Ein Secret hat also nicht einen anderen Payload-DK pro Empfänger, sondern **einen DK pro Version und je Empfänger eine eigene Hülle**.

Die Rollen `member`, `tenant_admin`, `platform_admin` und `auditor` sind von den Secret-Rechtestufen `read`, `write`, `share`, `admin` zu unterscheiden. Standardmäßig umfasst jeder Zugriff auf geteilte Secrets mindestens `write`: Wer ein geteiltes Secret sehen darf, darf es auch bearbeiten; `read` wird als `write` gespeichert. Erst mit der Plattform-Policy `read_only_shares_allowed` entstehen echte Nur-Lesen-Freigaben. Diese Grenze setzt der Server durch, nicht die Kryptografie: Empfänger besitzen den Datenschlüssel und kennen den Inhalt. Freigaben aus der Zeit vor der Policy behalten `write`. Eine später abgeschaltete Policy hebt bestehende Nur-Lesen-Freigaben nicht auf. Ist der Owner gesperrt oder gelöscht, bleibt das Secret für alle Empfänger nutzbar; Empfänger erhalten dann mindestens `share`, Admins mit eigenem Envelope `admin`. Höhere Secret-Capabilities umfassen die niedrigeren; der Owner hat Admin-Capability. Eine Plattform-Admin-Rolle ist kein Vault-Private-Key. Admins können abhängig von der Metadaten-Policy zusätzliche Inventareinträge sehen, ohne sie entschlüsseln zu können.

Gruppen organisieren die Empfänger: Jedes freigeschaltete Mitglied benötigt seinen eigenen Envelope. Es existiert kein gemeinsames Gruppenpasswort.

### 6.2 Teilen und Entziehen

Beim Teilen öffnet der berechtigte Client den DK und erzeugt neue NaCl-box-Envelopes für die Zielbenutzer. Der Server speichert die Hüllen und Freigabebeziehungen.

Ein kryptografischer Entzug erfordert:

1. neuen zufälligen DK und höhere `key_version`;
2. neue Verschlüsselung von Titel und Payload;
3. neue Envelopes nur für verbleibende Empfänger;
4. serverseitige Ungültigkeit der alten Envelopes beziehungsweise Version.

Der Rotationsendpunkt verlangt erhöhte Secret-Berechtigung, eine höhere Version und einen Owner-Envelope, solange der Owner aktiv ist. Ein reines Disable des Benutzers, Entfernen einer Gruppenmitgliedschaft oder Löschen einer Freigabemarkierung kann die erforderliche Neuverschlüsselung **nicht selbst durchführen**, weil der Server keinen DK im Klartext hat. Entsprechende Änderungen und angezeigte Rotationsbedarfe müssen vollständig abgearbeitet werden.

**Wichtige Grenze:** Rotation widerruft keine bereits gelesenen oder exportierten Inhalte. Wurde ein Zugangspasswort bereits bekannt, muss es zusätzlich **im Zielsystem** geändert werden. Eine Vault-DK-Rotation allein ändert dieses Passwort nicht.

Frühere Versionen und der Papierkorb liegen weiterhin nur verschlüsselt auf dem Server. Nach einer Rotation bleiben die alten Hüllen der verbliebenen Empfänger für den Versionsverlauf erhalten; wer entzogen wurde, kann sie nicht mehr abrufen. Der Abruf von Versionen verlangt `write`. Wer den alten Datenschlüssel besitzt, kann auch alte Stände lesen, die mit demselben Schlüssel verschlüsselt sind, selbst wenn sie vor der Freigabe entstanden. Vor dem Teilen eines Secrets mit vertraulicher Vorgeschichte daher besser ein neues anlegen.

### 6.3 Vertrauen in öffentliche Empfängerschlüssel

Der Server liefert die öffentlichen Schlüssel. Ein Client verschlüsselt nur für einen Schlüssel, wenn eine dieser Bedingungen gilt:

1. Der Benutzer hat den Fingerprint (SHA-256) dieser Person auf diesem Gerät bestätigt.
2. Das **Schlüsselverzeichnis** des Tenants hat den Schlüssel signiert, und der Benutzer hat den Fingerprint dieses Verzeichnisses auf diesem Gerät einmal bestätigt.

Bestätigte Fingerprints liegen lokal: in der WebUI in `localStorage` (`tv_keydir_<tenant>`), bei Desktop und CLI in `known-keys.json`. Schlüssel, die Versionen bis v1.6.11 ungeprüft übernommen haben, müssen einmal bestätigt werden. Den eigenen Public Key leitet der Client aus dem entsperrten privaten Schlüssel ab und übernimmt ihn nicht vom Server.

- WebUI und Desktop zeigen den Fingerprint und bei einer Änderung auch den bisherigen. Die CLI bricht ab und verlangt `-accept-changed-keys`.
- Neue Gruppenmitglieder bekommen Envelopes nur nach Bestätigung durch eine Person mit dem Recht `share`. Auch eine Rotation bezieht Mitglieder ohne bisherigen Zugriff nicht ein.
- Den eigenen Fingerprint und den des Verzeichnisses zeigt die WebUI unter **Passwörter & 2FA → Schlüssel**.

Dieselbe Prüfung gilt für den Escrow-Schlüssel des Tenants (7.2).

**Schlüsselverzeichnis:** Ein Admin legt es unter **Recovery & Escrow → Schlüsselverzeichnis** an. Der Ed25519-Signaturschlüssel entsteht im Browser und wird für die Vault-Schlüssel der berechtigten Admins versiegelt. Der Server speichert nur diese versiegelten Kopien, den öffentlichen Schlüssel und die Signaturen; er kann selbst nichts signieren. Anlegen und Ersetzen verlangen 2FA-Code oder Login-Passwort. Anlegen, Signieren und Berechtigen stehen im Audit-Log.

**Grenzen:**
- Ob wirklich verglichen wurde, kann die Software nicht prüfen.
- Bestätigungen gelten je Gerät. Auf einem neuen Gerät oder nach dem Löschen der Browserdaten ist ein neuer Vergleich nötig.
- Eine Signatur läuft nicht ab. Wurde der alte private Schlüssel einer Person gestohlen, kann ein bösartiger Server den alten Schlüssel samt alter Signatur erneut ausliefern. Dann das Verzeichnis ersetzen.
- Scheidet ein Admin mit Signierrecht aus, das Verzeichnis ebenfalls ersetzen: Der Signaturschlüssel ist dieser Person bekannt.
- Eine manipulierte Web-Auslieferung kann alle Prüfungen umgehen; siehe [Abschnitt 1.1](#11-was-zero-knowledge-hier-bedeutet).

## 7. Recovery und Schlüsselwechsel

### 7.1 User-Recovery-Kit

Im Modus `user_kit` wird clientseitig ein zufälliges 32-Byte-Kit-Geheimnis erzeugt. Aus diesem und einem eigenen Salt wird mit Argon2id ein Recovery-Key abgeleitet; NaCl-secretbox schützt damit eine zusätzliche Kopie desselben Benutzer-SK. Der Server erhält nur Salt, Nonce und Recovery-Ciphertext.

Die Wiederherstellung im Web:

1. online anmelden und die Recovery-Hülle des eigenen Kontos abrufen;
2. Recovery-Kit lokal einlesen und SK öffnen;
3. SK mit dem neuen Master-Passwort neu versiegeln;
4. neue Key-Blobs an den Server übertragen.

Ein Recovery-Kit ersetzt weder ein benötigtes Server-Login noch fehlende Secret-Envelopes. Offline-Recovery ist nicht implementiert. Der normale Web-Master-Passwort-Wechsel erzeugt im User-Kit-Modus ein **neues** Kit; der Recovery-Pfad mit vorhandenem Kit kann dieses dagegen weiterverwenden und neu versiegeln.

**Aufbewahrung:** Ein Kit ist ein eigenständiges, hochkritisches Entschlüsselungsgeheimnis. Nicht zusammen mit Vault-Backups oder frei zugänglichen Geräte-Downloads lagern. Ohne Master-Passwort und ohne nutzbaren Recovery-Pfad kann der Betreiber die Vault-Inhalte nicht aus dem Login-Passwort rekonstruieren.

### 7.2 Admin-Escrow und Shamir

Im Modus `admin_escrow` wird der Benutzer-SK zusätzlich per NaCl-box an den Tenant-Escrow-Public-Key verschlüsselt. Nicht jeder Secret-DK benötigt hierzu einen eigenen Escrow-Empfänger: Der rekonstruierte Benutzer-SK ermöglicht den Zugriff auf dessen vorhandene DK-Envelopes.

Der Escrow-Private-Key wird im Browser eines Admins erzeugt und sofort in `k` aus `n` Shamir-Shares aufgeteilt (`secrets.js`). Der Browser versiegelt jeden Share per NaCl-box zusammen mit dem zugehörigen Escrow-Public-Key für den Vault-Schlüssel eines Verwahrers und verwirft den Private Key. Der Server speichert die versiegelten Shares beim jeweiligen Benutzer. Erneuert ein Verwahrer sein Schlüsselpaar, versiegelt sein Browser den Share im selben Schritt neu. Der Fingerabdruck der Verwahrer wird wie beim Teilen gegen den zuletzt bekannten geprüft.

Ein neuer Schlüssel gilt erst, wenn jeder Verwahrer seinen Share geöffnet und die Rolle mit 2FA-Code oder Login-Passwort angenommen hat. Vorher gibt der Server ihn nicht zum Hinterlegen heraus und nimmt keine Hüllen dafür an; ein bisheriger Schlüssel bleibt samt Shares erhalten. Eine Ablehnung oder das Zurückziehen stellt den bisherigen Stand wieder her. Beim Hinterlegen zeigt der Browser jedem Benutzer die Verwahrer und die nötige Anzahl.

Ohne Escrow-Schlüssel ist Onboarding möglich. Fehlt die Escrow-Hülle eines Benutzers oder gehört sie zu einem früheren Schlüssel, bietet sein Browser nach dem Entsperren an, sie neu zu hinterlegen. Den Escrow-Public-Key nennt der Server. Der Browser versiegelt den SK deshalb nur, wenn der Benutzer den Fingerprint dieses Schlüssels auf dem Gerät bestätigt oder das bestätigte Schlüsselverzeichnis ihn signiert hat (6.3). Das gilt auch beim Erneuern der Schlüssel und beim Ändern des Master-Passworts; ohne Bestätigung bleibt dort die bisherige Hülle, und nach dem Erneuern gibt es bis zur Bestätigung keine. Eine aktuelle Hülle lässt sich auf diesem Weg nicht überschreiben.

Zum Ersetzen des Escrow-Schlüssels muss der Client eine an den bisherigen Schlüssel verschlüsselte Challenge öffnen (Zeremonie, 24 Stunden). Dafür versiegeln die Verwahrer ihren Share für den Admin, der ersetzt. Schlüssel aus Versionen bis 1.6.6 haben keine gespeicherten Shares; dort werden die alten Shares eingetippt.

**Wiederherstellung eines Benutzers:**

Setzt ein Admin Login-Passwort, 2FA oder Passkeys eines anderen Kontos zurück, nimmt der Server für dieses Konto 48 Stunden lang keinen Antrag an (`access_reset_at`). Sonst könnte der Admin sich sofort als diese Person anmelden und den Antrag selbst stellen. Name und E-Mail-Adresse eines Kontos ändert ein Admin nur mit erneuter Bestätigung. Die Nachricht darüber geht an die bisherige Adresse, damit sich die Warnung vor einem Reset nicht unbemerkt umleiten lässt.

Zusätzlich lehnt der Server 30 Tage lang die Freigabe durch jeden ab, der mit dem Reset zusammenhängt (`recovery_involved`). Je Konto speichert er, welcher Admin die Anmeldung zurückgesetzt oder das Konto zum Admin gemacht hat (`handled_json`). Ein Admin gilt als beteiligt, wenn er und der zurücksetzende Admin auf dasselbe Konto zurückgehen, auch über mehrere Schritte. Ein selbst ernanntes Zweitkonto reicht deshalb nicht.

Eine geänderte LDAP-Verbindung zählt für die Freigabe wie ein Reset aller LDAP-Konten ohne TeamVault-2FA, denn der neue Server entscheidet, welches Passwort gilt. Die Wartezeit von 48 Stunden löst sie nicht aus. Bei SSO ist das nicht nötig: Die Verknüpfung enthält den geprüften Issuer, ein anderer Anbieter öffnet kein bestehendes Konto.

1. Der Browser des angemeldeten Benutzers erzeugt ein Einmal-Schlüsselpaar und versiegelt dessen privaten Teil mit dem neuen Master-Passwort. Der Server speichert Public Key und Hülle (7 Tage gültig).
2. Ein Admin vergleicht den Prüfcode (80 Bit des SHA-256 über den Einmal-Public-Key) außerhalb von TeamVault mit dem Benutzer und gibt frei.
3. Die Verwahrer vergleichen den Code ebenfalls und versiegeln ihren Share für diesen Admin. Dessen Browser setzt `k` Shares zusammen, prüft das Ergebnis gegen den Escrow-Public-Key, öffnet die Escrow-Hülle, prüft den SK gegen den Public Key des Benutzers und versiegelt ihn per NaCl-box für den Einmal-Schlüssel.
4. Der Browser des Benutzers öffnet beides, prüft den SK erneut, versiegelt ihn mit dem neuen Master-Passwort. Die Escrow-Hülle bleibt.

Der Server sieht weder SK noch Shares im Klartext. Weil `k` mindestens 2 ist, öffnet ein einzelner Share die Hülle nicht; das erzwingt die Kryptografie. Dass hinter den Shares **verschiedene Personen** stehen, kann TeamVault nicht prüfen, siehe Grenzen. Bei Escrow-Schlüsseln bis 1.6.6 gibt stattdessen ein zweiter Admin die alten Shares ein, dort erzwingt nur der Server zwei Personen. Der Server schließt API-Keys aus, bindet jeden Schritt an den verglichenen Einmal-Schlüssel und protokolliert ihn. Beim Öffnen liegen Escrow-Private-Key und Benutzer-SK kurz im Speicher des Admin-Browsers; diesem Gerät und der Person muss vertraut werden. Wer den Verdacht hat, dass dort etwas abgegriffen wurde, ersetzt den Escrow-Schlüssel.

**Grenzen und Betrieb:**

- Ein Admin kann Konten anlegen und so selbst mehrere Verwahrer stellen. Dagegen helfen die sichtbaren Namen der Verwahrer, das Audit-Log, die Wartezeit nach einem Reset und die Freigabe durch Unbeteiligte. Wartezeit und Freigaberegel greifen nicht gegenüber Personen, die das LDAP-Verzeichnis oder den SSO-Anbieter selbst verwalten, die eine eigene Firmen-CA hinterlegen und den Netzwerkverkehr umleiten können, oder die Zugriff auf Server oder Datenbank haben. Ein Zweitkonto, das vor mehr als 30 Tagen zum Admin ernannt wurde, gilt als unbeteiligt.
- Ausreichend viele Shares sind kryptografisch gleichwertig zum Escrow-Private-Key. Wer den Schlüssel mit manipulierter Software erzeugt, kann ihn behalten.
- Die Wiederherstellung läuft nur über die Web-App. `tvcli` und Desktop-App bieten sie nicht an.
- Wer genug Shares und eine Kopie der Datenbank hat, braucht den Ablauf nicht. Das gilt auch, wenn sich genug Verwahrer absprechen.
- Nach dem Ersetzen verpackt jeder Browser die eigene Hülle beim nächsten Entsperren um. Der Server löscht alte Shares, sobald keine Hülle sie mehr braucht. In Backups bleiben alte Hüllen und versiegelte Shares enthalten.
- Sind weniger als `k` Verwahrer übrig, lassen sich weder Vaults wiederherstellen noch der Schlüssel ersetzen.
- `MIGRATE` stellt `user_kit` auf `admin_escrow` um. Modus, Erlaubnis und Auditeintrag werden gemeinsam gespeichert. Bestehende Benutzer- und Secret-Datensätze bleiben unverändert. Persönliche Kits bleiben bei vorhandener Recovery-Hülle ohne Escrow-Hülle nutzbar (`kit_pending`). Im Übergang müssen Master-Passwortwechsel und Schlüsselerneuerung weiter eine Kit-Hülle liefern.
- Der Browser hinterlegt während der Migration erst nach ausdrücklicher Auswahl und Vertrauensprüfung. Der Server prüft erneut die Identität, die öffentlichen Schlüssel des Kontos und der Organisation, alle Zusagen sowie ausreichend andere Verwahrer und einen anderen aktiven Admin. Zeitabhängige Sperren bei einer späteren Freigabe gelten weiterhin. Kit-Hülle entfernen, Escrow-Hülle speichern und `escrow.deposit` protokollieren bilden eine Transaktion. Der Server prüft das Format der Hülle, kann ihren Klartext aber nicht verifizieren. Ältere Backups und Offline-Kopien werden nicht umgeschrieben.
- `REONBOARD` ist weiterhin ein Schlüsselreset und bei vorhandenen Secrets einschließlich Papierkorb gesperrt. Die Oberfläche verwendet ihn ausschließlich für den Rückwechsel zu persönlichen Kits.
- Kein automatischer HSM-/TPM-Schutz der Escrow-Shares und kein Hardware-Nachweis unabhängiger Share-Holder.

### 7.3 Welche Änderung welchen Schlüssel ersetzt

| Aktion | Wirkung | Was nicht automatisch passiert |
|---|---|---|
| Login-Passwort ändern/zurücksetzen | Neuer Login-Hash; Widerruf entsprechender Sitzungen | Keine neue Vault-Identität, kein neues Master-Passwort |
| Master-Passwort ändern | Neue Salt/Nonce und neue SK-Versiegelung; Recovery-Material je Modus erneuert | Benutzer-Schlüsselpaar und Secret-DKs bleiben gleich |
| Schlüssel erneuern (Web) | Neues Schlüsselpaar, alle eigenen Envelopes neu versiegelt, neues Recovery-Material, andere Sitzungen beendet; danach neue DKs für alle Secrets, die der Benutzer verwaltet | Keine neuen DKs für Secrets anderer, für den Papierkorb und für frühere Versionen; kein Widerruf alter Kopien; keine Passwortänderung im Zielsystem |
| Secret-Berechtigung kryptografisch entziehen | DK, Ciphertexte und Envelopes der Secret-Version ersetzen | Keine Löschung fremder Kopien und keine Passwortänderung im Zielsystem |
| FIDO2-Offline-Key entfernen | Offline-Root-Key/Keyset und Snapshot-Versiegelung erneuern | Keine serverseitige Benutzer-Key-Rotation und kein Widerruf alter Cachekopien |
| API-Key widerrufen | Weitere Nutzung dieses Tokens verweigern | Keine Rotation von Vault-DKs |
| Server-Unlock-Key verlieren/kompromittieren | Betrifft Config und damit geschützte Server-Geheimnisse | Keine automatische Neuverschlüsselung aller bestehenden Dateien durch bloßen Austausch des Keyfiles |

**Ablauf der Schlüsselerneuerung:** Der Client erzeugt das neue Paar, öffnet jeden Envelope mit dem alten und versiegelt ihn für den neuen Schlüssel. Der Server übernimmt Schlüssel und Envelopes in **einer** Transaktion und nur, wenn die Liste genau seinem Stand entspricht; sonst ändert er nichts. Nicht lesbare Envelopes bleiben unverändert. Die Erneuerung der DKs folgt Secret für Secret und lässt sich nach einem Abbruch wiederholen. Direkte Freigaben an gerade gesperrte Benutzer erhalten dabei keinen neuen Envelope.

Der aktuelle Server bietet keinen dokumentierten automatischen Re-Key-Lauf für das komplette Config-/TOTP-Material beim einfachen Austausch des Unlock-Keyfiles. Ein anderes Keyfile kann den vorhandenen Config-Store nicht öffnen; Austausch und Migration müssen kontrolliert geplant werden.

## 8. Serverseitige Speicherung

### 8.1 Vault-Store

Unterstützt sind SQLite und JSON-Datei. PostgreSQL ist noch kein angeschlossener produktiver Backend-Pfad.

- Konten, Tenants und Instanzeinstellungen ändert der Server feldweise unter einer Sperre. Ändern zwei Vorgänge gleichzeitig dasselbe Feld, wird der zweite mit 409 abgelehnt oder mit dem neuen Stand wiederholt.
- SQLite verwendet unter anderem WAL und speichert Vault-Ciphertexte, Hüllen und Metadaten. Es ist **keine SQLCipher-/Voll-Datenbankverschlüsselung** eingebaut.
- Der JSON-Store schreibt ebenfalls Ciphertexte und Metadaten, nicht eine zusätzlich komplett verschlüsselte Datenbankdatei.
- Login-Passwort-Hashes und öffentliche Schlüssel bleiben auslesbare Kontodaten. Login-TOTP-Seeds sind separat serverseitig verschlüsselt, soweit nicht ein Legacy-Format vorliegt.
- Datenbank, WAL/SHM-Dateien, JSON-Snapshots und Sicherungen gehören in ein zugriffsbeschränktes, möglichst zusätzlich datenträgerverschlüsseltes Dateisystem.

### 8.2 Config-Store und Bootstrap-Key

`<data-dir>/config/config.sealed` enthält die verschlüsselte Instanzkonfiguration, beispielsweise Storage-Einstellungen, LDAP-/SMTP-Passwörter, CA-Bundle, API-Key-Hashes und Policies.

Aus dem externen Server-Unlock-Key wird mit HKDF-SHA-256 ein 32-Byte-AES-Key abgeleitet; Domain-Separation: `teamvault-config-v1`. Die Datei enthält eine 12-Byte-Nonce und AES-GCM-Ciphertext inklusive Tag. Kleine weitere Geheimnisse, insbesondere Login-TOTP-Seeds, verwenden eine versionierte Blob-Hülle, deren AAD Zweck, Tenant und Benutzer enthält.

Das Keyfile wird bevorzugt über `TEAMVAULT_MASTER_UNLOCK_KEY_FILE` eingelesen. Ein Env-Fallback existiert für Entwicklung/Test. Die Mindestlänge beträgt 32 Byte nach dem Einlesen; geprüft wird die Länge, **nicht die tatsächliche Entropie**. Ein langes menschengewähltes Passwort ist deshalb kein gleichwertiger Ersatz für Zufallsmaterial.

**Wirkungsgrenze:** Dieser Schlüssel schützt Server-Config-Geheimnisse at rest, nicht gegen einen kompromittierten laufenden Server. Nach dem Start muss der Prozess Config und TOTP-Seeds für seine Aufgaben lesen können. Das Keyfile ist kein Generalschlüssel für Vault-Payloads.

### 8.3 Weitere Dateien

| Ablage | Inhalt und Schutz |
|---|---|
| `config/config.sealed` | AES-GCM-verschlüsselte Config; getrenntes Unlock-Keyfile erforderlich |
| SQLite-/JSON-Vault-Dateien | Anwendungsverschlüsselte Vault-Inhalte plus auslesbare Metadaten, Login-Hashes und separat geschützte Server-TOTP-Seeds |
| `sessions.json` | Gehashte Sitzungstoken und Sitzungsmetadaten, unverschlüsseltes JSON; Unix-Erstellung mit `0600` |
| `totp-counters.json` | Letzte akzeptierte Login-TOTP-Zeitschritte, keine Seeds; Unix-Erstellung mit `0600` |
| `login-failures.json` | Fehlversuche je Konto für den Hinweis bei der nächsten Anmeldung, keine Passwörter |
| `breach/` (optional) | Eigene Datenleck-Liste, öffentliche Daten |
| `setup.token` | Einmaliges Bootstrap-Token; `0600`; nach erfolgreichem Setup entfernt |
| Downloads/Release-Artefakte | Ausführbarer Client-Code; Integrität und Herkunft separat prüfen |

Das Setup-Token wird aus 32 Zufallsbytes erzeugt, nach `setup.token` geschrieben und bei Erzeugung auf stderr ausgegeben. `POST /api/setup/commit` verlangt es beispielsweise über `X-TeamVault-Setup-Token`. Bis zum Setup sind deshalb auch Container-/Dienstlogs vertraulich zu behandeln.

Unix-Modi sind keine vollständige Windows-ACL- oder Administrator-Isolationsgarantie. Zugriff auf Datenverzeichnis, Docker-Socket, Host-Backups und Secret-Mounts muss über die Betriebsumgebung begrenzt werden.

## 9. Transportverschlüsselung und Zertifikate

### 9.1 Übersicht der Verbindungen

| Verbindung | Tatsächlicher Mechanismus | Betriebsanforderung/Grenze |
|---|---|---|
| Web/Desktop/CLI → öffentlicher Endpunkt | HTTP oder HTTPS je konfigurierter URL | Für Produktion HTTPS mit vertrauenswürdigem Serverzertifikat erzwingen |
| Reverse Proxy → TeamVault | Server startet mit `ListenAndServe()` ohne eigenes TLS | Nur geschützt lokal/intern führen oder durch gesicherten Tunnel/Sidecar abdecken; nicht automatisch verschlüsselt |
| TeamVault → LDAP | LDAPS oder StartTLS; Klartext nur mit `TEAMVAULT_LDAP_ALLOW_PLAINTEXT=1` | Zertifikatsprüfung aktiv lassen; Klartext nicht freigeben |
| TeamVault → SMTP | SMTP mit STARTTLS, wenn angeboten; Konfigurationsdetails siehe unten | STARTTLS-/Relay-Konfiguration tatsächlich prüfen; mit aktivierter TLS-Option wird ohne STARTTLS nichts gesendet |
| TeamVault → SSO-Anbieter | HTTPS mit Zertifikatsprüfung (System-CAs und Firmen-CA) | Keine Option zum Abschalten der Prüfung |
| Client → FIDO2-Authenticator | WebAuthn/Browser- und Authenticator-Schnittstelle | Kein HTTPS-Zertifikat als Ersatz für PRF, Benutzerpräsenz oder Verifikation |

Der ausgelieferte Go-Server betreibt **keine eigene HTTPS-Zertifikatsverwaltung**, keine ACME-Ausstellung und keinen direkt konfigurierten mTLS-Listener. TLS-Terminierung, private Serverzertifikatschlüssel und deren Erneuerung liegen beim Reverse Proxy beziehungsweise der vorgeschalteten Infrastruktur.

### 9.2 Öffentlicher HTTPS-Endpunkt

Für den produktiven Zugriff:

1. DNS-Name und Serverzertifikat mit passendem Subject Alternative Name verwenden.
2. Zertifikatskette bis zu einer vom Client vertrauten CA bereitstellen; Ablauf und Erneuerung überwachen.
3. Am Proxy mindestens TLS 1.2, vorzugsweise TLS 1.3, mit einer aktuellen sicheren Konfiguration zulassen. Dies ist eine Proxy-Vorgabe, kein vom HTTP-Backend erzwungener Wert.
4. Den HTTP-Backend-Port nicht direkt öffentlich erreichbar machen. Die Compose-Portfreigabe allein ist keine Einschränkung auf den Reverse Proxy.
5. Öffentliche URL, Pfadpräfix und Forwarded-Header konsistent konfigurieren.

`TrustForwarded` beziehungsweise `TEAMVAULT_TRUST_FORWARDED` darf nur aktiviert werden, wenn ein vertrauenswürdiger Proxy die betreffenden Header kontrolliert und direkten Clientzugriff auf das Backend verhindert. Die Einstellung schafft nicht automatisch eine vertrauenswürdige Netzwerkgrenze.

Die Anwendung setzt bei als HTTPS erkannten Requests HSTS mit `max-age=31536000; includeSubDomains`. Der Betreiber muss die Auswirkung von `includeSubDomains` auf andere Dienste der betreffenden Domain berücksichtigen.

### 9.3 Firmen-CA ist kein Serverzertifikat

Die in der Administration hinterlegte PEM-CA wird dem System-Truststore für **ausgehende LDAP-, SMTP- und SSO-Verbindungen des Servers** hinzugefügt. Die TLS-Hilfsfunktion setzt mindestens TLS 1.2 und den erwarteten Servernamen.

Dieses Bundle:

- ist ein Satz öffentlicher Vertrauenszertifikate, kein Vault-DK und kein privater CA-Schlüssel;
- stellt kein HTTPS-Serverzertifikat für TeamVault aus;
- installiert kein Vertrauen auf Benutzer-PCs, Browsern oder Desktop-Clients;
- ersetzt keine separate Unternehmens-PKI-Verteilung an die Endgeräte.

Browser verwenden die Zertifikatsprüfung ihres Browsers; die Go-Clients den Go-/System-TLS-Trust der jeweiligen Umgebung. Ein allgemeines TeamVault-spezifisches Zertifikat-Pinning ist nicht implementiert.

Für LDAPS existiert die Option `InsecureSkipVerify`. Sie deaktiviert die reguläre Hostnamen-/Zertifikatskettenprüfung und ist **keine geeignete Produktionslösung**. Eine fehlende Firmen-CA muss durch korrekte Vertrauensverteilung behoben werden.

### 9.4 SMTP: wichtige Einschränkung

Mit aktivierter TLS-Option verlangt der Versand STARTTLS und prüft das Serverzertifikat. Bietet der Server kein STARTTLS an, wird nichts gesendet. **Ohne** die Option nutzt TeamVault STARTTLS nur, wenn der Server es anbietet, und sendet sonst unverschlüsselt.

`PLAIN`-Authentifizierung und das Verhalten der SMTP-Bibliothek dürfen nicht mit einer garantiert verschlüsselten Nachrichtenübertragung verwechselt werden. Der SMTP-Test sendet eine Mail an die Adresse des angemeldeten Administrators und meldet Fehler bei TLS, Anmeldung und Übergabe. Er zeigt nicht, wie das Relay die Mail weiterleitet, und ohne die TLS-Option auch nicht, ob verschlüsselt wurde.

**Betriebsanforderung:** SMTP nur über kontrollierte Relays verwenden, die Verschlüsselung nachweislich erzwingen, und die TLS-Option aktivieren. Keine Vault-Passwörter, Recovery-Kits oder Master-Passwörter in E-Mail-Vorlagen aufnehmen.

### 9.5 Unterschiedliche Bedeutungen von „Zertifikat“

- **HTTPS-Zertifikat:** Authentifiziert den öffentlichen TLS-Endpunkt.
- **Firmen-CA-Bundle:** Öffentlicher Vertrauensanker für ausgehende Serververbindungen.
- **Release-Cosign-Zertifikat:** Belegt im Signaturprüfprozess die Build-/Workflow-Identität; siehe Abschnitt 15.
- **Im Vault gespeichertes Zertifikat/SSH-Key-Feld:** Secret-Inhalt und damit clientseitig verschlüsselter Payload; nicht automatisch eine aktive TLS- oder mTLS-Konfiguration.
- **FIDO2-Credential:** Authenticator-Schlüsselmaterial und Credential-Metadaten; die Offline-Funktion verlangt keine Hersteller-Attestation und liefert keine Herstellerzertifizierung eines Keys.

## 10. WebUI und Browser-Schutzmaßnahmen

### 10.1 HTTP-Header und CSRF

Der API-Wrapper setzt:

- `X-Content-Type-Options: nosniff`;
- `Referrer-Policy: no-referrer`;
- `X-Frame-Options: DENY` und CSP `frame-ancestors 'none'`;
- CSP mit `default-src 'self'`, Skripten von `'self'`, `wasm-unsafe-eval` für die Krypto-Laufzeit, `connect-src 'self'`, `worker-src 'self'`, `manifest-src 'self'`, `base-uri 'self'`, `form-action 'self'`;
- `style-src 'self' 'unsafe-inline'` und Bilder von `'self'` beziehungsweise `data:`.

Diese CSP begrenzt externe Ressourcen und Einbettung, beseitigt aber nicht jedes XSS-Risiko. `unsafe-inline` gilt hier für Styles; `wasm-unsafe-eval` ist für WebAssembly vorgesehen.

Mutierende `/api/`-Requests werden über `Origin` beziehungsweise ersatzweise `Referer` geprüft. Der Vergleich verwendet den Host einschließlich Port der konfigurierten öffentlichen URL oder des Requests; es ist keine allgemeine Aussage über einen exakten Schema-/Host-/Port-Originvergleich. `X-Forwarded-Host` wird für diesen CSRF-Vergleich nicht blind vertraut. Bearer-Authentifizierung wird separat behandelt und ist von dieser Cookie-CSRF-Prüfung ausgenommen.

### 10.2 Auslieferung, Integrität und Caches

Die Web-Assets werden vom eigenen Server ausgeliefert; Krypto-Bibliotheken sind mitgeliefert, nicht zur Laufzeit von einem CDN geladen. Für ausgewählte Skripte erzeugt der Server SHA-384-Subresource-Integrity-Attribute. Da derselbe Server HTML und SRI-Werte ausliefert, verhindert SRI **keine böswillige gemeinsame Änderung beider Dateien**.

Web-Antworten erhalten `no-store`-/`no-cache`-Header. Der Service Worker besitzt trotzdem einen eigenen versionierten Cache für die bewusst offline bereitgestellte **App-Shell**. `/api/` und `/downloads/` werden nicht durch ihn gecacht. Das ist von der verschlüsselten Vault-Ablage in IndexedDB zu trennen.

### 10.3 RAM, Sperren und Zwischenablage

Nach dem Unlock liegt der Benutzer-SK im Client-RAM. Der Web-Idle-Timer sperrt standardmäßig nach 5 Minuten Inaktivität; den Wert gibt die Server-Policy vor. Beim Sperren werden Schlüsselarrays soweit vorgesehen überschrieben, Referenzen verworfen und Software-Key-/Hardware-Root-Zustände entfernt. Die nächste Offline-Entsperrung benötigt erneut die Profilfaktoren.

Dies ist **Best-Effort-Speicherhygiene**, keine garantierte Löschung sämtlicher Kopien in JavaScript-/Go-Strings, Runtime, DOM, WebView, Swap oder Crash-Dumps. Ein bereits kompromittierter Client kann auf geladene Werte zugreifen.

Kopieren eines Secrets legt Klartext in die Betriebssystem-Zwischenablage. Die grafischen Clients versuchen das Leeren nach der Policy-Frist (`clipboard_clear_seconds`, Standard 12 Sekunden). Die Möglichkeiten hängen vom Client ab.

| Client | Verhalten nach Ablauf der Frist | Grenze |
|---|---|---|
| Desktop | Leert nur, wenn noch der kopierte Wert enthalten ist. Unter Windows wird der Wert vom Zwischenablageverlauf und von der Cloud-Zwischenablage ausgenommen | Unter Linux können Zwischenablage-Manager eine eigene Historie führen |
| Web/PWA | Vergleicht bei Fokus und bereits erteilter Leseberechtigung den aktuellen Text mit einem Prüfwert im Arbeitsspeicher. Leert bei Gleichheit. Ohne Berechtigung erscheint ein Hinweis | Vergleich und Leeren sind getrennte Schritte. Bei geschlossenem Tab oder verweigertem Zugriff bleibt der Wert stehen. Kein Ausschluss aus dem Verlauf |
| CLI | Keine Zwischenablage-Funktion | Ausgabe im Terminal ist Klartext |

Eine andere Anwendung kann den Wert innerhalb der Frist auslesen. Bildschirmaufnahmen und Crash-Dumps sind organisatorisch beziehungsweise über Endgeräte-Policies zu behandeln.

### 10.4 Durchsetzung der Firmen-Policies

Die Policies gelten plattformweit für alle Mandanten; ändern kann sie nur `platform_admin`. Werte außerhalb des zulässigen Bereichs weist der Server mit 400 ab. Clients laden sie über `/api/policy/client` und zeigen sie höchstens an. Bedienung und Wertebereiche: [Admin Guide §3.8](admin-guide.md#38-krypto--policy).

| Policy (Default) | Web/PWA | Desktop |
|---|---|---|
| Sperre nach Inaktivität (5 min) | ja | ja, im Go-Backend |
| Sperre beim Minimieren (an) | nicht erkennbar | ja, außer unter nativem Wayland |
| Sperre bei Standby/Arbeitsplatzsperre (an) | nur Standby, erkannt an einem Zeitsprung | ja: Windows-Sitzungsereignisse, Linux über D-Bus |
| Zwischenablage leeren (12 s) | mit Einschränkung, siehe 10.3 | ja |
| Offline-Daten löschen (30 Tage) | ja | ja |
| Drucken verhindern (an) | Druckansicht leer | Druckansicht leer |
| SSH-Agent, Frist nach dem Sperren (0 = aus) | – | nur Windows |

**Grenze:** Durchgesetzt wird im Client. Ein veralteter oder manipulierter Client kann jede dieser Vorgaben umgehen. Die Drucksperre verhindert weder Bildschirmfotos noch das Abschreiben oder den Export durch Berechtigte.

**SSH-Agent (Default: aus):** Der Desktop-Client signiert für PuTTY und kompatible Programme über deren Named Pipe; private Schlüssel gibt er nicht heraus. Schlüssel müssen je Secret freigegeben werden, und jede Signatur wird in einem Dialog bestätigt. Nach einer Sperre durch Inaktivität oder Minimieren bleiben freigegebene Schlüssel bis zum Ablauf der Frist im RAM, obwohl der Vault gesperrt ist; bei Arbeitsplatzsperre, Standby, manuellem Sperren, Abmelden und Beenden werden sie verworfen. Die Pipe ist nur für das eigene Windows-Konto zugänglich. **Grenzen:** Programme desselben Kontos können Anfragen stellen und den Dialog technisch auch selbst bestätigen; der angezeigte Programmname ist kein Vertrauensnachweis. Ein Entzug der Freigabe eines geteilten Secrets wirkt auf bereits freigegebene Schlüssel erst, wenn der Client sie verwirft.

**Mindestversion der Clients (Default: aus):** Clients senden `X-TeamVault-Client: <Art>/<Version>`. Liegt die Version unter der eingestellten, antwortet der Server auf alle `/api/`-Zugriffe mit 426 und `client_outdated`; frei bleiben nur Versionsauskunft, Downloads, Health, Setup und Abmelden. Ohne Angabe gilt ein Client als veraltet, ausgenommen API-Keys, sofern die Policy sie nicht einschließt (Audit: `client.version.missing`). Die wirksame Mindestversion übersteigt nie die Serverversion, damit die eigene Web-UI erreichbar bleibt. Die Angabe ist **nicht authentifiziert**: Die Sperre hält Nutzer von fehlerhaften Clients fern und ersetzt keine serverseitige Prüfung.

**Schlüsselableitung:** TeamVault verwendet Argon2id; Begründung: [OQ-23](planning/open-questions.md#oq-23--firmen-policies-client-härtung).

## 11. Offline-Vault und lokale Speicherung

### 11.1 Zweck und unterstützte Profile

Der Offline-Vault ist ein lokal geschützter, **nur lesbarer Snapshot**, kein zweiter Login-Server und keine Schreibwarteschlange. Einrichtung und Synchronisierung erfordern Online-Zugriff sowie ausdrückliches Geräte-Opt-in.

| Profil | Erforderlich zum Offline-Lesen | Web/PWA | Desktop |
|---|---|---|---|
| STANDARD | Master-Passwort + unabhängiger Software-Key | Implementiert | Implementiert |
| HARDWARE | Master-Passwort + registrierter FIDO2-Key mit PRF | Implementiert | Nicht implementiert |
| COMBINED | Master-Passwort + Software-Key + registrierter FIDO2-Key mit PRF | Implementiert | Nicht implementiert |

Die CLI besitzt in diesem Stand keinen entsprechenden persistenten Offline-Vault. TPM, Windows-Hello-basierte Offline-Keyslots und zusätzliches Offline-TOTP sind nicht implementiert.

### 11.2 Was der Snapshot enthält

Die innere Snapshot-Struktur enthält accountbezogene versiegelte Vault-Schlüssel, KDF-Parameter, Secret-Ciphertexte und die eigenen Envelopes zugänglicher Einträge. **Zusätzlich** wird die vollständige Struktur unter einem zufälligen Snapshot-DEK mit AES-256-GCM verschlüsselt.

Die äußere Hülle enthält lesbare Metadaten wie Tenant-/Benutzeridentität, Origin, Profil, Faktoren, Erstell-/Ablaufzeit, Secret-Anzahl und je nach Format Keyslot-Informationen. Sie enthält keine Klartext-Secret-Payloads. Login-Passwort, Login-TOTP-Seed und Sitzungscookie werden nicht als Teil dieses Vault-Snapshots gespeichert; separat bestehende Browser-/Client-Sitzungen bleiben davon unberührt.

Nach dem Öffnen der äußeren Hülle ist weiterhin das Master-Passwort nötig, um den enthaltenen Benutzer-SK zu öffnen. Die Extra-Faktoren ersetzen diesen Schutz nicht.

### 11.3 STANDARD im Detail

1. Client erzeugt beziehungsweise lädt einen unabhängigen 256-Bit-Software-Key.
2. Für den Snapshot werden ein zufälliger 256-Bit-DEK, ein 32-Byte-HKDF-Salt und getrennte 12-Byte-GCM-Nonces erzeugt.
3. HKDF-SHA-256 leitet aus Software-Key, Salt und account-/origin-/keyslotbezogenem Kontext einen 256-Bit-Key-Encryption-Key (**KEK**) ab.
4. Der KEK verschlüsselt den Snapshot-DEK; der DEK verschlüsselt den Snapshot.
5. Beide GCM-Operationen authentifizieren den vorgesehenen Metadatenkontext.
6. Beim Offline-Öffnen wird zuerst der DEK mit dem Software-Key freigegeben, dann der Snapshot geöffnet und anschließend der Benutzer-SK mit dem Master-Passwort entsperrt.

Der Software-Key wird als `teamvault-offline-key.json` oder Base64-Wert bereitgestellt. **Die Key-Datei ist selbst nicht passwortverschlüsselt.** Wer diese Datei besitzt, besitzt den Faktor. Die Anwendung speichert ihn nicht automatisch in IndexedDB, Desktop-Einstellungen oder zusammen mit der Cache-Datei; ein Benutzer kann ihn durch die Wahl seines Downloadorts dennoch auf demselben Gerät ablegen.

**Ausnahme Desktop unter Windows:** Wählt der Benutzer **Auf diesem Gerät merken** (ab Werk aus), speichert die App den Key per DPAPI an das Windows-Konto gebunden neben der ebenso gebundenen Offline-Kopie. Kopierte Dateien bleiben auf anderen Konten und Geräten unlesbar. Gegenüber jemandem mit Zugriff auf dieses Windows-Konto schützt dann nur noch das Master-Passwort. Unter Linux fehlt eine solche Bindung, dort bietet die App das Merken nicht an.

### 11.4 HARDWARE und COMBINED im Detail

Die Web-Funktion verwendet WebAuthn-PRF mit einem externen `cross-platform`-Authenticator:

- Secure Context, gleicher Origin und DNS-Hostname beziehungsweise `localhost` sind erforderlich; reine IP-Adressen werden im Offline-FIDO2-Pfad abgelehnt.
- Registrierung bietet ES256, RS256 und EdDSA als WebAuthn-Credential-Algorithmen an; dies ist von der symmetrischen Snapshot-Verschlüsselung zu unterscheiden.
- `userVerification: required`, Benutzerpräsenz und Benutzerverifikation werden verlangt. PIN/Biometrie verarbeitet der Authenticator beziehungsweise Browser, nicht TeamVault als gespeichertes Passwort.
- Ein fehlendes oder nicht 32 Byte langes PRF-Ergebnis wird abgewiesen.
- Als synchronisierbar markierte Credentials werden abgelehnt.
- `attestation: none`: Es wird **kein Hersteller-/Hardware-Echtheitsnachweis** eingeholt. Virtuelle Authenticatoren sind deshalb kein Beweis für physische Gerätebindung.

Jeder Keyslot besitzt unter anderem Credential-ID, Label, PRF-Salt, Wrap-Salt und Wrap-Nonce. Ein zufälliger 256-Bit-Root-Key wird pro Slot verschlüsselt:

```text
HARDWARE:
  FIDO2-PRF (32 Byte) -> HKDF-SHA-256 -> Slot-Key -> Root-Key

COMBINED:
  FIDO2-PRF (32 Byte) || Software-Key (32 Byte)
      -> HKDF-SHA-256 -> Slot-Key -> Root-Key

Beide:
  Root-Key -> Snapshot-DEK -> verschlüsselter Snapshot
  Master-Passwort -> Benutzer-SK -> DK-Envelopes -> Secret-Inhalte
```

COMBINED verlangt also kryptografisch beide Extra-Faktoren; es sind nicht zwei alternative Hüllen, von denen eine genügt. Mehrere registrierte FIDO2-Keys sind dagegen **Alternativen innerhalb des Hardware-Faktors**, kein Mehr-Key-Quorum. Maximal 32 Slots sind vorgesehen.

Die Offline-Credentials und ihre PRF-Verwendung sind lokal; dafür ist keine laufende Server-WebAuthn-Challenge notwendig. Der Code vertraut der Browser-/Authenticator-Schnittstelle und der erfolgreichen AEAD-Entschlüsselung, nicht einem separaten serverseitigen Hardwarezertifikat.

Beim Entfernen eines Keys werden Root-Key und Keyset-ID erneuert. Alle verbleibenden Keys müssen bestätigt und ihre neuen Slots erzeugt werden, bevor der aktualisierte Snapshot gespeichert wird. Der letzte verbleibende Hardware-Key kann nicht über die Slot-Entfernung gelöscht werden. Das Entfernen eines Cache-Slots ist kein garantierter Löschbefehl für das Credential auf dem physischen Key.

### 11.5 Integrität, Scope und konkurrierende Änderungen

Die Formate prüfen und authentifizieren ihren Kontext, unter anderem Identität, Origin, Profil, erforderliche Faktoren, Policy-Version, Schlüsselableitung und Nonces. Neue Kopien binden zusätzlich die effektive Server-Schlüsselanforderung; aktuelle Hardware-Snapshots authentifizieren die vollständige Slot-Liste.

Web-Speicherupdates verwenden eine IndexedDB-Transaktion mit Revisionsvergleich. Eine veraltete konkurrierende Änderung soll keine neuere Keyrotation oder Snapshotänderung überschreiben. Diese Revisionsprüfung verhindert **keinen vollständigen Dateisystem-/Browserprofil-Rollback durch einen Angreifer**.

Alte master-only-Caches gelten nicht als ausreichend geschützte Offline-Kopien. Bereits zusätzlich geschützte ältere Formate können kompatibel lesbar bleiben und beim nächsten Sync aktualisiert werden. Daher haben nicht alle jemals erzeugten Caches automatisch dieselben neuen Policy-Metadaten.

### 11.6 Speicherorte und Lebensdauer

- **Web/PWA:** IndexedDB-Datenbank `teamvault-offline`, Object Store `snapshots`, getrennt nach Tenant-/User-ID. `localStorage` hält unter anderem das Geräte-Opt-in `tv-offline-optin`, keine automatisch persistierten Entschlüsselungsschlüssel.
- **Desktop:** Datei `offline-<tenant>-<username>.json` im Konfigurationsverzeichnis `teamvault-desktop`; Unix-Erstellung mit `0600`. Unter Linux üblicherweise `$XDG_CONFIG_HOME/teamvault-desktop` beziehungsweise `~/.config/teamvault-desktop`, unter Windows im benutzerbezogenen Config-Verzeichnis (`%APPDATA%`).
- **Lebensdauer:** plattformweite Policy `offline_retention_days` (Default 30, 1–365 Tage) ab der letzten Synchronisierung. Abgelaufene Kopien löschen Web und Desktop beim Start und stündlich. Das Ablaufdatum ist authentifiziert; eine verkürzte Policy gilt auch für vorhandene Kopien, eine verlängerte nicht. Unter Windows ist die Desktop-Datei zusätzlich per DPAPI an das Benutzerkonto gebunden.
- **Aktualisierung:** expliziter Online-Sync, keine Annahme eines dauerhaft aktuellen Hintergrundspiegels.
- **Logout/Sperren:** entfernt nicht automatisch die gespeicherte verschlüsselte Offline-Kopie. Ein expliziter Löschvorgang ist separat vorhanden.

Löschen ist kein nachgewiesenes physisches Secure-Erase auf SSD, Browserprofil-Backup oder Dateisystem-Snapshot.

### 11.7 Plattform-/Tenant-Policy

Die wirksame Anforderung kombiniert die von Plattform und Tenant verlangten Faktoren; keine Ebene kann einen von der anderen verlangten Faktor entfernen.

| Effektive Anforderung | Zulässige Profile |
|---|---|
| ANY | STANDARD, HARDWARE, COMBINED |
| SOFTWARE | STANDARD, COMBINED |
| HARDWARE | HARDWARE, COMBINED |
| COMBINED | COMBINED |

Beispiel: Plattform SOFTWARE plus Tenant HARDWARE ergibt COMBINED. Das Master-Passwort bleibt in allen Profilen erforderlich. Ohne abweichende Vorgaben ist Offline-Cache erlaubt und die Schlüsselanforderung ANY.

Aktuelle Clients laden die Policy vor dem Erstellen und nochmals unmittelbar vor dem Speichern. Fehlende/unbekannte Vorgaben oder ein zwischenzeitlicher relevanter Policywechsel brechen den Sync ab, statt still einen schwächeren Cache zu speichern. Desktop kann bei HARDWARE/COMBINED keinen neuen Offline-Cache anlegen.

### 11.8 Was Offline-Schutz nicht leisten kann

1. **Kein garantierter Fernwiderruf:** Disable, Rechteentzug oder eine neue Policy können vorhandene fremde Cachekopien nicht zuverlässig löschen.
2. **Keine manipulationssichere Uhr:** Die Löschfrist wird durch Client und lokale Zeit geprüft. Manipulierte Clients oder vollständige Rollbacks sind dadurch nicht zuverlässig gesperrt.
3. **Keine Server-Signatur als Offline-Lease:** Die gebundenen Policy-Metadaten sind Client-AEAD-Kontext, keine universell erzwingbare signierte Gerätefreigabe.
4. **Keine Unabhängigkeit bei gemeinsamer Aufbewahrung:** Software-Key-Datei und Cache auf demselben kompromittierten Datenträger können gemeinsam gestohlen werden. Das Master-Passwort bleibt dann die verbleibende Inhaltsbarriere.
5. **Keine laufende Login-2FA:** Offline entfallen LDAP-, Passwort-Login- und Server-TOTP-Prüfung. Es gelten die lokalen kryptografischen Faktoren.
6. **Kein Schutz vor aktiv kompromittiertem Client:** Ein geladenes PRF-Ergebnis, ein Software-Key oder Klartext kann während der Nutzung abgegriffen werden.

## 12. Besonderheiten der Clients

### 12.1 Web/PWA

Benötigt vertrauenswürdig ausgelieferte Assets und für PWA/FIDO2 einen sicheren Browser-Kontext. Der Service Worker hält den Programmcode offline bereit, nicht eine authentifizierte Serververbindung. Browserprofil-Backups können verschlüsselte Snapshots, lesbare Metadaten und gespeicherte Sitzungen enthalten.

Die Web-UI ist auf Desktop und Mobilgeräten als App installierbar. Das ändert das Sicherheitsmodell nicht: Es laufen derselbe Code, dieselben Browser-Schutzmechanismen und derselbe Speicher.

- Der Browser kann die Offline-Kopie bei Platzmangel löschen. Beim Sync fordert die App dauerhaften Speicher an; der zugesagte Status steht unter **Offline-Vault**.
- Unter iOS/iPadOS hat die installierte App einen von Safari getrennten Speicher.
- Minimieren und Gerätesperre sind nicht zuverlässig erkennbar. Auf Mobilgeräten ist die Bildschirmsperre des Betriebssystems deshalb eine **Betriebsanforderung**.

Sind weder Server noch gültige Offline-Kopie verfügbar, zeigt die App eine eigene Fehlerseite statt einer leeren Ansicht.

**Abgleich mit Datenlecks:** Im Passwort-Check bildet der Browser den SHA-1-Wert jedes Passworts und fragt den TeamVault-Server nur nach den ersten 5 von 40 Zeichen; verglichen wird im Browser. Der Server nutzt eine eigene Liste oder, nur wenn die Policy es erlaubt, den Dienst Have I Been Pwned. **Grenze:** Der Server sieht diese Teil-Hashes je Benutzer und könnte damit geratene Passwörter ausschließen. Der Abgleich läuft deshalb nie automatisch, sondern nur auf Knopfdruck.

### 12.2 Desktop

Der Wails-Client führt Netzwerkzugriffe und Vault-Kryptografie im Go-Backend aus. Entschlüsselte Secret-Felder werden für die Anzeige an die lokale WebView übertragen; die UI ist deshalb ebenfalls Teil der vertraulichen Laufzeit.

- Kein automatisches Speichern von Master-/Login-Passwort oder Benutzer-SK in den normalen Einstellungen.
- STANDARD-Offline-Cache mit Software-Key; keine native FIDO2-/TPM-/Windows-Hello-Offline-Implementierung.
- „Login merken“ speichert eine Session-ID, die bis zu 90 Tage gilt. Unter Windows liegt sie in `remembered-login.json`, per DPAPI an das Benutzerkonto gebunden. Unter Linux liegt sie nur im Schlüsselbund des Desktops (Secret Service über `secret-tool`); ohne Schlüsselbund wird nichts gemerkt. Eine Datei älterer Versionen löscht die App. Programme desselben Kontos können einen entsperrten Schlüsselbund lesen.
- `settings.json` enthält Server-/Tenant-/Benutzer- und UI-Einstellungen, keine Vault-Schlüssel.
- `policy.json` enthält je Server den zuletzt abgerufenen Policy-Stand, der auch offline gilt. Die Datei ist nicht signiert: Wer sie im Benutzerprofil bearbeiten kann, kann diese Vorgaben bis zum nächsten Serverkontakt verändern.
- Gesperrt wird manuell, über das Tray-Icon sowie nach Policy bei Inaktivität, Minimieren, Standby und Sperren des Arbeitsplatzes (Grenzen siehe Abschnitt 10.4).
- Unter Windows ist optional `SetWindowDisplayAffinity` für Capture-Ausschluss beziehungsweise einen Fallback vorhanden. Unter Linux wird damit kein entsprechender Schutz hergestellt. Dies ist kein Schutz vor Kameras, privilegierter Malware oder sämtlichen Capture-Verfahren.
- Fenster schließen kann in den Tray minimieren und beendet den Prozess daher nicht zwangsläufig.

### 12.3 CLI

Die CLI verwendet dieselben Vault-Kryptoprimitive im Go-Client. Authentifizierung erfolgt über Login-Cookie oder API-Key. Die gewählte State-Datei speichert Cookies als **unverschlüsseltes JSON**, mit Dateimodus `0600` auf Unix. Bei API-Key-Nutzung wird dieser nicht über die Cookie-Datei gespeichert; der Betreiber muss dessen Bereitstellung trotzdem vor Shell-History, Umgebungslecks und Logs schützen.

Passwortabfragen verwenden einen verdeckten Terminal-Eingabepfad. Ausgaben geöffneter Secrets und rekonstruierter Escrow-Geheimnisse sind dennoch Klartext und dürfen nicht in Build-Logs, Terminalaufzeichnungen oder ungeschützte Dateien umgeleitet werden. Ein Offline-Snapshot-Sync der CLI ist nicht implementiert.

## 13. Exporte, Backups und Wiederherstellung

### 13.1 Export- und Sicherungsarten

| Art | Schutz und Inhalt | Wesentliche Grenze |
|---|---|---|
| Klartext-Export als JSON, CSV oder XML | Client entschlüsselt Inhalte und schreibt sie lesbar in eine Datei | Enthält Passwörter/TOTP-Seeds; keine Verschlüsselung |
| KeePass-Datenbank `.kdbx` | [KDBX 4.1](https://keepass.info/help/kb/kdbx.html) mit eigenem Passwort, Argon2id (64 MiB, 3 Iterationen, 1 Thread), AES-256-CBC und HMAC-SHA-256 | Passwortbasierter Import über kdbxweb, ohne Schlüsseldatei. |
| Bitwarden JSON mit Passwort | [Bitwarden-Exportformat](https://bitwarden.com/help/encrypted-export/) mit Argon2id und AES-256-CBC mit HMAC-SHA-256 | Für den Import in Bitwarden |
| OpenPGP `.gpg` | OpenPGP.js verschlüsselt TeamVault JSON mit einem Passwort oder dem öffentlichen Schlüssel des Mandanten | Bei Schlüsselwechsel muss der bisherige private Schlüssel für ältere Dateien verfügbar bleiben |
| ZIP `.zip` | zip.js mit WinZip AES-256, wahlweise JSON oder CSV | Der Dateiname im Archiv ist sichtbar. Entpackte Inhalte liegen im Klartext vor. |
| Benutzer-Backup `.tvbak` | Exportinhalt lokal unter eigenem Backup-Passwort verschlüsselt | Nach Entschlüsselung Klartext-Export; unabhängig vom normalen Vault-/Offline-Schlüsselschutz |
| Instanz-Backup `.tvsnap` | Vault-Ciphertexte, Kontodatensätze, Metadaten, Gruppen, Freigaben, Login-Passkey-Daten und Konfiguration, verschlüsselt mit AES-256-GCM (Schlüssel per HKDF-SHA256 aus dem Unlock-Key) | Wer Backup und Unlock-Key hat, liest Metadaten, Hashes und Betriebsgeheimnisse; Secret-Inhalte bleiben Ende-zu-Ende verschlüsselt |
| Vollständiges Host-/Volume-Backup | Alle tatsächlich kopierten Daten-/Config-/Sitzungsdateien | Kann zusätzlich gültige Sitzungstoken und Betriebsgeheimnisse enthalten |

Vor jedem Download prüft `POST /api/vault/export` die aktuelle Mandantenvorgabe und schreibt den Audit-Eintrag. Der Browser überträgt Format und Anzahl, bei Verwendung des Firmenschlüssels zusätzlich dessen SHA-256-Prüfsumme zum Abgleich. Bei einem Fehler unterbleibt der Download. Das Verfahren schützt den regulären Ablauf in der Web-App. Der Server kann weder das lokale Speichern schon entschlüsselter Daten verhindern noch überprüfen, welche Datei ein veränderter Client tatsächlich schreibt.

### 13.2 `.tvbak`

Der Client sammelt entschlüsselbare Secrets und verschlüsselt den resultierenden Export mit Argon2id und AES-256-GCM. Backup-Passwort: mindestens zwölf Zeichen; Salt, Nonce und KDF-Parameter werden im Format gespeichert. Der aktuelle Export verwendet die verfügbaren Vault-Parameter beziehungsweise Defaults.

Das Backup-Passwort sollte stark, unabhängig vom Master-Passwort und separat verwahrt sein. `.tvbak` besitzt keinen FIDO2-/Software-Key-Zwang aus dem Offline-Profil. Der Zugriff auf eine solche Datei hängt von ihrem **Backup-Passwort**, nicht nachträglich von aktuellen Tenant-Offlinerichtlinien ab.

Beim Import werden die Inhalte im Client geöffnet und als neue Secrets verschlüsselt angelegt; dies ist keine Wiederherstellung derselben serverseitigen IDs, Benutzerkonten und Freigabehistorie.

### 13.3 Admin-Snapshot und Disaster Recovery

`GET /api/admin/backup` steht dem Plattform-Admin zur Verfügung und exportiert einen backendneutralen Snapshot über den Vault-Store. Er enthält auch Login-Passwort-Hashes und geschützte Authentifizierungsdaten, nicht nur Secret-Ciphertexte.

Das Backup ist mit einem eigenen, aus dem Unlock-Key abgeleiteten Schlüssel authentifiziert verschlüsselt. Ein verändertes oder mit einem anderen Schlüssel erzeugtes Backup wird abgelehnt, ebenso der Upload unverschlüsselter Snapshots aus Versionen bis 1.6.11. Diese nimmt der Server nur aus dem eigenen Backup-Ordner und vermerkt im Audit-Log `verified: false`. Der Nachweis ist ein gemeinsamer Schlüssel, keine Signatur mit öffentlichem Schlüssel. Restore verlangt die Bestätigung `RESTORE` und ersetzt den Vault-Store; dies ist eine destruktive administrative Operation. Löschen und Einspielen bilden eine Transaktion (SQLite) beziehungsweise einen einzigen Dateitausch (JSON), ein Fehler lässt den bisherigen Stand unverändert. Vorher sichert der Server den aktuellen Stand als Backup; ohne diese Sicherung findet kein Restore statt.

**Nicht Bestandteil des Backups:** Server-Unlock-Keyfile, `sessions.json`, TOTP-Counter-Datei und das Audit-Log. Die Konfiguration ist enthalten, wird aber nur beim Neuaufbau einer verlorenen Instanz (`teamvault -restore`) verwendet, nicht beim Restore in eine laufende.

Ein vollständiger Wiederanlauf benötigt je nach Verfahren:

1. ein Instanz-Backup `.tvsnap` oder einen konsistenten Vault-Store samt `config/config.sealed`;
2. das passende, separat gesicherte Server-Unlock-Keyfile;
3. passende Recovery-Kits/Escrow-Shares für die betroffenen Key-Versionen;
4. notwendige Proxy-/TLS-/PKI-Konfiguration und ein geprüftes Software-Release;
5. eine bewusste Entscheidung, wie Sitzungen und TOTP-Replay-Zustand nach Restore behandelt werden.

Für SQLite sind WAL-/Konsistenzanforderungen zu beachten. Ein laufendes Kopieren nur der Haupt-DB-Datei ist kein zugesicherter konsistenter Snapshot. Restore regelmäßig isoliert proben, Konten und Entschlüsselung mit synthetischen Testdaten prüfen und wiederhergestellte Sitzungen nicht ungeprüft weiterverwenden.

**Automatische Backups auf dem Server** (Policy; bei Neuinstallationen täglich vorausgewählt, in bestehenden Installationen aus, bis ein Admin sie einschaltet) haben dasselbe Format und denselben Schutz wie der heruntergeladene Snapshot. Sie enthalten weder Unlock-Key noch Audit-Log. Endgültig gelöschte Secrets bleiben in älteren Backups verschlüsselt erhalten, bis diese gelöscht sind. Ein Backup auf demselben Datenträger schützt nicht vor dessen Ausfall. Ein Restore lässt das Audit-Log der Instanz stehen, trägt sich dort ein und beendet alle Sitzungen.

## 14. Audit, Protokollierung und Nachvollziehbarkeit

Der Server protokolliert An- und Fehlanmeldungen, Benutzer-, Rollen- und Gruppenänderungen, weitere ausgewählte administrative Vorgänge sowie Secret-Mutationen, beispielsweise Sharing und Rotation, mit Akteur, Tenant, Aktion, Ressourcentyp/-ID und Zeitstempel. Zugriff auf Auditdaten ist rollenbeschränkt.

Beim Wechsel des Master-Passworts, beim Abschluss der Wiederherstellung und bei ausgewählten Vault-Mutationen werden Auditereignis und Datenänderung gemeinsam in einer Transaktion beziehungsweise entsprechender Store-Operation verarbeitet. Andere Pfade schreiben Audit nachgelagert oder behandeln Auditfehler anders. Eine pauschale Garantie „jede Änderung und jedes Lesen ist vollständig und atomar auditiert“ wäre falsch.

Insbesondere:

- Offline-Lesezugriffe werden nicht nachträglich vollständig als Server-Auditereignisse erfasst.
- Das Ausliefern eines Secrets wird als `secret.read` erfasst, je Benutzer und Secret einmal am Tag. Anzeigen und Kopieren im Client erfährt der Server nicht. Lässt sich das Ereignis nicht schreiben, wird trotzdem ausgeliefert.
- Die Einträge sind über HMAC-SHA256 verkettet (Schlüssel per HKDF aus dem Unlock-Key), eine ebenso geschützte Angabe zum letzten Eintrag deckt fehlende Einträge am Ende auf. Dass die Kette begonnen hat, steht in der versiegelten Konfiguration; ein gelöschtes Protokoll oder entfernte Prüfsummen fallen deshalb auf. Nicht erkennbar ist der Austausch der ganzen Datenbank gegen eine ältere Kopie; dafür gibt es die Ausgabe an ein externes Log (`TEAMVAULT_AUDIT_STDOUT`). Eine WORM-Garantie besteht nicht.
- Ein privilegierter Betreiber mit Zugriff auf Store/Backups liegt außerhalb einer unveränderlichen Audit-Vertrauensgrenze.

**Betriebsanforderung:** Logs/Audit getrennt schützen, externe Sammlung und Aufbewahrung nach Bedarf ergänzen. Reverse-Proxy-/APM-Logging darf keine Request-Bodies, Authorization-Header, Cookies, Passwörter, Kit-Inhalte oder entschlüsselten Secret-Felder aufzeichnen. Das bei Ersteinrichtung ausgegebene Setup-Token ist eine ausdrücklich zu berücksichtigende Ausnahme sensibler Startlogs.

## 15. Builds, Updates und Lieferkette

### 15.1 Vorhandene Maßnahmen

- Krypto-Bibliotheken werden mit dem Client ausgeliefert. Die CI prüft die Übereinstimmung der geteilten `cryptocore.js`-Kopien für Web/JS per SHA-256.
- Security-Workflows führen unter anderem Auth-/Krypto-/Autorisierungsregressionen, Offline-Tests, Desktop-Modultests, `govulncheck`, Secret-Pattern-Scans und weitere konfigurierte Scanner aus.
- Der Release-Workflow erzeugt SHA-256-Prüfsummen, detached Cosign-Signaturen mit Zertifikatdateien, SPDX-SBOM und GitHub-Build-Provenance für die Prüfsummendatei.
- Die Docker-Installer prüfen bei Release-Downloads standardmäßig das signierte Manifest und den Image-Digest gegen den Workflow des gewählten Tags. Die Betriebsfreigabe umfasst auch Installer, Transport und [Zielprüfung](operations-acceptance.md).
- Das reguläre Docker-Runtime-Image basiert auf Distroless und läuft als Nonroot. Das Unlock-Keyfile wird separat gemountet, nicht ins Image eingebaut.

### 15.2 Keine automatische Vollgarantie

Ein grüner CI-Lauf ersetzt keine unabhängige Prüfung. Virtuelle WebAuthn-Tests belegen Funktionen der simulierten Schnittstelle, nicht die Qualität realer Hardware.

SHA-256-Prüfsummen müssen aus einer vertrauenswürdigen Quelle stammen. Cosign-Prüfungen müssen zusätzlich zulässige Workflow-Identität und OIDC-Issuer prüfen; nur das Vorhandensein einer `.pem`-/`.sig`-Datei reicht nicht. Anleitung: [Release verification](release-verification.md).

Nicht jeder lokale, selbst gebaute oder vom Server angebotene Download ist damit automatisch signiert oder geprüft. Der Desktop-Updatecheck vergleicht Versionsinformationen und ermittelt einen Download-Link; er stellt keine automatische kryptografische Freigabe des heruntergeladenen Programms dar. Eine allgemeine Windows-Authenticode-Signierung oder Signierung jedes Container-Images wird hier nicht zugesichert.

Nonroot und ein kleines Runtime-Image ersetzen keine Container-Sicherheitskonfiguration. Ein read-only-Dateisystem, Capability-Drop, `no-new-privileges`, Netzwerkgrenzen und zusätzliche Host-Härtung müssen entsprechend der gewählten Bereitstellung eingerichtet werden; sie sind nicht sämtlich bereits durch die Standard-Compose-Datei erzwungen.

## 16. Betriebsanforderungen und Freigabe-Checkliste

Diese Checkliste ist eine **Betriebsempfehlung**, kein bereits erteilter Freigabenachweis.

### Identität und Rechte

- [ ] Login- und Master-Passwort getrennt, ausreichend stark und ohne bekannte Wiederverwendung.
- [ ] Adminrollen minimal vergeben; Plattformverwaltung von alltäglichem Vault-Zugriff organisatorisch trennen.
- [ ] TOTP-Pflicht und Ausnahmen bewusst festlegen (bei Neuinstallationen ab Werk an); Passkey-Pflicht für Administratoren prüfen; gemerkte 90-Tage-Sitzungen beurteilen.
- [ ] API-Schlüssel inventarisieren, Scopes minimieren und Widerrufs-/Rotationsprozess festlegen.
- [ ] Schlüsselverzeichnis anlegen, alle Schlüssel persönlich vergleichen und signieren, Fingerprint des Verzeichnisses an alle weitergeben; Grenzen aus 6.3 berücksichtigen.
- [ ] Alle Clients aktualisieren und die Mindestversion anheben: Ältere Clients können Einträge in Format 2 nicht öffnen.

### Transport, Zertifikate und Host

- [ ] Öffentlicher Zugriff nur über vertrauenswürdiges HTTPS; Zertifikatskette, Hostname und Erneuerung geprüft.
- [ ] Backend-Port nicht direkt aus unkontrollierten Netzen erreichbar; Forwarded-Header nur vom festgelegten Proxy.
- [ ] Proxy→Backend-Strecke angemessen geschützt; kein unbeabsichtigter Klartext über fremde Netzsegmente.
- [ ] LDAPS und Zertifikatsprüfung aktiv; `InsecureSkipVerify` aus.
- [ ] SMTP-Verschlüsselung und Relay-Zwang unabhängig von der Testmail nachgewiesen.
- [ ] Server-Unlock-Key separat und hochentropisch; Host-, Container-, Volume- und Backupzugriffe begrenzt.
- [ ] Zeitabgleich, OS-Patches, EDR, Datenträgerverschlüsselung und Schutz vor unkontrollierten Crash-Dumps vorhanden.

### Endgeräte und Offline

- [ ] Offline-Zulässigkeit und Mindestfaktoren pro Plattform/Tenant freigegeben; Default „erlaubt/ANY“ bewusst beurteilt.
- [ ] Kein Offline-Opt-in auf gemeinsam genutzten/unverwalteten Endgeräten.
- [ ] Software-Key-Datei unabhängig vom Cache geschützt; Downloadverzeichnis und Cloud-Synchronisation berücksichtigt.
- [ ] Für Hardwareprofile reale Browser-/Key-Kombination einschließlich PRF, PIN/Verifikation und Backup-Key geprüft.
- [ ] Fehlende Hardware-Attestation und fehlende native Desktop-FIDO2-/TPM-Unterstützung akzeptiert oder vor Rollout adressiert.
- [ ] Offline-Widerruf, lokale Uhr/Löschfrist und Clipboard-Historie (Linux, Browser) bewertet.
- [ ] Firmen-Policies unter **Krypto & Policy** gesetzt und geprüft; bei Bestandsinstallationen den Inaktivitätswert ausdrücklich auf 5 Minuten gestellt.
- [ ] Konten mit besonders kritischen Secrets festgelegt; für sie Desktop-App aus geprüfter Quelle vorgeschrieben (1.1).
- [ ] Grenzen der Web/PWA bei Minimieren, Gerätesperre und Zwischenablage akzeptiert oder Desktop-Client vorgeschrieben; Bildschirmsperre auf Mobilgeräten erzwungen.

### Sicherung und Lieferkette

- [ ] Release-Herkunft/Signaturen geprüft, Artefakte inventarisiert und Updates geplant.
- [ ] Wiederherstellung von Vault **und** Config samt separat verwahrtem Unlock-Key geprobt.
- [ ] Recovery-Kits/Escrow-Shares getrennt, vollständig und auf alte Backup-Key-Versionen abgestimmt.
- [ ] Kein ungeschützter Klartext-Export als reguläres Backup.
- [ ] Audit-/Log-Aufbewahrung, externe Integritätssicherung und Behandlung von Sitzungsdateien beim Restore festgelegt.

## 17. Vorgehen bei Verlust oder Kompromittierung

| Ereignis | Erforderliche Bewertung und Maßnahmen |
|---|---|
| Endgerät/Offline-Cache verloren | Sitzungen/API-Tokens widerrufen; mögliche gleichzeitige Software-Key-Exposition prüfen; betroffene Secrets und Zielsystem-Passwörter risikobasiert rotieren. Kein garantierter Remote-Wipe |
| FIDO2-Key verloren | Mit verbleibendem Key den Slot entfernen und die Root-Rotation abschließen; alte Cachekopien als weiter potenziell zugänglich betrachten |
| Software-Key offengelegt | Neue Offline-Kopie mit neuem Software-Key erstellen; alte Cachekopien bleiben mit altem Key und Master-Passwort entschlüsselbar |
| Master-Passwort offengelegt | Nur das Master-Passwort zu ändern reicht bei entwendetem SK nicht aus. **Schlüssel erneuern** (7.3), mitgeteilte Secrets durch ihre Verwalter neu verschlüsseln lassen und betroffene Zugänge in den Zielsystemen ändern |
| Recovery-Kit/Escrow-Shares offengelegt | Als mögliche SK-Kompromittierung behandeln und **Schlüssel erneuern** (7.3). Alte Backups und Escrow-Hüllen berücksichtigen |
| Server-Unlock-Key/Host kompromittiert | LDAP-/SMTP-Zugangsdaten, Login-TOTP-Seeds, Sitzungen und API-Schlüssel als potenziell betroffen behandeln; Config-Re-Key/Neuaufbau kontrolliert planen |
| Datenbankkopie entwendet | Metadaten/Hashes und mögliche Offline-Angriffe auf versiegelte Benutzerschlüssel bewerten; bei TOTP-Legacy-Daten zusätzliche Offenlegung berücksichtigen |
| Web-Auslieferung/Release manipuliert | Alle während des betroffenen Zeitraums entsperrten Vaults und eingegebenen Faktoren als potenziell kompromittiert bewerten; vertrauenswürdigen Client wiederherstellen und Incident-Prozess auslösen |

Ein neuer Ciphertext macht bereits entwendeten Klartext nicht wieder geheim. Incident-Reaktion muss bei Bedarf die **eigentlichen Zugangsdaten der Zielsysteme** ändern, nicht ausschließlich die TeamVault-Verschlüsselung.

## 18. Abgleich mit BSI-Vorgaben

### 18.1 Einordnung

Dies ist ein **eigener Abgleich** anhand der BSI-Texte und des Quellcodes. Er ist keine Zertifizierung, keine Konformitätserklärung und keine Prüfung durch das BSI. Eine eigene verbindliche BSI-Norm für selbst entwickelte Passwortmanager wurde nicht gefunden; herangezogen wurden:

| Kürzel | Quelle | Verbindlichkeit |
|---|---|---|
| **PM** | [BSI-Untersuchung „Fokus Passwortmanager“](https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Publikationen/DVS-Berichte/passwortmanager.pdf?__blob=publicationFile&v=8), Dezember 2025 | Empfehlungen, für Verbraucherprodukte geschrieben |
| **ORP.4** | [IT-Grundschutz-Kompendium 2023](https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Grundschutz/IT-GS-Kompendium/IT_Grundschutz_Kompendium_Edition2023.pdf?__blob=publicationFile), Identitäts- und Berechtigungsmanagement | Pflichten der Organisation, wenn sie IT-Grundschutz anwendet |
| **BER** | [Grundschutz++-Katalog](https://github.com/BSI-Bund/Stand-der-Technik-Bibliothek), Stand 18.12.2026 | wie ORP.4, neue Fassung |
| **TR** | [TR-02102-1](https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Publikationen/TechnischeRichtlinien/TR02102/BSI-TR-02102.pdf?__blob=publicationFile), Version 2026-01 | Empfohlene Kryptoverfahren |

**Status:** *Umgesetzt* = Funktion vorhanden. *Einschaltbar* = vorhanden, aber ab Werk aus oder vom Betreiber einzurichten. *Teilweise* = mit genannter Lücke. *Offen* = nicht umgesetzt. Mit **(neu)** markierte Punkte fehlen in Versionen bis einschließlich v1.6.1.

### 18.2 Kryptografie und Schutz der Inhalte

| Vorgabe | Bezug | Status | Umsetzung und Grenze |
|---|---|---|---|
| Kein Zugriff von Hersteller oder Betreiber auf Inhalte | PM 4.1 | Umgesetzt | Verschlüsselung im Client, [Abschnitt 2](#2-daten--und-schlüsselhierarchie). Grenze: Ein manipulierter Server könnte veränderten Web-Code ausliefern |
| Keine Weitergabe an Onlinedienste Dritter | ORP.4.A8 | Umgesetzt | Selbst gehostet. Nur wenn der Admin den Online-Abgleich mit Datenlecks einschaltet, gehen die ersten 5 von 40 Zeichen eines Hash-Werts nach außen |
| Schlüsselableitung aus Passwörtern mit Argon2id | TR B.1.2 | Umgesetzt | [Abschnitt 3](#3-kryptografische-verfahren-und-parameter) |
| Inhalte mit AES-256-GCM | TR 3.1 | Umgesetzt | [Abschnitt 3](#3-kryptografische-verfahren-und-parameter) |
| Asymmetrische Verschlüsselung beim Teilen | PM 6.1 | Umgesetzt | [Abschnitt 6.2](#62-teilen-und-entziehen) |
| Empfohlene Verfahren auch beim Schlüsselschutz | TR | **Offen** | X25519 und XSalsa20-Poly1305 stehen nicht in den Empfehlungen. Laut BSI heißt das nicht, dass sie unsicher sind |
| Schutz vor Quantencomputern | TR | **Offen** | Rein klassische Schlüsseleinigung empfiehlt das BSI nur noch bis Ende 2031, bei sehr hohem Schutzbedarf bis Ende 2030 |
| Schlüssel nach einer Kompromittierung ersetzen | PM 6.1 | Umgesetzt (neu) | „Schlüssel erneuern“, [Abschnitt 7.3](#73-welche-änderung-welchen-schlüssel-ersetzt). Grenze: Frühere Versionen, Papierkorb und Secrets anderer behalten ihre Datenschlüssel |
| Neue und geänderte Empfängerschlüssel bestätigen | eigene Empfehlung, stützt PM 4.1 | Umgesetzt (neu) | [Abschnitt 6.3](#63-vertrauen-in-öffentliche-empfängerschlüssel). Grenze: Bestätigungen gelten je Gerät |
| Metadaten verschlüsseln | PM 6.1 | Teilweise | Titel, Benutzername und URL sind verschlüsselt. Benutzer, Gruppen und Freigaben braucht der Server im Klartext für die Rechteprüfung |

### 18.3 Anmeldung und Passwörter

| Vorgabe | Bezug | Status | Umsetzung und Grenze |
|---|---|---|---|
| 2FA ab Werk aktiv | PM 4.6, ORP.4.A10, BER.5.9 | Umgesetzt (neu) | In der Einrichtung vorausgewählt, abwählbar. Bestehende Installationen werden nicht umgestellt; Plattform-Admins sehen einen Hinweis |
| Phishing-sichere Anmeldung verlangen | BER.5.8 | Einschaltbar (neu) | Passkey-Pflicht für Admins oder alle, [Abschnitt 4.5](#45-login-passkeys). Desktop und CLI können keine Passkeys |
| Leicht zu erratende Passwörter ablehnen | ORP.4.A8, BER.6.3 | Umgesetzt (neu) | Login-Passwort auf dem Server, Master-Passwort nur im Client prüfbar, [Abschnitt 4](#4-passwörter-anmeldung-und-mehrfaktor-authentifizierung) |
| Stärke beim Eintippen anzeigen | PM 4.6, 6.1 | Umgesetzt (neu) | Web und Desktop |
| Vergebene Passwörter bei der ersten Anmeldung wechseln | ORP.4.A8, A11 | Umgesetzt (neu) | Einmalpasswort, vom Server erzwungen |
| Anmeldeversuche zunehmend verzögern, Benutzer informieren | ORP.4.A13 | Umgesetzt (neu) | [Abschnitt 5.3](#53-begrenzung-von-online-anmeldeversuchen) |
| Abgleich mit bekannten Datenlecks | ORP.4.A23, BER.6.6, PM 7.1 Nr. 43 | Einschaltbar (neu) | [Abschnitt 12.1](#121-webpwa). Der Betreiber muss eine Liste bereitstellen oder den Online-Dienst erlauben |
| Passwortwechsel nur aus Anlass | ORP.4.A23, BER.6.5 | Umgesetzt | Kein erzwungener zeitlicher Wechsel |

### 18.4 Betrieb des Clients und Datensicherung

| Vorgabe | Bezug | Status | Umsetzung und Grenze |
|---|---|---|---|
| Automatische Sperre | PM 4.6 | Umgesetzt | Ab Werk nach 5 Minuten, Grenzen je Client in [Abschnitt 10.4](#104-durchsetzung-der-firmen-policies) |
| Zwischenablage leeren | PM 7.1 Nr. 37 | Umgesetzt | Ab Werk nach 12 Sekunden, im Browser mit Einschränkung |
| Wiederherstellung ohne Herstellerzugriff | PM 4.7 | Umgesetzt | Recovery-Kit oder geteilter Notfallschlüssel, [Abschnitt 7](#7-recovery-und-schlüsselwechsel) |
| Über Backups informieren | PM 4.7 | Umgesetzt (neu) | Bei Neuinstallationen täglich vorausgewählt, sonst Hinweis für Plattform-Admins |
| Schreibkonflikte melden | PM 6.1 | Umgesetzt | Eine veraltete Bearbeitung überschreibt nichts; Änderungen ohne `base_revision` lehnt der Server ab (428) |
| Zertifikat-Pinning | PM 6.1 | Bewusst nicht | Passt schlecht zu selbst gehosteten Servern mit wechselnden Zertifikaten |

### 18.5 Entwicklung und Nachweise

| Vorgabe | Bezug | Status | Umsetzung und Grenze |
|---|---|---|---|
| Konzept und Kryptografie dokumentiert | PM 4.2 | Umgesetzt | Dieses Dokument, Quellcode einsehbar |
| Unabhängige Prüfung veröffentlichen | PM 6, 6.1 | **Offen** | Kein externer Pentest. [Unterlage für die Beauftragung](planning/pentest-brief.md) liegt vor |
| Entwicklungsprozess beschreiben; Meldeweg für Schwachstellen (eigene Empfehlung) | PM 6.1 | **Offen** | Keine Zusammenfassung des Prozesses, kein veröffentlichter Meldeweg |
| Programme signieren | PM 6.1 | Teilweise | Cosign-Signaturen für Releases, keine allgemeine Windows-Authenticode-Signatur, [Abschnitt 15](#15-builds-updates-und-lieferkette) |

### 18.6 Was der Betreiber selbst regeln muss

Die Software allein erfüllt ORP.4 und BER nicht. Dazu gehören insbesondere:

- [ ] Passwortgebrauch verbindlich regeln und Benutzer einweisen (ORP.4.A8, A19).
- [ ] Rechte regelmäßig prüfen, bei Weggang entziehen und gemeinsam genutzte Passwörter im Zielsystem ändern (BER.3.5.4).
- [ ] Ablauf für das Zurücksetzen von Passwort, 2FA und Passkeys mit Identitätsprüfung festlegen (ORP.4.A11, BER.5.2.1).
- [ ] In bestehenden Installationen 2FA-Pflicht und automatische Backups einschalten; Passkey-Pflicht und Datenleck-Liste prüfen.
- [ ] Abweichungen bei X25519 und XSalsa20-Poly1305 bis zur Umstellung von der IT-Sicherheit freigeben lassen.
- [ ] HTTPS erzwingen, Backups getrennt lagern und die Wiederherstellung üben.

### 18.7 Nicht geprüft

TLS-Einstellungen nach TR-02102-2, die Bausteine zu Betrieb, Backup und Protokollierung, der Cyber Resilience Act sowie Branchenvorgaben (z. B. KRITIS, NIS-2).

Ausgangslage, Lücken und die offenen Maßnahmen C1 bis C5: [BSI-Abgleich mit Maßnahmenplan](planning/bsi-abgleich.md).

## 19. Implementierungsnachweise

Die folgenden Pfade sind die maßgeblichen Einstiegspunkte zur technischen Nachprüfung. Symbolnamen sind angegeben, damit Verweise auch bei verschobenen Zeilennummern nutzbar bleiben.

| Thema | Quellcode / zentrale Symbole |
|---|---|
| Client-Vault-Krypto | [`web/static/cryptocore.js`](../web/static/cryptocore.js): `createIdentity`, `unlockPrivateKey`, `encryptPayload`, `sealDataKeyForRecipient`; [`internal/cryptocore/cryptocore.go`](../internal/cryptocore/cryptocore.go) |
| Login-Hash und Regeln | [`internal/auth/password/password.go`](../internal/auth/password/password.go): `Hash`, `Verify`; [`policy.go`](../internal/auth/password/policy.go): `ValidateLocal` |
| Master-Passwort, Web-Unlock, Fingerprints, Gruppen-Catch-up | [`web/static/js/`](../web/static/js) (`core.js`, `vault.js`, `app-session.js`, `app-sharing.js`, `app-directory.js`): `masterPasswordError`, `clearVaultKey`, `touchIdle`, `confirmRecipientKey`, `confirmGroupShareGaps`, `afterUnlock`, `recoverVaultWithKit` |
| Login, TOTP, API-Key-Prüfung | [`internal/server/login.go`](../internal/server/login.go): `handleLogin`, `writeLoginSuccess`, `sessionFromAPIKey`; [`login_totp.go`](../internal/server/login_totp.go): `validateTOTP`; [`api_key_scopes.go`](../internal/server/api_key_scopes.go): `apiKeyScopesOK`; [`login_pending.go`](../internal/server/login_pending.go) |
| Passwortstärke, Einmalpasswort, Passkey-Pflicht, Wartezeit | [`strength.go`](../internal/auth/password/strength.go): `EstimateBits`; [`account_steps.go`](../internal/server/account_steps.go); [`login_guard.go`](../internal/server/login_guard.go); Tests: [`finding_bsi_a_test.go`](../internal/server/finding_bsi_a_test.go), [`login_guard_test.go`](../internal/server/login_guard_test.go) |
| Datenleck-Abgleich | [`internal/breach/breach.go`](../internal/breach/breach.go); [`breach_check.go`](../internal/server/breach_check.go); Web: `TVSecretCheck.findLeaked` |
| Schlüssel erneuern | [`key_renewal.go`](../internal/server/key_renewal.go); Test: [`finding_bsi_b_test.go`](../internal/server/finding_bsi_b_test.go) |
| Bekannte Empfängerschlüssel (Desktop, CLI) | [`internal/keydir`](../internal/keydir); [`recipient_keys.go`](../clients/desktop/backend/recipient_keys.go) |
| Sitzungen | [`internal/auth/session/session.go`](../internal/auth/session/session.go): `CreateWithTTLState`, `Get`, `persist`; [`internal/server/hardening.go`](../internal/server/hardening.go): `setSessionCookie` |
| TOTP-Verfahren und Legacy | [`internal/auth/totp/totp.go`](../internal/auth/totp/totp.go): `GenerateSecret`, `ValidateCounter`, `SealWith`, `OpenWith` |
| Login-WebAuthn | [`internal/auth/passkey/passkey.go`](../internal/auth/passkey/passkey.go); [`internal/server/phase7.go`](../internal/server/phase7.go): `rpFromRequest`, Login-/Registrierungs-Handler |
| SSO (OpenID Connect) | [`internal/auth/oidc/oidc.go`](../internal/auth/oidc/oidc.go): `Connect`, `Exchange`, `FreshSince`; [`internal/server/oidc.go`](../internal/server/oidc.go): `beginSSO`, `handleSSOCallback`, `createSSOUser`, `finishSSOLink`; Tests: [`finding_stage5_sso_test.go`](../internal/server/finding_stage5_sso_test.go) |
| Config und Unlock-Key | [`internal/configstore/configstore.go`](../internal/configstore/configstore.go): `deriveKey`, `Save`, `SealBlob`; [`internal/unlock/unlock.go`](../internal/unlock/unlock.go); [`internal/bootstrap/bootstrap.go`](../internal/bootstrap/bootstrap.go) |
| Setup-Token | [`internal/bootstrap/setup_token.go`](../internal/bootstrap/setup_token.go): `EnsureSetupToken`, `SetupTokenValid` |
| Policies/API-Key-Erzeugung | [`internal/instcfg/instcfg.go`](../internal/instcfg/instcfg.go): `Policy`, `NewAPIKey`; [`internal/server/phase6.go`](../internal/server/phase6.go): `handleCreateAPIKey`; [`internal/server/mvp_gaps.go`](../internal/server/mvp_gaps.go): `handleClientPolicy`; Desktop: [`policy.go`](../clients/desktop/backend/policy.go); Tests: [`company_policy_test.go`](../internal/server/company_policy_test.go) |
| Store, Metadaten, Capabilities | [`internal/store/store.go`](../internal/store/store.go); [`internal/store/sqlite/`](../internal/store/sqlite/); [`internal/store/jsonfile/jsonfile.go`](../internal/store/jsonfile/jsonfile.go) |
| Teilen/Rotation und Audit-Transaktionen | [`internal/server/secret_access.go`](../internal/server/secret_access.go): `callerEffectiveCapability`, `handleShareSecret`; [`secrets_api.go`](../internal/server/secrets_api.go): `handleRotateSecret`; [`phase12.go`](../internal/server/phase12.go); [`internal/store/sqlite/audit_mutate.go`](../internal/store/sqlite/audit_mutate.go) |
| Escrow und Shares | [`internal/server/escrow_replace.go`](../internal/server/escrow_replace.go); [`internal/shamir/shamir.go`](../internal/shamir/shamir.go); [`cmd/tvcli/main.go`](../cmd/tvcli/main.go): `escrowSplit`, `escrowCombine`; Web: `showEscrowShares` |
| TLS/CA, LDAP und SMTP | [`internal/tlsutil/tlsutil.go`](../internal/tlsutil/tlsutil.go): `ClientConfig`; [`internal/auth/ldapauth/ldapauth.go`](../internal/auth/ldapauth/ldapauth.go): `dial`; [`internal/mailer/mailer.go`](../internal/mailer/mailer.go): `Send`; [`phase6.go`](../internal/server/phase6.go): `handleTestMail` |
| HTTP-Listener und Header | [`cmd/teamvault/main.go`](../cmd/teamvault/main.go); [`internal/server/hardening.go`](../internal/server/hardening.go): `withSecurity`, `originOK`, `sameHost` |
| Web-Auslieferung/SRI/SW | [`web/embed.go`](../web/embed.go): `setNoCacheHeaders`, `buildScriptSRI`; [`web/static/sw.js`](../web/static/sw.js) |
| STANDARD-Offline | [`web/static/offline-store.js`](../web/static/offline-store.js): `sealSnapshot`, `offlineCacheAAD`, `putSnapshot`; [`clients/desktop/backend/offline_crypto.go`](../clients/desktop/backend/offline_crypto.go) |
| Hardware-Offline | [`web/static/offline-hardware.js`](../web/static/offline-hardware.js): `slotKey`, `checkAuthenticatorData`, `registerKey`, `rotateKeyset`, `snapshotAAD` |
| Offline-Policy-Kombination | [`internal/offlinepolicy/policy.go`](../internal/offlinepolicy/policy.go): `Combine`, `Allows`; Desktop: [`vaultops.go`](../clients/desktop/backend/vaultops.go): `checkOfflinePolicy`, `SyncOfflineSnapshot` |
| Desktop-Persistenz/Lock/Privacy | [`clients/desktop/app.go`](../clients/desktop/app.go); [`backend/offline.go`](../clients/desktop/backend/offline.go); [`backend/remembered_login.go`](../clients/desktop/backend/remembered_login.go); [`backend/privacy_windows.go`](../clients/desktop/backend/privacy_windows.go); [`frontend/app.js`](../clients/desktop/frontend/app.js) |
| Export/Backup | [`web/static/js/keepass.js`](../web/static/js/keepass.js), [`web/static/vault-io.js`](../web/static/vault-io.js): `wrapBackup`, `unwrapBackup`; [`internal/backup/backup.go`](../internal/backup/backup.go); [`internal/bootstrap/restore.go`](../internal/bootstrap/restore.go); [`internal/server/backup.go`](../internal/server/backup.go); [`internal/store/snapshot.go`](../internal/store/snapshot.go) |
| Audit | [`internal/store/audit_chain.go`](../internal/store/audit_chain.go): `AuditChain`, `VerifyAudit`; [`internal/server/audit_log.go`](../internal/server/audit_log.go); [`internal/server/audit.go`](../internal/server/audit.go); ausgewählte Handler in den übrigen Dateien von `internal/server` |
| Build und Release | [`Dockerfile`](../Dockerfile); [`docker-compose.yml`](../docker-compose.yml); [Security-Workflow](../.github/workflows/security.yml); [Release-Workflow](../.github/workflows/release.yml) |

Weiterführend: [Admin Guide](admin-guide.md), [Installationsanleitung](install-guide.md), [User Guide](user-guide.md), [Desktop Guide](desktop-guide.md), [Offline-Implementierung](planning/offline-vault.md), [Release-Verifikation](release-verification.md).
