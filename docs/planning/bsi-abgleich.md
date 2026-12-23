# BSI-Abgleich: Passwortmanager

Stand: 22. Dezember 2026. Die Lücken wurden an v1.6.1 festgestellt; Stufe A und B sind seitdem umgesetzt, aber noch in keinem Release enthalten. Eigener Abgleich anhand der BSI-Texte und des Quellcodes, keine Zertifizierung und keine externe Prüfung.

Der Umsetzungsstand je Vorgabe steht in der [Sicherheitsdokumentation, Abschnitt 18](../security-architecture.md#18-abgleich-mit-bsi-vorgaben).

## Was gilt

Für selbst entwickelte Passwortmanager wurde keine eigene verbindliche BSI-Norm gefunden. Maßgeblich sind diese Dokumente:

| Quelle | Bedeutung für TeamVault |
|---|---|
| [BSI-Untersuchung „Fokus Passwortmanager“](https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Publikationen/DVS-Berichte/passwortmanager.pdf?__blob=publicationFile&v=8) (Dezember 2025) | Wichtigste Quelle: Anforderungen (Kap. 4), Empfehlungen an Hersteller (Kap. 6.1), Prüfschema (Kap. 7.1). Empfehlungen, für Verbraucherprodukte geschrieben |
| [IT-Grundschutz-Kompendium 2023](https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Grundschutz/IT-GS-Kompendium/IT_Grundschutz_Kompendium_Edition2023.pdf?__blob=publicationFile), Baustein ORP.4 | Pflichten der betreibenden Organisation, sofern sie IT-Grundschutz anwendet |
| [Grundschutz++-Katalog](https://github.com/BSI-Bund/Stand-der-Technik-Bibliothek) (Stand 18.12.2026) | Neue Fassung des Grundschutzes. BER.6.1: Passwortmanager bereitstellen |
| [TR-02102-1](https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Publikationen/TechnischeRichtlinien/TR02102/BSI-TR-02102.pdf?__blob=publicationFile) (Version 2026-01) | Empfohlene Kryptoverfahren |

## Bereits erfüllt

| Anforderung | Umsetzung |
|---|---|
| Kein Zugriff des Herstellers oder Betreibers auf Inhalte (Untersuchung 4.1) | Verschlüsselung im Client. Grenze: Ein manipulierter Server könnte veränderten Web-Code ausliefern |
| Keine Übertragung an Onlinedienste Dritter (ORP.4.A8) | Selbst gehostet, keine Hersteller-Cloud |
| Konzept und Kryptografie dokumentiert (4.2) | [Sicherheitsdokumentation](../security-architecture.md), Quellcode einsehbar |
| Passwortbasierte Ableitung mit Argon2id (TR-02102-1 B.1.2), Inhalte mit AES-256-GCM (3.1) | Umgesetzt |
| Automatische Sperre (4.6) | Ab Werk nach 5 Minuten |
| Zwischenablage leeren (Prüfschema 37) | Ab Werk nach 12 Sekunden |
| Exaktes Domain-Matching beim Ausfüllen (4.6) | Entfällt: Die Browser-Extension wurde im Dezember 2026 entfernt |
| Wiederherstellung ohne Herstellerzugriff (4.7) | Recovery-Kit oder geteilter Notfallschlüssel |
| Schreibkonflikte melden (6.1) | Umgesetzt |
| Asymmetrische Verschlüsselung beim Teilen (6.1) | Umgesetzt |
| Passwortwechsel nur anlassbezogen (ORP.4.A23, BER.6.5) | Kein erzwungener zeitlicher Wechsel |

## Lücken und Maßnahmen

### Stufe A: umgesetzt

| Nr. | Lücke | BSI-Bezug | Maßnahme | Aufwand |
|---|---|---|---|---|
| A1 | 2FA ist ab Werk nicht Pflicht | Untersuchung 4.6 („muss standardmäßig aktiviert sein“), ORP.4.A10, BER.5.9 | Bei neuen Installationen einschalten. Bei bestehenden Admins deutlich darauf hinweisen, nicht automatisch umstellen | klein |
| A2 | Login- und Master-Passwort werden nur auf Länge und Zeichenarten geprüft; naheliegende Passwörter gehen durch | ORP.4.A8, BER.6.3 | Vorhandene Schwächeprüfung und eine mitgelieferte Sperrliste nutzen; beim Login-Passwort zusätzlich auf dem Server | klein |
| A3 | Keine Stärkeanzeige beim Eintippen, weder beim Master-Passwort noch bei Einträgen | Untersuchung 4.6 („muss“), 6.1 | Anzeige in Web, Desktop und Extension, wo Passwörter gesetzt werden | klein |
| A4 | Vom Admin vergebenes Login-Passwort muss nicht geändert werden, der Admin kennt es also weiter | ORP.4.A8, A11 | Als Einmalpasswort behandeln, Wechsel bei der nächsten Anmeldung erzwingen | mittel |
| A5 | Anmeldeversuche nur fest begrenzt (10 je Minute und Konto), keine wachsende Verzögerung | ORP.4.A13 | Wartezeit je Konto steigern, Benutzer über Fehlversuche informieren. Keine Dauersperre, sonst können Fremde Konten aussperren | mittel |

### Stufe B: umgesetzt

| Nr. | Lücke | BSI-Bezug | Maßnahme | Aufwand |
|---|---|---|---|---|
| B1 | Keine Prüfung gegen bekannte Datenlecks | ORP.4.A23, BER.6.6, Prüfschema 43 | Offline-Abgleich gegen eine selbst gehostete Hash-Liste. Online-Dienst nur als abgeschaltete Option, da Teil-Hashes nach außen gingen | mittel |
| B2 | Automatische Backups sind ab Werk aus | Untersuchung 4.7 (informieren) | Hinweis für Admins, solange kein Backup eingerichtet ist; bei neuen Installationen einschalten | klein |
| B3 | Phishing-sichere Anmeldung möglich, aber nicht erzwingbar | BER.5.8 | Policy „Passkey verlangen“, zuerst für Admins und von außen erreichbare Server | mittel |
| B4 | Nach einem Master-Passwort-Wechsel bleibt der private Schlüssel gleich. Wer eine alte Kopie und das alte Passwort hat, kann auch neue Daten öffnen | Untersuchung 6.1 | Funktion „Schlüssel erneuern“, die Schlüsselpaar und betroffene Datenschlüssel ersetzt | groß |
| B5 | Geänderte Empfängerschlüssel werden beim Teilen teils ohne Rückfrage übernommen | eigene Empfehlung, stützt 4.1 | Fingerprint-Vergleich mit ausdrücklicher Bestätigung | mittel |

### Was nach Stufe A und B bleibt

- **Bestehende Installationen** werden nicht umgestellt. Admins sehen einen Hinweis und schalten 2FA-Pflicht und Backups selbst ein.
- **A3:** Die Extension setzt keine Passwörter und braucht deshalb keine Anzeige.
- **B1:** Der Abgleich braucht eine eigene Liste, die der Betreiber herunterlädt. Der TeamVault-Server sieht dabei Teil-Hashes (5 von 40 Zeichen).
- **B3:** Desktop und CLI können keine Passkeys. Wer der Pflicht unterliegt, nutzt nur die Web-Oberfläche.
- **B4:** Frühere Versionen, Papierkorb und Secrets anderer behalten ihre Datenschlüssel. Alte Kopien bleiben lesbar.
- **B5:** Der erste Schlüssel einer Person wird weiter ohne Rückfrage übernommen.

### Stufe C: langfristig

| Nr. | Lücke | BSI-Bezug | Maßnahme | Aufwand |
|---|---|---|---|---|
| C1 | Datenschlüssel sind nur klassisch geschützt (X25519) | TR-02102-1: rein klassische Verfahren nur noch bis Ende 2031, bei sehr hohem Schutzbedarf bis Ende 2030 | Hybrides Verfahren mit ML-KEM-768 oder ML-KEM-1024. Zuerst versioniertes Schlüsselformat, dann Umstellung aller Clients | groß |
| C2 | X25519 und XSalsa20-Poly1305 stehen nicht in den Empfehlungen der TR-02102-1. Das heißt laut BSI nicht, dass sie unsicher sind | TR-02102-1 | Zusammen mit C1 auf empfohlene Verfahren wechseln, bis dahin als Abweichung freigeben lassen | mit C1 |
| C3 | Kein externer Pentest veröffentlicht | Untersuchung 6 und 6.1 | Beauftragen ([Unterlage](pentest-brief.md)) und Ergebnis veröffentlichen | extern |
| C4 | Kein beschriebener Meldeweg für Sicherheitslücken, Entwicklungsprozess nicht zusammengefasst | Untersuchung 6.1 (Entwicklungsprozess), Meldeweg: eigene Empfehlung | `SECURITY.md` anlegen, private Meldungen auf GitHub einschalten | klein |
| C5 | Windows-Programme ohne allgemeine Authenticode-Signatur | Untersuchung 6.1 | Code-Signing-Zertifikat beschaffen; Cosign-Signaturen gibt es schon | extern |

## Bewusst nicht vorgeschlagen

- **Alle Metadaten verschlüsseln (6.1):** Benutzer, Gruppen und Freigaben braucht der Server für die Rechteprüfung. Einträge selbst sind samt Titel, Benutzername und URL verschlüsselt. Als Restrisiko dokumentiert.
- **Zertifikat-Pinning (6.1):** Passt schlecht zu selbst gehosteten Servern mit wechselnden Zertifikaten. Wichtiger ist, dass ungültige Zertifikate abgelehnt werden.

## Aufgaben des Betreibers

Diese Punkte löst keine Software:

- Passwortgebrauch verbindlich regeln, Benutzer einweisen (ORP.4.A8, A19)
- Rechte regelmäßig prüfen, bei Weggang entziehen und gemeinsam genutzte Passwörter im Zielsystem ändern (BER.3.5.4)
- Ablauf für Passwort- und 2FA-Reset mit Identitätsprüfung festlegen (ORP.4.A11, BER.5.2.1)
- HTTPS erzwingen, Backups getrennt lagern und Wiederherstellung üben

## Nicht geprüft

TLS-Einstellungen nach TR-02102-2, die Bausteine zu Betrieb, Backup und Protokollierung, der Cyber Resilience Act sowie Vorgaben für besondere Branchen (z. B. KRITIS, NIS-2).
