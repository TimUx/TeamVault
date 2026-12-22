# Lizenz: offene Entscheidung

Stand: 2026-12-22. Das Repository ist öffentlich, enthält aber **keine Lizenzdatei**. Ohne Lizenz gilt das normale Urheberrecht: Andere dürfen den Code auf GitHub ansehen und dort forken, aber nicht rechtssicher einsetzen, ändern oder weitergeben. Die Wahl trifft der Rechteinhaber. Dieses Dokument ist eine technische Übersicht, keine Rechtsberatung.

## Auswahl

| Ziel | Passende Lizenz | Folge |
|---|---|---|
| Möglichst weite Verbreitung, auch in Firmenprodukten | **Apache-2.0** | Nutzung und Änderung frei, mit Patentklausel; geänderte Fassungen dürfen geschlossen bleiben |
| Änderungen sollen offen bleiben, auch bei gehosteten Diensten | **AGPL-3.0** | Wer eine geänderte Fassung über das Netz anbietet, muss deren Quellcode anbieten; manche Firmen schließen AGPL-Software aus |
| Nur ansehen, keine Nutzung durch andere | **Proprietär** (Hinweis „Alle Rechte vorbehalten“) | Kein Open Source; Einsatz nur mit eigener Vereinbarung |

**Empfehlung:** AGPL-3.0, wenn TeamVault offen bleiben und nicht als geschlossener Dienst weiterverkauft werden soll. Sonst Apache-2.0.

## Vor der Entscheidung klären

- Gehören alle Rechte dir? Bei Entwicklung im Arbeitsverhältnis kann der Arbeitgeber Rechte haben.
- Haben andere Personen Code beigetragen? Dann ist deren Zustimmung nötig.

## Abhängigkeiten

Geprüft wurden die Go-Module von Server und CLI sowie die Dateien in `web/static/vendor/`, soweit sie einen Lizenzvermerk tragen: MIT, BSD und Apache-2.0. Sie sind mit allen drei Wegen vereinbar. Ihre Lizenztexte müssen bei der Weitergabe von Binärdateien und Images beiliegen; das fehlt bisher.

Noch zu prüfen: die Module der Desktop-App (`clients/desktop/go.mod`) und die Vendor-Dateien ohne Vermerk (`nacl-fast.min.js`, `secrets.min.js`).

## Nach der Entscheidung

1. `LICENSE` mit dem unveränderten Lizenztext im Hauptverzeichnis anlegen.
2. Lizenz in der README, im Docker-Image (`org.opencontainers.image.licenses`) und in den Store-Einträgen der Extension nennen.
3. `THIRD_PARTY_NOTICES` erzeugen und mit Image und Clients ausliefern.
