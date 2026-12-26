# Lizenz: Entscheidung

**Entschieden am 2026-12-26: AGPL-3.0** (`AGPL-3.0-only`, Text in [`LICENSE`](../../LICENSE)). Bis dahin enthielt das Repository keine Lizenz. Dieses Dokument ist eine technische Übersicht, keine Rechtsberatung.

## Abwägung

| Lizenz | Folge |
|---|---|
| **AGPL-3.0** (gewählt) | Nutzung, Änderung und Weitergabe erlaubt. Wer eine geänderte Fassung weitergibt oder über das Netz anbietet, muss deren Quellcode anbieten. Manche Firmen schließen AGPL-Software aus |
| Apache-2.0 | Geänderte Fassungen dürfen geschlossen bleiben |
| Proprietär | Einsatz durch andere nur mit eigener Vereinbarung |

## Bestandteile anderer

- Go-Module von Server, CLI und Desktop-App: MIT, BSD, ISC, Apache-2.0 oder Unlicense, vereinbar mit AGPL-3.0.
- `web/static/vendor`: MIT und Unlicense, Texte in [`web/licenses`](../../web/licenses).
- `internal/shamir`: HashiCorp Vault, MPL-2.0. Diese Dateien bleiben unter MPL-2.0.

`internal/tools/notices` sammelt die Lizenztexte bei jedem Build und bricht ab, wenn einer fehlt. Sie liegen dem Release als `THIRD_PARTY_NOTICES.txt` bei, im Image unter `/usr/share/doc/teamvault/`, und jede Instanz zeigt sie unter `/licenses.txt`.
