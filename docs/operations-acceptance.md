# Betriebsabnahme im Firmennetz

Je Organisation ein Protokoll mit Datum, verantwortlicher Person, Version, Zielgeräten und Freigabe führen. Nur Testkonten verwenden. Keine Passwörter, Kit-Inhalte, Schlüssel, Sitzungscookies oder vertraulichen Dateiinhalte in das Protokoll übernehmen. Fehlende Nachweise offen vermerken und den betroffenen Rollout anhalten.

## 1. Speicherorte und Kopien

| Bereich | Zu erfassen | Abnahme |
|---|---|---|
| Vault, Konfiguration, SQLite-Journal und temporäre Dateien | Konten, Gruppen, Berechtigungen, Zeitangaben, verschlüsselte Einträge | Eigentümer, Zugriffsliste, Datenträger und Schlüsselzuständigkeit |
| Audit, Container-, Proxy- und zentrale Logs | Akteur, Ressource, Zeit, IP und ggf. weitere Metadaten | Berechtigte, Verschlüsselung, Löschfrist, Weiterleitung |
| Sicherungen, Exporte, Snapshots, Offline-Profile | Speicherort jeder Kopie, Transport, getrennte Schlüsselsicherung | Zugriff, Aufbewahrung, Wiederherstellbarkeit, Löschtest |

Für einfache Linux-Installationen mit lokalem dm-crypt gibt es eine optionale Compose-Ergänzung. Sie setzt vorbereitete verschlüsselte Dateisysteme voraus. **Vorhandene Volumes bleiben bei abweichenden Bind-Pfaden unsichtbar.** Bei bestehenden Installationen zuerst Sicherung und Wiederanlauf in einer isolierten Kopie prüfen, Schreibzugriffe stoppen, Daten vollständig übertragen und Zuordnung prüfen. Ohne Freigabe keine leeren Ersatzpfade verwenden. Alte Volumes bis zur Abnahme erhalten.

Daten- und Backup-Ordner gehören bei regulärem Docker ohne UID-Umsetzung der UID 65532, jeweils mit Modus 0700 und auf getrennten Dateisystemen. Den Schlüssel in einem eigenen privaten Verzeichnis mit Modus 0700 halten. Die einzelne Datei muss im Container lesbar sein, beispielsweise mit 0400 für UID 65532 oder 0644 hinter dem geschützten Verzeichnis. Den übergeordneten Pfad, ACLs und weitere Kopien separat prüfen. Schlüsselkopie unabhängig verwahren.

Beispiel für vorbereitete Pfade im geprüften Quellbaum, ausgeführt mit den erforderlichen lokalen Leserechten und Python 3. Die Variablen in **derselben Umgebung** exportieren. Der Prüfer liest keine `.env` ein.

```bash
export TEAMVAULT_DATA_HOST=/srv/tv/data
export TEAMVAULT_BACKUP_HOST=/srv/backup/tv
export TEAMVAULT_UNLOCK_KEY_HOST=/srv/keys/tv/teamvault_unlock
python3 scripts/check-deployment.py storage --logs /srv/logs/tv &&
  docker compose -f docker-compose.yml -f docker-compose.protected.yml config --quiet
```

`--logs` pro lokalem privaten Log-Verzeichnis wiederholen. Externe Systeme separat belegen. `findmnt` und `lsblk` müssen die unterstützte Gerätekette erkennen. Bei Storage-Diensten, abweichenden IDs, Hardwareverschlüsselung oder komplexen Volumes ist ein eigener Nachweis nötig. Der Test prüft Verzeichnisrechte und Mounts stichprobenartig. Auch beim Neustart müssen alle Mounts vor Docker bereit sein. Den Startdienst entsprechend an die Mounts binden. Bei Freigabe beide `-f`-Optionen für alle Compose-Befehle verwenden. Der Standardinstaller verwaltet nur die Basisdatei.

- [ ] Mounts, Dateirechte einschließlich bereits bestehender Dateien und Backups sowie unzugängliche Testkopie im gesperrten Zustand geprüft. Separaten Speicher außerhalb des Servers einbeziehen.
- [ ] Mit berechtigtem Zugriff lesbare Felder mit der freigegebenen Liste abgeglichen. Datenträgerverschlüsselung lässt diese nach dem Entsperren lesbar. Bei weitergehendem Bedarf je Feld Suche, Eindeutigkeit, Schlüsselhalter und Rotation festlegen. Vor Umstellung Migration auf Kopie, Vollständigkeit, Dual-Read-Phase und Rückkehr zur vorherigen Version erproben.

## 2. Wiederherstellung und Stellvertretung

- [ ] Pro Organisation Verfahren, Identitätsabgleich, Geschäftszeiten und zulässige Arbeitsplätze festlegen. Bei persönlichen Kits getrennte Aufbewahrung und Zugriff der betroffenen Person auf die Kopie testen.
- [ ] Bei Admin-Escrow Schwelle und Stellvertretung benennen. Beispiel für zwei erforderliche Shares mit einer Ersatzperson sind drei bestätigte Verwahrer. Prüfen, ob der Schlüssel aktiv ist und die Testkonten ihn bereits verwenden.
- [ ] Auf einem geschützten Arbeitsplatz üben. Der abschließende Admin-Browser verarbeitet kurzzeitig den privaten Vault-Schlüssel des Kontos. Identität und Prüfcode über den vereinbarten unabhängigen Kanal abgleichen.
- [ ] Antrag, ausstehende Bestätigungen, Ausfall einer Person, Freigabe durch die Ersatzperson und Abschluss mit Zeitstempeln erfassen. Mit neuem Master-Passwort anmelden, Testeintrag lesen und Rollen prüfen.

## 3. HTTPS, Rollen und Wiederanlauf

Auf jedem vorgesehenen Client die Originaladresse einschließlich Basispfad verwenden. Die Prüfung ruft nur `/api/health` ab, folgt keinen Weiterleitungen und sendet keine Anmeldedaten. Ohne `--ca` gilt der lokale Python-Vertrauensspeicher.

```bash
python3 scripts/check-deployment.py https https://vault.example.org/teamvault --ca /pfad/firmen-ca.pem
```

- [ ] DNS-Ziel, Zertifikatskette und Originaladresse auch im Browser, Desktop-Client und CLI prüfen. Direkten Backend-Port auf die vorgesehenen Proxy-Adressen beschränken. Nur dann Weiterleitungsheader akzeptieren und am Proxy selbst setzen.
- [ ] Zwei Testorganisationen mit Eigentümer, Leseberechtigten und unabhängigem Konto anlegen. Erlaubte und verweigerte Zugriffe auf Testeinträge, Freigabe, Entzug und erneute Anmeldung je Rolle dokumentieren.
- [ ] Vorab maximale Ausfallzeit und maximalen Datenverlust vereinbaren. Letzten gesicherten Stand und Zeit erfassen. Freigegebenes Image, Konfiguration, Sicherung und getrennte Schlüsselkopie auf einem zweiten isolierten Gerät bereitstellen. [Wiederherstellung im Admin-Handbuch](admin-guide.md) durchführen. Sitzungen, Rollen, Auditkette und Lesbarkeit nach Neuanmeldung prüfen. Tatsächliche Dauer und fehlende Änderungen protokollieren. Testkopien fristgerecht löschen.

## 4. Release und Offline-Übergabe

Die [Signaturprüfung](release-verification.md) erfolgt auf einer vertrauenswürdigen Freigabestation. Das Installationsskript, die optionalen Betriebsdateien und den Prüfer separat freigeben. Das signierte Docker-Manifest umfasst genau die beiden Basisdateien.

- [ ] Freigegebenen Tag, Workflow-Identität, überprüften Image-Digest, Plattform, Ergebnis und Datum erfassen. `SHA256SUMS.docker` mit den zugehörigen `.sig`- und `.pem`-Dateien für genau diesen Tag verifizieren. Bei fehlender oder falscher Signatur abbrechen. Auf der Station müssen die beiden Basisdateien zum signierten Manifest passen.
- [ ] Das verifizierte Image für die gewünschte Plattform bereitstellen. Bei Transport als Archiv zusätzlich dessen SHA-256 und lokale Image-ID protokollieren. Manifest-Hash und Archiv-Hash über einen getrennten vertrauenswürdigen Freigabekanal übermitteln.
- [ ] Vor dem Import im LAN Archiv-Hash und beide Basisdateien prüfen. Das zweite Argument nach dem Verzeichnis ist der **extern freigegebene** SHA-256 des Manifests.

```bash
python3 scripts/check-deployment.py bundle /media/release "$FREIGEGEBENER_MANIFEST_HASH"
```

- [ ] Image nach Import gegen den Freigabebeleg prüfen. Bei interner Registry den tatsächlich bereitgestellten Digest prüfen und festschreiben. Bei lokalem Import die Image-ID vergleichen, da Archivformate nicht jede Registry-Referenz erhalten. Ohne eindeutige Zuordnung abbrechen. Start ohne externen Pull, Testanmeldung und Rückkehr auf den freigegebenen Vorgänger mit passender Datensicherung erproben.

## 5. Speicherwahl und Last

SQLite ist die Vorgabe für neue Mehrbenutzerinstallationen. JSON schreibt die gesamte Datei neu. Für eine Umstellung Sicherung, Wiederherstellung, Vollständigkeit der Einträge, Versionen, Rechte und Auditkette sowie den Rückweg auf einer Testkopie nachweisen.

```bash
TMPDIR=/pfad/zum/privaten/testverzeichnis GOMAXPROCS=4 \
  go test -run '^$' -bench '^BenchmarkAuditWrite$' -benchtime=240x -count=3 ./internal/store
```

- [ ] Vorher Zielwerte festlegen. Hardware, Dateisystem, Verschlüsselung und Hintergrundlast erfassen. Das synthetische Profil enthält 30 Konten, fünf Gruppen, 50 Einträge mit je zwei früheren Versionen und 50 oder 500 Auditereignisse. Bestandsgrößen der Organisation ergänzen. Das 95. Perzentil je Schreibvorgang in Millisekunden und die Anwendungsantwortzeiten getrennt bewerten.
