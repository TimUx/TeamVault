# Gitea Actions (lokal)

Dieses Betriebsbeispiel setzt eine lokal bereitgestellte `.gitea/workflows/build.yml` voraus. Die Datei ist in diesem Quellbaum nicht enthalten. Der hier beschriebene Workflow baut `teamvault` und `tvcli` für Linux, Darwin und Windows auf amd64 und arm64 und überträgt das Docker-Image in die lokale Gitea-Registry. Die [Release-Prüfung](release-verification.md) für GitHub gilt nur für die dort signierten Artefakte.

Trigger: Push auf `main`, Tags `v*` und manuell über **Actions → Build → Run workflow**
(optional mit eigenem Image-Tag, Default `latest`).

## Voraussetzungen

- **Gitea ≥ 1.21** mit aktiviertem Actions (`[actions] ENABLED = true` in `app.ini`).
- **act_runner** (Ubuntu-Host) ist auf der Instanz registriert und liefert das Label
  `ubuntu-latest` aus (Docker-Image des Runners muss für den Job Docker-in-Docker bzw.
  Zugriff auf den Docker-Socket haben, damit `docker build`/`docker login` funktionieren).
- Die im Workflow verwendeten Actions (`actions/checkout@v4`, `actions/setup-go@v5`,
  `actions/upload-artifact@v4`) müssen für den Runner direkt oder über einen
  **Actions-Mirror** in Gitea erreichbar sein
  (`[actions] DEFAULT_ACTIONS_URL = <mirror-url>` in `app.ini`).

## Repository-Variablen (Settings → Actions → Variables)

| Variable | Beispiel | Pflicht | Bedeutung |
|----------|----------|---------|-----------|
| `REGISTRY_HOST` | `example.internal` | ja | Docker-Registry (Host ggf. mit Port) |
| `IMAGE_GROUP` | `gruppe` | ja | Namespace/Gruppe in der Registry |
| `IMAGE_NAME` | `teamvault` | nein | Default: Repository-Name |
| `GOPROXY` | `https://proxy.golang.org,direct` | nein | Bezugsquelle für Go-Module |
| `GOSUMDB` | `sum.golang.org` / `off` | nein | Default: `sum.golang.org` |
| `GO_IMAGE` | `registry.example.internal/mirror/golang:1.25.13-bookworm` | nein | Build-Image für das Dockerfile (Default: Docker Hub, per Prüfsumme festgelegt) |
| `RUNTIME_IMAGE` | `registry.example.internal/mirror/distroless/static-debian12:nonroot` | nein | Runtime-Image für das Dockerfile (Default: `gcr.io/distroless/...`, per Prüfsumme festgelegt) |

## Secrets (Settings → Actions → Secrets)

| Secret | Pflicht | Bedeutung |
|--------|---------|-----------|
| `REGISTRY_TOKEN` | nein | Token/Passwort für den Registry-Push. Default: automatisches `GITEA_TOKEN` des Runs. |
| `REGISTRY_USER` | nein | Registry-Benutzer. Default: `gitea.actor` (auslösender Benutzer). |

Für den Push in die **eigene** Gitea-Paket-Registry reicht meist `GITEA_TOKEN` +
`gitea.actor`. `REGISTRY_TOKEN` wird nur benötigt, wenn eine **andere** Registry
(eigener vollqualifizierter Host in `REGISTRY_HOST`) oder ein Dienstkonto verwendet wird.

## Ergebnis-Image

```
${REGISTRY_HOST}/${IMAGE_GROUP}/${IMAGE_NAME}:${TAG}
${REGISTRY_HOST}/${IMAGE_GROUP}/${IMAGE_NAME}:${GITEA_SHA}
```

Tag-Auflösung: `workflow_dispatch`-Input `tag` → sonst Tag-Name bei `v*`-Push → sonst `latest`.
