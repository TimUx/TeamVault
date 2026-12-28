#!/usr/bin/env bash
# TeamVault — Docker one-liner installer (Compose + GHCR only; no full git clone)
#
#   curl -fsSL https://raw.githubusercontent.com/TimUx/TeamVault/main/scripts/install-docker.sh | bash
#
# Optional env (skips interactive prompts when set):
#   TEAMVAULT_DIR   install directory (default prompt: $HOME/teamvault)
#   TEAMVAULT_REF   release tag (default: latest release, unsigned branches rejected by default)
#   TEAMVAULT_PORT  host port (default: first free from 8080)
#   TEAMVAULT_BUILD=1  local image build (clones full repo — needs source + Dockerfile)
#   TEAMVAULT_RAW_BASE  override raw URL prefix (advanced; no checksums)
#   TEAMVAULT_VERIFY_SIGNATURE=0  development only, skip signature checks

set -euo pipefail

# Never hard-code a version here: old releases and images get cleaned up.
latest_release() {
  curl -fsSL "https://api.github.com/repos/TimUx/TeamVault/releases/latest" 2>/dev/null \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1 || true
}

# Release tags select the corresponding version. For a branch, read the
# pinned image from the matching Compose distribution after downloading it.
REPO_REF="${TEAMVAULT_REF:-$(latest_release)}"
REPO_REF="${REPO_REF:-main}"
IMAGE="teamvault:local"
FORCE_BUILD="${TEAMVAULT_BUILD:-0}"
RAW_BASE="${TEAMVAULT_RAW_BASE:-https://raw.githubusercontent.com/TimUx/TeamVault/${REPO_REF}}"
VERIFY_SIGNATURE="${TEAMVAULT_VERIFY_SIGNATURE:-1}"
if [[ "$FORCE_BUILD" == 1 && -z "${TEAMVAULT_VERIFY_SIGNATURE:-}" ]]; then VERIFY_SIGNATURE=0; fi
case "$VERIFY_SIGNATURE" in
  0) echo "Hinweis: Signaturprüfung ausgeschaltet." >&2 ;;
  1) ;;
  *) echo "TEAMVAULT_VERIFY_SIGNATURE muss 0 oder 1 sein." >&2; exit 1 ;;
esac
RELEASE_URL="https://github.com/TimUx/TeamVault/releases/download/${REPO_REF}"
SIGNER="https://github.com/TimUx/TeamVault/.github/workflows/release.yml@refs/tags/${REPO_REF}"
ISSUER="https://token.actions.githubusercontent.com"
REPO_URL="${TEAMVAULT_REPO:-https://github.com/TimUx/TeamVault.git}"
DEFAULT_DIR="${HOME}/teamvault"

need() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "Fehlt: $1 — bitte installieren und erneut ausführen." >&2
    exit 1
  }
}

# Ask for install path (works with `curl | bash` via /dev/tty).
# TEAMVAULT_DIR set → no prompt. Non-interactive without tty → default.
prompt_install_dir() {
  local default="$1" reply=""
  if [[ -n "${TEAMVAULT_DIR:-}" ]]; then
    reply="$TEAMVAULT_DIR"
  elif [[ -r /dev/tty ]]; then
    printf "\nInstallationspfad [%s]: " "$default" >/dev/tty
    IFS= read -r reply </dev/tty || true
  elif [[ -t 0 ]]; then
    printf "\nInstallationspfad [%s]: " "$default"
    IFS= read -r reply || true
  else
    reply=""
  fi
  # trim
  reply="${reply#"${reply%%[![:space:]]*}"}"
  reply="${reply%"${reply##*[![:space:]]}"}"
  if [[ -z "$reply" ]]; then
    reply="$default"
  fi
  # expand leading ~
  if [[ "$reply" == "~" ]]; then
    reply="$HOME"
  elif [[ "$reply" == "~/"* ]]; then
    reply="${HOME}/${reply#~/}"
  fi
  # absolute path
  if [[ "$reply" != /* ]]; then
    reply="$(pwd)/$reply"
  fi
  # normalize .. and .
  if command -v realpath >/dev/null 2>&1; then
    mkdir -p "$reply" 2>/dev/null || true
    reply="$(realpath -m "$reply" 2>/dev/null || echo "$reply")"
  fi
  printf '%s\n' "$reply"
}

port_in_use() {
  local p="$1"
  if command -v ss >/dev/null 2>&1; then
    ss -Hltn 2>/dev/null | awk '{print $4}' | grep -Eq ":${p}$"
    return $?
  fi
  if command -v lsof >/dev/null 2>&1; then
    lsof -nP -iTCP:"$p" -sTCP:LISTEN >/dev/null 2>&1
    return $?
  fi
  (echo >/dev/tcp/127.0.0.1/"$p") >/dev/null 2>&1
}

pick_free_port() {
  local start="$1" p
  for ((p = start; p < start + 100; p++)); do
    if ! port_in_use "$p"; then
      echo "$p"
      return 0
    fi
  done
  return 1
}

resolve_port() {
  local preferred=8080 existing="" picked
  if [[ -n "${TEAMVAULT_PORT:-}" ]]; then
    if port_in_use "$TEAMVAULT_PORT"; then
      echo "Port ${TEAMVAULT_PORT} ist belegt. Anderen Port setzen: TEAMVAULT_PORT=…" >&2
      exit 1
    fi
    echo "$TEAMVAULT_PORT"
    return 0
  fi
  if [[ -f .env ]]; then
    existing="$(grep -E '^TEAMVAULT_PUBLISH_PORT=' .env 2>/dev/null | head -1 | cut -d= -f2- || true)"
    existing="${existing//[$' \t\r\n\"']/}"
  fi
  if [[ -n "$existing" ]] && [[ "$existing" =~ ^[0-9]+$ ]] && ! port_in_use "$existing"; then
    echo "$existing"
    return 0
  fi
  if [[ -n "$existing" ]] && [[ "$existing" =~ ^[0-9]+$ ]]; then
    preferred="$existing"
  fi
  picked="$(pick_free_port "$preferred")" || {
    echo "Kein freier Host-Port im Bereich ${preferred}–$((preferred + 99))." >&2
    exit 1
  }
  if [[ "$picked" != "8080" ]]; then
    echo "==> Verwende freien Host-Port ${picked}" >&2
  fi
  echo "$picked"
}

set_env_key() {
  local key="$1" value="$2"
  if grep -q "^${key}=" .env 2>/dev/null; then
    sed -i.bak "s|^${key}=.*|${key}=${value}|" .env && rm -f .env.bak
  else
    echo "${key}=${value}" >>.env
  fi
}

fetch_raw() {
  local rel="$1" out="$2"
  local url="${RAW_BASE}/${rel}"
  echo "    ← ${rel}"
  curl -fsSL "$url" -o "${out}.tmp"
}

# Releases after 1.6.11 publish checksums and signatures for these files.
release_has_checksums() {
  [[ "$REPO_REF" =~ ^v([0-9]+)\.([0-9]+)\.([0-9]+)$ ]] || return 1
  local a="${BASH_REMATCH[1]}" b="${BASH_REMATCH[2]}" c="${BASH_REMATCH[3]}"
  ((a > 1 || (a == 1 && (b > 6 || (b == 6 && c > 11)))))
}

abort_download() {
  rm -f docker-compose.yml.tmp .env.example.tmp SHA256SUMS.docker SHA256SUMS.docker.sig SHA256SUMS.docker.pem
  echo "$1 Nichts geändert." >&2
  exit 1
}

# Checks the downloaded *.tmp files, then puts them in place.
accept_downloads() {
  local f want got
  if [[ -n "${TEAMVAULT_RAW_BASE:-}" ]] || ! release_has_checksums; then
    [[ "$VERIFY_SIGNATURE" != "1" ]] ||
      abort_download "Für ${REPO_REF} von ${RAW_BASE} gibt es keine Signaturen."
    echo "    Hinweis: Für ${REPO_REF} von dieser Quelle gibt es keine Prüfsummen."
  else
    curl -fsSL "${RELEASE_URL}/SHA256SUMS.docker" -o SHA256SUMS.docker ||
      abort_download "Prüfsummen von ${REPO_REF} nicht abrufbar. Wird das Release gerade erst gebaut?"
    if [[ "$VERIFY_SIGNATURE" == "1" ]]; then
      for f in sig pem; do
        curl -fsSL "${RELEASE_URL}/SHA256SUMS.docker.${f}" -o "SHA256SUMS.docker.${f}" ||
          abort_download "Signatur von ${REPO_REF} nicht abrufbar."
      done
      cosign verify-blob SHA256SUMS.docker --signature SHA256SUMS.docker.sig --certificate SHA256SUMS.docker.pem \
        --certificate-identity "$SIGNER" --certificate-oidc-issuer "$ISSUER" ||
        abort_download "Die Signatur der Prüfsummen ist ungültig."
    fi
    for f in docker-compose.yml .env.example; do
      want="$(awk -v name="$f" '$2 == name { print $1; exit }' SHA256SUMS.docker)"
      got="$(sha256_of "${f}.tmp")"
      [[ -n "$want" && "$got" == "$want" ]] || abort_download "Prüfsumme von ${f} stimmt nicht."
    done
    rm -f SHA256SUMS.docker SHA256SUMS.docker.sig SHA256SUMS.docker.pem
    echo "    Prüfsummen stimmen."
    if [[ "$VERIFY_SIGNATURE" == "1" ]]; then
      verify_image
    fi
  fi
  mv docker-compose.yml.tmp docker-compose.yml
  mv .env.example.tmp .env.example
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{ print $1 }'
  else
    shasum -a 256 "$1" | awk '{ print $1 }'
  fi
}

# Checks exactly the image that was pulled, not whatever the tag points to now.
verify_image() {
  local tag="ghcr.io/timux/teamvault:${REPO_REF#v}" refs ref
  docker pull "$tag" || abort_download "Image konnte nicht geladen werden."
  refs="$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$tag")" ||
    abort_download "Image-Digest fehlt."
  ref="$(printf '%s\n' "$refs" | grep -E '^ghcr[.]io/timux/teamvault@sha256:[0-9a-f]{64}$' || true)"
  [[ "$ref" =~ ^ghcr[.]io/timux/teamvault@sha256:[0-9a-f]{64}$ ]] ||
    abort_download "Kein eindeutiger Image-Digest."
  cosign verify "$ref" --certificate-identity "$SIGNER" --certificate-oidc-issuer "$ISSUER" >/dev/null ||
    abort_download "Die Signatur des Images ist ungültig."
  VERIFIED_IMAGE="$ref"
  echo "==> Signatur des Images stimmt. Geprüfte Version: $REPO_REF ($ref)"
}

# Keyfile must be readable by container user (distroless nonroot = UID 65532).
# Keep secrets/ at 700 so other host users cannot traverse to the file.
rand_key() {
  local out="$1" dir
  dir="$(dirname "$out")"
  mkdir -m 700 -p "$dir"
  chmod 700 "$dir"
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -out "$out" 48
  else
    head -c 48 /dev/urandom >"$out"
  fi
  chmod 644 "$out"
}

# Repair perms if an older install left the key at 600 (restart loop).
ensure_key_readable() {
  local out="$1" dir
  dir="$(dirname "$out")"
  [[ -d "$dir" ]] && chmod 700 "$dir"
  if [[ -f "$out" ]]; then
    chmod 644 "$out"
  fi
}

# Full source tree only when building the image locally.
ensure_source_for_build() {
  need git
  if [[ -f Dockerfile ]] && [[ -f docker-compose.build.yml ]]; then
    if [[ -d .git ]]; then
      echo "==> Quellcode vorhanden — aktualisiere ($REPO_REF) …"
      git fetch --depth 1 origin "$REPO_REF"
      git checkout --force -B "$REPO_REF" FETCH_HEAD
    fi
    return 0
  fi
  if [[ -f docker-compose.yml ]] || [[ -f .env ]] || [[ -d secrets ]]; then
    echo "TEAMVAULT_BUILD=1 braucht den Quellcode (Dockerfile)." >&2
    echo "Dieses Verzeichnis ist eine Slim-Installation (nur Compose)." >&2
    echo "Entweder anderes TEAMVAULT_DIR wählen oder:" >&2
    echo "  git clone --depth 1 --branch ${REPO_REF} ${REPO_URL} && cd TeamVault && TEAMVAULT_BUILD=1 …" >&2
    exit 1
  fi
  echo "==> TEAMVAULT_BUILD=1 — klone Quellcode für lokalen Image-Build …"
  local parent tmp
  parent="$(dirname "$DEST")"
  mkdir -p "$parent"
  tmp="$(mktemp -d "${parent}/teamvault-src.XXXXXX")"
  git clone --depth 1 --branch "$REPO_REF" "$REPO_URL" "$tmp"
  shopt -s dotglob nullglob
  mv "$tmp"/* "$DEST"/
  shopt -u dotglob nullglob
  rmdir "$tmp" 2>/dev/null || rm -rf "$tmp"
}

need curl
need docker
if [[ "$VERIFY_SIGNATURE" == "1" ]]; then
  need cosign
  if [[ "$FORCE_BUILD" == "1" ]]; then
    echo "TEAMVAULT_VERIFY_SIGNATURE=1 passt nicht zu TEAMVAULT_BUILD=1 (eigenes Image)." >&2
    exit 1
  fi
fi
if ! docker compose version >/dev/null 2>&1; then
  echo "Fehlt: Docker Compose v2 (docker compose)." >&2
  exit 1
fi

echo "==> TeamVault Docker-Installation"
DEST="$(prompt_install_dir "$DEFAULT_DIR")"
echo "    Ziel: $DEST (ohne vollständigen Repo-Clone)"
echo "    Ref:  $REPO_REF"

mkdir -p "$DEST"
cd "$DEST"

if [[ "$FORCE_BUILD" == "1" ]]; then
  ensure_source_for_build
else
  echo "==> Lade Docker-Dateien (${RAW_BASE}) …"
  fetch_raw "docker-compose.yml" "docker-compose.yml"
  fetch_raw ".env.example" ".env.example"
  accept_downloads
  if [[ "$VERIFY_SIGNATURE" == "1" ]]; then
    IMAGE="$VERIFIED_IMAGE"
  elif [[ "$REPO_REF" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    IMAGE="ghcr.io/timux/teamvault:${REPO_REF#v}"
  else
    IMAGE="$(sed -n 's/^TEAMVAULT_IMAGE=//p' .env.example | tr -d '\r')"
    if [[ ! "$IMAGE" =~ ^ghcr\.io/timux/teamvault@sha256:[0-9a-f]{64}$ ]]; then
      echo "Kein fester Image-Digest. Bitte TEAMVAULT_REF auf ein Release setzen." >&2
      exit 1
    fi
  fi
fi

PORT="$(resolve_port)"
echo "==> Host-Port: ${PORT}"

KEY_HOST="./secrets/teamvault_unlock"
if [[ ! -f "$KEY_HOST" ]]; then
  echo "==> Erzeuge Unlock-Keyfile ($KEY_HOST) …"
  rand_key "$KEY_HOST"
  echo "    WICHTIG: Keyfile getrennt sichern — ohne Key keine Config."
else
  echo "==> Unlock-Keyfile vorhanden — stelle Container-Leserechte sicher."
  ensure_key_readable "$KEY_HOST"
fi

if [[ ! -f .env ]]; then
  echo "==> Schreibe .env …"
  if [[ -f .env.example ]]; then
    cp .env.example .env
  else
    cat >.env <<EOF
TEAMVAULT_PUBLISH_PORT=${PORT}
TEAMVAULT_UNLOCK_KEY_HOST=${KEY_HOST}
TEAMVAULT_IMAGE=${IMAGE}
TEAMVAULT_PULL_POLICY=missing
EOF
  fi
fi

set_env_key "TEAMVAULT_PUBLISH_PORT" "${PORT}"
# Installations before the setting existed published the port on all addresses.
BIND_NOTE=0
if ! grep -q '^TEAMVAULT_PUBLISH_BIND=' .env; then
  set_env_key "TEAMVAULT_PUBLISH_BIND" "127.0.0.1"
  BIND_NOTE=1
fi
set_env_key "TEAMVAULT_UNLOCK_KEY_HOST" "${KEY_HOST}"

echo "==> Starte Container …"
COMPOSE=(docker compose -f docker-compose.yml)
if [[ "$FORCE_BUILD" == "1" ]]; then
  echo "==> TEAMVAULT_BUILD=1 — lokaler Build via docker-compose.build.yml"
  set_env_key "TEAMVAULT_IMAGE" "teamvault:local"
  COMPOSE+=(-f docker-compose.build.yml)
  "${COMPOSE[@]}" up -d --build
else
  set_env_key "TEAMVAULT_IMAGE" "$IMAGE"
  export TEAMVAULT_IMAGE="$IMAGE"
  if ! "${COMPOSE[@]}" pull; then
    echo "" >&2
    echo "GHCR-Pull fehlgeschlagen." >&2
    echo "  • Package öffentlich? Sonst: docker login ghcr.io" >&2
    echo "  • Oder lokal bauen: TEAMVAULT_BUILD=1 (klont dann den Quellcode)" >&2
    exit 1
  fi
  "${COMPOSE[@]}" up -d
fi

echo ""
echo "Fertig. Browser öffnen:"
echo "  http://127.0.0.1:${PORT}/setup"
echo ""
if [[ "$BIND_NOTE" == "1" ]]; then
  echo "ACHTUNG: Der Port ist jetzt nur noch auf diesem Rechner erreichbar (127.0.0.1)."
  echo "  Läuft der HTTPS-Proxy auf einem anderen Rechner, in ${DEST}/.env"
  echo "  TEAMVAULT_PUBLISH_BIND=<Adresse dieses Rechners> setzen und"
  echo "  docker compose up -d ausführen."
  echo ""
fi
echo "Für den Zugriff aus dem Netz einen Reverse Proxy mit HTTPS davorschalten."
echo ""
echo "Daten:      Docker-Volumes teamvault_data und teamvault_backups"
echo "Unlock-Key: ${DEST}/${KEY_HOST#./}"
echo "Konfig:     ${DEST}/.env"
echo "Compose:    ${DEST}/docker-compose.yml"
echo ""
echo "Stoppen:  cd ${DEST} && docker compose down"
echo "Logs:     cd ${DEST} && docker compose logs -f"
echo "Update:   gleichen One-Liner erneut ausführen (zieht Compose + Image)"
echo "Doku:     https://github.com/TimUx/TeamVault/blob/main/docs/install-guide.md"
