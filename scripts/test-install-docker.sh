#!/usr/bin/env bash
# Runs install-docker.sh with stubbed curl/docker and checks which release it
# picks. No network, no container. Usage: bash scripts/test-install-docker.sh
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
mkdir "$T/bin"

cat >"$T/bin/curl" <<'STUB'
#!/usr/bin/env bash
url="" out=""
while [[ $# -gt 0 ]]; do
  case "$1" in -o) out="$2"; shift ;; http*) url="$1" ;; esac
  shift
done
if [[ "$url" == https://api.github.com/* ]]; then
  [[ -n "${STUB_TAG:-}" ]] || exit 22
  printf '{\n  "tag_name": "%s",\n  "name": "x"\n}\n' "$STUB_TAG"
  exit 0
fi
echo "$url" >>"$STUB_LOG"
cp "$STUB_ROOT/${url##*/}" "$out"
STUB
printf '#!/usr/bin/env bash\nexit 0\n' >"$T/bin/docker"
chmod +x "$T/bin/curl" "$T/bin/docker"

# name, latest tag from the API, TEAMVAULT_REF, expected ref, expected image tag
check() {
  local dir="$T/$1" log="$T/$1.log" image
  : >"$log"
  env PATH="$T/bin:$PATH" STUB_ROOT="$ROOT" STUB_LOG="$log" STUB_TAG="$2" TEAMVAULT_REF="$3" \
    TEAMVAULT_DIR="$dir" TEAMVAULT_BUILD=0 bash scripts/install-docker.sh >"$T/$1.out" </dev/null ||
    { cat "$T/$1.out"; echo "FAIL $1: installer aborted"; exit 1; }
  image="$(grep '^TEAMVAULT_IMAGE=' "$dir/.env")"
  if [[ "$image" != "TEAMVAULT_IMAGE=ghcr.io/timux/teamvault:$5" ]] || ! grep -q "/TeamVault/$4/docker-compose.yml$" "$log"; then
    echo "FAIL $1: $image, $(cat "$log")"
    exit 1
  fi
  echo "ok   $1"
}
check latest-release v9.8.7 "" v9.8.7 9.8.7
check pinned-ref v9.8.7 v1.2.3 v1.2.3 1.2.3
check branch v9.8.7 main main latest
check api-down "" "" main latest

# Update of an installation from before TEAMVAULT_PUBLISH_BIND: local port, with a note.
old="$T/update"
mkdir -p "$old"
printf 'TEAMVAULT_PUBLISH_PORT=18080\nTEAMVAULT_IMAGE=x\n' >"$old/.env"
check update v9.8.7 "" v9.8.7 9.8.7
grep -q '^TEAMVAULT_PUBLISH_BIND=127.0.0.1$' "$old/.env" && grep -q "ACHTUNG" "$T/update.out" ||
  { echo "FAIL update: port binding"; exit 1; }
# A chosen address survives the next run, without the note.
sed -i 's/^TEAMVAULT_PUBLISH_BIND=.*/TEAMVAULT_PUBLISH_BIND=192.0.2.7/' "$old/.env"
check update v9.8.7 "" v9.8.7 9.8.7
grep -q '^TEAMVAULT_PUBLISH_BIND=192.0.2.7$' "$old/.env" && ! grep -q "ACHTUNG" "$T/update.out" ||
  { echo "FAIL update: chosen address"; exit 1; }

if grep -nE 'teamvault:[0-9]+\.[0-9]|"v[0-9]+\.[0-9]+\.[0-9]+"' docker-compose.yml .env.example scripts/install-docker.sh scripts/install-docker.ps1; then
  echo "FAIL: hard-coded version"
  exit 1
fi
echo "ok   no hard-coded version"
