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
case "${url##*/}" in
  SHA256SUMS.docker)
    [[ "${STUB_SUMS:-ok}" != "missing" ]] || exit 22
    (cd "$STUB_ROOT" && sha256sum docker-compose.yml .env.example) >"$out" ;;
  SHA256SUMS.docker.*) echo x >"$out" ;;
  *)
    cp "$STUB_ROOT/${url##*/}" "$out"
    [[ "${STUB_SUMS:-ok}" != "tampered" || "$url" != */docker-compose.yml ]] || echo "# x" >>"$out" ;;
esac
STUB
cat >"$T/bin/docker" <<'STUB'
#!/usr/bin/env bash
if [[ "$1 $2" == "image inspect" ]]; then
  echo "other.example/teamvault@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  case "${STUB_DIGEST:-ok}" in
    missing) ;;
    ambiguous) printf 'ghcr.io/timux/teamvault@sha256:%064d\n' 1 2 ;;
    *) echo "ghcr.io/timux/teamvault@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" ;;
  esac
fi
[[ -z "${STUB_LOG:-}" ]] || echo "docker $*" >>"$STUB_LOG"
STUB
cat >"$T/bin/cosign" <<'STUB'
#!/usr/bin/env bash
echo "cosign $*" >>"$STUB_LOG"
[[ "$1" != "${STUB_BAD_SIGNATURE:-}" ]]
STUB
chmod +x "$T/bin/curl" "$T/bin/docker" "$T/bin/cosign"

# name, latest tag from the API, TEAMVAULT_REF, expected ref, expected image tag
check() {
  local dir="$T/$1" log="$T/$1.log" image
  : >"$log"
  env PATH="$T/bin:$PATH" STUB_ROOT="$ROOT" STUB_LOG="$log" STUB_TAG="$2" TEAMVAULT_REF="$3" \
    TEAMVAULT_DIR="$dir" TEAMVAULT_BUILD=0 bash scripts/install-docker.sh >"$T/$1.out" </dev/null ||
    { cat "$T/$1.out"; echo "FAIL $1: installer aborted"; exit 1; }
  image="$(grep '^TEAMVAULT_IMAGE=' "$dir/.env")"
  if [[ "$image" != "TEAMVAULT_IMAGE=ghcr.io/timux/teamvault$5" ]] || ! grep -q "/TeamVault/$4/docker-compose.yml$" "$log"; then
    echo "FAIL $1: $image, $(cat "$log")"
    exit 1
  fi
  echo "ok   $1"
}
pin_signed="@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
check latest-release v9.8.7 "" v9.8.7 "$pin_signed"
grep -q "^cosign verify " "$T/latest-release.log"
TEAMVAULT_VERIFY_SIGNATURE=0 check pinned-ref v9.8.7 v1.2.3 v1.2.3 :1.2.3
pin="$(sed -n 's|^TEAMVAULT_IMAGE=ghcr.io/timux/teamvault||p' .env.example)"
[[ "$pin" =~ ^@sha256:[a-f0-9]{64}$ ]]
grep -Fq "ghcr.io/timux/teamvault$pin" docker-compose.yml
TEAMVAULT_VERIFY_SIGNATURE=0 check branch v9.8.7 main main "$pin"


# Update of an installation from before TEAMVAULT_PUBLISH_BIND: local port, with a note.
old="$T/update"
mkdir -p "$old"
printf 'TEAMVAULT_PUBLISH_PORT=18080\nTEAMVAULT_IMAGE=x\n' >"$old/.env"
check update v9.8.7 "" v9.8.7 "$pin_signed"
grep -q '^TEAMVAULT_PUBLISH_BIND=127.0.0.1$' "$old/.env" && grep -q "ACHTUNG" "$T/update.out" ||
  { echo "FAIL update: port binding"; exit 1; }
# A chosen address survives the next run, without the note.
sed -i 's/^TEAMVAULT_PUBLISH_BIND=.*/TEAMVAULT_PUBLISH_BIND=192.0.2.7/' "$old/.env"
check update v9.8.7 "" v9.8.7 "$pin_signed"
grep -q '^TEAMVAULT_PUBLISH_BIND=192.0.2.7$' "$old/.env" && ! grep -q "ACHTUNG" "$T/update.out" ||
  { echo "FAIL update: chosen address"; exit 1; }

# Checksums and signatures. Nothing may be replaced or started when they are wrong.
refused() {
  local dir="$T/refused" log="$T/refused.log"
  mkdir -p "$dir"
  echo old >"$dir/docker-compose.yml"
  : >"$log"
  if env PATH="$T/bin:$PATH" STUB_ROOT="$ROOT" STUB_LOG="$log" STUB_TAG=v9.8.7 TEAMVAULT_DIR="$dir" "${@:3}" \
    bash scripts/install-docker.sh >"$T/refused.out" 2>&1 </dev/null; then
    echo "FAIL $1: accepted"; exit 1
  fi
  if ! grep -q "$2" "$T/refused.out" || grep -q "docker compose .* up" "$log" || ls "$dir"/*.tmp >/dev/null 2>&1; then
    cat "$T/refused.out"; echo "FAIL $1"; exit 1
  fi
  echo "ok   $1"
}
refused tampered-file "Prüfsumme von docker-compose.yml" STUB_SUMS=tampered
[[ "$(cat "$T/refused/docker-compose.yml")" == old ]] || { echo "FAIL: file replaced"; exit 1; }
refused no-checksums "nicht abrufbar" STUB_SUMS=missing
refused bad-signature "Signatur der Prüfsummen" TEAMVAULT_VERIFY_SIGNATURE=1 STUB_BAD_SIGNATURE=verify-blob
refused unsigned-branch "keine Signaturen" TEAMVAULT_VERIFY_SIGNATURE=1 TEAMVAULT_REF=main
refused api-down "keine Signaturen" STUB_TAG=""
refused invalid-flag "0 oder 1" TEAMVAULT_VERIFY_SIGNATURE=typo
refused missing-digest "eindeutiger Image-Digest" STUB_DIGEST=missing
refused ambiguous-digest "eindeutiger Image-Digest" STUB_DIGEST=ambiguous
refused bad-image "Signatur des Images" STUB_BAD_SIGNATURE=verify
[[ "$(cat "$T/refused/docker-compose.yml")" == old ]] || { echo "FAIL: replaced before image verification"; exit 1; }
TEAMVAULT_VERIFY_SIGNATURE=1 check signed v9.8.7 "" v9.8.7 "$pin_signed"
grep -q "^cosign verify ghcr.io/timux/teamvault@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa .*release.yml@refs/tags/v9.8.7 " "$T/signed.log" ||
  { echo "FAIL signed: image not checked"; exit 1; }
grep -q "Prüfsummen stimmen" "$T/latest-release.out" && grep -q "keine Prüfsummen" "$T/pinned-ref.out" ||
  { echo "FAIL: checksum note"; exit 1; }

if grep -nE 'teamvault:[0-9]+\.[0-9]|"v[0-9]+\.[0-9]+\.[0-9]+"' docker-compose.yml .env.example scripts/install-docker.sh scripts/install-docker.ps1; then
  echo "FAIL: hard-coded version"
  exit 1
fi
echo "ok   no hard-coded version"
