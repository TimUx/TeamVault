#!/usr/bin/env bash
# Runs the installers for tvcli and the server binary with a stubbed curl. A file
# that does not match its checksum must not be installed.
# Usage: bash scripts/test-install-downloads.sh
set -euo pipefail
cd "$(dirname "$0")/.."
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin" "$T/www" "$T/home/.local/bin"
cat >"$T/bin/curl" <<'STUB'
#!/usr/bin/env bash
url="" out=""
while [[ $# -gt 0 ]]; do
  case "$1" in -o) out="$2"; shift ;; http*) url="$1" ;; esac
  shift
done
file="$STUB_WWW/${url##*/}"
[[ "$url" != https://api.github.com/* ]] || file="$STUB_WWW/latest"
[[ -f "$file" ]] || exit 22
if [[ -n "$out" ]]; then cp "$file" "$out"; else cat "$file"; fi
STUB
chmod +x "$T/bin/curl"
DEST="$T/home/.local/bin/tvcli"
for name in tvcli-linux-amd64 tvcli-linux-arm64; do printf '#!/bin/sh\necho new\n' >"$T/www/$name"; done
(cd "$T/www" && sha256sum tvcli-* >SHA256SUMS)
GOOD="$(sha256sum "$T/www/tvcli-linux-amd64" | awk '{ print $1 }')"

# name, "new" or "old": what is installed afterwards; then environment
check() {
  local name="$1" want="$2" code=0
  printf '#!/bin/sh\necho old\n' >"$DEST"; chmod +x "$DEST"
  env PATH="$T/bin:$PATH" HOME="$T/home" STUB_WWW="$T/www" TEAMVAULT_URL=https://vault.example "${@:3}" \
    bash web/static/help/install/tvcli.sh >"$T/out" 2>&1 </dev/null || code=$?
  if [[ "$("$DEST")" != "$want" ]] || { [[ "$want" == old ]] && [[ "$code" == 0 ]]; }; then
    cat "$T/out"; echo "FAIL $name"; exit 1
  fi
  echo "ok   $name"
}
check matching new
check own-checksum new TEAMVAULT_SHA256="${GOOD^^}"
check wrong-own-checksum old TEAMVAULT_SHA256="${GOOD//[0-9]/0}"
for name in tvcli-linux-amd64 tvcli-linux-arm64; do echo "# changed" >>"$T/www/$name"; done
check changed-file old
: >"$T/www/SHA256SUMS"
check not-listed old
rm "$T/www/SHA256SUMS"
check no-checksums old

# Server binary of the newest release
rm -rf "$T/www"; mkdir "$T/www"
echo '  "tag_name": "v9.8.7",' >"$T/www/latest"
cp .env.example "$T/www/"
for name in teamvault-linux-amd64 teamvault-linux-arm64; do echo new >"$T/www/$name"; done
(cd "$T/www" && sha256sum teamvault-* >SHA256SUMS)
server() {
  local name="$1" want="$2" code=0 dir="$T/$1"
  env PATH="$T/bin:$PATH" HOME="$T/home" STUB_WWW="$T/www" TEAMVAULT_DIR="$dir" TEAMVAULT_SKIP_RUN=1 \
    bash scripts/install-go.sh >"$T/out" 2>&1 </dev/null || code=$?
  if [[ "$want" == ok && ( "$code" != 0 || ! -x "$dir/bin/teamvault" ) ]] ||
    [[ "$want" == refused && ( "$code" == 0 || -n "$(ls "$dir/bin")" ) ]]; then
    cat "$T/out"; echo "FAIL $name"; exit 1
  fi
  echo "ok   $name"
}
server server-matching ok
for name in teamvault-linux-amd64 teamvault-linux-arm64; do echo changed >"$T/www/$name"; done
server server-changed-file refused
rm "$T/www/SHA256SUMS"
server server-no-checksums refused
