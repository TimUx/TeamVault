# TeamVault — Docker one-liner installer (Compose + GHCR only; no full git clone)
#
#   irm https://raw.githubusercontent.com/TimUx/TeamVault/main/scripts/install-docker.ps1 | iex
#
# Optional:
#   $env:TEAMVAULT_DIR = "D:\teamvault"   # skips path prompt when set
#   $env:TEAMVAULT_REF = "<release-tag>"   # default: latest signed release required
#   $env:TEAMVAULT_PORT = "9090"   # optional pin; default = first free from 8080
#   $env:TEAMVAULT_BUILD = "1"     # local build (clones full repo)
#   $env:TEAMVAULT_VERIFY_SIGNATURE = "0"   # development only, skip signature checks

$ErrorActionPreference = "Stop"

# Never hard-code a version here: old releases and images get cleaned up.
function Get-LatestRelease {
  try {
    $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/TimUx/TeamVault/releases/latest"
    if ($rel.tag_name) { return $rel.tag_name }
  } catch { }
  return "main"
}

$RepoRef = if ($env:TEAMVAULT_REF) { $env:TEAMVAULT_REF } else { Get-LatestRelease }
$Image = "teamvault:local"
$ForceBuild = $env:TEAMVAULT_BUILD -eq "1"
$RawBase = if ($env:TEAMVAULT_RAW_BASE) { $env:TEAMVAULT_RAW_BASE } else { "https://raw.githubusercontent.com/TimUx/TeamVault/$RepoRef" }
if ($env:TEAMVAULT_VERIFY_SIGNATURE -and $env:TEAMVAULT_VERIFY_SIGNATURE -notin @("0", "1")) {
  throw "TEAMVAULT_VERIFY_SIGNATURE muss 0 oder 1 sein."
}
$VerifySignature = if ($env:TEAMVAULT_VERIFY_SIGNATURE) { $env:TEAMVAULT_VERIFY_SIGNATURE -eq "1" } else { -not $ForceBuild }
if (-not $VerifySignature) { Write-Warning "Signaturprüfung ausgeschaltet." }
$ReleaseUrl = "https://github.com/TimUx/TeamVault/releases/download/$RepoRef"
$SignedBy = @(
  "--certificate-identity", "https://github.com/TimUx/TeamVault/.github/workflows/release.yml@refs/tags/$RepoRef"
  "--certificate-oidc-issuer", "https://token.actions.githubusercontent.com"
)
$RepoUrl = if ($env:TEAMVAULT_REPO) { $env:TEAMVAULT_REPO } else { "https://github.com/TimUx/TeamVault.git" }
$DefaultDir = Join-Path $env:USERPROFILE "teamvault"

function Need-Cmd([string]$Name) {
  if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) {
    throw "Fehlt: $Name — bitte installieren und erneut ausführen."
  }
}

function Prompt-InstallDir([string]$Default) {
  if ($env:TEAMVAULT_DIR) {
    return [IO.Path]::GetFullPath($env:TEAMVAULT_DIR)
  }
  Write-Host ""
  $reply = Read-Host "Installationspfad [$Default]"
  if ([string]::IsNullOrWhiteSpace($reply)) {
    $reply = $Default
  }
  $reply = $reply.Trim()
  if ($reply.StartsWith("~")) {
    $reply = Join-Path $env:USERPROFILE $reply.Substring(1).TrimStart("\", "/")
  }
  return [IO.Path]::GetFullPath($reply)
}

function Test-PortInUse([int]$Port) {
  try {
    $listeners = Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue
    if ($listeners) { return $true }
  } catch { }
  try {
    $client = New-Object System.Net.Sockets.TcpClient
    $iar = $client.BeginConnect("127.0.0.1", $Port, $null, $null)
    $ok = $iar.AsyncWaitHandle.WaitOne(200)
    if ($ok -and $client.Connected) {
      $client.Close()
      return $true
    }
    $client.Close()
  } catch { }
  return $false
}

function Find-FreePort([int]$Start) {
  for ($p = $Start; $p -lt ($Start + 100); $p++) {
    if (-not (Test-PortInUse $p)) { return $p }
  }
  throw "Kein freier Host-Port im Bereich $Start–$($Start + 99)."
}

function Resolve-Port {
  if ($env:TEAMVAULT_PORT) {
    $forced = [int]$env:TEAMVAULT_PORT
    if (Test-PortInUse $forced) {
      throw "Port $forced ist belegt. Anderen Port setzen: `$env:TEAMVAULT_PORT=…"
    }
    return $forced
  }
  $preferred = 8080
  if (Test-Path ".env") {
    $line = Get-Content ".env" | Where-Object { $_ -match '^TEAMVAULT_PUBLISH_PORT=' } | Select-Object -First 1
    if ($line) {
      $existing = ($line -split '=', 2)[1].Trim().Trim('"').Trim("'")
      if ($existing -match '^\d+$') {
        $n = [int]$existing
        if (-not (Test-PortInUse $n)) { return $n }
        $preferred = $n
      }
    }
  }
  $picked = Find-FreePort $preferred
  if ($picked -ne 8080) {
    Write-Host "==> Verwende freien Host-Port $picked"
  }
  return $picked
}

function Set-EnvKey([string]$File, [string]$Key, [string]$Value) {
  $lines = @()
  if (Test-Path $File) { $lines = Get-Content $File }
  $found = $false
  $out = foreach ($line in $lines) {
    if ($line -match ("^" + [regex]::Escape($Key) + "=")) {
      $found = $true
      "$Key=$Value"
    } else {
      $line
    }
  }
  if (-not $found) { $out = @($out) + "$Key=$Value" }
  Set-Content -Encoding ascii -Path $File -Value $out
}

function Fetch-Raw([string]$Rel, [string]$Out) {
  $url = "$RawBase/$Rel"
  Write-Host "    ← $Rel"
  Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile "$Out.tmp"
}

# Releases after 1.6.11 publish checksums and signatures for these files.
function Test-ReleaseHasChecksums {
  return ($RepoRef -match '^v(\d+\.\d+\.\d+)$') -and ([version]$Matches[1] -gt [version]"1.6.11")
}

# Checks the downloaded *.tmp files, then puts them in place.
function Accept-Downloads {
  $files = @("docker-compose.yml", ".env.example")
  $sums = "SHA256SUMS.docker"
  try {
    if ($env:TEAMVAULT_RAW_BASE -or -not (Test-ReleaseHasChecksums)) {
      if ($VerifySignature) { throw "Für $RepoRef von $RawBase gibt es keine Signaturen. Nichts geändert." }
      Write-Host "    Hinweis: Für $RepoRef von dieser Quelle gibt es keine Prüfsummen."
    } else {
      try {
        Invoke-WebRequest -UseBasicParsing -Uri "$ReleaseUrl/$sums" -OutFile $sums
        if ($VerifySignature) {
          foreach ($ext in "sig", "pem") {
            Invoke-WebRequest -UseBasicParsing -Uri "$ReleaseUrl/$sums.$ext" -OutFile "$sums.$ext"
          }
        }
      } catch {
        throw "Prüfsummen von $RepoRef nicht abrufbar. Wird das Release gerade erst gebaut? Nichts geändert."
      }
      if ($VerifySignature) {
        & cosign verify-blob $sums --signature "$sums.sig" --certificate "$sums.pem" @SignedBy
        if ($LASTEXITCODE -ne 0) { throw "Die Signatur der Prüfsummen ist ungültig. Nichts geändert." }
      }
      foreach ($f in $files) {
        $want = ""
        foreach ($line in Get-Content $sums) {
          $parts = $line -split '\s+', 2
          if ($parts.Count -eq 2 -and $parts[1] -eq $f) { $want = $parts[0] }
        }
        $got = (Get-FileHash -Path "$f.tmp" -Algorithm SHA256).Hash
        if (-not $want -or $got -ne $want) { throw "Prüfsumme von $f stimmt nicht. Nichts geändert." }
      }
      Write-Host "    Prüfsummen stimmen."
    }
    if ($VerifySignature) { Confirm-Image }
    foreach ($f in $files) { Move-Item -Force "$f.tmp" $f }
  } finally {
    Remove-Item -Force -ErrorAction SilentlyContinue "docker-compose.yml.tmp", ".env.example.tmp", $sums, "$sums.sig", "$sums.pem"
  }
}

# Checks exactly the image that was pulled, not whatever the tag points to now.
function Confirm-Image {
  $tag = "ghcr.io/timux/teamvault:" + $RepoRef.Substring(1)
  & docker pull $tag | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "Image konnte nicht geladen werden." }
  $refs = & docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' $tag
  if ($LASTEXITCODE -ne 0) { throw "Image-Digest fehlt." }
  $valid = @($refs | Where-Object { $_ -cmatch '^ghcr\.io/timux/teamvault@sha256:[0-9a-f]{64}$' })
  if ($valid.Count -ne 1) { throw "Kein eindeutiger Image-Digest." }
  $ref = $valid[0]
  & cosign verify $ref @SignedBy | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "Die Signatur des Images ist ungültig. Der Container wurde nicht gestartet." }
  if ($env:TEAMVAULT_IMAGE -and $env:TEAMVAULT_IMAGE -cne $ref) {
    throw "TEAMVAULT_IMAGE in der Shell weicht vom geprüften Digest ab. Nichts geändert."
  }
  $script:VerifiedImage = $ref
  Write-Host "==> Signatur des Images stimmt. Geprüfte Version: $RepoRef ($ref)"
}

function Ensure-SourceForBuild {
  Need-Cmd git
  if ((Test-Path "Dockerfile") -and (Test-Path "docker-compose.build.yml")) {
    if (Test-Path ".git") {
      Write-Host "==> Quellcode vorhanden — aktualisiere ($RepoRef) …"
      git fetch --depth 1 origin $RepoRef
      git checkout --force -B $RepoRef FETCH_HEAD
    }
    return
  }
  if ((Test-Path "docker-compose.yml") -or (Test-Path ".env") -or (Test-Path "secrets")) {
    throw @"
TEAMVAULT_BUILD=1 braucht den Quellcode (Dockerfile).
Dieses Verzeichnis ist eine Slim-Installation (nur Compose).
Anderes TEAMVAULT_DIR wählen oder Repo klonen und dort TEAMVAULT_BUILD=1 setzen.
"@
  }
  Write-Host "==> TEAMVAULT_BUILD=1 — klone Quellcode für lokalen Image-Build …"
  $parent = Split-Path -Parent $Dest
  if ($parent -and -not (Test-Path $parent)) {
    New-Item -ItemType Directory -Force -Path $parent | Out-Null
  }
  $tmp = Join-Path $parent ("teamvault-src-" + [guid]::NewGuid().ToString("n").Substring(0, 8))
  git clone --depth 1 --branch $RepoRef $RepoUrl $tmp
  Get-ChildItem -Force $tmp | ForEach-Object {
    Move-Item -Force $_.FullName (Join-Path $Dest $_.Name)
  }
  Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}

Need-Cmd docker
docker compose version | Out-Null
if ($VerifySignature) {
  Need-Cmd cosign
  if ($ForceBuild) { throw "TEAMVAULT_VERIFY_SIGNATURE=1 passt nicht zu TEAMVAULT_BUILD=1 (eigenes Image)." }
}

Write-Host "==> TeamVault Docker-Installation"
$Dest = Prompt-InstallDir $DefaultDir
Write-Host "    Ziel: $Dest (ohne vollständigen Repo-Clone)"
Write-Host "    Ref:  $RepoRef"

if (-not (Test-Path $Dest)) {
  New-Item -ItemType Directory -Force -Path $Dest | Out-Null
}
Set-Location $Dest

if ($ForceBuild) {
  Ensure-SourceForBuild
} else {
  Write-Host "==> Lade Docker-Dateien ($RawBase) …"
  Fetch-Raw "docker-compose.yml" "docker-compose.yml"
  Fetch-Raw ".env.example" ".env.example"
  Accept-Downloads
  if ($VerifySignature) {
    $Image = $script:VerifiedImage
  } elseif ($RepoRef -match '^v(\d+\.\d+\.\d+)$') {
    $Image = "ghcr.io/timux/teamvault:$($Matches[1])"
  } else {
    $Image = (Get-Content ".env.example" | Where-Object { $_ -match '^TEAMVAULT_IMAGE=' }) -replace '^TEAMVAULT_IMAGE=', ''
    if ($Image -isnot [string] -or $Image -cnotmatch '^ghcr\.io/timux/teamvault@sha256:[0-9a-f]{64}$') {
      throw "Kein fester Image-Digest. Bitte TEAMVAULT_REF auf ein Release setzen."
    }
  }
}

$Port = Resolve-Port
Write-Host "==> Host-Port: $Port"

$KeyRel = "secrets\teamvault_unlock"
$KeyFull = Join-Path (Get-Location) $KeyRel
if (-not (Test-Path $KeyFull)) {
  Write-Host "==> Erzeuge Unlock-Keyfile ($KeyRel) …"
  New-Item -ItemType Directory -Force -Path "secrets" | Out-Null
  $bytes = New-Object byte[] 48
  [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
  [IO.File]::WriteAllBytes($KeyFull, $bytes)
  Write-Host "    WICHTIG: Keyfile getrennt sichern — ohne Key keine Config."
} else {
  Write-Host "==> Unlock-Keyfile vorhanden — belasse unverändert."
}
# Linux container UID 65532 must read the bind mount. On WSL paths, fix mode; on
# native Windows mounts Docker Desktop usually maps the file as world-readable.
if (Get-Command wsl -ErrorAction SilentlyContinue) {
  $wslPath = (wsl wslpath -a $KeyFull 2>$null)
  if ($wslPath) {
    wsl chmod 700 (Split-Path $wslPath -Parent) 2>$null
    wsl chmod 644 $wslPath 2>$null
  }
}

if (-not (Test-Path ".env")) {
  Write-Host "==> Schreibe .env …"
  if (Test-Path ".env.example") {
    Copy-Item ".env.example" ".env"
  } else {
    @(
      "TEAMVAULT_PUBLISH_PORT=$Port"
      "TEAMVAULT_UNLOCK_KEY_HOST=./secrets/teamvault_unlock"
      "TEAMVAULT_IMAGE=$Image"
      "TEAMVAULT_PULL_POLICY=missing"
    ) | Set-Content -Encoding ascii ".env"
  }
}
Set-EnvKey ".env" "TEAMVAULT_PUBLISH_PORT" "$Port"
# Installations before the setting existed published the port on all addresses.
$BindNote = -not (Get-Content ".env" | Where-Object { $_ -match '^TEAMVAULT_PUBLISH_BIND=' })
if ($BindNote) { Set-EnvKey ".env" "TEAMVAULT_PUBLISH_BIND" "127.0.0.1" }
Set-EnvKey ".env" "TEAMVAULT_UNLOCK_KEY_HOST" "./secrets/teamvault_unlock"

Write-Host "==> Starte Container …"
$composeArgs = @("-f", "docker-compose.yml")
if ($ForceBuild) {
  Write-Host "==> TEAMVAULT_BUILD=1 — lokaler Build via docker-compose.build.yml"
  Set-EnvKey ".env" "TEAMVAULT_IMAGE" "teamvault:local"
  $composeArgs += @("-f", "docker-compose.build.yml")
  & docker compose @composeArgs up -d --build
  if ($LASTEXITCODE -ne 0) { throw "docker compose build/up fehlgeschlagen" }
} else {
  if (-not $VerifySignature -and $env:TEAMVAULT_IMAGE -and $env:TEAMVAULT_IMAGE -cne $Image) {
    throw "TEAMVAULT_IMAGE in der Shell überschreibt die Installation. Variable entfernen und erneut starten."
  }
  Set-EnvKey ".env" "TEAMVAULT_IMAGE" $Image
  & docker compose @composeArgs pull
  if ($LASTEXITCODE -ne 0) {
    throw "GHCR-Pull fehlgeschlagen. docker login ghcr.io prüfen oder TEAMVAULT_BUILD=1 für lokalen Build."
  }
  & docker compose @composeArgs up -d
  if ($LASTEXITCODE -ne 0) { throw "docker compose up fehlgeschlagen" }
}

Write-Host ""
Write-Host "Fertig. Browser öffnen:"
Write-Host "  http://127.0.0.1:${Port}/setup"
Write-Host ""
if ($BindNote) {
  Write-Host "ACHTUNG: Der Port ist jetzt nur noch auf diesem Rechner erreichbar (127.0.0.1)."
  Write-Host "  Läuft der HTTPS-Proxy auf einem anderen Rechner, in $(Join-Path $Dest '.env')"
  Write-Host "  TEAMVAULT_PUBLISH_BIND=<Adresse dieses Rechners> setzen und docker compose up -d ausführen."
  Write-Host ""
}
Write-Host "Für den Zugriff aus dem Netz einen Reverse Proxy mit HTTPS davorschalten."
Write-Host ""
Write-Host "Unlock-Key: $KeyFull"
Write-Host "Konfig:     $(Join-Path $Dest '.env')"
Write-Host "Compose:    $(Join-Path $Dest 'docker-compose.yml')"
Write-Host "Stoppen:    cd `"$Dest`"; docker compose down"
Write-Host "Update:     gleichen One-Liner erneut ausführen"
Write-Host "Doku:       https://github.com/TimUx/TeamVault/blob/main/docs/install-guide.md"
