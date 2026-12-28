# Runs the PowerShell installers with stubbed downloads, docker and cosign.
# No network, no container. Usage: pwsh scripts/test-install.ps1
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$T = Join-Path ([IO.Path]::GetTempPath()) ("tvtest-" + [guid]::NewGuid().ToString("n"))
New-Item -ItemType Directory -Path $T | Out-Null

$global:Stub = @{ Root = $Root; Www = (Join-Path $T "www"); Sums = "ok"; BadSignature = ""; Calls = @() }
New-Item -ItemType Directory -Path $Stub.Www | Out-Null

function global:Invoke-RestMethod { param($Uri) @{ tag_name = "v9.8.7" } }
function global:Get-Sum($File) { (Get-FileHash -Path $File -Algorithm SHA256).Hash.ToLower() }
function global:Invoke-WebRequest {
  param($Uri, $OutFile, [switch]$UseBasicParsing)
  $name = "$Uri".Split("/")[-1]
  if ($name -eq "SHA256SUMS.docker") {
    if ($Stub.Sums -eq "missing") { throw "404" }
    "docker-compose.yml", ".env.example" | ForEach-Object { "$(Get-Sum (Join-Path $Stub.Root $_))  $_" } | Set-Content $OutFile
  } elseif ($name -like "SHA256SUMS.docker.*") {
    Set-Content $OutFile "x"
  } elseif ($name -in "docker-compose.yml", ".env.example") {
    Copy-Item (Join-Path $Stub.Root $name) $OutFile
    if ($Stub.Sums -eq "tampered") { Add-Content $OutFile "# x" }
  } else {
    Copy-Item (Join-Path $Stub.Www $name) $OutFile
  }
}
function global:docker {
  $global:Stub.Calls += "docker $args"
  $global:LASTEXITCODE = 0
  if ("$args" -like "image inspect*") { "ghcr.io/timux/teamvault@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }
}
function global:cosign {
  $global:Stub.Calls += "cosign $args"
  $global:LASTEXITCODE = [int]($args[0] -eq $global:Stub.BadSignature)
}

function Check([string]$Name, [bool]$WantOk, [string]$Script, [scriptblock]$Verify) {
  $global:Stub.Calls = @()
  $message = ""
  Push-Location $T
  $path = if (Test-Path (Join-Path $T $Script)) { Join-Path $T $Script } else { Join-Path $Root $Script }
  try { & $path *> (Join-Path $T "out.txt") } catch { $message = "$_" } finally { Pop-Location }
  if (($message -eq "") -ne $WantOk -or -not (& $Verify $message)) {
    Get-Content (Join-Path $T "out.txt")
    throw "FAIL ${Name}: $message"
  }
  Write-Host "ok   $Name"
}

try {
  # tvcli
  $env:LOCALAPPDATA = Join-Path $T "local"
  $env:TEAMVAULT_URL = "https://vault.example"
  $bin = Join-Path $env:LOCALAPPDATA "TeamVault/bin/tvcli.exe"
  $names = "tvcli-windows-amd64.exe", "tvcli-windows-arm64.exe"
  $names | ForEach-Object { Set-Content (Join-Path $Stub.Www $_) "new" }
  $names | ForEach-Object { "$(Get-Sum (Join-Path $Stub.Www $_))  $_" } | Set-Content (Join-Path $Stub.Www "SHA256SUMS")
  $cli = "web/static/help/install/tvcli.ps1"
  Check "tvcli-matching" $true $cli { (Get-Content $bin) -eq "new" }
  Set-Content $bin "old"
  $names | ForEach-Object { Set-Content (Join-Path $Stub.Www $_) "changed" }
  Check "tvcli-changed-file" $false $cli { param($m) $m -like "*Prüfsumme*" -and (Get-Content $bin) -eq "old" -and -not (Test-Path "$bin.download") }

  # Server binary. The script would start it, so only its download is run here.
  $names = "teamvault-windows-amd64.exe", "teamvault-windows-arm64.exe"
  $names | ForEach-Object { Set-Content (Join-Path $Stub.Www $_) "new" }
  $names | ForEach-Object { "$(Get-Sum (Join-Path $Stub.Www $_))  $_" } | Set-Content (Join-Path $Stub.Www "SHA256SUMS")
  $go = Join-Path $T "go-download.ps1"
  $dest = Join-Path $T "teamvault.exe"
  $errors = $null
  $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Root "scripts/install-go.ps1"), [ref]$null, [ref]$errors)
  if ($errors) { throw "install-go.ps1: $errors" }
  $wanted = "Get-ReleaseAssetName", "Get-ReleaseDownloadUrl", "Download-ReleaseBinary"
  $code = $ast.FindAll({ param($x) $x -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -in $wanted }, $true) | ForEach-Object { $_.Extent.Text }
  Set-Content $go (@('$ErrorActionPreference = "Stop"', '$GitHubRepo = "x/y"') + $code + "if (-not (Download-ReleaseBinary 'v9.8.7' '$dest')) { throw 'not found' }")
  Check "server-matching" $true "go-download.ps1" { (Get-Content $dest) -eq "new" }
  Set-Content $dest "old"
  $names | ForEach-Object { Set-Content (Join-Path $Stub.Www $_) "changed" }
  Check "server-changed-file" $false "go-download.ps1" { param($m) $m -like "*Prüfsumme*" -and (Get-Content $dest) -eq "old" }

  # Docker
  $docker = "scripts/install-docker.ps1"
  $env:USERPROFILE = $T
  $env:TEAMVAULT_DIR = Join-Path $T "docker"
  $env:TEAMVAULT_PORT = "18099"
  $compose = Join-Path $env:TEAMVAULT_DIR "docker-compose.yml"
  $started = { @($Stub.Calls | Where-Object { $_ -like "docker compose * up *" }).Count -gt 0 }
  Check "docker-matching" $true $docker { (& $started) -and (Get-Content (Join-Path $env:TEAMVAULT_DIR ".env")) -contains "TEAMVAULT_IMAGE=ghcr.io/timux/teamvault@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }
  Set-Content $compose "old"
  $Stub.Sums = "tampered"
  Check "docker-changed-file" $false $docker { param($m) $m -like "*Prüfsumme von*" -and -not (& $started) -and (Get-Content $compose) -eq "old" }
  $Stub.Sums = "missing"
  Check "docker-no-checksums" $false $docker { param($m) $m -like "*nicht abrufbar*" -and -not (& $started) }
  $Stub.Sums = "ok"
  $env:TEAMVAULT_REF = "v1.6.11"
  Check "docker-unsigned-default" $false $docker { param($m) $m -like "*keine Signaturen*" -and -not (& $started) }
  $env:TEAMVAULT_VERIFY_SIGNATURE = "0"
  Check "docker-old-release" $true $docker { & $started }
  $env:TEAMVAULT_REF = ""
  $env:TEAMVAULT_VERIFY_SIGNATURE = "1"
  Check "docker-signed" $true $docker { @($Stub.Calls | Where-Object { $_ -like "cosign verify ghcr.io/timux/teamvault@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa *refs/tags/v9.8.7*" }).Count -eq 1 }
  Set-Content $compose "old"
  $env:TEAMVAULT_IMAGE = "other"
  Check "docker-conflicting-image" $false $docker { param($m) $m -like "*Digest*" -and -not (& $started) -and (Get-Content $compose) -eq "old" }
  $env:TEAMVAULT_IMAGE = ""
  foreach ($bad in "verify-blob", "verify") {
    $Stub.BadSignature = $bad
    Check "docker-bad-signature-$bad" $false $docker { param($m) $m -like "*Signatur*" -and -not (& $started) -and (Get-Content $compose) -eq "old" }
  }
} finally {
  Remove-Item -Recurse -Force $T
}
# The last stubbed command fails on purpose; do not pass its exit code on.
exit 0
