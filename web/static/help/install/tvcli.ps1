# TeamVault tvcli installer (Windows)
# Usage:
#   $env:TEAMVAULT_URL='https://vault.example'; irm "$env:TEAMVAULT_URL/help/install/tvcli.ps1" | iex
#
# The download is compared with the checksum the server states. Optional:
#   $env:TEAMVAULT_SHA256='<value>'  expected checksum from another source, e.g. your administrator

$ErrorActionPreference = "Stop"

$Base = $env:TEAMVAULT_URL
if (-not $Base) {
  $Base = Read-Host "TeamVault-URL (z.B. https://vault.firma.local)"
}
$Base = $Base.TrimEnd("/")

$Arch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "arm64" } else { "amd64" }
$Name = "tvcli-windows-$Arch.exe"
$Url = "$Base/downloads/$Name"

$DestDir = Join-Path $env:LOCALAPPDATA "TeamVault\bin"
New-Item -ItemType Directory -Force -Path $DestDir | Out-Null
$Dest = Join-Path $DestDir "tvcli.exe"

# An installed version stays in place until the new file has been checked.
$Tmp = "$Dest.download"
$Sums = "$Dest.sums"

Write-Host "Lade $Url …"
try {
  Invoke-WebRequest -Uri $Url -OutFile $Tmp -UseBasicParsing
} catch {
  Write-Host ""
  Write-Host "Download fehlgeschlagen. Liegt die Datei unter $Url ?" -ForegroundColor Yellow
  Write-Host "Admin: scripts/build-tvcli.ps1 ausführen und nach <data-dir>/downloads/ kopieren." -ForegroundColor Yellow
  throw
}

try {
  $Want = $env:TEAMVAULT_SHA256
  if (-not $Want) {
    Invoke-WebRequest -Uri "$Base/downloads/SHA256SUMS" -OutFile $Sums -UseBasicParsing
    foreach ($Line in Get-Content $Sums) {
      $Parts = $Line -split '\s+', 2
      if ($Parts.Count -eq 2 -and $Parts[1] -eq $Name) { $Want = $Parts[0] }
    }
  }
  $Got = (Get-FileHash -Path $Tmp -Algorithm SHA256).Hash
  if ("$Want" -notmatch '^[0-9a-fA-F]{64}$' -or $Got -ne $Want) {
    throw "Prüfsumme stimmt nicht, nichts installiert. Erwartet: $Want, erhalten: $Got. Bitte den Administrator informieren."
  }
  Write-Host "Prüfsumme stimmt: $Got"
  Move-Item -Force $Tmp $Dest
} finally {
  Remove-Item -Force -ErrorAction SilentlyContinue $Tmp, $Sums
}

Write-Host "Installiert: $Dest"
Write-Host ""
Write-Host "Optional PATH für diese Sitzung:"
Write-Host "  `$env:Path = '$DestDir;' + `$env:Path"
Write-Host ""
Write-Host "Test:"
Write-Host "  & '$Dest' -base $Base version"
Write-Host "  & '$Dest' -base $Base login -tenant IHR-TENANT -user IHR-USER"
