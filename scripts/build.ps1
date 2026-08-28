$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Dist = if ($env:FLEET_PLUGIN_DIST) { $env:FLEET_PLUGIN_DIST } else { Join-Path $Root "dist" }
New-Item -ItemType Directory -Force -Path $Dist | Out-Null

$Targets = @(
  @("darwin", "amd64"), @("darwin", "arm64"),
  @("linux", "amd64"), @("linux", "arm64"),
  @("windows", "amd64"), @("windows", "arm64")
)

$OldGOOS = $env:GOOS
$OldGOARCH = $env:GOARCH
$OldCGO = $env:CGO_ENABLED
Push-Location $Root
try {
  $Artifacts = @()
  foreach ($Target in $Targets) {
    $env:GOOS = $Target[0]
    $env:GOARCH = $Target[1]
    $env:CGO_ENABLED = "0"
    $Suffix = if ($env:GOOS -eq "windows") { ".exe" } else { "" }
    $Output = Join-Path $Dist "fleet-transfer-plugin-$($env:GOOS)-$($env:GOARCH)$Suffix"
    go build -trimpath -buildvcs=false -ldflags "-s -w" -o $Output $Root
    if ($LASTEXITCODE -ne 0) { throw "go build failed for $($env:GOOS)/$($env:GOARCH)" }
    $Artifacts += $Output
  }
  $Lines = foreach ($Artifact in $Artifacts) {
    $Hash = (Get-FileHash -Algorithm SHA256 $Artifact).Hash.ToLowerInvariant()
    "$Hash  $(Split-Path -Leaf $Artifact)"
  }
  Set-Content -Encoding ascii -Path (Join-Path $Dist "checksums.txt") -Value $Lines
}
finally {
  Pop-Location
  $env:GOOS = $OldGOOS
  $env:GOARCH = $OldGOARCH
  $env:CGO_ENABLED = $OldCGO
}
