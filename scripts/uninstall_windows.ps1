param(
    [string]$TargetDir = (Join-Path $env:LOCALAPPDATA "NEA"),
    [string]$RuntimeDir = "",
    [switch]$PurgeData
)

$ErrorActionPreference = "Stop"
if (-not $RuntimeDir) {
    $RuntimeDir = Join-Path $TargetDir "runtime"
}

$TargetApp = Join-Path $TargetDir "app"
if (Test-Path $TargetApp) {
    Remove-Item -Recurse -Force $TargetApp
}

foreach ($FileName in @("nea-start.ps1", "nea-mcp.ps1", "install_windows.ps1", "upgrade_windows.ps1", "uninstall_windows.ps1", "MANIFEST.json")) {
    $FilePath = Join-Path $TargetDir $FileName
    if (Test-Path $FilePath) {
        Remove-Item -Force $FilePath
    }
}

if ($PurgeData -and (Test-Path $RuntimeDir)) {
    Remove-Item -Recurse -Force $RuntimeDir
    Write-Host "NEA uninstalled and runtime data purged: $RuntimeDir"
} else {
    Write-Host "NEA application removed cleanly. User runtime data preserved at: $RuntimeDir"
}
