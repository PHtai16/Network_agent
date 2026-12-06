param(
    [string]$BundleDir = $PSScriptRoot,
    [string]$TargetDir = (Join-Path $env:LOCALAPPDATA "NEA"),
    [string]$RuntimeDir = "",
    [string]$PythonExe = "python"
)

$ErrorActionPreference = "Stop"
if (-not $RuntimeDir) {
    $RuntimeDir = Join-Path $TargetDir "runtime"
}

if (-not (Test-Path (Join-Path $BundleDir "app"))) {
    throw "Invalid BundleDir '$BundleDir': missing 'app' directory."
}

New-Item -ItemType Directory -Path $TargetDir -Force | Out-Null
New-Item -ItemType Directory -Path $RuntimeDir -Force | Out-Null

$TargetApp = Join-Path $TargetDir "app"
if (Test-Path $TargetApp) {
    Remove-Item -Recurse -Force $TargetApp
}
Copy-Item -Path (Join-Path $BundleDir "app") -Destination $TargetApp -Recurse -Force

foreach ($Launcher in @("nea-start.ps1", "nea-mcp.ps1", "upgrade_windows.ps1", "uninstall_windows.ps1", "MANIFEST.json")) {
    $Src = Join-Path $BundleDir $Launcher
    if (Test-Path $Src) {
        Copy-Item -Path $Src -Destination (Join-Path $TargetDir $Launcher) -Force
    }
}

$env:PYTHONPATH = $TargetApp
$env:NEA_RUNTIME_DIR = $RuntimeDir
& $PythonExe -m apps.api.cli --runtime-dir $RuntimeDir --check
if ($LASTEXITCODE -ne 0) {
    throw "NEA installation health check failed with exit code $LASTEXITCODE"
}

Write-Host "NEA installed successfully at: $TargetDir (runtime: $RuntimeDir)"
