param(
    [string]$OutputDir = "",
    [string]$Version = "0.1.0",
    [switch]$SkipFrontendBuild
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
if (-not $OutputDir) {
    $OutputDir = Join-Path $RepoRoot "dist\nea-portable-$Version"
}

if (-not $SkipFrontendBuild) {
    Write-Host "[1/4] Building desktop frontend (apps/desktop/dist)..."
    npm --prefix (Join-Path $RepoRoot "apps\desktop") run build
    if ($LASTEXITCODE -ne 0) {
        throw "Frontend build failed with exit code $LASTEXITCODE"
    }
}

$AppPayloadDir = Join-Path $OutputDir "app"
if (Test-Path $OutputDir) {
    Remove-Item -Recurse -Force $OutputDir
}
New-Item -ItemType Directory -Path $AppPayloadDir -Force | Out-Null

Write-Host "[2/4] Copying NEA Python runtime payload (excluding .runtime/.venv/secrets/db)..."
$DirsToCopy = @(
    "ai",
    "apps",
    "configs",
    "core",
    "database",
    "documentation",
    "drivers",
    "integrations",
    "network",
    "sdk",
    "security",
    "transports",
    "scripts"
)
foreach ($DirName in $DirsToCopy) {
    $Src = Join-Path $RepoRoot $DirName
    if (Test-Path $Src) {
        $Dst = Join-Path $AppPayloadDir $DirName
        robocopy $Src $Dst /E /XD "__pycache__" ".pytest_cache" ".mypy_cache" ".ruff_cache" "node_modules" "src" ".runtime" ".venv" /XF "*.pyc" "*.pyo" "*.db" "*.db-wal" "*.db-shm" ".env" | Out-Null
        if ($LASTEXITCODE -gt 7) {
            throw "robocopy failed for $DirName with code $LASTEXITCODE"
        }
    }
}

$FrontendDistSrc = Join-Path $RepoRoot "apps\desktop\dist"
if (Test-Path $FrontendDistSrc) {
    $FrontendDistDst = Join-Path $AppPayloadDir "apps\desktop\dist"
    New-Item -ItemType Directory -Path (Split-Path $FrontendDistDst -Parent) -Force | Out-Null
    Copy-Item -Path $FrontendDistSrc -Destination $FrontendDistDst -Recurse -Force
}

foreach ($RootFile in @("pyproject.toml", "alembic.ini", "README.md", ".env.example")) {
    $SrcFile = Join-Path $RepoRoot $RootFile
    if (Test-Path $SrcFile) {
        Copy-Item -Path $SrcFile -Destination (Join-Path $AppPayloadDir $RootFile) -Force
    }
}

Write-Host "[3/4] Writing Windows launchers and SHA-256 MANIFEST.json..."
@'
param(
    [string]$PythonExe = "python",
    [string]$RuntimeDir = (Join-Path $PSScriptRoot "runtime"),
    [string]$BindHost = "127.0.0.1",
    [int]$Port = 8765,
    [switch]$Check
)
$AppDir = Join-Path $PSScriptRoot "app"
$env:PYTHONPATH = $AppDir
$env:NEA_RUNTIME_DIR = $RuntimeDir
if ($Check) {
    & $PythonExe -m apps.api.cli --runtime-dir $RuntimeDir --check
    exit $LASTEXITCODE
}
& $PythonExe -m apps.api.cli --host $BindHost --port $Port --runtime-dir $RuntimeDir
exit $LASTEXITCODE
'@ | Set-Content -Path (Join-Path $OutputDir "nea-start.ps1") -Encoding UTF8

@'
param(
    [string]$PythonExe = "python",
    [string]$RuntimeDir = (Join-Path $PSScriptRoot "runtime")
)
$AppDir = Join-Path $PSScriptRoot "app"
$env:PYTHONPATH = $AppDir
$env:NEA_RUNTIME_DIR = $RuntimeDir
& $PythonExe -m apps.mcp_server.server
exit $LASTEXITCODE
'@ | Set-Content -Path (Join-Path $OutputDir "nea-mcp.ps1") -Encoding UTF8

Copy-Item -Path (Join-Path $PSScriptRoot "install_windows.ps1") -Destination (Join-Path $OutputDir "install_windows.ps1") -Force
Copy-Item -Path (Join-Path $PSScriptRoot "upgrade_windows.ps1") -Destination (Join-Path $OutputDir "upgrade_windows.ps1") -Force
Copy-Item -Path (Join-Path $PSScriptRoot "uninstall_windows.ps1") -Destination (Join-Path $OutputDir "uninstall_windows.ps1") -Force

$Files = Get-ChildItem -Path $OutputDir -File -Recurse | Sort-Object FullName
$ManifestEntries = @()
foreach ($File in $Files) {
    if ($File.Name -eq "MANIFEST.json") { continue }
    $Hash = (Get-FileHash -Path $File.FullName -Algorithm SHA256).Hash
    $RelPath = $File.FullName.Substring($OutputDir.Length + 1).Replace("\", "/")
    $ManifestEntries += [PSCustomObject]@{
        path = $RelPath
        sha256 = $Hash
        size = $File.Length
    }
}
$Manifest = [PSCustomObject]@{
    product = "Network Engineer Agent (NEA)"
    bundle_kind = "Windows Portable Python Runtime Bundle (requires Python 3.11+)"
    version = $Version
    created_at_utc = (Get-Date).ToUniversalTime().ToString("o")
    file_count = $ManifestEntries.Count
    files = $ManifestEntries
}
$Manifest | ConvertTo-Json -Depth 5 | Set-Content -Path (Join-Path $OutputDir "MANIFEST.json") -Encoding UTF8

Write-Host "[4/4] Creating zip archive..."
$ZipPath = "$OutputDir.zip"
if (Test-Path $ZipPath) { Remove-Item -Force $ZipPath }
Compress-Archive -Path (Join-Path $OutputDir "*") -DestinationPath $ZipPath -Force

Write-Host "Bundle created: $OutputDir"
Write-Host "Archive created: $ZipPath"
