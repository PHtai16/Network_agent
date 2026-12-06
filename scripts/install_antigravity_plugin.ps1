param(
    [string]$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path,
    [string]$TargetDir = (Join-Path $env:USERPROFILE ".gemini\config\plugins\nea-network")
)

$ErrorActionPreference = "Stop"
$SourceDir = Join-Path $RepoRoot "plugin\nea-network"
if (-not (Test-Path $SourceDir)) {
    throw "Plugin source folder not found: $SourceDir"
}

New-Item -ItemType Directory -Path $TargetDir -Force | Out-Null
# Preserve .runtime because an active MCP host process may lock .runtime\nea.db
Get-ChildItem -Path $TargetDir -Force | Where-Object { $_.Name -ne ".runtime" } | Remove-Item -Recurse -Force
Copy-Item -Path (Join-Path $SourceDir "*") -Destination $TargetDir -Recurse -Force

# Update MCP paths to point cleanly to the current local repository checkout
$PythonExe = (Join-Path $RepoRoot ".venv\Scripts\python.exe")
$RuntimeDir = (Join-Path $RepoRoot ".runtime")
$DbPath = ((Join-Path $RuntimeDir "nea.db") -replace "\\", "/")
$DatabaseUrl = "sqlite:///$DbPath"
$McpConfigPath = Join-Path $TargetDir "mcp_config.json"
$McpObj = @{
    mcpServers = @{
        "nea-network" = @{
            command = $PythonExe
            args = @("-m", "apps.mcp_server.server")
            env = @{
                NEA_RUNTIME_DIR = $RuntimeDir
                NEA_DATABASE_URL = $DatabaseUrl
                PYTHONUNBUFFERED = "1"
            }
        }
    }
}
$McpJson = ($McpObj | ConvertTo-Json -Depth 6) + "`n"
[System.IO.File]::WriteAllText($McpConfigPath, $McpJson, (New-Object System.Text.UTF8Encoding($false)))

Write-Host "Installed NEA plugin bundle to: $TargetDir"
Write-Host "Open Customizations / Plugins Manager in Antigravity and verify 'nea-network' is enabled."
