# Instalador rapido de MCP Agent Relay (Windows PowerShell)
# Uso:
#   irm https://raw.githubusercontent.com/YamiDarknezz/mcp-agent/main/scripts/install.ps1 | iex
# O con version/URL especifica:
#   $env:RELAY_VERSION="main"; $env:RELAY_SERVER="https://agentes.example.com"; irm ... | iex

$ErrorActionPreference = "Stop"

$Repo = if ($env:RELAY_REPO) { $env:RELAY_REPO } else { "YamiDarknezz/mcp-agent" }
$Ref = if ($env:RELAY_VERSION) { $env:RELAY_VERSION } else { "main" }
$InstallRoot = Join-Path $env:LOCALAPPDATA "Relay"
$VenvDir = Join-Path $InstallRoot "venv"
$PackageSpec = "git+https://github.com/$Repo.git@$Ref"

Write-Host "==> Instalando MCP Agent Relay ($Ref) en $VenvDir..." -ForegroundColor Cyan

# Preferir uv si esta disponible (mas rapido y sin depender del Python del sistema)
if (Get-Command uv -ErrorAction SilentlyContinue) {
    Write-Host "==> Detectado 'uv'; instalando herramienta aislada..."
    uv tool install --force --python ">=3.11" $PackageSpec
} else {
    $PyCmd = if (Get-Command py -ErrorAction SilentlyContinue) { "py" } elseif (Get-Command python -ErrorAction SilentlyContinue) { "python" } else { $null }
    if (-not $PyCmd) {
        throw "No se encontro Python >= 3.11 ni uv. Instala Python 3.11+ desde https://www.python.org/downloads/."
    }
    New-Item -ItemType Directory -Force -Path $InstallRoot | Out-Null
    if (-not (Test-Path (Join-Path $VenvDir "Scripts\python.exe"))) {
        if ($PyCmd -eq "py") {
            & py -3.11 -m venv $VenvDir
        } else {
            & python -m venv $VenvDir
        }
    }
    $VenvPy = Join-Path $VenvDir "Scripts\python.exe"
    & $VenvPy -m pip install --upgrade pip
    & $VenvPy -m pip install --upgrade $PackageSpec

    $ScriptsDir = Join-Path $VenvDir "Scripts"
    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if ($UserPath -notlike "*$ScriptsDir*") {
        [Environment]::SetEnvironmentVariable("Path", "$UserPath;$ScriptsDir", "User")
        $env:Path = "$env:Path;$ScriptsDir"
        Write-Host "==> Agregado $ScriptsDir al PATH de usuario." -ForegroundColor Yellow
    }
}

Write-Host "`nListo! Comandos disponibles: relayctl y relay-mcp" -ForegroundColor Green
if ($env:RELAY_SERVER) {
    Write-Host "Siguiente paso: relayctl --server $($env:RELAY_SERVER) doctor"
} else {
    Write-Host "Siguiente paso: relayctl --server https://TU-SERVIDOR doctor"
}
Write-Host "Para configurar tu IDE/agente MCP automaticamente: relayctl --server https://TU-SERVIDOR mcp-install --client opencode"
