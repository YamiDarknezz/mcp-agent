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
    if ($LASTEXITCODE -ne 0) { throw "uv tool install fallo con codigo $LASTEXITCODE." }
} else {
    # cryptography no publica wheels para Windows de 32 bits; exigir Python >= 3.11 de 64 bits.
    $Check = 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) and sys.maxsize > 2**32 else 1)'
    $PyCmd = $null
    $PyArgs = @()
    foreach ($candidate in @(@{ Cmd = "python"; Args = @() }, @{ Cmd = "py"; Args = @("-3", "-64") })) {
        if (Get-Command $candidate.Cmd -ErrorAction SilentlyContinue) {
            & $candidate.Cmd @($candidate.Args) -c $Check 2>$null
            if ($LASTEXITCODE -eq 0) {
                $PyCmd = $candidate.Cmd
                $PyArgs = $candidate.Args
                break
            }
        }
    }
    if (-not $PyCmd) {
        throw "Se requiere Python >= 3.11 de 64 bits (o uv). Revisa 'py -0p' e instala Python 64 bits desde https://www.python.org/downloads/."
    }
    New-Item -ItemType Directory -Force -Path $InstallRoot | Out-Null
    if (-not ((Test-Path (Join-Path $VenvDir "pyvenv.cfg")) -and (Test-Path (Join-Path $VenvDir "Scripts\python.exe")))) {
        & $PyCmd @PyArgs -m venv --clear $VenvDir
        if ($LASTEXITCODE -ne 0) { throw "No se pudo crear el entorno virtual. Si hay un agente usando relay-mcp, reinicialo y repite." }
    }
    $VenvPy = Join-Path $VenvDir "Scripts\python.exe"
    & $VenvPy -m pip install --upgrade pip
    if ($LASTEXITCODE -ne 0) { throw "No se pudo actualizar pip." }
    & $VenvPy -m pip install --upgrade $PackageSpec
    if ($LASTEXITCODE -ne 0) { throw "No se pudo instalar mcp-agent-relay; revisa el error de pip anterior." }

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
