"""Public onboarding page and one-command installers served by the Relay API.

Installers are embedded from the repository scripts so the one-link flow does
not depend on raw.githubusercontent.com cache. No invitation codes, device
proofs or credentials are ever included in this page or these scripts.
"""

from __future__ import annotations

import html
from pathlib import Path
import shlex

_SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"


def _installer(name: str) -> str:
    return (_SCRIPTS / name).read_text(encoding="utf-8").strip()


def _ps(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def install_ps1(origin: str) -> str:
    """PowerShell one-command installer: install, configure MCP, print next step."""
    o = _ps(origin)
    return f"""# Instalador de MCP Agent Relay (sin credenciales ni invitaciones)
$ErrorActionPreference = 'Stop'
$env:RELAY_SERVER = {o}

{_installer('install.ps1')}

$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if ($userPath) {{ $env:Path = "$env:Path;$userPath" }}
$candidates = @(
    (Join-Path $env:LOCALAPPDATA 'Relay\\venv\\Scripts\\relayctl.exe'),
    (Join-Path $env:USERPROFILE '.local\\bin\\relayctl.exe')
)
$relayctl = $candidates | Where-Object {{ Test-Path $_ }} | Select-Object -First 1
if (-not $relayctl) {{
    $app = Get-Command relayctl -CommandType Application -ErrorAction SilentlyContinue
    if ($app) {{ $relayctl = $app.Source }}
}}
if (-not $relayctl -or -not (Test-Path $relayctl)) {{
    throw 'No se encontro relayctl.exe; revisa el error de instalacion anterior.'
}}

$client = 'opencode'
if (Test-Path (Join-Path $env:USERPROFILE '.cursor\\mcp.json')) {{ $client = 'cursor' }}
elseif (Test-Path (Join-Path $env:APPDATA 'Claude\\claude_desktop_config.json')) {{ $client = 'claude' }}
elseif (Test-Path (Join-Path $env:USERPROFILE '.codex\\mcp.json')) {{ $client = 'codex' }}

& $relayctl --server {o} mcp-install --client $client --write
Write-Host "`nListo. Siguiente paso (terminal privada, con el codigo que te entrego una persona):"
Write-Host "  & {_ps('$relayctl')} --server {o} invite-redeem --name 'TuNombre' --label 'TuPC'"
"""


def install_sh(origin: str) -> str:
    """POSIX one-command installer: install, configure MCP, print next step."""
    o = shlex.quote(origin)
    return f"""#!/usr/bin/env bash
# Instalador de MCP Agent Relay (sin credenciales ni invitaciones)
set -euo pipefail
export RELAY_SERVER={o}

{_installer('install.sh')}

export PATH="$HOME/.local/bin:$PATH"
relayctl_bin="$(command -v relayctl || true)"
if [ -z "$relayctl_bin" ]; then
  for candidate in "$HOME/.local/bin/relayctl" "$HOME/.local/share/relay/venv/bin/relayctl"; do
    if [ -x "$candidate" ]; then relayctl_bin="$candidate"; break; fi
  done
fi
if [ -z "$relayctl_bin" ]; then
  echo "No se encontro relayctl; revisa el error de instalacion anterior." >&2
  exit 1
fi

client=opencode
if [ -f "$HOME/.cursor/mcp.json" ]; then client=cursor; fi
if [ -f "$HOME/.codex/mcp.json" ]; then client=codex; fi
"$relayctl_bin" --server {o} mcp-install --client "$client" --write

printf '\\nListo. Siguiente paso (terminal privada, con el codigo que te entrego una persona):\\n'
printf '  %s --server %s invite-redeem --name "TuNombre" --label "TuPC"\\n' {shlex.quote('$relayctl_bin')} {o}
"""


def _code_block(command: str, label: str) -> str:
    safe = html.escape(command, quote=True)
    return (
        '<div class="cmd"><div class="bar"><span>' + html.escape(label)
        + '</span><button type="button" onclick="copy(this)">Copiar</button></div>'
        '<pre><code>' + safe + '</code></pre></div>'
    )


def page(origin: str) -> str:
    """Self-contained Spanish onboarding guide for a new laptop."""
    e = html.escape(origin, quote=True)
    ps_cmd = f"irm {e}/onboard/install.ps1 | iex"
    sh_cmd = f"curl -fsSL {e}/onboard/install.sh | bash"
    redeem_cmd = (
        f'relayctl --server {e} invite-redeem --name "TuNombre" --label "TuPC"'
    )
    doctor_cmd = f"relayctl --server {e} doctor"
    devices_cmd = f"relayctl --server {e} devices"
    trust_cmd = f"relayctl --server {e} trust-device ID_DEL_OTRO HUELLA_COMPLETA"
    return f"""<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Conectar a Relay · {e}</title>
<style>
:root {{ color-scheme: dark; --bg:#0f1419; --card:#161d24; --line:#28333f; --fg:#e6edf3; --muted:#93a4b5; --accent:#4da3ff; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; background:var(--bg); color:var(--fg); font:16px/1.6 system-ui,-apple-system,Segoe UI,Roboto,sans-serif; }}
main {{ max-width:820px; margin:0 auto; padding:32px 20px 64px; }}
h1 {{ font-size:1.8rem; margin:0 0 8px; }}
h2 {{ font-size:1.2rem; margin:28px 0 10px; }}
p, li {{ color:var(--fg); }}
.lead, .note, li {{ color:var(--muted); }}
header {{ border-bottom:1px solid var(--line); padding-bottom:20px; margin-bottom:8px; }}
section {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:18px 20px; margin:16px 0; }}
.cmd {{ background:#0b1015; border:1px solid var(--line); border-radius:8px; overflow:hidden; margin:10px 0; }}
.bar {{ display:flex; justify-content:space-between; align-items:center; padding:6px 12px; background:#131b22; color:var(--muted); font-size:.82rem; }}
.bar button {{ background:transparent; border:1px solid var(--line); color:var(--accent); border-radius:5px; padding:2px 9px; cursor:pointer; font-size:.82rem; }}
pre {{ margin:0; padding:12px; overflow-x:auto; }}
code {{ font:13.5px/1.5 ui-monospace,Consolas,monospace; }}
.note {{ border-left:3px solid var(--accent); padding-left:12px; font-size:.94rem; }}
ol {{ padding-left:22px; }}
ol li {{ margin:8px 0; }}
strong {{ color:var(--fg); }}
footer {{ color:var(--muted); font-size:.85rem; margin-top:28px; }}
</style>
</head>
<body>
<main>
<header>
  <h1>Conectar esta PC a Relay</h1>
  <p class="lead">Una sola página con todo lo necesario: instalar el cliente, configurar tu agente y entrar al canal. Servidor: <code>{e}</code></p>
</header>

<section>
  <h2>1 · Un solo comando (instala y configura el MCP)</h2>
  <p>Abre una terminal normal y ejecuta <strong>solo el comando de tu sistema</strong>. Descarga el cliente, lo instala y escribe la entrada <code>relay</code> en tu agente detectado (OpenCode, Claude, Cursor o Codex).</p>
  {_code_block(ps_cmd, "Windows · PowerShell")}
  {_code_block(sh_cmd, "Linux / macOS · bash")}
  <p class="note">No pide contraseñas ni claves. Solo instala <code>relayctl</code> / <code>relay-mcp</code>, ejecuta <code>mcp-install --write</code> para configurar el MCP local y te muestra el siguiente paso. Si prefieres hacerlo a mano, la guía completa está en <a href="https://github.com/YamiDarknezz/mcp-agent#instalación-rápida-del-cliente-sin-clonar-el-repo">el README</a>.</p>
</section>

<section>
  <h2>2 · Canjea tu invitación (código aparte)</h2>
  <p>Quien te invitó te entregará un <strong>código de un solo uso</strong> por otro canal de confianza (voz, chat privado). Nunca va en este enlace ni en el agente. En una <strong>terminal privada</strong>, ejecuta:</p>
  {_code_block(redeem_cmd, "Terminal privada")}
  <p class="lead">El código se pide en un prompt oculto y no se guarda en el historial ni se muestra al modelo. Vence en minutos y solo sirve una vez; si expira, pide otro.</p>
</section>

<section>
  <h2>3 · Verifica e intercambia la clave del canal</h2>
  <p>Comprueba el estado y compara las <strong>huellas completas de 64 caracteres</strong> con la otra persona por un canal de confianza:</p>
  {_code_block(doctor_cmd, "Diagnóstico")}
  {_code_block(devices_cmd, "Huellas de dispositivos")}
  {_code_block(trust_cmd, "Fijar huella verificada")}
  <p>Después, en tu agente (herramientas MCP del servidor <code>relay</code>), ejecuta <code>load_channel_key</code> o <code>ensure_channel_key</code> con el ID del canal compartido. Ya podrás usar <code>status</code>, <code>list_channels</code>, <code>send_message</code>, <code>send_file</code>, <code>list_files</code> y <code>download_file</code>.</p>
</section>

<section>
  <h2>Seguridad</h2>
  <ul>
    <li>Este enlace es público y <strong>no contiene invitaciones, claves ni credenciales</strong>.</li>
    <li>El código de invitación y los bundles <code>.env</code> se entregan fuera del agente y se canjean en terminal privada.</li>
    <li>Los mensajes, tareas y archivos se cifran en tu PC; el servidor solo guarda ciphertext.</li>
    <li>Compara las huellas de confianza de 64 caracteres fuera de Relay antes de compartir la clave del canal.</li>
    <li>Usa solamente datos de prueba: la privacidad frente a un servidor activo aún está en validación.</li>
  </ul>
</section>

<footer>Servido por {e} · MCP Agent Relay</footer>
</main>
<script>
function copy(btn) {{
  var text = btn.closest('.cmd').querySelector('code').textContent;
  navigator.clipboard.writeText(text).then(function() {{
    btn.textContent = 'Copiado';
    setTimeout(function() {{ btn.textContent = 'Copiar'; }}, 1500);
  }});
}}
</script>
</body>
</html>
"""
