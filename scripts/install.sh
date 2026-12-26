#!/usr/bin/env bash
# Instalador rapido de MCP Agent Relay (Linux / macOS)
# Uso:
#   curl -fsSL https://raw.githubusercontent.com/YamiDarknezz/mcp-agent/main/scripts/install.sh | bash
set -euo pipefail

REPO="${RELAY_REPO:-YamiDarknezz/mcp-agent}"
REF="${RELAY_VERSION:-main}"
INSTALL_ROOT="${XDG_DATA_HOME:-$HOME/.local/share}/relay"
VENV_DIR="$INSTALL_ROOT/venv"
BIN_DIR="$HOME/.local/bin"
PKG_SPEC="git+https://github.com/${REPO}.git@${REF}"

echo "==> Instalando MCP Agent Relay (${REF})..."

if command -v uv >/dev/null 2>&1; then
    echo "==> Detectado 'uv'; instalando herramienta aislada..."
    uv tool install --force --python ">=3.11" "$PKG_SPEC"
elif command -v pipx >/dev/null 2>&1; then
    echo "==> Detectado 'pipx'; instalando herramienta aislada..."
    pipx install --force "$PKG_SPEC"
else
    PYTHON_BIN="${PYTHON_BIN:-python3}"
    if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
        echo "Error: instala Python 3.11+, uv o pipx." >&2
        exit 1
    fi
    "$PYTHON_BIN" - <<'PY'
import sys
if sys.version_info < (3, 11):
    raise SystemExit("Error: se requiere Python >= 3.11.")
PY
    mkdir -p "$INSTALL_ROOT" "$BIN_DIR"
    if [[ ! -x "$VENV_DIR/bin/python" ]]; then
        "$PYTHON_BIN" -m venv "$VENV_DIR"
    fi
    "$VENV_DIR/bin/python" -m pip install --upgrade pip
    "$VENV_DIR/bin/python" -m pip install --upgrade "$PKG_SPEC"
    ln -sf "$VENV_DIR/bin/relayctl" "$BIN_DIR/relayctl"
    ln -sf "$VENV_DIR/bin/relay-mcp" "$BIN_DIR/relay-mcp"
    echo "==> Enlaces creados en $BIN_DIR"
fi

echo
echo "Listo! Comandos disponibles: relayctl y relay-mcp"
echo "Siguiente paso: relayctl --server ${RELAY_SERVER:-https://TU-SERVIDOR} doctor"
echo "Configurar MCP automaticamente: relayctl --server ${RELAY_SERVER:-https://TU-SERVIDOR} mcp-install --client opencode"
