"""Quick onboarding helpers: diagnostics and MCP config generation/installation."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import sys
from typing import Any
from urllib.error import HTTPError
from urllib.request import Request

if __package__:
    from .relay_identity import DeviceVault, IdentityError, identify, opener
    from .relay_version import CLIENT_VERSION, PROTOCOL_VERSION
else:
    from relay_identity import DeviceVault, IdentityError, identify, opener
    from relay_version import CLIENT_VERSION, PROTOCOL_VERSION


def _probe(origin: str, path: str, expected: str) -> tuple[bool, str]:
    req = Request(f"{origin}/{path}", headers={"Accept": "application/json"})
    try:
        with opener().open(req, timeout=4) as response:
            raw = response.read(1025)
            if response.status != 200:
                return False, f"HTTP {response.status}"
            data = json.loads(raw)
            ok = isinstance(data, dict) and data.get("status") == expected
            return ok, "ok" if ok else f"respuesta inesperada: {data!r}"
    except HTTPError as err:
        err.close()
        return False, f"HTTP {err.code}"
    except Exception as exc:
        return False, str(exc)


def doctor(origin: str) -> dict[str, Any]:
    """Run local and remote health checks without revealing any secrets."""
    checks: dict[str, Any] = {
        "origin": origin,
        "client_version": CLIENT_VERSION,
        "protocol_version": PROTOCOL_VERSION,
        "python": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        "relay_mcp_bin": shutil.which("relay-mcp") or sys.executable,
    }
    health_ok, health_msg = _probe(origin, "health", "ok")
    ready_ok, ready_msg = _probe(origin, "ready", "ready")
    checks["server_health"] = {"ok": health_ok, "detail": health_msg}
    checks["server_ready"] = {"ok": ready_ok, "detail": ready_msg}

    try:
        vault = DeviceVault(origin)
        checks["vault_available"] = True
        key = vault.load()
        if key is None:
            checks["enrollment"] = {"status": "unregistered"}
        else:
            info = identify(origin, key)
            checks["enrollment"] = {
                "status": "registered",
                "device_id": info["device_id"],
                "account_id": info["account_id"],
                "is_operator": info.get("is_operator", False),
            }
    except IdentityError as err:
        checks["vault_available"] = False if "vault" in str(err).lower() else True
        checks["enrollment"] = {"status": "error", "detail": str(err)}
    return checks


def _mcp_command_entry(origin: str) -> dict[str, Any]:
    relay_mcp_bin = shutil.which("relay-mcp")
    if relay_mcp_bin:
        return {
            "command": relay_mcp_bin,
            "args": [],
            "env": {"MCP_AGENT_SERVER_URL": origin},
        }
    return {
        "command": sys.executable,
        "args": ["-m", "client.relay_mcp"],
        "env": {"MCP_AGENT_SERVER_URL": origin},
    }


def _client_config_path(client_name: str) -> Path | None:
    home = Path.home()
    appdata = Path(os.environ.get("APPDATA", home)) if os.name == "nt" else None
    mapping = {
        "opencode": home / ".config" / "opencode" / "opencode.json",
        "claude": (appdata / "Claude" / "claude_desktop_config.json")
        if appdata
        else (home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"),
        "cursor": home / ".cursor" / "mcp.json",
        "antigravity": home / ".gemini" / "antigravity" / "mcp_config.json",
        "codex": home / ".codex" / "mcp.json",
    }
    return mapping.get(client_name)


def mcp_config(origin: str, client_name: str = "generic", write: bool = False) -> dict[str, Any]:
    """Generate or safely merge the Relay MCP server entry into a client config."""
    entry = _mcp_command_entry(origin)
    if client_name == "opencode":
        snippet = {
            "mcp": {
                "relay": {
                    "type": "local",
                    "command": [entry["command"], *entry["args"]],
                    "environment": entry["env"],
                    "enabled": True,
                }
            }
        }
        key_root = "mcp"
        server_entry = snippet["mcp"]["relay"]
    else:
        snippet = {"mcpServers": {"relay": entry}}
        key_root = "mcpServers"
        server_entry = entry

    target = _client_config_path(client_name)
    if not write or target is None:
        return {
            "client": client_name,
            "path": str(target) if target else None,
            "written": False,
            "config": snippet,
        }

    existing: dict[str, Any] = {}
    if target.exists():
        existing = json.loads(target.read_text(encoding="utf-8"))
        if not isinstance(existing, dict):
            raise IdentityError(f"El archivo {target} no contiene un objeto JSON válido.")
    target.parent.mkdir(parents=True, exist_ok=True)
    section = existing.get(key_root)
    if not isinstance(section, dict):
        section = {}
        existing[key_root] = section
    section["relay"] = server_entry
    target.write_text(json.dumps(existing, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {
        "client": client_name,
        "path": str(target),
        "written": True,
        "config": {key_root: {"relay": server_entry}},
    }
