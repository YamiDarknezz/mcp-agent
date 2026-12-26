"""Human-only burn-after-read .env / secret bundle transfer (Zero-Model Exposure).

Secret values are encrypted directly to a pinned recipient device (X25519 + Ed25519),
never with a shared channel key and never returned to any MCP tool or LLM prompt.
"""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
from typing import Any
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

if __package__:
    from . import relay_crypto as crypto
    from .relay_identity import DeviceVault, IdentityError, request_json
    from .relay_keys import _trusted_public, list_channel_devices
else:
    import relay_crypto as crypto
    from relay_identity import DeviceVault, IdentityError, request_json
    from relay_keys import _trusted_public, list_channel_devices


def parse_env(text: str) -> dict[str, str]:
    """Parse KEY=VALUE lines while preserving raw values and ignoring comments."""
    values: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        if key:
            values[key] = val
    return values


def format_env(values: dict[str, str]) -> str:
    return "".join(f"{k}={v}\n" for k, v in values.items())


def format_env_example(keys_list: list[str]) -> str:
    return "".join(f"{k}=\n" for k in keys_list)


def is_gitignored(path: Path) -> bool | None:
    """Return True if gitignored, False if tracked/unignored, None if not in a git repo."""
    try:
        proc = subprocess.run(
            ["git", "check-ignore", "-q", str(path)],
            cwd=str(path.parent if path.parent.exists() else Path.cwd()),
            capture_output=True,
            timeout=3,
        )
        if proc.returncode == 0:
            return True
        if proc.returncode == 1:
            return False
        return None
    except Exception:
        return None


def _signed(origin: str, key, payload: dict[str, Any]) -> dict[str, Any]:
    return {**payload, "device_id": key.device_id, "proof": key.proof(origin, "workspace")}


def send_env(
    origin: str,
    channel_id: str,
    recipient_device_id: str,
    env_path: str | Path,
    only_keys: list[str] | None = None,
    expires_in: int = 600,
) -> dict[str, Any]:
    path = Path(env_path).expanduser().resolve()
    if not path.is_file():
        raise IdentityError(f"No existe el archivo .env: {path}")
    all_vars = parse_env(path.read_text(encoding="utf-8"))
    if only_keys:
        selected = {k: all_vars[k] for k in only_keys if k in all_vars}
    else:
        selected = all_vars
    if not selected:
        raise IdentityError("No se encontraron variables para enviar.")

    device = DeviceVault(origin).load()
    if device is None:
        raise IdentityError("Esta laptop no está registrada en Relay.")
    devices = list_channel_devices(origin, channel_id)["devices"]
    recipient = next((d for d in devices if d["id"] == recipient_device_id), None)
    if recipient is None:
        raise IdentityError("El dispositivo destinatario no pertenece a este canal.")

    recipient_pub = crypto.load_public(_trusted_public(recipient, origin, device))
    dek = os.urandom(32)
    secret_id = str(uuid4())
    raw_envelope = crypto.wrap_channel_key(
        device.encryption_private(), recipient_pub, dek,
        channel_id, device.device_id, recipient_device_id,
    )
    signed_envelope = crypto.sign_envelope(
        device.private, raw_envelope, channel_id, secret_id, device.device_id, recipient_device_id,
    )
    aad = f"relay-secret-v1|{channel_id}|{device.device_id}|{recipient_device_id}".encode("utf-8")
    nonce = os.urandom(12)
    plaintext = format_env(selected).encode("utf-8")
    ciphertext = AESGCM(dek).encrypt(nonce, plaintext, aad)
    if len(ciphertext) > 98304:
        raise IdentityError("El archivo .env excede el límite seguro (96 KiB).")

    result = request_json(
        origin, "/v1/secrets/send",
        _signed(origin, device, {
            "secret_id": secret_id,
            "channel_id": channel_id,
            "recipient_device_id": recipient_device_id,
            "variable_names": list(selected.keys()),
            "envelope": signed_envelope,
            "nonce": crypto.b64(nonce),
            "ciphertext": crypto.b64(ciphertext),
            "expires_in": expires_in,
        }),
    )
    return {
        "secret_id": result["secret_id"],
        "recipient_device_id": recipient_device_id,
        "variable_names": result["variable_names"],
        "expires_at": result["expires_at"],
    }


def list_pending(origin: str) -> dict[str, Any]:
    """Safe metadata-only view (no values). Allowed for MCP awareness."""
    device = DeviceVault(origin).load()
    if device is None:
        raise IdentityError("Esta laptop no está registrada en Relay.")
    return request_json(origin, "/v1/secrets/pending", _signed(origin, device, {}))


def receive_env(
    origin: str,
    secret_id: str,
    out_path: str | Path,
    merge: bool = False,
    allow_untracked: bool = False,
) -> dict[str, Any]:
    """Receive, verify, decrypt and write a burn-after-read .env bundle."""
    target = Path(out_path).expanduser().resolve()
    ignored = is_gitignored(target)
    if ignored is False and not allow_untracked:
        raise IdentityError(
            f"{target.name} NO está en .gitignore. Agrégalo a .gitignore o usa --allow-untracked."
        )
    device = DeviceVault(origin).load()
    if device is None:
        raise IdentityError("Esta laptop no está registrada en Relay.")
    payload = request_json(
        origin, "/v1/secrets/receive",
        _signed(origin, device, {"secret_id": secret_id}),
        max_bytes=200000,
    )
    sender = payload["sender"]
    _trusted_public(sender, origin, device)
    raw_envelope = crypto.verify_envelope(
        Ed25519PublicKey.from_public_bytes(crypto.unb64(sender["authentication_key"], 32)),
        payload["envelope"],
        payload["channel_id"],
        payload["secret_id"],
        payload["sender_device_id"],
        device.device_id,
    )
    dek = crypto.unwrap_channel_key(
        device.encryption_private(), raw_envelope,
        payload["channel_id"], payload["sender_device_id"], device.device_id,
    )
    aad = f"relay-secret-v1|{payload['channel_id']}|{payload['sender_device_id']}|{device.device_id}".encode("utf-8")
    plaintext = AESGCM(dek).decrypt(crypto.unb64(payload["nonce"], 12), crypto.unb64(payload["ciphertext"]), aad)
    incoming = parse_env(plaintext.decode("utf-8"))

    target.parent.mkdir(parents=True, exist_ok=True)
    if merge and target.exists():
        merged = parse_env(target.read_text(encoding="utf-8"))
        merged.update(incoming)
        target.write_text(format_env(merged), encoding="utf-8")
    else:
        target.write_text(format_env(incoming), encoding="utf-8")
    try:
        os.chmod(target, 0o600)
    except OSError:
        pass
    return {
        "secret_id": secret_id,
        "written_to": str(target),
        "variable_names": list(incoming.keys()),
        "merged": merge,
    }
