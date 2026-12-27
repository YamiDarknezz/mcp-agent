"""End-to-end encrypted file sharing over HTTPS.

Each file uses a fresh random 32-byte DEK wrapped with the channel key.
File names, MIME type, notes and content are encrypted client-side.
Downloaded files are never executed and file names are sanitized against path traversal.
"""

from __future__ import annotations

from hashlib import sha256
import json
import mimetypes
import os
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

if __package__:
    from . import relay_crypto as crypto
    from .relay_identity import DeviceVault, IdentityError, request_json
    from .relay_keys import ChannelKeyStore
else:
    import relay_crypto as crypto
    from relay_identity import DeviceVault, IdentityError, request_json
    from relay_keys import ChannelKeyStore

MAX_LOCAL_FILE_BYTES = 25 * 1024 * 1024


def _signed(origin: str, key, payload: dict[str, Any]) -> dict[str, Any]:
    return {**payload, "device_id": key.device_id, "proof": key.proof(origin, "workspace")}


def _encrypt_blob(key: bytes, aad: bytes, plaintext: bytes) -> tuple[str, str]:
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return crypto.b64(nonce), crypto.b64(ciphertext)


def _decrypt_blob(key: bytes, aad: bytes, nonce_b64: str, ciphertext_b64: str) -> bytes:
    nonce = crypto.unb64(nonce_b64, 12)
    ciphertext = crypto.unb64(ciphertext_b64)
    return AESGCM(key).decrypt(nonce, ciphertext, aad)


def _safe_filename(name: str) -> str:
    base = Path(name.replace("\\", "/")).name.strip()
    if not base or base in {".", ".."}:
        return "relay-file.bin"
    return base[:180]


def upload(
    origin: str,
    channel_id: str,
    local_path: str | Path,
    note: str = "",
    kind: str = "file",
    extra_meta: dict[str, Any] | None = None,
    expires_in: int | None = None,
) -> dict[str, Any]:
    path = Path(local_path).expanduser().resolve()
    if not path.is_file():
        raise IdentityError(f"No existe el archivo: {path}")
    raw = path.read_bytes()
    if not raw:
        raise IdentityError("No se puede enviar un archivo vacío.")
    if len(raw) > MAX_LOCAL_FILE_BYTES:
        raise IdentityError(f"El archivo supera el límite de {MAX_LOCAL_FILE_BYTES // (1024 * 1024)} MiB.")
    device = DeviceVault(origin).load()
    if device is None:
        raise IdentityError("Esta laptop no está registrada en Relay.")
    store = ChannelKeyStore(origin)
    channel_key = store.load(channel_id)
    if channel_key is None:
        raise IdentityError("Esta laptop no tiene la clave de este canal.")
    key_id = store.active_key_id(channel_id)
    dek = os.urandom(32)
    meta = {
        "name": _safe_filename(path.name),
        "size": len(raw),
        "mime": mimetypes.guess_type(path.name)[0] or "application/octet-stream",
        "sha256": sha256(raw).hexdigest(),
        "kind": kind,
        "note": (note or "")[:500],
    }
    if extra_meta:
        meta["extra"] = extra_meta
    meta_bytes = json.dumps(meta, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    aad_meta = f"relay-file-meta-v1|{channel_id}".encode("utf-8")
    aad_dek = f"relay-file-dek-v1|{channel_id}".encode("utf-8")
    aad_body = f"relay-file-body-v1|{channel_id}".encode("utf-8")
    meta_nonce, meta_ct = _encrypt_blob(channel_key, aad_meta, meta_bytes)
    dek_nonce, wrapped_dek = _encrypt_blob(channel_key, aad_dek, dek)
    _, body_ct = _encrypt_blob(dek, aad_body, raw)
    # Prepend body nonce to ciphertext so download payload stays self-contained.
    body_nonce = os.urandom(12)
    body_sealed = body_nonce + AESGCM(dek).encrypt(body_nonce, raw, aad_body)
    payload: dict[str, Any] = {
        "channel_id": channel_id,
        "key_id": key_id,
        "meta_nonce": meta_nonce,
        "encrypted_metadata": meta_ct,
        "dek_nonce": dek_nonce,
        "wrapped_dek": wrapped_dek,
        "ciphertext": crypto.b64(body_sealed),
    }
    if expires_in is not None:
        payload["expires_in"] = expires_in
    result = request_json(origin, "/v1/files/upload", _signed(origin, device, payload), max_bytes=16384)
    return {**result, "name": meta["name"], "size": meta["size"], "kind": kind}


def list_files(origin: str, channel_id: str, limit: int = 30) -> dict[str, Any]:
    device = DeviceVault(origin).load()
    if device is None:
        raise IdentityError("Esta laptop no está registrada en Relay.")
    store = ChannelKeyStore(origin)
    result = request_json(
        origin, "/v1/files/list",
        _signed(origin, device, {"channel_id": channel_id, "limit": limit}),
    )
    items = []
    aad_meta = f"relay-file-meta-v1|{channel_id}".encode("utf-8")
    for row in result.get("files", []):
        channel_key = store.load(channel_id, row.get("key_id")) or store.load(channel_id)
        meta: dict[str, Any] = {"name": "<clave local faltante>"}
        if channel_key is not None:
            try:
                raw_meta = _decrypt_blob(channel_key, aad_meta, row["meta_nonce"], row["encrypted_metadata"])
                meta = json.loads(raw_meta.decode("utf-8"))
            except Exception:
                meta = {"name": "<no descifrable>"}
        items.append({
            "file_id": row["file_id"],
            "uploader_device_id": row["uploader_device_id"],
            "is_historical": row["is_historical"],
            "expires_at": row["expires_at"],
            "created_at": row["created_at"],
            **meta,
        })
    return {"files": items}


def download(origin: str, channel_id: str, file_id: str, dest_dir: str | Path) -> dict[str, Any]:
    device = DeviceVault(origin).load()
    if device is None:
        raise IdentityError("Esta laptop no está registrada en Relay.")
    store = ChannelKeyStore(origin)
    max_b64 = int(MAX_LOCAL_FILE_BYTES * 1.45) + 65536
    row = request_json(
        origin, "/v1/files/download",
        _signed(origin, device, {"channel_id": channel_id, "file_id": file_id}),
        max_bytes=max_b64,
    )
    channel_key = store.load(channel_id, row.get("key_id")) or store.load(channel_id)
    if channel_key is None:
        raise IdentityError("Esta laptop no tiene la clave necesaria para descifrar este archivo.")
    aad_meta = f"relay-file-meta-v1|{channel_id}".encode("utf-8")
    aad_dek = f"relay-file-dek-v1|{channel_id}".encode("utf-8")
    aad_body = f"relay-file-body-v1|{channel_id}".encode("utf-8")
    meta = json.loads(
        _decrypt_blob(channel_key, aad_meta, row["meta_nonce"], row["encrypted_metadata"]).decode("utf-8")
    )
    dek = _decrypt_blob(channel_key, aad_dek, row["dek_nonce"], row["wrapped_dek"])
    sealed = crypto.unb64(row["ciphertext"])
    if len(sealed) < 28:
        raise IdentityError("Archivo cifrado truncado.")
    plaintext = AESGCM(dek).decrypt(sealed[:12], sealed[12:], aad_body)
    expected_sha = meta.get("sha256")
    if expected_sha and sha256(plaintext).hexdigest() != expected_sha:
        raise IdentityError("La verificación de integridad SHA-256 del archivo falló.")
    target_dir = Path(dest_dir).expanduser().resolve()
    target_dir.mkdir(parents=True, exist_ok=True)
    filename = _safe_filename(meta.get("name", f"{file_id}.bin"))
    target = (target_dir / filename).resolve()
    if target_dir not in target.parents:
        raise IdentityError("Ruta de destino inválida.")
    target.write_bytes(plaintext)
    try:
        os.chmod(target, 0o600)
    except OSError:
        pass
    return {
        "file_id": file_id,
        "saved_to": str(target),
        "name": filename,
        "size": len(plaintext),
        "sha256": sha256(plaintext).hexdigest(),
        "kind": meta.get("kind", "file"),
        "note": meta.get("note", ""),
    }
