"""Key setup and distribution for Relay end-to-end encryption.

The server sees only signed public keys and opaque envelopes. Channel keys
are kept in the OS credential vault, one per channel and server origin.
"""

import hashlib
import hmac
import json
from typing import Any
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

if __package__:
    from . import relay_crypto as crypto
    from .relay_identity import DeviceVault, IdentityError, request_json
else:
    import relay_crypto as crypto
    from relay_identity import DeviceVault, IdentityError, request_json


class ChannelKeyStore:
    def __init__(self, origin, backend=None):
        self.service = "Relay channel " + hashlib.sha256(origin.encode("ascii")).hexdigest()
        self.backend = backend or DeviceVault(origin).backend

    def save(self, channel_id: str, key: bytes, key_id: str | None = None):
        encoded = crypto.b64(key)
        self.backend.set_password(self.service, channel_id, encoded)
        if key_id:
            self.backend.set_password(self.service, f"{channel_id}:{key_id}", encoded)
            self.backend.set_password(self.service, f"{channel_id}:active", key_id)

    def active_key_id(self, channel_id: str) -> str | None:
        try:
            return self.backend.get_password(self.service, f"{channel_id}:active")
        except Exception:
            return None

    def retired_keys(self, channel_id: str) -> list[dict[str, Any]]:
        try:
            raw = self.backend.get_password(self.service, f"{channel_id}:retired")
        except Exception:
            return []
        if not raw:
            return []
        try:
            data = json.loads(raw)
        except ValueError:
            return []
        return [entry for entry in data if isinstance(entry, dict) and entry.get("key_id")]

    def retire(self, channel_id: str, old_key_id: str, retired_at_seq: int) -> None:
        entries = self.retired_keys(channel_id)
        if any(e["key_id"] == old_key_id for e in entries):
            return
        entries.append({
            "key_id": old_key_id,
            "retired_at_seq": max(0, int(retired_at_seq)),
            "read_only": True,
        })
        self.backend.set_password(self.service, f"{channel_id}:retired", json.dumps(entries))

    def is_read_only(self, channel_id: str, key_id: str) -> bool:
        return any(e["key_id"] == key_id and e.get("read_only", True) for e in self.retired_keys(channel_id))

    def load(self, channel_id: str, key_id: str | None = None) -> bytes | None:
        entry = f"{channel_id}:{key_id}" if key_id else channel_id
        try:
            value = self.backend.get_password(self.service, entry)
        except Exception:
            raise IdentityError("No se pudo leer la clave del canal desde el almacén seguro.") from None
        if value is None:
            return None
        return crypto.unb64(value, crypto.KEY_SIZE)


class TrustedDeviceStore:
    """Pins both public keys after an out-of-band fingerprint comparison."""

    def __init__(self, origin, backend=None):
        self.service = "Relay trusted device " + hashlib.sha256(origin.encode("ascii")).hexdigest()
        self.backend = backend or DeviceVault(origin).backend

    def verify(self, device_id: str, auth: bytes, encryption: bytes):
        try:
            expected = self.backend.get_password(self.service, device_id)
        except Exception:
            raise IdentityError("No se pudo leer la confianza del dispositivo.") from None
        actual = crypto.device_fingerprint(auth, encryption)
        if not expected or not hmac.compare_digest(expected, actual):
            raise IdentityError("Dispositivo no verificado o clave modificada; compara la huella fuera de Relay.")

    def unpin(self, device_id: str):
        try:
            self.backend.delete_password(self.service, device_id)
        except Exception:
            raise IdentityError("No se encontró una huella fijada para este dispositivo.") from None

    def pin(self, device_id: str, auth: bytes, encryption: bytes, confirmed_fingerprint: str):
        normalized = confirmed_fingerprint.replace("-", "").replace(" ", "").lower()
        actual = crypto.device_fingerprint(auth, encryption)
        if not hmac.compare_digest(actual, normalized):
            raise IdentityError("La huella confirmada no coincide con el dispositivo.")
        try:
            previous = self.backend.get_password(self.service, device_id)
            if previous and not hmac.compare_digest(previous, actual):
                raise IdentityError("La clave de este dispositivo cambió; no se reemplaza automáticamente.")
            self.backend.set_password(self.service, device_id, actual)
        except IdentityError:
            raise
        except Exception:
            raise IdentityError("No se pudo guardar la confianza del dispositivo.") from None


def format_fingerprint(fingerprint: str) -> str:
    """Group a hex fingerprint in 4-character blocks for easy human comparison."""
    clean = fingerprint.replace("-", "").replace(" ", "").lower()
    return "-".join(clean[i:i + 4] for i in range(0, len(clean), 4))


def public_device_fingerprint(device: dict[str, Any], origin: str) -> str:
    encryption = _verified_public(device, origin)
    return crypto.device_fingerprint(crypto.unb64(device["authentication_key"], 32), encryption)


def trust_device(origin: str, device_id: str, fingerprint: str, channel_id: str | None = None):
    catalog = list_channel_devices(origin, channel_id)["devices"] if channel_id else list_devices(origin)["devices"]
    device = next((d for d in catalog if d["id"] == device_id), None)
    if device is None:
        raise IdentityError("No se encontró el dispositivo activo.")
    encryption = _verified_public(device, origin)
    TrustedDeviceStore(origin).pin(
        device_id, crypto.unb64(device["authentication_key"], 32), encryption, fingerprint,
    )


def untrust_device(origin: str, device_id: str):
    TrustedDeviceStore(origin).unpin(device_id)


def _trusted_public(device: dict[str, Any], origin: str, local_key) -> bytes:
    encryption = _verified_public(device, origin)
    auth = crypto.unb64(device["authentication_key"], 32)
    if device["id"] == local_key.device_id:
        if (auth != local_key.private.public_key().public_bytes_raw()
                or encryption != crypto.public_bytes(local_key.encryption_public())):
            raise IdentityError("La identidad local no coincide con el directorio de Relay.")
    else:
        TrustedDeviceStore(origin).verify(device["id"], auth, encryption)
    return encryption


def _signed(origin, key, payload):
    return {**payload, "device_id": key.device_id, "proof": key.proof(origin, "workspace")}


def setup(origin: str) -> dict[str, Any]:
    """Derive, sign and publish this device's encryption public key."""
    key = DeviceVault(origin).load()
    if key is None:
        raise IdentityError("Esta laptop no está registrada en Relay.")
    result = request_json(
        origin, "/v1/devices/encryption-key",
        _signed(origin, key, {
            "public_key": crypto.b64(crypto.public_bytes(key.encryption_public())),
            "signature": crypto.b64(key.encryption_signature()),
        }),
    )
    if result.get("fingerprint") != key.fingerprint():
        raise IdentityError("La huella devuelta por Relay no coincide con la clave local.")
    return {
        "fingerprint": key.fingerprint(), "device_id": key.device_id,
        "trust_fingerprint": crypto.device_fingerprint(
            key.private.public_key().public_bytes_raw(), crypto.public_bytes(key.encryption_public()),
        ),
    }


def list_devices(origin: str) -> dict[str, Any]:
    key = DeviceVault(origin).load()
    if key is None:
        raise IdentityError("Esta laptop no está registrada en Relay.")
    return request_json(origin, "/v1/devices/list", _signed(origin, key, {}))


def list_channel_devices(origin: str, channel_id: str) -> dict[str, Any]:
    key = DeviceVault(origin).load()
    if key is None:
        raise IdentityError("Esta laptop no está registrada en Relay.")
    return request_json(
        origin, "/v1/keys/channel-devices", _signed(origin, key, {"channel_id": channel_id}),
    )


def pending_rotations(origin: str) -> dict[str, Any]:
    key = DeviceVault(origin).load()
    if key is None:
        raise IdentityError("Esta laptop no está registrada en Relay.")
    return request_json(origin, "/v1/keys/pending-rotations", _signed(origin, key, {}))


def rotate(
    origin: str,
    channel_id: str,
    replaces_key_id: str | None = None,
    recipients: list[str] | None = None,
    retired_at_seq: int = 0,
) -> dict[str, Any]:
    """Generate and publish a new channel key, retiring the previous one as read-only."""
    key = DeviceVault(origin).load()
    if key is None:
        raise IdentityError("Esta laptop no está registrada en Relay.")
    store = ChannelKeyStore(origin)
    active = store.active_key_id(channel_id)
    if replaces_key_id and active and active != replaces_key_id and store.is_read_only(channel_id, replaces_key_id):
        # Idempotent retry: this rotation was already performed and retired locally.
        return {
            "status": "already_rotated",
            "channel_id": channel_id,
            "key_id": active,
            "replaced_key_id": replaces_key_id,
        }
    old_key_id = replaces_key_id or active
    if not old_key_id:
        fetched = request_json(origin, "/v1/keys/fetch", _signed(origin, key, {"channel_id": channel_id}))
        old_key_id = fetched["key_id"]
    devices = [
        d for d in list_channel_devices(origin, channel_id)["devices"]
        if d.get("encryption_key") and not d.get("revoked_at") and not d.get("revoked")
    ]
    targets = recipients if recipients is not None else [d["id"] for d in devices]
    selected = [d for d in devices if d["id"] in targets]
    if not selected or set(targets) != {d["id"] for d in selected}:
        raise IdentityError("Hay destinatarios inexistentes, revocados o sin clave de cifrado publicada.")
    new_key = crypto.new_channel_key()
    new_key_id = str(uuid4())
    envelopes = {}
    for device in selected:
        recipient_public = crypto.load_public(_trusted_public(device, origin, key))
        envelope = crypto.wrap_channel_key(
            key.encryption_private(), recipient_public, new_key,
            channel_id, key.device_id, device["id"],
        )
        envelopes[device["id"]] = crypto.sign_envelope(
            key.private, envelope, channel_id, new_key_id, key.device_id, device["id"],
        )
    result = request_json(
        origin, "/v1/keys/rotate",
        _signed(origin, key, {
            "channel_id": channel_id,
            "key_id": new_key_id,
            "replaces_key_id": old_key_id,
            "envelopes": envelopes,
        }),
    )
    if store.load(channel_id, old_key_id) is not None or store.load(channel_id) is not None:
        store.retire(channel_id, old_key_id, retired_at_seq)
    store.save(channel_id, new_key, new_key_id)
    return {**result, "status": "rotated", "recipients": sorted(envelopes)}


rotate_channel_key = rotate


def _verified_public(device: dict[str, Any], origin: str) -> bytes:
    public = device.get("encryption_key")
    signature = device.get("signature") or device.get("encryption_signature")
    auth = device.get("authentication_key")
    if not public or not signature or not auth:
        raise IdentityError("Un dispositivo todavía no tiene clave de cifrado publicada.")
    xpub = crypto.load_public(crypto.unb64(public, crypto.KEY_SIZE))
    edpub = Ed25519PublicKey.from_public_bytes(crypto.unb64(auth, 32))
    if not crypto.verify_encryption_key(edpub, xpub, crypto.unb64(signature, 64)):
        raise IdentityError("La clave pública de un dispositivo no está firmada por su clave de autenticación.")
    if crypto.fingerprint(crypto.public_bytes(xpub)) != device.get("fingerprint"):
        raise IdentityError("La huella de un dispositivo no coincide con su clave pública.")
    return crypto.public_bytes(xpub)


def share(
    origin: str, channel_id: str, recipients: list[str] | None = None, key_id: str | None = None
) -> dict[str, Any]:
    """Create or extend a channel key, wrapping it for each authorized device."""
    key = DeviceVault(origin).load()
    if key is None:
        raise IdentityError("Esta laptop no está registrada en Relay.")
    devices = list_devices(origin)["devices"]
    mine = next((d for d in devices if d["id"] == key.device_id), None)
    if mine is None or not mine.get("encryption_key"):
        raise IdentityError("Ejecuta setup_encryption antes de compartir una clave de canal.")
    store = ChannelKeyStore(origin)
    channel_key = store.load(channel_id) if key_id else None
    if key_id and channel_key is None:
        raise IdentityError("No tienes la clave de este canal; ejecuta load_channel_key primero.")
    if channel_key is None:
        channel_key = crypto.new_channel_key()
        key_id = str(uuid4())
    envelopes = {}
    targets = recipients if recipients is not None else [d["id"] for d in devices if d.get("encryption_key")]
    selected = [d for d in devices if d["id"] in targets and d.get("encryption_key")]
    if not selected or set(targets) != {d["id"] for d in selected}:
        raise IdentityError("Hay destinatarios inexistentes o sin clave de cifrado publicada.")
    for device in selected:
        recipient_public = crypto.load_public(_trusted_public(device, origin, key))
        envelope = crypto.wrap_channel_key(
            key.encryption_private(), recipient_public, channel_key,
            channel_id, key.device_id, device["id"],
        )
        envelopes[device["id"]] = crypto.sign_envelope(
            key.private, envelope, channel_id, key_id, key.device_id, device["id"],
        )
    body = _signed(origin, key, {
        "channel_id": channel_id, "key_id": key_id, "envelopes": envelopes,
    })
    result = request_json(origin, "/v1/keys/publish", body)
    store.save(channel_id, channel_key, key_id)
    return {**result, "recipients": sorted(envelopes)}


def load(origin: str, channel_id: str) -> dict[str, Any]:
    """Fetch and unwrap this device's channel key, verifying signer identity."""
    key = DeviceVault(origin).load()
    if key is None:
        raise IdentityError("Esta laptop no está registrada en Relay.")
    result = request_json(
        origin, "/v1/keys/fetch", _signed(origin, key, {"channel_id": channel_id})
    )
    sender = next((d for d in result["devices"] if d["id"] == result["sender_device_id"]), None)
    if sender is None:
        raise IdentityError("No se pudo verificar el dispositivo que envió la clave.")
    _trusted_public(sender, origin, key)
    try:
        envelope = crypto.verify_envelope(
            Ed25519PublicKey.from_public_bytes(crypto.unb64(sender["authentication_key"], 32)),
            result["envelope"], result["channel_id"], result["key_id"],
            result["sender_device_id"], key.device_id,
        )
    except ValueError:
        raise IdentityError("Sobre de clave inválido o antiguo: no se aceptó.") from None
    channel_key = crypto.unwrap_channel_key(
        key.encryption_private(), envelope,
        result["channel_id"], result["sender_device_id"], key.device_id,
    )
    ChannelKeyStore(origin).save(channel_id, channel_key, result["key_id"])
    return {
        "channel_id": result["channel_id"],
        "key_id": result["key_id"],
        "fingerprint": crypto.fingerprint(channel_key),
        "role": result["role"],
    }


def has_local_key(origin: str, channel_id: str) -> bool:
    return ChannelKeyStore(origin).load(channel_id) is not None


def ensure(origin: str, channel_id: str) -> dict[str, Any]:
    """Create or reuse a channel key and load it here, without rotating existing keys."""
    if has_local_key(origin, channel_id):
        try:
            result = load(origin, channel_id)
        except IdentityError:
            return {"status": "already_local", "channel_id": channel_id, "key_id": None}
        return {"status": "already_local", **result}
    try:
        loaded = load(origin, channel_id)
        return {"status": "loaded", **loaded}
    except IdentityError as error:
        if error.status not in (None, 404):
            raise
    shared = share(origin, channel_id)
    loaded = load(origin, channel_id)
    return {
        "status": "created",
        "recipients": shared.get("recipients", []),
        **loaded,
    }


def encrypt(
    origin: str, channel_id: str, seq: int, plaintext: bytes, key_id: str | None = None
) -> dict[str, str]:
    store = ChannelKeyStore(origin)
    if key_id and store.is_read_only(channel_id, key_id):
        raise IdentityError("La clave retirada es de solo lectura y no puede cifrar mensajes nuevos.")
    active = store.active_key_id(channel_id)
    if key_id and active and key_id != active:
        raise IdentityError("Solo la clave vigente del canal puede cifrar mensajes nuevos.")
    key = store.load(channel_id)
    if key is None:
        raise IdentityError("Esta laptop no tiene la clave de este canal.")
    nonce, ciphertext = crypto.encrypt_message(key, channel_id, seq, plaintext)
    return {"nonce": nonce, "ciphertext": ciphertext}


def decrypt(
    origin: str, channel_id: str, seq: int, nonce: str, ciphertext: str, key_id: str | None = None
) -> bytes:
    store = ChannelKeyStore(origin)
    if key_id:
        if store.is_read_only(channel_id, key_id):
            entry = next(e for e in store.retired_keys(channel_id) if e["key_id"] == key_id)
            if seq > entry.get("retired_at_seq", 0):
                raise IdentityError("Una clave retirada no puede descifrar mensajes posteriores al retiro.")
        old_key = store.load(channel_id, key_id)
        if old_key is None:
            raise IdentityError("Esta laptop no tiene la clave solicitada para este canal.")
        return crypto.decrypt_message(old_key, channel_id, seq, nonce, ciphertext)

    active_key = store.load(channel_id)
    if active_key is None:
        raise IdentityError("Esta laptop no tiene la clave de este canal.")
    try:
        return crypto.decrypt_message(active_key, channel_id, seq, nonce, ciphertext)
    except ValueError:
        last_error: Exception | None = None
        for entry in reversed(store.retired_keys(channel_id)):
            if seq > entry.get("retired_at_seq", 0):
                continue
            retired_key = store.load(channel_id, entry["key_id"])
            if retired_key is None:
                continue
            try:
                return crypto.decrypt_message(retired_key, channel_id, seq, nonce, ciphertext)
            except ValueError as err:
                last_error = err
        if last_error is not None:
            raise last_error
        raise
