"""Encrypted file storage and burn-after-read secret bundles (.env).

The server never sees file names, plaintext bytes, or .env values.
"""

from datetime import UTC, datetime, timedelta
from hashlib import sha256
import os
from pathlib import Path
from uuid import uuid4

from sqlalchemy import text

from server import authorization as policy, identity, keys
from server.workspace import _scope

MAX_FILE_BYTES = max(1024 * 1024, int(os.getenv("MCP_MAX_FILE_BYTES", str(25 * 1024 * 1024))))
DEFAULT_SECRET_TTL = 600
MIN_SECRET_TTL = 60
MAX_SECRET_TTL = 3600


def files_root() -> Path:
    root = Path(os.getenv("MCP_FILES_DIR", "/var/lib/relay-files"))
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    return root


async def _access(conn, user_id, channel_id, permission):
    channel, role = await _scope(conn, user_id, channel_id)
    if not policy.allows(role, policy.ChannelKind(channel["kind"]), permission):
        raise identity.Denied(403)
    return role


async def upload_file(conn, user_id, body):
    await _access(conn, user_id, body.channel_id, policy.Permission.UPLOAD_FILE)
    meta_nonce = keys._unb64(body.meta_nonce, 32)
    meta_ct = keys._unb64(body.encrypted_metadata, 12000)
    dek_nonce = keys._unb64(body.dek_nonce, 32)
    wrapped_dek = keys._unb64(body.wrapped_dek, 1024)
    blob = keys._unb64(body.ciphertext, int(MAX_FILE_BYTES * 1.4) + 128)
    if len(meta_nonce) != 12 or len(dek_nonce) != 12:
        raise identity.Denied(422)
    if not 16 <= len(blob) <= MAX_FILE_BYTES:
        raise identity.Denied(413 if len(blob) > MAX_FILE_BYTES else 422)
    digest = sha256(blob).digest()
    file_id = uuid4()
    storage_key = f"{body.channel_id}/{file_id}.bin"
    dest = (files_root() / storage_key).resolve()
    if files_root().resolve() not in dest.parents:
        raise identity.Denied(400)
    dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    dest.write_bytes(blob)
    try:
        os.chmod(dest, 0o600)
    except OSError:
        pass
    expires_at = None
    if body.expires_in is not None:
        expires_at = datetime.now(UTC) + timedelta(seconds=max(60, min(30 * 86400, body.expires_in)))
    await conn.execute(
        text("""INSERT INTO channel_files
                (id, channel_id, uploader_device_id, key_id, meta_nonce, encrypted_metadata,
                 wrapped_dek, dek_nonce, ciphertext_size, sha256_ciphertext, storage_key, expires_at)
                VALUES (:id, :channel, :uploader, :key_id, :meta_nonce, :meta_ct,
                        :wrapped_dek, :dek_nonce, :size, :digest, :storage_key, :expires_at)"""),
        {
            "id": file_id, "channel": body.channel_id, "uploader": body.device_id,
            "key_id": body.key_id, "meta_nonce": meta_nonce, "meta_ct": meta_ct,
            "wrapped_dek": wrapped_dek, "dek_nonce": dek_nonce, "size": len(blob),
            "digest": digest, "storage_key": storage_key, "expires_at": expires_at,
        },
    )
    await conn.execute(
        text("SELECT pg_notify('relay_messages', :channel)"),
        {"channel": str(body.channel_id)},
    )
    return {
        "file_id": str(file_id),
        "channel_id": str(body.channel_id),
        "ciphertext_size": len(blob),
        "sha256_ciphertext": digest.hex(),
        "expires_at": expires_at,
    }


async def list_files(conn, user_id, body):
    await _access(conn, user_id, body.channel_id, policy.Permission.DOWNLOAD_FILE)
    rows = await keys._all(
        conn, """SELECT id, uploader_device_id, key_id, meta_nonce, encrypted_metadata,
                        ciphertext_size, is_historical, expires_at, created_at
                 FROM channel_files
                 WHERE channel_id = :channel
                   AND (expires_at IS NULL OR expires_at > :now)
                 ORDER BY created_at DESC LIMIT :limit""",
        channel=body.channel_id, now=datetime.now(UTC), limit=body.limit,
    )
    return {
        "files": [
            {
                "file_id": str(r["id"]),
                "uploader_device_id": str(r["uploader_device_id"]),
                "key_id": str(r["key_id"]) if r["key_id"] else None,
                "meta_nonce": keys._b64(r["meta_nonce"]),
                "encrypted_metadata": keys._b64(r["encrypted_metadata"]),
                "ciphertext_size": r["ciphertext_size"],
                "is_historical": r["is_historical"],
                "expires_at": r["expires_at"],
                "created_at": r["created_at"],
            }
            for r in rows
        ]
    }


async def download_file(conn, user_id, body):
    row = await keys._one(
        conn, """SELECT * FROM channel_files WHERE id = :id AND channel_id = :channel""",
        id=body.file_id, channel=body.channel_id,
    )
    if row is None:
        raise identity.Denied(404)
    if row["expires_at"] is not None and row["expires_at"] <= datetime.now(UTC):
        raise identity.Denied(410)
    perm = (
        policy.Permission.DOWNLOAD_HISTORICAL_FILE
        if row["is_historical"]
        else policy.Permission.DOWNLOAD_FILE
    )
    await _access(conn, user_id, body.channel_id, perm)
    src = (files_root() / row["storage_key"]).resolve()
    if files_root().resolve() not in src.parents or not src.exists():
        raise identity.Denied(404)
    blob = src.read_bytes()
    return {
        "file_id": str(row["id"]),
        "channel_id": str(row["channel_id"]),
        "key_id": str(row["key_id"]) if row["key_id"] else None,
        "meta_nonce": keys._b64(row["meta_nonce"]),
        "encrypted_metadata": keys._b64(row["encrypted_metadata"]),
        "dek_nonce": keys._b64(row["dek_nonce"]),
        "wrapped_dek": keys._b64(row["wrapped_dek"]),
        "ciphertext": keys._b64(blob),
        "sha256_ciphertext": row["sha256_ciphertext"].hex(),
    }


async def send_secret(conn, user_id, body):
    await _access(conn, user_id, body.channel_id, policy.Permission.POST_MESSAGE)
    recipient = await keys._one(
        conn, """SELECT user_id FROM devices
                 WHERE id = :id AND revoked_at IS NULL AND encryption_public_key IS NOT NULL""",
        id=body.recipient_device_id,
    )
    if recipient is None:
        raise identity.Denied(404)
    await _access(conn, recipient["user_id"], body.channel_id, policy.Permission.READ_MESSAGES)
    envelope = keys._unb64(body.envelope, 4096)
    nonce = keys._unb64(body.nonce, 32)
    ciphertext = keys._unb64(body.ciphertext, 131072)
    if len(nonce) != 12 or not 16 <= len(ciphertext) <= 98304:
        raise identity.Denied(422)
    ttl = DEFAULT_SECRET_TTL if body.expires_in is None else max(MIN_SECRET_TTL, min(MAX_SECRET_TTL, body.expires_in))
    expires_at = datetime.now(UTC) + timedelta(seconds=ttl)
    secret_id = body.secret_id or uuid4()
    names = [str(n)[:64] for n in (body.variable_names or [])[:128]]
    await conn.execute(
        text("""INSERT INTO secret_bundles
                (id, channel_id, sender_device_id, recipient_device_id,
                 variable_names, envelope, nonce, ciphertext, expires_at)
                VALUES (:id, :channel, :sender, :recipient, :names, :envelope, :nonce, :ct, :expires)"""),
        {
            "id": secret_id, "channel": body.channel_id, "sender": body.device_id,
            "recipient": body.recipient_device_id, "names": names,
            "envelope": envelope, "nonce": nonce, "ct": ciphertext, "expires": expires_at,
        },
    )
    await identity.record_security_event(conn, "secret_bundle_sent", secret_id)
    return {
        "secret_id": str(secret_id),
        "recipient_device_id": str(body.recipient_device_id),
        "variable_names": names,
        "expires_at": expires_at,
    }


async def pending_secrets(conn, user_id, device_id):
    rows = await keys._all(
        conn, """SELECT id, channel_id, sender_device_id, variable_names, expires_at, created_at
                 FROM secret_bundles
                 WHERE recipient_device_id = :device
                   AND consumed_at IS NULL AND expires_at > :now
                 ORDER BY created_at DESC LIMIT 50""",
        device=device_id, now=datetime.now(UTC),
    )
    items = []
    for r in rows:
        try:
            await _access(conn, user_id, r["channel_id"], policy.Permission.READ_MESSAGES)
        except identity.Denied:
            continue
        items.append({
            "secret_id": str(r["id"]),
            "channel_id": str(r["channel_id"]),
            "sender_device_id": str(r["sender_device_id"]),
            "variable_names": list(r["variable_names"] or []),
            "expires_at": r["expires_at"],
            "created_at": r["created_at"],
        })
    return {"secrets": items}


async def receive_secret(conn, user_id, device_id, secret_id):
    row = await keys._one(
        conn, "SELECT * FROM secret_bundles WHERE id = :id FOR UPDATE", id=secret_id,
    )
    if row is None:
        raise identity.Denied(404)
    if row["recipient_device_id"] != device_id:
        raise identity.Denied(403)
    now = datetime.now(UTC)
    if row["consumed_at"] is not None or row["expires_at"] <= now:
        raise identity.Denied(410)
    await _access(conn, user_id, row["channel_id"], policy.Permission.READ_MESSAGES)
    sender = await keys._one(
        conn, """SELECT id, label, public_key, encryption_public_key, encryption_signature
                 FROM devices WHERE id = :id""",
        id=row["sender_device_id"],
    )
    if sender is None:
        raise identity.Denied(404)
    # Burn-after-read: wipe encrypted payload immediately upon delivery.
    await conn.execute(
        text("""UPDATE secret_bundles
                SET consumed_at = :now, envelope = NULL, nonce = NULL, ciphertext = NULL
                WHERE id = :id"""),
        {"now": now, "id": secret_id},
    )
    await identity.record_security_event(conn, "secret_bundle_consumed", secret_id)
    return {
        "secret_id": str(row["id"]),
        "channel_id": str(row["channel_id"]),
        "sender_device_id": str(row["sender_device_id"]),
        "sender": {
            "id": str(sender["id"]),
            "label": sender["label"],
            "authentication_key": keys._b64(sender["public_key"]),
            "encryption_key": keys._b64(sender["encryption_public_key"]) if sender["encryption_public_key"] else None,
            "encryption_signature": keys._b64(sender["encryption_signature"]) if sender["encryption_signature"] else None,
            "fingerprint": keys.fingerprint(sender["encryption_public_key"]) if sender["encryption_public_key"] else None,
        },
        "variable_names": list(row["variable_names"] or []),
        "envelope": keys._b64(row["envelope"]),
        "nonce": keys._b64(row["nonce"]),
        "ciphertext": keys._b64(row["ciphertext"]),
    }
