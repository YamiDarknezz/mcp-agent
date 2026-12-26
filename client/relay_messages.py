"""Experimental encrypted message transport with explicit paginated reads."""

from uuid import UUID, uuid4

if __package__:
    from . import relay_keys, relay_message_format
    from .relay_identity import DeviceVault, IdentityError, identify
    from .relay_outbox import Outbox
    from .relay_inbox import Inbox
    from .relay_workspace import _call, list_subscriptions
else:
    import relay_keys
    import relay_message_format
    from relay_identity import DeviceVault, IdentityError, identify
    from relay_outbox import Outbox
    from relay_inbox import Inbox
    from relay_workspace import _call, list_subscriptions


def _aad_sequence(operation_id: str) -> int:
    """Legacy AAD value used before the server sequence was authenticated."""
    return UUID(operation_id).int & ((1 << 64) - 1)


def _decrypt_item(origin, channel_id, item):
    """Try the server sequence first, then the legacy operation-derived value."""
    errors = []
    for seq in (item["seq"], _aad_sequence(item["operation_id"])):
        try:
            return relay_keys.decrypt(
                origin, channel_id, seq, item["nonce"], item["ciphertext"]
            )
        except (ValueError, IdentityError) as error:
            errors.append(error)
    raise IdentityError("Mensaje inválido o reordenado por el servidor.") from errors[-1]


def send(origin: str, channel_id: str, content: str, mentions: list[str] | None = None) -> dict:
    try:
        raw = relay_message_format.encode(content, mentions)
    except (ValueError, TypeError, UnicodeEncodeError):
        raise IdentityError("Mensaje o lista de menciones inválidos; máximo 4096 bytes codificados.") from None
    device = DeviceVault(origin).load()
    if device is None:
        raise IdentityError("Esta laptop no está registrada en Relay.")
    operation_id = str(uuid4())
    # Predict the server sequence from the local cursor. The server must reject
    # with 409 when it disagrees, so no ciphertext is ever bound to a wrong seq.
    expected_seq = Inbox(origin, device.device_id).cursor(channel_id) + 1
    encrypted = relay_keys.encrypt(origin, channel_id, expected_seq, raw)
    payload = {
        "channel_id": channel_id, "operation_id": operation_id,
        "expected_seq": expected_seq, **encrypted,
    }
    outbox = Outbox(origin, device.device_id)
    outbox.add(payload)
    try:
        result = _call(origin, "/v1/workspace/send-message", payload)
    except IdentityError as error:
        return {"operation_id": operation_id, "status": "pending", "error": str(error)}
    if result.get("operation_id") != operation_id or not isinstance(result.get("seq"), int):
        return {"operation_id": operation_id, "status": "pending", "error": "Respuesta de Relay inválida."}
    if result["seq"] != expected_seq:
        # Only an idempotent retry may legitimately return a different seq.
        # The server returns its stored seq for the same operation_id; if it
        # differs, the ciphertext was bound to the wrong value and is unusable.
        outbox.remove(operation_id)
        return {
            "operation_id": operation_id, "status": "rejected",
            "error": (
                f"Relay asignó seq {result['seq']}; el ciphertext quedó ligado a {expected_seq}. "
                "Borra el borrador y vuelve a enviar el contenido."
            ),
        }
    outbox.remove(operation_id)
    return {**result, "status": "sent"}


def list_outbox(origin: str, limit: int = 100) -> dict:
    device = DeviceVault(origin).load()
    if device is None:
        raise IdentityError("Esta laptop no está registrada en Relay.")
    items = Outbox(origin, device.device_id).pending(limit)
    return {
        "pending": [
            {
                "operation_id": item["operation_id"],
                "channel_id": item["channel_id"],
                "expected_seq": item.get("expected_seq"),
            }
            for item in items
        ]
    }


def drop_outbox(origin: str, operation_id: str) -> dict:
    device = DeviceVault(origin).load()
    if device is None:
        raise IdentityError("Esta laptop no está registrada en Relay.")
    Outbox(origin, device.device_id).remove(operation_id)
    return {"removed": True, "operation_id": operation_id}


def retry_pending(origin: str, limit: int = 100) -> dict:
    device = DeviceVault(origin).load()
    if device is None:
        raise IdentityError("Esta laptop no está registrada en Relay.")
    outbox = Outbox(origin, device.device_id)
    sent = []
    failed = []
    blocked_channels: set[str] = set()
    first_error: str | None = None
    for payload in outbox.pending(limit):
        channel_id = payload["channel_id"]
        if channel_id in blocked_channels:
            continue
        try:
            result = _call(origin, "/v1/workspace/send-message", payload)
        except IdentityError as error:
            if first_error is None:
                first_error = str(error)
            if error.status == 409:
                # Sequence conflict is specific to this draft; do not block other channels.
                blocked_channels.add(channel_id)
                failed.append({
                    "operation_id": payload["operation_id"],
                    "channel_id": channel_id,
                    "status": 409,
                    "error": str(error),
                })
                continue
            return {"sent": sent, "pending": True, "error": str(error), "failed": failed}
        if result.get("operation_id") != payload["operation_id"] or not isinstance(result.get("seq"), int):
            return {"sent": sent, "pending": True, "error": "Respuesta de Relay inválida.", "failed": failed}
        # On an idempotent retry the server returns the stored seq without
        # validating expected_seq; it must match the ciphertext's binding.
        if result["seq"] != payload.get("expected_seq"):
            outbox.remove(payload["operation_id"])
            failed.append({
                "operation_id": payload["operation_id"],
                "channel_id": channel_id,
                "status": "seq_mismatch",
                "error": (
                    f"Relay devolvió seq {result['seq']}; el ciphertext quedó ligado a "
                    f"{payload.get('expected_seq')}. Descarta el borrador."
                ),
            })
            if first_error is None:
                first_error = failed[-1]["error"]
            continue
        outbox.remove(payload["operation_id"])
        sent.append(result)
    response: dict = {"sent": sent, "pending": bool(outbox.pending(1))}
    if first_error:
        response["error"] = first_error
    if failed:
        response["failed"] = failed
    return response


def _mark_undecryptable(item: dict) -> None:
    item["content"] = None
    item["mentions"] = []
    item["undecryptable"] = True
    item.pop("nonce", None)
    item.pop("ciphertext", None)


def read(origin: str, channel_id: str, after: int = 0, limit: int = 10) -> dict:
    result = _call(origin, "/v1/workspace/read-messages", {
        "channel_id": channel_id, "after": after, "limit": limit,
    })
    undecryptable = 0
    for item in result["messages"]:
        try:
            raw = _decrypt_item(origin, channel_id, item)
            item["content"], item["mentions"] = relay_message_format.decode(raw)
            item.pop("nonce", None)
            item.pop("ciphertext", None)
        except (ValueError, UnicodeDecodeError, IdentityError):
            _mark_undecryptable(item)
            undecryptable += 1
    if undecryptable:
        result["warning"] = (
            f"{undecryptable} mensaje(s) no se pudieron descifrar con la clave local actual "
            "(posible clave antigua o rotación)."
        )
    return result


def read_inbox(origin: str, channel_id: str, after: int = 0, limit: int = 10) -> dict:
    device = DeviceVault(origin).load()
    if device is None:
        raise IdentityError("Esta laptop no está registrada en Relay.")
    inbox = Inbox(origin, device.device_id)
    items = inbox.page(channel_id, after, limit)
    undecryptable = 0
    for item in items:
        try:
            raw = _decrypt_item(origin, channel_id, item)
            item["content"], item["mentions"] = relay_message_format.decode(raw)
            item.pop("nonce", None)
            item.pop("ciphertext", None)
        except (ValueError, UnicodeDecodeError, IdentityError):
            _mark_undecryptable(item)
            undecryptable += 1
    response = {"messages": items, "cursor": inbox.cursor(channel_id)}
    if undecryptable:
        response["warning"] = (
            f"{undecryptable} mensaje(s) del buzón no se pudieron descifrar con la clave local actual "
            "(posible clave antigua o rotación)."
        )
    return response


def alerts(origin: str, channel_id: str, after: int = 0, limit: int = 10) -> dict:
    """Inspect one local page using the current subscription preference."""
    device = DeviceVault(origin).load()
    if device is None:
        raise IdentityError("Esta laptop no está registrada en Relay.")
    account_id = identify(origin, device).get("account_id")
    try:
        parsed = UUID(account_id)
        if parsed.version != 4 or str(parsed) != account_id:
            raise ValueError
    except (ValueError, TypeError, AttributeError):
        raise IdentityError("Relay devolvió una identidad de cuenta inválida.") from None
    cursor = None
    mode = None
    while True:
        page = list_subscriptions(origin, 100, cursor)
        mode = next((item["mode"] for item in page["items"] if item["channel_id"] == channel_id), None)
        next_cursor = page["next_cursor"]
        if mode or not next_cursor:
            break
        if next_cursor == cursor:
            raise IdentityError("La paginación de suscripciones no avanzó.")
        cursor = next_cursor
    if mode not in {"all", "mentions", "muted"}:
        return {"mode": "unfollowed", "alerts": [], "next_after": after}
    inbox = Inbox(origin, device.device_id)
    rows = inbox.page(channel_id, after, limit)
    notices = []
    skipped = 0
    for row in rows:
        if mode == "muted" or row["device_id"] == device.device_id:
            continue
        try:
            raw = _decrypt_item(origin, channel_id, row)
            _, mentions = relay_message_format.decode(raw)
        except (ValueError, UnicodeDecodeError, IdentityError):
            skipped += 1
            continue
        if mode == "all" or account_id in mentions:
            notices.append({
                "channel_id": channel_id, "seq": row["seq"], "device_id": row["device_id"],
                "operation_id": row["operation_id"], "reason": "mention" if account_id in mentions else "message",
            })
    response = {"mode": mode, "alerts": notices, "next_after": rows[-1]["seq"] if rows else after}
    if skipped:
        response["skipped_undecryptable"] = skipped
        response["warning"] = (
            f"Se omitieron {skipped} mensaje(s) que no se pudieron descifrar con la clave local actual."
        )
    return response
