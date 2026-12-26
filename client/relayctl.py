"""Human-only enrollment and pairing console."""

import argparse
from getpass import GetPassWarning, getpass
import json
import os
import sys
import warnings

if __package__:
    from .relay_identity import DeviceVault, IdentityError, enroll, enrollment_lock, identify, issue_pair_code, server_origin
    from .relay_keys import (
        format_fingerprint,
        list_channel_devices,
        list_devices,
        pending_rotations,
        public_device_fingerprint,
        rotate as rotate_channel_key,
        setup as setup_encryption,
        trust_device,
        untrust_device,
    )
    from .relay_invites import issue as issue_invite, redeem as redeem_invite, revoke as revoke_invite
    from .relay_messages import drop_outbox, list_outbox
    from .relay_onboarding import doctor as run_doctor, mcp_config
    from .relay_secrets import list_pending as list_pending_secrets, receive_env, send_env
else:
    from relay_identity import DeviceVault, IdentityError, enroll, enrollment_lock, identify, issue_pair_code, server_origin
    from relay_keys import (
        format_fingerprint,
        list_channel_devices,
        list_devices,
        pending_rotations,
        public_device_fingerprint,
        rotate as rotate_channel_key,
        setup as setup_encryption,
        trust_device,
        untrust_device,
    )
    from relay_invites import issue as issue_invite, redeem as redeem_invite, revoke as revoke_invite
    from relay_messages import drop_outbox, list_outbox
    from relay_onboarding import doctor as run_doctor, mcp_config
    from relay_secrets import list_pending as list_pending_secrets, receive_env, send_env


def _code(pipe: bool) -> str:
    if pipe:
        return sys.stdin.read(257).strip()
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", GetPassWarning)
            return getpass("Código de Relay (oculto): ").strip()
    except (GetPassWarning, EOFError):
        raise IdentityError("Usa una terminal privada para introducir el código.") from None


def _register(args, origin, vault):
    with enrollment_lock(origin):
        key = vault.load()
        if key:
            try:
                identify(origin, key)
            except IdentityError as error:
                if error.status != 401:
                    raise
            else:
                # Recover when a previous claim committed but its HTTP response was lost.
                print("Esta laptop ya está registrada.")
                return 0
        expected = "relay_boot_" if args.command == "activate" else "relay_pair_"
        code = _code(args.code_stdin)
        if not code.startswith(expected):
            raise IdentityError("El código no corresponde a este tipo de alta.")
        key = key or vault.load_or_create()
        enroll(origin, key, code, args.label, getattr(args, "name", None), getattr(args, "email", None))
        print("Laptop registrada. La clave quedó en el almacén seguro del sistema.")
        return 0


COMMAND_ALIASES = {"pair": "pair-start", "join": "pair-join"}


def normalize_command(command: str) -> str:
    """Map legacy command names to their canonical, self-describing forms."""
    return COMMAND_ALIASES.get(command, command)


def main() -> int:
    parser = argparse.ArgumentParser(description="Relay device enrollment.")
    parser.add_argument("--server", default=os.getenv("MCP_AGENT_SERVER_URL"))
    sub = parser.add_subparsers(dest="command", required=True)
    activate = sub.add_parser("activate")
    activate.add_argument("--name", required=True)
    activate.add_argument("--email")
    join = sub.add_parser(
        "pair-join", aliases=["join"], help="Consume un código de emparejamiento en esta laptop."
    )
    for command in (activate, join):
        command.add_argument("--label", required=True)
        command.add_argument("--code-stdin", action="store_true", help="Read from a private pipe, not a command argument.")
    sub.add_parser("whoami")
    sub.add_parser(
        "pair-start", aliases=["pair"], help="Genera un código para emparejar otra laptop tuya."
    )
    sub.add_parser("setup-encryption", help="Publica la clave de cifrado firmada de esta laptop.")
    sub.add_parser("devices", help="Muestra huellas de los dispositivos para comparar fuera de banda.")
    ch_devices = sub.add_parser("channel-devices", help="Lista dispositivos activos de todos los miembros de un canal.")
    ch_devices.add_argument("--channel", required=True)
    trust = sub.add_parser("trust-device", help="Fija una huella comprobada fuera de Relay.")
    trust.add_argument("device_id")
    trust.add_argument("fingerprint", help="Huella completa de identidad de 64 caracteres (acepta guiones).")
    trust.add_argument("--channel", help="Buscar el dispositivo entre los miembros de este canal.")
    untrust = sub.add_parser("untrust-device", help="Elimina la huella fijada para un dispositivo.")
    untrust.add_argument("device_id")
    rotate = sub.add_parser("rotate-key", help="Rota la clave de cifrado de un canal.")
    rotate.add_argument("--channel", required=True)
    rotate.add_argument("--replaces", help="ID de la clave actual (opcional).")
    sub.add_parser("pending-rotations", help="Lista canales que requieren rotación de clave.")
    sub.add_parser("outbox-list", help="Lista borradores pendientes en el outbox local.")
    drop = sub.add_parser("outbox-drop", help="Descarta un borrador atascado del outbox local.")
    drop.add_argument("operation_id")
    sub.add_parser("doctor", help="Diagnostica conectividad, vault, versión e identidad local.")
    mcp_inst = sub.add_parser("mcp-install", help="Genera o instala la configuración MCP de Relay.")
    mcp_inst.add_argument(
        "--client",
        default="generic",
        choices=["generic", "opencode", "claude", "cursor", "antigravity", "codex"],
    )
    mcp_inst.add_argument("--write", action="store_true", help="Escribe la entrada en el archivo del cliente.")
    sec_send = sub.add_parser("secret-send", help="Envía un .env cifrado punto a punto (solo terminal humana, un solo uso).")
    sec_send.add_argument("--channel", required=True)
    sec_send.add_argument("--to-device", required=True)
    sec_send.add_argument("--file", required=True)
    sec_send.add_argument("--keys", help="Lista de nombres de variables separados por coma.")
    sec_send.add_argument("--ttl", type=int, default=600)
    sec_recv = sub.add_parser("secret-receive", help="Recibe y destruye un bundle .env cifrado (burn-after-read).")
    sec_recv.add_argument("secret_id")
    sec_recv.add_argument("--out", required=True)
    sec_recv.add_argument("--merge", action="store_true")
    sec_recv.add_argument("--allow-untracked", action="store_true")
    sub.add_parser("secret-pending", help="Lista bundles .env pendientes (solo nombres de variables, sin valores).")
    invite = sub.add_parser("invite-issue", help="Emite una invitación de un solo uso para un subcanal.")
    invite.add_argument("--channel", required=True)
    invite.add_argument("--role", default="reader", choices=["reader", "collaborator", "admin"])
    invite.add_argument("--expires-in", type=int)
    inv_revoke = sub.add_parser("invite-revoke", help="Revoca una invitación activa por su ID.")
    inv_revoke.add_argument("invite_id")
    redeem = sub.add_parser("invite-redeem", help="Canjea una invitación desde un prompt oculto.")
    redeem.add_argument("--name", required=True, help="Nombre de la persona invitada.")
    redeem.add_argument("--label", required=True, help="Etiqueta del dispositivo nuevo.")
    redeem.add_argument("--email", help="Correo declarado; no concede privilegios.")
    redeem.add_argument("--code-stdin", action="store_true", help="Lee el código desde un pipe privado.")
    args = parser.parse_args()
    args.command = normalize_command(args.command)

    try:
        origin = server_origin(args.server)
    except ValueError:
        parser.error("Indica el origen HTTPS de Relay sin credenciales.")

    try:
        if args.command == "doctor":
            print(json.dumps(run_doctor(origin), indent=2, ensure_ascii=False))
            return 0
        if args.command == "mcp-install":
            print(json.dumps(mcp_config(origin, args.client, args.write), indent=2, ensure_ascii=False))
            return 0
        vault = DeviceVault(origin)
        if args.command in {"activate", "pair-join"}:
            return _register(args, origin, vault)
        if args.command == "setup-encryption":
            result = setup_encryption(origin)
            print('Dispositivo ' + result['device_id'])
            print('Huella: ' + result['fingerprint'])
            print('Huella de confianza: ' + result['trust_fingerprint'])
            print('Huella legible: ' + format_fingerprint(result['trust_fingerprint']))
            print('Compara esta huella con la otra laptop por un canal de confianza.')
            return 0
        if args.command == "devices":
            devices = list_devices(origin)["devices"]
            for device in devices:
                fingerprint = public_device_fingerprint(device, origin) if device.get("encryption_key") else "sin cifrado"
                print('{0} | {1} | {2}'.format(device["label"], device["id"], fingerprint))
            return 0
        if args.command == "channel-devices":
            devices = list_channel_devices(origin, args.channel)["devices"]
            for device in devices:
                fingerprint = format_fingerprint(public_device_fingerprint(device, origin)) if device.get("encryption_key") else "sin cifrado"
                print('{0} ({1}, {2}) | {3} | {4}'.format(
                    device.get("display_name", "?"), device["label"], device.get("role", "?"),
                    device["id"], fingerprint,
                ))
            return 0
        if args.command == "trust-device":
            if not sys.stdin.isatty() or not sys.stdout.isatty():
                raise IdentityError("Confirma la huella desde una terminal humana de confianza.")
            trust_device(origin, args.device_id, args.fingerprint, getattr(args, "channel", None))
            print("Huella fijada para este dispositivo.")
            return 0
        if args.command == "untrust-device":
            if not sys.stdin.isatty() or not sys.stdout.isatty():
                raise IdentityError("Modifica la confianza desde una terminal humana.")
            untrust_device(origin, args.device_id)
            print("Huella eliminada.")
            return 0
        if args.command == "rotate-key":
            result = rotate_channel_key(origin, args.channel, args.replaces)
            print(json.dumps(result))
            return 0
        if args.command == "pending-rotations":
            print(json.dumps(pending_rotations(origin)))
            return 0
        if args.command == "outbox-list":
            print(json.dumps(list_outbox(origin)))
            return 0
        if args.command == "outbox-drop":
            print(json.dumps(drop_outbox(origin, args.operation_id)))
            return 0
        if args.command == "secret-pending":
            print(json.dumps(list_pending_secrets(origin), indent=2, ensure_ascii=False))
            return 0
        if args.command in {"secret-send", "secret-receive"}:
            if not sys.stdin.isatty() or not sys.stdout.isatty():
                raise IdentityError("Los secretos .env solo se envían y reciben en una terminal humana, nunca desde el agente.")
            if args.command == "secret-send":
                only_keys = [k.strip() for k in args.keys.split(",") if k.strip()] if args.keys else None
                res = send_env(origin, args.channel, args.to_device, args.file, only_keys, args.ttl)
                print(json.dumps(res, indent=2, ensure_ascii=False))
            else:
                res = receive_env(origin, args.secret_id, args.out, args.merge, args.allow_untracked)
                print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0
        if args.command == "invite-revoke":
            if not sys.stdin.isatty() or not sys.stdout.isatty():
                raise IdentityError("Las invitaciones se gestionan en una terminal privada.")
            print(json.dumps(revoke_invite(origin, args.invite_id)))
            return 0
        if args.command in {"invite-issue", "invite-redeem"}:
            if not sys.stdin.isatty() or not sys.stdout.isatty():
                raise IdentityError("Las invitaciones se emiten y canjean en una terminal privada, fuera del agente.")
            if args.command == "invite-issue":
                result = issue_invite(origin, args.channel, args.role, args.expires_in)
                print("ID de invitación: " + str(result.get("invite_id", "")))
                print("Código de invitación (un solo uso, no lo compartas por el agente):")
                print(result["code"])
                print("Vence: " + str(result.get("expires_at", "desconocida")))
            else:
                code = _code(args.code_stdin)
                result = redeem_invite(origin, code, args.name, args.label, args.email)
                print("Membresía aceptada: " + str(result["channel_id"]) + " como " + str(result["role"]))
            return 0
        key = vault.load()
        if not key:
            raise IdentityError("Esta laptop no tiene una identidad de Relay.")
        if args.command == "pair-start":
            if not sys.stdout.isatty():
                raise IdentityError("Genera el código desde una terminal privada, fuera del agente.")
            print(issue_pair_code(origin, key))
        else:
            print(json.dumps(identify(origin, key)))
        return 0
    except IdentityError as error:
        print(str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
