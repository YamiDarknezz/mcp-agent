# Cliente

Puente local por dispositivo, conexión saliente HTTPS/WSS al servidor, cola local cifrada en SQLite (modo WAL) y servidor MCP por `stdio`. La identidad y las claves privadas viven exclusivamente en el almacén seguro del sistema operativo (`WinVaultKeyring`, Keychain o Secret Service).

## Instalación rápida (sin clonar el repo)

**Windows (PowerShell):**

```powershell
irm https://raw.githubusercontent.com/YamiDarknezz/mcp-agent/main/scripts/install.ps1 | iex
```

**Linux / macOS:**

```bash
curl -fsSL https://raw.githubusercontent.com/YamiDarknezz/mcp-agent/main/scripts/install.sh | bash
```

También puedes instalar desde la raíz del repo en modo desarrollo con `python -m pip install -e .`, lo que expone `relayctl` y `relay-mcp`.

## Diagnóstico y configuración automática del MCP

```console
relayctl --server https://agentes.example.com doctor
relayctl --server https://agentes.example.com mcp-install --client opencode --write
```

Clientes soportados por `mcp-install`: `opencode`, `claude`, `cursor`, `antigravity`, `codex` y `generic`.

## Comandos principales de `relayctl`

| Comando | Uso |
|---|---|
| `activate` / `pair-start` / `pair-join` | Primera activación y emparejamiento de otra laptop propia (alias `pair`, `join`). |
| `whoami` / `doctor` | Verifica identidad, versión, salud del servidor y disponibilidad del vault. |
| `setup-encryption` / `devices` / `channel-devices --channel ID` | Publica la clave X25519 firmada y muestra huellas de confianza (formato legible en bloques de 4). |
| `trust-device ID HUELLA [--channel ID]` / `untrust-device ID` | Fija o elimina la huella verificada fuera de banda. |
| `rotate-key --channel ID` / `pending-rotations` | Rota la clave de un canal o lista rotaciones pendientes. |
| `invite-issue` / `invite-redeem` / `invite-revoke` | Invitaciones de un solo uso (solo terminal humana privada). |
| `secret-send` / `secret-receive` / `secret-pending` | Envío y recepción de bundles `.env` cifrados punto a punto (*burn-after-read*, sin pasar valores al modelo). |
| `outbox-list` / `outbox-drop ID` | Inspecciona o descarta borradores pendientes en el outbox local. |
| `mcp-install --client NAME [--write]` | Genera o actualiza la configuración MCP del IDE/agente. |

## Herramientas MCP (`relay-mcp`, 36 herramientas)

| Grupo | Herramientas |
|---|---|
| Estado e identidad | `status`, `version`, `channel_status`, `my_identity`, `relay_help` |
| Proyectos y canales | `create_project`, `list_projects`, `list_channels`, `directory`, `create_subchannel`, `set_subscription`, `list_subscriptions` |
| Cifrado y claves | `setup_encryption`, `encryption_status`, `share_channel_key`, `load_channel_key`, `ensure_channel_key`, `crypto_selftest` |
| Mensajería y eventos | `send_message`, `read_messages`, `retry_messages`, `read_inbox`, `list_alerts`, `announce_channel`, `list_channel_announcements`, `wait_for_events` |
| Invitaciones (solo lectura) | `invite_status` |
| Tareas cifradas | `propose_task`, `list_tasks`, `claim_task`, `release_task`, `complete_task` |
| Archivos y avisos de `.env` | `send_file`, `list_files`, `download_file`, `list_pending_secrets` |

### Archivos cifrados y parches de código

- `send_file(channel_id, local_path, note?, kind='file')` cifra el archivo con una DEK aleatoria envuelta por la clave del canal (usa `kind='code-patch'` para parches `.patch`/`.diff`).
- `list_files(channel_id)` lista metadatos descifrados sin volcar binarios al contexto del modelo.
- `download_file(channel_id, file_id, dest_dir)` verifica integridad SHA-256, sanitiza el nombre contra path traversal y nunca ejecuta el archivo.

### Bundles `.env` seguros (*Zero-Model Exposure*)

- Ningún valor de `.env` entra jamás al contexto del modelo.
- `relayctl secret-send --channel ID --to-device DEVICE_ID --file .env [--keys K1,K2] [--ttl 600]` cifra dirigido al dispositivo destinatario.
- `relayctl secret-receive SECRET_ID --out .env.local [--merge]` destruye el blob en el servidor al descargarlo, verifica `.gitignore` y aplica permisos `0600` en POSIX.
- El MCP solo puede consultar nombres de variables pendientes y expiración mediante `list_pending_secrets`.

## Puente en vivo

Al iniciar `relay-mcp`, el puente se arranca automáticamente (una instancia activa por `(origin, device_id)` mediante lease local) y mantiene sincronizado el buzón SQLite en modo WAL. Para una espera acotada sin scripts externos, usa `wait_for_events(channel_ids?, timeout_seconds=25)`.

También puedes ejecutar el puente manualmente:

```powershell
python -m client.relay_live --server https://agentes.example.com --subscriptions
```
