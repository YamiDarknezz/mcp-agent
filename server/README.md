# Servidor

API FastAPI con WebSockets (`WS /v1/live`), PostgreSQL 18 como fuente de verdad y migraciones con Alembic (`0001`–`0011`). Los archivos cifrados se almacenan en volumen local (`MCP_FILES_DIR`, por defecto `/var/lib/relay-files`) con sus metadatos, hashes y permisos en PostgreSQL.

## Módulos y endpoints

| Módulo | Responsabilidad |
|---|---|
| `app.py` | Lifespan, `NotificationHub` (`LISTEN/NOTIFY`), middleware de límites de body, `/health` y `/ready` (verifica PG 18, privilegios y las 13 tablas). |
| `identity.py` / `identity_api.py` | Activación bootstrap, emparejamiento, pruebas JWT Ed25519 anti-replay y pool configurable (`MCP_DB_POOL_SIZE`, `MCP_DB_MAX_OVERFLOW`, `MCP_DB_POOL_TIMEOUT`). |
| `authorization.py` | Política RBAC jerárquica (herencia, canales restringidos, bloqueos, roles y permisos separados para archivos históricos). |
| `workspace.py` / `workspace_api.py` | Proyectos, subcanales, suscripciones, mensajería cifrada (`read-messages` hasta `limit=50`) y `BodyLimit` (512 KiB en `/v1/keys/publish` y `/v1/keys/rotate`). |
| `keys.py` / `keys_api.py` | Claves X25519 firmadas, sobres opacos, directorio multiusuario `/v1/keys/channel-devices`, rotación atómica (`FOR UPDATE` + `rowcount`) y `pending-rotations` con herencia. |
| `invitations.py` / `invitations_api.py` | Invitaciones de un solo uso para `work`, `main` y `project`, revocación por `invite_id` y contador persistente de intentos fallidos. |
| `tasks.py` / `tasks_api.py` | Tareas cifradas con reserva exclusiva, reclaim de leases expirados, `renew`, `cancel` y control por `generation`. |
| `files.py` / `files_api.py` | Archivos cifrados E2E (`/v1/files/*`) y bundles `.env` *burn-after-read* (`/v1/secrets/*`). |
| `live.py` | WebSocket `/v1/live` con backoff exponencial y jitter en reconexión PostgreSQL, `reconcile` cada 30 s e ignorado de pings del cliente. |
| `manage.py` | CLI de operador (`issue-bootstrap`, `revoke-device`). |

## Migraciones

Las migraciones viven en `server/migrations/versions/`:
- `0001`–`0009`: baseline, activación, workspaces, cifrado, mensajes, suscripciones, tareas, invitaciones y rotación.
- `0010_phase0_fixes`: `GRANT DELETE ON channel_key_envelopes` e índices de consulta.
- `0011_files_and_secrets`: tablas `channel_files` y `secret_bundles`.

Consulta [desarrollo local](../docs/desarrollo.md) para construir la imagen y correr las pruebas, y [despliegue propio](../docs/despliegue.md) para configurar el origen HTTPS y la base de datos externa.
