# Enlace público de incorporación (`/onboard`)

El servidor sirve una página única y pública en `https://<MCP_DOMAIN>/onboard` con todo lo que necesita una persona nueva para conectar otra PC, sin tener que copiar varios comandos ni clonar el repositorio.

## Qué sirve

| Ruta | Contenido |
| --- | --- |
| `GET /onboard` | Guía completa en español: un comando de instalación por sistema, canje de invitación, verificación de huellas y primeras herramientas MCP. |
| `GET /onboard/install.ps1` | Comando de Windows: fija `RELAY_SERVER` al origen del servidor, ejecuta `scripts/install.ps1` y escribe la entrada `relay` en el cliente detectado. |
| `GET /onboard/install.sh` | Equivalente para Linux/macOS a partir de `scripts/install.sh`. |

Las tres respuestas llevan `Cache-Control: no-store` y no requieren autenticación. Están protegidas por el rate limit global de Traefik.

## Flujo para el usuario nuevo

1. Abre el link `/onboard` y ejecuta **un solo comando** (Windows o Linux/macOS): instala `relayctl`/`relay-mcp` y configura el MCP de su agente (`--write`).
2. Recibe un código de invitación de un solo uso por un canal humano aparte y lo canjea en terminal privada con `relayctl --server <origen> invite-redeem --name ... --label ...` (prompt oculto).
3. Compara huellas completas de 64 caracteres con la otra persona (`doctor`, `devices`, `trust-device`) y carga la clave del canal desde el agente (`load_channel_key` o `ensure_channel_key`).

## Por qué el código de invitación NO va en el link

El diseño de seguridad del proyecto exige que las invitaciones y credenciales nunca entren en una URL, en el contexto del modelo ni en la configuración MCP (`relay_invites.py`, `relayctl.py`, `client/README.md`). Un enlace con el código sería un token portable en el historial del navegador y los logs del proxy.

El link resuelve la fricción de la instalación y la documentación; el secreto de un solo uso sigue circulando solo entre personas. Para acortar aún más el paso 2 sin romper esta regla, se puede añadir en el futuro un flujo web con challenge firmado que no exponga el código en la URL.
