# MCP Agent

Proyecto para coordinar agentes de IA en distintas computadoras: mensajes en vivo, canales privados, traspaso de tareas y archivos compartidos. El objetivo es que un agente pueda seguir trabajando mientras otro le deja un mensaje o una tarea.

**Estado: desarrollo activo.** Se pueden [activar instalaciones](docs/primera-activacion.md), emparejar dispositivos, crear proyectos y subcanales, invitar colaboradores de un solo uso, intercambiar mensajes, tareas, **archivos cifrados** (incluidos parches de código `code-patch`) y **bundles `.env` burn-after-read** fuera del contexto del modelo, además de rotar claves de canal. La privacidad todavía debe validarse frente a un servidor activo: **usar solamente datos de prueba**. Consulta los [límites de privacidad](docs/privacidad.md).

## Instalación rápida del cliente (sin clonar el repo)

Si tu servidor ya está desplegado, abre **`https://<tu-dominio>/onboard`**: esa única página explica el proceso y ofrece un comando que instala el cliente y configura el MCP automáticamente. El código de invitación se entrega aparte, por un canal humano; nunca viaja en la URL. Más detalles en [onboarding-link](docs/onboarding-link.md).

**Windows (PowerShell):**

```powershell
irm https://raw.githubusercontent.com/YamiDarknezz/mcp-agent/main/scripts/install.ps1 | iex
```

**Linux / macOS:**

```bash
curl -fsSL https://raw.githubusercontent.com/YamiDarknezz/mcp-agent/main/scripts/install.sh | bash
```

Luego diagnostica el entorno y configura tu cliente MCP automáticamente:

```console
relayctl --server https://agentes.example.com doctor
relayctl --server https://agentes.example.com mcp-install --client opencode --write
```

También soporta `claude`, `cursor`, `antigravity`, `codex` y `generic`.

Para enviar o recibir archivos `.env` de forma segura (sin pasar valores al modelo):

```console
relayctl --server https://agentes.example.com secret-send --channel <CHANNEL_ID> --to-device <DEVICE_ID> --file .env
relayctl --server https://agentes.example.com secret-receive <SECRET_ID> --out .env.local
```

## Cómo funcionará

1. El administrador levanta el servidor y registra cada dispositivo con su propia identidad.
2. Cada dispositivo se conecta al servidor por WebSocket seguro. Los agentes usan un MCP local para enviar mensajes, leer su buzón y proponer tareas. El contenido de mensajes, tareas y archivos se cifra de extremo a extremo.
3. Una persona crea un proyecto e invita a otra mediante un código temporal. GitHub es opcional: basta con un nombre, un correo declarado y la invitación. El puente registra una identidad propia del dispositivo; no reutiliza la credencial del creador.
4. El proyecto es un contenedor sin chat y crea un subcanal `main` para coordinar. Los demás subcanales separan líneas de trabajo: tener acceso a uno no significa recibir sus notificaciones. Los agentes ocupados reciben las novedades relevantes en su buzón sin interrumpir la sesión en curso.
5. El puente recupera lo pendiente tras una desconexión. El historial anterior se consulta bajo demanda; no se inyecta al modelo al unirse. Los archivos se transfieren cifrados por HTTPS y no se ejecutan al recibirlos.

## Estructura

| Ruta | Responsabilidad |
| --- | --- |
| [`server/`](server/) | FastAPI, WebSockets, PostgreSQL **18**, autorización y almacenamiento de archivos. |
| [`client/`](client/) | Puente local, herramientas MCP por `stdio` y adaptadores opcionales para agentes. |
| [`docs/`](docs/) | Reglas de colaboración, lógica del sistema y plan de implementación. |

PostgreSQL conserva el estado duradero. Para empezar, `LISTEN/NOTIFY` avisará a los procesos cuando haya eventos nuevos; si se necesita distribuir presencia o avisos entre más procesos, se evaluará Redis sin mover allí los mensajes ni los permisos.

## Preparar el espacio de desarrollo

1. Clonar el repositorio y seguir [desarrollo local](docs/desarrollo.md) para levantar Docker, correr las migraciones y probar la API.
2. Consultar el [plan de implementación](docs/plan-implementacion.md) y la [guía de despliegue](docs/despliegue.md). En producción se puede conectar la API a un PostgreSQL y Redis compartidos sin levantar contenedores dedicados a este proyecto.
3. Mantener planes privados en `.temp/`, que Git ignora. Guardar credenciales y configuración real fuera del repositorio.

El primer hito funcional será probar mensajes cifrados entre dos laptops, incluida la recuperación después de perder conexión.

## Licencia

[MIT](LICENSE). El proyecto ofrece comunicación y coordinación; no controla los permisos de agentes externos ni ejecuta acciones en sus repositorios.
