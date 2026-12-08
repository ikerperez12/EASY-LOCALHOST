# EASY-LOCALHOST v4.x — Especificación de Interfaz, Experiencia de Usuario y CLI

> **Documento modular:** Sección 8 del [MASTER-ROADMAP.md](MASTER-ROADMAP.md) (con **Errata Vinculante v1.0 #2, #7–#10, #12, #14** integradas).

---

## 1. Continuidad Visual y Sistema de Diseño (`v3.0.4` -> `v4.x`)

EASY-LOCALHOST v4 preserva la identidad visual grafito/lima de `v3.0.4` (`src/app.py:31-58`) adaptándola a renderizado nativo GPU/CPU con soporte DPI `PerMonitorV2`, bandeja del sistema (*System Tray*) y separación estricta de **Modo Humano / Modo Técnico**.

### 1.1 Tokens de Color Exactos (Heredados de `v3.0.4`)

| Token | Hex | Uso |
|---|---|---|
| `CANVAS` | `#000000` | Fondo principal de la ventana |
| `SURFACE` | `#0C0F12` | Cabecera hero y pie de estado |
| `SURFACE_ELEVATED` | `#13181E` | Barra resumen y tarjetas de grupo colapsadas |
| `SURFACE_CARD` | `#171D24` | Tarjetas de grupo expandidas y *empty state* |
| `SURFACE_ROW` / `SURFACE_ROW_ALT` | `#1C232B` / `#181F27` | Filas alternas (zebra) de procesos/puertos |
| `SURFACE_TINT` | `#202833` | *Hover* de controles y barra de scroll |
| `BORDER` / `BORDER_STRONG` | `#2A333D` / `#3A4652` | Contornos sutiles y destacados |
| `TEXT` / `TEXT_SOFT` / `TEXT_MUTED` | `#F3F6F8` / `#A6B1BC` / `#7D8996` | Jerarquía tipográfica primaria, secundaria y rutas |
| `ACCENT` / `ACCENT_HOVER` / `ACCENT_DEEP` | `#C7F36B` / `#D9FF90` / `#253116` | Acción primaria, estado `Active` / `HttpOk` y marca `EL` |
| `WARNING` / `WARNING_DEEP` | `#D6A85F` / `#2C2417` | Estado `Listening` / `TcpOpenNonHttp` / `Revisar` |
| `DANGER` / `DANGER_DEEP` | `#D96B5F` / `#2C1918` | Acción destructiva `Close`, `Unresponsive` y `Cierre recomendado` |
| `UNKNOWN` / `UNKNOWN_DEEP` | `#5D6873` / `#161C22` | Estado `Unknown` / `Protegido` / sin permisos |

### 1.2 Geometría de Ventana y Comportamiento Flotante
* **Modos de ventana:**
  * **Panel Compacto Flotante (paridad `v3.0.4`):** `minsize(460, 520)`, por defecto `500–560 x 640–760` anclado arriba a la derecha (`margin = 18px`), *always-on-top* activado por defecto (`Pinned` / `Unpinned`), atajo `<F5>` para recarga manual y grupos **colapsados por defecto** con máximo **3 chips `:puerto`** por cabecera.
  * **Ventana Expandida / Pestañas (`v4.1+` / `v4.2+`):** Navegación limpia entre las 5 vistas principales + icono en *System Tray* (minimizado sin pérdida de estado ni bloqueo del hilo UI).
* **Regla de seguridad en proceso GUI (`easy-app`):** Prohibido ejecutar `AttachConsole`/`FreeConsole` desde la GUI; prohibido hacer I/O bloqueante o Win32 en el hilo gráfico.

---

## 2. Principios UX: Modo Humano por Defecto / Modo Técnico Desplegable

1. **Modo Humano por defecto:** Toda tarjeta explica en lenguaje cotidiano **qué es**, **por qué aparece aquí** (evidencias legibles emparejadas y nivel de confianza) y **qué impacto tiene**.
   ```text
   Resto de sesión de Claude Code · [Cierre recomendado] · Confianza: Alta (92%)
   Carpeta: C:\dev\nexoip · Sesión cerrada hace 14 min · 4 procesos (684 MB atribuidos)
   Motivo: Hook Claude Code #a1f + args @anthropic-ai/claude-code + CWD coincidente
   [Cerrar y liberar]   [Ver detalles técnicos ▾]
   ```
2. **Modo Técnico desplegable:** Al expandir una tarjeta o activar el toggle global ***"Modo Técnico"***, se muestran: `PID`, `PPID`, `CreationTime`, árbol completo padre-hijo, ruta exacta del ejecutable, `CommandLine` sanitizada, estado PEB (o degradación por `Access Denied` / WOW64), estado de Job Object / Hook, resultados separados de salud (TCP / HTTP / App) y `Private Bytes / Working Set`.
3. **Vista previa `dry-run` obligatoria:** Toda acción por lotes (*Limpieza Post-Sesión*, cierre de sesión completa o cierre de árbol multi-proceso) muestra antes de ejecutarse la lista exacta de procesos afectados (`ProcessIdentity`), etiquetas (`Cierre recomendado` / `Revisar` / `Protegido`) y estado de permisos.

---

## 3. Modelo de Salud de Puertos en UI (3 Resultados Independientes + `HEAD -> GET` Ampliado)

En lugar de colapsar fallos TCP y HTTP en un único booleano opaco, el *Health Checker* de `v4.x` (`easy-localhost::health`) separa **3 resultados independientes** visibles en detalles técnicos y resumidos claramente en Modo Humano:

| Eje | Valores posibles | Significado en UI |
|---|---|---|
| **1. Disponibilidad TCP** | `Open`, `Refused`, `Timeout` | Resultado del socket TCP contra loopback (`127.0.0.1` / `[::1]`). |
| **2. Respuesta HTTP** | `Code(u16)`, `NonHttp`, `AbruptClose`, `Timeout`, `NotProbed` | Respuesta obtenida enviando `HEAD /` con **fallback automático a `GET /`** ante `405`, `501`, `400`/`403` en servidores mínimos o **cierre HTTP abrupto inmediatamente tras handshake TCP**. |
| **3. Estado de App** | `HttpOk` (2xx/3xx), `HttpError` (4xx/5xx), `TcpOpenNonHttp` (PostgreSQL, Redis, gRPC, WS), `Unresponsive` | Badge compacto principal visible en la fila del puerto. |

---

## 4. Las 5 Vistas Principales de `easy-ui`

1. **Localhost (paridad `v3.0.4` evolucionada):**
   * Ciclo único de refresco (`Refresh: Auto` 7s -> `10s` -> `5s` -> `Manual`), `Expand` / `Collapse`, `Pinned`, `Reload`, resumen `N folders | M localhost | A active | X ms`.
   * Agrupación colapsada por defecto por proyecto/monorepo, chips IPv4/IPv6/Docker/WSL2, acciones `Open`, `Copy`, `Source` / `Folder` y `Close` (con confirmación y cierre seguro de 6 pasos).
2. **Sesiones de IA y Restos (`v4.1.0`):**
   * Sesiones agrupadas de **Claude Code**, **Codex CLI**, **Orca**, **Antigravity**, servidores **MCP (`stdio`)** y runtimes dev.
   * Badges de sesión: `Activa`, `Cerrada limpiamente`, `Cierre no confirmado`, `Con restos pendientes`.
   * Badges de proceso: `Cierre recomendado` (`ConfirmedOrphan`), `Revisar` (`SuspectedOrphan`), `Protegido` (`Protected`).
   * Muestra explicación humana de evidencias + score de confianza (nunca basado en nombre genérico solo) y CPU únicamente como dato contextual.
3. **Apps en segundo plano (`v4.2.0`):**
   * Lista filtrable alimentada por `rules/background-apps.toml` (sin incluir jamás procesos de la allowlist inmutable SO/Sesión 0 de `easy-core`).
   * Selector explícito por app: `Identificada` (solo visible), `Seleccionada` (incluible en limpieza rápida) o `Protegida` (bloqueada), con advertencias contextuales.
4. **Limpieza Post-Sesión (`v4.2.0`):**
   * Asistente en 3 bloques revisables (*Restos con cierre recomendado*, *Servidores localhost olvidados*, *Apps secundarias seleccionadas*), `dry-run` previo, *Smart Trim* opcional manual en Nivel 1 / Nivel 2 UAC experimental desactivado por defecto, y reporte final mostrando **siempre las 3 métricas separadas**:
     1. Memoria privada atribuida a los procesos cerrados (medida antes del cierre).
     2. Delta de RAM física disponible del sistema (`available_after - available_before`).
     3. Delta de Commit Charge del sistema (`commit_after - commit_before`).
5. **Ajustes e Instalador de Hooks:**
   * Muestra la matriz real de compatibilidad (Claude Code y Codex CLI nativos independientes; Orca y Antigravity vía `wrap`/pasivo; Custom usuario).
   * Previsualización `Diff` antes de instalar hooks, backup automático con timestamp, botón de desinstalación/restauración, autoverificación (*Health Check*), recarga/edición de `.toml`, configuración de retención/rotación de logs y visor de auditoría sanitizada.

---

## 5. Especificación Completa de CLI (`easy-cli`)

`easy-cli` comparte el 100% del dominio (`easy-core`, `easy-localhost`, `easy-sessions`, `easy-monitor`) con la GUI y soporta salida legible humana + `--json` cuando aplique:

| Comando | Propósito | Reglas y restricciones |
|---|---|---|
| `easy-localhost status` | Resumen rápido de puertos, sesiones y RAM | Reporta las **3 métricas separadas**; nunca afirma `"X GB liberados"` con un solo contador |
| `easy-localhost projects scan` | Escaneo de puertos y proyectos con evidencias | Muestra resultados separados de TCP / HTTP / App y etiquetas Docker/WSL2 |
| `easy-localhost processes tree [--orphans]` | Árbol padre-hijo con estado de huérfanos | Expone `ProcessIdentity`, score de confianza, explicación de evidencias y degradación PEB |
| `easy-localhost sessions list` | Lista sesiones activas, cerradas o con restos | Incluye `Activa`, `Cerrada limpiamente`, `Cierre no confirmado`, `Con restos pendientes` |
| `easy-localhost sessions inspect <session-id>` | Ficha técnica completa de sesión | Solo metadatos mínimos y `CommandLine` sanitizada; nunca muestra prompts/chats |
| `easy-localhost sessions terminate <session-id> [--dry-run]` | Cierra restos atribuidos de una sesión | Revalida `ProcessIdentity` y aplica cierre de 6 pasos o cierre Job |
| `easy-localhost wrap -- <command...>` | Lanza comando en Modo Gestionado (`Job Object`) | Secuencia `CreateJobObjectW` -> `CREATE_SUSPENDED` -> `AssignProcessToJobObject` -> `ResumeThread` |
| `easy-localhost hook install --tool <claude\|codex\|custom> [--dry-run]` | Instalador seguro de hooks | Diff obligatorio, backup con timestamp, bloqueo en repositorios sin permiso explícito |
| `easy-localhost hook uninstall --tool <claude\|codex\|custom>` | Desinstalación reversible | Restaura archivo original desde backup |
| `easy-localhost hook verify` | Autoverificación de hooks | Valida registro mínimo en frío por herramienta compatible |
| `easy-localhost hook start --tool <...> --session-id <id> --pid <pid> --cwd <path>` | Endpoint rápido al iniciar sesión | Latencia de pocos ms; guarda solo metadatos mínimos |
| `easy-localhost hook stop --tool <...> --session-id <id>` | Endpoint rápido al cerrar sesión | Fija `event_detected_at` para iniciar ventana de gracia conservadora |
| `easy-localhost reap [--dry-run]` | Muestra o cierra procesos `ConfirmedOrphan` | Nunca incluye `SuspectedOrphan` ni `Protected`; requiere confirmación sin `--yes` |
| `easy-localhost reset [--dry-run] [--include-apps]` | Equivalente CLI de Limpieza Post-Sesión | Ejecuta `dry-run` o cierre seguro y reporta las **3 métricas separadas de memoria** |
| `easy-localhost doctor` | Diagnóstico completo del entorno | Verifica permisos `asInvoker`, acceso PEB/WOW64, hooks, Docker pipe, WSL2 y sintaxis `.toml` |

*(Extensión opcional post-MVP `v4.3+`: `easy-localhost mcp serve` en modo solo lectura por defecto y confirmaciones explícitas para acciones destructivas.)*
