# EASY-LOCALHOST v4.x — Ciclo de Vida de Procesos, Sesiones de IA, Hooks y Apps Secundarias

> **Documento modular:** Secciones 5.4 y 6 del [MASTER-ROADMAP.md](MASTER-ROADMAP.md) (con **Errata Vinculante v1.0 #1–#8, #11, #12, #15** integradas).

---

## 1. Identidad de Procesos y Evidencia PEB (`easy-core` + `easy-windows`)

### 1.1 `ProcessIdentity { pid: u32, creation_time: u64 }`
Ninguna estructura de sesión, caché TTL de proyecto, detector de huérfanos ni operación destructiva referencia un `pid` aislado. Toda entidad de proceso vincula:
* `pid: u32`
* `creation_time: u64` (timestamp de creación obtenido mediante Win32 `GetProcessTimes`)

Antes de enviar cualquier señal o terminación, `easy-windows` **revalida** `ProcessIdentity`. Si el proceso ya no existe o su `CreationTime` difiere (reutilización de PID por Windows), la acción sobre ese nodo se **aborta inmediatamente** y se registra en auditoría.

### 1.2 Lectura PEB (`CommandLine` y `CWD`) vía `NtQueryInformationProcess`
La extracción de `CommandLine` y `CWD` desde el PEB remoto es estrictamente **evidencia opcional *best-effort***:
* Debe gestionar de forma segura:
  * **`ERROR_ACCESS_DENIED` / `STATUS_ACCESS_DENIED`** (procesos elevados, PPL o de otros usuarios).
  * **Arquitectura WOW64 (32-bit vs 64-bit)** al inspeccionar estructuras `PEB32` vs `PEB64`.
  * **Mutación concurrente del PEB** por procesos activos o en proceso de cierre (validación estricta de rangos, longitudes de `UNICODE_STRING` y errores parciales en `ReadProcessMemory`).
* **Regla de degradación:** Si la lectura PEB falla, **se degrada la confianza del nodo**; nunca se clasifica como huérfano eliminable por falta de datos.

---

## 2. Algoritmo Obligatorio de Cierre Seguro de Árboles Sin Job Object (6 Pasos)

> **Hecho crítico de Windows:** `TerminateProcess` **NO es recursivo** fuera de un Job Object; termina exclusivamente el proceso del `HANDLE` indicado, dejando vivos a hijos o nietos si no se recorren explícitamente.

Todo cierre de un árbol no encapsulado en un Job Object ejecuta obligatoriamente este algoritmo en **6 pasos**:

1. **Snapshot del árbol con identidad:** Enumerar mediante `CreateToolhelp32Snapshot` el subárbol padre -> descendientes capturando `ProcessIdentity { pid, creation_time }`, tipo de ventana y metadatos de consola por cada nodo.
2. **Revalidación pre-acción:** Justo antes de actuar sobre cada nodo, revalidar su `ProcessIdentity` (`pid` + `creation_time`). Descartar cualquier nodo cuyo PID haya sido reutilizado.
3. **Cierre elegante únicamente donde aplica:**
   * **`WM_CLOSE`**: Aplica **exclusivamente** a ventanas *top-level* (`HWND`) pertenecientes al `pid` validado.
   * **`CTRL_BREAK_EVENT`**: Aplica de forma fiable **únicamente** a procesos hijos gestionados que fueron lanzados con `CREATE_NEW_PROCESS_GROUP`.
   * **Prohibición GUI**: Está **prohibido** invocar `AttachConsole` / `FreeConsole` desde el proceso principal de la GUI (`easy-app`). Cualquier soporte aislado de consola fuera de `wrap` solo puede residir en un helper efímero dedicado o degradar limpiamente informando al usuario.
4. **Espera acotada y recomprobación:** Esperar entre **`1.5` y `3.0` segundos** monitorizando la salida real de los nodos y re-evaluando qué `ProcessIdentity` permanecen vivos.
5. **Terminación individual forzada y segunda pasada:** Sobre los nodos que sigan vivos tras la espera, ejecutar `TerminateProcess` **individualmente por cada nodo** (en orden **raíz -> hijos** cuando exista riesgo de que un supervisor relance hijos caídos), seguido de una **breve segunda pasada** de snapshot/terminación sobre posibles descendientes recién nacidos durante la ventana de cierre.
6. **Verificación y auditoría:** Comprobar códigos de salida y error Win32 (`GetExitCodeProcess` / `GetLastError`) de cada nodo y registrar el resultado completo —incluidos fallos o `ERROR_ACCESS_DENIED`— en el log local de auditoría (con `CommandLine` previamente sanitizada).

---

## 3. Sesiones de Desarrollo e IA (`easy-sessions`)

### 3.1 Modos de operación
* **Modo Pasivo (por defecto):** Observa, correlaciona, atribuye y diagnostica procesos existentes. **Nunca termina procesos automáticamente.**
* **Modo Gestionado (opt-in):** El usuario lanza herramientas mediante `easy-localhost wrap -- <cmd>` o activa hooks compatibles para trazabilidad exacta.

### 3.2 Arquitectura de 5 Capas (sin puntos únicos de fallo)
El motor de sesiones funciona completo **incluso sin hooks nativos**, combinando:
1. **Hooks compatibles** (ver matriz real en §5).
2. **Registro local de sesiones con minimización de datos** (`tool`, `session_id`, `pid`, `creation_time`, `cwd`, `timestamp`).
3. **Identidad de procesos y grafo padre-hijo** (`ProcessIdentity` + ancestros + `CommandLine`/`CWD` best-effort).
4. **Windows Job Objects** para sesiones bajo `wrap`.
5. **Escaneo pasivo continuo** como red de respaldo ante escapes o eventos perdidos.

### 3.3 Estados oficiales de una sesión
* `Activa`: Proceso raíz vivo y verificado por `ProcessIdentity`.
* `Cerrada limpiamente`: Sesión terminada con `0` descendientes vivos asociados.
* `Cierre no confirmado`: Terminal/raíz desaparecido o hook `SessionEnd` ausente/vencido por timeout sin certeza de cierre limpio; posibles descendientes pasan a evaluación conservadora.
* `Con restos pendientes`: Sesión cerrada con subprocesos vivos atribuidos pendientes de revisión o cierre guiado.

---

## 4. Modo Gestionado (`wrap`): Protocolo Anti-Carrera con Windows Job Objects

Para evitar que un subproceso escape antes de asignarse al Job, `easy-windows::jobs` ejecuta estrictamente esta secuencia, **verificando obligatoriamente el retorno Win32 y `GetLastError` de CADA llamada**:

1. `CreateJobObjectW` -> comprobar handle válido no nulo.
2. `SetInformationJobObject` (`JobObjectExtendedLimitInformation` con `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, **sin** `JOB_OBJECT_LIMIT_BREAKAWAY_OK` ni `JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK`) -> comprobar retorno verdadero.
3. `CreateProcessW` con flag **`CREATE_SUSPENDED`** (y `CREATE_NEW_PROCESS_GROUP` cuando proceda) -> comprobar retorno verdadero.
4. `AssignProcessToJobObject` -> **comprobar retorno obligatoriamente** (manejando jobs anidados Win10/11; si el entorno bloquea asignación, abortar de forma limpia cerrando handles/terminando el proceso suspendido o registrar fallback trazado antes de reanudar).
5. Registrar la sesión en `easy-sessions` con su `ProcessIdentity { pid, creation_time }`.
6. `ResumeThread` -> comprobar retorno `!= u32::MAX`.

> **Limitación real de contención:** Windows permite que procesos escapen de un Job Object mediante activación out-of-proc COM/DCOM, servicios o `ShellExecute` delegado al shell (`explorer.exe`). Por ello, `wrap` **nunca** asume contención al 100% y siempre opera junto al escáner pasivo continuo como red de respaldo.

---

## 5. Matriz Real de Compatibilidad de Hooks, Privacidad e Instalador Seguro

### 5.1 Matriz real por herramienta (validada en `v4.1.0` / M7)

| Herramienta | Soporte oficial en `v4.1.0` | Requisitos de validación e implementación |
|---|---|---|
| **Claude Code** | **Hooks nativos verificados de forma independiente** | Verificar eventos reales soportados, estructura exacta de payload, latencia y timeouts; pruebas dedicadas en M7. |
| **Codex CLI** | **Hooks nativos verificados de forma independiente** | Verificar eventos reales soportados (incl. retraso/timeout de `SessionEnd` y comportamiento con subagentes), payload exacto y latencia; pruebas dedicadas en M7. |
| **Orca** | **`wrap` + detección pasiva** | No se asumen hooks nativos mientras no existan hooks oficiales estables verificados. |
| **Antigravity** | **`wrap` + detección pasiva** | No se asumen hooks nativos mientras no existan hooks oficiales estables verificados. |
| **Custom** | **`easy-localhost hook start/stop`** | Invocado explícitamente por el usuario desde sus propios scripts, shells o configuraciones de IDE. |

#### Pruebas de Windows del 8 de diciembre de 2026

| Herramienta instalada | Prueba | Resultado |
|---|---|---|
| Claude Code 2.1.337 | Turno completo en un perfil temporal con el instalador de hooks y un servidor local de prueba para Messages. Ruta de la CLI con espacios. | Los hooks de inicio y fin registraron el PID real con su tiempo de creación y la sesión quedó cerrada limpiamente. |
| Codex CLI 0.174.0 | Turno completo en un `CODEX_HOME` temporal con un servidor local de prueba para Responses. Ruta de la CLI con espacios y confianza limitada a los hooks generados para la prueba. | Los eventos `SessionStart` y `SessionEnd` registraron el PID real con su tiempo de creación y la sesión quedó cerrada limpiamente. |
| Orca 1.4.261 | CLI instalada con `--version` bajo `wrap`. | Job Object asignado y cierre limpio registrados. |
| Antigravity IDE 2.5.5 | CLI instalada con `--version` bajo `wrap`. | Job Object asignado y cierre limpio registrados. |

Las pruebas con servidor local ejercitan los hooks nativos de las herramientas instaladas sin utilizar una cuenta ni llamar a un modelo remoto. Para Orca y Antigravity IDE, se probó el arranque y cierre del ejecutable real. La atribución de descendientes y la ventana de gracia se cubren con los escenarios controlados de la [matriz automatizada](../crates/easy-monitor/tests/ai_tools_matrix.rs). La prueba de `--version` no abarca una sesión de IDE con subprocesos de trabajo.

El instalador de Codex genera los eventos `SessionStart` y `SessionEnd` con sus handlers dentro de `config.toml`. Después de revisar el diff e instalar los hooks, revisa su confianza con `/hooks` en la herramienta. Ambos hooks registran metadatos locales y devuelven un objeto JSON vacío al recibir el evento nativo. [Hooks de Codex](https://learn.chatgpt.com/docs/hooks) · [Hooks de Claude Code](https://code.claude.com/docs/en/hooks)

```bash
easy-localhost hook start --tool <claude|codex|custom> --session-id <id> --pid <pid> --cwd <path>
easy-localhost hook stop  --tool <claude|codex|custom> --session-id <id>
```

### 5.2 Privacidad estricta de hooks y logs
* Los hooks reciben y almacenan **únicamente metadatos mínimos**: `tool`, `session_id`, `pid`, `creation_time`, `cwd`, `timestamp`.
* **PROHIBIDO** leer prompts, historiales de chat o transcripciones de Claude Code, Codex CLI u otros agentes.
* Antes de persistir `CommandLine` en logs locales, se ejecuta **sanitización de posibles secretos** (`--api-key`, `--token`, cabeceras `Bearer`, credenciales embebidas en URLs, etc.) bajo política configurable de **retención y rotación**.

### 5.3 Requisitos del Instalador Seguro de Hooks
1. **Vista previa exacta (Diff)** mostrando ruta exacta y líneas a insertar.
2. **Backup automático con timestamp** antes de modificar ningún archivo de configuración de usuario.
3. **Protección de repositorios:** Prohibido modificar `.claude/`, `.vscode/`, etc. dentro de repositorios sin autorización explícita del usuario para esa ruta.
4. **Desinstalación en 1 clic** restaurando el backup original.
5. **Autoverificación activa (*Health Check*)** enviando una sesión de prueba controlada que valida escritura y limpieza sin datos sensibles.

---

## 6. Fingerprinting Declarativo (`rules/ai-signatures.toml`)

* **PROHIBICIÓN ABSOLUTA:** Queda prohibido clasificar ningún proceso como herramienta de IA basándose únicamente en un nombre de ejecutable genérico (`node.exe`, `cmd.exe`, `python.exe`, `powershell.exe`, etc.).
* **Regla multi-señal:** Toda clasificación exige evidencias combinadas:
  * Ruta del ejecutable o paquete npm/Python, **y/o**
  * Argumentos específicos de línea de comandos, **y**
  * Árbol de ancestros + `CWD` + correlación con sesión/hook/Job Object.
* **Salida explicable:** El motor produce un **score de confianza** y una **explicación legible para humanos con las evidencias emparejadas** (p. ej. `"Claude Code (confianza 92%): hook sesión #84b + args @anthropic-ai/claude-code + CWD C:\\dev\\repo"`).

---

## 7. Detector Conservador de Procesos Huérfanos

### 7.1 Flujo obligatorio desde `event_detected_at`
La ventana de gracia (`grace_period_secs`, p. ej. 90–120 s) se mide **siempre desde `event_detected_at`** (momento en que se recibe `SessionEnd` o el primer snapshot donde desaparece el proceso padre) — **NUNCA** desde `now - creation_time`.

```text
Evento (SessionEnd o primer snapshot donde falta el padre)
  └──> Registrar evidencia inicial + fijar event_detected_at
         └──> Esperar ventana de gracia (now - event_detected_at >= grace_period_secs)
                └──> Comprobación multi-snapshot (2–3 ciclos consecutivos)
                       └──> Correlación de sesión + ProcessIdentity + confianza PEB
                              └──> Estado final (ConfirmedOrphan / SuspectedOrphan / Protected)
```

### 7.2 Criterios estrictos y clasificación en 3 estados
* **Prohibido `PPID`-único:** La ausencia de `PPID` por sí sola **nunca** clasifica un proceso como `ConfirmedOrphan` (requiere `ProcessIdentity` completo del padre, correlación de sesión o evidencias combinadas).
* **CPU bajo = solo contexto:** Un bajo porcentaje de CPU se muestra únicamente como contexto informativo; **nunca** es prueba de orfandad (servidores MCP, LSPs y watchers en espera tienen ~0% CPU estando en uso).

| Estado interno | Etiqueta UI (Modo Humano) | Regla y comportamiento |
|---|---|---|
| `ConfirmedOrphan` | **Cierre recomendado** | Evidencias combinadas sólidas + ventana desde `event_detected_at` expirada + 2–3 ciclos + confianza PEB íntegra + fuera de allowlist. Elegible en revisión manual. |
| `SuspectedOrphan` | **Revisar** | Evidencia parcial o sesión en `Cierre no confirmado`. Nunca preseleccionado; exige decisión consciente del usuario. |
| `Protected` | **Protegido** | Allowlist inmutable SO/Sesión 0 (`easy-core`), sesión activa, proceso compartido, o error de lectura `Access Denied`/PEB/WOW64. Cierre bloqueado. |

---

## 8. Gestor de Aplicaciones Secundarias (`rules/background-apps.toml` + Allowlist Inmutable)

* **Allowlist inmutable en Rust (`easy-core/src/allowlist.rs`):** Lista hardcoded de procesos críticos de Windows (`System`, `Registry`, `smss.exe`, `csrss.exe`, `wininit.exe`, `services.exe`, `lsass.exe`, `winlogon.exe`, `dwm.exe`, `explorer.exe`, `svchost.exe`, `MsMpEng.exe`, `SecurityHealthService.exe`, `audiodg.exe`) más cualquier proceso de **Sesión 0**. No puede desactivarse desde archivos externos.
* **`rules/background-apps.toml` estrictamente aditiva:** Solo puede añadir definiciones de apps de espacio de usuario o ampliar protección.
* **Niveles por aplicación:**
  1. `Aplicación identificada` *(defecto)*: Solo informativa con consumo real y aviso (no entra en limpiezas masivas).
  2. `Aplicación seleccionada`: Incluida por decisión explícita y reversible en Limpieza Post-Sesión.
  3. `Aplicación protegida`: Bloqueada permanentemente por el usuario.
* Todo cierre sobre apps secundarias usa el algoritmo seguro de 6 pasos (`WM_CLOSE` solo sobre *top-level* `HWND` y vista previa de subprocesos).
