# EASY-LOCALHOST v4.x — Seguridad, Privilegios, Privacidad y Matriz Legal OSS

> **Documento modular:** Sección 9 del [MASTER-ROADMAP.md](MASTER-ROADMAP.md) (con **Errata Vinculante v1.0 #1–#4, #11, #12** integradas).  
> **Nota:** Para la política pública de reporte de vulnerabilidades de la rama `v3.0.4`, véase el archivo raíz `SECURITY.md`. Este documento especifica el diseño de seguridad e ingeniería legal de `v4.x`.

---

## 1. Modelo de Privilegios y Fronteras del Sistema

* **Mínimo privilegio por defecto (`asInvoker`):** `easy-app.exe` y `easy-cli.exe` se ejecutan siempre como usuario estándar sin privilegios de Administrador.
* **Elevación UAC puntual bajo demanda (`easy-windows::elevation`):** Solo se solicita elevación explícita para acciones individuales concretas que lo requieran (terminar un proceso iniciado como Administrador o ejecutar Nivel 2 experimental `NtSetSystemInformation`).
* **Cero modificaciones al sistema operativo:** Prohibido editar el Registro de Windows, desactivar servicios del SO o aplicar *tweaks* globales.
* **Cero red externa / cero telemetría:** Las sondas de salud (`easy-localhost::health`) se restringen exclusivamente a loopback (`127.0.0.1` / `[::1]`). El cliente opcional de Docker consulta únicamente la named pipe local `\\.\pipe\docker_engine` con timeout `< 200 ms`.
* **Aislamiento de `unsafe`:** Solo `crates/easy-windows` permite `unsafe` (`#![deny(unused_must_use)]` + comentario `// SAFETY:` obligatorio en cada bloque). Todos los crates de dominio aplican `#![forbid(unsafe_code)]`.

---

## 2. Protección Dura Contra Auto-Daño y Errores Win32

### 2.1 Allowlist inmutable del SO y Sesión 0 (`easy-core/src/allowlist.rs`)
* La lista base de procesos críticos de Windows (`System`, `Registry`, `smss.exe`, `csrss.exe`, `wininit.exe`, `services.exe`, `lsass.exe`, `winlogon.exe`, `dwm.exe`, `explorer.exe`, `svchost.exe`, `MsMpEng.exe`, `SecurityHealthService.exe`, `audiodg.exe`) y **todos los procesos de Sesión 0** está **hardcodeada e inmutable en código Rust dentro de `easy-core`**.
* `rules/background-apps.toml` es **estrictamente aditiva**: ningún usuario ni configuración `.toml` puede eliminar, vaciar o debilitar la allowlist inmutable de `easy-core`.
* El árbol propio de `EASY-LOCALHOST` (`easy-app.exe`, `easy-cli.exe`, helpers temporales) está igualmente protegido frente a cualquier acción destructiva.

### 2.2 Seguridad en Identidad, PEB, Job Objects y Cierre de Procesos
1. **Protección contra *PID reuse*:** Toda acción de cierre revalida `ProcessIdentity { pid, creation_time }` justo antes de actuar; ante discrepancia o imposibilidad de verificación, se aborta y se registra.
2. **PEB (`NtQueryInformationProcess`) *best-effort*:** Gestiona `Access Denied`, procesos WOW64 (32/64-bit) y mutación concurrente del PEB sin provocar pánicos ni lecturas fuera de rango. Cualquier fallo degrada la confianza del nodo y lo clasifica como `Protected` para cierre automático/sugerido.
3. **Algoritmo seguro en 6 pasos (`TerminateProcess` no es recursivo):** Revalidación de `ProcessIdentity`, `WM_CLOSE` solo en *top-level* `HWND`, `CTRL_BREAK_EVENT` solo en hijos lanzados con `CREATE_NEW_PROCESS_GROUP`, **prohibido** `AttachConsole`/`FreeConsole` en el proceso GUI, espera acotada (`1.5–3.0 s`), terminación individual + segunda pasada anti-respawn y verificación de códigos Win32 con log de auditoría.
4. **Job Objects (`wrap`):** Verifica el retorno Win32 de cada API (`CreateJobObjectW`, `SetInformationJobObject`, `CreateProcessW(CREATE_SUSPENDED)`, `AssignProcessToJobObject`, `ResumeThread`) y mantiene el escáner pasivo como respaldo ante escapes COM/Shell.

### 2.3 Controles de seguridad del escritorio

En **Ajustes → Seguridad** pueden desactivarse las sondas activas de localhost, las consultas a Docker local, la apertura de carpetas de proyectos y los cierres o ajustes de RAM desde la GUI. Las preferencias se guardan en la configuración local. Desactivar las sondas mantiene la enumeración de puertos y muestra los servicios como escuchando sin clasificar su respuesta HTTP. Las preferencias de sondeo y Docker se aplican al siguiente escaneo. Una operación que ya empezó puede terminar bajo la configuración con la que se inició. La CLI conserva sus propios controles y confirmaciones.

Los puertos reenviados por Docker Desktop o WSL2 mantienen las acciones de abrir la URL local y copiarla. El cierre y la apertura de carpeta quedan deshabilitados para estos puertos. La protección de `com.docker.backend.exe` y `wslrelay.exe` también se aplica al ejecutar un plan de cierre o un ajuste de memoria, aunque la consulta a Docker esté desactivada. Si Docker identifica el proyecto Compose o el contenedor, ese nombre se muestra en Localhost.

Al abrir una carpeta, Windows debe reconocer una unidad local con letra. La app comprueba los componentes antes de resolver el destino y rechaza rutas relativas, UNC, de dispositivos, unidades de red, nombres reservados, flujos alternativos y puntos de redirección. Si se selecciona un archivo, abre su carpeta. Explorer se obtiene del directorio de Windows y Chrome de las carpetas conocidas del sistema. Ambos reciben argumentos separados, con un directorio de trabajo asociado al ejecutable. El control de rutas se aplica a la apertura desde la GUI. La detección de proyectos realiza sus propias lecturas de metadatos y Windows aplica sus políticas a las acciones delegadas al navegador o a Explorer.

La normalización para Explorer reutiliza [`dunce` 1.0.5](https://gitlab.com/kornelski/dunce) bajo CC0-1.0. `Cargo.lock` fija la versión, `deny.toml` concede la excepción solo a ese paquete y `NOTICE` registra su procedencia. La detección de unidades y puntos de redirección usa las APIs de Windows. [Formatos de rutas Win32](https://learn.microsoft.com/en-us/windows/win32/fileio/naming-a-file) y [Tipos de unidades](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getdrivetypew).

---

## 3. Privacidad, Minimización de Datos y Logs Locales

1. **Minimización estricta en Hooks (`easy-sessions::hooks`):**
   * Los hooks (`hook start/stop`) reciben y almacenan **únicamente metadatos mínimos**: `tool`, `session_id`, `pid`, `creation_time`, `cwd`, `timestamp`.
   * **PROHIBICIÓN ABSOLUTA:** EASY-LOCALHOST **nunca** lee, parsea ni almacena prompts, historiales de chat, código fuente en conversación o transcripciones de Claude Code, Codex CLI ni de ningún otro agente.
2. **Sanitización obligatoria de `CommandLine` antes de persistir:**
   * Antes de escribir líneas de comandos en logs de auditoría o registros de sesión en disco, `easy-core::audit` redacta patrones sensibles: `--api-key`, `--token`, `--secret`, `--password`, `-p`, cabeceras `Authorization: Bearer ...`, credenciales embebidas en URLs (`https://user:pass@host`) y variables de entorno de tokens comunes.
3. **Retención y rotación configurable:**
   * Todos los logs locales (`tracing-appender` + auditoría estructurada) implementan límites configurables de tamaño máximo por archivo, número de archivos rotados y antigüedad máxima de retención.

---

## 4. Seguridad del Instalador de Hooks

Antes de tocar cualquier archivo de configuración del usuario:
1. **Diff verificable previo:** Muestra ruta exacta y líneas concretas a modificar.
2. **Backup con timestamp:** Guarda copia íntegra del archivo original antes de editar.
3. **Protección de repositorios:** Prohibido modificar carpetas dentro de proyectos (`.claude/`, `.vscode/`, etc.) sin autorización explícita del usuario para esa ruta concreta.
4. **Reversibilidad total:** Desinstalación en 1 clic restaurando el backup original.
5. **Autoverificación sin datos sensibles:** Prueba controlada de ida y vuelta sobre el registro local mínimo.

---

## 5. Integridad de Distribución y Mitigación de SmartScreen

* Builds reproducibles desde GitHub Actions (`windows-latest` con `cargo build --release --locked`).
* Eliminación de extracción temporal `%TEMP%\_MEI*` de PyInstaller al compilar binario nativo Rust.
* Generación automática en cada release de `SHA256SUMS.txt` y **SBOM** (`cargo-cyclonedx` o `cargo-sbom`).
* Evaluación de firma de código gratuita para proyectos open-source (**SignPath.io** o **Azure Trusted Signing**) para mitigar alertas de Microsoft SmartScreen en `v4.0.0+` (documentando honestamente que sin certificado de confianza válido Windows puede mostrar advertencia SmartScreen).

---

## 6. Matriz de Proyectos Open-Source y Auditoría Legal (`MIT` vs `GPLv3`)

El proyecto mantiene licencia **MIT** (`LICENSE`). Antes de añadir cualquier crate en `Cargo.toml` o adaptar patrones de arquitectura, se exige auditoría mediante `cargo deny check` (`deny.toml`), revisión de `LICENSE`, `THIRD-PARTY-NOTICES`, cabeceras de archivo y registro en `NOTICE`:

| Proyecto / Crate | Licencia declarada | Uso autorizado en EASY-LOCALHOST | Precaución legal obligatoria |
|---|---|---|---|
| **`windows-rs` / `windows-sys`** | MIT / Apache-2.0 | Dependencia directa en `easy-windows` para APIs Win32/NT. | Sin fricción con MIT. |
| **`sysinfo`** | MIT | Integración selectiva de métricas si simplifica lecturas específicas. | Usar únicamente refrescos selectivos (`refresh_specifics`). |
| **`RustWTM`** (Rust / `egui`) | MIT | Referencia arquitectónica de workspace modular, aislamiento `unsafe`, CLI y políticas. | Auditar cada archivo antes de reutilizar; atribuir en `NOTICE`. |
| **`Ferrotop`** (Rust / `Slint`) | MIT (con avisos de terceros) | Referencia de árboles de procesos e interfaz `Slint`. | **Auditoría estricta:** declara componentes inspirados/procedentes de *System Informer*; implementar *clean-room* sobre `windows-rs` y nunca copiar archivos sin verificar cabecera exacta. |
| **`dev-bricks/zombie-killer-tray`** | MIT | Referencia de heurísticas conservadoras para MCP/LSP huérfanos de Claude/Codex. | Portar lógica *clean-room* a Rust con atribución en `NOTICE`. |
| **`PortKiller-Windows` / `purge`** | MIT | Referencia para cierre de árboles, *graceful shutdown* y Docker. | Verificar licencia exacta del tag antes de reutilizar patrones. |
| **`Y-ASLant/MemoryCleaner` / `memory-monitor`** | MIT | Referencia para llamadas seguras en Rust a `EmptyWorkingSet` y `NtSetSystemInformation`. | Verificar dependencias y licencias transitivas. |
| **`Slint`** (si gana el spike M2) | Dual (GPLv3 / Royalty-Free / Comercial) | GUI nativa si supera spike M2. | Verificar condiciones exactas de la licencia **Royalty-Free** para la versión fijada en `Cargo.lock` y cumplir atribución (`AboutSlint` / badge / `NOTICE`). |
| **`egui` / `eframe`** (alternativa spike M2) | MIT / Apache-2.0 | GUI nativa alternativa inmediata. | Compatible 100% con MIT sin requisito de badge en UI. |
| **`Mem Reduct` / `System Informer` / `optimizerDuck`** | **GPLv3** | **Exclusivamente estudio conceptual y patrones UX** (etiquetas de riesgo, opt-in, nombres de APIs públicas de Windows). | **PROHIBIDO copiar código fuente o traducir archivos directamente** para no contaminar la licencia MIT. |
