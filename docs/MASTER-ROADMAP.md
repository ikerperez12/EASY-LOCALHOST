# EASY-LOCALHOST — MASTER ROADMAP & ESPECIFICACIÓN DE INGENIERÍA (v4.x)

> **Estado:** Consenso Final Aprobado + **Errata Vinculante v1.0 Integrada** (Especificación Maestra de Ejecución)  
> **Repositorio base:** `ikerperez12/EASY-LOCALHOST`  
> **Línea base `v3.0.4` fijada por hash Git:** Tag `v3.0.4` (`4fdde5a83b5f8f3a5e7e541994db7ba28d57631e`) · Rama `main` / base de migración (`2fbc036ddcde44374681cfad745f3dae5bb676f6`, código `src/` y `tests/` idéntico a `v3.0.4`)  
> **Rama de desarrollo:** `develop/rust-migration` (subrama documental M1: `feat/m1-baseline-docs`)  
> **Plataforma objetivo:** Windows 11 / Windows 10 x64 (binario nativo portable + CLI ligera)  
> **Licencia del proyecto:** MIT  

---

## Índice

1. [Visión del Producto y Principios Rectores](#1-visión-del-producto-y-principios-rectores)
2. [Auditoría de Línea Base (v3.0.4) y Estrategia de Migración](#2-auditoría-de-línea-base-v304-y-estrategia-de-migración)
3. [Arquitectura del Sistema y Workspace Cargo](#3-arquitectura-del-sistema-y-workspace-cargo)
4. [Fase 1 — Migración Integral a Rust (Paridad Medida)](#4-fase-1--migración-integral-a-rust-paridad-medida)
5. [Fase 2 — Auditoría, Reparación de Fallos y Blindaje](#5-fase-2--auditoría-reparación-de-fallos-y-blindaje)
6. [Fase 3A — Ciclo de Vida de Procesos, Sesiones de IA, Hooks y Apps Secundarias](#6-fase-3a--ciclo-de-vida-de-procesos-sesiones-de-ia-hooks-y-apps-secundarias)
7. [Fase 3B — Gestión Honesta de RAM y Limpieza Post-Sesión](#7-fase-3b--gestión-honesta-de-ram-y-limpieza-post-sesión)
8. [Especificación de Interfaz y Experiencia de Usuario (Modo Humano / Modo Técnico)](#8-especificación-de-interfaz-y-experiencia-de-usuario-modo-humano--modo-técnico)
9. [Seguridad, Privilegios y Auditoría de Licencias Open-Source](#9-seguridad-privilegios-y-auditoría-de-licencias-open-source)
10. [Plan de Implementación por Hitos, Tareas Ejecutables y Criterios de Aceptación](#10-plan-de-implementación-por-hitos-tareas-ejecutables-y-criterios-de-aceptación)
11. [Anexo — Desglose en Suite Documental Modular (`docs/`)](#11-anexo--desglose-en-suite-documental-modular-docs)

---

## 1. Visión del Producto y Principios Rectores

**EASY-LOCALHOST v4** evoluciona de un monitor de puertos locales en Python (`v3.0.4`) a una **herramienta nativa en Rust de gestión del entorno de desarrollo, sesiones de agentes de IA y recuperación segura de recursos en Windows**, diseñada para ser controlada **100% por el usuario humano** de forma clara, visual y sin exigir conocimientos técnicos del sistema operativo.

### 1.1 Problema real que resuelve
Tras sesiones intensas de programación con **Claude Code, Codex CLI, Orca, Antigravity, servidores MCP (`stdio`), Node.js, Python y servidores locales**, Windows acumula procesos huérfanos bajo nombres genéricos (`node.exe`, `cmd.exe`, `python.exe`, `esbuild.exe`) que siguen vivos tras cerrar la terminal o el IDE, consumiendo gigabytes de RAM y degradando el rendimiento hasta forzar un reinicio.

EASY-LOCALHOST v4 permite **entender en lenguaje llano qué estaba ejecutando cada herramienta, qué restos quedaron abiertos y qué aplicaciones secundarias consumen memoria**, para cerrarlos de forma guiada, reversible y segura.

### 1.2 Diez Reglas Arquitectónicas Inamovibles
1. **Control humano primero:** La GUI nativa orientada al usuario es Prioridad 1. La integración para que una IA controle la herramienta (servidor MCP) pasa a extensión opcional post-MVP (`v4.3+`).
2. **Modo Humano por defecto / Modo Técnico desplegable:** La pantalla principal nunca obliga a entender qué es un PID, PPID, Job Object o Working Set; esos datos existen bajo demanda al desplegar detalles técnicos.
3. **Modo Pasivo por defecto:** La aplicación observa, clasifica y recomienda. **Nunca termina un proceso por iniciativa propia** sin confirmación o política explícitamente activada por el usuario.
4. **Identificación antes que optimización de RAM:** No se implementa ninguna acción de gestión de memoria (`v4.2.0` / M8) hasta que la detección de sesiones, hooks, Job Objects y procesos huérfanos (`v4.1.0` / M7) esté terminada, validada y publicada.
5. **Identidad real de procesos:** Ninguna acción destructiva opera sobre un PID aislado. Toda referencia usa `ProcessIdentity { pid: u32, creation_time: u64 }`, revalidada justo antes de actuar.
6. **Aislamiento estricto de `unsafe`:** Solo el crate `easy-windows` puede contener código `unsafe`. Todos los crates de dominio aplican `#![forbid(unsafe_code)]`.
7. **Cero WebView / Chromium:** Descartados Electron y Tauri. Una aplicación orientada a ahorrar RAM no puede mantener procesos `msedgewebview2.exe` residentes.
8. **Principio de mínimo privilegio:** Ejecución diaria **sin permisos de Administrador** (`asInvoker`). Elevación UAC únicamente bajo demanda para acciones puntuales que lo exijan.
9. **Cero modificaciones al sistema operativo:** No se edita el Registro de Windows, no se desactivan servicios del SO ni se aplican *tweaks* intrusivos de telemetría.
10. **Higiene legal MIT:** El repositorio conserva licencia MIT. Se prohíbe copiar código fuente de proyectos GPLv3; toda dependencia o referencia reutilizada debe pasar auditoría de licencia (`cargo-deny` + `NOTICE`).

### 1.3 Frontera de Alcance (MVP vs. Backlog)

| Dentro del Alcance Principal (`v4.0` – `v4.2`) | Backlog Opcional (`v4.3+`) | Fuera de Alcance Definitivo |
|---|---|---|
| Paridad 100% conductual y visual con `EASY-LOCALHOST v3.0.4` en Rust (`v4.0.0-alpha` -> `v4.0.0`) | Servidor MCP local en `easy-cli` | Modificaciones al Registro de Windows |
| Puertos IPv4/IPv6, Docker local y proxy WSL2 | Perfiles automatizados (*AI Coding*, *Clean Workspace*, *Gaming*) | Desactivación de servicios/telemetría de Windows |
| Detección de proyectos por evidencias + monorepos | Métricas avanzadas de GPU, disco y red por proceso | Purgas automáticas periódicas de RAM en bucle |
| Sesiones de Claude Code, Codex CLI, Orca, Antigravity, MCP y dev runtimes (`v4.1.0`) | Inspección de handles abiertos, servicios y tareas de inicio | Dependencia obligatoria de ETW (requiere Admin permanente) |
| Hooks nativos verificados (Claude Code, Codex CLI) + `hook start/stop` custom + Instalador seguro con backup | Firma con certificado comercial / instalador MSIX | Clon generalista del Administrador de Tareas o System Informer |
| Modo Gestionado (`wrap` con Job Objects anti-carrera y verificación estricta Win32) | | Clasificación IA basada solo en nombre genérico de ejecutable |
| Detector conservador de huérfanos (`event_detected_at` + multi-snapshot + 3 estados) | | Lectura de prompts, historiales de chat o transcripciones de agentes |
| Gestor configurable de apps secundarias (`background-apps.toml`) + allowlist inmutable en Rust | | |
| Gestión honesta de RAM en 3 niveles con 3 métricas reales separadas (`v4.2.0`) + Asistente **Limpieza Post-Sesión** | | |

---

## 2. Auditoría de Línea Base (v3.0.4) y Estrategia de Migración

### 2.1 Estado actual verificado (`v3.0.4` — anclado por hash Git)
* **Referencias Git verificadas:**
  * Tag oficial `v3.0.4`: `4fdde5a83b5f8f3a5e7e541994db7ba28d57631e` (`Refresh app icon and launch assets`).
  * Rama `main` / base de trabajo: `2fbc036ddcde44374681cfad745f3dae5bb676f6` (`docs(benchmark): tier 3 gold verification #6 (#5)`); `src/` y `tests/` son idénticos byte a byte entre `4fdde5a` y `2fbc036`.
* **Stack:** Python `3.14` (`src/*.py`), `customtkinter 5.2.2`, `psutil 7.2.1`, `Pillow 12.3.0`, `unittest` (`12/12` OK en `0.023 s`), `bandit` (exit `0`), `pip-audit` (exit `0`), empaquetado con `PyInstaller 6.19.0` (`EasyLocalhost.exe`).
* **Fortalezas a preservar (inventariadas en [`docs/parity-checklist-v3.0.4.md`](parity-checklist-v3.0.4.md)):** Panel flotante grafito/lima *always-on-top*, modos de refresco (`Auto 7s` / `10s` / `5s` / `Manual`), detección de puertos TCP locales, resolución de proyectos Git/Node/Python/Rust/Java, agrupación colapsable por defecto con límite de 3 chips, *HTTP health probing*, apertura en navegador/explorador y cierre de árboles de procesos.
* **Debilidades técnicas identificadas que se corrigen en la migración:**
  1. `kill_process_tree()` en Python enumera hijos sin verificar `CreationTime` (riesgo de *PID reuse*), sin cierre elegante previo ni segunda pasada anti-respawn sobre nodos no cubiertos por un Job Object.
  2. Dependencia de PID aislado sin `ProcessIdentity { pid, creation_time }`.
  3. Descubrimiento de proyectos acoplado a rutas/argumentos simples con caché LRU global no invalidada por identidad/TTL.
  4. Coste elevado de `psutil` e intérprete Python en arranque y escaneo: **`3.37 s`** p50 de arranque GUI hasta primer escaneo renderizado (`42.5–43.1 MB` USS / `47.0–47.2 MB` Private / `79.1–79.6 MB` RSS), **`102.3 ms`** p50 en 50 puertos aislados y **`1131.2 ms` p50 (`2264.3 ms` p95)** bajo estrés de 50 puertos + churn en host vivo (`826.0 ms` CPU/escaneo).
  5. Clasificación inexacta de servicios TCP no-HTTP o servidores locales mínimos que rechazan `HEAD` con `400`/`403`/`501` o cierran abruptamente tras handshake TCP (latencia p50 de `643.3 ms` con solo 10 listeners silenciosos en 50 puertos).
  6. Sobrecarga de renderizado en `customtkinter`, escalado DPI multimonitor limitado y avisos SmartScreen agravados por desempaquetado en `%TEMP%\_MEI*` de `PyInstaller`.
  7. Ausencia de modelo de sesiones de desarrollo e IA, hooks, Job Objects y recuperación honesta de memoria.

### 2.2 Estrategia de ramas y convivencia
```text
main (2fbc036ddcde44374681cfad745f3dae5bb676f6)
  └── v3.0.4 (4fdde5a83b5f8f3a5e7e541994db7ba28d57631e — Python estable, NO se elimina hasta superar paridad + benchmarks)

develop/rust-migration
  ├── feat/m1-baseline-docs   # M1: Roadmap, suite modular, checklist PAR-*, benchmarks empíricos v3.0.4
  ├── feat/m2-gui-spike       # M2: Workspace Cargo, easy-windows base, spike Slint vs egui
  ├── phase-1-parity          # M3–M4: Paridad conductual v3.0.4 + benchmarks + v4.0.0-alpha
  ├── phase-2-hardening       # M5–M6: IPv6/Docker/WSL2, ProjectResolver, Health 3 capas, cierre 6 pasos, v4.0.0
  ├── phase-3a-sessions       # M7: Hooks reales, wrap (Job Objects), fingerprinting IA, huérfanos, release v4.1.0
  └── phase-3b-memory         # M8: Solo tras validar v4.1.0 -> 3 métricas RAM reales, apps secundarias, v4.2.0
```

### 2.3 Protocolo obligatorio de línea base (M1 completado)
No se fijan porcentajes arbitrarios de mejora sin medición previa. Los resultados empíricos reales de `v3.0.4` bajo las cargas de reposo, carga habitual (`8` servidores) y estrés (`50` servidores + timeouts + `8,709` ciclos de churn), además del arranque en frío de backend y GUI, quedan documentados sin interpolaciones en [`docs/benchmarks-baseline-v3.0.4.md`](benchmarks-baseline-v3.0.4.md).

### 2.4 Mapa de equivalencia de módulos (Python -> Rust)

| Módulo Python (`v3.0.4`) | Destino en Workspace Rust (`v4.x`) | Evolución principal |
|---|---|---|
| `src/models.py` | `crates/easy-core/src/models/` | Tipos fuertes (`ProcessIdentity`, `PortNumber`, `SessionId`, resultados de salud de 3 ejes) |
| `src/scanner.py` | `crates/easy-localhost/src/scanner/` + `easy-windows` | `GetExtendedTcpTable` nativo IPv4/IPv6 + Docker + `wslrelay.exe` |
| `src/health_checker.py` | `crates/easy-localhost/src/health/` | `tokio` + semáforo + resultados independientes (TCP / HTTP / App) + fallback `HEAD -> GET` ampliado |
| `src/project_mapper.py` | `crates/easy-localhost/src/projects/` | Motor por evidencias con confianza + monorepos + caché TTL por `ProcessIdentity` |
| `src/actions.py` | `crates/easy-windows/src/processes/` + `easy-core` | Revalidación `ProcessIdentity` + algoritmo obligatorio de cierre en 6 pasos + auditoría sanitizada |
| `src/controller.py` | `SamplingCoordinator` (`easy-core` / `easy-app`) | Único bucle adaptativo publicando `Arc<SystemSnapshot>` via `tokio::sync::watch` |
| `src/presentation_state.py` | `crates/easy-ui/src/state/` | Estado de vista desacoplado (Modo Humano por defecto + Modo Técnico desplegable) |
| `src/app.py` | `crates/easy-ui/` + `crates/easy-app/` | Interfaz nativa grafito/lima sin WebView + bandeja del sistema |

---

## 3. Arquitectura del Sistema y Workspace Cargo

### 3.1 Estructura del repositorio objetivo

```text
EASY-LOCALHOST/
├── Cargo.toml                     # Workspace raíz + [profile.release] optimizado
├── Cargo.lock                     # Versionado obligatorio (--locked en CI)
├── rust-toolchain.toml            # Canal stable fijado
├── LICENSE                        # MIT
├── NOTICE                         # Atribuciones auditadas de terceros y GUI
├── deny.toml                      # Políticas cargo-deny (CVEs y licencias permitidas)
├── rules/
│   ├── ai-signatures.toml         # Firmas multi-señal editables: Claude, Codex, Orca, Antigravity, MCP, runtimes
│   └── background-apps.toml       # Catálogo aditivo user-space (allowlist SO inmutable en easy-core)
├── crates/
│   ├── easy-windows/              # ÚNICO crate con unsafe: Win32/NT, TCP, Job Objects, Memory APIs, UAC helper
│   │   └── src/
│   │       ├── handle.rs          # Wrappers RAII (Drop automático para HANDLE / JobHandle)
│   │       ├── processes.rs       # Snapshot, CreationTime, PEB best-effort (WOW64/AccessDenied), cierre 6 pasos
│   │       ├── networking.rs      # GetExtendedTcpTable (IPv4/IPv6), detección wslrelay
│   │       ├── jobs.rs            # Job Objects + CREATE_SUSPENDED + validación Win32 estricta + ResumeThread
│   │       ├── memory.rs          # GlobalMemoryStatusEx (Available/Commit), WorkingSet, Purge bajo UAC
│   │       └── elevation.rs       # Elevación UAC puntual bajo demanda (y aislamiento de helpers si procede)
│   ├── easy-core/                 # #![forbid(unsafe_code)]: dominio puro, allowlist SO inmutable, traits, errores
│   │   └── src/
│   │       ├── identity.rs        # ProcessIdentity(pid, creation_time), SessionId
│   │       ├── allowlist.rs       # Allowlist inmutable hardcoded de procesos críticos Windows y Sesión 0
│   │       ├── models.rs          # Snapshots, nodos, puertos, salud 3 ejes, estados de sesión/huérfanos
│   │       ├── ports.rs           # Traits de infraestructura para inyección y testing con mocks
│   │       ├── rules.rs           # Parsers validados de ai-signatures.toml y background-apps.toml (aditivo)
│   │       ├── audit.rs           # Log estructurado con sanitización de secretos en CommandLine y retención/rotación
│   │       └── errors.rs          # Errores tipados con thiserror
│   ├── easy-localhost/            # #![forbid(unsafe_code)]: lógica de puertos, proyectos y salud
│   │   └── src/
│   │       ├── scanner.rs         # Correlación sockets + procesos + Docker named pipe + WSL2
│   │       ├── projects.rs        # ProjectResolver por evidencias + caché TTL por ProcessIdentity
│   │       └── health.rs          # Probing asíncrono tokio (TCP/HTTP/App separados, HEAD->GET ampliado)
│   ├── easy-sessions/             # #![forbid(unsafe_code)]: sesiones IA, hooks, wrap y huérfanos
│   │   └── src/
│   │       ├── registry.rs        # Persistencia local mínima (sin prompts/chats) con sanitización
│   │       ├── hooks.rs           # Procesamiento hook start/stop + matriz real por herramienta + backups
│   │       ├── managed.rs         # Coordinación del launcher wrap sobre Job Objects + respaldo pasivo
│   │       ├── fingerprint.rs     # Atribución multi-señal + score de confianza + explicación humana
│   │       └── reaper.rs          # Detector multi-tick (event_detected_at, 2-3 ciclos, sin PPID-único)
│   ├── easy-monitor/              # #![forbid(unsafe_code)]: métricas reales de RAM y limpieza
│   │   └── src/
│   │       ├── metrics.rs         # Lectura separada: Privada cerrada + Delta Available RAM + Delta Commit
│   │       ├── background.rs      # Clasificación de apps secundarias (Identificada/Seleccionada/Protegida)
│   │       └── recovery.rs        # Smart Trim selectivo, Nivel 2 experimental UAC y Limpieza Post-Sesión
│   ├── easy-ui/                   # Interfaz nativa grafito/lima (Modo Humano + Técnico) + System Tray
│   ├── easy-app/                  # Binario GUI portable (winresource: icono EL, versión, manifest PerMonitorV2)
│   └── easy-cli/                  # Binario CLI nativo (`wrap`, `hook`, `status`, `reap`, `reset`, `doctor`)
├── docs/                          # Especificación maestra, suite modular, paridad PAR-* y benchmarks
├── benches/                       # Benchmarks con criterion
├── tests/                         # Tests de integración Windows y equivalencia conductual E2E vs v3.0.4
└── scripts/                       # Scripts de release, hashes SHA-256 y generación de SBOM
```

*(Detalle completo del diseño interno en [`docs/ARCHITECTURE.md`](ARCHITECTURE.md).)*

### 3.2 Principios de diseño, concurrencia y manejo de errores
* **Arquitectura Hexagonal + SOLID:** `easy-core` define *traits* (`ProcessProvider`, `NetworkProvider`, `JobController`, `MemoryProvider`, `DockerClient`). `easy-windows` los implementa para Windows; los tests unitarios inyectan *fakes* deterministas sin tocar el SO.
* **RAII estricto sobre recursos del kernel:** Ningún `HANDLE` crudo sale de `easy-windows`. Todo identificador se encapsula en tipos propietarios que ejecutan `CloseHandle` en `Drop`.
* **Modelo de hilos sin bloqueos:**
  * Un único `SamplingCoordinator` en segundo plano consulta el sistema a intervalo adaptativo (p. ej. modo usuario `Auto 7s` / `10s` / `5s` / `Manual` en vista clásica, o muestreo de fondo en bandeja) y publica un `Arc<SystemSnapshot>` mediante `tokio::sync::watch`.
  * El hilo de la GUI **nunca** realiza llamadas Win32 bloqueantes, I/O de disco, `AttachConsole`/`FreeConsole` ni peticiones de red; renderiza el último snapshot y envía comandos tipados (`UiCommand`) por canal MPSC.
  * Toda tarea asíncrona obsoleta se cancela mediante `tokio_util::sync::CancellationToken`.
* **Errores y observabilidad:** `thiserror` en crates de librería, `anyhow` exclusivamente en `easy-app` y `easy-cli`. Cero `.unwrap()` o `.expect()` en rutas de producción. Logging estructurado rotativo en local con `tracing` + `tracing-appender`, política de retención configurable y sanitización obligatoria de credenciales.

### 3.3 Decisión de GUI: Spike Técnico Obligatorio (`Slint` vs. `egui`) en Hito M2
La capa `easy-ui` consume únicamente `Arc<SystemSnapshot>` y emite `UiCommand`, manteniendo el núcleo 100% desacoplado. En **M2** (`feat/m2-gui-spike`) se ejecuta un prototipo comparativo de 48 horas con las dos candidatas:

| Criterio de evaluación | `Slint` (Candidata A) | `egui` / `eframe` (Candidata B) |
|---|---|---|
| **Estética "Modo Humano"** | Lenguaje declarativo `.slint`; excelente acabado para tarjetas limpias y diseño grafito/lima | Modo inmediato; excelente para árboles/tablas técnicas densas; más trabajo para estética moderna |
| **Consumo RAM y CPU en reposo** | Muy bajo (renderizado bajo demanda cuando cambia el estado) | Bajo si se configura repaint solo bajo evento (no 60 FPS continuos) |
| **DPI Multimonitor (`PerMonitorV2`)** | Validar transición entre monitor 4K y 2K sin borrosidad | Validar escalado de fuentes y nitidez en 4K + 2K |
| **Licencia frente a MIT** | Licencia *Royalty-Free* compatible con distribución no-GPLv3; exige atribución (`AboutSlint` o badge web). Revisar versión exacta y redacción en `NOTICE` | MIT / Apache-2.0 puro sin requisitos de badge en UI |

**Regla de cierre del Spike:** Se elige `Slint` si supera las pruebas de DPI/reposo y sus condiciones de licencia *Royalty-Free* para la versión fijada en `Cargo.lock` no introducen fricción con la distribución MIT del proyecto. En caso contrario, se cierra inmediatamente con `egui` y se registra en `docs/ADR-001-gui-framework.md`.

### 3.4 Precisiones realistas sobre Rust y CI obligatoria
* Rust habilita rendimiento nativo, ausencia de pausas de GC y seguridad de memoria en código seguro, pero **no sustituye la medición**: todo objetivo de RAM/CPU se valida con `criterion` + medición externa de USS, Private Bytes, Working Set y CPU.
* En FFI (`easy-windows`) existen punteros nulos, errores parciales de API y valores de retorno ignorables; por ello se exige `#![deny(unused_must_use)]`, pruebas sobre límites FFI/WOW64 y comentario `// SAFETY:` en cada bloque `unsafe`.

**Puertas obligatorias de CI (GitHub Actions en `windows-latest`):**
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
cargo build --release --locked
```
Adicionalmente en releases: generación de SBOM (`cargo-cyclonedx` o `cargo-sbom`), incrustación de recursos Windows (`winresource`: icono `EL`, versión y manifiesto `PerMonitorV2`), perfil `[profile.release]` (`lto = "fat"`, `codegen-units = 1`, `strip = true`) y archivo `SHA256SUMS.txt`.

---

## 4. Fase 1 — Migración Integral a Rust (Paridad Medida)

**Objetivo:** Entregar `v4.0.0-alpha` con el 100% de funcionalidades de `EASY-LOCALHOST v3.0.4` (`4fdde5a83b5f8f3a5e7e541994db7ba28d57631e` / `2fbc036ddcde44374681cfad745f3dae5bb676f6`), sin Python, medido contra la línea base real.

### Subpasos
* **1.1 Línea base y congelación funcional:** Ejecutar y documentar benchmarks de `v3.0.4` (`docs/benchmarks-baseline-v3.0.4.md`) y el inventario verificable completo de paridad (`docs/parity-checklist-v3.0.4.md`, ítems `PAR-*`).
* **1.2 Creación del Workspace y capa `easy-windows`:** Implementar enumeración de sockets TCP (`GetExtendedTcpTable`), enumeración de procesos (`CreateToolhelp32Snapshot` + `QueryFullProcessImageNameW` + `GetProcessTimes` para `CreationTime`). La lectura de `CommandLine` y `CWD` desde PEB vía `NtQueryInformationProcess` se implementa estrictamente como **evidencia opcional *best-effort*** con manejo seguro de `Access Denied`, WOW64 (32/64-bit) y mutación concurrente del PEB, degradando la confianza del nodo si falla.
* **1.3 Migración de dominio (`easy-core` + `easy-localhost`):** Trasladar escaneo de puertos, agrupación por proyecto, comprobación HTTP básica y acciones de apertura en navegador/explorador y cierre seguro de árboles de procesos.
* **1.4 Spike GUI y construcción de `easy-ui` + `easy-app`:** Elegir `Slint` o `egui`, construir la ventana compacta grafito/lima *always-on-top*, icono en bandeja del sistema, listas virtualizadas y refresco manual/automático (`Auto 7s` / `10s` / `5s` / `Manual`).
* **1.5 Validación de equivalencia conductual E2E:** Los tests de snapshots (`insta`) por sí solos son **insuficientes**. Debe ejecutarse un conjunto completo de **tests E2E conductuales** contra `v3.0.4` cubriendo todo el inventario `PAR-*` de [`docs/parity-checklist-v3.0.4.md`](parity-checklist-v3.0.4.md), junto con comparativa empírica de USS/Private/RSS, CPU y arranque.

### Criterio de cierre de Fase 1
* 100% del inventario `PAR-*` verificado conductualmente en E2E (no solo snapshots `insta`).
* Comparativa empírica documentada de USS/Private/RSS, CPU y latencia frente a `docs/benchmarks-baseline-v3.0.4.md`.
* Binario portable único que arranca sin Python ni dependencias externas, con CI en verde.

---

## 5. Fase 2 — Auditoría, Reparación de Fallos y Blindaje

**Objetivo:** Erradicar los defectos estructurales detectados en la auditoría de `v3.0.4` antes de añadir el gestor de sesiones de IA y RAM.

### Subpasos
* **2.1 Red Dual-Stack, WSL2 y Docker:**
  * Escaneo completo `AF_INET` + `AF_INET6` (`127.0.0.1`, `0.0.0.0`, `[::1]`, `[::]`) con deduplicación limpia de sockets dual-stack.
  * Identificación explícita de puertos reenviados por `wslrelay.exe` (etiquetados como *WSL2*).
  * Consulta opcional y no bloqueante a la named pipe local de Docker (`\\.\pipe\docker_engine`, con timeout `< 200 ms` y fallo silencioso si Docker no corre) para asociar puertos a nombre de contenedor y proyecto Compose.
* **2.2 Descubrimiento de proyectos por evidencias (con nivel de confianza):**
  * Sustituir heurísticas frágiles por un `ProjectResolver` que puntúa múltiples señales: raíz `.git`, manifiestos (`package.json`, `Cargo.toml`, `pyproject.toml`, `pom.xml`, `build.gradle`, `*.csproj`, `*.sln`, `docker-compose.yml`), `CWD` real (si disponible vía PEB) y argumentos de `CommandLine`.
  * Soporte explícito para **monorepos** (distingue workspace raíz + paquete concreto, evitando colapsar varios microservicios en una misma etiqueta ambigua).
  * Caché en memoria indexada por `ProcessIdentity` con TTL para no golpear el disco en cada ciclo de escaneo.
* **2.3 Health Checker preciso de 3 resultados independientes:**
  * Separar explícitamente **3 resultados independientes** por puerto:
    1. **Disponibilidad TCP** (`Open` / `Refused` / `Timeout`).
    2. **Respuesta HTTP** (`Code(u16)` / `NonHttp` / `AbruptClose` / `Timeout` / `NotProbed`).
    3. **Estado de App** (`HttpOk` 2xx/3xx, `HttpError` 4xx/5xx, `TcpOpenNonHttp` para PostgreSQL/MySQL/Redis/MongoDB/gRPC/WebSockets, `Unresponsive`).
  * Peticiones `HEAD /` por defecto con **fallback automático a `GET /`** ante: `405 Method Not Allowed`, `501 Not Implemented`, `400 Bad Request` / `403 Forbidden` en servidores locales mínimos que rechazan `HEAD`, o **cierre HTTP abrupto inmediatamente tras el handshake TCP**.
  * Semáforo de concurrencia acotado y timeouts estrictos (`<= 450–800 ms` en loopback) con cancelación real.
* **2.4 Algoritmo obligatorio de cierre seguro de árboles sin Job Object (6 pasos):**
  * `TerminateProcess` en Windows **NO es recursivo** fuera de un Job Object. Por ello, todo cierre de un árbol no encapsulado en Job debe ejecutar estrictamente estos **6 pasos**:
    1. **Snapshot del árbol con identidad:** Enumerar el subárbol padre->descendientes capturando `ProcessIdentity { pid, creation_time }` por cada nodo.
    2. **Revalidación pre-acción:** Revalidar `ProcessIdentity` justo antes de actuar sobre cada proceso (abortar el nodo si `CreationTime` cambió por *PID reuse*).
    3. **Cierre elegante únicamente donde aplica:** `WM_CLOSE` solo para ventanas *top-level* (`HWND`); `CTRL_BREAK_EVENT` **únicamente** para procesos hijos gestionados lanzados con `CREATE_NEW_PROCESS_GROUP`. **PROHIBIDO** invocar `AttachConsole` / `FreeConsole` desde el proceso principal de la GUI (si existiese soporte aislado de señal de consola, solo en helper efímero externo; de lo contrario degradar limpiamente avisando al usuario).
    4. **Espera acotada y recomprobación:** Esperar `1.5 – 3.0 s` y verificar qué `ProcessIdentity` siguen vivos.
    5. **Terminación individual forzada y segunda pasada:** Llamar a `TerminateProcess` individualmente sobre cada nodo superviviente (de raíz a hijos si hay riesgo de *respawn* por supervisor, más una breve segunda pasada sobre posibles descendientes nacidos durante la ventana de cierre).
    6. **Verificación y auditoría:** Verificar códigos de salida/error Win32 (`GetExitCodeProcess` / `GetLastError`) de cada nodo y registrar el resultado completo (incluidos fallos o `Access Denied`) en el log de auditoría sanitizado.
  * Mostrar siempre vista previa de todos los subprocesos afectados antes de confirmar y diferenciar visualmente activos, `Access Denied`, desaparecidos y compartidos.
* **2.5 Batería de pruebas de estrés y resiliencia (M6 -> `v4.0.0`):**
  1. 50 servidores localhost simultáneos.
  2. Múltiples instancias concurrentes de `node.exe` y `python.exe` en proyectos distintos.
  3. Procesos efímeros que mueren a mitad del ciclo de escaneo.
  4. Procesos protegidos que devuelven `ERROR_ACCESS_DENIED`.
  5. Simulación de reutilización rápida de PID.
  6. Suspensión y reanudación (*Sleep/Wake*) de Windows.
  7. Cambios de interfaz de red / reconexión VPN.
  8. Ejecución continua prolongada (4+ horas, cero fugas de memoria o handles).

---

## 6. Fase 3A — Ciclo de Vida de Procesos, Sesiones de IA, Hooks y Apps Secundarias

**Prioridad máxima del producto (`v4.1.0`).** Resuelve el origen real del problema antes de cualquier optimización de RAM. *(Detalle completo en [`docs/PROCESS-LIFECYCLE.md`](PROCESS-LIFECYCLE.md).)*

### 6.1 Dos modos de operación claramente separados
* **Modo Pasivo (por defecto):** Descubre, clasifica, correlaciona y diagnostica procesos ya existentes en Windows. Jamás termina procesos automáticamente.
* **Modo Gestionado (opt-in):** El usuario lanza sus herramientas mediante `easy-localhost wrap` o conecta los hooks compatibles, permitiendo atribución exacta y cierre controlado del ciclo de vida.

### 6.2 Arquitectura de 5 capas para atribución de sesiones (sin puntos únicos de fallo)
El motor de sesiones (`easy-sessions`) **funciona incluso sin hooks nativos** combinando **5 fuentes complementarias**:
1. **Hooks compatibles** (matriz diferenciada real: Claude Code y Codex CLI verificados por separado; `hook start/stop` manual/custom).
2. **Registro local de sesiones con minimización de datos** (`tool`, `session_id`, `pid`, `creation_time`, `cwd`, `timestamp` — **prohibido** leer prompts, chats o transcripciones).
3. **Identidad de procesos, grafo padre-hijo y PEB *best-effort*** (`ProcessIdentity` + árbol de ancestros + `CommandLine` sanitizada + `CWD`).
4. **Windows Job Objects** para sesiones lanzadas en Modo Gestionado (`wrap`).
5. **Escaneo pasivo continuo** como red de respaldo obligatoria ante escapes del Job, cierres abruptos o eventos perdidos.

**Estados oficiales del ciclo de vida de una sesión:**
* `Activa` — Proceso raíz vivo y verificado.
* `Cerrada limpiamente` — Sesión terminada y 0 descendientes vivos.
* `Cierre no confirmado` — Se detectó desaparición del terminal/raíz o fallo/timeout del hook `SessionEnd` sin poder verificar cierre limpio; los posibles descendientes pasan a evaluación conservadora.
* `Con restos pendientes` — Sesión cerrada con subprocesos vivos asociados listos para revisión o cierre guiado.

### 6.3 Modo Gestionado (`wrap`): Protocolo Anti-Carrera con Windows Job Objects
Para eliminar la condición de carrera en la que un hijo nace antes de asignarse al Job Object, `easy-windows::jobs` **debe** seguir estrictamente esta secuencia verificando el valor de retorno Win32 de **cada** paso:
1. `CreateJobObjectW` -> verificar handle válido no nulo.
2. `SetInformationJobObject` con `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (**sin** `BREAKAWAY_OK` ni `SILENT_BREAKAWAY_OK`) -> verificar retorno no cero.
3. `CreateProcessW` con **`CREATE_SUSPENDED`** (y `CREATE_NEW_PROCESS_GROUP` cuando proceda) -> verificar retorno no cero y cerrar handles en `Drop`.
4. `AssignProcessToJobObject` -> **verificar obligatoriamente el retorno** (gestionando jobs anidados Win10/11 o abortando/registrando fallback trazado antes de reanudar si el entorno bloquea asignación; nunca dejar el proceso suspendido zombi ante fallo).
5. Registrar la sesión en `easy-sessions` con su `ProcessIdentity { pid, creation_time }`.
6. `ResumeThread` -> verificar retorno `!= u32::MAX`.

> **Contención realista:** Nunca asumir 100% de contención del Job Object (p. ej., activaciones COM/DCOM out-of-proc, servicios o `ShellExecute` delegado al shell). El escáner pasivo permanece siempre activo como red de respaldo.

### 6.4 Matriz Real de Compatibilidad de Hooks e Instalador Seguro
| Herramienta | Integración en `v4.1.0` | Comportamiento real y límites |
|---|---|---|
| **Claude Code** | **Hook nativo verificado independiente** | Verificar eventos soportados, esquema exacto de payload, latencia y timeouts propios de Claude Code; validar de forma independiente en M7. |
| **Codex CLI** | **Hook nativo verificado independiente** | Verificar eventos soportados (incl. retraso/límite de timeout de `SessionEnd` y ausencia en subagentes), esquema exacto de payload y latencia; validar de forma independiente en M7. |
| **Orca** | **`wrap` + detección pasiva** | Sin hook nativo asumido hasta verificar oficialmente hooks estables en Orca. |
| **Antigravity** | **`wrap` + detección pasiva** | Sin hook nativo asumido hasta verificar oficialmente hooks estables en Antigravity. |
| **Custom** | **`easy-localhost hook start/stop`** | Controlado explícitamente por el usuario en sus propios scripts o wrappers de shell/IDE. |

Comandos de endpoint rápido en `easy-cli` (latencia objetivo pocos milisegundos, metadatos mínimos únicamente):
```bash
easy-localhost hook start --tool <claude|codex|custom> --session-id <id> --pid <pid> --cwd <path>
easy-localhost hook stop  --tool <claude|codex|custom> --session-id <id>
```

**Requisitos obligatorios de seguridad del Instalador de Hooks:**
1. **Vista previa exacta (Diff)** antes de escribir cualquier archivo.
2. **Backup automático con timestamp** de cada archivo original modificado.
3. **Protección de repositorios:** Prohibido editar archivos dentro de proyectos (`.claude/`, `.vscode/`, etc.) sin autorización explícita para esa ruta concreta.
4. **Desinstalación limpia y reversible** en 1 clic desde backup.
5. **Autoverificación activa (*Health Check*)** probando el flujo completo de registro sin almacenar datos de conversación/prompts.

### 6.5 Motor de Fingerprinting Declarativo (`rules/ai-signatures.toml`)
* **PROHIBICIÓN ESTRICTA:** Queda **terminantemente prohibido** clasificar ningún proceso como herramienta IA únicamente por el nombre de ejecutable genérico (`node.exe`, `cmd.exe`, `python.exe`, `powershell.exe`, etc.).
* **Señales combinadas obligatorias:** Toda coincidencia requiere evidencia compuesta evaluando: ruta del ejecutable/paquete + argumentos específicos en `CommandLine` + árbol de ancestros + `CWD` + vínculo con sesión/hook/Job Object.
* **Salida auditable:** Cada atribución emite una **puntuación de confianza (`confidence score`)** y una **explicación legible para humanos de las evidencias concretas emparejadas** (visible en tarjeta/detalles).
* Si `CommandLine`/`CWD` falló en lectura PEB (`Access Denied`/WOW64), la confianza del nodo se **degrada explícitamente** (nunca se fuerza atribución ni orfandad).

### 6.6 Detector Conservador de Procesos Huérfanos (Flujo desde `event_detected_at`)
Un único snapshot nunca basta, ni la ausencia aislada de `PPID` prueba orfandad. El detector sigue estrictamente este flujo secuencial:
```text
Evento (SessionEnd / primer snapshot sin padre)
  -> Registro de evidencia inicial (event_detected_at)
  -> Ventana de gracia medida DESDE event_detected_at (NUNCA desde now - creation_time)
  -> Comprobación multi-snapshot (2–3 ciclos consecutivos verificando persistencia)
  -> Correlación de sesión e identidad (ProcessIdentity del padre + hook/Job/firma)
  -> Estado final (ConfirmedOrphan / SuspectedOrphan / Protected)
```

**Criterios obligatorios:**
* **La ausencia de `PPID` por sí sola NUNCA clasifica como `ConfirmedOrphan`:** Requiere `ProcessIdentity` completo del padre, correlación de sesión o evidencias combinadas sólidas.
* **El bajo uso de CPU es únicamente contexto informativo**, nunca prueba de que un proceso sea huérfano.
* **Estados finales (Interno -> Modo Humano):**
  * `ConfirmedOrphan` -> **Cierre recomendado**: Evidencias combinadas consistentes + ventana desde `event_detected_at` expirada + 2–3 ciclos consecutivos + fuera de allowlist. Preseleccionable en revisión manual.
  * `SuspectedOrphan` -> **Revisar**: Señales parciales o sesión en `Cierre no confirmado`. Nunca preseleccionado.
  * `Protected` -> **Protegido**: Allowlist inmutable del SO en `easy-core`, Sesión 0, sesión activa, proceso compartido o sin permisos de verificación (`Access Denied` / fallo PEB). Cierre bloqueado.

### 6.7 Gestor de Aplicaciones Secundarias (`rules/background-apps.toml` + Allowlist Inmutable)
* **Allowlist inmutable del SO y Sesión 0:** Vive **hardcodeada en código Rust dentro de `easy-core`** (`System`, `Registry`, `smss.exe`, `csrss.exe`, `wininit.exe`, `services.exe`, `lsass.exe`, `winlogon.exe`, `dwm.exe`, `explorer.exe`, `svchost.exe`, `MsMpEng.exe`, `SecurityHealthService.exe`, `audiodg.exe`, y cualquier proceso de Sesión 0).
* **`rules/background-apps.toml` es estrictamente aditiva:** Puede añadir reglas de apps de espacio de usuario o ampliar protección, pero **nunca** puede debilitar ni anular la allowlist hardcoded de `easy-core`.
* **3 niveles por aplicación:** `Aplicación identificada` (defecto, solo visible con consumo y aviso), `Aplicación seleccionada` (opt-in reversible para limpieza rápida) y `Aplicación protegida` (bloqueada permanentemente). Toda acción aplica el protocolo seguro de cierre respetando `WM_CLOSE` solo en *top-level* `HWND` y vista previa completa de subprocesos.

---

## 7. Fase 3B — Gestión Honesta de RAM y Limpieza Post-Sesión

> **Regla estricta de secuencia (M7 `v4.1.0` -> M8 `v4.2.0`):** Esta fase **solo comienza** tras validar y publicar el release intermedio **`v4.1.0`** (M7) con su matriz de pruebas independiente por herramienta (Claude Code, Codex CLI, Orca, Antigravity). *(Detalle completo en [`docs/MEMORY-MANAGEMENT.md`](MEMORY-MANAGEMENT.md).)*

### 7.1 Tres métricas obligatorias y honestidad técnica
* **Prohibición expresa:** Queda **terminantemente prohibido** afirmar `"X GB de RAM liberados"` sumando únicamente `Private Bytes` o `Working Set` de los procesos cerrados.
* **Reporte obligatorio de 3 métricas separadas (en GUI y CLI):**
  1. **Memoria privada atribuida a los procesos cerrados** (medida justo antes del cierre).
  2. **Delta de RAM física disponible del sistema** (`available_after - available_before` vía `GlobalMemoryStatusEx`).
  3. **Delta de Commit Charge del sistema** (`commit_after - commit_before` vía `GlobalMemoryStatusEx` / `GetPerformanceInfo`).
* **Honestidad sobre `EmptyWorkingSet`:** Llamar a `EmptyWorkingSet` reduce el *Working Set* aparente de un proceso, pero no crea RAM libre real si el proceso sigue activo y necesita sus páginas (solo induce *page faults* al recargarlas). La recuperación real proviene de **cerrar procesos innecesarios**; nunca existirán purgas automáticas periódicas en bucle.

### 7.2 Modelo escalonado en 3 Niveles

| Nivel | Nombre | Privilegios | Qué hace exactamente | Regla de uso |
|---|---|---|---|---|
| **Nivel 1** | **Diagnóstico + Cierre Guiado + Smart Trim Selectivo** | Sin Admin | Muestra consumo real por sesión/app, cierra huérfanos/apps seleccionadas reportando las 3 métricas separadas, y ofrece *Smart Trim* (`EmptyWorkingSet`) **solo manual y sobre apps inactivas elegidas**, explicando su efecto real. | Modo estándar diario. |
| **Nivel 2** | **Limpieza Avanzada de Caché del Sistema (Experimental)** | UAC bajo demanda | Ejecuta `NtSetSystemInformation` (`MemoryPurgeLowPriorityStandbyList` / `MemoryFlushModifiedList`) mediante helper puntual elevado. | Desactivado por defecto; solo bajo acción explícita con aviso de micro-retrasos iniciales al recargar cachés. |
| **Nivel 3** | **Asistente "Limpieza Post-Sesión"** | Sin Admin (Nivel 2 opcional) | Flujo guiado en 1 clic: 1) **Restos con cierre recomendado**, 2) **Servidores localhost olvidados**, 3) **Apps secundarias seleccionadas**. Muestra vista previa `dry-run`, ejecuta cierre seguro de 6 pasos y reporta por separado las **3 métricas reales de memoria**. | Acción estrella tras sesiones largas de código. |

---

## 8. Especificación de Interfaz y Experiencia de Usuario (Modo Humano / Modo Técnico)

*(Detalle completo, tokens hexadecimales heredados de `v3.0.4`, vistas y contratos CLI en [`docs/UI-UX-SPEC.md`](UI-UX-SPEC.md).)*

### 8.1 Principios de diseño UX
* **Estética continuista grafito/lima:** Conserva la paleta exacta de `v3.0.4` (`#000000` canvas, superficies `#0C0F12`–`#1C232B`, acento lima `#C7F36B`, advertencia `#D6A85F`, peligro `#D96B5F`), soporte *always-on-top*, modo compacto flotante, ventana expandida para sesiones y acceso rápido en *System Tray*.
* **Modo Humano por defecto / Modo Técnico desplegable:** Cada tarjeta explica en lenguaje llano **qué es**, **por qué aparece (explicación de evidencias emparejadas + confianza)** y **cuánta RAM ocupa**. Al desplegar *"Ver detalles técnicos"* (o activar el toggle global *"Modo Técnico"*), muestra PID, PPID, `CreationTime`, árbol padre-hijo, ruta del ejecutable, `CommandLine` (sanitizada), estado PEB/Job/hook, resultados separados de salud (TCP / HTTP / App) y `Private Bytes / Working Set`.
* **Dry-run visible siempre:** Antes de cualquier cierre múltiple se muestra un resumen verificable con la lista exacta de procesos, etiquetas (`Cierre recomendado` / `Revisar` / `Protegido`) y estado de subárbol.

### 8.2 Vistas principales de la aplicación
1. **Localhost (vista clásica evolucionada):** Agrupación colapsable por defecto (`<= 3` chips en cabecera), puertos IPv4/IPv6/Docker/WSL2, indicadores separados de Disponibilidad TCP / Respuesta HTTP / Estado App (`HTTP OK`, `HTTP Error`, `TCP No-HTTP`, `Sin respuesta`), acciones `Open`, `Copy`, `Source` y cierre seguro en 6 pasos.
2. **Sesiones de IA y Restos:** Sesiones agrupadas de Claude Code, Codex CLI, Orca, Antigravity y runtimes dev con badges `Activa`, `Cierre no confirmado`, `Cierre recomendado`, `Revisar` y `Protegido`.
3. **Apps en segundo plano:** Lista filtrable gestionada por `background-apps.toml` (respetando allowlist inmutable de `easy-core`) con selector `Identificada` / `Seleccionada` / `Protegida`.
4. **Limpieza Post-Sesión:** Asistente en 3 bloques con `dry-run` y reporte final de las **3 métricas separadas de memoria**.
5. **Ajustes e Instalador de Hooks:** Matriz de compatibilidad real (Claude Code, Codex CLI, Orca/Antigravity `wrap`, Custom), diff previo, backup con timestamp, verificación activa, recarga de `.toml`, configuración de retención de logs y visor de auditoría.

### 8.3 Interfaz CLI (`easy-cli`)
```bash
easy-localhost status                                  # Resumen rápido de puertos, sesiones y 3 métricas RAM
easy-localhost projects scan                           # Puertos + proyectos + resultados TCP/HTTP/App separados
easy-localhost processes tree [--orphans]              # Árbol con ProcessIdentity, confianza y estado de huérfanos
easy-localhost sessions list                           # Sesiones IA/dev activas, cerradas o con restos
easy-localhost sessions inspect <session-id>           # Ficha técnica completa (sin prompts ni secretos)
easy-localhost sessions terminate <session-id> [--dry-run]
easy-localhost wrap -- <command...>                    # Lanza sesión en Modo Gestionado (Job Object anti-carrera)
easy-localhost hook install --tool <claude|codex|custom> [--dry-run]
easy-localhost hook uninstall --tool <claude|codex|custom>
easy-localhost hook verify                             # Autoverificación de hooks compatibles
easy-localhost hook start ... / hook stop ...          # Endpoints rápidos (solo metadatos mínimos)
easy-localhost reap [--dry-run]                        # Muestra o cierra restos ConfirmedOrphan
easy-localhost reset [--dry-run] [--include-apps]      # Equivalente CLI de Limpieza Post-Sesión (reporta 3 métricas)
easy-localhost doctor                                  # Diagnóstico de permisos, hooks, PEB, Docker/WSL y reglas
```
*(Extensión opcional post-MVP `v4.3+`: `easy-localhost mcp serve`.)*

---

## 9. Seguridad, Privilegios y Auditoría de Licencias Open-Source

*(Detalle completo en [`docs/SECURITY.md`](SECURITY.md).)*

### 9.1 Modelo de seguridad, privacidad y operaciones destructivas
* **Mínimo privilegio:** `easy-app.exe` y `easy-cli.exe` se ejecutan con manifest `asInvoker`. Elevación UAC únicamente puntual y explícita bajo demanda (`easy-windows::elevation`).
* **Protección dura contra auto-daño:** Allowlist del SO y Sesión 0 **hardcodeada e inmutable en Rust (`easy-core`)** (`background-apps.toml` es estrictamente aditiva); bloqueo sobre el propio árbol de `EASY-LOCALHOST`; bloqueo si `ProcessIdentity` no puede revalidarse; prohibición de `AttachConsole`/`FreeConsole` en el proceso GUI; degradación segura a `Protected` ante `Access Denied` o fallo de lectura PEB/WOW64.
* **Privacidad, minimización de datos y sanitización:**
  * Los hooks reciben y almacenan **únicamente metadatos mínimos** (`tool`, `session_id`, `pid`, `creation_time`, `cwd`, `timestamp`).
  * **PROHIBIDO** leer prompts, historiales de chat o transcripciones de Claude Code, Codex CLI u otros agentes.
  * Todo registro de `CommandLine` en logs de auditoría o sesiones debe pasar previamente por **sanitización de posibles secretos** (`--api-key`, tokens, cabeceras `Bearer`, credenciales en URLs, flags de contraseña) y regirse por una **política configurable de retención y rotación**.
* **Distribución confiable:** Builds reproducibles en GitHub Actions, `SHA256SUMS.txt`, SBOM y evaluación de firma gratuita OSS (**SignPath.io** / **Azure Trusted Signing**).

### 9.2 Matriz de proyectos Open-Source y protocolo de auditoría legal
Antes de reutilizar cualquier crate o patrón, se revisan `LICENSE`, `THIRD-PARTY-NOTICES`, cabeceras exactas y árbol transitivo con `cargo-deny`:

| Proyecto / Crate | Licencia declarada | Uso autorizado en EASY-LOCALHOST | Precaución legal obligatoria |
|---|---|---|---|
| **`windows-rs` / `windows-sys`** | MIT / Apache-2.0 | Dependencia directa en `easy-windows` para APIs Win32/NT. | Ninguna fricción con MIT. |
| **`sysinfo`** | MIT | Integración selectiva de métricas generales si aporta simplicidad. | Usar solo refrescos selectivos (`refresh_specifics`). |
| **`RustWTM`** (Rust / `egui`) | MIT | Referencia arquitectónica de workspace modular, aislamiento `unsafe`, CLI y políticas. | Auditar cada archivo antes de reutilizar; incluir atribución en `NOTICE`. |
| **`Ferrotop`** (Rust / `Slint`) | MIT (con avisos de terceros) | Referencia de árboles de procesos e interfaz `Slint`. | **Auditoría estricta:** declara componentes inspirados/procedentes de *System Informer*; implementar *clean-room* sobre `windows-rs` y nunca copiar archivos sin verificar cabecera exacta. |
| **`dev-bricks/zombie-killer-tray`** | MIT | Referencia de heurísticas conservadoras para MCP y LSP huérfanos de Claude/Codex. | Portar lógica *clean-room* a Rust con atribución en `NOTICE`. |
| **`PortKiller-Windows` / `purge`** | MIT | Referencia para cierre de árboles, *graceful shutdown* y Docker. | Verificar licencia exacta del tag antes de reutilizar patrones. |
| **`Y-ASLant/MemoryCleaner` / `memory-monitor`** | MIT | Referencia para llamadas seguras en Rust a `EmptyWorkingSet` y `NtSetSystemInformation`. | Verificar licencias transitivas. |
| **`Slint`** (si gana el spike M2) | Dual (GPLv3 / Royalty-Free / Comercial) | GUI nativa si supera spike M2. | Cumplir atribución `AboutSlint`/badge exigida por la licencia Royalty-Free de la versión exacta fijada en `Cargo.lock`. |
| **`Mem Reduct` / `System Informer` / `optimizerDuck`** | **GPLv3** | **Exclusivamente estudio conceptual y patrones UX** (etiquetas de riesgo, opt-in, nombres de APIs públicas de Windows). | **PROHIBIDO copiar código fuente o traducir archivos directamente** para no contaminar la licencia MIT. |

---

## 10. Plan de Implementación por Hitos, Tareas Ejecutables y Criterios de Aceptación

*(Desglose operativo detallado con dependencias y criterios de verificación en [`docs/IMPLEMENTATION-PLAN.md`](IMPLEMENTATION-PLAN.md).)*

### Hito M1 — Auditoría Base y Preparación (Fase 1)
* `[M1.1]` Crear rama `develop/rust-migration` desde `v3.0.4` anclada por hash Git exacto (`v3.0.4`: `4fdde5a83b5f8f3a5e7e541994db7ba28d57631e`; `main`: `2fbc036ddcde44374681cfad745f3dae5bb676f6`).
* `[M1.2]` Guardar esta especificación en `docs/MASTER-ROADMAP.md` (con Errata v1.0 integrada) junto con la suite modular de Sección 11.
* `[M1.3]` Ejecutar y documentar benchmarks empíricos de línea base Python `v3.0.4` (`docs/benchmarks-baseline-v3.0.4.md`).
* `[M1.4]` Listar el inventario verificable exhaustivo de funcionalidades de `v3.0.4` para pruebas conductuales de paridad (`docs/parity-checklist-v3.0.4.md`).
* **Criterio de aceptación:** Hashes fijados, benchmarks reales reproducibles documentados y checklist `PAR-*` completo.

### Hito M2 — Workspace Rust, `easy-windows` Base y Spike GUI (Fase 1)
* `[M2.1]` Inicializar Workspace Cargo (`Cargo.toml`, `rust-toolchain.toml`, `deny.toml`, CI en GitHub Actions).
* `[M2.2]` Implementar `easy-core` (`ProcessIdentity`, allowlist inmutable SO/Sesión 0, modelos base, traits de infraestructura, sanitización de auditoría, `thiserror`).
* `[M2.3]` Implementar `easy-windows` base (wrappers RAII, `GetExtendedTcpTable`, snapshot de procesos con `CreationTime`, y lectura *best-effort* de `CommandLine`/`CWD` vía PEB con manejo seguro de `Access Denied`, WOW64 y mutación concurrente).
* `[M2.4]` Ejecutar Spike de 48 h `Slint` vs `egui` (evaluando licencia Royalty-Free, consumo en reposo y DPI `PerMonitorV2` en multimonitor) y registrar decisión en `docs/ADR-001-gui-framework.md`.
* **Criterio de aceptación:** CI en verde (`fmt`, `clippy -D warnings`, `test`, `cargo-deny`), `easy-core` sin `unsafe` y decisión de GUI cerrada por evidencia.

### Hito M3 — Paridad Funcional y GUI Flotante (Fase 1)
* `[M3.1]` Implementar `easy-localhost` (scanner TCP, project mapper inicial, health checker básico en `tokio`).
* `[M3.2]` Implementar `SamplingCoordinator` en segundo plano con publicación `Arc<SystemSnapshot>`.
* `[M3.3]` Construir `easy-ui` y `easy-app` replicando el panel flotante grafito/lima, *always-on-top*, bandeja del sistema y acciones de abrir navegador/carpeta/cerrar.
* **Criterio de aceptación:** Todas las funcionalidades `PAR-*` de `v3.0.4` operativas en el binario Rust.

### Hito M4 — Validación de Equivalencia Conductual y Release `v4.0.0-alpha` (Fase 1)
* `[M4.1]` Ejecutar suite completa de **tests E2E conductuales** contra `v3.0.4` cubriendo todo el inventario `PAR-*` (`docs/parity-checklist-v3.0.4.md`), complementada con tests de snapshots (`insta`).
* `[M4.2]` Benchmarks `criterion` + medición externa de USS/Private/RSS, CPU y arranque comparada contra `docs/benchmarks-baseline-v3.0.4.md`.
* `[M4.3]` Configurar `winresource` (icono `EL`, metadatos, manifest `PerMonitorV2`) y pipeline de release con `SHA256SUMS.txt` y SBOM.
* **Criterio de aceptación:** 100% del inventario `PAR-*` validado conductualmente en E2E sin regresiones, EXE portable funcional sin Python y mejoras medidas y documentadas.

### Hito M5 — Blindaje Técnico y Reparación de Fallos (Fase 2)
* `[M5.1]` Soporte completo IPv6 dual-stack, etiquetado `wslrelay.exe` y cliente Docker local con timeout `< 200 ms`.
* `[M5.2]` `ProjectResolver` por evidencias con soporte monorepos y caché TTL ligada a `ProcessIdentity`.
* `[M5.3]` `health_checker` con **3 resultados independientes** (TCP Availability / HTTP Response / App Status) y fallback `HEAD -> GET` ampliado (`405`, `501`, `400`/`403` en servidores mínimos, o cierre HTTP abrupto tras handshake TCP).
* `[M5.4]` Implementar el **algoritmo obligatorio de cierre de árbol sin Job en 6 pasos**, respetando límites de `WM_CLOSE` (solo top-level HWND) / `CTRL_BREAK_EVENT` (`CREATE_NEW_PROCESS_GROUP`) y prohibición de `AttachConsole`/`FreeConsole` en GUI, con vista previa de subprocesos y log de auditoría sanitizado.
* **Criterio de aceptación:** Detección precisa de IPv4/IPv6/Docker/WSL2, cero falsos negativos en BD/Redis/servidores mínimos, cero cierres ajenos por PID reuse o fuga parcial del árbol.

### Hito M6 — Pruebas de Estrés y Release Estable `v4.0.0` (Fase 2)
* `[M6.1]` Ejecutar los 8 escenarios de estrés (incluidos 50 servidores, múltiples `node.exe`, churn/procesos efímeros, `Access Denied`, PID reuse, Sleep/Wake, cambio de red).
* `[M6.2]` Verificar ausencia de fugas de handles y memoria tras 4+ horas de ejecución continua.
* `[M6.3]` Publicar `v4.0.0` estable (evaluando integración con SignPath / Azure Trusted Signing).
* **Criterio de aceptación:** 100% de escenarios de estrés superados sin bloqueos de UI ni fugas de recursos.

### Hito M7 — Motor de Sesiones IA, Hooks, Job Objects y Release Intermedio `v4.1.0` (Fase 3A)
* `[M7.1]` Implementar `easy-windows::jobs` con secuencia anti-carrera verificando retorno Win32 en cada paso (`CreateJobObjectW` -> `SetInformationJobObject` sin breakaway -> `CreateProcessW(CREATE_SUSPENDED)` -> `AssignProcessToJobObject` -> `ResumeThread`) y respaldo pasivo ante escapes COM/Shell.
* `[M7.2]` Implementar `easy-cli` con `wrap`, `hook start/stop`, `sessions`, `reap` y `doctor` bajo minimización estricta de metadatos.
* `[M7.3]` Implementar el **Instalador Seguro de Hooks** siguiendo la matriz real (Claude Code & Codex CLI verificados independientemente; Orca & Antigravity vía `wrap`/pasivo; Custom usuario), con diff previo, backup con timestamp, bloqueo de edición en repositorios y verificación activa.
* `[M7.4]` Implementar `rules/ai-signatures.toml` y `easy-sessions::fingerprint` prohibiendo coincidencia por binario genérico aislado y emitiendo confianza + explicación humana de evidencias.
* `[M7.5]` Implementar detector conservador multi-tick con ventana de gracia medida desde **`event_detected_at`**, prohibición de `ConfirmedOrphan` por `PPID` aislado, CPU bajo solo como contexto, degradación ante fallos PEB/WOW64 y estado `Cierre no confirmado`.
* `[M7.6]` Construir vista **"Sesiones de IA y Restos"** en `easy-ui` (Modo Humano por defecto + Modo Técnico desplegable).
* `[M7.7]` Ejecutar **matriz de pruebas independiente por herramienta** (**Claude Code**, **Codex CLI**, **Orca**, **Antigravity**) y **publicar y validar el release intermedio `v4.1.0` ANTES de iniciar M8**.
* **Criterio de aceptación:** Release `v4.1.0` validado en la matriz de 4 herramientas sin falsos positivos ni pérdida de atribución; cero cierres automáticos sin política explícita.

### Hito M8 — Apps Secundarias, Gestión Honesta de RAM y Release `v4.2.0` (Fase 3B — *Bloqueado hasta cierre de `v4.1.0`*)
* `[M8.1]` Implementar `rules/background-apps.toml` (estrictamente aditiva sobre allowlist hardcoded en `easy-core`) y los 3 niveles por app (`Identificada` / `Seleccionada` / `Protegida`) + pestaña UI *"Apps en segundo plano"*.
* `[M8.2]` Implementar `easy-monitor::metrics` reportando siempre las **3 métricas reales separadas** (memoria privada de procesos cerrados antes del cierre, delta `Available RAM`, delta `System Commit Charge`) — prohibido afirmar `"X GB liberados"` solo con Working Set o Private Bytes.
* `[M8.3]` Implementar Nivel 1 (*Smart Trim* manual y selectivo) y Nivel 2 opcional/experimental con UAC bajo demanda (`easy-windows::elevation`).
* `[M8.4]` Construir el asistente visual **"Limpieza Post-Sesión"** (Nivel 3) con vista previa `dry-run` y reporte de las 3 métricas separadas.
* `[M8.5]` Validación de usabilidad en Modo Humano y publicación de **`v4.2.0`**.
* **Criterio de aceptación:** El usuario pasa de una sesión pesada con IAs a un sistema fluido en un único flujo guiado reversible, sin tocar el Registro/servicios del SO y con métricas honestas verificables.

### Hito M9+ — Extensiones Opcionales Post-MVP (`v4.3+`)
* `[M9.1]` Servidor MCP en `easy-cli` (`easy-localhost mcp serve`) solo lectura por defecto y confirmaciones estrictas para acciones destructivas.
* `[M9.2]` Perfiles configurables (*Development*, *AI Coding*, *Clean Workspace*).
* `[M9.3]` Diagnóstico avanzado opcional (GPU, disco/red por proceso, handles abiertos, tareas de inicio).

---

### Tabla Resumen de Criterios Globales de Aceptación

| Dimensión | Criterio de verificación |
|---|---|
| **Equivalencia** | 100% del inventario `PAR-*` en [`docs/parity-checklist-v3.0.4.md`](parity-checklist-v3.0.4.md) cubierto por tests conductuales E2E contra `v3.0.4` (`4fdde5a` / `2fbc036`). |
| **Rendimiento** | Mejora empírica verificada frente a [`docs/benchmarks-baseline-v3.0.4.md`](benchmarks-baseline-v3.0.4.md) en USS/Private/RSS, CPU en reposo, arranque GUI y latencia p50/p95 con 50 puertos + churn. |
| **Fluidez UI** | Cero congelamientos del hilo gráfico; cero `AttachConsole`/`FreeConsole` en GUI; renderizado nítido `PerMonitorV2`. |
| **Precisión IA** | Matriz validada independientemente para Claude Code, Codex CLI, Orca y Antigravity en `v4.1.0`; prohibido emparejar binarios genéricos solos; gracia desde `event_detected_at`. |
| **Seguridad y Privacidad** | `asInvoker` por defecto; algoritmo de cierre en 6 pasos; allowlist SO/Sesión 0 inmutable en `easy-core`; hooks solo metadatos mínimos; sanitización de secretos y retención en logs. |
| **Honestidad RAM** | Reporte obligatorio de 3 métricas separadas en UI y CLI (`v4.2.0`); cero purgas periódicas automáticas. |
| **Legal y Calidad** | Licencia MIT limpia, `cargo deny check` en verde, `NOTICE` completo, CI estricta y binarios con `SHA256SUMS.txt` + SBOM. |

---

## 11. Anexo — Desglose en Suite Documental Modular (`docs/`)

Para facilitar la ejecución enfocada por agentes y colaboradores minimizando contexto por tarea, este roadmap se desglosa 1-a-1 en los siguientes documentos modulares dentro de `docs/`:

| Documento en `docs/` | Contenido que consolida | Enlace directo |
|---|---|---|
| `docs/MASTER-ROADMAP.md` | Visión, 10 Reglas, auditoría `v3.0.4`, panorama completo Fases 1–3B, hitos M1–M9+ y Errata v1.0 integrada | [MASTER-ROADMAP.md](MASTER-ROADMAP.md) |
| `docs/ARCHITECTURE.md` | Workspace Cargo, aislamiento `#![forbid(unsafe_code)]`, traits Hexagonal/SOLID, concurrencia `watch`/`MPSC`, Spike GUI M2, FFI & CI | [ARCHITECTURE.md](ARCHITECTURE.md) |
| `docs/PROCESS-LIFECYCLE.md` | `ProcessIdentity`, PEB best-effort/WOW64, cierre seguro 6 pasos, Job Objects `wrap`, matriz hooks real, `ai-signatures.toml` multi-señal, huérfanos desde `event_detected_at` | [PROCESS-LIFECYCLE.md](PROCESS-LIFECYCLE.md) |
| `docs/MEMORY-MANAGEMENT.md` | Dependencia estricta tras `v4.1.0`, prohibición de reclamos falsos, 3 métricas RAM separadas, honestidad `EmptyWorkingSet`, Niveles 1/2/3 y Limpieza Post-Sesión | [MEMORY-MANAGEMENT.md](MEMORY-MANAGEMENT.md) |
| `docs/UI-UX-SPEC.md` | Sistema visual grafito/lima `v3.0.4`, Modo Humano / Técnico, resultados de salud 3 ejes + `HEAD->GET` ampliado, 5 vistas UI y contrato `easy-cli` | [UI-UX-SPEC.md](UI-UX-SPEC.md) |
| `docs/SECURITY.md` | `asInvoker` & UAC puntual, allowlist inmutable Rust, privacidad de hooks/prompts, sanitización de `CommandLine` y retención, firma/SBOM y Matriz Legal MIT/GPLv3 | [SECURITY.md](SECURITY.md) |
| `docs/IMPLEMENTATION-PLAN.md` | Plan ejecutable `[M1.1]`–`[M9.3]`, gate intermedio `v4.1.0` previo a M8 `v4.2.0`, matriz independiente por herramienta y criterios de aceptación | [IMPLEMENTATION-PLAN.md](IMPLEMENTATION-PLAN.md) |
| `docs/parity-checklist-v3.0.4.md` | Inventario funcional y visual exhaustivo (`PAR-*`) extraído de `src/*.py` y `tests/*.py` para verificación conductual E2E | [parity-checklist-v3.0.4.md](parity-checklist-v3.0.4.md) |
| `docs/benchmarks-baseline-v3.0.4.md` | Mediciones empíricas reales de Python `v3.0.4` (arranque frío, reposo, 8 servidores, 50 servidores + timeouts + churn) | [benchmarks-baseline-v3.0.4.md](benchmarks-baseline-v3.0.4.md) |
