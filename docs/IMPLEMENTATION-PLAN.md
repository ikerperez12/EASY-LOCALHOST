# EASY-LOCALHOST v4.x — Plan de Implementación por Hitos (M1–M9+)

> **Documento modular:** Secciones 4, 5 y 10 del [MASTER-ROADMAP.md](MASTER-ROADMAP.md) (con **Errata Vinculante v1.0 #1–#15** integradas).  
> **Línea base anclada (`v3.0.4`):** Tag `v3.0.4` (`4fdde5a83b5f8f3a5e7e541994db7ba28d57631e`) · Rama `main` (`2fbc036ddcde44374681cfad745f3dae5bb676f6`).

---

## 1. Visión de Dependencias entre Hitos y Releases

```text
[M1: Línea Base v3.0.4 + Roadmap + Errata v1.0]
   │  (feat/m1-baseline-docs -> develop/rust-migration)
   ▼
[M2: Workspace Cargo + easy-windows + Spike GUI Slint vs egui]
   │  (feat/m2-gui-spike)
   ▼
[M3: Paridad Funcional + GUI Flotante] ──> [M4: Tests E2E PAR-* + Benchmarks -> v4.0.0-alpha]
                                                │
                                                ▼
[M5: Blindaje (IPv6/Docker/WSL2, ProjectResolver, Health 3 ejes, Cierre 6 pasos)]
   │
   ▼
[M6: 8 Escenarios de Estrés + Soak 4h -> v4.0.0 Estable]
   │
   ▼
[M7: Sesiones IA, Job Objects, Hooks Reales, Fingerprinting, Huérfanos + Matriz 4 Herramientas]
   │
   ├──> GATE OBLIGATORIO: Publicar y validar release intermedio [v4.1.0] ANTES de iniciar M8
   ▼
[M8: Apps Secundarias + 3 Métricas RAM + Limpieza Post-Sesión -> v4.2.0]
   │
   ▼
[M9+: Extensiones Post-MVP (MCP Server en easy-cli, Perfiles, Diagnóstico Avanzado) -> v4.3+]
```

---

## 2. Desglose Detallado de Hitos y Criterios de Aceptación

### Hito M1 — Auditoría Base y Preparación (Fase 1)
* **`[M1.1]`** Crear rama `develop/rust-migration` desde la referencia fijada por hash Git exacto:
  * Tag `v3.0.4`: `4fdde5a83b5f8f3a5e7e541994db7ba28d57631e`
  * `main`: `2fbc036ddcde44374681cfad745f3dae5bb676f6` (`src/` y `tests/` idénticos a `v3.0.4`).
* **`[M1.2]`** Consolidar [`docs/MASTER-ROADMAP.md`](MASTER-ROADMAP.md) y la suite modular (`ARCHITECTURE.md`, `PROCESS-LIFECYCLE.md`, `MEMORY-MANAGEMENT.md`, `UI-UX-SPEC.md`, `SECURITY.md`, `IMPLEMENTATION-PLAN.md`) con las 15 reglas de **Errata Vinculante v1.0** integradas.
* **`[M1.3]`** Ejecutar y documentar benchmarks empíricos de Python `v3.0.4` en [`docs/benchmarks-baseline-v3.0.4.md`](benchmarks-baseline-v3.0.4.md):
  * Arranque frío GUI hasta primer escaneo renderizado: `p50 = 3374.83 ms` (`42.54–43.05 MB` USS / `46.95–47.22 MB` Private / `79.06–79.64 MB` RSS).
  * Carga 1 (Reposo): aislado `0.001 ms` (`17.05 MB` USS); live host `63–66` puertos `p50 = 619.78 ms` (`21.63 MB` USS).
  * Carga 2 (`8` servidores): aislado `p50 = 33.20 ms` / `p95 = 44.09 ms` (`20.40 MB` USS); live host `p50 = 628.25 ms`.
  * Carga 3 (`50` servidores): aislado steady `p50 = 102.32 ms` / `p95 = 117.12 ms`; con 10 timeouts `0.45s` `p50 = 643.26 ms`; con `8,709` ciclos de churn en host vivo `p50 = 1131.15 ms` / `p95 = 2264.34 ms` (`826.0 ms` CPU/escaneo).
* **`[M1.4]`** Publicar inventario funcional y visual verificable (`PAR-*`) en [`docs/parity-checklist-v3.0.4.md`](parity-checklist-v3.0.4.md).
* **Criterio de aceptación M1:** Hashes fijados, benchmarks reales reproducibles sin cifras fabricadas y checklist `PAR-*` completo.

---

### Hito M2 — Workspace Rust, `easy-windows` Base y Spike GUI (Fase 1)
* **`[M2.1]`** Inicializar Workspace Cargo (`Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `deny.toml`, `NOTICE`, CI GitHub Actions en `windows-latest`: `fmt`, `clippy -D warnings`, `test`, `cargo-deny`, `build --release --locked`).
* **`[M2.2]`** Implementar `easy-core` (`#![forbid(unsafe_code)]`): `ProcessIdentity { pid, creation_time }`, `allowlist.rs` inmutable para SO y Sesión 0, modelos base, traits de infraestructura, `audit.rs` con sanitización de secretos en `CommandLine` y política de retención, `thiserror`.
* **`[M2.3]`** Implementar `easy-windows` base (wrappers RAII con `CloseHandle` en `Drop`, `GetExtendedTcpTable`, `CreateToolhelp32Snapshot`, `QueryFullProcessImageNameW`, `GetProcessTimes`, y lectura *best-effort* de `CommandLine`/`CWD` vía `NtQueryInformationProcess` con manejo seguro de `Access Denied`, WOW64 32/64-bit y mutación concurrente del PEB).
* **`[M2.4]`** Ejecutar Spike de 48 h `Slint` vs. `egui` (evaluando licencia Royalty-Free exacta de `Cargo.lock`, consumo USS/Private/CPU en reposo y escalado DPI `PerMonitorV2` en multimonitor) y registrar la decisión en `docs/ADR-001-gui-framework.md`.
* **Criterio de aceptación M2:** CI en verde, `easy-core` 100% libre de `unsafe` y ADR de GUI cerrado por evidencia medida.

---

### Hito M3 — Paridad Funcional y GUI Flotante (Fase 1)
* **`[M3.1]`** Implementar `easy-localhost` (scanner TCP, project mapper inicial replicando prioridades e `IGNORED_PATH_SEGMENTS`, health checker base en `tokio`).
* **`[M3.2]`** Implementar `SamplingCoordinator` en segundo plano publicando `Arc<SystemSnapshot>` via `tokio::sync::watch` y recibiendo `UiCommand` via MPSC.
* **`[M3.3]`** Construir `easy-ui` y `easy-app` replicando panel grafito/lima (`#000000`..`#C7F36B`), *always-on-top*, grupos colapsados por defecto, límite de 3 chips, modos `Auto 7s`/`10s`/`5s`/`Manual`, *System Tray* y acciones `Open`/`Copy`/`Source`/`Close` (sin `AttachConsole`/`FreeConsole` en GUI).
* **Criterio de aceptación M3:** Toda la funcionalidad observada en `v3.0.4` ejecutándose de forma nativa en Rust.

---

### Hito M4 — Validación de Equivalencia Conductual E2E y Release `v4.0.0-alpha` (Fase 1)
* **`[M4.1]`** **Paridad conductual obligatoria (no solo `insta`):** Implementar y pasar una suite de **tests E2E conductuales** que verifique cada ítem `PAR-*` de [`docs/parity-checklist-v3.0.4.md`](parity-checklist-v3.0.4.md) comparando el comportamiento real contra `v3.0.4` (`4fdde5a` / `2fbc036`), complementada con snapshots `insta` para serialización.
* **`[M4.2]`** Ejecutar benchmarks `criterion` + medición externa de USS, Private Bytes, RSS, CPU y arranque en frío bajo las cargas de M1, comparando frente a [`docs/benchmarks-baseline-v3.0.4.md`](benchmarks-baseline-v3.0.4.md).
* **`[M4.3]`** Configurar `winresource` (icono `EL`, versión, manifest `asInvoker` + `PerMonitorV2`) y pipeline de release (`SHA256SUMS.txt` + SBOM).
* **Criterio de aceptación M4:** 100% del inventario `PAR-*` en verde en E2E, EXE portable único sin Python y mejoras empíricas documentadas.

---

### Hito M5 — Blindaje Técnico y Reparación de Fallos (Fase 2)
* **`[M5.1]`** Soporte dual-stack IPv4/IPv6 (`127.0.0.1`, `0.0.0.0`, `::1`, `::`), etiquetado `wslrelay.exe` (*WSL2*) y cliente opcional Docker (`\\.\pipe\docker_engine`, timeout `< 200 ms`).
* **`[M5.2]`** `ProjectResolver` por evidencias con soporte explícito para monorepos y caché TTL vinculada a `ProcessIdentity`.
* **`[M5.3]`** `health_checker` con **3 resultados independientes** (`TCP Availability`, `HTTP Response`, `App Status`) y fallback **`HEAD -> GET` ampliado** a `405`, `501`, `400`/`403` en servidores mínimos y cierre HTTP abrupto tras handshake TCP.
* **`[M5.4]`** Implementar el **algoritmo obligatorio de cierre de árbol sin Job en 6 pasos** (snapshot `ProcessIdentity`, revalidación pre-acción, `WM_CLOSE` solo top-level HWND / `CTRL_BREAK_EVENT` solo `CREATE_NEW_PROCESS_GROUP` sin `AttachConsole` en GUI, espera `1.5–3.0 s`, `TerminateProcess` individual + segunda pasada anti-respawn, verificación de salida/error Win32 y auditoría sanitizada).
* **Criterio de aceptación M5:** Detección precisa dual-stack/Docker/WSL2, cero falsos negativos en BD/Redis/servidores mínimos, cero cierres ajenos por PID reuse o fuga parcial de árboles.

---

### Hito M6 — Pruebas de Estrés y Release Estable `v4.0.0` (Fase 2)
* **`[M6.1]`** Ejecutar los 8 escenarios de estrés y resiliencia:
  1. 50 servidores localhost simultáneos.
  2. Múltiples instancias concurrentes de `node.exe` y `python.exe` en proyectos distintos.
  3. Procesos efímeros que mueren durante el escaneo (churn rápido).
  4. Procesos protegidos (`ERROR_ACCESS_DENIED`).
  5. Simulación de reutilización rápida de PID.
  6. Suspensión/reanudación (*Sleep/Wake*) de Windows.
  7. Cambios de interfaz de red / reconexión VPN.
  8. Sesión prolongada continua.
* **`[M6.2]`** Soak test de 4+ horas confirmando ausencia de fugas de memoria privada y handles Win32 en `easy-app.exe`.
* **`[M6.3]`** Publicar **`v4.0.0` estable** (evaluando integración con SignPath.io / Azure Trusted Signing).
* **Criterio de aceptación M6:** 8/8 escenarios de estrés superados sin bloqueos UI ni fugas de handles/RAM.

---

### Hito M7 — Motor de Sesiones IA, Hooks Reales, Job Objects y Release Intermedio `v4.1.0` (Fase 3A)
* **`[M7.1]`** `easy-windows::jobs`: protocolo anti-carrera verificando el valor de retorno de **cada** llamada Win32 (`CreateJobObjectW`, `SetInformationJobObject` sin breakaway, `CreateProcessW(CREATE_SUSPENDED)`, `AssignProcessToJobObject`, `ResumeThread`) y respaldo pasivo continuo ante escapes COM/Shell.
* **`[M7.2]`** `easy-cli`: comandos `wrap`, `hook start/stop` (metadatos mínimos únicamente), `sessions`, `reap` y `doctor`.
* **`[M7.3]`** **Instalador Seguro de Hooks** siguiendo la matriz real (Claude Code y Codex CLI verificados por separado; Orca y Antigravity vía `wrap`/pasivo; Custom usuario), con diff previo, backup con timestamp, protección de repositorios, restauración en 1 clic y autoverificación.
* **`[M7.4]`** `rules/ai-signatures.toml` y `easy-sessions::fingerprint`: prohibido emparejar por nombre genérico solo; exigir señales combinadas + confianza + explicación humana legible (degradando confianza si falla PEB).
* **`[M7.5]`** `easy-sessions::reaper`: ventana de gracia medida desde **`event_detected_at`** (flujo `Evento -> Evidencia -> Gracia -> 2-3 snapshots -> Correlación -> Estado final`), prohibido `ConfirmedOrphan` solo por falta de `PPID`, CPU bajo solo informativo, y estado `Cierre no confirmado`.
* **`[M7.6]`** Vista **"Sesiones de IA y Restos"** en `easy-ui` (Modo Humano por defecto + Modo Técnico desplegable).
* **`[M7.7]`** **Matriz de pruebas independiente por herramienta y release `v4.1.0`:**
  * Validar de forma independiente en E2E: (1) **Claude Code**, (2) **Codex CLI**, (3) **Orca**, (4) **Antigravity** (más `custom`).
  * **Publicar y validar `v4.1.0` ANTES de iniciar M8.**
* **Criterio de aceptación M7:** `v4.1.0` publicado con 4/4 herramientas validadas en su matriz independiente, cero falsos positivos sobre procesos activos/protegidos y atribución explicable en Modo Humano.

---

### Hito M8 — Apps Secundarias, Gestión Honesta de RAM y Release `v4.2.0` (Fase 3B — *Bloqueado hasta cierre de `v4.1.0`*)
* **`[M8.1]`** `rules/background-apps.toml` (estrictamente aditiva sobre allowlist inmutable de `easy-core`), niveles `Identificada` / `Seleccionada` / `Protegida` y pestaña UI *"Apps en segundo plano"*.
* **`[M8.2]`** `easy-monitor::metrics`: implementación de las **3 métricas separadas obligatorias** en GUI y CLI (1. privada atribuida pre-cierre, 2. delta `Available RAM`, 3. delta `System Commit Charge`); prohibido afirmar `"X GB liberados"` con un contador único.
* **`[M8.3]`** Nivel 1 (*Smart Trim* manual y selectivo sobre apps inactivas elegidas) y Nivel 2 experimental opcional bajo UAC puntual (`easy-windows::elevation`). Cero bucles automáticos de purga.
* **`[M8.4]`** Asistente **"Limpieza Post-Sesión"** (Nivel 3) con vista previa `dry-run`, ejecución de cierre en 6 pasos y reporte final con las 3 métricas reales.
* **`[M8.5]`** Validación de usabilidad en Modo Humano y release **`v4.2.0`**.
* **Criterio de aceptación M8:** Flujo completo post-sesión reproducible, comprensible sin jerga Windows, reversible y con métricas de RAM 100% honestas.

---

### Hito M9+ — Extensiones Opcionales Post-MVP (`v4.3+`)
* **`[M9.1]`** Servidor MCP en `easy-cli` (`easy-localhost mcp serve`) en modo solo lectura por defecto y confirmación estricta para acciones destructivas.
* **`[M9.2]`** Perfiles configurables (*Development*, *AI Coding*, *Clean Workspace*).
* **`[M9.3]`** Diagnóstico avanzado opcional (GPU, disco/red por proceso, handles abiertos, tareas de inicio).

---

## 3. Puertas Globales de Calidad y Aceptación

| Dimensión | Criterio obligatorio de salida |
|---|---|
| **CI Workspace** | `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test --workspace`, `cargo deny check`, `cargo build --release --locked` en verde. |
| **Paridad M4 (`v4.0.0-alpha`)** | 100% de ítems `PAR-*` cubiertos por tests conductuales E2E contra `v3.0.4` (`4fdde5a` / `2fbc036`). |
| **Rendimiento M4/M6** | Mejora medida (USS, Private Bytes, RSS, CPU, arranque GUI, escaneo 50 puertos + churn) respecto a [`docs/benchmarks-baseline-v3.0.4.md`](benchmarks-baseline-v3.0.4.md). |
| **Secuencia M7 -> M8** | Release `v4.1.0` + matriz independiente (Claude Code, Codex CLI, Orca, Antigravity) validados antes de comenzar `v4.2.0`. |
| **Seguridad y Privacidad** | Allowlist hardcoded en `easy-core`, cierre 6 pasos, sin `AttachConsole` en GUI, sin lectura de prompts/chats, `CommandLine` sanitizada y retención configurable. |
| **Legal y Release** | `LICENSE` MIT + `NOTICE` + `deny.toml` en verde + `SHA256SUMS.txt` + SBOM en cada release. |
