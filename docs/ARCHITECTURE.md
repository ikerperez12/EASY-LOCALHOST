# EASY-LOCALHOST v4.x — Arquitectura del Sistema y Workspace Cargo

> **Documento modular:** Sección 3 del [MASTER-ROADMAP.md](MASTER-ROADMAP.md) (con **Errata Vinculante v1.0** integrada).  
> **Línea base anclada:** `v3.0.4` (`4fdde5a83b5f8f3a5e7e541994db7ba28d57631e`) / `main` (`2fbc036ddcde44374681cfad745f3dae5bb676f6`).

---

## 1. Estructura del Workspace Cargo

```text
EASY-LOCALHOST/
├── Cargo.toml                     # Workspace raíz + [profile.release] optimizado
├── Cargo.lock                     # Versionado obligatorio (--locked en CI)
├── rust-toolchain.toml            # Canal stable fijado
├── LICENSE                        # MIT
├── NOTICE                         # Atribuciones auditadas de terceros y GUI
├── deny.toml                      # Políticas cargo-deny (CVEs y licencias permitidas)
├── rules/
│   ├── ai-signatures.toml         # Firmas multi-señal editables (Claude, Codex, Orca, Antigravity, MCP, runtimes)
│   └── background-apps.toml       # Catálogo aditivo user-space (allowlist SO inmutable en easy-core)
├── crates/
│   ├── easy-windows/              # ÚNICO crate con unsafe: Win32/NT, TCP, Job Objects, Memory APIs, UAC helper
│   │   └── src/
│   │       ├── handle.rs          # Wrappers RAII (Drop automático para HANDLE / JobHandle)
│   │       ├── processes.rs       # Snapshot, CreationTime, PEB best-effort (WOW64/AccessDenied), cierre 6 pasos
│   │       ├── networking.rs      # GetExtendedTcpTable (IPv4/IPv6), detección wslrelay.exe
│   │       ├── jobs.rs            # Job Objects + CREATE_SUSPENDED + validación Win32 estricta + ResumeThread
│   │       ├── memory.rs          # GlobalMemoryStatusEx, WorkingSet, Purge bajo UAC puntual
│   │       └── elevation.rs       # Elevación UAC puntual bajo demanda
│   ├── easy-core/                 # #![forbid(unsafe_code)]: dominio puro, allowlist inmutable, traits, auditoría
│   │   └── src/
│   │       ├── identity.rs        # ProcessIdentity(pid, creation_time), SessionId
│   │       ├── allowlist.rs       # Allowlist hardcoded inmutable (procesos críticos Windows + Sesión 0)
│   │       ├── models.rs          # Snapshots, nodos, puertos, salud 3 ejes, estados de sesión/huérfanos
│   │       ├── ports.rs           # Traits de infraestructura para inyección y testing con mocks
│   │       ├── rules.rs           # Parsers validados de ai-signatures.toml y background-apps.toml (aditivo)
│   │       ├── audit.rs           # Registro estructurado con sanitización de secretos en CommandLine y retención
│   │       └── errors.rs          # Errores tipados con thiserror
│   ├── easy-localhost/            # #![forbid(unsafe_code)]: lógica de puertos, proyectos y salud
│   │   └── src/
│   │       ├── scanner.rs         # Correlación sockets + procesos + Docker named pipe + WSL2
│   │       ├── projects.rs        # ProjectResolver por evidencias + caché TTL por ProcessIdentity
│   │       └── health.rs          # Probing asíncrono tokio (TCP/HTTP/App separados, HEAD->GET ampliado)
│   ├── easy-sessions/             # #![forbid(unsafe_code)]: sesiones IA, hooks, wrap y huérfanos
│   │   └── src/
│   │       ├── registry.rs        # Persistencia local mínima (sin prompts/chats) + sanitización
│   │       ├── hooks.rs           # Procesamiento hook start/stop + matriz real + instalador con backups
│   │       ├── managed.rs         # Coordinación wrap sobre Job Objects + escáner pasivo respaldo
│   │       ├── fingerprint.rs     # Atribución multi-señal + score confianza + explicación humana
│   │       └── reaper.rs          # Detector conservador (event_detected_at, 2-3 ciclos, sin PPID-único)
│   ├── easy-monitor/              # #![forbid(unsafe_code)]: métricas reales de RAM y limpieza
│   │   └── src/
│   │       ├── metrics.rs         # 3 métricas separadas (Privada cerrada, Delta Available, Delta Commit)
│   │       ├── background.rs      # Clasificación de apps secundarias (Identificada/Seleccionada/Protegida)
│   │       └── recovery.rs        # Smart Trim manual selectivo, Nivel 2 UAC y Limpieza Post-Sesión
│   ├── easy-ui/                   # Interfaz nativa grafito/lima (Modo Humano + Técnico) + System Tray
│   ├── easy-app/                  # Binario GUI portable (winresource: icono EL, versión, manifest PerMonitorV2)
│   └── easy-cli/                  # Binario CLI nativo (`wrap`, `hook`, `status`, `reap`, `reset`, `doctor`)
├── docs/                          # Documentación técnica, checklist PAR-* y benchmarks
├── benches/                       # Benchmarks reproducibles con criterion
├── tests/                         # Tests de integración Windows y equivalencia conductual E2E vs v3.0.4
└── scripts/                       # Scripts de release, hashes SHA-256 y generación de SBOM
```

---

## 2. Mapa de Migración de Módulos (`v3.0.4` -> `v4.x`)

| Módulo Python (`v3.0.4`) | Destino Rust (`v4.x`) | Responsabilidad Evolucionada |
|---|---|---|
| `src/models.py` | `easy-core/src/models/` | `ProcessIdentity`, `PortNumber`, `SessionId`, resultados de salud de 3 ejes |
| `src/scanner.py` | `easy-localhost/src/scanner/` + `easy-windows` | `GetExtendedTcpTable` nativo IPv4/IPv6 + Docker (`\\.\pipe\docker_engine`) + `wslrelay.exe` |
| `src/health_checker.py` | `easy-localhost/src/health/` | `tokio` + semáforo acotado + separación TCP/HTTP/App + fallback `HEAD -> GET` ampliado |
| `src/project_mapper.py` | `easy-localhost/src/projects/` | `ProjectResolver` por evidencias + soporte monorepos + caché TTL por `ProcessIdentity` |
| `src/actions.py` | `easy-windows/src/processes/` + `easy-core` | Revalidación `ProcessIdentity` + algoritmo obligatorio de cierre en 6 pasos + auditoría |
| `src/controller.py` | `SamplingCoordinator` (`easy-core` / `easy-app`) | Único coordinador adaptativo publicando `Arc<SystemSnapshot>` via `tokio::sync::watch` |
| `src/presentation_state.py` | `easy-ui/src/state/` | Estado desacoplado para Modo Humano (defecto) y Modo Técnico desplegable |
| `src/app.py` | `easy-ui/` + `easy-app/` | Interfaz nativa grafito/lima sin WebView + bandeja del sistema (`PerMonitorV2`) |

---

## 3. Arquitectura Hexagonal, Aislamiento de `unsafe` y FFI

### 3.1 Inversión de Dependencias (SOLID / Hexagonal)
* **`easy-core`** define los *traits* de frontera (`ProcessProvider`, `NetworkProvider`, `JobController`, `MemoryProvider`, `DockerClient`) y el módulo inmutable `allowlist.rs` con procesos protegidos del sistema operativo y Sesión 0.
* **`easy-windows`** es el **único crate autorizado a contener bloques `unsafe`** (`#![deny(unused_must_use)]`, cada `unsafe` justificado con `// SAFETY:`). Todos los demás crates de biblioteca y aplicación (`easy-core`, `easy-localhost`, `easy-sessions`, `easy-monitor`) aplican `#![forbid(unsafe_code)]`.
* **Testing determinista:** La lógica de dominio, huérfanos, mapeo de proyectos y políticas se prueba inyectando *fakes* en memoria sin tocar Win32 ni matar procesos reales.

### 3.2 Reglas Estrictas de Kernel y Win32 (`easy-windows`)
1. **RAII sobre `HANDLE`:** Ningún `HANDLE` crudo sale de `easy-windows`. Todo descriptor (`ProcessHandle`, `JobHandle`, `SnapshotHandle`) implementa `Drop` llamando a `CloseHandle`.
2. **Identidad fuerte:** Ninguna operación destructiva o caché usa `pid` solo; todo nodo lleva `ProcessIdentity { pid: u32, creation_time: u64 }` leído mediante `GetProcessTimes`.
3. **PEB `CommandLine` y `CWD` (`NtQueryInformationProcess`) — estrictamente *best-effort*:**
   * Se trata como evidencia opcional no bloqueante.
   * Maneja `ERROR_ACCESS_DENIED` / `STATUS_ACCESS_DENIED`, procesos **WOW64 (32-bit vs 64-bit)** (PEB32/PEB64) y **mutación concurrente del PEB** durante la lectura mediante validación defensiva de punteros y longitudes.
   * Cualquier fallo degrada explícitamente la puntuación de confianza del nodo (y evita clasificarlo como huérfano eliminable).
4. **Cierre de árboles sin Job Object (6 pasos obligatorios):** `TerminateProcess` **no es recursivo**. Ver detalle exacto en [PROCESS-LIFECYCLE.md](PROCESS-LIFECYCLE.md).
5. **Aislamiento de consola en GUI:** Prohibido llamar a `AttachConsole` / `FreeConsole` desde el proceso principal de la GUI (`easy-app`).

---

## 4. Modelo de Concurrencia y Flujo de Datos

```text
  [Win32 / Docker Pipe / Hooks / Rules TOML]
                    │
         (tokio runtime + semáforos)
                    ▼
          [SamplingCoordinator] ──(CancellationToken en tareas vencidas)
                    │
        tokio::sync::watch::Sender<Arc<SystemSnapshot>>
                    │
                    ▼
            [easy-ui Thread]  (solo lectura de Arc<SystemSnapshot>; cero I/O Win32/red/disco)
                    │
       tokio::sync::mpsc::Sender<UiCommand>
                    │
                    ▼
       [ActionExecutor / AuditLogger] ──> sanitización CommandLine + log rotativo local
```

* **Refresco sin bloqueos:** Un único `SamplingCoordinator` en segundo plano sondea a intervalo adaptativo (respeta modos `Auto 7s` / `10s` / `5s` / `Manual` de `v3.0.4` en modo clásico y reduce frecuencia cuando la ventana está minimizada en bandeja).
* **Sondas de salud asíncronas (`easy-localhost::health`):** Separan explícitamente **Disponibilidad TCP**, **Respuesta HTTP** (con fallback `HEAD -> GET` ampliado a `405`, `501`, `400`/`403` en servidores locales mínimos o cierre abrupto tras handshake TCP) y **Estado de App**, acotadas por semáforo de concurrencia y `CancellationToken`.
* **Errores y observabilidad:** `thiserror` en crates de librería; `anyhow` exclusivamente en `easy-app` y `easy-cli`. Cero `.unwrap()` / `.expect()` en rutas de producción. Logs locales rotativos con `tracing` + `tracing-appender` tras sanitización de posibles secretos.

---

## 5. Decisión de Framework GUI (Spike M2 — `Slint` vs. `egui`)

La capa `easy-ui` está desacoplada detrás de `Arc<SystemSnapshot>` y `UiCommand`. En el Hito **M2** (`feat/m2-gui-spike`) se ejecuta un spike de 48 horas evaluando:

| Criterio | `Slint` (Candidata A) | `egui` / `eframe` (Candidata B) |
|---|---|---|
| **Estética grafito/lima y Modo Humano** | Declarativo `.slint`, acabado limpio para tarjetas colapsables | Modo inmediato, excelente para árboles/tablas técnicas, mayor trabajo visual |
| **Consumo en reposo (RAM/CPU)** | Renderizado bajo demanda cuando cambia el snapshot | Bajo solo si se desactiva repaint continuo a 60 FPS |
| **DPI Multimonitor (`PerMonitorV2`)** | Verificar transición 4K <-> 2K sin desenfoque | Verificar nitidez tipográfica y escalado dinámico |
| **Compatibilidad de licencia con MIT** | Dual GPLv3 / Royalty-Free: exige revisión exacta de versión en `Cargo.lock` y atribución (`AboutSlint`/badge) en `NOTICE` | MIT / Apache-2.0 puro sin requisito de badge en UI |

**Regla de cierre:** Si `Slint` supera pruebas de DPI/reposo y su licencia Royalty-Free para la versión fijada en `Cargo.lock` no genera fricción con MIT, se selecciona `Slint`; en caso contrario se selecciona `egui`. La decisión queda formalizada en `docs/ADR-001-gui-framework.md`. **Electron y Tauri quedan permanentemente descartados** (`msedgewebview2.exe`).

---

## 6. Puertas Obligatorias de CI y Empaquetado

Todo PR y tag en GitHub Actions (`windows-latest`) ejecuta obligatoriamente:
```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
cargo build --release --locked
```

Para releases (`v4.0.0-alpha`, `v4.0.0`, `v4.1.0`, `v4.2.0`):
* Perfil `[profile.release]`: `lto = "fat"`, `codegen-units = 1`, `strip = true`.
* Recursos Win32 via `winresource`: icono monograma `EL`, metadatos de versión, manifest `asInvoker` + `PerMonitorV2`.
* Artefactos adjuntos: `SHA256SUMS.txt` + SBOM (`cargo-cyclonedx` o `cargo-sbom`).
* Validación en **M3–M4** mediante tests conductuales E2E cubriendo todo [`docs/parity-checklist-v3.0.4.md`](parity-checklist-v3.0.4.md) (no únicamente snapshots `insta`) y comparativa contra [`docs/benchmarks-baseline-v3.0.4.md`](benchmarks-baseline-v3.0.4.md).
