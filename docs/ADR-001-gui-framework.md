# ADR-001: Windows Desktop GUI Framework Selection (`Slint` vs `egui` / `eframe`)

- **Status:** Accepted (Binding for Milestone M2+)
- **Date:** 2026-12-05
- **Milestone:** M2.4 — 48h Technical GUI Spike
- **Decision Rule Source:** Master Roadmap Section 3.3
- **Target Platform:** Windows 10/11 (`x86_64-pc-windows-msvc`)
- **Project License:** MIT (`LICENSE`)

---

## 1. Context & Problem Statement

Easy Localhost is a compact, always-on-top Windows desktop controller for local development servers (`MIT` License). In migrating from Python (`customtkinter` + `psutil` + `PyInstaller`) to native Rust, the GUI stack must satisfy five architectural requirements:

1. **Compact Graphite/Lime Visual Fidelity:** Preserves the exact visual hierarchy of Easy Localhost v3 (`#000000` canvas, `#0C0F12` shell, `#171D24` cards, `#1C232B` detail rows, `#2A333D` borders, `#C7F36B` lime accents).
2. **Dual Presentation Modes:**
   - **Modo Humano:** Collapsed-by-default project folder cards with summary counters and up to three live port chips.
   - **Modo Técnico:** Expandable dense rows / virtualized table showing PID, executable name, HTTP probe status, exact command path, and single-click actions (`Open`, `Copy`, `Source`, `Close`) without scroll freezes on 50+ ports.
3. **Crisp High-DPI Scaling:** Native `PerMonitorV2` DPI awareness across mixed-DPI monitors without blurry bitmap stretching.
4. **System Tray + Zero-Waste Idle Loop:** Event-driven repaint (`0 Hz` when idle) and seamless Windows system tray show/hide/quit lifecycle via `tray-icon` + `muda`.
5. **Unencumbered MIT Open-Source Distribution:** No copyleft obligations, commercial seat traps, or mandatory UI/webpage attribution requirements that conflict with downstream MIT redistribution.

### Mandatory Decision Rule (Master Roadmap Section 3.3)

> Choose `Slint` **only if** it passes DPI/idle checks **AND** its Royalty-Free license conditions for the exact locked version introduce **zero friction** with MIT distribution; otherwise choose `egui` (`eframe` + `tray-icon` + `muda`).

---

## 2. Spike Setup & Locked Crate Versions

Two minimal working Windows prototypes implementing the identical always-on-top graphite/lime card layout, expandable detail rows, and `PerMonitorV2` + `Common-Controls v6` PE manifest were built and measured in isolation (`C:\TFG\tmp\easy-gui-spike`, outside the Git working tree) on **2026-12-05**.

### Test Environment

- **Toolchain:** `rustc 1.100.1 (20ddd0171 2026-11-25)` / `cargo 1.100.1 (3acc79c0c 2026-11-05)`
- **Target Triple:** `x86_64-pc-windows-msvc`
- **OS Session:** Windows interactive desktop session (`SessionId = 1`)
- **Host GPUs:** AMD Radeon(TM) Graphics + NVIDIA GeForce RTX 4060 Laptop GPU

### Exact Locked Versions (`Cargo.lock`, verified 2026-12-05)

| Prototype | Primary Crates & Locked Versions | Renderer / Windowing Stack |
| :--- | :--- | :--- |
| **A: `proto_slint`** | `slint 1.19.1`, `slint-build 1.19.1`, `embed-manifest 1.5.1` | `i-slint-backend-winit 1.19.1` (`winit 0.30.13`), `i-slint-renderer-femtovg 1.19.1` (`glutin 0.32.3`), `i-slint-renderer-software 1.19.1`, `muda 0.21.2` |
| **B1: `proto_egui_wgpu`** | `eframe 0.38.0` (`wgpu` feature), `egui 0.38.0`, `tray-icon 0.28.0`, `muda 0.22.2`, `embed-manifest 1.5.1` | `egui-winit 0.38.0` (`winit 0.30.13`), `egui-wgpu 0.38.0` (`wgpu 30.0.2` DX12 + Vulkan) |
| **B2: `proto_egui_glow`** | `eframe 0.38.0` (`--no-default-features --features glow`), `egui 0.38.0`, `tray-icon 0.28.0`, `muda 0.22.2`, `embed-manifest 1.5.1` | `egui-winit 0.38.0` (`winit 0.30.13`), `egui_glow 0.38.0` (`glow 0.17.0`, `glutin 0.32.3` WGL) |

*(Note: `egui_extras 0.38.0` was also inspected via `cargo info`: `MIT OR Apache-2.0`, MSRV `1.95`.)*

---

## 3. Empirical Measurements

All three binaries were compiled cleanly from scratch with `cargo build --release --offline`, verified for embedded `PerMonitorV2` + `Common-Controls v6` PE manifests, and launched briefly in the live Windows session before clean termination via PID.

### 3.1 Build, Footprint & Dependency Metrics

| Metric | Prototype A (`Slint 1.19.1`) | Prototype B1 (`eframe 0.38.0 + wgpu`) | Prototype B2 (`eframe 0.38.0 + glow`) | Winner |
| :--- | :---: | :---: | :---: | :---: |
| **`Cargo.lock` entries (all platforms, excl. root)** | 555 | 412 | 412 | `egui` (-25.8%) |
| **Compiled MSVC crates (`cargo tree --target x86_64-pc-windows-msvc`)** | 259 | 186 | **157** | **`egui + glow` (-39.4% vs Slint)** |
| **Clean `--release` build time** | 200.67 s | 218.94 s | **105.72 s** | **`egui + glow` (1.9x faster)** |
| **Release `.exe` size (bytes / MiB)** | 14,333,440 B (**13.67 MiB**) | 14,868,480 B (**14.18 MiB**) | **8,172,032 B (7.79 MiB)** | **`egui + glow` (-43.0% vs Slint)** |
| **Time to `MainWindowHandle != 0`** | 1,419 ms | 896 ms | **444 ms** | **`egui + glow` (3.2x faster)** |

### 3.2 Runtime DPI, Memory & Idle CPU Metrics

- **DPI Verification:** On all three binaries, the embedded PE manifest (`PerMonitorV2` + `Microsoft.Windows.Common-Controls` 6.0.0.0) was verified in the executable bytes, and runtime Win32 queries confirmed `GetProcessDpiAwareness == 2` (`PROCESS_PER_MONITOR_DPI_AWARE`) and `AreDpiAwarenessContextsEqual(GetWindowDpiAwarenessContext(hwnd), DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) == true`.
- **Steady-State Idle Sampling:** Measured over a **5.0 s** completely idle window after a **4.0 s** post-launch settle window:

| Runtime Metric (Steady-State Idle) | Prototype A (`Slint 1.19.1`) | Prototype B1 (`eframe 0.38.0 + wgpu`) | Prototype B2 (`eframe 0.38.0 + glow`) |
| :--- | :---: | :---: | :---: |
| **Working Set (`WorkingSet64`)** | 88.74 MiB | 227.20 MiB | **84.34 MiB** |
| **Private Working Set (`WorkingSetPrivate`)** | 41.54 MiB | 141.69 MiB | **37.70 MiB** |
| **Committed Private Bytes (`PrivateMemorySize64`)** | 68.75 MiB | 424.84 MiB | **65.44 MiB** |
| **OS Thread Count** | 17 | 60 | **17** |
| **Steady-State Idle CPU (5s delta)** | **0.00 ms (`0.0000%`)** | 46.88 ms (`0.0586%` sys / `0.9373%` core) | **0.00 ms (`0.0000%`)** |
| **Initial 4s Post-Launch Sample (1.5s settle)** | WS 149.25 MiB / Priv 124.75 MiB / CPU 156.25 ms | WS 295.76 MiB / Priv 468.28 MiB / CPU 609.38 ms | **WS 146.94 MiB / Priv 119.47 MiB / CPU 15.62 ms** |

### Why `eframe + wgpu` Was So Heavy vs `eframe + glow`

`eframe`'s default `wgpu 30.0.2` feature pulls in both DX12 and Vulkan (`ash`) backends. On dual-GPU Windows laptops (AMD + NVIDIA), `wgpu` initializes both vendor ICDs, allocates shader compilation heaps, and spawns 60 threads—driving steady-state Private Working Set to **141.69 MiB** (Committed Private **424.84 MiB**) and doubling `.exe` size to **14.18 MiB**.

By contrast, `eframe` with `--no-default-features --features glow` uses Windows WGL (`glutin 0.32.3` + `egui_glow 0.38.0`), yielding the **smallest binary (7.79 MiB)**, **fastest cold launch (444 ms)**, **lowest steady-state Private Working Set (37.70 MiB)**, and **0.00 ms steady-state idle CPU**.

---

## 4. License Audit (`Cargo.lock` & Crate Source Verification)

### 4.1 `Slint 1.19.1` License Audit — **FAILS MIT Zero-Friction Gate**

In `proto_slint`'s `x86_64-pc-windows-msvc` dependency tree (259 crates), all **11** Slint crates (`slint`, `slint-build`, `slint-macros`, `i-slint-core`, `i-slint-core-macros`, `i-slint-common`, `i-slint-compiler`, `i-slint-backend-selector`, `i-slint-backend-winit`, `i-slint-renderer-femtovg`, `i-slint-renderer-software`, all locked at `1.19.1`) carry:

```text
GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR LicenseRef-Slint-Software-3.0
```

Inspection of `slint-1.19.1/LICENSES/LicenseRef-Slint-Royalty-free-2.0.md` and `LicenseRef-Slint-Software-3.0.md` establishes concrete friction with Easy Localhost's **MIT** distribution:

1. **Mandatory Attribution (`LicenseRef-Slint-Royalty-free-2.0`, Section 2):** Distributors must either:
   - **(2a)** display the `AboutSlint` widget in an "About" screen/dialog accessible from a top-level menu (or in a "Splash Screen" when no About dialog exists—Easy Localhost intentionally has **neither** a top-level menu bar nor a splash screen because it is a compact always-on-top panel), **or**
   - **(2b)** display the `MadeWithSlint` attribution badge on a public download webpage.
2. **Non-Permissive Scope Limitations (`LicenseRef-Slint-Royalty-free-2.0`, Section 3):** Prohibits standalone distribution without application integration, prohibits Embedded Systems use, and prohibits exposing Slint APIs. Downstream forks/redistributors under Easy Localhost's `MIT` license cannot freely redistribute compiled binaries offline, internally, or in forked derivatives under pure MIT terms without assuming those obligations or switching to `GPL-3.0-only`.
3. **Alternative Options:** `GPL-3.0-only` imposes strong copyleft on distributed binaries (incompatible with pure permissive MIT binary distribution); `LicenseRef-Slint-Software-3.0` requires paid per-seat subscriptions from SixtyFPS GmbH.

### 4.2 `egui` / `eframe 0.38.0` License Audit — **PASSES MIT Zero-Friction Gate**

Across all **157** MSVC transitive crates in `proto_egui_glow` (and **186** in `proto_egui_wgpu`):

- **Primary UI & Tray Crates:** `eframe 0.38.0`, `egui 0.38.0`, `egui_extras 0.38.0`, `egui_glow 0.38.0`, `egui-winit 0.38.0`, `tray-icon 0.28.0` are `MIT OR Apache-2.0`; `muda 0.22.2` is `Apache-2.0 OR MIT`; `embed-manifest 1.5.1` is `MIT`.
- **Two Audited Non-`MIT/Apache-2.0` Entries in `cargo tree`:**
  1. `self_cell v1.3.0` (`Apache-2.0 OR GPL-2.0-only`): Disjunctive (`OR`) dual license; electing `Apache-2.0` is 100% permissive and MIT-compatible.
  2. `epaint_default_fonts v0.38.0` (`(MIT OR Apache-2.0) AND OFL-1.1 AND Ubuntu-font-1.0`): Bundles `Hack-Regular.ttf` (MIT), `Ubuntu-Light.ttf` (Ubuntu Font License 1.0), and `NotoEmoji` (SIL OFL 1.1). Both font licenses permit free bundling inside MIT-licensed executables with standard font notice preservation (and no UI badge or webpage requirement). Moreover, `default_fonts` can be omitted entirely in favor of Windows `system_fonts` (`Segoe UI` / `Consolas` via `egui_system_font_provider`) if strict single-notice minimalism is desired.

**Conclusion:** `egui` (`eframe` + `tray-icon` + `muda`) introduces **zero** copyleft, **zero** commercial seat requirements, and **zero** UX/webpage attribution friction with MIT distribution.

---

## 5. Visual, UX & Architecture Trade-Offs

| Dimension | `Slint 1.19.1` | `egui` / `eframe 0.38.0` (`glow`) |
| :--- | :--- | :--- |
| **Graphite/Lime Visuals (`#0C0F12`, `#171D24`, `#C7F36B`)** | Clean declarative styling in `.slint`, though compile-time geometry rules (e.g., disallowing `width` + `min-width` together) and dual Rust/`.slint` state sync add boilerplate. | Full programmatic styling via `egui::Visuals`, `Frame`, `CornerRadius`, and `Stroke`. Exact pixel-level match to Easy Localhost v3 cards and status chips. |
| **Modo Humano (Collapsed Cards)** | Requires defining exported `struct`s + `slint::VecModel` + weak-handle callbacks for each expand/collapse mutation. | Direct rendering over `&mut AppState` in Rust; zero model mirroring or weak-pointer ceremony. |
| **Modo Técnico (Dense Expandable Tree/Table)** | No built-in virtualized multi-column data table (`TableBuilder` equivalent); dense resizable columns and live filter trees require custom `ListView` delegates. | Native `ScrollArea::show_rows` virtualization and `egui_extras::TableBuilder` handle hundreds of live ports, sortable columns, and monospace command truncation effortlessly. |
| **PerMonitorV2 DPI Crispness** | Passes (`winit 0.30.13` + `embed-manifest`). | Passes (`winit 0.30.13` + `embed-manifest`); vector strokes and glyph atlases rescale dynamically on `ScaleFactorChanged`. |
| **System Tray & Hidden-Window Lifecycle** | Built-in `system-tray` feature in 1.19.1 (`muda 0.21.2` internal), still coupled to Slint's licensing. | First-class integration via `tray-icon 0.28.0` + `muda 0.22.2`. `eframe 0.38.0`'s `App::logic(&mut self, ctx, frame)` continues servicing `TrayIconEvent`/`MenuEvent` woken by `ctx.request_repaint()` even while the window is hidden (`ViewportCommand::Visible(false)`), keeping idle CPU at `0.00%`. |

---

## 6. Binding Decision

By **Master Roadmap Section 3.3**, although `Slint 1.19.1` passed technical DPI (`PerMonitorV2`) and steady-state idle CPU (`0.00 ms`) checks, **its `LicenseRef-Slint-Royalty-free-2.0` attribution/scope conditions introduce concrete legal and UX friction with Easy Localhost's `MIT` distribution** (and `GPL-3.0-only` / `LicenseRef-Slint-Software-3.0` are incompatible with pure MIT distribution).

Furthermore, **`eframe 0.38.0` (`glow`) + `egui 0.38.0` + `tray-icon 0.28.0` + `muda 0.22.2`** decisively outperformed both `Slint 1.19.1` and `eframe + wgpu` across every empirical metric:

- **7.79 MiB** release `.exe` (43% smaller than Slint, 45% smaller than `wgpu`)
- **105.72 s** clean release build (1.9x faster than Slint)
- **157** compiled Windows MSVC crates (39% fewer than Slint)
- **444 ms** window launch time (3.2x faster than Slint)
- **37.70 MiB** steady-state Private Working Set and **0.00 ms (`0.0000%`)** steady-state idle CPU
- **100% permissive MIT/Apache-2.0 stack** with native `TableBuilder` ergonomics for Modo Técnico

**Final Choice:** **`egui` (`eframe 0.38.0` with `glow` backend + `tray-icon 0.28.0` + `muda 0.22.2`)**.

---

## 7. Locked Dependency Specification for M2/M3

Use the following minimal Windows-focused Cargo specification (excluding Linux Wayland/X11 and `wgpu` bloat by default, while retaining an optional `wgpu-fallback` feature if GPU-less legacy VM/RDP environments ever need software DX12/WARP):

```toml
[features]
default = ["glow-backend"]
glow-backend = ["eframe/glow"]
wgpu-fallback = ["eframe/wgpu"]

[dependencies]
eframe = { version = "0.38.0", default-features = false, features = [
    "accesskit",
    "clipboard",
    "default_fonts",
    "links",
    "system_fonts",
] }
egui = "0.38.0"
egui_extras = "0.38.0"
tray-icon = { version = "0.28.0", default-features = false, features = ["muda-common-controls-v6"] }
muda = { version = "0.22.2", default-features = false, features = ["common-controls-v6"] }

[build-dependencies]
embed-manifest = "1.5.1"
```

### Mandatory Windows `build.rs` Manifest Setup

```rust
use embed_manifest::{embed_manifest, new_manifest};

fn main() {
    if std::env::var_os("CARGO_CFG_WINDOWS").is_some() {
        embed_manifest(new_manifest("EasyLocalhost.Desktop"))
            .expect("unable to embed Windows PerMonitorV2 + ComCtl6 manifest");
    }
    println!("cargo:rerun-if-changed=build.rs");
}
```

### Operational Notes & Mitigations

1. **OpenGL / Virtualized Environments:** `glow` requires OpenGL 2.0+ (available on standard Windows 10/11 Intel/AMD/NVIDIA drivers and modern WSLg/Parallels/VMware adapters). If CI or target users encounter an environment without an OpenGL ICD (falling back only to Windows' legacy GDI OpenGL 1.1), the optional `wgpu-fallback` feature allows compiling a DX12/WARP build without changing application UI code.
2. **Release Size Optimization:** Even without `lto` or symbol stripping, `proto_egui_glow` produced a **7.79 MiB** portable executable. Adding `strip = "symbols"` and `lto = "thin"` in `[profile.release]` during M3 packaging will shrink the distributed binary further while keeping build times fast.
3. **Font Licensing Hygiene:** Include `OFL-1.1` and `Ubuntu-font-1.0` notices in third-party attributions if `default_fonts` remains enabled, or omit `default_fonts` and rely exclusively on Windows `system_fonts` (`Segoe UI` + `Consolas`) during M2 polish.
