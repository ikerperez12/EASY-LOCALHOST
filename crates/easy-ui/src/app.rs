use std::sync::Arc;
use std::time::Duration;

use easy_core::{OrphanState, PortStatus, RefreshMode, SystemSnapshot, UiMode};
use egui::{
    CentralPanel, ColorImage, CornerRadius, Frame, Key, Margin, Panel, RichText, TextureHandle,
    TextureOptions, Vec2, ViewportBuilder, ViewportCommand, WindowLevel,
};
use tokio::sync::{mpsc, watch};

use crate::error::{UiError, UiResult};
use crate::state::{
    ActiveView, ExtendedUiAction, SnapshotReceiver, UiCommandSink, UiPresentationState,
    UiUpdateEvent, WindowLayoutMode,
};
use crate::theme::{
    apply_graphite_lime_theme, compute_top_right_position, decode_embedded_icon,
    embedded_egui_icon_data, pill_badge, styled_button, ButtonVariant, ACCENT, ACCENT_DEEP, BORDER,
    CANVAS, DANGER, DANGER_DEEP, DEFAULT_COMPACT_SIZE, DEFAULT_EXPANDED_SIZE, MIN_WINDOW_SIZE,
    SURFACE, SURFACE_ELEVATED, TEXT, TEXT_MUTED, TEXT_SOFT, WARNING, WARNING_DEEP,
};
use crate::tray::{TrayAction, TrayController};
use crate::views;

/// Main `eframe::App` implementation for EASY-LOCALHOST v4.
///
/// Strictly zero Win32, disk, or network I/O on the GUI thread: consumes immutable
/// `Arc<SystemSnapshot>` updates and emits [`easy_core::UiCommand`] / [`ExtendedUiAction`]
/// messages over non-blocking channels while staying at 0 Hz when idle.
pub struct EasyLocalhostUiApp {
    state: UiPresentationState,
    snapshot_rx: SnapshotReceiver,
    updates_rx: mpsc::UnboundedReceiver<UiUpdateEvent>,
    sink: UiCommandSink,
    tray: Option<TrayController>,
    brand_texture: Option<TextureHandle>,
    last_applied_topmost: bool,
    last_applied_layout: WindowLayoutMode,
    docked_on_startup: bool,
    sampling_visible: bool,
    localhost_scroll_until: f64,
    pending_snapshot: Option<Arc<SystemSnapshot>>,
    #[cfg(feature = "benchmark-render")]
    first_scan_painted: Arc<std::sync::atomic::AtomicBool>,
}

impl EasyLocalhostUiApp {
    /// Initializes the Graphite/Lime theme, embedded icon texture, and Windows tray controller.
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        snapshot_rx: watch::Receiver<Arc<SystemSnapshot>>,
        mut updates_rx: mpsc::UnboundedReceiver<UiUpdateEvent>,
        sink: UiCommandSink,
    ) -> Self {
        apply_graphite_lime_theme(&cc.egui_ctx);

        let receiver = SnapshotReceiver::new(snapshot_rx);
        let initial_snapshot = receiver.current_snapshot();
        let mut state = UiPresentationState::new(initial_snapshot);
        while let Ok(event) = updates_rx.try_recv() {
            state.apply_update_event(event);
        }

        let brand_texture = load_brand_texture(&cc.egui_ctx);
        let tray = match TrayController::try_new(&cc.egui_ctx, "Easy Localhost") {
            Ok(controller) => Some(controller),
            Err(err) => {
                state.set_status(format!("Tray unavailable: {err}"), false);
                None
            }
        };

        let last_applied_topmost = state.app_state.always_on_top;
        let last_applied_layout = state.layout_mode;

        cc.egui_ctx
            .send_viewport_cmd(ViewportCommand::WindowLevel(if last_applied_topmost {
                WindowLevel::AlwaysOnTop
            } else {
                WindowLevel::Normal
            }));

        Self {
            state,
            snapshot_rx: receiver,
            updates_rx,
            sink,
            tray,
            brand_texture,
            last_applied_topmost,
            last_applied_layout,
            docked_on_startup: false,
            sampling_visible: true,
            localhost_scroll_until: 0.0,
            pending_snapshot: None,
            #[cfg(feature = "benchmark-render")]
            first_scan_painted: Arc::default(),
        }
    }

    /// Read-only access to the underlying presentation state (useful for inspection/tests).
    pub fn state(&self) -> &UiPresentationState {
        &self.state
    }

    fn process_background_channels(&mut self, ctx: &egui::Context) {
        if let Some(snapshot) = self.snapshot_rx.take_if_changed() {
            self.pending_snapshot = Some(snapshot);
        }
        let (now, scrolling) =
            ctx.input(|input| (input.time, input.smooth_scroll_delta != Vec2::ZERO));
        let localhost_visible =
            self.state.window_visible && self.state.active_view == ActiveView::Localhost;
        if localhost_visible && scrolling {
            self.localhost_scroll_until = now + 0.45;
        }
        if localhost_visible && self.pending_snapshot.is_some() && self.localhost_scroll_until > now
        {
            ctx.request_repaint_after(Duration::from_secs_f64(self.localhost_scroll_until - now));
        } else if let Some(snapshot) = self.pending_snapshot.take() {
            self.state.ingest_snapshot(snapshot, true);
            if let Some(tray) = &self.tray {
                let active_ports = self
                    .state
                    .app_state
                    .ports
                    .iter()
                    .filter(|p| p.status == PortStatus::Active)
                    .count();
                let remnants = self.state.snapshot.orphans.len();
                tray.update_tooltip(&format!(
                    "Easy Localhost — {active_ports} activos · {remnants} restos"
                ));
            }
        }

        while let Ok(event) = self.updates_rx.try_recv() {
            self.state.apply_update_event(event);
        }

        if let Some(tray) = &self.tray {
            for action in tray.drain_actions() {
                self.handle_tray_action(ctx, action);
            }
        }
    }

    fn handle_tray_action(&mut self, ctx: &egui::Context, action: TrayAction) {
        match action {
            TrayAction::ToggleShowHide => {
                self.state.window_visible = !self.state.window_visible;
                ctx.send_viewport_cmd(ViewportCommand::Visible(self.state.window_visible));
                if self.state.window_visible {
                    ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
                    ctx.send_viewport_cmd(ViewportCommand::Focus);
                }
            }
            TrayAction::RefreshNow => {
                self.state.request_refresh_now(&self.sink);
            }
            TrayAction::OpenPostSessionCleanup => {
                self.state.active_view = ActiveView::Cleanup;
                self.state.window_visible = true;
                ctx.send_viewport_cmd(ViewportCommand::Visible(true));
                ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
                ctx.send_viewport_cmd(ViewportCommand::Focus);
            }
            TrayAction::Quit => {
                self.state.allow_exit_now = true;
                self.state
                    .dispatch_extended(&self.sink, ExtendedUiAction::QuitRequested);
                ctx.send_viewport_cmd(ViewportCommand::Visible(true));
                ctx.send_viewport_cmd(ViewportCommand::Close);
            }
        }
    }

    fn sync_viewport_and_shortcuts(&mut self, ctx: &egui::Context) {
        if !self.docked_on_startup {
            if let Some(pos) = ctx.input(|i| {
                let monitor = i.viewport().monitor_size?;
                let size = i
                    .viewport()
                    .outer_rect
                    .map(|r| r.size())
                    .unwrap_or(DEFAULT_COMPACT_SIZE);
                Some(compute_top_right_position(monitor, size))
            }) {
                ctx.send_viewport_cmd(ViewportCommand::OuterPosition(pos));
                self.docked_on_startup = true;
            }
        }

        if self.state.app_state.always_on_top != self.last_applied_topmost {
            self.last_applied_topmost = self.state.app_state.always_on_top;
            ctx.send_viewport_cmd(ViewportCommand::WindowLevel(if self.last_applied_topmost {
                WindowLevel::AlwaysOnTop
            } else {
                WindowLevel::Normal
            }));
        }

        if self.state.layout_mode != self.last_applied_layout {
            self.last_applied_layout = self.state.layout_mode;
            let target_size = match self.state.layout_mode {
                WindowLayoutMode::CompactFloating => DEFAULT_COMPACT_SIZE,
                WindowLayoutMode::ExpandedWorkspace => DEFAULT_EXPANDED_SIZE,
            };
            ctx.send_viewport_cmd(ViewportCommand::InnerSize(target_size));
        }

        let (close_requested, minimized, f5_pressed) = ctx.input(|i| {
            (
                i.viewport().close_requested(),
                i.viewport().minimized == Some(true),
                i.key_pressed(Key::F5),
            )
        });

        if f5_pressed {
            self.state.request_refresh_now(&self.sink);
        }

        if close_requested && self.state.hide_to_tray_on_close && !self.state.allow_exit_now {
            if self.tray.is_some() {
                ctx.send_viewport_cmd(ViewportCommand::CancelClose);
                ctx.send_viewport_cmd(ViewportCommand::Visible(false));
                self.state.window_visible = false;
                self.state
                    .set_status("Oculto en la bandeja del sistema.", false);
            }
        } else if minimized
            && self.state.hide_to_tray_on_close
            && self.tray.is_some()
            && self.state.window_visible
        {
            ctx.send_viewport_cmd(ViewportCommand::Visible(false));
            self.state.window_visible = false;
        }

        let visible = self.state.window_visible && !minimized;
        if visible != self.sampling_visible {
            self.sampling_visible = visible;
            self.state.dispatch_extended(
                &self.sink,
                ExtendedUiAction::WindowVisibilityChanged { visible },
            );
        }
    }

    fn render_hero_header(&mut self, ui: &mut egui::Ui) {
        Frame::new()
            .fill(SURFACE)
            .stroke(egui::Stroke::new(1.0, BORDER))
            .corner_radius(CornerRadius::same(16))
            .inner_margin(Margin::symmetric(12, 10))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if let Some(texture) = &self.brand_texture {
                        ui.image((texture.id(), Vec2::splat(30.0)));
                    } else {
                        pill_badge(ui, "EL", CANVAS, ACCENT);
                    }
                    ui.label(
                        RichText::new("Easy Localhost")
                            .color(TEXT)
                            .size(19.0)
                            .strong(),
                    );
                    pill_badge(
                        ui,
                        concat!("v", env!("CARGO_PKG_VERSION")),
                        ACCENT,
                        ACCENT_DEEP,
                    );

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let pinned = self.state.app_state.always_on_top;
                        if ui
                            .add(styled_button(
                                if pinned { "Pinned" } else { "Unpinned" },
                                if pinned {
                                    ButtonVariant::Primary
                                } else {
                                    ButtonVariant::Secondary
                                },
                            ))
                            .on_hover_text("Mantener la ventana encima")
                            .clicked()
                        {
                            self.state.toggle_always_on_top(&self.sink);
                        }
                        let scanning = self.state.app_state.is_scanning;
                        if ui
                            .add_enabled(
                                !scanning,
                                styled_button(
                                    if scanning { "Scanning..." } else { "Reload" },
                                    ButtonVariant::Secondary,
                                ),
                            )
                            .on_hover_text("Actualizar ahora (F5)")
                            .clicked()
                        {
                            self.state.request_refresh_now(&self.sink);
                        }
                    });
                });

                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    let refresh_variant = match self.state.app_state.refresh_mode {
                        RefreshMode::Auto => ButtonVariant::Primary,
                        RefreshMode::Manual => ButtonVariant::Secondary,
                        RefreshMode::Fixed10s | RefreshMode::Fixed5s => ButtonVariant::Accent,
                    };
                    if ui
                        .add(styled_button(
                            self.state.app_state.refresh_button_text(),
                            refresh_variant,
                        ))
                        .on_hover_text("Cambiar intervalo de refresco")
                        .clicked()
                    {
                        self.state.cycle_refresh_mode(&self.sink);
                    }

                    let (mode_text, mode_variant) = match self.state.app_state.ui_mode {
                        UiMode::Human => ("Humano", ButtonVariant::Ghost),
                        UiMode::Technical => ("Técnico", ButtonVariant::Accent),
                    };
                    if ui
                        .add(styled_button(mode_text, mode_variant))
                        .on_hover_text("Cambiar vista Humano / Técnico")
                        .clicked()
                    {
                        self.state.toggle_ui_mode(&self.sink);
                    }
                    if ui
                        .add(styled_button(
                            self.state.layout_mode.button_label(),
                            ButtonVariant::Ghost,
                        ))
                        .on_hover_text("Cambiar el tamaño de la ventana")
                        .clicked()
                    {
                        self.state.layout_mode = self.state.layout_mode.toggle();
                    }
                    ui.add(
                        egui::Label::new(
                            RichText::new("Collapsed folders. Fast localhost actions.")
                                .color(TEXT_SOFT)
                                .size(10.5),
                        )
                        .truncate(),
                    )
                    .on_hover_text("Collapsed folders. Fast localhost actions.");
                });
            });
    }

    fn render_navigation_tabs(&mut self, ui: &mut egui::Ui) {
        let confirmed_orphans = self
            .state
            .snapshot
            .orphans
            .iter()
            .filter(|o| o.state == OrphanState::ConfirmedOrphan)
            .count();
        let active_ports = self
            .state
            .app_state
            .ports
            .iter()
            .filter(|p| p.status == PortStatus::Active)
            .count();

        ui.horizontal_wrapped(|ui| {
            for view in ActiveView::ALL {
                let selected = self.state.active_view == view;
                let variant = if selected {
                    ButtonVariant::Primary
                } else {
                    ButtonVariant::Secondary
                };
                let label = match view {
                    ActiveView::Localhost if active_ports > 0 => {
                        format!("{} ({active_ports})", view.tab_label())
                    }
                    ActiveView::AiSessions if confirmed_orphans > 0 => {
                        format!("{} ({confirmed_orphans})", view.tab_label())
                    }
                    _ => view.tab_label().to_string(),
                };
                if ui.add(styled_button(label, variant)).clicked() {
                    self.state.active_view = view;
                }
            }
        });
    }

    fn render_footer(&self, ui: &mut egui::Ui) {
        Frame::new()
            .fill(SURFACE)
            .stroke(egui::Stroke::new(1.0, BORDER))
            .corner_radius(CornerRadius::same(14))
            .inner_margin(Margin::symmetric(10, 6))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    let msg_color = if self.state.status_is_error {
                        DANGER
                    } else {
                        TEXT_MUTED
                    };
                    ui.label(
                        RichText::new(&self.state.status_message)
                            .color(msg_color)
                            .size(10.5),
                    );

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        pill_badge(
                            ui,
                            self.state.app_state.refresh_status_text(),
                            TEXT_SOFT,
                            SURFACE_ELEVATED,
                        );
                        if self
                            .state
                            .snapshot
                            .orphans
                            .iter()
                            .any(|o| o.state == OrphanState::ConfirmedOrphan)
                        {
                            pill_badge(ui, "Restos detectados", WARNING, WARNING_DEEP);
                        }
                        if self.state.status_is_error {
                            pill_badge(ui, "Aviso", DANGER, DANGER_DEEP);
                        }
                    });
                });
            });
    }
}

impl eframe::App for EasyLocalhostUiApp {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        CANVAS.to_normalized_gamma_f32()
    }

    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Strictly non-blocking channel ingestion and tray/window lifecycle checks.
        // Zero unconditional request_repaint() calls -> 0 Hz CPU usage when idle.
        self.process_background_channels(ctx);
        self.sync_viewport_and_shortcuts(ctx);
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();

        Panel::bottom("desktop_status")
            .resizable(false)
            .show_separator_line(false)
            .frame(
                Frame::new()
                    .fill(CANVAS)
                    .inner_margin(Margin::symmetric(10, 6)),
            )
            .show(ui, |ui| self.render_footer(ui));

        CentralPanel::default()
            .frame(Frame::new().fill(CANVAS).inner_margin(Margin::same(10)))
            .show(ui, |ui| {
                self.render_hero_header(ui);
                ui.add_space(6.0);
                self.render_navigation_tabs(ui);
                ui.add_space(6.0);

                match self.state.active_view {
                    ActiveView::Localhost => {
                        views::localhost::show(ui, &mut self.state, &self.sink);
                    }
                    ActiveView::AiSessions => {
                        views::sessions::show(ui, &mut self.state, &self.sink);
                    }
                    ActiveView::BackgroundApps => {
                        views::background::show(ui, &mut self.state, &self.sink);
                    }
                    ActiveView::Cleanup => {
                        views::cleanup::show(ui, &mut self.state, &self.sink);
                    }
                    ActiveView::Settings => {
                        views::settings::show(ui, &mut self.state, &self.sink);
                    }
                }
            });

        views::localhost::render_close_preview_modal(&ctx, &mut self.state, &self.sink);
        views::cleanup::render_cleanup_dry_run_modal(&ctx, &mut self.state, &self.sink);

        #[cfg(feature = "benchmark-render")]
        if !self.state.snapshot.ports.is_empty()
            && !self
                .first_scan_painted
                .load(std::sync::atomic::Ordering::Relaxed)
        {
            use std::sync::atomic::Ordering;

            let painted = Arc::clone(&self.first_scan_painted);
            ctx.debug_painter().add(egui::PaintCallback {
                rect: ui.max_rect(),
                callback: Arc::new(eframe::egui_glow::CallbackFn::new(move |_, _| {
                    if !painted.swap(true, Ordering::Relaxed) {
                        println!("EASY_LOCALHOST_FIRST_SCAN_PAINT");
                    }
                })),
            });
        }
    }
}

fn load_brand_texture(ctx: &egui::Context) -> Option<TextureHandle> {
    let decoded = decode_embedded_icon().ok()?;
    let color_image = ColorImage::from_rgba_unmultiplied(
        [decoded.width as usize, decoded.height as usize],
        &decoded.rgba,
    );
    Some(ctx.load_texture(
        "easy_localhost_brand_icon",
        color_image,
        TextureOptions::LINEAR,
    ))
}

/// Builds the default `eframe::NativeOptions` for EASY-LOCALHOST (`glow` backend, always-on-top, 540x720).
pub fn default_native_options() -> eframe::NativeOptions {
    let mut viewport = ViewportBuilder::default()
        .with_title(format!("Easy Localhost {}", env!("CARGO_PKG_VERSION")))
        .with_inner_size(DEFAULT_COMPACT_SIZE)
        .with_min_inner_size(MIN_WINDOW_SIZE)
        .with_always_on_top();

    if let Ok(icon) = embedded_egui_icon_data() {
        viewport = viewport.with_icon(icon);
    }

    eframe::NativeOptions {
        viewport,
        renderer: eframe::Renderer::Glow,
        persist_window: false,
        ..Default::default()
    }
}

/// Launches the native `eframe` desktop GUI window on the current thread.
pub fn run_desktop_ui(
    snapshot_rx: watch::Receiver<Arc<SystemSnapshot>>,
    updates_rx: mpsc::UnboundedReceiver<UiUpdateEvent>,
    sink: UiCommandSink,
    on_ctx_ready: Option<Box<dyn FnOnce(egui::Context) + Send>>,
) -> UiResult<()> {
    let options = default_native_options();
    eframe::run_native(
        "EasyLocalhost",
        options,
        Box::new(move |cc| {
            if let Some(cb) = on_ctx_ready {
                cb(cc.egui_ctx.clone());
            }
            Ok(Box::new(EasyLocalhostUiApp::new(
                cc,
                snapshot_rx,
                updates_rx,
                sink,
            )))
        }),
    )
    .map_err(|err| UiError::WindowRunner {
        reason: err.to_string(),
    })
}
