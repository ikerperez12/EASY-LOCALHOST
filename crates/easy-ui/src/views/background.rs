use easy_core::{BackgroundAppEntry, BackgroundAppLevel, UiCommand, UiMode};
use egui::{
    CornerRadius, FontFamily, FontId, Frame, Margin, RichText, ScrollArea, Stroke, TextEdit,
};

use crate::state::{
    background_level_badge, format_bytes_binary, UiCommandSink, UiPresentationState,
};
use crate::theme::{
    card_frame, pill_badge, styled_button, ButtonVariant, ACCENT, ACCENT_DEEP, BORDER,
    SURFACE_CARD, SURFACE_ELEVATED, TEXT, TEXT_MUTED, TEXT_SOFT, WARNING, WARNING_DEEP,
};

/// Renders View 3 — Apps en segundo plano (`BackgroundAppEntry`).
pub fn show(ui: &mut egui::Ui, state: &mut UiPresentationState, sink: &UiCommandSink) {
    render_allowlist_notice(ui);
    ui.add_space(6.0);
    render_filter_bar(ui, state);
    ui.add_space(6.0);

    let apps: Vec<BackgroundAppEntry> = state
        .snapshot
        .background_apps
        .iter()
        .filter(|app| matches_filter(app, &state.background_filter, state.background_level_filter))
        .cloned()
        .collect();

    if apps.is_empty() {
        render_empty_state(ui, !state.snapshot.background_apps.is_empty());
        return;
    }

    ScrollArea::vertical()
        .id_salt("background_apps_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            for app in apps {
                render_background_app_card(ui, &app, state, sink);
                ui.add_space(6.0);
            }
        });
}

fn render_allowlist_notice(ui: &mut egui::Ui) {
    Frame::new()
        .fill(SURFACE_ELEVATED)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(14))
        .inner_margin(Margin::symmetric(10, 8))
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                pill_badge(ui, "Allowlist SO Inmutable", ACCENT, ACCENT_DEEP);
                ui.label(
                    RichText::new(
                        "Procesos críticos de Windows, Defender y Sesión 0 están bloqueados en easy-core y nunca entran aquí.",
                    )
                    .color(TEXT_SOFT)
                    .size(11.0),
                );
            });
        });
}

fn render_filter_bar(ui: &mut egui::Ui, state: &mut UiPresentationState) {
    ui.horizontal_wrapped(|ui| {
        ui.add_sized(
            [200.0, 26.0],
            TextEdit::singleline(&mut state.background_filter)
                .hint_text("Filtrar app o categoría..."),
        );

        let options: [(&str, Option<BackgroundAppLevel>); 4] = [
            ("Todas", None),
            ("Identificada", Some(BackgroundAppLevel::Identified)),
            ("Seleccionada", Some(BackgroundAppLevel::Selected)),
            ("Protegida", Some(BackgroundAppLevel::Protected)),
        ];
        for (label, target) in options {
            let selected = state.background_level_filter == target;
            let variant = if selected {
                ButtonVariant::Accent
            } else {
                ButtonVariant::Ghost
            };
            if ui.add(styled_button(label, variant)).clicked() {
                state.background_level_filter = target;
            }
        }
    });
}

fn matches_filter(
    app: &BackgroundAppEntry,
    query: &str,
    level_filter: Option<BackgroundAppLevel>,
) -> bool {
    if let Some(level) = level_filter {
        if app.level != level {
            return false;
        }
    }
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return true;
    }
    app.display_name.to_ascii_lowercase().contains(&q)
        || app.category.to_ascii_lowercase().contains(&q)
        || app.rule_id.to_ascii_lowercase().contains(&q)
}

fn render_empty_state(ui: &mut egui::Ui, filtered_out: bool) {
    ui.add_space(14.0);
    Frame::new()
        .fill(SURFACE_CARD)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(18))
        .inner_margin(Margin::symmetric(20, 22))
        .show(ui, |ui| {
            ui.vertical_centered(|ui| {
                let title = if filtered_out {
                    "Ninguna app secundaria coincide con el filtro"
                } else {
                    "No se detectaron aplicaciones secundarias activas"
                };
                let detail = if filtered_out {
                    "Cambia el filtro para revisar todas las apps del catálogo background-apps.toml."
                } else {
                    "Cuando estén abiertas Steam, Discord, Slack, Spotify, OneDrive u otras apps del catálogo aparecerán aquí."
                };
                ui.label(RichText::new(title).color(TEXT).size(15.0).strong());
                ui.add_space(4.0);
                ui.label(RichText::new(detail).color(TEXT_MUTED).size(12.0));
            });
        });
}

fn render_background_app_card(
    ui: &mut egui::Ui,
    app: &BackgroundAppEntry,
    state: &mut UiPresentationState,
    sink: &UiCommandSink,
) {
    let badge = background_level_badge(app.level);
    let technical = state.app_state.ui_mode == UiMode::Technical;

    card_frame(technical, app.level == BackgroundAppLevel::Selected).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(&app.display_name)
                    .color(TEXT)
                    .size(13.5)
                    .strong(),
            );
            pill_badge(ui, badge.label, badge.fg, badge.bg);
            pill_badge(ui, &app.category, TEXT_SOFT, SURFACE_ELEVATED);

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(
                    RichText::new(format!(
                        "Privada: {} · WS: {} · {} proc.",
                        format_bytes_binary(app.total_private_bytes),
                        format_bytes_binary(app.total_working_set_bytes),
                        app.processes.len()
                    ))
                    .color(TEXT_SOFT)
                    .size(11.0),
                );
            });
        });

        if !app.warning_hint.is_empty() {
            ui.add_space(4.0);
            Frame::new()
                .fill(WARNING_DEEP)
                .stroke(Stroke::new(1.0, WARNING))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::symmetric(8, 5))
                .show(ui, |ui| {
                    ui.label(
                        RichText::new(format!("Aviso: {}", app.warning_hint))
                            .color(WARNING)
                            .size(11.0),
                    );
                });
        }

        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Política:").color(TEXT_MUTED).size(11.0));
            for (level, label, active_variant) in [
                (
                    BackgroundAppLevel::Identified,
                    "Identificada",
                    ButtonVariant::Secondary,
                ),
                (
                    BackgroundAppLevel::Selected,
                    "Seleccionada",
                    ButtonVariant::Warning,
                ),
                (
                    BackgroundAppLevel::Protected,
                    "Protegida",
                    ButtonVariant::Accent,
                ),
            ] {
                let is_current = app.level == level;
                let variant = if is_current {
                    active_variant
                } else {
                    ButtonVariant::Ghost
                };
                if ui.add(styled_button(label, variant)).clicked() && !is_current {
                    state.dispatch_command(
                        sink,
                        UiCommand::SetBackgroundAppLevel {
                            rule_id: app.rule_id.clone(),
                            level,
                        },
                    );
                    state.set_status(
                        format!("'{}' marcada como {label}.", app.display_name),
                        false,
                    );
                }
            }
        });

        if technical {
            ui.add_space(4.0);
            let ids: Vec<String> = app
                .processes
                .iter()
                .map(|p| format!("PID {}@{}", p.pid, p.creation_time))
                .collect();
            ui.label(
                RichText::new(format!(
                    "Regla: {} | graceful_close: {} | Identidades: {}",
                    app.rule_id,
                    app.graceful_close,
                    ids.join(", ")
                ))
                .font(FontId::new(10.0, FontFamily::Monospace))
                .color(TEXT_MUTED),
            );
        }
    });
}
