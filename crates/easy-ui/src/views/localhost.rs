use std::borrow::Cow;
use std::path::PathBuf;

use easy_core::{PortStatus, UiCommand, UiMode};
use egui::{
    CornerRadius, FontFamily, FontId, Frame, Id, Margin, Modal, RichText, ScrollArea, Stroke,
    TextEdit, Vec2,
};
use egui_extras::{Column, TableBuilder};

use crate::state::{
    format_bytes_binary, graceful_method_label, PortGroupViewModel, PortRowViewModel,
    UiCommandSink, UiPresentationState,
};
use crate::theme::{
    card_frame, pill_badge, port_chip, row_frame, styled_button, ButtonVariant, ACCENT,
    ACCENT_DEEP, BORDER, BORDER_STRONG, DANGER, DANGER_DEEP, SURFACE_CARD, SURFACE_ELEVATED,
    SURFACE_ROW, SURFACE_TINT, TEXT, TEXT_MUTED, TEXT_SOFT, UNKNOWN, UNKNOWN_DEEP, WARNING,
};

/// Renders View 1 — Localhost (Human collapsed cards by default + Technical virtualized table).
pub fn show(ui: &mut egui::Ui, state: &mut UiPresentationState, sink: &UiCommandSink) {
    render_summary_toolbar(ui, state, sink);
    ui.add_space(6.0);
    render_filter_bar(ui, state);
    ui.add_space(6.0);

    let groups = std::mem::take(&mut state.port_groups);
    let filtered_groups = filter_groups(
        &groups,
        &state.localhost_filter,
        state.localhost_status_filter,
    );

    if filtered_groups.is_empty() {
        render_empty_state(ui, !groups.is_empty());
    } else {
        match state.app_state.ui_mode {
            UiMode::Human => render_human_groups(ui, state, sink, &filtered_groups),
            UiMode::Technical => {
                let table_width = ui.available_width().max(960.0);
                ScrollArea::horizontal()
                    .id_salt("localhost_technical_width")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.set_width(table_width);
                        render_technical_table(ui, state, sink, &filtered_groups);
                    });
            }
        }
    }
    state.port_groups = groups;
}

fn render_summary_toolbar(
    ui: &mut egui::Ui,
    state: &mut UiPresentationState,
    sink: &UiCommandSink,
) {
    Frame::new()
        .fill(SURFACE_ELEVATED)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(14))
        .inner_margin(Margin::symmetric(10, 7))
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(state.localhost_summary_text())
                        .color(TEXT)
                        .strong()
                        .size(12.0),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let updated_label = state.app_state.last_scan_time.map_or_else(
                        || "Waiting".to_string(),
                        |ts| format!("Updated {}", ts.format("%H:%M:%S")),
                    );
                    ui.label(RichText::new(updated_label).color(TEXT_MUTED).size(10.5));

                    if state.app_state.ui_mode == UiMode::Human {
                        if ui
                            .add(styled_button("Collapse", ButtonVariant::Ghost))
                            .clicked()
                        {
                            state.collapse_all_groups(sink);
                        }
                        if ui
                            .add(styled_button("Expand", ButtonVariant::Ghost))
                            .clicked()
                        {
                            state.expand_all_groups(sink);
                        }
                    }
                });
            });
        });
}

fn render_filter_bar(ui: &mut egui::Ui, state: &mut UiPresentationState) {
    ui.horizontal_wrapped(|ui| {
        ui.add_sized(
            [140.0, 26.0],
            TextEdit::singleline(&mut state.localhost_filter).hint_text("Puerto, proyecto, PID"),
        );

        let filters: [(&str, Option<PortStatus>); 4] = [
            ("Todos", None),
            ("HTTP OK/Err", Some(PortStatus::Active)),
            ("TCP No-HTTP", Some(PortStatus::Listening)),
            ("Sin resp.", Some(PortStatus::Zombie)),
        ];
        for (label, target) in filters {
            let selected = state.localhost_status_filter == target;
            let variant = if selected {
                ButtonVariant::Accent
            } else {
                ButtonVariant::Ghost
            };
            if ui.add(styled_button(label, variant)).clicked() {
                state.localhost_status_filter = target;
            }
        }
    });
}

fn filter_groups<'a>(
    groups: &'a [PortGroupViewModel],
    query: &str,
    status_filter: Option<PortStatus>,
) -> Cow<'a, [PortGroupViewModel]> {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() && status_filter.is_none() {
        return Cow::Borrowed(groups);
    }
    Cow::Owned(
        groups
            .iter()
            .filter_map(|group| {
                let matching_rows: Vec<PortRowViewModel> = group
                    .rows
                    .iter()
                    .filter(|row| {
                        if let Some(status) = status_filter {
                            if row.port.status != status {
                                return false;
                            }
                        }
                        if q.is_empty() {
                            return true;
                        }
                        let port_str = row.port.port.to_string();
                        let pid_str = row.port.pid().to_string();
                        group.title.to_ascii_lowercase().contains(&q)
                            || group.path.to_ascii_lowercase().contains(&q)
                            || row.port.process_name.to_ascii_lowercase().contains(&q)
                            || port_str.contains(&q)
                            || pid_str.contains(&q)
                            || row
                                .monorepo_tag
                                .as_deref()
                                .is_some_and(|tag| tag.to_ascii_lowercase().contains(&q))
                            || row
                                .origin_chips
                                .iter()
                                .any(|chip| chip.to_ascii_lowercase().contains(&q))
                    })
                    .cloned()
                    .collect();

                if matching_rows.is_empty() {
                    None
                } else {
                    let mut cloned = group.clone();
                    cloned.active_count = matching_rows
                        .iter()
                        .filter(|row| row.port.status == PortStatus::Active)
                        .count();
                    cloned.chips = matching_rows
                        .iter()
                        .take(3)
                        .map(|row| format!(":{}", row.port.port))
                        .collect();
                    cloned.rows = matching_rows;
                    Some(cloned)
                }
            })
            .collect(),
    )
}

fn render_empty_state(ui: &mut egui::Ui, filtered_out: bool) {
    ui.add_space(16.0);
    Frame::new()
        .fill(SURFACE_CARD)
        .stroke(Stroke::new(1.0, BORDER_STRONG))
        .corner_radius(CornerRadius::same(22))
        .inner_margin(Margin::symmetric(20, 24))
        .show(ui, |ui| {
            ui.vertical_centered(|ui| {
                let title = if filtered_out {
                    "Ningún puerto coincide con el filtro"
                } else {
                    "No localhost detected"
                };
                let subtitle = if filtered_out {
                    "Limpia el filtro o selecciona 'Todos' para ver todos los puertos activos."
                } else {
                    "Launch a local dev server and it will appear here automatically."
                };
                ui.label(RichText::new(title).color(TEXT).size(17.0).strong());
                ui.add_space(6.0);
                ui.label(RichText::new(subtitle).color(TEXT_MUTED).size(12.5));
            });
        });
}

fn render_human_groups(
    ui: &mut egui::Ui,
    state: &mut UiPresentationState,
    sink: &UiCommandSink,
    groups: &[PortGroupViewModel],
) {
    ScrollArea::vertical()
        .id_salt("localhost_human_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            for group in groups {
                ui.push_id(&group.key, |ui| {
                    let expanded = state.app_state.expanded_groups.contains(&group.key);
                    let mut toggle_clicked = false;

                    card_frame(expanded, group.active_count > 0).show(ui, |ui| {
                        ui.horizontal(|ui| {
                            let toggle_variant = if expanded && group.active_count > 0 {
                                ButtonVariant::Accent
                            } else {
                                ButtonVariant::Secondary
                            };
                            let glyph = if expanded { "-" } else { "+" };
                            if ui
                                .add_sized([26.0, 26.0], styled_button(glyph, toggle_variant))
                                .clicked()
                            {
                                toggle_clicked = true;
                            }

                            let folder_button_width = 56.0;
                            let body_width = ui.available_width()
                                - folder_button_width
                                - ui.spacing().item_spacing.x;
                            ui.allocate_ui_with_layout(
                                egui::vec2(body_width.max(0.0), 26.0),
                                egui::Layout::top_down(egui::Align::Min),
                                |ui| {
                                    ui.horizontal_wrapped(|ui| {
                                        let title_resp = ui.add(
                                            egui::Label::new(
                                                RichText::new(&group.title)
                                                    .color(TEXT)
                                                    .size(14.0)
                                                    .strong(),
                                            )
                                            .truncate()
                                            .sense(egui::Sense::click()),
                                        );
                                        if title_resp.clicked() {
                                            toggle_clicked = true;
                                        }

                                        let stats_text = format!(
                                            "{} ports / {} active",
                                            group.rows.len(),
                                            group.active_count
                                        );
                                        let (stats_fg, stats_bg) = if group.active_count > 0 {
                                            (ACCENT, ACCENT_DEEP)
                                        } else {
                                            (TEXT_SOFT, SURFACE_ROW)
                                        };
                                        pill_badge(ui, &stats_text, stats_fg, stats_bg);

                                        for origin in &group.origin_summary_chips {
                                            pill_badge(ui, origin, TEXT_SOFT, SURFACE_TINT);
                                        }
                                        for pkg in group.monorepo_packages.iter().take(2) {
                                            pill_badge(ui, pkg, ACCENT, ACCENT_DEEP);
                                        }
                                    });

                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            for (chip, row) in
                                                group.chips.iter().zip(&group.rows).rev()
                                            {
                                                port_chip(ui, chip, row.badge.fg, row.badge.bg);
                                            }
                                            ui.with_layout(
                                                egui::Layout::left_to_right(egui::Align::Center),
                                                |ui| {
                                                    ui.add(
                                                        egui::Label::new(
                                                            RichText::new(&group.truncated_path)
                                                                .color(TEXT_MUTED)
                                                                .size(10.5),
                                                        )
                                                        .truncate(),
                                                    );
                                                },
                                            );
                                        },
                                    );
                                },
                            );

                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    let has_path = !group.path.is_empty();
                                    if ui
                                        .add_enabled(
                                            has_path,
                                            styled_button("Folder", ButtonVariant::Ghost)
                                                .min_size(egui::vec2(folder_button_width, 0.0)),
                                        )
                                        .clicked()
                                    {
                                        state.dispatch_command(
                                            sink,
                                            UiCommand::OpenProjectFolder {
                                                path: PathBuf::from(&group.path),
                                            },
                                        );
                                        state.set_status(
                                            format!("Opening folder {}", group.truncated_path),
                                            false,
                                        );
                                    }
                                },
                            );
                        });

                        if expanded {
                            ui.add_space(6.0);
                            for (idx, row) in group.rows.iter().enumerate() {
                                ui.push_id((row.port.port, row.port.identity), |ui| {
                                    render_port_row_card(ui, idx, row, state, sink);
                                });
                                ui.add_space(4.0);
                            }
                        }
                    });

                    if toggle_clicked {
                        state.toggle_group_expanded(&group.key, sink);
                    }
                    ui.add_space(6.0);
                });
            }
        });
}

fn render_port_row_card(
    ui: &mut egui::Ui,
    row_index: usize,
    row: &PortRowViewModel,
    state: &mut UiPresentationState,
    sink: &UiCommandSink,
) {
    let response_frame = row_frame(row_index).show(ui, |ui| {
        ui.horizontal(|ui| {
            // Left 4px status stripe
            let (stripe_rect, _) =
                ui.allocate_exact_size(Vec2::new(4.0, 56.0), egui::Sense::hover());
            ui.painter()
                .rect_filled(stripe_rect, CornerRadius::same(2), row.badge.fg);

            ui.vertical(|ui| {
                ui.horizontal_wrapped(|ui| {
                    port_chip(ui, &format!(":{}", row.port.port), TEXT, SURFACE_ELEVATED);
                    ui.label(
                        RichText::new(&row.port.process_name)
                            .color(TEXT)
                            .size(13.0)
                            .strong(),
                    );
                    pill_badge(ui, row.badge.label, row.badge.fg, row.badge.bg);
                    for chip in &row.origin_chips {
                        pill_badge(ui, chip, TEXT_SOFT, SURFACE_TINT);
                    }
                    if let Some(pkg) = &row.monorepo_tag {
                        pill_badge(ui, pkg, ACCENT, ACCENT_DEEP);
                    }
                    if row.port.peb_read_degraded {
                        pill_badge(ui, "PEB limitado", WARNING, UNKNOWN_DEEP);
                    }
                });

                ui.label(
                    RichText::new(&row.human_summary)
                        .color(TEXT_SOFT)
                        .size(11.5),
                );

                let source_text = if row.source_path.is_empty() {
                    "No source path resolved".to_string()
                } else {
                    format!("{}: {}", row.source_label, row.source_path)
                };
                ui.add(
                    egui::Label::new(RichText::new(&source_text).color(TEXT_MUTED).size(10.5))
                        .truncate(),
                )
                .on_hover_text(source_text);

                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add(styled_button("Open", ButtonVariant::Primary))
                        .clicked()
                    {
                        state.dispatch_command(
                            sink,
                            UiCommand::OpenInBrowser {
                                port: row.port.port,
                            },
                        );
                        state.set_status(format!("Opening {}", row.port.url()), false);
                    }

                    if ui
                        .add(styled_button("Copy", ButtonVariant::Ghost))
                        .clicked()
                    {
                        let url = row.port.url();
                        ui.ctx().copy_text(url.clone());
                        state.set_status(format!("Copied {url}"), false);
                    }

                    let has_launch = !row.launch_path.is_empty();
                    if ui
                        .add_enabled(has_launch, styled_button("Folder", ButtonVariant::Ghost))
                        .clicked()
                    {
                        state.dispatch_command(
                            sink,
                            UiCommand::OpenProjectFolder {
                                path: PathBuf::from(&row.launch_path),
                            },
                        );
                        state.set_status(format!("Opening folder {}", row.launch_path), false);
                    }

                    if ui
                        .add_enabled(
                            !row.port.is_forwarded(),
                            styled_button("Close", ButtonVariant::Danger),
                        )
                        .on_disabled_hover_text("Puerto reenviado por un proceso compartido")
                        .clicked()
                    {
                        state.open_close_preview_for_process(
                            row.port.identity,
                            &row.port.process_name,
                            0,
                            format!(":{} — {}", row.port.port, row.port.process_name),
                            sink,
                        );
                    }
                });
            });
        });
    });
    let _ = response_frame;
}

fn render_technical_table(
    ui: &mut egui::Ui,
    state: &mut UiPresentationState,
    sink: &UiCommandSink,
    groups: &[PortGroupViewModel],
) {
    let flat_rows: Vec<(&PortGroupViewModel, &PortRowViewModel)> = groups
        .iter()
        .flat_map(|g| g.rows.iter().map(move |r| (g, r)))
        .collect();
    let max_scroll_height = (ui.available_height() - 42.0).max(40.0);

    TableBuilder::new(ui)
        .id_salt("localhost_technical_table")
        .striped(true)
        .resizable(true)
        .max_scroll_height(max_scroll_height)
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .column(Column::initial(64.0).at_least(54.0))
        .column(Column::initial(130.0).at_least(90.0))
        .column(Column::initial(96.0).at_least(84.0))
        .column(Column::initial(110.0).at_least(80.0))
        .column(Column::initial(160.0).at_least(110.0))
        .column(Column::remainder().at_least(140.0))
        .column(Column::exact(220.0))
        .header(24.0, |mut header| {
            for title in [
                "Puerto",
                "Proceso / PID",
                "Estado",
                "Origen / Pkg",
                "TCP / HTTP / App",
                "Ruta / Cmdline",
                "Acciones",
            ] {
                header.col(|ui| {
                    ui.label(RichText::new(title).color(ACCENT).strong().size(11.0));
                });
            }
        })
        .body(|body| {
            body.rows(34.0, flat_rows.len(), |mut row_ui| {
                let (group, item) = flat_rows[row_ui.index()];
                row_ui.col(|ui| {
                    ui.label(
                        RichText::new(format!(":{}", item.port.port))
                            .font(FontId::new(11.5, FontFamily::Monospace))
                            .color(TEXT)
                            .strong(),
                    );
                });
                row_ui.col(|ui| {
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new(&item.port.process_name)
                                .color(TEXT)
                                .size(11.0)
                                .strong(),
                        );
                        ui.label(
                            RichText::new(format!(
                                "PID {} @ {}",
                                item.port.identity.pid, item.port.identity.creation_time
                            ))
                            .color(TEXT_MUTED)
                            .size(9.5),
                        );
                    });
                });
                row_ui.col(|ui| {
                    pill_badge(ui, item.badge.label, item.badge.fg, item.badge.bg);
                });
                row_ui.col(|ui| {
                    ui.vertical(|ui| {
                        let mut tags = item.origin_chips.clone();
                        if let Some(pkg) = &item.monorepo_tag {
                            tags.push(pkg.clone());
                        }
                        if tags.is_empty() {
                            tags.push(group.title.clone());
                        }
                        ui.label(RichText::new(tags.join(" · ")).color(TEXT_SOFT).size(10.5));
                    });
                });
                row_ui.col(|ui| {
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new(format!("{} | {}", item.tcp_label, item.http_label))
                                .color(TEXT_SOFT)
                                .size(10.0),
                        );
                        ui.label(
                            RichText::new(item.app_health_label)
                                .color(TEXT_MUTED)
                                .size(9.5),
                        );
                    });
                });
                row_ui.col(|ui| {
                    let preview = if !item.sanitized_command.is_empty() {
                        item.sanitized_command.as_str()
                    } else if !item.source_path.is_empty() {
                        item.source_path.as_str()
                    } else {
                        "Sin ruta"
                    };
                    ui.label(
                        RichText::new(preview)
                            .font(FontId::new(10.5, FontFamily::Monospace))
                            .color(TEXT_MUTED),
                    )
                    .on_hover_text(preview);
                });
                row_ui.col(|ui| {
                    ui.horizontal(|ui| {
                        if ui
                            .add(styled_button("Open", ButtonVariant::Primary))
                            .clicked()
                        {
                            state.dispatch_command(
                                sink,
                                UiCommand::OpenInBrowser {
                                    port: item.port.port,
                                },
                            );
                        }
                        if ui
                            .add(styled_button("Copy", ButtonVariant::Ghost))
                            .clicked()
                        {
                            let url = item.port.url();
                            ui.ctx().copy_text(url.clone());
                            state.set_status(format!("Copied {url}"), false);
                        }
                        let has_launch = !item.launch_path.is_empty();
                        if ui
                            .add_enabled(has_launch, styled_button("Folder", ButtonVariant::Ghost))
                            .clicked()
                        {
                            state.dispatch_command(
                                sink,
                                UiCommand::OpenProjectFolder {
                                    path: PathBuf::from(&item.launch_path),
                                },
                            );
                        }
                        if ui
                            .add_enabled(
                                !item.port.is_forwarded(),
                                styled_button("Close", ButtonVariant::Danger),
                            )
                            .on_disabled_hover_text("Puerto reenviado por un proceso compartido")
                            .clicked()
                        {
                            state.open_close_preview_for_process(
                                item.port.identity,
                                &item.port.process_name,
                                0,
                                format!(":{} — {}", item.port.port, item.port.process_name),
                                sink,
                            );
                        }
                    });
                });
            });
        });
}

/// Renders the mandatory Close Subtree Preview Modal before emitting [`UiCommand::CloseProcessTree`].
pub fn render_close_preview_modal(
    ctx: &egui::Context,
    state: &mut UiPresentationState,
    sink: &UiCommandSink,
) {
    let Some(modal_state) = state.close_preview_modal.clone() else {
        return;
    };

    let mut cancel_requested = false;
    let mut confirm_requested = false;

    let response = Modal::new(Id::unique("close_subtree_preview_modal"))
        .frame(
            Frame::new()
                .fill(SURFACE_CARD)
                .stroke(Stroke::new(1.5, BORDER_STRONG))
                .corner_radius(CornerRadius::same(16))
                .inner_margin(Margin::same(16)),
        )
        .show(ctx, |ui| {
            ui.set_min_width(410.0);
            ui.set_max_width(580.0);

            ui.label(
                RichText::new("Vista previa obligatoria de cierre seguro")
                    .color(TEXT)
                    .size(15.5)
                    .strong(),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!("Objetivo: {}", modal_state.source_label))
                    .color(ACCENT)
                    .size(12.0),
            );
            if modal_state.awaiting_backend_tree {
                ui.label(
                    RichText::new("Consultando subárbol de procesos en segundo plano...")
                        .color(WARNING)
                        .size(11.0),
                );
            }
            ui.add_space(6.0);
            ui.label(
                RichText::new(format!(
                    "Se aplicará el protocolo de 6 pasos (revalidación de ProcessIdentity, espera elegante {} ms, pasada anti-respawn y auditoría). Memoria privada atribuida: {}.",
                    modal_state.plan.graceful_wait_ms,
                    format_bytes_binary(modal_state.plan.attributed_private_bytes_before)
                ))
                .color(TEXT_SOFT)
                .size(11.0),
            );
            ui.add_space(8.0);

            ScrollArea::vertical()
                .id_salt("close_subtree_items")
                .max_height(260.0)
                .show(ui, |ui| {
                    for (idx, item) in modal_state.plan.items.iter().enumerate() {
                        row_frame(idx).show(ui, |ui| {
                            let indent = (item.depth as f32 * 14.0).min(56.0);
                            ui.horizontal(|ui| {
                                ui.add_space(indent);
                                ui.vertical(|ui| {
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(
                                            RichText::new(&item.name)
                                                .color(TEXT)
                                                .strong()
                                                .size(12.0),
                                        );
                                        pill_badge(
                                            ui,
                                            &item.role,
                                            TEXT_SOFT,
                                            SURFACE_ELEVATED,
                                        );
                                        if item.protected {
                                            pill_badge(ui, "Protegido", UNKNOWN, UNKNOWN_DEEP);
                                        } else {
                                            pill_badge(ui, "Elegible", DANGER, DANGER_DEEP);
                                        }
                                        for p in &item.ports {
                                            port_chip(
                                                ui,
                                                &format!(":{p}"),
                                                ACCENT,
                                                ACCENT_DEEP,
                                            );
                                        }
                                    });

                                    ui.label(
                                        RichText::new(format!(
                                            "PID {} (creation {}) · {} · Privada: {}",
                                            item.identity.pid,
                                            item.identity.creation_time,
                                            graceful_method_label(item.graceful_method),
                                            format_bytes_binary(item.private_bytes)
                                        ))
                                        .color(TEXT_MUTED)
                                        .size(10.5),
                                    );
                                    if let Some(reason) = &item.protection_reason {
                                        ui.label(
                                            RichText::new(format!("Bloqueado: {reason}"))
                                                .color(WARNING)
                                                .size(10.5),
                                        );
                                    }
                                });
                            });
                        });
                        ui.add_space(4.0);
                    }
                });

            ui.add_space(10.0);
            let any_closable = modal_state
                .plan
                .items
                .iter()
                .any(|item| !item.protected && item.identity.is_verified());

            ui.horizontal(|ui| {
                if ui
                    .add(styled_button("Cancelar", ButtonVariant::Secondary))
                    .clicked()
                {
                    cancel_requested = true;
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add_enabled(
                            any_closable,
                            styled_button("Confirmar cierre seguro", ButtonVariant::Danger),
                        )
                        .clicked()
                    {
                        confirm_requested = true;
                    }
                });
            });
        });

    if response.should_close() || cancel_requested {
        state.close_preview_modal = None;
    } else if confirm_requested {
        state.confirm_close_preview(sink);
    }
}
