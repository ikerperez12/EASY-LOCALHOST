use chrono::Utc;
use easy_core::{
    BackgroundAppLevel, OrphanState, PostSessionCleanupReport, ProcessIdentity, UiCommand, UiMode,
};
use egui::{CornerRadius, Frame, Id, Margin, Modal, RichText, ScrollArea, Stroke};

use crate::state::{
    background_level_badge, format_bytes_binary, format_three_metric_summary,
    is_port_in_active_session, orphan_state_badge, port_health_badge, ExtendedUiAction,
    UiCommandSink, UiPresentationState,
};
use crate::theme::{
    card_frame, pill_badge, port_chip, row_frame, styled_button, ButtonVariant, ACCENT,
    ACCENT_DEEP, BORDER, BORDER_STRONG, DANGER, DANGER_DEEP, SURFACE_CARD, SURFACE_ELEVATED, TEXT,
    TEXT_MUTED, TEXT_SOFT, UNKNOWN, UNKNOWN_DEEP, WARNING, WARNING_DEEP,
};

/// Renders View 4 — Limpieza Post-Sesión (asistente en 3 bloques, Smart Trim y 3 métricas honestas).
pub fn show(ui: &mut egui::Ui, state: &mut UiPresentationState, sink: &UiCommandSink) {
    render_system_memory_banner(ui, state);
    ui.add_space(6.0);

    ScrollArea::vertical()
        .id_salt("cleanup_wizard_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            render_block1_orphans(ui, state);
            ui.add_space(8.0);
            render_block2_localhost(ui, state);
            ui.add_space(8.0);
            render_block3_background_apps(ui, state);
            ui.add_space(8.0);
            render_wizard_primary_action(ui, state);
            ui.add_space(10.0);
            render_smart_trim_and_level2(ui, state, sink);

            if let Some(report) = &state.last_cleanup_report {
                ui.add_space(10.0);
                render_honest_three_metric_report(ui, report, state.app_state.ui_mode);
            }
        });
}

fn render_system_memory_banner(ui: &mut egui::Ui, state: &UiPresentationState) {
    let mem = &state.snapshot.system_memory;
    Frame::new()
        .fill(SURFACE_ELEVATED)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(14))
        .inner_margin(Margin::symmetric(10, 8))
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                pill_badge(ui, "Nivel 3 · Asistente Guiado", ACCENT, ACCENT_DEEP);
                ui.label(
                    RichText::new(format!(
                        "RAM disponible en Windows: {} / {} ({}% en uso)",
                        format_bytes_binary(mem.available_physical_bytes),
                        format_bytes_binary(mem.total_physical_bytes),
                        mem.memory_load_percent
                    ))
                    .color(TEXT)
                    .strong()
                    .size(11.5),
                );
                ui.label(
                    RichText::new(format!(
                        "Commit Charge: {} / {}",
                        format_bytes_binary(mem.commit_total_bytes),
                        format_bytes_binary(mem.commit_limit_bytes)
                    ))
                    .color(TEXT_SOFT)
                    .size(11.0),
                );
            });
        });
}

fn render_block1_orphans(ui: &mut egui::Ui, state: &mut UiPresentationState) {
    let orphans = state.snapshot.orphans.clone();
    card_frame(true, false).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("Bloque 1 · Restos con cierre recomendado")
                    .color(TEXT)
                    .strong()
                    .size(13.0),
            );
            let confirmed_count = orphans
                .iter()
                .filter(|o| o.state == OrphanState::ConfirmedOrphan)
                .count();
            pill_badge(
                ui,
                &format!("{confirmed_count} recomendados"),
                DANGER,
                DANGER_DEEP,
            );
        });
        ui.label(
            RichText::new(
                "Solo los restos confirmados tras su ventana de gracia vienen preseleccionados. Los marcados 'Revisar' requieren tu clic explícito y los 'Protegidos' están bloqueados.",
            )
            .color(TEXT_MUTED)
            .size(10.5),
        );
        ui.add_space(4.0);

        if orphans.is_empty() {
            ui.label(
                RichText::new("Sin restos de sesiones IA pendientes.")
                    .color(TEXT_SOFT)
                    .size(11.5),
            );
            return;
        }

        for (idx, orphan) in orphans.iter().enumerate() {
            let key = (orphan.identity.pid, orphan.identity.creation_time);
            let badge = orphan_state_badge(orphan.state);
            let is_protected =
                orphan.state == OrphanState::Protected || !orphan.identity.is_verified();
            let mut checked = if is_protected {
                false
            } else {
                state
                    .cleanup_selection
                    .selected_orphans
                    .get(&key)
                    .copied()
                    .unwrap_or(false)
            };

            row_frame(idx).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    let resp = ui.add_enabled(
                        !is_protected,
                        egui::Checkbox::new(&mut checked, ""),
                    );
                    if resp.changed() && !is_protected {
                        state.cleanup_selection.selected_orphans.insert(key, checked);
                    }
                    let title = orphan.attribution.as_ref().map_or_else(
                        || orphan.process_name.clone(),
                        |a| format!("{} ({})", a.display_name, orphan.process_name),
                    );
                    ui.label(RichText::new(title).color(TEXT).strong().size(12.0));
                    pill_badge(ui, badge.label, badge.fg, badge.bg);
                    ui.label(
                        RichText::new(format!(
                            "PID {} · {}",
                            orphan.identity.pid,
                            format_bytes_binary(orphan.ram_bytes)
                        ))
                        .color(TEXT_MUTED)
                        .size(10.5),
                    );
                });
            });
            ui.add_space(3.0);
        }
    });
}

fn render_block2_localhost(ui: &mut egui::Ui, state: &mut UiPresentationState) {
    let ports = state.snapshot.ports.clone();
    let sessions = state.snapshot.sessions.clone();
    card_frame(true, false).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("Bloque 2 · Servidores localhost olvidados")
                    .color(TEXT)
                    .strong()
                    .size(13.0),
            );
            pill_badge(
                ui,
                &format!("{} puertos", ports.len()),
                TEXT_SOFT,
                SURFACE_ELEVATED,
            );
        });
        ui.label(
            RichText::new(
                "Los servidores vinculados a una sesión IA activa están desmarcados y protegidos. Marca solo los servidores olvidados que quieras cerrar.",
            )
            .color(TEXT_MUTED)
            .size(10.5),
        );
        ui.add_space(4.0);

        if ports.is_empty() {
            ui.label(
                RichText::new("No hay servidores localhost en ejecución.")
                    .color(TEXT_SOFT)
                    .size(11.5),
            );
            return;
        }

        for (idx, port) in ports.iter().enumerate() {
            let key = (port.port, port.identity.pid, port.identity.creation_time);
            let active_session = is_port_in_active_session(port, &sessions);
            let blocked = active_session || !port.identity.is_verified();
            let mut checked = if blocked {
                false
            } else {
                state
                    .cleanup_selection
                    .selected_ports
                    .get(&key)
                    .copied()
                    .unwrap_or(false)
            };
            let badge = port_health_badge(port.health, port.status);

            row_frame(idx).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    let resp = ui.add_enabled(!blocked, egui::Checkbox::new(&mut checked, ""));
                    if resp.changed() && !blocked {
                        state.cleanup_selection.selected_ports.insert(key, checked);
                    }
                    port_chip(ui, &format!(":{}", port.port), TEXT, SURFACE_ELEVATED);
                    ui.label(
                        RichText::new(format!("{} — {}", port.display_name(), port.process_name))
                            .color(TEXT)
                            .strong()
                            .size(12.0),
                    );
                    pill_badge(ui, badge.label, badge.fg, badge.bg);
                    if active_session {
                        pill_badge(ui, "Sesión activa asociada", ACCENT, ACCENT_DEEP);
                    }
                });
            });
            ui.add_space(3.0);
        }
    });
}

fn render_block3_background_apps(ui: &mut egui::Ui, state: &mut UiPresentationState) {
    let apps = state.snapshot.background_apps.clone();
    card_frame(true, false).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("Bloque 3 · Apps secundarias seleccionadas")
                    .color(TEXT)
                    .strong()
                    .size(13.0),
            );
            let selected_count = apps
                .iter()
                .filter(|a| a.level == BackgroundAppLevel::Selected)
                .count();
            pill_badge(
                ui,
                &format!("{selected_count} seleccionadas"),
                WARNING,
                WARNING_DEEP,
            );
        });
        ui.label(
            RichText::new(
                "Solo entran aquí las apps que marcaste explícitamente como 'Seleccionada' en Apps en segundo plano.",
            )
            .color(TEXT_MUTED)
            .size(10.5),
        );
        ui.add_space(4.0);

        let visible_apps: Vec<_> = apps
            .iter()
            .filter(|a| a.level == BackgroundAppLevel::Selected)
            .collect();

        if visible_apps.is_empty() {
            ui.label(
                RichText::new(
                    "Ninguna app secundaria está en estado 'Seleccionada' (puedes configurarlo en Apps 2º plano).",
                )
                .color(TEXT_SOFT)
                .size(11.5),
            );
            return;
        }

        for (idx, app) in visible_apps.iter().enumerate() {
            let mut checked = state
                .cleanup_selection
                .selected_bg_apps
                .get(&app.rule_id)
                .copied()
                .unwrap_or(true);
            let badge = background_level_badge(app.level);

            row_frame(idx).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    if ui.checkbox(&mut checked, "").changed() {
                        state
                            .cleanup_selection
                            .selected_bg_apps
                            .insert(app.rule_id.clone(), checked);
                    }
                    ui.label(
                        RichText::new(&app.display_name)
                            .color(TEXT)
                            .strong()
                            .size(12.0),
                    );
                    pill_badge(ui, badge.label, badge.fg, badge.bg);
                    ui.label(
                        RichText::new(format!(
                            "Privada: {} · {} procesos",
                            format_bytes_binary(app.total_private_bytes),
                            app.processes.len()
                        ))
                        .color(TEXT_MUTED)
                        .size(10.5),
                    );
                });
            });
            ui.add_space(3.0);
        }
    });
}

fn render_wizard_primary_action(ui: &mut egui::Ui, state: &mut UiPresentationState) {
    ui.horizontal_wrapped(|ui| {
        if ui
            .add(styled_button(
                "Previsualizar limpieza (dry-run)",
                ButtonVariant::Primary,
            ))
            .clicked()
        {
            state.open_cleanup_dry_run_modal(Utc::now());
        }
        ui.label(
            RichText::new(
                "Paso obligatorio: revisa cada ProcessIdentity exacto antes de confirmar el cierre.",
            )
            .color(TEXT_SOFT)
            .size(11.0),
        );
    });
}

fn render_smart_trim_and_level2(
    ui: &mut egui::Ui,
    state: &mut UiPresentationState,
    sink: &UiCommandSink,
) {
    card_frame(false, false).show(ui, |ui| {
        ui.label(
            RichText::new("Smart Trim manual (Nivel 1) y Caché avanzada (Nivel 2)")
                .color(TEXT)
                .strong()
                .size(13.0),
        );
        ui.label(
            RichText::new(
                "Honestidad técnica: EmptyWorkingSet mueve páginas inactivas del Working Set hacia listas Standby/Modified; NO crea RAM libre real y si vuelves a usar la app, Windows producirá page faults al recargarlas. Nunca se ejecuta automáticamente en bucle.",
            )
            .color(TEXT_MUTED)
            .size(10.5),
        );
        ui.add_space(6.0);

        let apps = state.snapshot.background_apps.clone();
        let selectable_for_trim: Vec<_> = apps
            .iter()
            .filter(|a| a.level != BackgroundAppLevel::Protected && !a.processes.is_empty())
            .collect();

        if selectable_for_trim.is_empty() {
            ui.label(
                RichText::new("No hay apps secundarias inactivas disponibles para Smart Trim.")
                    .color(TEXT_SOFT)
                    .size(11.0),
            );
        } else {
            for app in selectable_for_trim {
                if let Some(&first_id) = app.processes.first() {
                    let key = (first_id.pid, first_id.creation_time);
                    let mut selected = state.cleanup_selection.smart_trim_targets.contains(&key);
                    ui.horizontal_wrapped(|ui| {
                        if ui
                            .checkbox(
                                &mut selected,
                                format!(
                                    "{} (WS: {}, {} proc.)",
                                    app.display_name,
                                    format_bytes_binary(app.total_working_set_bytes),
                                    app.processes.len()
                                ),
                            )
                            .changed()
                        {
                            for id in &app.processes {
                                let k = (id.pid, id.creation_time);
                                if selected {
                                    state.cleanup_selection.smart_trim_targets.insert(k);
                                } else {
                                    state.cleanup_selection.smart_trim_targets.remove(&k);
                                }
                            }
                        }
                    });
                }
            }

            ui.add_space(4.0);
            let trim_targets: Vec<ProcessIdentity> = state
                .cleanup_selection
                .smart_trim_targets
                .iter()
                .filter_map(|(pid, ct)| ProcessIdentity::new(*pid, *ct).ok())
                .collect();
            if ui
                .add_enabled(
                    !trim_targets.is_empty(),
                    styled_button(
                        format!("Aplicar Smart Trim manual ({})", trim_targets.len()),
                        ButtonVariant::Secondary,
                    ),
                )
                .clicked()
            {
                state.dispatch_command(
                    sink,
                    UiCommand::RunSmartTrim {
                        targets: trim_targets,
                    },
                );
                state.set_status("Smart Trim manual solicitado.", false);
            }
        }

        ui.add_space(8.0);
        Frame::new()
            .fill(WARNING_DEEP)
            .stroke(Stroke::new(1.0, WARNING))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::symmetric(10, 8))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    pill_badge(ui, "Nivel 2 · Experimental (UAC)", WARNING, WARNING_DEEP);
                    ui.checkbox(
                        &mut state.cleanup_selection.level2_experimental_enabled,
                        "Habilitar limpieza experimental de caché del sistema",
                    );
                });
                ui.label(
                    RichText::new(
                        "Desactivado por defecto. Requiere elevación UAC puntual (`easy-windows::elevation`) para vaciar Standby/Modified Lists; puede provocar micro-retrasos iniciales al recargar cachés de disco y apps.",
                    )
                    .color(WARNING)
                    .size(10.5),
                );
                ui.add_space(4.0);
                if ui
                    .add_enabled(
                        state.cleanup_selection.level2_experimental_enabled,
                        styled_button("Ejecutar Nivel 2 (UAC)", ButtonVariant::Warning),
                    )
                    .clicked()
                {
                    state.dispatch_extended(sink, ExtendedUiAction::RunLevel2SystemCachePurge);
                    state.set_status(
                        "Solicitud de elevación UAC puntual para Nivel 2 enviada.",
                        false,
                    );
                }
            });
    });
}

fn render_honest_three_metric_report(
    ui: &mut egui::Ui,
    report: &PostSessionCleanupReport,
    ui_mode: UiMode,
) {
    let summary = format_three_metric_summary(&report.outcome);
    card_frame(true, true).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("Resultado de limpieza (3 métricas reales separadas)")
                    .color(ACCENT)
                    .strong()
                    .size(13.5),
            );
            pill_badge(ui, "Sin colapsar métricas", ACCENT, ACCENT_DEEP);
        });
        ui.add_space(6.0);

        ui.columns(3, |cols| {
            render_metric_box(
                &mut cols[0],
                "1. Memoria privada atribuida a procesos cerrados",
                &summary.attributed_private_value,
                "Medida justo antes del cierre de procesos objetivo",
                ACCENT,
            );
            let avail_color = if report.outcome.system_available_delta_bytes >= 0 {
                ACCENT
            } else {
                WARNING
            };
            render_metric_box(
                &mut cols[1],
                "2. Variación en RAM disponible del sistema",
                &summary.available_ram_delta_value,
                "Delta global en Windows (puede variar por actividad paralela)",
                avail_color,
            );
            let commit_color = if report.outcome.system_commit_delta_bytes <= 0 {
                ACCENT
            } else {
                WARNING
            };
            render_metric_box(
                &mut cols[2],
                "3. Variación en Commit Charge del sistema",
                &summary.commit_charge_delta_value,
                "Cambio global de memoria comprometida (negativo = menor carga)",
                commit_color,
            );
        });

        ui.add_space(6.0);
        ui.label(
            RichText::new(&summary.system_note)
                .color(TEXT_SOFT)
                .size(11.0),
        );

        if ui_mode == UiMode::Technical {
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!(
                    "Avail antes: {} -> después: {} | Commit antes: {} -> después: {} | Árboles cerrados: {} huérfanos, {} apps, {} trims",
                    format_bytes_binary(report.system_before.available_physical_bytes),
                    format_bytes_binary(report.system_after.available_physical_bytes),
                    format_bytes_binary(report.system_before.commit_total_bytes),
                    format_bytes_binary(report.system_after.commit_total_bytes),
                    report.closed_orphans.len(),
                    report.closed_background_apps.len(),
                    report.trim_outcomes.len()
                ))
                .color(TEXT_MUTED)
                .size(10.5),
            );
        }
    });
}

fn render_metric_box(
    ui: &mut egui::Ui,
    title: &str,
    value: &str,
    caption: &str,
    value_color: egui::Color32,
) {
    Frame::new()
        .fill(SURFACE_ELEVATED)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            ui.label(RichText::new(title).color(TEXT_SOFT).size(11.0));
            ui.add_space(4.0);
            ui.label(RichText::new(value).color(value_color).size(16.0).strong());
            ui.add_space(2.0);
            ui.label(RichText::new(caption).color(TEXT_MUTED).size(9.5));
        });
}

/// Renders the mandatory `dry-run` preview modal before executing Post-Session Cleanup.
pub fn render_cleanup_dry_run_modal(
    ctx: &egui::Context,
    state: &mut UiPresentationState,
    sink: &UiCommandSink,
) {
    let Some(preview) = state.cleanup_dry_run_modal.clone() else {
        return;
    };

    let mut cancel = false;
    let mut confirm = false;

    let response = Modal::new(Id::unique("cleanup_dry_run_preview_modal"))
        .frame(
            Frame::new()
                .fill(SURFACE_CARD)
                .stroke(Stroke::new(1.5, BORDER_STRONG))
                .corner_radius(CornerRadius::same(16))
                .inner_margin(Margin::same(16)),
        )
        .show(ctx, |ui| {
            ui.set_min_width(430.0);
            ui.set_max_width(620.0);

            ui.label(
                RichText::new("Vista previa obligatoria (dry-run) — Limpieza Post-Sesión")
                    .color(TEXT)
                    .size(15.5)
                    .strong(),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!(
                    "Procesos objetivo: {} | Protegidos omitidos: {} | Smart Trim: {} | Privada atribuida estimada: {}",
                    preview.executable_target_count,
                    preview.protected_skipped_count,
                    preview.smart_trim_count,
                    format_bytes_binary(preview.estimated_attributed_private_bytes)
                ))
                .color(ACCENT)
                .size(11.5),
            );
            ui.add_space(8.0);

            if preview.items.is_empty() && preview.smart_trim_count == 0 {
                ui.label(
                    RichText::new("No hay procesos ni acciones seleccionadas en los 3 bloques.")
                        .color(TEXT_SOFT)
                        .size(12.0),
                );
            } else {
                ScrollArea::vertical()
                    .id_salt("cleanup_dry_run_items")
                    .max_height(260.0)
                    .show(ui, |ui| {
                        for (idx, item) in preview.items.iter().enumerate() {
                            row_frame(idx).show(ui, |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    pill_badge(
                                        ui,
                                        item.block_name,
                                        TEXT_SOFT,
                                        SURFACE_ELEVATED,
                                    );
                                    ui.label(
                                        RichText::new(&item.display_name)
                                            .color(TEXT)
                                            .strong()
                                            .size(12.0),
                                    );
                                    pill_badge(ui, item.badge.label, item.badge.fg, item.badge.bg);
                                    if item.blocked_protected {
                                        pill_badge(ui, "Omitido", UNKNOWN, UNKNOWN_DEEP);
                                    }
                                });
                                ui.label(
                                    RichText::new(format!(
                                        "PID {} (creation {}) · Privada: {}",
                                        item.identity.pid,
                                        item.identity.creation_time,
                                        format_bytes_binary(item.private_bytes)
                                    ))
                                    .color(TEXT_MUTED)
                                    .size(10.5),
                                );
                                if let Some(warn) = &item.warning {
                                    ui.label(
                                        RichText::new(warn).color(WARNING).size(10.5),
                                    );
                                }
                            });
                            ui.add_space(4.0);
                        }
                    });
            }

            ui.add_space(10.0);
            let can_execute =
                preview.executable_target_count > 0 || preview.smart_trim_count > 0;
            ui.horizontal(|ui| {
                if ui
                    .add(styled_button("Cancelar", ButtonVariant::Secondary))
                    .clicked()
                {
                    cancel = true;
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add_enabled(
                            can_execute,
                            styled_button("Confirmar limpieza segura", ButtonVariant::Danger),
                        )
                        .clicked()
                    {
                        confirm = true;
                    }
                });
            });
        });

    if response.should_close() || cancel {
        state.cleanup_dry_run_modal = None;
        state.pending_cleanup_plan = None;
    } else if confirm {
        state.confirm_cleanup_execution(sink);
    }
}
