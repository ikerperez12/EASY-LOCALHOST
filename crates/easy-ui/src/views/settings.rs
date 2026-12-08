use easy_core::{sanitize_command_line, AuditConfig, SessionTool};
use egui::{CornerRadius, FontFamily, FontId, Frame, Margin, RichText, ScrollArea, Stroke};
use egui_extras::{Column, TableBuilder};

use crate::state::{
    hook_compatibility_badge, session_tool_label, ExtendedUiAction, UiCommandSink,
    UiPresentationState, WindowLayoutMode,
};
use crate::theme::{
    card_frame, pill_badge, row_frame, styled_button, ButtonVariant, ACCENT, ACCENT_DEEP, BORDER,
    DANGER, SURFACE_ELEVATED, TEXT, TEXT_MUTED, TEXT_SOFT, WARNING, WARNING_DEEP,
};

/// Renders View 5 — Ajustes e Instalador de Hooks.
pub fn show(ui: &mut egui::Ui, state: &mut UiPresentationState, sink: &UiCommandSink) {
    ScrollArea::vertical()
        .id_salt("settings_and_hooks_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            render_window_and_tray_settings(ui, state, sink);
            ui.add_space(8.0);
            render_security_settings(ui, state, sink);
            ui.add_space(8.0);
            render_hook_compatibility_matrix(ui, state);
            ui.add_space(8.0);
            render_hook_installer_and_diff(ui, state, sink);
            ui.add_space(8.0);
            render_rules_and_audit_section(ui, state, sink);
        });
}

fn render_security_settings(
    ui: &mut egui::Ui,
    state: &mut UiPresentationState,
    sink: &UiCommandSink,
) {
    card_frame(true, false).show(ui, |ui| {
        ui.label(RichText::new("Seguridad").color(TEXT).strong().size(13.0));
        ui.checkbox(
            &mut state.desktop_security.probe_localhost,
            "Comprobar servicios de localhost",
        )
        .on_hover_text("Al desactivarlo, solo se enumeran los puertos TCP sin conectar con ellos.");
        ui.checkbox(
            &mut state.desktop_security.query_docker,
            "Consultar el Docker local",
        )
        .on_hover_text("Permite consultar el canal local de Docker para identificar contenedores.");
        ui.checkbox(
            &mut state.desktop_security.open_project_folders,
            "Abrir carpetas de proyectos",
        )
        .on_hover_text("Admite carpetas en unidades locales sin enlaces ni redirecciones.");
        ui.checkbox(
            &mut state.desktop_security.allow_process_actions,
            "Permitir cierres y ajustes de RAM",
        )
        .on_hover_text(
            "Al desactivarlo, todavía puedes inspeccionar los procesos y ver lo que se cerraría.",
        );
        if ui
            .add(styled_button("Guardar seguridad", ButtonVariant::Primary))
            .clicked()
        {
            state.dispatch_extended(
                sink,
                ExtendedUiAction::UpdateDesktopSecurity(state.desktop_security),
            );
        }
    });
}

fn render_window_and_tray_settings(
    ui: &mut egui::Ui,
    state: &mut UiPresentationState,
    sink: &UiCommandSink,
) {
    card_frame(true, false).show(ui, |ui| {
        ui.label(
            RichText::new("Preferencias de ventana y bandeja del sistema")
                .color(TEXT)
                .strong()
                .size(13.0),
        );
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(
                &mut state.hide_to_tray_on_close,
                "Ocultar en bandeja del sistema al cerrar ventana (Salir desde el icono de bandeja)",
            );
        });
        ui.horizontal_wrapped(|ui| {
            let mut always_on_top = state.app_state.always_on_top;
            if ui
                .checkbox(&mut always_on_top, "Siempre visible encima (Pinned)")
                .changed()
            {
                state.toggle_always_on_top(sink);
            }

            let mut is_workspace = state.layout_mode == WindowLayoutMode::ExpandedWorkspace;
            if ui
                .checkbox(&mut is_workspace, "Ventana Workspace expandida (980x760)")
                .changed()
            {
                state.layout_mode = state.layout_mode.toggle();
            }
        });
    });
}

fn render_hook_compatibility_matrix(ui: &mut egui::Ui, state: &UiPresentationState) {
    card_frame(true, false).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("Matriz real de compatibilidad de Hooks")
                    .color(TEXT)
                    .strong()
                    .size(13.0),
            );
            pill_badge(ui, "Solo metadatos mínimos", ACCENT, ACCENT_DEEP);
        });
        ui.label(
            RichText::new(
                "Claude Code y Codex CLI cuentan con hooks nativos verificados. Orca y Antigravity operan vía `wrap` (Job Object) + detección pasiva sin asumir hooks nativos.",
            )
            .color(TEXT_MUTED)
            .size(10.5),
        );
        ui.add_space(6.0);

        let hooks = &state.snapshot.hooks;
        if hooks.is_empty() {
            ui.label(
                RichText::new("Sin información de hooks en el snapshot actual.")
                    .color(TEXT_SOFT)
                    .size(11.5),
            );
            return;
        }

        TableBuilder::new(ui)
            .id_salt("hook_compat_matrix_table")
            .striped(true)
            .vscroll(false)
            .column(Column::initial(120.0).at_least(100.0))
            .column(Column::initial(125.0).at_least(110.0))
            .column(Column::initial(105.0).at_least(90.0))
            .column(Column::remainder().at_least(140.0))
            .header(22.0, |mut header| {
                for label in ["Herramienta", "Compatibilidad", "Estado", "Ruta / Detalle"] {
                    header.col(|ui| {
                        ui.label(RichText::new(label).color(ACCENT).strong().size(11.0));
                    });
                }
            })
            .body(|mut body| {
                for hook in hooks {
                    let compat_badge = hook_compatibility_badge(hook.compatibility);
                    body.row(28.0, |mut row| {
                        row.col(|ui| {
                            ui.label(
                                RichText::new(session_tool_label(&hook.tool))
                                    .color(TEXT)
                                    .strong()
                                    .size(11.5),
                            );
                        });
                        row.col(|ui| {
                            pill_badge(
                                ui,
                                compat_badge.label,
                                compat_badge.fg,
                                compat_badge.bg,
                            );
                        });
                        row.col(|ui| {
                            if hook.installed {
                                pill_badge(ui, "Instalado", ACCENT, ACCENT_DEEP);
                            } else {
                                pill_badge(ui, "No configurado", TEXT_SOFT, SURFACE_ELEVATED);
                            }
                        });
                        row.col(|ui| {
                            let info = hook.hook_path.as_ref().map_or_else(
                                || hook.detail.clone(),
                                |p| format!("{} — {}", p.display(), hook.detail),
                            );
                            ui.label(RichText::new(info).color(TEXT_MUTED).size(10.5));
                        });
                    });
                }
            });
    });
}

fn render_hook_installer_and_diff(
    ui: &mut egui::Ui,
    state: &mut UiPresentationState,
    sink: &UiCommandSink,
) {
    card_frame(true, false).show(ui, |ui| {
        ui.label(
            RichText::new("Instalador Seguro de Hooks (Diff previo + Backup + Autoverificación)")
                .color(TEXT)
                .strong()
                .size(13.0),
        );
        ui.add_space(4.0);

        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Herramienta:").color(TEXT_SOFT).size(11.5));
            for (tool, label) in [
                (SessionTool::ClaudeCode, "Claude Code"),
                (SessionTool::CodexCli, "Codex CLI"),
                (SessionTool::Custom("custom".to_string()), "Custom CLI"),
            ] {
                let selected = state.selected_hook_tool == tool;
                let variant = if selected {
                    ButtonVariant::Accent
                } else {
                    ButtonVariant::Ghost
                };
                if ui.add(styled_button(label, variant)).clicked() {
                    state.selected_hook_tool = tool;
                }
            }
        });

        ui.checkbox(
            &mut state.custom_hook_repo_authorized,
            "Autorizar explícitamente edición dentro de carpetas de proyecto (.claude / .vscode)",
        );

        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            let tool = state.selected_hook_tool.clone();
            let allow_repo = state.custom_hook_repo_authorized;

            if ui
                .add(styled_button(
                    "Previsualizar Diff",
                    ButtonVariant::Secondary,
                ))
                .clicked()
            {
                state.dispatch_extended(
                    sink,
                    ExtendedUiAction::PreviewHookDiff {
                        tool: tool.clone(),
                        allow_repo_paths: allow_repo,
                    },
                );
            }

            if ui
                .add(styled_button(
                    "Instalar Hook (con backup)",
                    ButtonVariant::Primary,
                ))
                .clicked()
            {
                state.dispatch_extended(
                    sink,
                    ExtendedUiAction::InstallHook {
                        tool: tool.clone(),
                        allow_repo_paths: allow_repo,
                    },
                );
            }

            if ui
                .add(styled_button(
                    "Desinstalar / Restaurar",
                    ButtonVariant::Danger,
                ))
                .clicked()
            {
                state.dispatch_extended(sink, ExtendedUiAction::UninstallHook { tool });
            }

            if ui
                .add(styled_button("Verificar hooks", ButtonVariant::Accent))
                .clicked()
            {
                state.dispatch_extended(sink, ExtendedUiAction::VerifyHooks);
            }
        });

        if let Some(preview) = &state.hook_diff_preview {
            ui.add_space(6.0);
            Frame::new()
                .fill(SURFACE_ELEVATED)
                .stroke(Stroke::new(1.0, BORDER))
                .corner_radius(CornerRadius::same(12))
                .inner_margin(Margin::same(10))
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "Diff para {} -> {}",
                                session_tool_label(&preview.tool),
                                preview.target_path.display()
                            ))
                            .color(TEXT)
                            .strong()
                            .size(11.5),
                        );
                        if preview.requires_repo_authorization {
                            pill_badge(ui, "Ruta de repositorio", WARNING, WARNING_DEEP);
                        }
                    });
                    ui.label(
                        RichText::new(&preview.backup_note)
                            .color(TEXT_MUTED)
                            .size(10.5),
                    );
                    ui.add_space(4.0);
                    for line in &preview.diff_lines {
                        let color = if line.starts_with('+') {
                            ACCENT
                        } else if line.starts_with('-') {
                            DANGER
                        } else {
                            TEXT_SOFT
                        };
                        ui.label(
                            RichText::new(line)
                                .font(FontId::new(10.5, FontFamily::Monospace))
                                .color(color),
                        );
                    }
                });
        }

        if let Some(verify) = &state.hook_verify_report {
            ui.add_space(6.0);
            let color = if verify.ok { ACCENT } else { WARNING };
            ui.label(
                RichText::new(&verify.summary)
                    .color(color)
                    .strong()
                    .size(11.5),
            );
            for detail in &verify.details {
                ui.label(
                    RichText::new(format!("· {detail}"))
                        .color(TEXT_SOFT)
                        .size(10.5),
                );
            }
        }
    });
}

fn render_rules_and_audit_section(
    ui: &mut egui::Ui,
    state: &mut UiPresentationState,
    sink: &UiCommandSink,
) {
    card_frame(true, false).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("Reglas TOML y Visor de Auditoría Sanitizada")
                    .color(TEXT)
                    .strong()
                    .size(13.0),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add(styled_button("Actualizar log", ButtonVariant::Ghost))
                    .clicked()
                {
                    state.dispatch_extended(
                        sink,
                        ExtendedUiAction::RefreshAuditLog { max_entries: 50 },
                    );
                }
                if ui
                    .add(styled_button("Recargar reglas .toml", ButtonVariant::Secondary))
                    .clicked()
                {
                    state.dispatch_extended(sink, ExtendedUiAction::ReloadRules);
                    state.set_status("Recarga de ai-signatures.toml / background-apps.toml solicitada.", false);
                }
            });
        });

        ui.add_space(4.0);
        let mut days = state.audit_config.retention_days;
        let mut max_mb = (state.audit_config.max_file_bytes / (1024 * 1024)).max(1);
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Retención (días):").color(TEXT_SOFT).size(11.0));
            ui.add(egui::DragValue::new(&mut days).range(1..=365));
            ui.label(RichText::new("Rotación (MB):").color(TEXT_SOFT).size(11.0));
            ui.add(egui::DragValue::new(&mut max_mb).range(1..=100));

            if ui
                .add(styled_button("Aplicar retención", ButtonVariant::Ghost))
                .clicked()
            {
                let updated = AuditConfig {
                    retention_days: days,
                    max_file_bytes: max_mb.saturating_mul(1024 * 1024),
                    max_rotated_files: state.audit_config.max_rotated_files,
                };
                state.audit_config = updated;
                state.dispatch_extended(sink, ExtendedUiAction::UpdateAuditConfig(updated));
                state.set_status("Política de retención de auditoría actualizada.", false);
            } else {
                state.audit_config.retention_days = days;
                state.audit_config.max_file_bytes = max_mb.saturating_mul(1024 * 1024);
            }
        });

        ui.add_space(6.0);
        if state.audit_entries.is_empty() {
            ui.label(
                RichText::new("No hay entradas recientes cargadas en el visor de auditoría (pulsa 'Actualizar log').")
                    .color(TEXT_MUTED)
                    .size(11.0),
            );
            return;
        }

        for (idx, entry) in state.audit_entries.iter().rev().take(25).enumerate() {
            let safe_outcome = sanitize_command_line(&entry.outcome);
            let safe_detail = entry.detail.as_deref().map(sanitize_command_line);
            row_frame(idx).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(entry.timestamp.format("%Y-%m-%d %H:%M:%S UTC").to_string())
                            .font(FontId::new(10.0, FontFamily::Monospace))
                            .color(TEXT_MUTED),
                    );
                    ui.label(
                        RichText::new(format!("{:?}", entry.action))
                            .color(TEXT)
                            .size(10.5),
                    );
                    pill_badge(ui, &safe_outcome, ACCENT, ACCENT_DEEP);
                });
                if let Some(detail) = safe_detail {
                    ui.label(
                        RichText::new(detail)
                            .font(FontId::new(10.0, FontFamily::Monospace))
                            .color(TEXT_SOFT),
                    );
                }
            });
            ui.add_space(3.0);
        }
    });
}
