use std::collections::BTreeMap;
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use easy_core::{
    sanitize_command_line, AiSession, OrphanCandidate, OrphanState, SessionLifecycleState,
    SessionTool, UiCommand, UiMode,
};
use egui::{
    CornerRadius, FontFamily, FontId, Frame, Margin, RichText, ScrollArea, Stroke, TextEdit,
};

use crate::state::{
    format_bytes_binary, format_relative_age, human_confidence_label, orphan_state_badge,
    session_source_label, session_state_badge, session_tool_label, UiCommandSink,
    UiPresentationState,
};
use crate::theme::{
    card_frame, pill_badge, port_chip, row_frame, styled_button, ButtonVariant, ACCENT,
    ACCENT_DEEP, BORDER, SURFACE_CARD, SURFACE_ELEVATED, SURFACE_TINT, TEXT, TEXT_MUTED, TEXT_SOFT,
    WARNING, WARNING_DEEP,
};

/// Renders View 2 — Sesiones de IA y Restos.
pub fn show(ui: &mut egui::Ui, state: &mut UiPresentationState, sink: &UiCommandSink) {
    render_header_toolbar(ui, state, sink);
    ui.add_space(6.0);

    let now = Utc::now();
    let sessions = state.snapshot.sessions.clone();
    let orphans = state.snapshot.orphans.clone();
    let query = state.sessions_filter.trim().to_ascii_lowercase();

    let filtered_sessions: Vec<AiSession> = sessions
        .into_iter()
        .filter(|s| session_matches_filter(s, &query))
        .collect();
    let filtered_orphans: Vec<OrphanCandidate> = orphans
        .into_iter()
        .filter(|o| orphan_matches_filter(o, &query))
        .collect();

    if filtered_sessions.is_empty() && filtered_orphans.is_empty() {
        render_empty_sessions(ui, !query.is_empty());
        return;
    }

    ScrollArea::vertical()
        .id_salt("sessions_and_orphans_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            render_grouped_sessions(ui, state, sink, &filtered_sessions, &filtered_orphans, now);
            render_unmatched_orphans(ui, state, sink, &filtered_sessions, &filtered_orphans, now);
        });
}

fn render_header_toolbar(
    ui: &mut egui::Ui,
    state: &mut UiPresentationState,
    sink: &UiCommandSink,
) {
    Frame::new()
        .fill(SURFACE_ELEVATED)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(14))
        .inner_margin(Margin::symmetric(10, 8))
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                let active_count = state
                    .snapshot
                    .sessions
                    .iter()
                    .filter(|s| s.state == SessionLifecycleState::Active)
                    .count();
                let remnant_count = state.snapshot.orphans.len();
                let confirmed_count = state
                    .snapshot
                    .orphans
                    .iter()
                    .filter(|o| o.state == OrphanState::ConfirmedOrphan)
                    .count();

                ui.label(
                    RichText::new(format!(
                        "{} sesiones ({} activas) · {} restos ({} cierre recomendado)",
                        state.snapshot.sessions.len(),
                        active_count,
                        remnant_count,
                        confirmed_count
                    ))
                    .color(TEXT)
                    .strong()
                    .size(12.0),
                );

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add(styled_button("Ir a Limpieza Post-Sesión", ButtonVariant::Accent))
                        .clicked()
                    {
                        state.active_view = crate::state::ActiveView::Cleanup;
                    }
                    if ui
                        .add(styled_button("Refrescar", ButtonVariant::Ghost))
                        .clicked()
                    {
                        state.request_refresh_now(sink);
                    }
                });
            });

            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.add_sized(
                    [260.0, 26.0],
                    TextEdit::singleline(&mut state.sessions_filter)
                        .hint_text("Filtrar herramienta, carpeta, sesión, PID..."),
                );
                ui.label(
                    RichText::new(
                        "Clasificación conservadora: nunca por ejecutable genérico solo; ventana de gracia desde event_detected_at.",
                    )
                    .color(TEXT_MUTED)
                    .size(10.5),
                );
            });
        });
}

fn session_matches_filter(session: &AiSession, query: &str) -> bool {
    if query.is_empty() {
        return true;
    }
    let tool = session_tool_label(&session.tool).to_ascii_lowercase();
    let id = session.id.as_str().to_ascii_lowercase();
    let workspace = session
        .workspace_root
        .as_ref()
        .map(|p| p.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let pid_match = session
        .root_identity
        .is_some_and(|id| id.pid.to_string().contains(query));
    tool.contains(query) || id.contains(query) || workspace.contains(query) || pid_match
}

fn orphan_matches_filter(orphan: &OrphanCandidate, query: &str) -> bool {
    if query.is_empty() {
        return true;
    }
    let attr_tool = orphan
        .attribution
        .as_ref()
        .map(|a| format!("{} {}", a.tool_id, a.display_name).to_ascii_lowercase())
        .unwrap_or_default();
    orphan.process_name.to_ascii_lowercase().contains(query)
        || orphan.reason.to_ascii_lowercase().contains(query)
        || orphan.identity.pid.to_string().contains(query)
        || attr_tool.contains(query)
}

fn render_empty_sessions(ui: &mut egui::Ui, filtered_out: bool) {
    ui.add_space(14.0);
    Frame::new()
        .fill(SURFACE_CARD)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(18))
        .inner_margin(Margin::symmetric(20, 22))
        .show(ui, |ui| {
            ui.vertical_centered(|ui| {
                let heading = if filtered_out {
                    "Sin sesiones ni restos para este filtro"
                } else {
                    "No hay sesiones de IA ni restos pendientes detectados"
                };
                let body = if filtered_out {
                    "Prueba otra búsqueda para ver Claude Code, Codex CLI, Orca, Antigravity o servidores MCP."
                } else {
                    "Cuando inicies Claude Code, Codex CLI, Orca, Antigravity o un entorno MCP/dev aparecerán agrupados aquí."
                };
                ui.label(RichText::new(heading).color(TEXT).size(15.0).strong());
                ui.add_space(4.0);
                ui.label(RichText::new(body).color(TEXT_MUTED).size(12.0));
            });
        });
}

fn tool_group_bucket(tool: &SessionTool) -> (&'static str, u8) {
    match tool {
        SessionTool::ClaudeCode => ("Claude Code", 0),
        SessionTool::CodexCli => ("Codex CLI", 1),
        SessionTool::Orca => ("Orca", 2),
        SessionTool::Antigravity => ("Antigravity", 3),
        SessionTool::VsCodeCursor => ("VS Code / Cursor", 4),
        SessionTool::Custom(_) => ("MCP / Runtimes & Custom", 5),
    }
}

fn render_grouped_sessions(
    ui: &mut egui::Ui,
    state: &mut UiPresentationState,
    sink: &UiCommandSink,
    sessions: &[AiSession],
    orphans: &[OrphanCandidate],
    now: DateTime<Utc>,
) {
    let mut buckets: BTreeMap<(u8, String), Vec<&AiSession>> = BTreeMap::new();
    for s in sessions {
        let (label, rank) = tool_group_bucket(&s.tool);
        buckets
            .entry((rank, label.to_string()))
            .or_default()
            .push(s);
    }

    for ((_, group_label), group_sessions) in buckets {
        ui.label(
            RichText::new(&group_label)
                .color(ACCENT)
                .size(13.0)
                .strong(),
        );
        ui.add_space(4.0);

        for session in group_sessions {
            let related_orphans: Vec<&OrphanCandidate> = orphans
                .iter()
                .filter(|o| {
                    o.attribution
                        .as_ref()
                        .and_then(|a| a.session_id.as_ref())
                        == Some(&session.id)
                        || session.tracked_children.contains(&o.identity)
                })
                .collect();

            render_session_card(ui, state, sink, session, &related_orphans, now);
            ui.add_space(6.0);
        }
        ui.add_space(6.0);
    }
}

fn render_session_card(
    ui: &mut egui::Ui,
    state: &mut UiPresentationState,
    sink: &UiCommandSink,
    session: &AiSession,
    related_orphans: &[&OrphanCandidate],
    now: DateTime<Utc>,
) {
    let badge = session_state_badge(session.state);
    let session_key = session.id.as_str().to_string();
    let global_tech = state.app_state.ui_mode == UiMode::Technical;
    let details_open =
        global_tech || state.expanded_session_details.contains(&session_key);
    let total_remnant_ram: u64 = related_orphans
        .iter()
        .map(|o| o.ram_bytes)
        .fold(0u64, u64::saturating_add);

    card_frame(
        details_open,
        session.state == SessionLifecycleState::Active,
    )
    .show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(session_tool_label(&session.tool))
                    .color(TEXT)
                    .size(13.5)
                    .strong(),
            );
            pill_badge(ui, badge.label, badge.fg, badge.bg);
            pill_badge(
                ui,
                session_source_label(session.source),
                TEXT_SOFT,
                SURFACE_TINT,
            );
            for p in session.associated_ports.iter().take(4) {
                port_chip(ui, &format!(":{p}"), ACCENT, ACCENT_DEEP);
            }
        });

        let workspace = session.workspace_root.as_ref().map_or_else(
            || "Carpeta de trabajo no resuelta".to_string(),
            |p| format!("Carpeta: {}", p.display()),
        );
        let timing = match session.ended_at {
            Some(ended) => format!("Sesión cerrada {}", format_relative_age(ended, now)),
            None => format!("Iniciada {}", format_relative_age(session.started_at, now)),
        };

        let mut summary_parts = vec![workspace, timing];
        if !related_orphans.is_empty() {
            summary_parts.push(format!(
                "{} restos ({} atribuidos)",
                related_orphans.len(),
                format_bytes_binary(total_remnant_ram)
            ));
        } else if !session.tracked_children.is_empty() {
            summary_parts.push(format!("{} subprocesos seguidos", session.tracked_children.len()));
        }
        ui.label(
            RichText::new(summary_parts.join(" · "))
                .color(TEXT_SOFT)
                .size(11.5),
        );

        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            let toggle_text = if details_open {
                "Ocultar detalles técnicos ▴"
            } else {
                "Ver detalles técnicos ▾"
            };
            if ui
                .add_enabled(
                    !global_tech,
                    styled_button(toggle_text, ButtonVariant::Ghost),
                )
                .clicked()
            {
                if state.expanded_session_details.contains(&session_key) {
                    state.expanded_session_details.remove(&session_key);
                } else {
                    state.expanded_session_details.insert(session_key.clone());
                }
            }

            if let Some(workspace_path) = &session.workspace_root {
                if ui
                    .add(styled_button("Carpeta", ButtonVariant::Ghost))
                    .clicked()
                {
                    state.dispatch_command(
                        sink,
                        UiCommand::OpenProjectFolder {
                            path: PathBuf::from(workspace_path),
                        },
                    );
                }
            }
        });

        if details_open {
            ui.add_space(4.0);
            Frame::new()
                .fill(SURFACE_ELEVATED)
                .stroke(Stroke::new(1.0, BORDER))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::symmetric(10, 8))
                .show(ui, |ui| {
                    let root_str = session.root_identity.map_or_else(
                        || "Sin proceso raíz vivo".to_string(),
                        |id| format!("PID {} (CreationTime {})", id.pid, id.creation_time),
                    );
                    let job_str = session
                        .job_object_name
                        .as_deref()
                        .unwrap_or("Sin Job Object asignado");
                    ui.label(
                        RichText::new(format!(
                            "SessionId: {} | Raíz: {} | Job/Hook: {}",
                            session.id, root_str, job_str
                        ))
                        .font(FontId::new(10.5, FontFamily::Monospace))
                        .color(TEXT_MUTED),
                    );
                    ui.label(
                        RichText::new(format!(
                            "Último latido: {} | Hijos registrados: {}",
                            session.last_seen_at.format("%H:%M:%S UTC"),
                            session.tracked_children.len()
                        ))
                        .color(TEXT_MUTED)
                        .size(10.5),
                    );
                });
        }

        if !related_orphans.is_empty() {
            ui.add_space(6.0);
            for (idx, orphan) in related_orphans.iter().enumerate() {
                let parent_pid = session.root_identity.map(|id| id.pid);
                render_orphan_row(ui, idx, orphan, parent_pid, state, sink, now);
                ui.add_space(4.0);
            }
        }
    });
}

fn render_unmatched_orphans(
    ui: &mut egui::Ui,
    state: &mut UiPresentationState,
    sink: &UiCommandSink,
    sessions: &[AiSession],
    orphans: &[OrphanCandidate],
    now: DateTime<Utc>,
) {
    let unmatched: Vec<&OrphanCandidate> = orphans
        .iter()
        .filter(|orphan| {
            !sessions.iter().any(|s| {
                orphan
                    .attribution
                    .as_ref()
                    .and_then(|a| a.session_id.as_ref())
                    == Some(&s.id)
                    || s.tracked_children.contains(&orphan.identity)
            })
        })
        .collect();

    if unmatched.is_empty() {
        return;
    }

    let mut by_category: BTreeMap<String, Vec<&OrphanCandidate>> = BTreeMap::new();
    for orphan in unmatched {
        let label = orphan.attribution.as_ref().map_or_else(
            || "Procesos y runtimes dev sin sesión vinculada".to_string(),
            |attr| match attr.category.as_str() {
                "mcp" => "Servidores MCP (stdio)".to_string(),
                "lsp" => "Servidores LSP".to_string(),
                "dev_runtime" | "bundler" => "Runtimes y bundlers de desarrollo".to_string(),
                _ => attr.display_name.clone(),
            },
        );
        by_category.entry(label).or_default().push(orphan);
    }

    for (heading, items) in by_category {
        ui.label(RichText::new(&heading).color(WARNING).size(13.0).strong());
        ui.add_space(4.0);
        for (idx, orphan) in items.into_iter().enumerate() {
            render_orphan_row(ui, idx, orphan, None, state, sink, now);
            ui.add_space(4.0);
        }
        ui.add_space(6.0);
    }
}

fn render_orphan_row(
    ui: &mut egui::Ui,
    row_index: usize,
    orphan: &OrphanCandidate,
    linked_ppid: Option<u32>,
    state: &mut UiPresentationState,
    sink: &UiCommandSink,
    now: DateTime<Utc>,
) {
    let badge = orphan_state_badge(orphan.state);
    let key = (orphan.identity.pid, orphan.identity.creation_time);
    let global_tech = state.app_state.ui_mode == UiMode::Technical;
    let details_open = global_tech || state.expanded_orphan_details.contains(&key);
    let confidence_pct = (orphan.confidence.clamp(0.0, 1.0) * 100.0).round() as u32;
    let conf_word = human_confidence_label(orphan.confidence);
    let title = orphan.attribution.as_ref().map_or_else(
        || format!("Proceso residual · {}", orphan.process_name),
        |a| format!("Resto de {} · {}", a.display_name, orphan.process_name),
    );

    row_frame(row_index).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(&title).color(TEXT).strong().size(12.5));
            pill_badge(ui, badge.label, badge.fg, badge.bg);
            pill_badge(
                ui,
                &format!("Confianza: {conf_word} ({confidence_pct}%)"),
                TEXT_SOFT,
                SURFACE_ELEVATED,
            );
            if orphan.peb_read_degraded {
                pill_badge(ui, "PEB degradado", WARNING, WARNING_DEEP);
            }
        });

        let grace_left = orphan.grace_remaining_secs_at(now);
        let grace_text = if grace_left == 0 {
            format!(
                "Detectado {} · ventana de gracia completada",
                format_relative_age(orphan.event_detected_at, now)
            )
        } else {
            format!(
                "Detectado {} · en ventana de gracia ({grace_left} s restantes)",
                format_relative_age(orphan.event_detected_at, now)
            )
        };

        ui.label(
            RichText::new(format!(
                "{} · Memoria atribuida: {}",
                grace_text,
                format_bytes_binary(orphan.ram_bytes)
            ))
            .color(TEXT_SOFT)
            .size(11.0),
        );

        let mut evidence_items = orphan.evidence.clone();
        if let Some(attr) = &orphan.attribution {
            for r in &attr.reasons {
                if !evidence_items.contains(r) {
                    evidence_items.push(r.clone());
                }
            }
        }
        let motive_text = if evidence_items.is_empty() {
            orphan.reason.clone()
        } else {
            evidence_items.join(" + ")
        };
        ui.label(
            RichText::new(format!("Motivo: {motive_text}"))
                .color(TEXT_MUTED)
                .size(11.0),
        );

        if let Some(cpu) = orphan.cpu_percent {
            ui.label(
                RichText::new(format!(
                    "Contexto CPU: {cpu:.1}% (solo informativo; no demuestra que sea huérfano)"
                ))
                .color(TEXT_MUTED)
                .size(10.0),
            );
        }

        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            let can_close = orphan.state != OrphanState::Protected && orphan.identity.is_verified();
            let close_label = if orphan.state == OrphanState::Protected {
                "Protegido"
            } else {
                "Cerrar resto..."
            };
            if ui
                .add_enabled(can_close, styled_button(close_label, ButtonVariant::Danger))
                .clicked()
            {
                state.open_close_preview_for_process(
                    orphan.identity,
                    &orphan.process_name,
                    orphan.ram_bytes,
                    title.clone(),
                    sink,
                );
            }

            let toggle_text = if details_open {
                "Ocultar detalles técnicos ▴"
            } else {
                "Ver detalles técnicos ▾"
            };
            if ui
                .add_enabled(
                    !global_tech,
                    styled_button(toggle_text, ButtonVariant::Ghost),
                )
                .clicked()
            {
                if state.expanded_orphan_details.contains(&key) {
                    state.expanded_orphan_details.remove(&key);
                } else {
                    state.expanded_orphan_details.insert(key);
                }
            }
        });

        if details_open {
            ui.add_space(4.0);
            Frame::new()
                .fill(SURFACE_ELEVATED)
                .stroke(Stroke::new(1.0, BORDER))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::symmetric(8, 6))
                .show(ui, |ui| {
                    let ppid_str = linked_ppid.map_or_else(
                        || "No disponible / padre desaparecido".to_string(),
                        |p| p.to_string(),
                    );
                    let exe_str = orphan
                        .exe_path
                        .as_ref()
                        .map_or_else(|| "Desconocido".to_string(), |p| p.display().to_string());
                    let cmd_str = orphan.command_line.as_deref().map_or_else(
                        || "No disponible (PEB restringido)".to_string(),
                        sanitize_command_line,
                    );

                    ui.label(
                        RichText::new(format!(
                            "PID: {} | PPID: {} | CreationTime: {}",
                            orphan.identity.pid, ppid_str, orphan.identity.creation_time
                        ))
                        .font(FontId::new(10.5, FontFamily::Monospace))
                        .color(TEXT_SOFT),
                    );
                    ui.label(
                        RichText::new(format!(
                            "Private/Ram: {} | PEB degradado: {} | Detectado: {}",
                            format_bytes_binary(orphan.ram_bytes),
                            orphan.peb_read_degraded,
                            orphan.event_detected_at.format("%H:%M:%S UTC")
                        ))
                        .color(TEXT_MUTED)
                        .size(10.5),
                    );
                    ui.label(
                        RichText::new(format!("Exe: {exe_str}"))
                            .font(FontId::new(10.0, FontFamily::Monospace))
                            .color(TEXT_MUTED),
                    );
                    ui.label(
                        RichText::new(format!("CmdLine (sanitizada): {cmd_str}"))
                            .font(FontId::new(10.0, FontFamily::Monospace))
                            .color(TEXT_MUTED),
                    );
                });
        }
    });
}
