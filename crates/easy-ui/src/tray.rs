use std::sync::{mpsc, Arc};

use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

use crate::error::{UiError, UiResult};
use crate::theme::decode_embedded_icon;

/// Stable Windows shell notification icon GUID for EASY-LOCALHOST.
const EASY_LOCALHOST_TRAY_GUID: u128 = 0x4541_5359_4C4F_4341_4C48_4F53_5454_5241;

/// High-level semantic action emitted from the Windows system tray or its context menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    ToggleShowHide,
    RefreshNow,
    OpenPostSessionCleanup,
    Quit,
}

/// Captured `muda::MenuId` identifiers for deterministic tray menu routing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayMenuIds {
    pub toggle_show_hide: MenuId,
    pub refresh_now: MenuId,
    pub open_cleanup: MenuId,
    pub quit: MenuId,
}

/// Maps an activated tray menu item ID to its [`TrayAction`].
pub fn resolve_menu_action(ids: &TrayMenuIds, menu_id: &MenuId) -> Option<TrayAction> {
    if menu_id == &ids.toggle_show_hide {
        Some(TrayAction::ToggleShowHide)
    } else if menu_id == &ids.refresh_now {
        Some(TrayAction::RefreshNow)
    } else if menu_id == &ids.open_cleanup {
        Some(TrayAction::OpenPostSessionCleanup)
    } else if menu_id == &ids.quit {
        Some(TrayAction::Quit)
    } else {
        None
    }
}

/// Maps a tray icon click/double-click event to [`TrayAction`], ignoring hover/move noise.
pub fn resolve_tray_icon_action(event: &TrayIconEvent) -> Option<TrayAction> {
    match event {
        TrayIconEvent::Click {
            button: MouseButton::Left,
            button_state: MouseButtonState::Up,
            ..
        }
        | TrayIconEvent::DoubleClick {
            button: MouseButton::Left,
            ..
        } => Some(TrayAction::ToggleShowHide),
        _ => None,
    }
}

/// Holds the active Windows system tray icon, menu identifiers, and non-blocking event channel.
pub struct TrayController {
    tray_icon: TrayIcon,
    menu_ids: TrayMenuIds,
    action_rx: mpsc::Receiver<TrayAction>,
}

impl TrayController {
    /// Creates the system tray icon (`Mostrar / Ocultar`, `Refrescar ahora`,
    /// `Limpieza Post-Sesión`, `Salir`) and hooks event wakeups into `egui::Context`.
    pub fn try_new(ctx: &egui::Context, tooltip: &str) -> UiResult<Self> {
        let decoded = decode_embedded_icon()?;
        let tray_rgba =
            Icon::from_rgba(decoded.rgba, decoded.width, decoded.height).map_err(|err| {
                UiError::TrayInit {
                    reason: err.to_string(),
                }
            })?;

        let toggle_item = MenuItem::new("Mostrar / Ocultar", true, None);
        let refresh_item = MenuItem::new("Refrescar ahora", true, None);
        let cleanup_item = MenuItem::new("Limpieza Post-Sesión", true, None);
        let separator = PredefinedMenuItem::separator();
        let quit_item = MenuItem::new("Salir", true, None);

        let menu_ids = TrayMenuIds {
            toggle_show_hide: toggle_item.id().clone(),
            refresh_now: refresh_item.id().clone(),
            open_cleanup: cleanup_item.id().clone(),
            quit: quit_item.id().clone(),
        };

        let menu = Menu::with_items(&[
            &toggle_item,
            &refresh_item,
            &cleanup_item,
            &separator,
            &quit_item,
        ])
        .map_err(|err| UiError::TrayMenu {
            reason: err.to_string(),
        })?;

        let (action_tx, action_rx) = mpsc::channel();
        install_tray_wakeups(ctx.clone(), menu_ids.clone(), action_tx);

        let tray_icon = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip(tooltip)
            .with_icon(tray_rgba)
            .with_menu_on_left_click(false)
            .with_menu_on_right_click(true)
            .with_guid(EASY_LOCALHOST_TRAY_GUID)
            .build()
            .map_err(|err| UiError::TrayInit {
                reason: err.to_string(),
            })?;

        Ok(Self {
            tray_icon,
            menu_ids,
            action_rx,
        })
    }

    /// Returns the registered menu IDs for inspection.
    pub fn menu_ids(&self) -> &TrayMenuIds {
        &self.menu_ids
    }

    /// Drains all pending tray actions without blocking the GUI thread.
    pub fn drain_actions(&self) -> Vec<TrayAction> {
        let mut actions = Vec::new();
        while let Ok(action) = self.action_rx.try_recv() {
            actions.push(action);
        }
        actions
    }

    /// Updates the tray tooltip text in response to new snapshot metrics.
    pub fn update_tooltip(&self, tooltip: &str) {
        let _ = self.tray_icon.set_tooltip(Some(tooltip));
    }
}

fn install_tray_wakeups(
    ctx: egui::Context,
    menu_ids: TrayMenuIds,
    action_tx: mpsc::Sender<TrayAction>,
) {
    let menu_tx = action_tx.clone();
    let menu_ctx = ctx.clone();
    let _ = MenuEvent::set_event_handler(Some(Arc::new(move |event: MenuEvent| {
        if let Some(action) = resolve_menu_action(&menu_ids, event.id()) {
            let _ = menu_tx.send(action);
            menu_ctx.request_repaint();
        }
    })));

    let icon_tx = action_tx;
    let icon_ctx = ctx;
    TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
        if let Some(action) = resolve_tray_icon_action(&event) {
            let _ = icon_tx.send(action);
            icon_ctx.request_repaint();
        }
    }));
}
