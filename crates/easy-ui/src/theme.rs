use egui::{
    Color32, CornerRadius, FontFamily, FontId, Frame, Margin, Pos2, RichText, Stroke, TextStyle,
    Vec2, Visuals,
};

use crate::error::{UiError, UiResult};

/// Embedded application icon (`assets/icon.png`) compiled directly into the binary
/// so the GUI thread never performs runtime disk I/O to load branding assets.
pub const EMBEDDED_ICON_PNG: &[u8] = include_bytes!("../../../assets/icon.png");

/// Compact floating window geometry matching Easy Localhost v3.0.4 ergonomics.
pub const DEFAULT_COMPACT_SIZE: Vec2 = Vec2::new(540.0, 720.0);
/// Expanded workspace geometry for AI sessions, cleanup wizard, and hook diff previews.
pub const DEFAULT_EXPANDED_SIZE: Vec2 = Vec2::new(980.0, 760.0);
/// Minimum window dimensions matching `PAR-UI-03` (`minsize(460, 520)`).
pub const MIN_WINDOW_SIZE: Vec2 = Vec2::new(460.0, 520.0);
/// Top-right docking screen margin in logical points (`margin = 18px`).
pub const DOCK_MARGIN_PX: f32 = 18.0;

// Exact v3.0.4 Graphite/Lime Color Palette (PAR-UI-01)
pub const CANVAS_HEX: &str = "#000000";
pub const SURFACE_HEX: &str = "#0C0F12";
pub const SURFACE_ELEVATED_HEX: &str = "#13181E";
pub const SURFACE_CARD_HEX: &str = "#171D24";
pub const SURFACE_ROW_HEX: &str = "#1C232B";
pub const SURFACE_ROW_ALT_HEX: &str = "#181F27";
pub const SURFACE_TINT_HEX: &str = "#202833";
pub const BORDER_HEX: &str = "#2A333D";
pub const BORDER_STRONG_HEX: &str = "#3A4652";
pub const TEXT_HEX: &str = "#F3F6F8";
pub const TEXT_SOFT_HEX: &str = "#A6B1BC";
pub const TEXT_MUTED_HEX: &str = "#7D8996";
pub const ACCENT_HEX: &str = "#C7F36B";
pub const ACCENT_HOVER_HEX: &str = "#D9FF90";
pub const ACCENT_DEEP_HEX: &str = "#253116";
pub const WARNING_HEX: &str = "#D6A85F";
pub const WARNING_DEEP_HEX: &str = "#2C2417";
pub const DANGER_HEX: &str = "#D96B5F";
pub const DANGER_DEEP_HEX: &str = "#2C1918";
pub const UNKNOWN_HEX: &str = "#5D6873";
pub const UNKNOWN_DEEP_HEX: &str = "#161C22";

pub const CANVAS: Color32 = Color32::from_rgb(0x00, 0x00, 0x00);
pub const SURFACE: Color32 = Color32::from_rgb(0x0C, 0x0F, 0x12);
pub const SURFACE_ELEVATED: Color32 = Color32::from_rgb(0x13, 0x18, 0x1E);
pub const SURFACE_CARD: Color32 = Color32::from_rgb(0x17, 0x1D, 0x24);
pub const SURFACE_ROW: Color32 = Color32::from_rgb(0x1C, 0x23, 0x2B);
pub const SURFACE_ROW_ALT: Color32 = Color32::from_rgb(0x18, 0x1F, 0x27);
pub const SURFACE_TINT: Color32 = Color32::from_rgb(0x20, 0x28, 0x33);
pub const BORDER: Color32 = Color32::from_rgb(0x2A, 0x33, 0x3D);
pub const BORDER_STRONG: Color32 = Color32::from_rgb(0x3A, 0x46, 0x52);
pub const TEXT: Color32 = Color32::from_rgb(0xF3, 0xF6, 0xF8);
pub const TEXT_SOFT: Color32 = Color32::from_rgb(0xA6, 0xB1, 0xBC);
pub const TEXT_MUTED: Color32 = Color32::from_rgb(0x7D, 0x89, 0x96);
pub const ACCENT: Color32 = Color32::from_rgb(0xC7, 0xF3, 0x6B);
pub const ACCENT_HOVER: Color32 = Color32::from_rgb(0xD9, 0xFF, 0x90);
pub const ACCENT_DEEP: Color32 = Color32::from_rgb(0x25, 0x31, 0x16);
pub const WARNING: Color32 = Color32::from_rgb(0xD6, 0xA8, 0x5F);
pub const WARNING_DEEP: Color32 = Color32::from_rgb(0x2C, 0x24, 0x17);
pub const DANGER: Color32 = Color32::from_rgb(0xD9, 0x6B, 0x5F);
pub const DANGER_DEEP: Color32 = Color32::from_rgb(0x2C, 0x19, 0x18);
pub const UNKNOWN: Color32 = Color32::from_rgb(0x5D, 0x68, 0x73);
pub const UNKNOWN_DEEP: Color32 = Color32::from_rgb(0x16, 0x1C, 0x22);

/// Semantic button style variants matching `src/app.py::_button_colors`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonVariant {
    Primary,
    Accent,
    Secondary,
    Ghost,
    Danger,
    Warning,
}

/// Resolved color tuple for an interactive button.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ButtonColors {
    pub fill: Color32,
    pub hover_fill: Color32,
    pub border: Color32,
    pub text: Color32,
}

/// Returns the exact v3.0.4 Graphite/Lime colors for a semantic button variant.
pub const fn button_colors(variant: ButtonVariant) -> ButtonColors {
    match variant {
        ButtonVariant::Primary => ButtonColors {
            fill: ACCENT,
            hover_fill: ACCENT_HOVER,
            border: ACCENT,
            text: CANVAS,
        },
        ButtonVariant::Accent => ButtonColors {
            fill: ACCENT_DEEP,
            hover_fill: SURFACE_TINT,
            border: ACCENT,
            text: TEXT,
        },
        ButtonVariant::Secondary => ButtonColors {
            fill: SURFACE_ELEVATED,
            hover_fill: SURFACE_ROW,
            border: BORDER,
            text: TEXT,
        },
        ButtonVariant::Ghost => ButtonColors {
            fill: Color32::TRANSPARENT,
            hover_fill: SURFACE_TINT,
            border: BORDER_STRONG,
            text: TEXT_SOFT,
        },
        ButtonVariant::Danger => ButtonColors {
            fill: DANGER_DEEP,
            hover_fill: Color32::from_rgb(0x3D, 0x21, 0x1F),
            border: DANGER,
            text: DANGER,
        },
        ButtonVariant::Warning => ButtonColors {
            fill: WARNING_DEEP,
            hover_fill: Color32::from_rgb(0x3C, 0x31, 0x1F),
            border: WARNING,
            text: WARNING,
        },
    }
}

/// Decoded RGBA icon pixels ready for `egui::IconData` and `tray_icon::Icon`.
#[derive(Debug, Clone)]
pub struct DecodedIcon {
    pub rgba: Vec<u8>,
    pub width: u32,
    pub height: u32,
}

/// Decodes the compile-time embedded PNG icon without disk I/O.
pub fn decode_embedded_icon() -> UiResult<DecodedIcon> {
    let image = image::load_from_memory(EMBEDDED_ICON_PNG).map_err(|err| UiError::IconDecode {
        reason: err.to_string(),
    })?;
    let rgba_img = image.into_rgba8();
    let width = rgba_img.width();
    let height = rgba_img.height();
    Ok(DecodedIcon {
        rgba: rgba_img.into_raw(),
        width,
        height,
    })
}

/// Builds an `egui::IconData` from the embedded app icon.
pub fn embedded_egui_icon_data() -> UiResult<egui::IconData> {
    let decoded = decode_embedded_icon()?;
    Ok(egui::IconData {
        rgba: decoded.rgba,
        width: decoded.width,
        height: decoded.height,
    })
}

/// Computes the top-right floating dock position matching `src/app.py::_default_geometry`.
pub fn compute_top_right_position(screen_size: Vec2, window_size: Vec2) -> Pos2 {
    let x = (screen_size.x - window_size.x - DOCK_MARGIN_PX).max(DOCK_MARGIN_PX);
    let y = DOCK_MARGIN_PX;
    Pos2::new(x, y)
}

/// Applies the Easy Localhost Graphite/Lime theme to the given `egui::Context`.
pub fn apply_graphite_lime_theme(ctx: &egui::Context) {
    let mut visuals = Visuals::dark();
    visuals.dark_mode = true;
    visuals.override_text_color = Some(TEXT);
    visuals.weak_text_color = Some(TEXT_MUTED);
    visuals.hyperlink_color = ACCENT;
    visuals.faint_bg_color = SURFACE_ROW_ALT;
    visuals.extreme_bg_color = SURFACE;
    visuals.text_edit_bg_color = Some(SURFACE_ELEVATED);
    visuals.warn_fg_color = WARNING;
    visuals.error_fg_color = DANGER;

    visuals.panel_fill = CANVAS;
    visuals.window_fill = SURFACE_CARD;
    visuals.window_stroke = Stroke::new(1.0, BORDER_STRONG);
    visuals.window_corner_radius = CornerRadius::same(16);
    visuals.menu_corner_radius = CornerRadius::same(12);

    visuals.selection.bg_fill = ACCENT_DEEP;
    visuals.selection.stroke = Stroke::new(1.0, ACCENT);

    visuals.widgets.noninteractive.bg_fill = SURFACE_ELEVATED;
    visuals.widgets.noninteractive.weak_bg_fill = SURFACE;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(10);

    visuals.widgets.inactive.bg_fill = SURFACE_ROW;
    visuals.widgets.inactive.weak_bg_fill = SURFACE_ELEVATED;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(10);

    visuals.widgets.hovered.bg_fill = SURFACE_TINT;
    visuals.widgets.hovered.weak_bg_fill = SURFACE_TINT;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, BORDER_STRONG);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.5, ACCENT_HOVER);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(10);

    visuals.widgets.active.bg_fill = ACCENT_DEEP;
    visuals.widgets.active.weak_bg_fill = ACCENT_DEEP;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0, ACCENT);
    visuals.widgets.active.fg_stroke = Stroke::new(1.5, ACCENT);
    visuals.widgets.active.corner_radius = CornerRadius::same(10);

    visuals.widgets.open.bg_fill = SURFACE_TINT;
    visuals.widgets.open.weak_bg_fill = SURFACE_TINT;
    visuals.widgets.open.bg_stroke = Stroke::new(1.0, BORDER_STRONG);
    visuals.widgets.open.fg_stroke = Stroke::new(1.0, TEXT);
    visuals.widgets.open.corner_radius = CornerRadius::same(10);

    visuals.table.striped = true;
    visuals.table.stripe_fill = Some(SURFACE_ROW_ALT);
    visuals.table.hovered_row_fill = Some(SURFACE_TINT);
    visuals.table.selected_row_fill = Some(ACCENT_DEEP);
    visuals.table.column_stroke = Stroke::new(1.0, BORDER);
    visuals.table.row_stroke = Stroke::new(1.0, BORDER);
    visuals.table.header_stroke = Stroke::new(1.0, BORDER_STRONG);
    visuals.table.outer_stroke = Stroke::new(1.0, BORDER);
    visuals.table.cell_margin = Margin::symmetric(8, 6);

    ctx.set_visuals(visuals);

    ctx.all_styles_mut(|style| {
        style.spacing.item_spacing = Vec2::new(8.0, 6.0);
        style.spacing.button_padding = Vec2::new(10.0, 5.0);
        style.spacing.window_margin = Margin::same(14);
        style.text_styles.insert(
            TextStyle::Heading,
            FontId::new(17.0, FontFamily::Proportional),
        );
        style
            .text_styles
            .insert(TextStyle::Body, FontId::new(12.5, FontFamily::Proportional));
        style.text_styles.insert(
            TextStyle::Button,
            FontId::new(11.5, FontFamily::Proportional),
        );
        style.text_styles.insert(
            TextStyle::Small,
            FontId::new(10.5, FontFamily::Proportional),
        );
        style.text_styles.insert(
            TextStyle::Monospace,
            FontId::new(11.5, FontFamily::Monospace),
        );
    });
}

/// Builds a rounded shell frame (`SURFACE`, `BORDER`, radius 16).
pub fn shell_frame() -> Frame {
    Frame::new()
        .fill(SURFACE)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(16))
        .inner_margin(Margin::symmetric(12, 10))
}

/// Builds a collapsed/elevated card frame (`SURFACE_ELEVATED` or `SURFACE_CARD`).
pub fn card_frame(expanded: bool, active_highlight: bool) -> Frame {
    let fill = if expanded {
        SURFACE_CARD
    } else {
        SURFACE_ELEVATED
    };
    let border = if expanded && active_highlight {
        ACCENT
    } else if expanded {
        BORDER_STRONG
    } else {
        BORDER
    };
    Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(16))
        .inner_margin(Margin::symmetric(10, 8))
}

/// Builds a compact inner row frame (`SURFACE_ROW` / `SURFACE_ROW_ALT`).
pub fn row_frame(row_index: usize) -> Frame {
    let fill = if row_index.is_multiple_of(2) {
        SURFACE_ROW
    } else {
        SURFACE_ROW_ALT
    };
    Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::symmetric(10, 8))
}

/// Builds a styled pill/badge button with exact v3.0.4 colors.
pub fn styled_button<'a>(text: impl Into<String>, variant: ButtonVariant) -> egui::Button<'a> {
    let palette = button_colors(variant);
    let label = RichText::new(text.into()).color(palette.text).strong();
    egui::Button::new(label)
        .fill(palette.fill)
        .stroke(Stroke::new(1.0, palette.border))
        .corner_radius(CornerRadius::same(12))
}

/// Renders a compact pill badge (`fg` text over `bg` surface with `fg` border).
pub fn pill_badge(ui: &mut egui::Ui, label: &str, fg: Color32, bg: Color32) {
    Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0, fg))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(7, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(label).color(fg).size(10.5).strong());
        });
}

/// Renders a monospace port chip (`:3000`) matching `src/app.py`.
pub fn port_chip(ui: &mut egui::Ui, chip_text: &str, fg: Color32, bg: Color32) {
    Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0, fg))
        .corner_radius(CornerRadius::same(9))
        .inner_margin(Margin::symmetric(7, 2))
        .show(ui, |ui| {
            ui.label(
                RichText::new(chip_text)
                    .color(fg)
                    .font(FontId::new(11.0, FontFamily::Monospace))
                    .strong(),
            );
        });
}
