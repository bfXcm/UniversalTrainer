use eframe::egui;

// ==========================================
// 工业精密深色主题色彩系统 (Design Tokens)
// ==========================================
pub const COLOR_BG_CANVAS: egui::Color32 = egui::Color32::from_rgb(0x0D, 0x11, 0x17);
pub const COLOR_BG_PANEL: egui::Color32 = egui::Color32::from_rgb(0x13, 0x19, 0x22);
pub const COLOR_SURFACE_CARD: egui::Color32 = egui::Color32::from_rgb(0x18, 0x20, 0x2C);
pub const COLOR_SURFACE_ELEVATED: egui::Color32 = egui::Color32::from_rgb(0x1F, 0x29, 0x37);
pub const COLOR_SURFACE_ROW: egui::Color32 = egui::Color32::from_rgb(0x14, 0x1B, 0x26);
pub const COLOR_BORDER_DEFAULT: egui::Color32 = egui::Color32::from_rgb(0x27, 0x32, 0x44);
pub const COLOR_BORDER_SUBTLE: egui::Color32 = egui::Color32::from_rgb(0x1E, 0x27, 0x36);

pub const COLOR_ACCENT_CYAN: egui::Color32 = egui::Color32::from_rgb(0x38, 0xBD, 0xF8);
pub const COLOR_ACCENT_EMERALD: egui::Color32 = egui::Color32::from_rgb(0x22, 0xC5, 0x5E);
pub const COLOR_ACCENT_AMBER: egui::Color32 = egui::Color32::from_rgb(0xF5, 0x9E, 0x0B);
pub const COLOR_ACCENT_ROSE: egui::Color32 = egui::Color32::from_rgb(0xEF, 0x44, 0x44);

pub const COLOR_TEXT_PRIMARY: egui::Color32 = egui::Color32::from_rgb(0xE6, 0xED, 0xF3);
pub const COLOR_TEXT_SECONDARY: egui::Color32 = egui::Color32::from_rgb(0x9B, 0xA7, 0xB4);
pub const COLOR_TEXT_MUTED: egui::Color32 = egui::Color32::from_rgb(0x6E, 0x7A, 0x8A);

pub fn card_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(COLOR_SURFACE_CARD)
        .stroke(egui::Stroke::new(1.0, COLOR_BORDER_DEFAULT))
        .corner_radius(egui::CornerRadius::same(6))
        .inner_margin(egui::Margin::symmetric(12, 10))
}

pub fn sub_panel_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(COLOR_SURFACE_ROW)
        .stroke(egui::Stroke::new(1.0, COLOR_BORDER_SUBTLE))
        .corner_radius(egui::CornerRadius::same(4))
        .inner_margin(egui::Margin::symmetric(10, 8))
}

pub fn item_row_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(COLOR_SURFACE_ROW)
        .stroke(egui::Stroke::new(1.0, COLOR_BORDER_SUBTLE))
        .corner_radius(egui::CornerRadius::same(4))
        .inner_margin(egui::Margin::symmetric(8, 6))
}

/// 区块标题栏：左侧 3px 垂直色条 + 标题 + 可选副标题
pub fn section_header(ui: &mut egui::Ui, title: &str, subtitle: Option<&str>) {
    ui.horizontal_wrapped(|ui| {
        let (rect, _) = ui.allocate_exact_size(egui::vec2(3.0, 15.0), egui::Sense::hover());
        ui.painter().rect_filled(rect, 1.5, COLOR_ACCENT_CYAN);
        ui.strong(
            egui::RichText::new(title)
                .color(COLOR_TEXT_PRIMARY)
                .size(14.0),
        );
        if let Some(sub) = subtitle {
            ui.label(egui::RichText::new(sub).color(COLOR_TEXT_MUTED).size(11.5));
        }
    });
    ui.add_space(4.0);
}

/// 语义状态徽章（纯文本 + 圆角底色，不使用任何 Emoji 或图形字符）
pub fn status_badge(ui: &mut egui::Ui, text: &str, color: egui::Color32) {
    let bg = egui::Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 28);
    let stroke = egui::Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 110);
    egui::Frame::new()
        .fill(bg)
        .stroke(egui::Stroke::new(1.0, stroke))
        .corner_radius(egui::CornerRadius::same(3))
        .inner_margin(egui::Margin::symmetric(6, 2))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(text).color(color).strong().size(11.5));
        });
}

/// 几何状态指示灯（由 egui painter 绘制实心/空心小圆点）
pub fn status_dot(ui: &mut egui::Ui, color: egui::Color32, filled: bool) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(8.0, 14.0), egui::Sense::hover());
    let center = rect.center();
    if filled {
        ui.painter().circle_filled(center, 3.5, color);
    } else {
        ui.painter()
            .circle_stroke(center, 3.5, egui::Stroke::new(1.2, color));
    }
}

/// 统一的分段切换标签按钮
pub fn tab_button(ui: &mut egui::Ui, selected: bool, label: &str) -> egui::Response {
    let text = if selected {
        egui::RichText::new(label).color(COLOR_ACCENT_CYAN).strong()
    } else {
        egui::RichText::new(label).color(COLOR_TEXT_SECONDARY)
    };
    ui.selectable_label(selected, text)
}

/// 主要强调按钮
pub fn primary_button(ui: &mut egui::Ui, label: &str, enabled: bool) -> egui::Response {
    let btn = egui::Button::new(
        egui::RichText::new(label)
            .color(if enabled {
                COLOR_ACCENT_CYAN
            } else {
                COLOR_TEXT_MUTED
            })
            .strong(),
    );
    ui.add_enabled(enabled, btn)
}

/// 高危操作按钮
pub fn danger_button(ui: &mut egui::Ui, label: &str) -> egui::Response {
    ui.button(egui::RichText::new(label).color(COLOR_ACCENT_ROSE).strong())
}

pub fn setup_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = COLOR_BG_CANVAS;
    visuals.window_fill = COLOR_BG_PANEL;
    visuals.extreme_bg_color = egui::Color32::from_rgb(0x09, 0x0C, 0x10);
    visuals.faint_bg_color = COLOR_SURFACE_ROW;

    visuals.widgets.noninteractive.bg_fill = COLOR_BG_PANEL;
    visuals.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0, COLOR_BORDER_SUBTLE);
    visuals.widgets.noninteractive.fg_stroke = egui::Stroke::new(1.0, COLOR_TEXT_SECONDARY);

    visuals.widgets.inactive.bg_fill = COLOR_SURFACE_ELEVATED;
    visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1.0, COLOR_BORDER_DEFAULT);
    visuals.widgets.inactive.fg_stroke = egui::Stroke::new(1.0, COLOR_TEXT_PRIMARY);
    visuals.widgets.inactive.corner_radius = egui::CornerRadius::same(4);

    visuals.widgets.hovered.bg_fill = egui::Color32::from_rgb(0x26, 0x33, 0x46);
    visuals.widgets.hovered.bg_stroke = egui::Stroke::new(1.0, COLOR_ACCENT_CYAN);
    visuals.widgets.hovered.fg_stroke =
        egui::Stroke::new(1.0, egui::Color32::from_rgb(0xFF, 0xFF, 0xFF));
    visuals.widgets.hovered.corner_radius = egui::CornerRadius::same(4);

    visuals.widgets.active.bg_fill = egui::Color32::from_rgb(0x1D, 0x3A, 0x56);
    visuals.widgets.active.bg_stroke = egui::Stroke::new(1.5, COLOR_ACCENT_CYAN);
    visuals.widgets.active.fg_stroke =
        egui::Stroke::new(1.0, egui::Color32::from_rgb(0xFF, 0xFF, 0xFF));
    visuals.widgets.active.corner_radius = egui::CornerRadius::same(4);

    visuals.selection.bg_fill = egui::Color32::from_rgb(0x1A, 0x36, 0x52);
    visuals.selection.stroke = egui::Stroke::new(1.0, COLOR_ACCENT_CYAN);
    visuals.window_corner_radius = egui::CornerRadius::same(6);

    ctx.set_visuals(visuals);

    ctx.all_styles_mut(|style| {
        style.spacing.item_spacing = egui::vec2(8.0, 6.0);
        style.spacing.button_padding = egui::vec2(9.0, 4.0);
        style.spacing.scroll.bar_width = 8.0;
        style.spacing.scroll.floating = false;
    });
}

pub fn setup_custom_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();

    // 优先为等宽字体加载 Windows 内置 Consolas / Cascadia Mono，确保十六进制地址与表格列对齐
    let mono_candidates = [
        "C:\\Windows\\Fonts\\CascadiaMono.ttf",
        "C:\\Windows\\Fonts\\consola.ttf",
    ];
    for path in mono_candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts.font_data.insert(
                "code_mono".to_owned(),
                egui::FontData::from_owned(bytes).into(),
            );
            if let Some(family) = fonts.families.get_mut(&egui::FontFamily::Monospace) {
                family.insert(0, "code_mono".to_owned());
            }
            break;
        }
    }

    let cjk_candidates = [
        "C:\\Windows\\Fonts\\msyh.ttc",
        "C:\\Windows\\Fonts\\msyh.ttf",
        "C:\\Windows\\Fonts\\simhei.ttf",
        "C:\\Windows\\Fonts\\simsun.ttc",
        "C:\\Windows\\Fonts\\mingliu.ttc",
    ];
    for path in cjk_candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts.font_data.insert(
                "chinese_font".to_owned(),
                egui::FontData::from_owned(bytes).into(),
            );
            if let Some(family) = fonts.families.get_mut(&egui::FontFamily::Proportional) {
                family.insert(0, "chinese_font".to_owned());
            }
            if let Some(family) = fonts.families.get_mut(&egui::FontFamily::Monospace) {
                family.push("chinese_font".to_owned());
            }
            break;
        }
    }
    ctx.set_fonts(fonts);
}
