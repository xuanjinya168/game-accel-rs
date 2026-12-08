use crate::icons;
use crate::logger::log_line;
use crate::storage::{AppConfig, ProxyMode, RouteMode, format_speed, save_config};
use crate::theme::{FONT_BODY, FONT_SM, FONT_XS, ThemePalette};
use crate::tray::{
    PopupRect, PopupStage, any_mouse_button_down, hide_popup_window, is_popup_dismissed,
    prepare_popup_window, reveal_popup_window, wake_window,
};
use crate::widgets::{
    accent_chip_btn, aligned_row, chip_btn, elide_text, galley_center_y, hairline_divider,
    paint_text_optical_y, pill, rtt_color, segmented_control, styled_input_exact,
};
use crate::{ConnState, GameAccelApp, NavTab, ProbeState};
use eframe::egui::{
    self, Align, Color32, CornerRadius, FontId, Frame, Layout, Margin, Pos2, RichText, ScrollArea,
    Sense, Stroke, StrokeKind, Vec2,
};
use std::sync::atomic::Ordering;
use std::time::Duration;

pub(crate) const TRAY_POPOVER_W: f32 = 328.0;

/// 按节点数算出托盘弹层的精确贴合高度：1 到 5 个节点贴着页脚，上面没有死空白；
/// 6 个及以上带搜索条滚动。
pub(crate) fn desired_popover_height(cfg: &AppConfig) -> f32 {
    let n = cfg.nodes.len();
    let list_h = match n {
        0 => 42.0,
        1..=5 => n as f32 * 30.0 + (n - 1) as f32 * 5.0,
        _ => 145.0,
    };
    let search_block = if n > 5 { 34.0 } else { 0.0 };
    // 精确相加：外边距 28、标题 26、卡片 104、代理 28、路由 28、
    // 两条分割线 2、节点标题 26、页脚 26、8 个垂直 6px 间隙 48，一共 316.0
    316.0 + search_block + list_h
}

enum PopoverAction {
    OpenMain(Option<NavTab>),
    ToggleConnect,
    ToggleFloatingPill,
    SwitchProxyMode(ProxyMode),
    SwitchRouteMode(RouteMode),
    SelectNode(String),
    ProbeAll,
    CopyListenAddr,
    ForceQuit,
}

const TRAY_POPOVER_TITLE: &str = "GameAccel 托盘面板";
const TRAY_POPOVER_RADIUS: f32 = 8.0;

pub(crate) struct TrayPopoverState {
    pub(crate) open: bool,
    pub(crate) pos: Pos2,
    pub(crate) stage: PopupStage,
    pub(crate) ever_focused: bool,
    pub(crate) search: String,
}

impl Default for TrayPopoverState {
    fn default() -> Self {
        Self {
            open: false,
            pos: Pos2::new(800.0, 300.0),
            stage: PopupStage::Closed,
            ever_focused: false,
            search: String::new(),
        }
    }
}

impl GameAccelApp {
    pub(crate) fn close_tray_popover(&mut self) {
        if self.tray_popover.open {
            hide_popup_window(TRAY_POPOVER_TITLE);
        }
        self.tray_popover.open = false;
        self.tray_popover.stage = PopupStage::Closed;
        self.tray_popover.ever_focused = false;
    }

    pub(crate) fn render_tray_popover(&mut self, ctx: &egui::Context, p: ThemePalette) {
        if !self.tray_popover.open {
            return;
        }

        let pop_h = desired_popover_height(&self.cfg);
        let mut close_popover = false;
        let mut actions: Vec<PopoverAction> = Vec::new();
        let pop_pos = self.tray_popover.pos;

        let viewport = egui::ViewportBuilder::default()
            .with_title(TRAY_POPOVER_TITLE)
            .with_visible(false)
            .with_decorations(false)
            .with_minimize_button(false)
            .with_maximize_button(false)
            .with_close_button(false)
            .with_always_on_top()
            .with_taskbar(false)
            .with_resizable(false)
            .with_inner_size([TRAY_POPOVER_W, pop_h])
            .with_position([pop_pos.x, pop_pos.y]);
        #[cfg(target_os = "macos")]
        let viewport = viewport.with_transparent(true);

        ctx.show_viewport_immediate(
            egui::ViewportId::from_hash_of("game_accel_tray_popover"),
            viewport,
            |vctx, _class| {
                let vppp = vctx.pixels_per_point().max(1.0);
                let prect = PopupRect {
                    x: (pop_pos.x * vppp).round() as i32,
                    y: (pop_pos.y * vppp).round() as i32,
                    w: (TRAY_POPOVER_W * vppp).round() as i32,
                    h: (pop_h * vppp).round() as i32,
                    corner_diam: (TRAY_POPOVER_RADIUS * 2.0 * vppp).round().max(10.0) as i32,
                };

                let focused = vctx.input(|i| i.viewport().focused);
                match self.tray_popover.stage {
                    PopupStage::Closed => {}
                    PopupStage::HiddenSetup => {
                        prepare_popup_window(TRAY_POPOVER_TITLE, prect);
                        self.tray_popover.stage = PopupStage::HiddenPaint;
                        vctx.request_repaint();
                        ctx.request_repaint();
                    }
                    PopupStage::HiddenPaint => {
                        self.tray_popover.stage = PopupStage::Reveal;
                        vctx.request_repaint();
                        ctx.request_repaint();
                    }
                    PopupStage::Reveal => {
                        reveal_popup_window(TRAY_POPOVER_TITLE, prect, vctx, pop_pos);
                        self.tray_popover.stage = PopupStage::VisibleWaitRelease;
                        vctx.request_repaint();
                        ctx.request_repaint();
                    }
                    PopupStage::VisibleWaitRelease => {
                        if focused == Some(true) {
                            self.tray_popover.ever_focused = true;
                        } else if self.tray_popover.ever_focused && focused == Some(false) {
                            close_popover = true;
                        }
                        if !any_mouse_button_down() {
                            self.tray_popover.stage = PopupStage::VisibleArmed;
                        } else {
                            vctx.request_repaint_after(Duration::from_millis(16));
                        }
                    }
                    PopupStage::VisibleArmed => {
                        if focused == Some(true) {
                            self.tray_popover.ever_focused = true;
                        } else if self.tray_popover.ever_focused && focused == Some(false) {
                            close_popover = true;
                        }
                        if is_popup_dismissed(
                            TRAY_POPOVER_TITLE,
                            &mut self.tray_popover.ever_focused,
                        ) {
                            close_popover = true;
                        } else if !self.tray_popover.ever_focused {
                            vctx.request_repaint_after(Duration::from_millis(50));
                        }
                    }
                }

                if vctx
                    .input(|i| i.key_pressed(egui::Key::Escape) || i.viewport().close_requested())
                {
                    close_popover = true;
                }

                egui::CentralPanel::default()
                    .frame(
                        Frame::new()
                            .fill(p.bg_card)
                            .stroke(Stroke::new(1.0_f32, p.border_strong))
                            .corner_radius(CornerRadius::same(TRAY_POPOVER_RADIUS as u8))
                            .inner_margin(Margin::same(14)),
                    )
                    .show(vctx, |ui| {
                        ui.spacing_mut().item_spacing = Vec2::new(6.0, 6.0);

                        // 1. 标题条（锁定高度 26px，去掉了多余的关闭按钮）
                        aligned_row(ui, 26.0, |ui| {
                            let (logo_rect, logo_resp) =
                                ui.allocate_exact_size(Vec2::splat(22.0), Sense::click());
                            if logo_resp.clicked() {
                                self.brand_logo.pulse = 1.0;
                                vctx.request_repaint();
                            }
                            let logo_hover =
                                vctx.animate_bool_responsive(logo_resp.id, logo_resp.hovered());
                            icons::draw_brand_logo(
                                ui.painter(),
                                logo_rect,
                                p,
                                icons::BrandLogoVisual {
                                    fill_t: self.brand_logo.fill_t,
                                    pulse: self.brand_logo.pulse,
                                    hover: logo_hover,
                                },
                            );
                            ui.add_space(2.0);
                            ui.label(
                                RichText::new("GameAccel")
                                    .strong()
                                    .size(FONT_BODY)
                                    .color(p.text_primary),
                            );

                            let dot_col = match self.state {
                                ConnState::Connected => p.success_text,
                                ConnState::Connecting => p.warn_text,
                                ConnState::Disconnected => p.text_muted,
                            };
                            let (dot_r, _) =
                                ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
                            ui.painter().circle_filled(dot_r.center(), 3.4, dot_col);

                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if chip_btn(ui, "主界面", p, false).clicked() {
                                    actions.push(PopoverAction::OpenMain(None));
                                    close_popover = true;
                                }

                                let pill_btn = if self.cfg.show_floating_pill {
                                    accent_chip_btn(ui, "悬浮窗", p, false)
                                } else {
                                    chip_btn(ui, "悬浮窗", p, false)
                                };
                                if pill_btn
                                    .on_hover_text(if self.cfg.show_floating_pill {
                                        "隐藏桌面网速悬浮窗"
                                    } else {
                                        "显示桌面网速悬浮窗"
                                    })
                                    .clicked()
                                {
                                    actions.push(PopoverAction::ToggleFloatingPill);
                                }
                            });
                        });

                        // 2. 核心连接状态卡片（精确高度 104px）
                        Frame::new()
                            .fill(p.bg_card_alt)
                            .stroke(Stroke::new(1.0_f32, p.border_subtle))
                            .corner_radius(CornerRadius::same(10))
                            .inner_margin(Margin::symmetric(12, 10))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.spacing_mut().item_spacing.y = 6.0;

                                let active_node = self.cfg.active_node().cloned();
                                let reconnect = self.reconnect_status();

                                // 行 A：状态、按像素省略的节点名、协议胶囊（锁定 22px）
                                aligned_row(ui, 22.0, |ui| {
                                    let (status_txt, status_col) = match (self.state, reconnect) {
                                        (ConnState::Connected, _) => ("已加速", p.success_text),
                                        (ConnState::Connecting, Some(_)) => {
                                            ("重连中…", p.warn_text)
                                        }
                                        (ConnState::Connecting, None) => ("连接中…", p.warn_text),
                                        (ConnState::Disconnected, _) => ("未连接", p.text_muted),
                                    };
                                    ui.label(
                                        RichText::new(status_txt)
                                            .size(FONT_SM)
                                            .strong()
                                            .color(status_col),
                                    );
                                    ui.label(RichText::new("·").size(FONT_SM).color(p.text_muted));

                                    let proto_reserve =
                                        if active_node.is_some() { 52.0 } else { 0.0 };
                                    let max_name_w =
                                        (ui.available_width() - proto_reserve).max(40.0);
                                    let raw_name = active_node
                                        .as_ref()
                                        .map(|n| n.name.as_str())
                                        .unwrap_or("尚未添加节点");
                                    let shown_name = elide_text(
                                        ui,
                                        raw_name,
                                        FontId::proportional(FONT_SM),
                                        max_name_w,
                                    );
                                    ui.label(
                                        RichText::new(shown_name)
                                            .size(FONT_SM)
                                            .strong()
                                            .color(p.text_primary),
                                    );

                                    if let Some(ref node) = active_node {
                                        ui.with_layout(
                                            Layout::right_to_left(Align::Center),
                                            |ui| {
                                                pill(
                                                    ui,
                                                    node.protocol.label(),
                                                    p.tag_bg,
                                                    p.tag_text,
                                                );
                                            },
                                        );
                                    }
                                });

                                // 行 B：矢量箭头和基线对齐的指标（锁定 18px）
                                aligned_row(ui, 18.0, |ui| {
                                    if self.state == ConnState::Connected {
                                        let rtt = self.stats.rtt_ms.load(Ordering::Relaxed);
                                        let rtt_col = if rtt == 0 {
                                            p.text_muted
                                        } else {
                                            rtt_color(rtt, p)
                                        };
                                        let rtt_txt = if rtt > 0 {
                                            format!("RTT {rtt}ms")
                                        } else {
                                            "RTT --".to_string()
                                        };
                                        ui.label(
                                            RichText::new(rtt_txt)
                                                .size(FONT_XS)
                                                .monospace()
                                                .strong()
                                                .color(rtt_col),
                                        );
                                        ui.add_space(6.0);

                                        let (up_col, down_col) = if p.is_dark {
                                            (
                                                Color32::from_rgb(245, 166, 86),
                                                Color32::from_rgb(92, 214, 128),
                                            )
                                        } else {
                                            (
                                                Color32::from_rgb(217, 119, 36),
                                                Color32::from_rgb(38, 152, 68),
                                            )
                                        };
                                        let (u_rect, _) = ui.allocate_exact_size(
                                            Vec2::new(10.0, 14.0),
                                            Sense::hover(),
                                        );
                                        icons::draw_flow_arrow(
                                            ui.painter(),
                                            u_rect.center(),
                                            true,
                                            up_col,
                                        );
                                        ui.spacing_mut().item_spacing.x = 3.0;
                                        ui.label(
                                            RichText::new(format_speed(
                                                self.telemetry.tx_speed_bps,
                                            ))
                                            .size(FONT_XS)
                                            .monospace()
                                            .color(p.text_secondary),
                                        );
                                        ui.add_space(5.0);

                                        let (d_rect, _) = ui.allocate_exact_size(
                                            Vec2::new(10.0, 14.0),
                                            Sense::hover(),
                                        );
                                        icons::draw_flow_arrow(
                                            ui.painter(),
                                            d_rect.center(),
                                            false,
                                            down_col,
                                        );
                                        ui.label(
                                            RichText::new(format_speed(
                                                self.telemetry.rx_speed_bps,
                                            ))
                                            .size(FONT_XS)
                                            .monospace()
                                            .color(p.text_secondary),
                                        );
                                    } else if let Some(ref node) = active_node {
                                        let srv = elide_text(
                                            ui,
                                            &node.server,
                                            FontId::monospace(FONT_XS),
                                            ui.available_width(),
                                        );
                                        ui.label(
                                            RichText::new(srv)
                                                .size(FONT_XS)
                                                .monospace()
                                                .color(p.text_muted),
                                        );
                                    } else {
                                        ui.label(
                                            RichText::new("尚未配置节点")
                                                .size(FONT_XS)
                                                .color(p.text_muted),
                                        );
                                    }
                                });

                                // 主连接或断开按钮（高 32px，光学居中）
                                let has_nodes = !self.cfg.nodes.is_empty();
                                let btn_w = ui.available_width();
                                let (btn_rect, btn_resp) =
                                    ui.allocate_exact_size(Vec2::new(btn_w, 32.0), Sense::click());
                                let (fill, border, fg, lbl) = match self.state {
                                    ConnState::Disconnected => {
                                        let f = if btn_resp.is_pointer_button_down_on() {
                                            p.accent.linear_multiply(0.90)
                                        } else if btn_resp.hovered() {
                                            p.accent.linear_multiply(1.06)
                                        } else {
                                            p.accent
                                        };
                                        let label = if has_nodes {
                                            "开启加速"
                                        } else {
                                            "添加节点"
                                        };
                                        (f, Stroke::NONE, Color32::WHITE, label)
                                    }
                                    ConnState::Connecting => {
                                        let f = if btn_resp.hovered() {
                                            p.warn_soft.linear_multiply(0.95)
                                        } else {
                                            p.warn_soft
                                        };
                                        (
                                            f,
                                            Stroke::new(1.0_f32, p.warn_text),
                                            p.warn_text,
                                            "取消连接",
                                        )
                                    }
                                    ConnState::Connected => {
                                        let f = if btn_resp.hovered() {
                                            p.danger_soft.linear_multiply(0.95)
                                        } else {
                                            p.danger_soft
                                        };
                                        (
                                            f,
                                            Stroke::new(1.0_f32, p.danger_text),
                                            p.danger_text,
                                            "断开加速",
                                        )
                                    }
                                };
                                ui.painter().rect(
                                    btn_rect,
                                    CornerRadius::same(8),
                                    fill,
                                    border,
                                    StrokeKind::Inside,
                                );
                                let btn_galley = ui.fonts(|f| {
                                    f.layout_no_wrap(
                                        lbl.to_string(),
                                        FontId::proportional(FONT_SM),
                                        fg,
                                    )
                                });
                                let btn_ty = galley_center_y(btn_rect, &btn_galley);
                                ui.painter().galley(
                                    Pos2::new(
                                        btn_rect.center().x - btn_galley.size().x * 0.5,
                                        btn_ty,
                                    ),
                                    btn_galley,
                                    fg,
                                );
                                if btn_resp.clicked() {
                                    if has_nodes || self.state != ConnState::Disconnected {
                                        actions.push(PopoverAction::ToggleConnect);
                                    } else {
                                        actions.push(PopoverAction::OpenMain(Some(NavTab::Nodes)));
                                        close_popover = true;
                                    }
                                }
                            });

                        // 3. 代理模式和路由模式行（锁定高度 28px，中心偏移为 0）
                        aligned_row(ui, 28.0, |ui| {
                            ui.label(
                                RichText::new("代理模式")
                                    .size(FONT_SM)
                                    .color(p.text_secondary),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if let Some(m) = segmented_control(
                                    ui,
                                    "pop_proxy_mode",
                                    self.cfg.proxy_mode,
                                    &[
                                        (ProxyMode::Tun, "TUN", None),
                                        (ProxyMode::SystemProxy, "系统代理", None),
                                        (ProxyMode::Manual, "仅端口", None),
                                    ],
                                    Vec2::new(216.0, 26.0),
                                    FONT_XS,
                                    p,
                                ) {
                                    actions.push(PopoverAction::SwitchProxyMode(m));
                                }
                            });
                        });

                        aligned_row(ui, 28.0, |ui| {
                            ui.label(
                                RichText::new("分流策略")
                                    .size(FONT_SM)
                                    .color(p.text_secondary),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if let Some(r) = segmented_control(
                                    ui,
                                    "pop_route_mode",
                                    self.cfg.route_mode,
                                    &[
                                        (RouteMode::Rule, "大陆直连", None),
                                        (RouteMode::Dual, "双节点", None),
                                        (RouteMode::Global, "全局", None),
                                        (RouteMode::Direct, "直连", None),
                                    ],
                                    Vec2::new(216.0, 26.0),
                                    FONT_XS,
                                    p,
                                ) {
                                    actions.push(PopoverAction::SwitchRouteMode(r));
                                }
                            });
                        });

                        hairline_divider(ui, p);

                        // 4. 快速节点列表标题（锁定高度 26px）
                        let node_count = self.cfg.nodes.len();
                        aligned_row(ui, 26.0, |ui| {
                            ui.label(
                                RichText::new(format!("快捷节点 ({node_count})"))
                                    .size(FONT_SM)
                                    .strong()
                                    .color(p.text_secondary),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                let any_probing = self
                                    .probes
                                    .values()
                                    .any(|v| matches!(v, ProbeState::Probing));
                                ui.add_enabled_ui(node_count > 0 && !any_probing, |ui| {
                                    if chip_btn(
                                        ui,
                                        if any_probing {
                                            "测速中…"
                                        } else {
                                            "全部测速"
                                        },
                                        p,
                                        false,
                                    )
                                    .clicked()
                                    {
                                        actions.push(PopoverAction::ProbeAll);
                                    }
                                });
                            });
                        });

                        // 超过 5 个节点才出现搜索条（精确高度 28px）
                        if node_count > 5 {
                            styled_input_exact(
                                ui,
                                &mut self.tray_popover.search,
                                "筛选节点…",
                                Vec2::new(ui.available_width(), 28.0),
                                FONT_SM,
                                false,
                                p,
                            );
                        }

                        // 贴合的节点列表（精确高度 list_h，按像素省略）
                        let list_h = match node_count {
                            0 => 42.0,
                            1..=5 => node_count as f32 * 30.0 + (node_count - 1) as f32 * 5.0,
                            _ => 145.0,
                        };
                        let filter_q = self.tray_popover.search.trim().to_lowercase();
                        let active_id = self.cfg.active_node_id.clone();

                        ui.allocate_ui_with_layout(
                            Vec2::new(ui.available_width(), list_h),
                            Layout::top_down(Align::LEFT),
                            |ui| {
                                ui.set_min_height(list_h);
                                ScrollArea::vertical()
                                    .id_salt("tray_popover_nodes_scroll")
                                    .max_height(list_h)
                                    .auto_shrink([false, false])
                                    .show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        ui.spacing_mut().item_spacing.y = 5.0;

                                        if self.cfg.nodes.is_empty() {
                                            let (empty_rect, _) = ui.allocate_exact_size(
                                                Vec2::new(ui.available_width(), 42.0),
                                                Sense::hover(),
                                            );
                                            paint_text_optical_y(
                                                ui,
                                                ui.painter(),
                                                empty_rect.center(),
                                                Align::Center,
                                                "暂无节点，打开主界面导入或新建",
                                                FontId::proportional(FONT_SM),
                                                p.text_muted,
                                            );
                                        } else {
                                            for node in &self.cfg.nodes {
                                                if !filter_q.is_empty()
                                                    && !node.name.to_lowercase().contains(&filter_q)
                                                    && !node
                                                        .server
                                                        .to_lowercase()
                                                        .contains(&filter_q)
                                                {
                                                    continue;
                                                }
                                                let is_active = node.id == active_id;
                                                let row_w = ui.available_width();
                                                let (rect, resp) = ui.allocate_exact_size(
                                                    Vec2::new(row_w, 30.0),
                                                    Sense::click(),
                                                );
                                                let resp = resp.on_hover_text(format!(
                                                    "{}\n{}",
                                                    node.name, node.server
                                                ));
                                                let bg = if is_active {
                                                    p.accent_soft
                                                } else if resp.hovered() {
                                                    p.bg_nav_hover
                                                } else {
                                                    p.bg_card_alt
                                                };
                                                let stroke = if is_active {
                                                    Stroke::new(1.0_f32, p.accent)
                                                } else {
                                                    Stroke::new(1.0_f32, p.border_subtle)
                                                };
                                                ui.painter().rect(
                                                    rect,
                                                    CornerRadius::same(7),
                                                    bg,
                                                    stroke,
                                                    StrokeKind::Inside,
                                                );

                                                let dot_col = if is_active {
                                                    p.accent
                                                } else {
                                                    p.border_strong
                                                };
                                                ui.painter().circle_filled(
                                                    Pos2::new(rect.left() + 11.0, rect.center().y),
                                                    3.0,
                                                    dot_col,
                                                );

                                                // 先量右侧延迟徽章，好按像素精确省略
                                                let (rtt_txt, rtt_col) =
                                                    match self.probes.get(&node.id) {
                                                        Some(ProbeState::Probing) => {
                                                            ("测速…".to_string(), p.text_muted)
                                                        }
                                                        Some(ProbeState::Ok(ms)) => {
                                                            (format!("{ms}ms"), rtt_color(*ms, p))
                                                        }
                                                        Some(ProbeState::Err(_)) => {
                                                            ("超时".to_string(), p.danger_text)
                                                        }
                                                        None => ("--".to_string(), p.text_muted),
                                                    };
                                                let rtt_galley = ui.fonts(|f| {
                                                    f.layout_no_wrap(
                                                        rtt_txt,
                                                        FontId::monospace(FONT_XS),
                                                        rtt_col,
                                                    )
                                                });
                                                let rtt_w = rtt_galley.size().x;
                                                let rtt_y = galley_center_y(rect, &rtt_galley);
                                                ui.painter().galley(
                                                    Pos2::new(rect.right() - 10.0 - rtt_w, rtt_y),
                                                    rtt_galley,
                                                    rtt_col,
                                                );

                                                let name_col = if is_active {
                                                    p.accent_text
                                                } else {
                                                    p.text_primary
                                                };
                                                let max_name_w =
                                                    (rect.width() - 21.0 - rtt_w - 18.0).max(40.0);
                                                let shown_name = elide_text(
                                                    ui,
                                                    &node.name,
                                                    FontId::proportional(FONT_SM),
                                                    max_name_w,
                                                );
                                                let name_galley = ui.fonts(|f| {
                                                    f.layout_no_wrap(
                                                        shown_name,
                                                        FontId::proportional(FONT_SM),
                                                        name_col,
                                                    )
                                                });
                                                let name_y = galley_center_y(rect, &name_galley);
                                                ui.painter().galley(
                                                    Pos2::new(rect.left() + 21.0, name_y),
                                                    name_galley,
                                                    name_col,
                                                );

                                                if resp.clicked() && !is_active {
                                                    actions.push(PopoverAction::SelectNode(
                                                        node.id.clone(),
                                                    ));
                                                }
                                            }
                                        }
                                    });
                            },
                        );

                        hairline_divider(ui, p);

                        // 5. 底栏（锁死 26px 高，端口和「彻底退出」严格垂直居中）
                        aligned_row(ui, 26.0, |ui| {
                            let addr = self.cfg.listen_addr.clone();
                            let addr_resp = ui
                                .add(
                                    egui::Label::new(
                                        RichText::new(&addr)
                                            .size(FONT_XS)
                                            .monospace()
                                            .color(p.text_muted),
                                    )
                                    .sense(Sense::click()),
                                )
                                .on_hover_text("点击复制本地代理地址");
                            if addr_resp.clicked() {
                                actions.push(PopoverAction::CopyListenAddr);
                            }

                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if chip_btn(ui, "彻底退出", p, true).clicked() {
                                    actions.push(PopoverAction::ForceQuit);
                                    close_popover = true;
                                }
                            });
                        });
                    });

                // 主窗口收到托盘时，画在它上面的 toast 没人看得见：改画在弹层里。
                if !self.main_window_visible {
                    self.draw_toast(vctx, vctx.screen_rect(), p, "tray_popover");
                }
            },
        );

        if close_popover {
            self.close_tray_popover();
        }

        let prev_toast_ts = self.toast.as_ref().map(|(_, ts)| *ts);
        for act in actions {
            match act {
                PopoverAction::OpenMain(tab) => {
                    if let Some(t) = tab {
                        self.active_tab = t;
                    }
                    self.window_hidden_to_tray = false;
                    wake_window(ctx);
                }
                PopoverAction::ToggleConnect => match self.state {
                    ConnState::Disconnected => self.start_connect(),
                    ConnState::Connecting | ConnState::Connected => self.stop_connect(),
                },
                PopoverAction::ToggleFloatingPill => {
                    self.cfg.show_floating_pill = !self.cfg.show_floating_pill;
                    save_config(&self.cfg);
                    self.show_toast(if self.cfg.show_floating_pill {
                        "已开启桌面网速悬浮窗"
                    } else {
                        "已隐藏桌面网速悬浮窗"
                    });
                }
                PopoverAction::SwitchProxyMode(mode) => {
                    self.switch_proxy_mode(mode);
                }
                PopoverAction::SwitchRouteMode(mode) => {
                    self.switch_route_mode(mode);
                }
                PopoverAction::SelectNode(id) => {
                    self.switch_active_node(id);
                }
                PopoverAction::ProbeAll => {
                    self.probe_all_nodes();
                }
                PopoverAction::CopyListenAddr => {
                    ctx.copy_text(self.cfg.listen_addr.clone());
                    self.show_toast("已复制本地代理地址");
                }
                PopoverAction::ForceQuit => {
                    log_line(
                        "INFO",
                        "从托盘面板执行彻底退出：清理连接、TUN 路由与系统代理...",
                    );
                    self.stop_connect();
                    self.really_quit = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    std::thread::spawn(|| {
                        std::thread::sleep(Duration::from_millis(300));
                        log_line("INFO", "========== GameAccel 正常退出 ==========");
                        crate::hard_exit(0);
                    });
                }
            }
        }

        // 只有这一帧刚产生新 toast 时立刻补画一帧，避免静止显示期间 2.7 秒全帧率空转。
        let curr_toast_ts = self.toast.as_ref().map(|(_, ts)| *ts);
        if curr_toast_ts.is_some() && curr_toast_ts != prev_toast_ts {
            ctx.request_repaint();
        }
    }
}
