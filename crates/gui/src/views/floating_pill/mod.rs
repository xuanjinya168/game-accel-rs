mod win32;

use self::win32::{
    compute_card_menu_pos, compute_tucked_pos, compute_untucked_pos, default_card_pos,
    ensure_floating_card_window, is_another_app_fullscreen, move_floating_card_physical,
    set_taskbar_guard,
};
use crate::storage::{PillLightStyle, save_config};
use crate::theme::{FONT_SM, ThemePalette};
use crate::tray::{
    PopupRect, PopupStage, any_mouse_button_down, hide_popup_window, is_popup_dismissed,
    prepare_popup_window, reveal_popup_window, wake_window,
};
use crate::widgets::{galley_center_y, hairline_divider};
use crate::{ConnState, GameAccelApp, NavTab};
use eframe::egui::{
    self, Color32, CornerRadius, FontId, Frame, Margin, PointerButton, Pos2, Sense, Stroke,
    StrokeKind, Vec2,
};
use std::time::{Duration, Instant};

const CARD_W: f32 = 98.0;
const CARD_W_COMPACT: f32 = 80.0;
const CARD_H: f32 = 44.0;
const CARD_RADIUS: f32 = 8.0;

const MENU_W: f32 = 166.0;
// Windows has two additional 28-point auto-hide rows with 2-point spacing.
const MENU_H: f32 = if cfg!(target_os = "windows") {
    236.0
} else {
    176.0
};
const MENU_RADIUS: f32 = 8.0;

/// Repaint interval for the floating card's breathing LED animation (~20fps).
pub(crate) const PILL_ANIM_INTERVAL: Duration = Duration::from_millis(50);

/// Map combined throughput to LED activity `0..=1` on a log scale:
/// ≤ 1 KB/s → 0 (calm), 10 MB/s and up → 1 (fast).
fn led_activity(bytes_per_sec: f64) -> f32 {
    let kb = bytes_per_sec.max(0.0) / 1024.0;
    if kb <= 1.0 {
        0.0
    } else {
        (kb.log10() / 4.0).clamp(0.0, 1.0) as f32
    }
}

impl GameAccelApp {
    /// LED repaint interval: bump to ~30fps when it's breathing fast so it stays smooth.
    pub(crate) fn pill_anim_interval(&self) -> Duration {
        if self.floating_pill_led_k > 0.5 {
            Duration::from_millis(33)
        } else {
            PILL_ANIM_INTERVAL
        }
    }
}

enum CardMenuAction {
    ToggleTopmost,
    ToggleFullscreenHide,
    ToggleEdgeHide,
    ToggleLock,
    ToggleConnect,
    OpenDashboard,
    CloseCard,
}

const FLOATING_CARD_TITLE: &str = "GameAccel 网速悬浮窗";
const FLOATING_MENU_TITLE: &str = "GameAccel 悬浮窗菜单";

impl GameAccelApp {
    pub(crate) fn close_floating_menu(&mut self) {
        if self.floating_menu_open {
            hide_popup_window(FLOATING_MENU_TITLE);
        }
        self.floating_menu_open = false;
        self.floating_menu_phys_pos = None;
        self.floating_menu_stage = PopupStage::Closed;
        self.floating_menu_ever_focused = false;
    }

    pub(crate) fn render_floating_pill(&mut self, ctx: &egui::Context, p: ThemePalette) {
        if !self.cfg.show_floating_pill {
            self.close_floating_menu();
            self.floating_pill_fs_hidden = false;
            self.floating_pill_edge_tucked = false;
            self.floating_pill_spawn_pos = None;
            set_taskbar_guard(false);
            return;
        }

        // Poll fullscreen state every 500ms when enabled
        if cfg!(target_os = "windows") && self.cfg.floating_pill_hide_fullscreen {
            if self.floating_pill_last_fs_check.elapsed() >= Duration::from_millis(500) {
                self.floating_pill_last_fs_check = Instant::now();
                let fs = is_another_app_fullscreen();
                if fs != self.floating_pill_fs_hidden {
                    self.floating_pill_fs_hidden = fs;
                    if fs {
                        self.close_floating_menu();
                    } else {
                        self.floating_pill_raise_frames = 6;
                    }
                }
            }
        } else if self.floating_pill_fs_hidden {
            self.floating_pill_fs_hidden = false;
            self.floating_pill_raise_frames = 6;
        }

        let ppp = ctx.pixels_per_point().max(1.0);
        let light_animated = self.cfg.floating_pill_light != PillLightStyle::Off;
        let card_w = if light_animated {
            CARD_W
        } else {
            CARD_W_COMPACT
        };
        // Only used when the window is (re)created; must stay constant afterwards.
        let saved_pos = self.cfg.floating_pill_pos;
        let init_pos = *self.floating_pill_spawn_pos.get_or_insert_with(|| {
            saved_pos.map(|[x, y]| Pos2::new(x, y)).unwrap_or_else(|| {
                #[cfg(target_os = "macos")]
                if let Some((work, _)) = crate::tray::macos_work_area(ctx.zoom_factor(), None) {
                    return Pos2::new(
                        (work.right() - card_w - 24.0).max(work.left()),
                        work.top() + 12.0,
                    );
                }
                default_card_pos(ppp, card_w)
            })
        });

        let now_secs = ctx.input(|i| i.time);

        // Speed-reactive breathing LED. Advance phases by `dt * rate` instead of computing
        // `sin(t * rate)`, so a changing rate speeds the LED up/down smoothly with no jump.
        let (activity, phase) = if light_animated {
            let dt = (now_secs - self.floating_pill_led_last).clamp(0.0, 0.25);
            self.floating_pill_led_last = now_secs;
            let target_k = led_activity(self.telemetry.tx_speed_bps + self.telemetry.rx_speed_bps);
            // Ease activity over ~0.6s so the 1s speed samples don't make the rate step.
            let ease = 1.0 - (-dt / 0.6).exp();
            self.floating_pill_led_k += (target_k - self.floating_pill_led_k) * ease as f32;
            let activity = self.floating_pill_led_k;
            let period = if self.state == ConnState::Connecting {
                1.15
            } else {
                3.0 - 1.5 * f64::from(activity)
            };
            self.floating_pill_led_phase = (self.floating_pill_led_phase + dt / period).fract();
            (activity, self.floating_pill_led_phase as f32)
        } else {
            self.floating_pill_led_last = now_secs;
            (0.0, 0.0)
        };
        let anim_interval = self.pill_anim_interval();
        let force_raise = if self.floating_pill_raise_frames > 0 {
            self.floating_pill_raise_frames -= 1;
            ctx.request_repaint_after(Duration::from_millis(33));
            true
        } else {
            false
        };

        let mut open_main = false;
        let mut open_menu: Option<(f32, Option<egui::Rect>)> = None;
        let mut latest_outer_pos: Option<[f32; 2]> = None;
        let mut is_hovered = false;
        let mut is_dragging = false;

        let always_on_top = self.cfg.floating_pill_always_on_top;
        let locked = self.cfg.floating_pill_locked;
        let fs_hidden = self.floating_pill_fs_hidden;
        let own_popup_open = self.floating_menu_open || self.tray_popover_open;

        let viewport = egui::ViewportBuilder::default()
            .with_title(FLOATING_CARD_TITLE)
            .with_decorations(false)
            .with_window_level(if cfg!(target_os = "macos") && !always_on_top {
                egui::WindowLevel::Normal
            } else {
                egui::WindowLevel::AlwaysOnTop
            })
            .with_taskbar(false)
            .with_resizable(false)
            .with_inner_size([card_w, CARD_H])
            .with_position([init_pos.x, init_pos.y]);
        #[cfg(target_os = "macos")]
        let viewport = viewport.with_transparent(true);

        ctx.show_viewport_immediate(
            egui::ViewportId::from_hash_of("game_accel_floating_pill"),
            viewport,
            |vctx, _class| {
                let vppp = vctx.pixels_per_point().max(1.0);
                if let Some(inner) = vctx.input(|i| i.viewport().inner_rect)
                    && ((inner.width() - card_w).abs() > 1.5
                        || (inner.height() - CARD_H).abs() > 1.5)
                {
                    vctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(Vec2::new(
                        card_w, CARD_H,
                    )));
                    vctx.request_repaint();
                }
                set_taskbar_guard(always_on_top && !fs_hidden);
                ensure_floating_card_window(
                    vppp,
                    card_w,
                    always_on_top,
                    fs_hidden,
                    force_raise,
                    own_popup_open,
                );

                if let Some(outer) = vctx.input(|i| i.viewport().outer_rect) {
                    latest_outer_pos = Some([outer.min.x, outer.min.y]);
                }

                // Drive the breathing LED animation when visible & active (20fps, 30fps when
                // the LED is breathing fast under heavy traffic).
                if !fs_hidden && self.state != ConnState::Disconnected && light_animated {
                    vctx.request_repaint_after(anim_interval);
                }

                #[cfg(target_os = "macos")]
                let card_panel_frame = Frame::NONE;
                #[cfg(not(target_os = "macos"))]
                let card_panel_frame = Frame::new().fill(p.bg_card);

                egui::CentralPanel::default()
                    .frame(card_panel_frame)
                    .show(vctx, |ui| {
                        let rect = ui.max_rect();
                        let resp = ui.interact(
                            rect,
                            ui.id().with("floating_card_body"),
                            Sense::click_and_drag(),
                        );
                        is_hovered = resp.hovered() || vctx.input(|i| i.pointer.has_pointer());
                        is_dragging = resp.dragged();

                        if !locked && resp.drag_started_by(PointerButton::Primary) {
                            self.close_floating_menu();
                            vctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
                        }
                        if resp.double_clicked_by(PointerButton::Primary) {
                            self.close_floating_menu();
                            open_main = true;
                        }
                        if resp.clicked_by(PointerButton::Secondary) {
                            open_menu = Some((vppp, vctx.input(|i| i.viewport().outer_rect)));
                        }

                        let painter = ui.painter();
                        #[cfg(target_os = "macos")]
                        let card_fill_radius = CornerRadius::same(CARD_RADIUS as u8);
                        #[cfg(not(target_os = "macos"))]
                        let card_fill_radius = CornerRadius::ZERO;
                        painter.rect_filled(rect, card_fill_radius, p.bg_card);

                        let border_col = if resp.hovered() {
                            p.border_strong
                        } else {
                            p.border_subtle
                        };
                        painter.rect_stroke(
                            rect,
                            CornerRadius::same(CARD_RADIUS as u8),
                            Stroke::new(1.0_f32, border_col),
                            StrokeKind::Inside,
                        );

                        let cy = rect.center().y;

                        // Semantic upload (warm amber) & download (fresh emerald) colors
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

                        // Left breathing status LED (completely hidden when set to `Off`)
                        if light_animated {
                            let led_center = Pos2::new(rect.left() + 13.0, cy);
                            if self.state == ConnState::Disconnected {
                                painter.circle_filled(led_center, 2.7, p.border_strong);
                            } else {
                                let connecting = self.state == ConnState::Connecting;
                                draw_light(
                                    painter,
                                    led_center,
                                    self.cfg.floating_pill_light,
                                    phase,
                                    if connecting { 0.3 } else { activity },
                                    if connecting { up_col } else { down_col },
                                );
                            }
                        }

                        // Two crisp stacked rows: upload (top) & download (bottom).
                        let up_y = cy - 8.5;
                        let down_y = cy + 8.5;

                        let alpha_mul = if self.state == ConnState::Disconnected {
                            0.72
                        } else {
                            1.0
                        };
                        let up_tint = up_col.gamma_multiply(alpha_mul);
                        let down_tint = down_col.gamma_multiply(alpha_mul);

                        let up_galley = ui.fonts(|f| {
                            f.layout_no_wrap(
                                format_card_speed(self.telemetry.tx_speed_bps),
                                FontId::proportional(12.5),
                                up_tint,
                            )
                        });
                        let down_galley = ui.fonts(|f| {
                            f.layout_no_wrap(
                                format_card_speed(self.telemetry.rx_speed_bps),
                                FontId::proportional(12.5),
                                down_tint,
                            )
                        });

                        // Fixed horizontal anchors in both normal and compact modes so the
                        // arrows and speed digits never jitter horizontally as values fluctuate.
                        let (arrow_x, text_x) = if light_animated {
                            (rect.left() + 25.5, rect.left() + 33.5)
                        } else {
                            (rect.left() + 11.5, rect.left() + 19.0)
                        };

                        draw_arrow(painter, Pos2::new(arrow_x, up_y), true, up_tint);
                        let up_ty = if up_galley.mesh_bounds.is_positive() {
                            up_y - up_galley.mesh_bounds.center().y
                        } else {
                            up_y - up_galley.size().y * 0.5
                        };
                        painter.galley(Pos2::new(text_x, up_ty), up_galley, up_tint);

                        draw_arrow(painter, Pos2::new(arrow_x, down_y), false, down_tint);
                        let down_ty = if down_galley.mesh_bounds.is_positive() {
                            down_y - down_galley.mesh_bounds.center().y
                        } else {
                            down_y - down_galley.size().y * 0.5
                        };
                        painter.galley(Pos2::new(text_x, down_ty), down_galley, down_tint);
                    });
            },
        );

        // Edge auto-hide (dock & tuck to left/right/top screen border)
        if is_hovered || is_dragging || self.floating_menu_open {
            self.floating_pill_last_hover = Instant::now();
        }
        // Set when we move the window ourselves this frame: `latest_outer_pos` was sampled
        // before the move and is stale (e.g. still the tucked position), so don't persist it.
        let mut moved_this_frame = false;
        if !fs_hidden {
            if cfg!(target_os = "windows") && self.cfg.floating_pill_edge_hide {
                let want_tuck = !is_hovered
                    && !is_dragging
                    && !self.floating_menu_open
                    && self.floating_pill_last_hover.elapsed() >= Duration::from_millis(420);
                if want_tuck && !self.floating_pill_edge_tucked {
                    if let Some([tx, ty]) = compute_tucked_pos(ppp, card_w) {
                        move_floating_card_physical(ppp, card_w, tx, ty);
                        self.floating_pill_edge_tucked = true;
                        moved_this_frame = true;
                    }
                } else if !want_tuck && self.floating_pill_edge_tucked {
                    if let Some([ux, uy]) = compute_untucked_pos(ppp, card_w) {
                        move_floating_card_physical(ppp, card_w, ux, uy);
                    }
                    self.floating_pill_edge_tucked = false;
                    moved_this_frame = true;
                }
            } else if self.floating_pill_edge_tucked {
                if let Some([ux, uy]) = compute_untucked_pos(ppp, card_w) {
                    move_floating_card_physical(ppp, card_w, ux, uy);
                }
                self.floating_pill_edge_tucked = false;
                moved_this_frame = true;
            }
        }

        // Debounced position persistence (skip while edge-tucked so docked anchor stays clean)
        if !self.floating_pill_edge_tucked
            && !moved_this_frame
            && let Some([nx, ny]) = latest_outer_pos
            && nx > -4000.0
            && ny > -4000.0
        {
            let moved = match self.cfg.floating_pill_pos {
                Some([ox, oy]) => (nx - ox).abs() > 2.0 || (ny - oy).abs() > 2.0,
                None => true,
            };
            if moved {
                self.cfg.floating_pill_pos = Some([nx, ny]);
                self.floating_pill_pos_dirty = Some(Instant::now());
            }
        }
        if let Some(ts) = self.floating_pill_pos_dirty
            && ts.elapsed() >= Duration::from_millis(450)
        {
            self.floating_pill_pos_dirty = None;
            save_config(&self.cfg);
        }

        if open_main {
            self.window_hidden_to_tray = false;
            wake_window(ctx);
            self.floating_pill_raise_frames = 8;
        }

        if let Some((card_vppp, card_outer)) = open_menu {
            let (logical_pos, phys_pos) =
                compute_card_menu_pos(card_vppp, card_w, card_outer, ctx.zoom_factor());
            self.floating_menu_pos = logical_pos;
            self.floating_menu_phys_pos = phys_pos;
            self.floating_menu_ever_focused = false;
            if self.floating_menu_open
                && matches!(
                    self.floating_menu_stage,
                    PopupStage::VisibleWaitRelease | PopupStage::VisibleArmed
                )
            {
                self.floating_menu_stage = PopupStage::Reveal;
            } else {
                self.floating_menu_stage = PopupStage::HiddenSetup;
                self.floating_menu_open = true;
            }
            ctx.request_repaint();
        }

        self.render_floating_card_menu(ctx, p);
    }

    fn render_floating_card_menu(&mut self, ctx: &egui::Context, p: ThemePalette) {
        if !self.floating_menu_open {
            return;
        }

        let mut close_menu = false;
        let mut picked: Option<CardMenuAction> = None;

        let topmost = self.cfg.floating_pill_always_on_top;
        let fs_hide = self.cfg.floating_pill_hide_fullscreen;
        let edge_hide = self.cfg.floating_pill_edge_hide;
        let locked = self.cfg.floating_pill_locked;
        let conn_label = match self.state {
            ConnState::Disconnected => "开启加速",
            ConnState::Connecting => "取消连接",
            ConnState::Connected => "断开加速",
        };
        let menu_pos = self.floating_menu_pos;
        let menu_phys = self.floating_menu_phys_pos;

        let menu_viewport = egui::ViewportBuilder::default()
            .with_title(FLOATING_MENU_TITLE)
            .with_visible(false)
            .with_decorations(false)
            .with_minimize_button(false)
            .with_maximize_button(false)
            .with_close_button(false)
            .with_always_on_top()
            .with_taskbar(false)
            .with_resizable(false)
            .with_inner_size([MENU_W, MENU_H])
            .with_position([menu_pos.x, menu_pos.y]);
        #[cfg(target_os = "macos")]
        let menu_viewport = menu_viewport.with_transparent(true);

        ctx.show_viewport_immediate(
            egui::ViewportId::from_hash_of("game_accel_floating_card_menu"),
            menu_viewport,
            |vctx, _class| {
                let vppp = vctx.pixels_per_point().max(1.0);
                let [px, py] = menu_phys.unwrap_or([
                    (menu_pos.x * vppp).round() as i32,
                    (menu_pos.y * vppp).round() as i32,
                ]);
                let mrect = PopupRect {
                    x: px,
                    y: py,
                    w: (MENU_W * vppp).round() as i32,
                    h: (MENU_H * vppp).round() as i32,
                    corner_diam: (MENU_RADIUS * 2.0 * vppp).round().max(10.0) as i32,
                };

                let focused = vctx.input(|i| i.viewport().focused);
                match self.floating_menu_stage {
                    PopupStage::Closed => {}
                    PopupStage::HiddenSetup => {
                        prepare_popup_window(FLOATING_MENU_TITLE, mrect);
                        self.floating_menu_stage = PopupStage::HiddenPaint;
                        vctx.request_repaint();
                        ctx.request_repaint();
                    }
                    PopupStage::HiddenPaint => {
                        self.floating_menu_stage = PopupStage::Reveal;
                        vctx.request_repaint();
                        ctx.request_repaint();
                    }
                    PopupStage::Reveal => {
                        reveal_popup_window(FLOATING_MENU_TITLE, mrect, vctx, menu_pos);
                        self.floating_menu_stage = PopupStage::VisibleWaitRelease;
                        vctx.request_repaint();
                        ctx.request_repaint();
                    }
                    PopupStage::VisibleWaitRelease => {
                        if focused == Some(true) {
                            self.floating_menu_ever_focused = true;
                        } else if self.floating_menu_ever_focused && focused == Some(false) {
                            close_menu = true;
                        }
                        if !any_mouse_button_down() {
                            self.floating_menu_stage = PopupStage::VisibleArmed;
                        } else {
                            vctx.request_repaint_after(Duration::from_millis(16));
                        }
                    }
                    PopupStage::VisibleArmed => {
                        if focused == Some(true) {
                            self.floating_menu_ever_focused = true;
                        } else if self.floating_menu_ever_focused && focused == Some(false) {
                            close_menu = true;
                        }
                        if is_popup_dismissed(
                            FLOATING_MENU_TITLE,
                            &mut self.floating_menu_ever_focused,
                        ) {
                            close_menu = true;
                        } else if !self.floating_menu_ever_focused {
                            vctx.request_repaint_after(Duration::from_millis(50));
                        }
                    }
                }

                if vctx
                    .input(|i| i.key_pressed(egui::Key::Escape) || i.viewport().close_requested())
                {
                    close_menu = true;
                }

                let menu_frame = Frame::new()
                    .fill(p.bg_card)
                    .inner_margin(Margin::symmetric(6, 7));
                #[cfg(target_os = "macos")]
                let menu_frame = menu_frame.corner_radius(CornerRadius::same(MENU_RADIUS as u8));

                egui::CentralPanel::default()
                    .frame(menu_frame)
                    .show(vctx, |ui| {
                        ui.spacing_mut().item_spacing = Vec2::new(0.0, 2.0);

                        if menu_row(ui, "窗口置顶显示", Some(topmost), false, p).clicked() {
                            picked = Some(CardMenuAction::ToggleTopmost);
                            close_menu = true;
                        }
                        if cfg!(target_os = "windows")
                            && menu_row(ui, "贴边自动隐藏", Some(edge_hide), false, p).clicked()
                        {
                            picked = Some(CardMenuAction::ToggleEdgeHide);
                            close_menu = true;
                        }
                        if cfg!(target_os = "windows")
                            && menu_row(ui, "全屏时自动隐藏", Some(fs_hide), false, p).clicked()
                        {
                            picked = Some(CardMenuAction::ToggleFullscreenHide);
                            close_menu = true;
                        }
                        if menu_row(ui, "锁定悬浮窗位置", Some(locked), false, p).clicked() {
                            picked = Some(CardMenuAction::ToggleLock);
                            close_menu = true;
                        }

                        ui.add_space(4.0);
                        hairline_divider(ui, p);
                        ui.add_space(4.0);

                        if menu_row(ui, conn_label, None, false, p).clicked() {
                            picked = Some(CardMenuAction::ToggleConnect);
                            close_menu = true;
                        }
                        if menu_row(ui, "查看流量详情", None, false, p).clicked() {
                            picked = Some(CardMenuAction::OpenDashboard);
                            close_menu = true;
                        }
                        if menu_row(ui, "关闭流量悬浮窗", None, true, p).clicked() {
                            picked = Some(CardMenuAction::CloseCard);
                            close_menu = true;
                        }

                        // Paint crisp 1px rounded border flush inside the viewport bounds so
                        // content height can never push the bottom stroke off-screen.
                        vctx.layer_painter(egui::LayerId::new(
                            egui::Order::Foreground,
                            egui::Id::new("floating_menu_border"),
                        ))
                        .rect_stroke(
                            vctx.screen_rect(),
                            CornerRadius::same(MENU_RADIUS as u8),
                            Stroke::new(1.0_f32, p.border_strong),
                            StrokeKind::Inside,
                        );
                    });
            },
        );

        if close_menu {
            self.close_floating_menu();
        }

        if let Some(act) = picked {
            match act {
                CardMenuAction::ToggleTopmost => {
                    self.cfg.floating_pill_always_on_top = !self.cfg.floating_pill_always_on_top;
                    save_config(&self.cfg);
                    self.floating_pill_raise_frames = 4;
                }
                CardMenuAction::ToggleFullscreenHide => {
                    self.cfg.floating_pill_hide_fullscreen =
                        !self.cfg.floating_pill_hide_fullscreen;
                    if !self.cfg.floating_pill_hide_fullscreen {
                        self.floating_pill_fs_hidden = false;
                    }
                    save_config(&self.cfg);
                }
                CardMenuAction::ToggleEdgeHide => {
                    self.cfg.floating_pill_edge_hide = !self.cfg.floating_pill_edge_hide;
                    save_config(&self.cfg);
                }
                CardMenuAction::ToggleLock => {
                    self.cfg.floating_pill_locked = !self.cfg.floating_pill_locked;
                    save_config(&self.cfg);
                }
                CardMenuAction::ToggleConnect => match self.state {
                    ConnState::Disconnected => self.start_connect(),
                    ConnState::Connecting | ConnState::Connected => self.stop_connect(),
                },
                CardMenuAction::OpenDashboard => {
                    self.active_tab = NavTab::Dashboard;
                    self.window_hidden_to_tray = false;
                    wake_window(ctx);
                    self.floating_pill_raise_frames = 8;
                }
                CardMenuAction::CloseCard => {
                    self.cfg.show_floating_pill = false;
                    self.floating_pill_pos_dirty = None;
                    self.floating_pill_edge_tucked = false;
                    save_config(&self.cfg);
                    self.show_toast("已隐藏桌面网速悬浮窗");
                }
            }
        }
    }
}

fn menu_row(
    ui: &mut egui::Ui,
    label: &str,
    checked: Option<bool>,
    is_danger: bool,
    p: ThemePalette,
) -> egui::Response {
    let (rect, resp) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), 28.0), Sense::click());
    if resp.hovered() {
        let fill = if is_danger {
            p.danger_soft
        } else {
            p.bg_nav_hover
        };
        ui.painter().rect_filled(rect, CornerRadius::same(6), fill);
    }

    if checked == Some(true) {
        // Crisp warm-amber checkmark matching reference style
        let cx = rect.left() + 14.0;
        let cy = rect.center().y;
        let check_col = if p.is_dark {
            Color32::from_rgb(245, 166, 86)
        } else {
            Color32::from_rgb(217, 119, 36)
        };
        let s = Stroke::new(1.6_f32, check_col);
        let p1 = Pos2::new(cx - 4.0, cy - 0.2);
        let p2 = Pos2::new(cx - 1.2, cy + 2.8);
        let p3 = Pos2::new(cx + 4.5, cy - 3.2);
        ui.painter().line_segment([p1, p2], s);
        ui.painter().line_segment([p2, p3], s);
    }

    let text_col = if is_danger && resp.hovered() {
        p.danger_text
    } else if is_danger {
        p.text_secondary
    } else {
        p.text_primary
    };
    let galley =
        ui.fonts(|f| f.layout_no_wrap(label.to_string(), FontId::proportional(FONT_SM), text_col));
    let ty = galley_center_y(rect, &galley);
    ui.painter()
        .galley(Pos2::new(rect.left() + 28.0, ty), galley, text_col);
    resp
}

fn draw_light(
    painter: &egui::Painter,
    center: Pos2,
    style: PillLightStyle,
    phase: f32,
    activity: f32,
    color: Color32,
) {
    use std::f32::consts::{PI, TAU};
    let angle = phase * TAU;
    match style {
        PillLightStyle::Off => {}
        PillLightStyle::Glow => {
            let radius = 6.0 + 1.5 * (1.0 - angle.cos());
            for layer in (1..=8).rev() {
                painter.circle_filled(
                    center,
                    radius * layer as f32 / 8.0,
                    color.gamma_multiply(0.085),
                );
            }
            painter.circle_filled(center, 2.7, color);
        }
        PillLightStyle::Ripple => {
            let tint = color.gamma_multiply(0.68 * (PI * phase).sin());
            painter.circle_stroke(center, 3.5 + 5.0 * phase, Stroke::new(1.0_f32, tint));
            painter.circle_filled(center, 2.7, color);
        }
        PillLightStyle::Orbit => {
            painter.circle_stroke(
                center,
                6.0,
                Stroke::new(1.2_f32, color.gamma_multiply(0.19)),
            );
            let points = (0..=10)
                .map(|i| center + Vec2::angled(angle + 1.7 * i as f32 / 10.0) * 6.0)
                .collect();
            painter.add(egui::Shape::line(points, Stroke::new(1.7_f32, color)));
            painter.circle_filled(center, 1.7, color);
        }
        PillLightStyle::Bars => {
            for i in 0..3 {
                let wave = (1.0 + (angle + i as f32 * 1.4).sin()) * 0.5;
                let height = 3.0 + (3.0 + 4.0 * activity) * wave;
                let pos = center + Vec2::new(4.0 * (i as f32 - 1.0), 0.0);
                painter.rect_filled(
                    egui::Rect::from_center_size(pos, Vec2::new(2.4, height)),
                    1,
                    color,
                );
            }
        }
    }
}

/// Draw a crisp vector up/down arrow centered at `c`.
fn draw_arrow(painter: &egui::Painter, c: Pos2, up: bool, col: Color32) {
    let s = Stroke::new(1.35_f32, col);
    let half_h = 3.8;
    let wing = 2.6;
    if up {
        let top = Pos2::new(c.x, c.y - half_h);
        let bot = Pos2::new(c.x, c.y + half_h);
        painter.line_segment([bot, top], s);
        painter.line_segment([top, Pos2::new(c.x - wing, top.y + wing)], s);
        painter.line_segment([top, Pos2::new(c.x + wing, top.y + wing)], s);
    } else {
        let top = Pos2::new(c.x, c.y - half_h);
        let bot = Pos2::new(c.x, c.y + half_h);
        painter.line_segment([top, bot], s);
        painter.line_segment([bot, Pos2::new(c.x - wing, bot.y - wing)], s);
        painter.line_segment([bot, Pos2::new(c.x + wing, bot.y - wing)], s);
    }
}

fn format_card_speed(bytes_per_sec: f64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    let v = bytes_per_sec.max(0.0);
    if v >= MB * 100.0 {
        format!("{:.0} MB/s", v / MB)
    } else if v >= MB * 10.0 {
        format!("{:.1} MB/s", v / MB)
    } else if v >= MB {
        format!("{:.2} MB/s", v / MB)
    } else if v >= KB * 100.0 {
        format!("{:.0} KB/s", v / KB)
    } else {
        format!("{:.1} KB/s", v / KB)
    }
}

#[cfg(test)]
mod tests {
    use super::led_activity;

    #[test]
    fn led_activity_scale() {
        assert_eq!(led_activity(0.0), 0.0);
        assert_eq!(led_activity(1024.0), 0.0);
        let k_100k = led_activity(100.0 * 1024.0); // ~0.5
        assert!((0.45..0.55).contains(&k_100k), "{k_100k}");
        assert_eq!(led_activity(10.0 * 1024.0 * 1024.0), 1.0);
        assert_eq!(led_activity(1e12), 1.0);
        assert!(led_activity(10.0 * 1024.0) < led_activity(1024.0 * 1024.0));
    }
}
