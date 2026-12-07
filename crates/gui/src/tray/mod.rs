#[cfg(target_os = "windows")]
mod win32;

#[cfg(target_os = "windows")]
pub(crate) use win32::{apply_win11_rounded_corners_to, find_own_window, strip_native_chrome};

use crate::ConnState;
use crate::logger::log_line;
use crate::storage::TrayStyle;
use crate::theme::build_brand_icon;
use eframe::egui::{self, Pos2};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum TrayCmd {
    Show,
    ToggleConnect,
    TogglePopover(f64, f64),
    Quit,
}

pub struct TrayHandle {
    tray: TrayIcon,
    #[cfg(not(target_os = "macos"))]
    use_panel: Arc<AtomicBool>,
    icon_idle: Icon,
    icon_connecting: Icon,
    icon_connected: Icon,
}

impl TrayHandle {
    /// Switch between floating popover panel and native OS tray menu without restarting.
    #[cfg(not(target_os = "macos"))]
    pub fn set_style(&self, style: TrayStyle) {
        let is_panel = style == TrayStyle::Panel;
        self.use_panel.store(is_panel, Ordering::Relaxed);
        self.tray.set_show_menu_on_left_click(false);
        if is_panel {
            self.tray.set_menu(None);
        } else {
            self.tray.set_menu(Some(Box::new(build_native_menu())));
        }
    }

    /// Sync the system tray icon (hollow idle / half connecting / solid connected) and tooltip
    /// with the active tunnel state.
    pub fn set_conn_state(&self, state: ConnState) {
        let (icon, tip) = match state {
            ConnState::Disconnected => (&self.icon_idle, "GameAccel - 待机就绪"),
            ConnState::Connecting => (&self.icon_connecting, "GameAccel - 连接协商中"),
            ConnState::Connected => (&self.icon_connected, "GameAccel - 隧道保护中"),
        };
        let _ = self.tray.set_icon(Some(icon.clone()));
        let _ = self.tray.set_tooltip(Some(tip));
    }
}

fn build_native_menu() -> Menu {
    let item_show = MenuItem::with_id("show", "显示主窗口", true, None);
    let item_toggle = MenuItem::with_id("toggle", "连接 / 断开加速", true, None);
    let item_quit = MenuItem::with_id("quit", "退出 GameAccel", true, None);

    let menu = Menu::new();
    let _ = menu.append(&item_show);
    let _ = menu.append(&item_toggle);
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&item_quit);
    menu
}

/// Lifecycle stages for borderless popup viewports (floating card context menu & tray panel).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum PopupStage {
    #[default]
    Closed,
    HiddenSetup,
    HiddenPaint,
    Reveal,
    VisibleWaitRelease,
    VisibleArmed,
}

#[cfg_attr(
    not(windows),
    expect(
        dead_code,
        reason = "Only Win32 consumes the popup's physical pixel bounds"
    )
)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct PopupRect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
    pub corner_diam: i32,
}

/// Prepare a hidden borderless popup window for flicker-free reveal (Win32 no-op elsewhere).
pub(crate) fn prepare_popup_window(title: &str, rect: PopupRect) {
    #[cfg(target_os = "windows")]
    win32::prepare_popup_window(title, rect);
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (title, rect);
    }
}

/// Reveal an already-painted popup window and focus it.
pub(crate) fn reveal_popup_window(title: &str, rect: PopupRect, vctx: &egui::Context, pos: Pos2) {
    #[cfg(target_os = "windows")]
    {
        let _ = (vctx, pos);
        win32::reveal_popup_window(title, rect);
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (title, rect);
        vctx.send_viewport_cmd(egui::ViewportCommand::OuterPosition(pos));
        vctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
        vctx.send_viewport_cmd(egui::ViewportCommand::Focus);
    }
}

/// Immediately hide a popup window before eframe drops its viewport.
pub(crate) fn hide_popup_window(title: &str) {
    #[cfg(target_os = "windows")]
    win32::hide_popup_window(title);
    #[cfg(not(target_os = "windows"))]
    {
        let _ = title;
    }
}

pub(crate) fn any_mouse_button_down() -> bool {
    #[cfg(target_os = "windows")]
    {
        win32::any_mouse_button_down()
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

/// Returns `true` when the popup lost foreground focus or the user clicked outside its bounds.
pub(crate) fn is_popup_dismissed(title: &str, ever_focused: &mut bool) -> bool {
    #[cfg(target_os = "windows")]
    {
        win32::is_popup_dismissed(title, ever_focused)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (title, ever_focused);
        false
    }
}

/// Apply Windows 11 native DWM rounded corners (or Windows 10 GDI region fallback) to the main
/// window; returns `true` when native DWM rounding & border are active.
pub fn ensure_main_window_region(
    is_maximized: bool,
    radius_points: f32,
    border_col: egui::Color32,
    bg_col: egui::Color32,
    ppp: f32,
) -> bool {
    #[cfg(target_os = "windows")]
    {
        win32::ensure_main_window_region(is_maximized, radius_points, border_col, bg_col, ppp)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (is_maximized, radius_points, border_col, bg_col, ppp);
        false
    }
}

/// Hide the main window to system tray off-screen while keeping eframe's event loop alive.
pub fn hide_window_to_tray() {
    #[cfg(target_os = "windows")]
    win32::hide_window_to_tray();
}

/// Restore and focus the main window.
///
/// Commands are sent explicitly to `ViewportId::ROOT`: this is also called from background
/// threads, and `ctx.send_viewport_cmd` targets whichever viewport the UI thread happens to be
/// rendering at that moment.
pub fn wake_window(ctx: &egui::Context) {
    use egui::ViewportId;
    #[cfg(target_os = "windows")]
    win32::show_and_focus_window("GameAccel");
    ctx.send_viewport_cmd_to(ViewportId::ROOT, egui::ViewportCommand::Visible(true));
    ctx.send_viewport_cmd_to(ViewportId::ROOT, egui::ViewportCommand::Minimized(false));
    ctx.send_viewport_cmd_to(ViewportId::ROOT, egui::ViewportCommand::Focus);
    ctx.request_repaint_of(ViewportId::ROOT);
}

#[cfg(any(target_os = "macos", test))]
fn clamp_top_bar_popover(
    cursor_x: f32,
    cursor_y: f32,
    pop_w: f32,
    pop_h: f32,
    monitor_size: Option<egui::Vec2>,
) -> Pos2 {
    let margin = 12.0_f32;
    // Clears a notch menu bar (~37pt). A normal menu bar is 24pt.
    let top_min = 40.0_f32;
    let mut x = (cursor_x - pop_w * 0.5).max(margin);
    let mut y = (cursor_y + 12.0).max(top_min);
    // `monitor_size` is the main window's monitor, while the status item lives on the
    // menu-bar display. Clamping to the wrong screen pulls the panel off the icon.
    if let Some(mon) = monitor_size
        && (0.0..=mon.x).contains(&cursor_x)
        && (0.0..=mon.y).contains(&cursor_y)
    {
        let max_x = (mon.x - pop_w - margin).max(margin);
        let max_y = (mon.y - pop_h - margin).max(top_min);
        x = x.clamp(margin, max_x);
        y = y.clamp(top_min, max_y);
    }
    Pos2::new(x, y)
}

/// Convert physical cursor coordinates `(px, py)` into logical coordinates clamped inside
/// the active monitor's work area so the popover never overflows off-screen.
pub fn clamp_popover_position(
    px: f64,
    py: f64,
    pop_w: f32,
    pop_h: f32,
    ppp: f32,
    monitor_size: Option<egui::Vec2>,
) -> Pos2 {
    let ppp = ppp.max(1.0);
    let cursor_x = px as f32 / ppp;
    let cursor_y = py as f32 / ppp;

    #[cfg(target_os = "macos")]
    {
        clamp_top_bar_popover(cursor_x, cursor_y, pop_w, pop_h, monitor_size)
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = monitor_size;

        #[cfg(target_os = "windows")]
        if let Some(pos) =
            win32::clamp_popover_to_monitor(px, py, cursor_x, cursor_y, pop_w, pop_h, ppp)
        {
            return pos;
        }

        Pos2::new(
            (cursor_x - pop_w * 0.5).max(12.0),
            (cursor_y - pop_h - 10.0).max(12.0),
        )
    }
}

pub fn init_tray<F, Q>(
    ctx: egui::Context,
    initial_style: TrayStyle,
    on_cmd: F,
    force_quit_cleanup: Q,
) -> Option<TrayHandle>
where
    F: Fn(TrayCmd) + Send + 'static,
    Q: Fn() + Send + Sync + 'static,
{
    let make_icon = |fill: f32| -> Option<Icon> {
        let d = build_brand_icon(fill);
        match Icon::from_rgba(d.rgba, d.width, d.height) {
            Ok(i) => Some(i),
            Err(e) => {
                log_line("ERROR", &format!("托盘图标创建失败: {e}"));
                None
            }
        }
    };
    let icon_idle = make_icon(0.0)?;
    let icon_connecting = make_icon(0.52)?;
    let icon_connected = make_icon(1.0)?;

    let use_panel = Arc::new(AtomicBool::new(initial_style == TrayStyle::Panel));
    let mut builder = TrayIconBuilder::new()
        .with_tooltip("GameAccel - 待机就绪")
        .with_icon(icon_idle.clone())
        .with_menu_on_left_click(false);
    if initial_style == TrayStyle::Menu {
        builder = builder.with_menu(Box::new(build_native_menu()));
    }

    let tray = match builder.build() {
        Ok(t) => {
            log_line("INFO", "系统托盘初始化成功");
            t
        }
        Err(e) => {
            log_line("ERROR", &format!("系统托盘创建失败: {e}"));
            return None;
        }
    };

    let cleanup = Arc::new(force_quit_cleanup);
    #[cfg(not(target_os = "macos"))]
    let panel_flag = use_panel.clone();
    #[cfg(target_os = "macos")]
    let panel_flag = use_panel;

    std::thread::spawn(move || {
        let menu_rx = MenuEvent::receiver();
        let tray_rx = TrayIconEvent::receiver();
        loop {
            while let Ok(ev) = menu_rx.try_recv() {
                log_line("INFO", &format!("收到托盘菜单事件: id={}", ev.id.0));
                match ev.id.0.as_str() {
                    "show" => {
                        wake_window(&ctx);
                        on_cmd(TrayCmd::Show);
                    }
                    "toggle" => {
                        on_cmd(TrayCmd::ToggleConnect);
                        ctx.request_repaint_of(egui::ViewportId::ROOT);
                    }
                    "quit" => {
                        log_line("INFO", "执行托盘退出：开始清理连接、TUN 路由与系统代理...");
                        on_cmd(TrayCmd::Quit);
                        cleanup();
                        ctx.send_viewport_cmd_to(
                            egui::ViewportId::ROOT,
                            egui::ViewportCommand::Close,
                        );
                        ctx.request_repaint_of(egui::ViewportId::ROOT);
                        #[cfg(target_os = "macos")]
                        return;
                        #[cfg(not(target_os = "macos"))]
                        {
                            std::thread::sleep(Duration::from_millis(350));
                            log_line("INFO", "========== GameAccel 正常退出 ==========");
                            crate::hard_exit(0);
                        }
                    }
                    _ => {}
                }
            }

            while let Ok(ev) = tray_rx.try_recv() {
                if let TrayIconEvent::Click {
                    button,
                    button_state: MouseButtonState::Up,
                    position,
                    ..
                } = ev
                {
                    match button {
                        MouseButton::Left => {
                            log_line("INFO", "左键点击托盘图标，唤起主窗口");
                            wake_window(&ctx);
                            on_cmd(TrayCmd::Show);
                        }
                        MouseButton::Right if panel_flag.load(Ordering::Relaxed) => {
                            on_cmd(TrayCmd::TogglePopover(position.x, position.y));
                            ctx.request_repaint_of(egui::ViewportId::ROOT);
                        }
                        _ => {}
                    }
                }
            }

            std::thread::sleep(Duration::from_millis(60));
        }
    });

    Some(TrayHandle {
        tray,
        #[cfg(not(target_os = "macos"))]
        use_panel,
        icon_idle,
        icon_connecting,
        icon_connected,
    })
}

#[cfg(test)]
mod tests {
    use super::clamp_top_bar_popover;
    use eframe::egui::Vec2;

    #[test]
    fn macos_top_bar_popover_opens_below_menu_bar_and_clamps_right_edge() {
        let pos = clamp_top_bar_popover(1420.0, 14.0, 328.0, 420.0, Some(Vec2::new(1440.0, 900.0)));
        assert!(pos.y >= 32.0, "must stay below top menu bar, got {}", pos.y);
        assert!(
            pos.x + 328.0 <= 1440.0 - 12.0 + f32::EPSILON,
            "must stay inside right monitor edge, got {}",
            pos.x
        );
    }

    #[test]
    fn macos_popover_is_not_pulled_onto_a_different_monitor() {
        // Cursor is on a display to the right of the main window's 1440-wide monitor.
        let pos = clamp_top_bar_popover(2200.0, 14.0, 328.0, 420.0, Some(Vec2::new(1440.0, 900.0)));
        assert!(
            pos.x > 1440.0,
            "must stay by the status item, got {}",
            pos.x
        );
        assert!(pos.y >= 40.0);
    }
}
