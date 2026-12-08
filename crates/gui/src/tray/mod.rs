#[cfg(any(target_os = "macos", test))]
mod menubar_speed;
#[cfg(target_os = "windows")]
mod win32;

#[cfg(target_os = "windows")]
pub(crate) use win32::{apply_win11_rounded_corners_to, find_own_window, strip_native_chrome};

use crate::ConnState;
use crate::logger::log_line;
use crate::storage::{ProxyMode, RouteMode, TrayStyle};
use crate::theme::build_brand_icon;
use eframe::egui::{self, Pos2};
use protocol::share::NodeProfile;
use std::sync::Arc;
#[cfg(not(target_os = "macos"))]
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

#[derive(Debug, Clone, PartialEq)]
pub enum TrayCmd {
    Show,
    ToggleConnect,
    #[cfg(not(target_os = "macos"))]
    TogglePopover(f64, f64),
    SwitchProxyMode(ProxyMode),
    SwitchRouteMode(RouteMode),
    SwitchNode(String),
    SwitchDomesticNode(String),
    Quit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TrayMenuSnapshot {
    state: ConnState,
    proxy_mode: ProxyMode,
    route_mode: RouteMode,
    active_node_id: String,
    domestic_node_id: Option<String>,
    nodes: Vec<(String, String)>,
}

impl TrayMenuSnapshot {
    fn matches(
        &self,
        state: ConnState,
        proxy_mode: ProxyMode,
        route_mode: RouteMode,
        active_node_id: &str,
        domestic_node_id: Option<&str>,
        nodes: &[NodeProfile],
    ) -> bool {
        self.state == state
            && self.proxy_mode == proxy_mode
            && self.route_mode == route_mode
            && self.active_node_id == active_node_id
            && self.domestic_node_id.as_deref() == domestic_node_id
            && self.nodes.len() == nodes.len()
            && self
                .nodes
                .iter()
                .zip(nodes)
                .all(|((id, name), n)| id == &n.id && name == &n.name)
    }

    fn from_state(
        state: ConnState,
        proxy_mode: ProxyMode,
        route_mode: RouteMode,
        active_node_id: &str,
        domestic_node_id: Option<&str>,
        nodes: &[NodeProfile],
    ) -> Self {
        Self {
            state,
            proxy_mode,
            route_mode,
            active_node_id: active_node_id.to_string(),
            domestic_node_id: domestic_node_id.map(ToOwned::to_owned),
            nodes: nodes
                .iter()
                .map(|n| (n.id.clone(), n.name.clone()))
                .collect(),
        }
    }

    fn effective_active_node_id(&self) -> Option<&str> {
        self.nodes
            .iter()
            .find(|(id, _)| id == &self.active_node_id)
            .or_else(|| self.nodes.first())
            .map(|(id, _)| id.as_str())
    }

    fn active_node_name(&self) -> Option<&str> {
        self.nodes
            .iter()
            .find(|(id, _)| id == &self.active_node_id)
            .or_else(|| self.nodes.first())
            .map(|(_, name)| name.as_str())
    }
}

pub struct TrayHandle {
    tray: TrayIcon,
    #[cfg(not(target_os = "macos"))]
    use_panel: Arc<AtomicBool>,
    icon_idle: Icon,
    icon_connecting: Icon,
    icon_connected: Icon,
    last_menu: Option<TrayMenuSnapshot>,
    #[cfg(target_os = "macos")]
    speed_renderer: Option<menubar_speed::MenubarSpeedRenderer>,
    #[cfg(target_os = "macos")]
    last_speed_lines: Option<(String, String)>,
}

impl TrayHandle {
    fn icon_and_tip(&self, state: ConnState) -> (&Icon, &'static str) {
        match state {
            ConnState::Disconnected => (&self.icon_idle, "GameAccel - 待机就绪"),
            ConnState::Connecting => (&self.icon_connecting, "GameAccel - 连接协商中"),
            ConnState::Connected => (&self.icon_connected, "GameAccel - 隧道保护中"),
        }
    }
    /// 在浮动弹层和原生系统托盘菜单之间切换，不用重启。
    #[cfg(not(target_os = "macos"))]
    pub fn set_style(&self, style: TrayStyle) {
        let is_panel = style == TrayStyle::Panel;
        self.use_panel.store(is_panel, Ordering::Relaxed);
        self.tray.set_show_menu_on_left_click(false);
        if is_panel {
            self.tray.set_menu(None);
        } else {
            self.tray
                .set_menu(Some(Box::new(build_native_menu(self.last_menu.as_ref()))));
        }
    }

    /// 按当前隧道状态同步系统托盘图标（空闲镂空、连接中一半、已连接实心）和提示文字。
    pub fn set_conn_state(&mut self, state: ConnState) {
        let (icon, tip) = self.icon_and_tip(state);
        #[cfg(target_os = "macos")]
        let keep_speed_icon = state == ConnState::Connected && self.last_speed_lines.is_some();
        #[cfg(not(target_os = "macos"))]
        let keep_speed_icon = false;
        if !keep_speed_icon {
            let _ = self.tray.set_icon(Some(icon.clone()));
            #[cfg(target_os = "macos")]
            {
                self.last_speed_lines = None;
            }
        }
        let _ = self.tray.set_tooltip(Some(tip));
    }

    /// 只在离散状态、模式或节点列表变化时重建原生状态栏菜单。
    pub fn sync_menu_if_changed(
        &mut self,
        state: ConnState,
        proxy_mode: ProxyMode,
        route_mode: RouteMode,
        active_node_id: &str,
        domestic_node_id: Option<&str>,
        nodes: &[NodeProfile],
    ) {
        if self.last_menu.as_ref().is_some_and(|prev| {
            prev.matches(
                state,
                proxy_mode,
                route_mode,
                active_node_id,
                domestic_node_id,
                nodes,
            )
        }) {
            return;
        }
        let snap = TrayMenuSnapshot::from_state(
            state,
            proxy_mode,
            route_mode,
            active_node_id,
            domestic_node_id,
            nodes,
        );
        #[cfg(not(target_os = "macos"))]
        let apply_native = !self.use_panel.load(Ordering::Relaxed);
        #[cfg(target_os = "macos")]
        let apply_native = true;
        if apply_native {
            self.tray
                .set_menu(Some(Box::new(build_native_menu(Some(&snap)))));
        }
        self.last_menu = Some(snap);
    }

    /// 更新 macOS 顶部菜单栏上下双行实时网速（2x Retina 模板图，自动适配浅/深色菜单栏）。
    /// 传入 `None` 时恢复为彩色品牌图标。
    #[cfg(target_os = "macos")]
    pub fn sync_menubar_speed(&mut self, state: ConnState, speed: Option<(f64, f64)>) {
        let Some((tx_bps, rx_bps)) = speed else {
            if self.last_speed_lines.take().is_some() {
                self.tray.set_title(None::<&str>);
                let (icon, _) = self.icon_and_tip(state);
                let _ = self.tray.set_icon(Some(icon.clone()));
            }
            return;
        };

        let lines = menubar_speed::format_menubar_speed_lines(tx_bps, rx_bps);
        if self.last_speed_lines.as_ref() == Some(&lines) {
            return;
        }

        let renderer = self
            .speed_renderer
            .get_or_insert_with(menubar_speed::MenubarSpeedRenderer::new);
        let rgba = renderer.render_rgba(&lines.0, &lines.1);
        match Icon::from_rgba(rgba, menubar_speed::MENUBAR_W, menubar_speed::MENUBAR_H) {
            Ok(icon) => {
                self.tray.set_title(None::<&str>);
                let _ = self.tray.set_icon_templated(Some(icon));
                self.last_speed_lines = Some(lines);
            }
            Err(e) => {
                log_line("WARN", &format!("菜单栏网速图标构建失败: {e}"));
            }
        }
    }
}

fn parse_tray_menu_action(id: &str) -> Option<TrayCmd> {
    match id {
        "show" => Some(TrayCmd::Show),
        "toggle" => Some(TrayCmd::ToggleConnect),
        "quit" => Some(TrayCmd::Quit),
        "proxy:tun" => Some(TrayCmd::SwitchProxyMode(ProxyMode::Tun)),
        "proxy:sys" => Some(TrayCmd::SwitchProxyMode(ProxyMode::SystemProxy)),
        "proxy:manual" => Some(TrayCmd::SwitchProxyMode(ProxyMode::Manual)),
        "route:rule" => Some(TrayCmd::SwitchRouteMode(RouteMode::Rule)),
        "route:dual" => Some(TrayCmd::SwitchRouteMode(RouteMode::Dual)),
        "route:global" => Some(TrayCmd::SwitchRouteMode(RouteMode::Global)),
        "route:direct" => Some(TrayCmd::SwitchRouteMode(RouteMode::Direct)),
        other => other
            .strip_prefix("node:")
            .filter(|node_id| !node_id.is_empty())
            .map(|node_id| TrayCmd::SwitchNode(node_id.to_string()))
            .or_else(|| {
                other
                    .strip_prefix("domestic:")
                    .filter(|node_id| !node_id.is_empty())
                    .map(|node_id| TrayCmd::SwitchDomesticNode(node_id.to_string()))
            }),
    }
}

fn build_native_menu(snapshot: Option<&TrayMenuSnapshot>) -> Menu {
    let menu = Menu::new();

    if let Some(snap) = snapshot {
        let status_label = match snap.state {
            ConnState::Disconnected => "状态：待机就绪".to_string(),
            ConnState::Connecting => "状态：连接协商中…".to_string(),
            ConnState::Connected => match snap.active_node_name() {
                Some(name) => format!("状态：已连接 · {name}"),
                None => "状态：已连接".to_string(),
            },
        };
        let (toggle_label, toggle_enabled) = match snap.state {
            ConnState::Disconnected if snap.nodes.is_empty() => ("开启加速（请先添加节点）", false),
            ConnState::Disconnected => ("开启加速", true),
            ConnState::Connecting => ("取消连接", true),
            ConnState::Connected => ("断开加速", true),
        };
        let _ = menu.append(&MenuItem::new(status_label, false, None));
        let _ = menu.append(&MenuItem::with_id(
            "toggle",
            toggle_label,
            toggle_enabled,
            None,
        ));
        let _ = menu.append(&PredefinedMenuItem::separator());

        let proxy_sub = Submenu::new("接管模式", true);
        for (id, label, mode) in [
            ("proxy:tun", "游戏 TUN", ProxyMode::Tun),
            ("proxy:sys", "系统代理", ProxyMode::SystemProxy),
            ("proxy:manual", "仅端口", ProxyMode::Manual),
        ] {
            let _ = proxy_sub.append(&CheckMenuItem::with_id(
                id,
                label,
                true,
                snap.proxy_mode == mode,
                None,
            ));
        }
        let _ = menu.append(&proxy_sub);

        let route_sub = Submenu::new("分流模式", true);
        for (id, mode) in [
            ("route:rule", RouteMode::Rule),
            ("route:dual", RouteMode::Dual),
            ("route:global", RouteMode::Global),
            ("route:direct", RouteMode::Direct),
        ] {
            let _ = route_sub.append(&CheckMenuItem::with_id(
                id,
                mode.label(),
                true,
                snap.route_mode == mode,
                None,
            ));
        }
        let _ = menu.append(&route_sub);

        let nodes_sub = Submenu::new("切换节点", true);
        if snap.nodes.is_empty() {
            let _ = nodes_sub.append(&MenuItem::new("暂无节点", false, None));
        } else {
            let active_id = snap.effective_active_node_id();
            for (id, name) in &snap.nodes {
                let _ = nodes_sub.append(&CheckMenuItem::with_id(
                    format!("node:{id}"),
                    name,
                    true,
                    active_id == Some(id.as_str()),
                    None,
                ));
            }
        }
        let _ = menu.append(&nodes_sub);

        if snap.route_mode == RouteMode::Dual {
            let domestic_sub = Submenu::new("国内出口", true);
            if snap.nodes.is_empty() {
                let _ = domestic_sub.append(&MenuItem::new("暂无节点", false, None));
            } else {
                for (id, name) in &snap.nodes {
                    let _ = domestic_sub.append(&CheckMenuItem::with_id(
                        format!("domestic:{id}"),
                        name,
                        true,
                        snap.domestic_node_id.as_deref() == Some(id.as_str()),
                        None,
                    ));
                }
            }
            let _ = menu.append(&domestic_sub);
        }

        let _ = menu.append(&PredefinedMenuItem::separator());
    } else {
        let _ = menu.append(&MenuItem::with_id("toggle", "连接 / 断开加速", true, None));
        let _ = menu.append(&PredefinedMenuItem::separator());
    }

    let _ = menu.append(&MenuItem::with_id("show", "显示主窗口", true, None));
    let _ = menu.append(&MenuItem::with_id("quit", "退出 GameAccel", true, None));
    menu
}

/// 无边框弹层视口的生命周期阶段（浮动卡片右键菜单和托盘面板）。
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
    expect(dead_code, reason = "只有 Win32 会用到弹层的物理像素边界")
)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct PopupRect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
    pub corner_diam: i32,
}

/// 准备一个隐藏的无边框弹层窗口，以便无闪烁地显示出来（Win32；其他平台空操作）。
pub(crate) fn prepare_popup_window(title: &str, rect: PopupRect) {
    #[cfg(target_os = "windows")]
    win32::prepare_popup_window(title, rect);
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (title, rect);
    }
}

/// 显示一个已经画好的弹层窗口，并给它焦点。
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

/// 在 eframe 丢掉视口之前立刻藏起弹层窗口。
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

/// 弹层失去前台焦点，或用户点到它边界外面时返回 `true`。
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

/// 给主窗口应用 Windows 11 原生 DWM 圆角（或 Windows 10 的 GDI 区域回退）；
/// 原生 DWM 圆角和边框生效时返回 `true`。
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

/// 把主窗口收到系统托盘、停到屏幕外，同时保持 eframe 的事件循环活着。
pub fn hide_window_to_tray() {
    #[cfg(target_os = "windows")]
    win32::hide_window_to_tray();
}

/// 恢复主窗口并给它焦点。
/// 命令显式发给 `ViewportId::ROOT`：这里也会从后台线程调用，
/// 而 `ctx.send_viewport_cmd` 会打到界面线程当时正在画的那个视口。
pub fn wake_window(ctx: &egui::Context) {
    use egui::ViewportId;
    #[cfg(target_os = "windows")]
    win32::show_and_focus_window("GameAccel");
    ctx.send_viewport_cmd_to(ViewportId::ROOT, egui::ViewportCommand::Visible(true));
    ctx.send_viewport_cmd_to(ViewportId::ROOT, egui::ViewportCommand::Minimized(false));
    ctx.send_viewport_cmd_to(ViewportId::ROOT, egui::ViewportCommand::Focus);
    ctx.request_repaint_of(ViewportId::ROOT);
}

#[cfg(test)]
fn clamp_top_bar_popover(
    cursor_x: f32,
    cursor_y: f32,
    pop_w: f32,
    pop_h: f32,
    monitor_size: Option<egui::Vec2>,
) -> Pos2 {
    let margin = 12.0_f32;
    // 避开刘海菜单栏（大约 37 点）。普通菜单栏是 24 点。
    let top_min = 40.0_f32;
    let mut x = (cursor_x - pop_w * 0.5).max(margin);
    let mut y = (cursor_y + 12.0).max(top_min);
    // `monitor_size` 是主窗口所在的显示器，状态项却在菜单栏那块屏幕上。
    // 夹到错误的屏幕会把面板从图标上拉走。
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

/// 把物理光标坐标 `(px, py)` 转成逻辑坐标，并夹在当前显示器的工作区里，
/// 这样弹层不会溢出屏幕（macOS 使用原生顶部菜单栏，不打开自定义托盘弹层）。
#[cfg(not(target_os = "macos"))]
pub fn clamp_popover_position(
    px: f64,
    py: f64,
    pop_w: f32,
    pop_h: f32,
    ppp: f32,
    monitor_size: Option<egui::Vec2>,
) -> Pos2 {
    let _ = monitor_size;
    let ppp = ppp.max(1.0);
    let cursor_x = px as f32 / ppp;
    let cursor_y = py as f32 / ppp;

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

    // macOS 状态项点击时打开菜单。左键不能同时还把主窗口拉起来。
    // 「显示主窗口」是菜单项。Windows 仍保留弹层或菜单的选择。
    #[cfg(target_os = "macos")]
    let _ = initial_style;
    #[cfg(target_os = "macos")]
    let builder = TrayIconBuilder::new()
        .with_autosave_name("local.game-accel.status-item")
        .with_tooltip("GameAccel - 待机就绪")
        .with_icon(icon_idle.clone())
        .with_menu(Box::new(build_native_menu(None)))
        .with_menu_on_left_click(true)
        .with_menu_on_right_click(true);
    #[cfg(not(target_os = "macos"))]
    let use_panel = Arc::new(AtomicBool::new(initial_style == TrayStyle::Panel));
    #[cfg(not(target_os = "macos"))]
    let builder = {
        let mut builder = TrayIconBuilder::new()
            .with_tooltip("GameAccel - 待机就绪")
            .with_icon(icon_idle.clone())
            .with_menu_on_left_click(false);
        if initial_style == TrayStyle::Menu {
            builder = builder.with_menu(Box::new(build_native_menu(None)));
        }
        builder
    };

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

    std::thread::spawn(move || {
        let menu_rx = MenuEvent::receiver();
        let tray_rx = TrayIconEvent::receiver();
        loop {
            while let Ok(ev) = menu_rx.try_recv() {
                log_line("INFO", &format!("收到托盘菜单事件: id={}", ev.id.0));
                match parse_tray_menu_action(ev.id.0.as_str()) {
                    Some(TrayCmd::Show) => {
                        wake_window(&ctx);
                        on_cmd(TrayCmd::Show);
                    }
                    Some(TrayCmd::Quit) => {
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
                    Some(cmd) => {
                        on_cmd(cmd);
                        ctx.request_repaint_of(egui::ViewportId::ROOT);
                    }
                    None => {}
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
                    #[cfg(target_os = "macos")]
                    let _ = position;
                    match button {
                        MouseButton::Left => {
                            // 状态项菜单由 tray-icon 显示。这里再打开主窗口会盖住那个菜单。
                            #[cfg(not(target_os = "macos"))]
                            {
                                log_line("INFO", "左键点击托盘图标，唤起主窗口");
                                wake_window(&ctx);
                                on_cmd(TrayCmd::Show);
                            }
                        }
                        #[cfg(not(target_os = "macos"))]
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
        last_menu: None,
        #[cfg(target_os = "macos")]
        speed_renderer: None,
        #[cfg(target_os = "macos")]
        last_speed_lines: None,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        ConnState, ProxyMode, RouteMode, TrayCmd, TrayMenuSnapshot, clamp_top_bar_popover,
        parse_tray_menu_action,
    };
    use eframe::egui::Vec2;

    #[test]
    fn tray_menu_snapshot_falls_back_to_first_node_when_active_id_missing() {
        let snap = TrayMenuSnapshot {
            state: ConnState::Connected,
            proxy_mode: ProxyMode::Tun,
            route_mode: RouteMode::Rule,
            active_node_id: "stale-id".to_string(),
            domestic_node_id: None,
            nodes: vec![
                ("hk-01".to_string(), "香港 01".to_string()),
                ("jp-01".to_string(), "日本 01".to_string()),
            ],
        };
        assert_eq!(snap.effective_active_node_id(), Some("hk-01"));
        assert_eq!(snap.active_node_name(), Some("香港 01"));
        assert!(!snap.matches(
            ConnState::Connected,
            ProxyMode::Tun,
            RouteMode::Rule,
            "stale-id",
            Some("jp-01"),
            &[],
        ));
    }

    #[test]
    fn parses_tray_menu_actions() {
        assert_eq!(parse_tray_menu_action("show"), Some(TrayCmd::Show));
        assert_eq!(
            parse_tray_menu_action("toggle"),
            Some(TrayCmd::ToggleConnect)
        );
        assert_eq!(
            parse_tray_menu_action("proxy:tun"),
            Some(TrayCmd::SwitchProxyMode(ProxyMode::Tun))
        );
        assert_eq!(
            parse_tray_menu_action("route:dual"),
            Some(TrayCmd::SwitchRouteMode(RouteMode::Dual))
        );
        assert_eq!(
            parse_tray_menu_action("node:hk-01"),
            Some(TrayCmd::SwitchNode("hk-01".to_string()))
        );
        assert_eq!(
            parse_tray_menu_action("domestic:cn-01"),
            Some(TrayCmd::SwitchDomesticNode("cn-01".to_string()))
        );
        assert_eq!(parse_tray_menu_action("node:"), None);
        assert_eq!(parse_tray_menu_action("domestic:"), None);
        assert_eq!(parse_tray_menu_action("unknown"), None);
    }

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
        // 光标在主窗口那块 1440 宽显示器右边的另一块屏幕上。
        let pos = clamp_top_bar_popover(2200.0, 14.0, 328.0, 420.0, Some(Vec2::new(1440.0, 900.0)));
        assert!(
            pos.x > 1440.0,
            "must stay by the status item, got {}",
            pos.x
        );
        assert!(pos.y >= 40.0);
    }
}
