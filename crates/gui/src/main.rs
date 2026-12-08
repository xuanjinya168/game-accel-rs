#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod actions;
mod admin;
mod admin_actions;
mod admin_view;
mod autostart;
mod events;
mod icons;
mod logger;
#[cfg(any(target_os = "macos", test))]
mod macos_launch_guard;
#[cfg(target_os = "macos")]
mod macos_power;
mod reconnect;
mod single_instance;
mod storage;
mod sys_proxy;
mod theme;
mod tray;
mod updater;
mod views;
mod widgets;

use admin::{AdminEvent, AdminState};
use client::ConnectError;
use client::socks5::ClientStats;
use client::telemetry::TelemetrySeries;
use eframe::egui::{self, Align, Color32, CornerRadius, Frame, Layout, Margin, Pos2, Stroke, Vec2};
use protocol::share::{NodeProfile, NodeProtocol};
use reconnect::ReconnectPolicy;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use storage::{AppConfig, PillLightStyle, load_config};
#[cfg(not(target_os = "macos"))]
use theme::build_app_icon;
use theme::{ThemePalette, apply_theme, configure_fonts};
use tokio::sync::{mpsc, watch};
use tray::{TrayCmd, TrayHandle, init_tray};

pub(crate) const APP_VERSION: &str = concat!("v", env!("CARGO_PKG_VERSION"));
pub(crate) const MAIN_WINDOW_RADIUS: u8 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NavTab {
    Dashboard,
    Nodes,
    Logs,
    Admin,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConnState {
    Disconnected,
    Connecting,
    Connected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LogFilter {
    All,
    Success,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChartMode {
    Traffic,
    Rtt,
}

#[derive(Debug, Clone)]
pub(crate) enum ProbeState {
    Probing,
    Ok(u64),
    Err(String),
}

enum AsyncEvent {
    Log(String),
    ConnError(u64, ConnectError),
    /// 客户端会话结束，没有错误（隧道掉了，或用户停止）。
    ConnEnded(u64),
    Tray(TrayCmd),
    SingleInstanceWake {
        auto_connect: bool,
    },
    AutoLaunchSynced(bool),
    AutoLaunchDone {
        enabled: bool,
        result: Result<&'static str, String>,
    },
    ProbeResult {
        node_id: String,
        result: Result<u64, String>,
    },
    SubFetched {
        url: String,
        result: Result<Vec<NodeProfile>, String>,
    },
    Admin(AdminEvent),
    /// 探测 macOS 游戏加速的结果。
    #[cfg(target_os = "macos")]
    ResidentStatus(client::macos_network::ResidentServiceStatus),
    /// 安装、升级或移除 macOS 游戏加速的结果。
    #[cfg(target_os = "macos")]
    ResidentDone {
        verb: &'static str,
        result: Result<(), String>,
    },
    /// macOS 应用内 DMG 替换完成后的结果，交回主线程释放单实例锁并重启。
    #[cfg(target_os = "macos")]
    MacosUpdateInstalled {
        info: updater::ReleaseInfo,
        installer: std::path::PathBuf,
        result: Result<updater::MacosUpdateOutcome, String>,
    },
}

/// macOS 常驻特权助手的安装状态，显示在设置里。
#[cfg(target_os = "macos")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResidentServiceUi {
    /// 这次会话还没探测过。
    Unknown,
    /// 正在探测。
    Pending,
    /// 探测已结束。
    Ready(client::macos_network::ResidentServiceStatus),
    /// 正在做安装、升级或卸载的授权。
    Busy,
}

pub(crate) struct NodeEditorState {
    pub(crate) editing_id: Option<String>,
    pub(crate) name: String,
    pub(crate) server: String,
    pub(crate) sni: String,
    pub(crate) token: String,
    pub(crate) protocol: NodeProtocol,
    pub(crate) game_dup: bool,
    pub(crate) insecure: bool,
    pub(crate) brutal_mbps: String,
    pub(crate) show_token: bool,
    /// 上一次点「保存」被拦下的原因，弹层里直接显示。
    pub(crate) error: Option<String>,
}

impl NodeEditorState {
    pub(crate) fn new_blank() -> Self {
        Self {
            editing_id: None,
            name: String::new(),
            server: String::new(),
            sni: String::new(),
            token: String::new(),
            protocol: NodeProtocol::Gacl,
            game_dup: true,
            insecure: false,
            brutal_mbps: "0".to_string(),
            show_token: true,
            error: None,
        }
    }

    pub(crate) fn from_node(n: &NodeProfile) -> Self {
        Self {
            editing_id: Some(n.id.clone()),
            name: n.name.clone(),
            server: n.server.clone(),
            sni: n.sni.clone(),
            token: n.token.clone(),
            protocol: n.protocol,
            game_dup: n.game_dup,
            insecure: n.insecure,
            brutal_mbps: n.brutal_mbps.to_string(),
            show_token: false,
            error: None,
        }
    }
}

pub(crate) struct GameAccelApp {
    pub(crate) rt: Arc<tokio::runtime::Runtime>,
    pub(crate) cfg: AppConfig,
    pub(crate) active_tab: NavTab,
    pub(crate) state: ConnState,
    pub(crate) stats: Arc<ClientStats>,
    pub(crate) shutdown_slot: Arc<Mutex<Option<watch::Sender<bool>>>>,
    pub(crate) sys_proxy_flag: Arc<AtomicBool>,
    pub(crate) event_rx: mpsc::UnboundedReceiver<AsyncEvent>,
    pub(crate) event_tx: mpsc::UnboundedSender<AsyncEvent>,
    pub(crate) logs: Vec<String>,
    pub(crate) log_filter: LogFilter,
    pub(crate) log_search: String,
    pub(crate) is_admin: bool,
    pub(crate) auto_launch_busy: bool,
    /// 设置行用的 macOS 常驻特权助手状态。
    #[cfg(target_os = "macos")]
    pub(crate) resident_service: ResidentServiceUi,
    /// 连接中或已连接期间抑制 macOS App Nap 与定时器合并的活动令牌。
    #[cfg(target_os = "macos")]
    pub(crate) app_nap_guard: Option<macos_power::AppNapGuard>,
    pub(crate) last_error: Option<String>,
    pub(crate) toast: Option<(String, Instant)>,
    pub(crate) reconnect: ReconnectPolicy,
    /// 只在重连处于退避等待时才开着的默认路由监视。
    pub(crate) net_watch: Option<(Instant, client::netwatch::NetChangeDetector)>,
    pub(crate) pending_mode_reconnect: Option<Instant>,
    pub(crate) session_id: u64,
    /// 和正在跑的会话实时共享的分流模式（不用重连）。
    pub(crate) route_mode_cell: Arc<client::rules::RouteModeCell>,
    /// 和正在跑的会话实时共享的、最高优先级自定义分流规则。
    pub(crate) custom_rules_cell: Arc<client::rules::CustomRulesCell>,
    /// 自定义分流规则编辑弹层的状态。
    pub(crate) custom_rules_modal: Option<views::custom_rules::CustomRulesModalState>,
    /// 当前会话实际拨了哪个国内节点（不在双节点模式，或和主节点相同，则为 None）。
    pub(crate) session_secondary_node_id: Option<String>,

    // 遥测序列（有界的 60 秒吞吐和 RTT 环形缓冲）
    pub(crate) telemetry: TelemetrySeries,
    pub(crate) chart_mode: ChartMode,

    // 节点和导入界面的状态
    pub(crate) probes: HashMap<String, ProbeState>,
    pub(crate) node_editor: Option<NodeEditorState>,
    pub(crate) import_panel_open: bool,
    pub(crate) import_text: String,
    pub(crate) sub_panel_open: bool,
    pub(crate) sub_url_input: String,
    pub(crate) sub_loading: bool,
    /// 订阅管理里点了「删除」、还没确认的订阅 URL。
    pub(crate) sub_delete_confirm: Option<String>,

    // 服务端管理界面的状态（只在内存里；密码从不落盘）
    pub(crate) admin: AdminState,

    // 系统托盘和浮动弹层
    pub(crate) tray: Option<TrayHandle>,
    pub(crate) single_instance: Option<single_instance::InstanceGuard>,
    pub(crate) window_hidden_to_tray: bool,
    /// 这一帧主窗口是否真的画出来了（没收到托盘、没最小化）。
    /// 主窗口看不见时，toast 改画在托盘弹层里。
    pub(crate) main_window_visible: bool,
    pub(crate) tray_popover_open: bool,
    pub(crate) tray_popover_pos: Pos2,
    pub(crate) tray_popover_stage: tray::PopupStage,
    pub(crate) tray_popover_ever_focused: bool,
    pub(crate) tray_popover_search: String,
    pub(crate) floating_pill_pos_dirty: Option<Instant>,
    pub(crate) floating_pill_raise_frames: u8,
    pub(crate) floating_menu_open: bool,
    pub(crate) floating_menu_pos: Pos2,
    pub(crate) floating_menu_phys_pos: Option<[i32; 2]>,
    pub(crate) floating_menu_stage: tray::PopupStage,
    pub(crate) floating_menu_ever_focused: bool,
    pub(crate) floating_pill_fs_hidden: bool,
    pub(crate) floating_pill_last_fs_check: Instant,
    pub(crate) floating_pill_edge_tucked: bool,
    pub(crate) floating_pill_last_hover: Instant,
    /// 交给浮动卡片 `ViewportBuilder` 的位置。窗口存活期间保持不变：
    /// egui 会把任何变化变成 `OuterPosition` 命令，
    /// 那会和系统拖动、贴边移动打架，让卡片闪烁。
    pub(crate) floating_pill_spawn_pos: Option<Pos2>,
    /// 随速度变化的指示灯状态：平滑后的活跃度（0 到 1）、呼吸和波纹相位，
    /// 以及上次推进的时间戳。
    pub(crate) floating_pill_led_k: f32,
    pub(crate) floating_pill_led_phase: f64,
    pub(crate) floating_pill_led_last: f64,
    /// 品牌闪电图标从镂空到实心的过渡（`0.0` 为空闲线框，`1.0` 为实心）。
    pub(crate) brand_logo_fill_t: f32,
    pub(crate) brand_logo_pulse: f32,
    pub(crate) brand_logo_last_state: ConnState,
    pub(crate) brand_logo_last_time: f64,
    /// 基于 GitHub Releases 的自动更新。
    pub(crate) updater: updater::Updater,
    /// 已经提示过的版本，这样「有新版本」的提示只出现一次。
    pub(crate) update_notified: Option<String>,
    pub(crate) tun_admin_prompt: Option<TunAdminPrompt>,
    pub(crate) really_quit: bool,
    /// 进程启动时刻，用来强迫最初几帧画出来。
    pub(crate) launched_at: Instant,
    /// 上一帧的焦点状态，重新获得焦点时补画一帧。
    pub(crate) was_focused: bool,
    /// 首帧诊断只记一次日志。
    pub(crate) logged_startup: bool,
}

impl GameAccelApp {
    fn new(
        cc: &eframe::CreationContext<'_>,
        rt: Arc<tokio::runtime::Runtime>,
        instance_guard: single_instance::InstanceGuard,
    ) -> Self {
        configure_fonts(&cc.egui_ctx);
        let cfg = load_config();
        let palette = ThemePalette::from_mode(cfg.theme_mode);
        apply_theme(&cc.egui_ctx, palette);

        let is_admin = !cfg!(target_os = "macos") && client::tun_mode::is_elevated();
        logger::log_line(
            "INFO",
            &format!("权限检测: is_admin={is_admin}, mode={:?}", cfg.proxy_mode),
        );
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let shutdown_slot: Arc<Mutex<Option<watch::Sender<bool>>>> = Arc::new(Mutex::new(None));
        let sys_proxy_flag = Arc::new(AtomicBool::new(false));

        let tray_tx = event_tx.clone();
        let quit_shutdown = shutdown_slot.clone();
        let quit_proxy_flag = sys_proxy_flag.clone();
        let tray = init_tray(
            cc.egui_ctx.clone(),
            cfg.tray_style,
            move |cmd| {
                let _ = tray_tx.send(AsyncEvent::Tray(cmd));
            },
            move || {
                if let Ok(mut guard) = quit_shutdown.lock()
                    && let Some(tx) = guard.take()
                {
                    let _ = tx.send(true);
                }
                if quit_proxy_flag.swap(false, Ordering::SeqCst) {
                    let _ = sys_proxy::disable_system_proxy();
                    logger::log_line("INFO", "退出清理：已关闭 Windows 系统代理");
                }
            },
        );

        let wake_ctx = cc.egui_ctx.clone();
        let wake_tx = event_tx.clone();
        instance_guard.attach(move |cmd| {
            tray::wake_window(&wake_ctx);
            let _ = wake_tx.send(AsyncEvent::SingleInstanceWake {
                auto_connect: matches!(cmd, single_instance::WakeCommand::ShowAndConnect),
            });
        });

        let sync_tx = event_tx.clone();
        let sync_ctx = cc.egui_ctx.clone();
        rt.spawn_blocking(move || {
            let registered = autostart::is_auto_launch_registered();
            let _ = sync_tx.send(AsyncEvent::AutoLaunchSynced(registered));
            sync_ctx.request_repaint();
        });

        let default_admin_user = cfg
            .active_admin_server()
            .map(|s| s.username.clone())
            .unwrap_or_else(|| "admin".to_string());
        let admin_state = AdminState {
            login_user: default_admin_user,
            ..AdminState::default()
        };

        let custom_rules_cell = client::rules::CustomRulesCell::new(&cfg.custom_rules);
        let mut app = Self {
            rt,
            route_mode_cell: client::rules::RouteModeCell::new(cfg.route_mode),
            custom_rules_cell,
            custom_rules_modal: None,
            session_secondary_node_id: None,
            cfg,
            active_tab: NavTab::Dashboard,
            state: ConnState::Disconnected,
            stats: Arc::new(ClientStats::default()),
            shutdown_slot,
            sys_proxy_flag,
            event_rx,
            event_tx,
            logs: Vec::new(),
            log_filter: LogFilter::All,
            log_search: String::new(),
            is_admin,
            auto_launch_busy: false,
            #[cfg(target_os = "macos")]
            resident_service: ResidentServiceUi::Unknown,
            #[cfg(target_os = "macos")]
            app_nap_guard: None,
            last_error: None,
            toast: None,
            reconnect: ReconnectPolicy::default(),
            net_watch: None,
            pending_mode_reconnect: None,
            session_id: 0,
            telemetry: TelemetrySeries::new(),
            chart_mode: ChartMode::Traffic,
            probes: HashMap::new(),
            node_editor: None,
            import_panel_open: false,
            import_text: String::new(),
            sub_panel_open: false,
            sub_url_input: String::new(),
            sub_loading: false,
            sub_delete_confirm: None,
            admin: admin_state,
            tray,
            single_instance: Some(instance_guard),
            window_hidden_to_tray: false,
            main_window_visible: true,
            tray_popover_open: false,
            tray_popover_pos: Pos2::new(800.0, 300.0),
            tray_popover_stage: tray::PopupStage::Closed,
            tray_popover_ever_focused: false,
            tray_popover_search: String::new(),
            floating_pill_pos_dirty: None,
            floating_pill_raise_frames: 0,
            floating_menu_open: false,
            floating_menu_pos: Pos2::new(600.0, 200.0),
            floating_menu_phys_pos: None,
            floating_menu_stage: tray::PopupStage::Closed,
            floating_menu_ever_focused: false,
            floating_pill_fs_hidden: false,
            floating_pill_last_fs_check: Instant::now(),
            floating_pill_edge_tucked: false,
            floating_pill_last_hover: Instant::now(),
            floating_pill_spawn_pos: None,
            floating_pill_led_k: 0.0,
            floating_pill_led_phase: 0.0,
            floating_pill_led_last: 0.0,
            brand_logo_fill_t: 0.0,
            brand_logo_pulse: 0.0,
            brand_logo_last_state: ConnState::Disconnected,
            brand_logo_last_time: 0.0,
            updater: updater::Updater::default(),
            update_notified: None,
            tun_admin_prompt: None,
            really_quit: false,
            launched_at: Instant::now(),
            was_focused: false,
            logged_startup: false,
        };
        app.push_log(if is_admin {
            "客户端已就绪（管理员权限，TUN 虚拟网卡可用）"
        } else {
            "客户端已就绪，点击「开启加速」启动加速通道"
        });
        // 由 `restart_as_admin(auto_connect = true)` 拉起：等上一个实例
        // 放开监听和系统代理之后，再把 TUN 拉起来。
        let launched_via_autostart = std::env::args().any(|a| a == autostart::AUTOSTART_ARG);
        if is_admin
            && app.cfg.proxy_mode == storage::ProxyMode::Tun
            && std::env::args().any(|a| a == "--connect")
        {
            app.state = ConnState::Connecting;
            app.pending_mode_reconnect = Some(Instant::now() + Duration::from_millis(1200));
            app.push_log("已以管理员身份重启，正在自动开启 TUN 加速...");
        } else if launched_via_autostart
            && app.cfg.auto_connect_on_start
            && app.cfg.active_node().is_some()
            && (cfg!(target_os = "macos")
                || app.cfg.proxy_mode != storage::ProxyMode::Tun
                || is_admin)
        {
            app.state = ConnState::Connecting;
            app.pending_mode_reconnect = Some(Instant::now() + Duration::from_millis(800));
            app.push_log("开机自启：正在自动开启加速...");
        } else if !cfg!(target_os = "macos")
            && !is_admin
            && app.cfg.proxy_mode == storage::ProxyMode::Tun
        {
            app.tun_admin_prompt = Some(TunAdminPrompt {
                auto_connect: false,
                wake: false,
            });
        }
        app
    }

    fn sync_tray_status(&mut self) {
        let Some(tray) = self.tray.as_mut() else {
            return;
        };
        tray.sync_menu_if_changed(
            self.state,
            self.cfg.proxy_mode,
            self.cfg.route_mode,
            &self.cfg.active_node_id,
            self.cfg.domestic_node_id.as_deref(),
            &self.cfg.nodes,
        );
        #[cfg(target_os = "macos")]
        {
            let speed = (self.cfg.macos_menubar_speed && self.state == ConnState::Connected)
                .then_some((self.telemetry.tx_speed_bps, self.telemetry.rx_speed_bps));
            tray.sync_menubar_speed(self.state, speed);
        }
    }

    #[cfg(target_os = "macos")]
    fn sync_macos_app_nap(&mut self) {
        let want_active = self.state != ConnState::Disconnected;
        if want_active && self.app_nap_guard.is_none() {
            self.app_nap_guard = Some(macos_power::AppNapGuard::acquire(
                "GameAccel active tunnel session",
            ));
        } else if !want_active && self.app_nap_guard.is_some() {
            self.app_nap_guard = None;
        }
    }

    fn step_brand_logo_anim(&mut self, ctx: &egui::Context, visible: bool) {
        let now = ctx.input(|i| i.time);
        let dt = if self.brand_logo_last_time > 0.0 {
            (now - self.brand_logo_last_time).clamp(0.0, 0.05) as f32
        } else {
            0.016
        };
        self.brand_logo_last_time = now;

        if self.state != self.brand_logo_last_state {
            if let Some(tray) = self.tray.as_mut() {
                tray.set_conn_state(self.state);
            }
            if self.state == ConnState::Connected && visible {
                self.brand_logo_pulse = 1.0;
            }
            self.brand_logo_last_state = self.state;
        }

        let target_fill = match self.state {
            ConnState::Disconnected => 0.0,
            ConnState::Connected => 1.0,
            ConnState::Connecting => 0.46 + 0.22 * (now as f32 * 5.2).sin(),
        };

        if !visible {
            self.brand_logo_fill_t = if self.state == ConnState::Connected {
                1.0
            } else {
                0.0
            };
            self.brand_logo_pulse = 0.0;
            return;
        }

        let lerp_k = (dt * 11.0).min(1.0);
        self.brand_logo_fill_t += (target_fill - self.brand_logo_fill_t) * lerp_k;
        if self.state != ConnState::Connecting
            && (target_fill - self.brand_logo_fill_t).abs() < 0.003
        {
            self.brand_logo_fill_t = target_fill;
        }
        self.brand_logo_pulse = (self.brand_logo_pulse - dt * 2.4).max(0.0);

        let animating = self.state == ConnState::Connecting
            || (target_fill - self.brand_logo_fill_t).abs() > 0.002
            || self.brand_logo_pulse > 0.002;
        if animating {
            ctx.request_repaint_after(Duration::from_millis(16));
        }
    }

    /// 把当前 toast 画在 `host_rect` 底部居中。`surface` 用来区分画在主窗口
    /// 还是托盘弹层里：主窗口收到托盘时，弹层里的操作反馈只能画在弹层里。
    fn draw_toast(
        &mut self,
        ctx: &egui::Context,
        host_rect: egui::Rect,
        p: ThemePalette,
        surface: &'static str,
    ) {
        let Some((msg, ts)) = self.toast.clone() else {
            return;
        };
        let elapsed_ms = ts.elapsed().as_secs_f32() * 1000.0;
        const TOTAL_MS: f32 = 2700.0;
        const IN_MS: f32 = 160.0;
        const OUT_MS: f32 = 340.0;
        if elapsed_ms >= TOTAL_MS {
            self.toast = None;
            return;
        }

        let (alpha, y_offset) = if elapsed_ms < IN_MS {
            let t = (elapsed_ms / IN_MS).clamp(0.0, 1.0);
            let ease = 1.0 - (1.0 - t) * (1.0 - t);
            ctx.request_repaint();
            (ease, (1.0 - ease) * 8.0)
        } else if elapsed_ms > TOTAL_MS - OUT_MS {
            let t = ((TOTAL_MS - elapsed_ms) / OUT_MS).clamp(0.0, 1.0);
            ctx.request_repaint();
            (t * t, (1.0 - t) * 4.0)
        } else {
            (1.0, 0.0)
        };

        let is_err = msg.contains("失败")
            || msg.contains("异常")
            || msg.contains("错误")
            || msg.contains("无效")
            || msg.contains("断开");
        let is_ok = msg.contains("成功")
            || msg.contains("已切换")
            || msg.contains("已复制")
            || msg.contains("已保存")
            || msg.contains("已添加")
            || msg.contains("已重置");

        let dot_col = if is_err {
            p.danger_text
        } else if is_ok {
            p.success_text
        } else {
            p.accent
        };
        let border_col = if is_err {
            p.danger_text
        } else {
            p.border_strong
        };

        let bg = p.bg_card.gamma_multiply(alpha);
        let border = border_col.gamma_multiply(alpha);
        let dot = dot_col.gamma_multiply(alpha);
        let text_col = p.text_primary.gamma_multiply(alpha);
        let shadow_alpha = ((if p.is_dark { 96.0 } else { 32.0 }) * alpha) as u8;

        let anchor_pos = Pos2::new(host_rect.center().x, host_rect.max.y - 24.0 + y_offset);
        let mut dismissed = false;
        egui::Area::new(egui::Id::new(("floating_toast_overlay", surface)))
            .order(egui::Order::Foreground)
            .pivot(egui::Align2::CENTER_BOTTOM)
            .fixed_pos(anchor_pos)
            .show(ctx, |ui| {
                let max_txt_w = (host_rect.width() - 80.0).max(120.0);
                let shown_msg = widgets::elide_text(
                    ui,
                    &msg,
                    egui::FontId::proportional(theme::FONT_SM),
                    max_txt_w,
                );
                let galley = ui.fonts(|f| {
                    f.layout_no_wrap(
                        shown_msg,
                        egui::FontId::proportional(theme::FONT_SM),
                        text_col,
                    )
                });
                let pill_w =
                    (14.0 + 7.0 + 8.0 + galley.size().x + 16.0).min(host_rect.width() - 32.0);
                let (rect, resp) =
                    ui.allocate_exact_size(Vec2::new(pill_w, 34.0), egui::Sense::click());
                let painter = ui.painter();
                painter.add(
                    egui::Shadow {
                        offset: [0, 4],
                        blur: 14,
                        spread: 0,
                        color: Color32::from_black_alpha(shadow_alpha),
                    }
                    .as_shape(rect, CornerRadius::same(17)),
                );
                painter.rect(
                    rect,
                    CornerRadius::same(17),
                    bg,
                    Stroke::new(1.0_f32, border),
                    egui::StrokeKind::Inside,
                );
                painter.circle_filled(Pos2::new(rect.left() + 17.5, rect.center().y), 3.5, dot);
                let ty = widgets::galley_center_y(rect, &galley);
                painter.galley(Pos2::new(rect.left() + 29.0, ty), galley, text_col);
                if resp.clicked() {
                    dismissed = true;
                }
            });
        if dismissed {
            self.toast = None;
        }
    }
}

impl Drop for GameAccelApp {
    fn drop(&mut self) {
        self.stop_connect();
    }
}

impl eframe::App for GameAccelApp {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        #[cfg(target_os = "macos")]
        {
            Color32::TRANSPARENT.to_normalized_gamma_f32()
        }
        #[cfg(not(target_os = "macos"))]
        {
            ThemePalette::from_mode(self.cfg.theme_mode)
                .bg_root
                .to_normalized_gamma_f32()
        }
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let focused = ctx.input(|i| i.focused);
        let reported_minimized = ctx.input(|i| i.viewport().minimized.unwrap_or(false));
        // macOS 从不把主窗口停到屏幕外（`hide_window_to_tray` 只在 Windows 上），
        // 而且这里 winit 报的最小化不够可信，不能据此停画：一次错误的「不可见」
        // 会留下空白窗口，再也没有东西触发重绘。
        // 继续画，让系统自己决定实际可见的是什么。
        #[cfg(target_os = "macos")]
        let is_minimized = false;
        #[cfg(not(target_os = "macos"))]
        let is_minimized = reported_minimized;
        if focused && !is_minimized {
            self.window_hidden_to_tray = false;
        }
        let is_background = self.window_hidden_to_tray || is_minimized;
        // 画出最初几帧，并且窗口重新获得焦点时再补画一次，这样一开始是空白的
        //（或回来时没画上）窗口能自己恢复。
        let startup_paint = self.launched_at.elapsed() < Duration::from_secs(3);
        if startup_paint || (focused && !self.was_focused) {
            ctx.request_repaint();
        }
        self.was_focused = focused;
        if !self.logged_startup {
            self.logged_startup = true;
            logger::log_line(
                "INFO",
                &format!(
                    "首帧诊断: focused={focused} reported_minimized={reported_minimized} outer_rect={:?}",
                    ctx.input(|i| i.viewport().outer_rect)
                ),
            );
        }
        let pill_animating = !cfg!(target_os = "macos")
            && self.cfg.show_floating_pill
            && !self.floating_pill_fs_hidden
            && self.state != ConnState::Disconnected
            && self.cfg.floating_pill_light != PillLightStyle::Off;
        if is_background && !self.tray_popover_open && !self.floating_menu_open && !pill_animating {
            std::thread::sleep(Duration::from_millis(24));
        }

        self.poll_async(ctx);
        self.sync_tray_status();
        #[cfg(target_os = "macos")]
        self.sync_macos_app_nap();
        // 发到这个视口的一次按下落在主窗口上，不是弹层。
        // AppKit 会在那次点击时收起原生状态栏菜单；这些自定义视口不会。
        #[cfg(target_os = "macos")]
        if (self.tray_popover_open || self.floating_menu_open)
            && ctx.input(|i| i.pointer.primary_pressed() || i.pointer.secondary_pressed())
        {
            self.close_tray_popover();
            self.close_floating_menu();
        }
        self.tick_updater(ctx);

        if !cfg!(target_os = "macos")
            && ctx.input(|i| i.viewport().close_requested())
            && !self.really_quit
            && self.tray.is_some()
        {
            self.window_hidden_to_tray = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            tray::hide_window_to_tray();
            if self.cfg.show_floating_pill {
                self.floating_pill_raise_frames = 8;
            }
        }

        let p = ThemePalette::from_mode(self.cfg.theme_mode);

        let any_probing = self
            .probes
            .values()
            .any(|v| matches!(v, ProbeState::Probing));
        #[cfg(target_os = "macos")]
        let resident_busy = matches!(
            self.resident_service,
            ResidentServiceUi::Pending | ResidentServiceUi::Busy
        );
        #[cfg(not(target_os = "macos"))]
        let resident_busy = false;
        let updater_busy = self.updater.status().is_busy();
        if pill_animating {
            ctx.request_repaint_after(self.pill_anim_interval());
        } else if self.state != ConnState::Disconnected
            || any_probing
            || resident_busy
            || updater_busy
            || self.auto_launch_busy
            || self.sub_loading
            || self.admin.busy
            || (self.active_tab == NavTab::Admin && self.admin.session_cookie.is_some())
            || self.toast.is_some()
            || self.tray_popover_open
            || self.floating_menu_open
            || (!cfg!(target_os = "macos") && self.cfg.show_floating_pill)
            || self.floating_pill_pos_dirty.is_some()
        {
            ctx.request_repaint_after(Duration::from_millis(250));
        } else if let Some(delay) = self
            .updater
            .time_until_initial_auto_check(self.cfg.auto_check_update)
        {
            ctx.request_repaint_after(delay);
        }

        let mut toast_workspace_rect = egui::Rect::NOTHING;

        // 收到托盘（停在屏幕外）或最小化时主窗口看不见，但浮动卡片的动画还在推动根帧。
        // 跳过（很贵的）主界面。用窗口的真实位置，而不是 `window_hidden_to_tray`：
        // 托盘线程会在那个标志清掉之前先把窗口恢复回来，否则会露出一帧空白。
        // 屏幕外探测只给 Windows 停到托盘的窗口用；macOS 上窗口从不停到屏幕外，
        // 所以一个不可靠的 `outer_rect` 不能把界面藏起来。
        #[cfg(target_os = "macos")]
        let main_offscreen = false;
        #[cfg(not(target_os = "macos"))]
        let main_offscreen = ctx.input(|i| {
            i.viewport()
                .outer_rect
                .is_some_and(|r| r.min.x < -8000.0 || r.min.y < -8000.0)
        });
        let main_visible = !(is_minimized || main_offscreen);
        self.main_window_visible = main_visible;
        self.step_brand_logo_anim(ctx, main_visible || self.tray_popover_open);
        if main_visible {
            // 无边框圆角窗口容器，只有一条清晰的 1 像素外框（不画双线）
            egui::CentralPanel::default()
                .frame(Frame::NONE)
                .show(ctx, |ui| {
                    let total_rect = ui.max_rect();
                    let is_maximized = ctx.input(|i| {
                        i.viewport().maximized.unwrap_or(false)
                            || i.viewport().fullscreen.unwrap_or(false)
                    });
                    let radius = if is_maximized {
                        0u8
                    } else {
                        MAIN_WINDOW_RADIUS
                    };

                    // 优先用 Windows 11 原生 DWM 的 8 像素抗锯齿圆角和软阴影；
                    // 只在 Windows 10 或其他系统上回退到 GDI 区域加 egui 外描边。
                    let native_dwm_round = tray::ensure_main_window_region(
                        is_maximized,
                        radius as f32,
                        p.border_strong,
                        p.bg_root,
                        ctx.pixels_per_point(),
                    );
                    let paint_radius = if native_dwm_round { 0u8 } else { radius };

                    // winit 0.30 的 `drag_resize_window` 在 macOS 上不支持（它只会记一条
                    // `NotSupported`）。Clash Verge 在那边保留原生标题栏，让 AppKit
                    // 去改窗口大小；这个无边框外壳做不到，所以干脆不提供这个无效的缩放手势，
                    // 而不是显示一个点了没反应的光标。
                    #[cfg(not(target_os = "macos"))]
                    if !is_maximized {
                        handle_frameless_resize(ctx, total_rect);
                    }

                    let sidebar_w = 68.0;
                    let split_x = total_rect.min.x + sidebar_w;

                    // 把 68 像素图标栏和右侧工作室舞台画成两块互不重叠的半边
                    let sidebar_rect = egui::Rect::from_min_max(
                        total_rect.min,
                        Pos2::new(split_x, total_rect.max.y),
                    );
                    let right_rect = egui::Rect::from_min_max(
                        Pos2::new(split_x, total_rect.min.y),
                        total_rect.max,
                    );
                    toast_workspace_rect = right_rect;
                    ui.painter().rect_filled(
                        sidebar_rect,
                        CornerRadius {
                            nw: paint_radius,
                            sw: paint_radius,
                            ne: 0,
                            se: 0,
                        },
                        p.bg_sidebar,
                    );
                    ui.painter().rect_filled(
                        right_rect,
                        CornerRadius {
                            nw: 0,
                            sw: 0,
                            ne: paint_radius,
                            se: paint_radius,
                        },
                        p.bg_root,
                    );
                    ui.painter().line_segment(
                        [
                            Pos2::new(split_x, total_rect.min.y + 1.0),
                            Pos2::new(split_x, total_rect.max.y - 1.0),
                        ],
                        Stroke::new(1.0_f32, p.border_subtle),
                    );

                    // 分成 68 像素图标栏和右侧便当舞台
                    ui.horizontal_top(|ui| {
                        ui.spacing_mut().item_spacing.x = 0.0;

                        ui.allocate_ui_with_layout(
                            Vec2::new(sidebar_w, total_rect.height()),
                            Layout::top_down(Align::LEFT),
                            |ui| {
                                Frame::new().inner_margin(Margin::symmetric(8, 14)).show(
                                    ui,
                                    |ui| {
                                        ui.set_width(52.0);
                                        ui.set_min_height((total_rect.height() - 28.0).max(200.0));
                                        self.render_sidebar_contents(ui, ctx, p);
                                    },
                                );
                            },
                        );

                        let right_w = (total_rect.width() - sidebar_w).max(460.0);
                        ui.allocate_ui_with_layout(
                            Vec2::new(right_w, total_rect.height()),
                            Layout::top_down(Align::LEFT),
                            |ui| {
                                Frame::new().inner_margin(Margin::symmetric(20, 14)).show(
                                    ui,
                                    |ui| {
                                        ui.set_width((right_w - 40.0).max(400.0));
                                        ui.set_min_height((total_rect.height() - 28.0).max(200.0));
                                        self.render_right_workspace(ui, ctx, p);
                                    },
                                );
                            },
                        );
                    });

                    // 最上面一条清晰的 1 像素外框（最大化时跳过，Windows 11 的 DWM
                    // 已经画了原生 1 像素圆角边时也跳过）。
                    if !is_maximized && !native_dwm_round {
                        ui.painter().rect_stroke(
                            total_rect,
                            CornerRadius::same(radius),
                            Stroke::new(1.0_f32, p.border_strong),
                            egui::StrokeKind::Inside,
                        );
                    }
                });
        }

        if toast_workspace_rect.is_positive() {
            self.draw_toast(ctx, toast_workspace_rect, p, "main");
        }

        self.render_tun_admin_prompt(ctx, p);
        self.render_custom_rules_modal(ctx, p);

        self.render_tray_popover(ctx, p);
        self.render_floating_pill(ctx, p);
    }
}

/// 无边框窗口的八个方向：边和角都可以拖动改大小。
#[cfg(not(target_os = "macos"))]
/// 抓取区严格落在外缘内侧（边 6 像素，角 12 像素），
/// 这样不会抢走里面按钮或控件的点击。
fn handle_frameless_resize(ctx: &egui::Context, rect: egui::Rect) {
    let Some(pos) = ctx.input(|i| i.pointer.hover_pos()) else {
        return;
    };
    let edge = 6.0_f32;
    let corner = 12.0_f32;

    let near_left = pos.x <= rect.left() + edge;
    let near_right = pos.x >= rect.right() - edge;
    let near_top = pos.y <= rect.top() + edge;
    let near_bottom = pos.y >= rect.bottom() - edge;

    let in_left_c = pos.x <= rect.left() + corner;
    let in_right_c = pos.x >= rect.right() - corner;
    let in_top_c = pos.y <= rect.top() + corner;
    let in_bottom_c = pos.y >= rect.bottom() - corner;

    let dir = if (near_left && in_top_c) || (near_top && in_left_c) {
        Some(egui::ResizeDirection::NorthWest)
    } else if (near_right && in_top_c) || (near_top && in_right_c) {
        Some(egui::ResizeDirection::NorthEast)
    } else if (near_left && in_bottom_c) || (near_bottom && in_left_c) {
        Some(egui::ResizeDirection::SouthWest)
    } else if (near_right && in_bottom_c) || (near_bottom && in_right_c) {
        Some(egui::ResizeDirection::SouthEast)
    } else if near_left {
        Some(egui::ResizeDirection::West)
    } else if near_right {
        Some(egui::ResizeDirection::East)
    } else if near_top {
        Some(egui::ResizeDirection::North)
    } else if near_bottom {
        Some(egui::ResizeDirection::South)
    } else {
        None
    };

    if let Some(d) = dir {
        let icon = match d {
            egui::ResizeDirection::NorthWest | egui::ResizeDirection::SouthEast => {
                egui::CursorIcon::ResizeNwSe
            }
            egui::ResizeDirection::NorthEast | egui::ResizeDirection::SouthWest => {
                egui::CursorIcon::ResizeNeSw
            }
            egui::ResizeDirection::West | egui::ResizeDirection::East => {
                egui::CursorIcon::ResizeHorizontal
            }
            egui::ResizeDirection::North | egui::ResizeDirection::South => {
                egui::CursorIcon::ResizeVertical
            }
        };
        ctx.set_cursor_icon(icon);
        if ctx.input(|i| i.pointer.primary_pressed()) {
            ctx.send_viewport_cmd(egui::ViewportCommand::BeginResize(d));
        }
    }
}

/// 通过 UAC 提示，以提升权限重新启动这个可执行文件。
/// 提升后的进程创建成功就返回 `Ok`；调用方负责清理并退出。
/// 用户拒绝 UAC 提示或启动失败时返回 `Err`，当前实例继续跑。
pub(crate) fn relaunch_as_admin(args: &str) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::ffi::OsStrExt;
        #[link(name = "shell32")]
        unsafe extern "system" {
            fn ShellExecuteW(
                hwnd: isize,
                op: *const u16,
                file: *const u16,
                params: *const u16,
                dir: *const u16,
                show: i32,
            ) -> isize;
        }
        let exe = std::env::current_exe().map_err(|e| format!("获取程序路径失败: {e}"))?;
        let wide = |s: &std::ffi::OsStr| s.encode_wide().chain(Some(0)).collect::<Vec<u16>>();
        let op = wide("runas".as_ref());
        let file = wide(exe.as_os_str());
        let params = wide(args.as_ref());
        const SW_SHOWNORMAL: i32 = 1;
        // 会一直堵住，直到 UAC 提示得到答复。
        let rc = unsafe {
            ShellExecuteW(
                0,
                op.as_ptr(),
                file.as_ptr(),
                params.as_ptr(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        };
        match rc {
            r if r > 32 => Ok(()),
            5 => Err("已取消管理员授权".to_string()),
            r => Err(format!("以管理员身份启动失败（错误码 {r}）")),
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = args;
        Err("仅支持 Windows".to_string())
    }
}

/// 待确认的对话框：「TUN 需要管理员，是否以提升权限重启？」
pub(crate) struct TunAdminPrompt {
    /// 提升权限重启之后自动开始 TUN 连接。
    pub(crate) auto_connect: bool,
    /// 先把主窗口拉起来（请求可能来自托盘弹层）。
    pub(crate) wake: bool,
}

fn main() -> eframe::Result<()> {
    #[cfg(target_os = "macos")]
    {
        let mut args = std::env::args();
        let handled = match args.nth(1).as_deref() {
            Some("--macos-network-helper") => Some((|| {
                use anyhow::Context;
                let path = args.next().context("缺少网络助手套接字")?;
                let uid = args.next().context("缺少网络助手用户")?.parse()?;
                let pid = args.next().context("缺少网络助手进程")?.parse()?;
                client::macos_network::run_helper(std::path::Path::new(&path), uid, pid)
            })()),
            Some("--macos-network-service") => Some((|| {
                use anyhow::Context;
                let path = args.next().context("缺少游戏加速套接字")?;
                client::macos_network::run_resident(std::path::Path::new(&path))
            })()),
            Some("--macos-network-restore") => Some(client::macos_network::run_restore()),
            Some("--macos-network-service-install") => {
                Some(client::macos_network::install_resident_service())
            }
            Some("--macos-network-service-uninstall") => {
                Some(client::macos_network::uninstall_resident_service())
            }
            _ => None,
        };
        if let Some(result) = handled {
            if let Err(error) = result {
                eprintln!("{error:#}");
                std::process::exit(1);
            }
            std::process::exit(0);
        }
    }
    logger::init_logger();
    #[cfg(target_os = "macos")]
    {
        let disposition = macos_launch_guard::enforce_before_initialization();
        logger::log_line("INFO", &format!("macOS 启动位置检查: {disposition:?}"));
        if disposition == macos_launch_guard::LaunchDisposition::Exit {
            return Ok(());
        }
    }
    let cli_connect = std::env::args().any(|a| a == "--connect");
    let replace_instance = std::env::args().any(|a| a == "--replace-instance");
    let wake_cmd = if cli_connect {
        single_instance::WakeCommand::ShowAndConnect
    } else {
        single_instance::WakeCommand::Show
    };
    let instance_guard = match single_instance::acquire(wake_cmd, replace_instance) {
        single_instance::AcquireOutcome::Primary(guard) => guard,
        single_instance::AcquireOutcome::NotifiedExisting => {
            logger::log_line("INFO", "已有 GameAccel 实例正在运行，已唤醒主窗口");
            return Ok(());
        }
    };
    let rt = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("failed to build tokio runtime"),
    );

    // macOS 的 Dock 图标由 bundle 内的 GameAccel.icns 提供（脚本已按 824/1024 留白）。
    // 注意：viewport.icon 留空时 eframe 会塞进自带的 egui "e" 图标，再调用
    // NSApp.setApplicationIconImage 覆盖 bundle 图标。传空 IconData 让
    // AppTitleIconSetter 把它过滤掉，Dock 才会用 GameAccel.icns。
    // Windows/Linux 仍使用品牌图标作为窗口图标。
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("GameAccel")
        .with_decorations(false)
        .with_resizable(true)
        .with_inner_size([840.0, 548.0])
        .with_min_inner_size([780.0, 508.0]);
    #[cfg(target_os = "macos")]
    {
        // macOS 上无边框的 NSWindow 是尖角，除非 GL 帧缓冲本身透明，
        // 并且我们在透明清屏色上画圆角外壳。
        viewport = viewport
            .with_transparent(true)
            .with_icon(Arc::new(egui::IconData::default()));
    }
    #[cfg(not(target_os = "macos"))]
    {
        viewport = viewport.with_icon(Arc::new(build_app_icon()));
    }

    let options = eframe::NativeOptions {
        viewport,
        centered: true,
        persist_window: false,
        ..Default::default()
    };

    #[cfg(target_os = "macos")]
    let shutdown_runtime = rt.clone();
    let mut instance_guard = Some(instance_guard);
    let res = eframe::run_native(
        "GameAccel",
        options,
        Box::new(move |cc| {
            let guard = instance_guard
                .take()
                .expect("eframe app creator runs at most once");
            Ok(Box::new(GameAccelApp::new(cc, rt.clone(), guard)))
        }),
    );
    if let Err(e) = &res {
        logger::log_line("ERROR", &format!("eframe 异常退出: {e}"));
    }
    // 给异步拆卸（TUN 路由、套接字）一点时间收尾，然后终止进程。
    #[cfg(not(target_os = "macos"))]
    std::thread::sleep(Duration::from_millis(300));
    #[cfg(target_os = "macos")]
    {
        logger::log_line("INFO", "退出清理：等待 macOS 网络接管释放");
        shutdown_runtime.block_on(client::wait_for_macos_network_cleanup());
        logger::log_line("INFO", "退出清理：macOS 网络接管已释放");
    }
    logger::log_line("INFO", "========== GameAccel 正常退出 ==========");
    hard_exit(if res.is_ok() { 0 } else { 1 })
}

/// 立刻终止进程，跳过 CRT 和 DLL 的拆卸。
/// 普通的 `ExitProcess` 会在加载器锁里跑每个 DLL 的卸载处理（GL 驱动、
/// wintun、托盘、还活着的 tokio 工作线程……），曾经因此在「彻底退出」之后
/// 把进程永远挂住。真正的清理（系统代理、路由、配置）在到这里之前已经显式做完。
pub(crate) fn hard_exit(code: u32) -> ! {
    #[cfg(target_os = "windows")]
    {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetCurrentProcess() -> isize;
            fn TerminateProcess(process: isize, exit_code: u32) -> i32;
        }
        unsafe {
            TerminateProcess(GetCurrentProcess(), code);
        }
    }
    std::process::exit(code as i32)
}
