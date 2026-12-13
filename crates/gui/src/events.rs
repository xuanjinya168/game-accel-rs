//! GUI 的异步事件轮询、重连调度，以及错误动作分类。

use crate::storage::{SubscriptionEntry, save_config};
use crate::tray::TrayCmd;
use crate::{AsyncEvent, ConnState, GameAccelApp, ProbeState};
use chrono::Local;
use eframe::egui;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnErrorAction {
    Ignore,
    ImmediateNetworkReconnect,
    AlreadyScheduled,
    ScheduleReconnect { prefix: &'static str },
    FailAndStop,
}

fn should_surface_stale_conn_error(err: &client::ConnectError) -> bool {
    err.is_network_cleanup()
}

fn decide_conn_error_action(
    err: &client::ConnectError,
    state: ConnState,
    reconnect_waiting: bool,
    reconnect_in_progress: bool,
) -> ConnErrorAction {
    if state == ConnState::Disconnected {
        return ConnErrorAction::Ignore;
    }
    if err.is_network_change() {
        return ConnErrorAction::ImmediateNetworkReconnect;
    }
    // `TunnelLost` 表示后端已经建好主隧道然后又丢了：
    // 即使两件事发生在两帧界面之间，`state` 还是 `Connecting`、
    // `reconnect_in_progress` 仍是 `false`，也要安排自动重连。
    if err.is_tunnel_lost() {
        if state == ConnState::Connecting && reconnect_waiting {
            return ConnErrorAction::AlreadyScheduled;
        }
        let prefix = if state == ConnState::Connecting && reconnect_in_progress {
            "重连失败"
        } else {
            "连接中断"
        };
        return ConnErrorAction::ScheduleReconnect { prefix };
    }
    if !err.is_retryable() {
        return ConnErrorAction::FailAndStop;
    }
    match state {
        ConnState::Connected => ConnErrorAction::ScheduleReconnect {
            prefix: "连接中断"
        },
        ConnState::Connecting if reconnect_waiting => ConnErrorAction::AlreadyScheduled,
        ConnState::Connecting if reconnect_in_progress => ConnErrorAction::ScheduleReconnect {
            prefix: "重连失败",
        },
        _ => ConnErrorAction::FailAndStop,
    }
}

impl GameAccelApp {
    /// 可重试的连接失败，或不在重连连续失败里的不可重试失败。
    fn fail_connect(&mut self, err: &str) {
        self.push_log(format!("连接异常: {err}"));
        self.stop_connect();
    }

    /// 已建立的隧道掉了（或一次重连尝试失败了）：按退避安排下一次尝试，
    /// 尝试预算用完就放弃。
    fn on_tunnel_lost(&mut self, reason: &str) {
        let now = Instant::now();
        if let Some(delay) = self.reconnect.dropped(now) {
            let attempt = self.reconnect.attempt();
            let wait = if delay.as_secs() == 0 {
                format!("{} 毫秒", delay.as_millis())
            } else {
                format!("{} 秒", delay.as_secs())
            };
            self.push_log(format!("{reason}，{wait}后自动重连（第 {attempt} 次）"));
            // 保持系统代理开着：下一次尝试会把本地监听恢复回来。
            self.state = ConnState::Connecting;
            self.telemetry.clear_instant_rates();
        } else {
            let attempts = self.reconnect.attempt();
            self.last_error = Some(format!("{reason}，自动重连 {attempts} 次仍未成功"));
            self.push_log(format!(
                "{reason}，已连续 {attempts} 次重连失败，停止自动重连"
            ));
            self.show_toast("自动重连失败，请检查节点后手动重连");
            self.stop_connect();
        }
    }

    /// 重连停在退避里（没有会话在跑）时，监视默认路由：
    /// 网络以新地址回来，或机器从休眠唤醒时，立刻发起下一次尝试并重置退避，
    /// 而不是把最多 30 秒睡完。
    fn poll_network_change_while_waiting(&mut self) {
        use client::netwatch::{
            NetChange, NetChangeDetector, POLL_INTERVAL, default_route_fingerprint,
        };
        if !(self.state == ConnState::Connecting && self.reconnect.is_waiting()) {
            self.net_watch = None;
            return;
        }
        let now = Instant::now();
        if self
            .net_watch
            .as_ref()
            .is_some_and(|(last, _)| now.duration_since(*last) < POLL_INTERVAL)
        {
            return;
        }
        let fp = default_route_fingerprint();
        let wall = std::time::SystemTime::now();
        let change = match &mut self.net_watch {
            None => {
                self.net_watch = Some((now, NetChangeDetector::new(fp, wall, now)));
                None
            }
            Some((last, det)) => {
                *last = now;
                det.observe(fp, wall, now)
            }
        };
        let Some(change) = change else {
            return;
        };
        let usable = match &change {
            NetChange::AddressChanged { to, .. } => to.is_some(),
            NetChange::Resumed { .. } => true,
        };
        if usable {
            self.push_log(format!(
                "{}，立即重新连接（已重置重连退避）",
                change.describe()
            ));
            self.reconnect.network_changed(now);
            self.net_watch = None;
        }
    }

    pub(crate) fn poll_async(&mut self, ctx: &egui::Context) {
        while let Ok(ev) = self.event_rx.try_recv() {
            match ev {
                AsyncEvent::Log(line) => self.push_log(line),
                AsyncEvent::ConnError(sid, err) => self.handle_conn_error(sid, err),
                AsyncEvent::ConnEnded(sid) => self.handle_conn_ended(sid),
                AsyncEvent::Tray(cmd) => self.handle_tray_cmd(ctx, cmd),
                AsyncEvent::SingleInstanceWake { auto_connect } => {
                    self.window_hidden_to_tray = false;
                    self.close_tray_popover();
                    crate::tray::wake_window(ctx);
                    if self.cfg.show_floating_pill {
                        self.floating_pill.raise_frames = 8;
                    }
                    if auto_connect && self.state == ConnState::Disconnected {
                        self.start_connect();
                    }
                }
                AsyncEvent::AutoLaunchSynced(registered) => {
                    if self.cfg.auto_launch != registered {
                        self.cfg.auto_launch = registered;
                        save_config(&self.cfg);
                    }
                }
                AsyncEvent::AutoLaunchDone { enabled, result } => {
                    self.auto_launch_busy = false;
                    match result {
                        Ok(note) => {
                            self.cfg.auto_launch = enabled;
                            save_config(&self.cfg);
                            self.push_log(note);
                            self.show_toast(note);
                        }
                        Err(err) => {
                            self.cfg.auto_launch = !enabled;
                            self.push_log(format!("开机自启设置失败: {err}"));
                            self.show_toast(format!("开机自启设置失败: {err}"));
                        }
                    }
                }
                AsyncEvent::ProbeResult { node_id, result } => match result {
                    Ok(ms) => {
                        self.probes.insert(node_id, ProbeState::Ok(ms));
                    }
                    Err(e) => {
                        self.probes.insert(node_id, ProbeState::Err(e));
                    }
                },
                AsyncEvent::SubFetched { url, result } => self.handle_sub_fetched(url, result),
                #[cfg(target_os = "macos")]
                AsyncEvent::ResidentStatus(status) => {
                    crate::logger::log_line("INFO", &format!("macOS 游戏加速状态: {status:?}"));
                    self.resident_service = crate::ResidentServiceUi::Ready(status);
                }
                #[cfg(target_os = "macos")]
                AsyncEvent::ResidentDone { verb, result } => {
                    match result {
                        Ok(()) => {
                            let msg = format!("游戏加速已{verb}");
                            self.push_log(msg.clone());
                            self.show_toast(msg);
                        }
                        Err(e) => {
                            self.push_log(format!("游戏加速{verb}失败: {e}"));
                            self.show_toast(format!("游戏加速{verb}失败"));
                        }
                    }
                    // 两种结果都重新探测：取消授权会留下之前的状态。
                    self.resident_service = crate::ResidentServiceUi::Unknown;
                    self.request_resident_status(ctx);
                }
                #[cfg(target_os = "macos")]
                AsyncEvent::MacosUpdateInstalled {
                    info,
                    installer,
                    result,
                } => self.handle_macos_update_installed(ctx, info, installer, result),
            }
        }

        self.reconcile_connection_state();
    }

    fn handle_conn_error(&mut self, sid: u64, err: client::ConnectError) {
        if sid != self.session_id {
            if should_surface_stale_conn_error(&err) {
                let msg = err.message();
                self.push_log(format!("网络恢复异常: {msg}"));
                self.show_toast(format!("网络恢复异常：{msg}"));
                if self.state == ConnState::Disconnected {
                    self.last_error = Some(msg.to_string());
                }
            }
            return;
        }
        let msg = err.message();
        self.last_error = Some(msg.to_string());
        match decide_conn_error_action(
            &err,
            self.state,
            self.reconnect.is_waiting(),
            self.reconnect.in_progress(),
        ) {
            ConnErrorAction::Ignore => {}
            ConnErrorAction::ImmediateNetworkReconnect => {
                // 网卡切换或从休眠唤醒之后的主动拆卸：用新的退避预算立刻重连，
                // 而不是延续之前的失败连续计数。
                self.push_log(format!("{msg}（已重置重连退避）"));
                self.reconnect.network_changed(Instant::now());
                self.state = ConnState::Connecting;
                self.telemetry.clear_instant_rates();
            }
            ConnErrorAction::AlreadyScheduled => {
                // 统计监视已经为同一次失败安排过了。
                self.push_log(format!("连接中断: {msg}"));
            }
            ConnErrorAction::ScheduleReconnect { prefix } => {
                self.on_tunnel_lost(&format!("{prefix}: {msg}"));
            }
            ConnErrorAction::FailAndStop => {
                self.fail_connect(msg);
            }
        }
    }

    fn handle_conn_ended(&mut self, sid: u64) {
        if sid != self.session_id {
            return;
        }
        // 通常由下面的统计监视处理掉线。只有会话在这一帧观察到已连接之前就死了，这里才有用。
        if self.state == ConnState::Connecting && !self.reconnect.is_waiting() {
            if self.reconnect.in_progress() {
                self.on_tunnel_lost("重连失败: 连接建立后立即被关闭");
            } else {
                self.fail_connect("连接建立后立即被服务端关闭");
            }
        }
    }

    fn handle_tray_cmd(&mut self, ctx: &egui::Context, cmd: TrayCmd) {
        match cmd {
            TrayCmd::Show => {
                self.window_hidden_to_tray = false;
                self.close_tray_popover();
                crate::tray::wake_window(ctx);
                if self.cfg.show_floating_pill {
                    self.floating_pill.raise_frames = 8;
                }
            }
            TrayCmd::ToggleConnect => match self.state {
                ConnState::Disconnected => self.start_connect(),
                ConnState::Connecting | ConnState::Connected => self.stop_connect(),
            },
            #[cfg(not(target_os = "macos"))]
            TrayCmd::TogglePopover(px, py) => {
                if self.tray_popover.open {
                    self.close_tray_popover();
                } else {
                    let ppp = ctx.pixels_per_point().max(1.0);
                    let monitor_size = ctx.input(|i| i.viewport().monitor_size);
                    let pop_h = crate::views::tray_popover::desired_popover_height(&self.cfg);
                    self.tray_popover.pos = crate::tray::clamp_popover_position(
                        px,
                        py,
                        crate::views::tray_popover::TRAY_POPOVER_W,
                        pop_h,
                        ppp,
                        monitor_size,
                    );
                    self.tray_popover.stage = crate::tray::PopupStage::HiddenSetup;
                    self.tray_popover.ever_focused = false;
                    self.tray_popover.search.clear();
                    self.tray_popover.open = true;
                }
            }
            TrayCmd::SwitchProxyMode(mode) => self.switch_proxy_mode(mode),
            TrayCmd::SwitchRouteMode(mode) => self.switch_route_mode(mode),
            TrayCmd::SwitchNode(node_id) => self.switch_active_node(node_id),
            TrayCmd::SwitchDomesticNode(node_id) => self.switch_domestic_node(node_id),
            TrayCmd::Quit => {
                self.stop_connect();
                self.really_quit = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }
    }

    fn handle_sub_fetched(
        &mut self,
        url: String,
        result: Result<protocol::share::ParsedSubscription, String>,
    ) {
        self.nodes_ui.sub_loading = false;
        match result {
            Ok(parsed) => {
                let total = parsed.nodes.len();
                let report = self.merge_imported_nodes(parsed.nodes, Some(url.clone()));
                let now = Local::now().format("%Y-%m-%d %H:%M").to_string();
                if let Some(sub) = self.cfg.subscriptions.iter_mut().find(|s| s.url == url) {
                    if let Some(name) = parsed.name {
                        sub.name = name;
                    }
                    sub.last_updated = Some(now);
                    if parsed.expire_at.is_some() {
                        sub.expire_at = parsed.expire_at;
                    }
                    if parsed.traffic_used_gb.is_some() {
                        sub.traffic_used_gb = parsed.traffic_used_gb;
                    }
                    if parsed.traffic_limit_gb.is_some() {
                        sub.traffic_limit_gb = parsed.traffic_limit_gb;
                    }
                } else {
                    self.cfg.subscriptions.push(SubscriptionEntry {
                        name: parsed.name.unwrap_or_else(|| {
                            format!("订阅 {}", self.cfg.subscriptions.len() + 1)
                        }),
                        url,
                        last_updated: Some(now),
                        expire_at: parsed.expire_at,
                        traffic_used_gb: parsed.traffic_used_gb,
                        traffic_limit_gb: parsed.traffic_limit_gb,
                    });
                }
                save_config(&self.cfg);
                let summary = if report.removed > 0 {
                    format!(
                        "订阅同步成功：共 {total} 个节点（新增 {}，清理 {}）",
                        report.added, report.removed
                    )
                } else {
                    format!("订阅同步成功：共 {total} 个节点（新增 {}）", report.added)
                };
                self.show_toast(summary.clone());
                self.push_log(summary);
            }
            Err(e) => {
                self.show_toast(format!("订阅拉取失败: {e}"));
                self.push_log(format!("订阅拉取失败: {e}"));
            }
        }
    }

    #[cfg(target_os = "macos")]
    fn handle_macos_update_installed(
        &mut self,
        ctx: &egui::Context,
        info: crate::platform::updater::ReleaseInfo,
        installer: std::path::PathBuf,
        result: Result<crate::platform::updater::MacosUpdateOutcome, String>,
    ) {
        match result {
            Ok(crate::platform::updater::MacosUpdateOutcome::ReadyToRelaunch {
                app_path,
                backup_path,
                dmg_path,
            }) => {
                // 先释放单实例套接字，再启动新版本，避免新进程误唤醒正在退出的旧进程。
                self.single_instance.take();
                match crate::platform::updater::relaunch_macos_app(&app_path) {
                    Ok(()) => {
                        crate::platform::updater::cleanup_macos_update_artifacts(
                            backup_path.as_deref(),
                            &dmg_path,
                        );
                        crate::logger::log_line(
                            "INFO",
                            &format!("macOS 更新：v{} 已安装并启动，退出当前版本", info.version),
                        );
                        self.really_quit = true;
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        std::thread::spawn(|| {
                            std::thread::sleep(Duration::from_millis(600));
                            crate::hard_exit(0);
                        });
                    }
                    Err(e) => {
                        if let Some(backup) = backup_path.as_deref() {
                            crate::platform::updater::rollback_macos_backup(&app_path, backup);
                        }
                        self.updater.set_status(
                            ctx,
                            crate::platform::updater::UpdateStatus::Ready { info, installer },
                        );
                        let msg = format!(
                            "自动启动新版本失败：{e:#}，请从「应用程序」手动打开 GameAccel"
                        );
                        self.push_log(msg.clone());
                        self.show_toast(msg);
                    }
                }
            }
            Ok(crate::platform::updater::MacosUpdateOutcome::OpenedDmg) => {
                self.updater.set_status(
                    ctx,
                    crate::platform::updater::UpdateStatus::Ready { info, installer },
                );
                let msg = "已打开安装镜像，请将 GameAccel.app 拖入「应用程序」完成更新";
                self.push_log(msg);
                self.show_toast(msg);
            }
            Err(err) => {
                self.updater.set_status(
                    ctx,
                    crate::platform::updater::UpdateStatus::Ready { info, installer },
                );
                let msg = format!("安装更新失败：{err}");
                self.push_log(msg.clone());
                self.show_toast(msg);
            }
        }
    }

    fn reconcile_connection_state(&mut self) {
        if self.state == ConnState::Connecting && self.stats.connected.load(Ordering::Relaxed) {
            self.state = ConnState::Connected;
            self.last_error = None;
            if let Some((attempts, elapsed)) = self.reconnect.connected(Instant::now()) {
                self.show_toast("自动重连成功");
                self.push_log(format!(
                    "自动重连成功，共尝试 {attempts} 次，耗时 {} 毫秒",
                    elapsed.as_millis()
                ));
            }
            // 这次连接里 `acquire` 可能安装或升级了游戏加速；
            // 让缓存的 `Ready` 探测失效，设置页被看到时再查一次，
            // 但不打扰正在进行的探测（`Pending`）或授权（`Busy`）。
            #[cfg(target_os = "macos")]
            if matches!(self.resident_service, crate::ResidentServiceUi::Ready(_)) {
                self.resident_service = crate::ResidentServiceUi::Unknown;
            }
        }

        // 隧道可能在客户端没有返回错误的情况下死掉（空闲超时、服务端重启、网络切换）。
        // 客户端退出时会清掉 stats.connected。
        if self.state == ConnState::Connected && !self.stats.connected.load(Ordering::Relaxed) {
            self.on_tunnel_lost("连接已断开");
        }

        if let Some(due) = self.pending_mode_reconnect
            && Instant::now() >= due
        {
            self.pending_mode_reconnect = None;
            if !self.connect(false) {
                self.stop_connect();
            }
        }

        self.poll_network_change_while_waiting();

        if self.state == ConnState::Connecting
            && self.reconnect.take_due(Instant::now())
            && !self.connect(true)
        {
            self.stop_connect();
        }

        self.telemetry
            .tick_if_due(&self.stats, self.state == ConnState::Connected);

        if let Some((_, ts)) = &self.toast
            && ts.elapsed() > Duration::from_millis(2700)
        {
            self.toast = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ConnErrorAction, ConnState, decide_conn_error_action, should_surface_stale_conn_error,
    };
    use client::ConnectError;

    #[test]
    fn stale_network_cleanup_error_is_surfaced() {
        let cleanup = ConnectError::NetworkCleanup {
            detail: "macOS 网络恢复未完成".into(),
        };
        assert!(!cleanup.is_retryable());
        assert!(should_surface_stale_conn_error(&cleanup));

        let control = ConnectError::NetworkControl {
            detail: "已取消 macOS 管理员授权".into(),
        };
        assert!(!should_surface_stale_conn_error(&control));

        let other = ConnectError::Other("握手超时".into());
        assert!(!should_surface_stale_conn_error(&other));
    }

    #[test]
    fn tunnel_lost_before_ui_frame_observed_connected_still_schedules_reconnect() {
        let lost = ConnectError::TunnelLost {
            detail: "主隧道断开".into(),
        };
        // 第一次连接在两帧界面之间成功又掉了（`Connecting`，不在连续失败里）：
        assert_eq!(
            decide_conn_error_action(&lost, ConnState::Connecting, false, false),
            ConnErrorAction::ScheduleReconnect {
                prefix: "连接中断"
            }
        );
        // 统计监视上一帧已经安排了退避，这里只记日志：
        assert_eq!(
            decide_conn_error_action(&lost, ConnState::Connecting, true, true),
            ConnErrorAction::AlreadyScheduled
        );
        // 普通的初次握手失败（`Other`）仍然停下来，不循环：
        let other = ConnectError::Other("握手超时".into());
        assert_eq!(
            decide_conn_error_action(&other, ConnState::Connecting, false, false),
            ConnErrorAction::FailAndStop
        );
    }

    #[test]
    fn decide_conn_error_action_covers_full_state_matrix() {
        let net = ConnectError::NetworkChanged {
            detail: "默认路由已切换".into(),
        };
        let auth = ConnectError::AuthRejected {
            detail: "令牌无效".into(),
        };
        let retryable = ConnectError::Other("连接超时".into());
        let lost = ConnectError::TunnelLost {
            detail: "隧道中断".into(),
        };

        // 断开态一律忽略
        assert_eq!(
            decide_conn_error_action(&net, ConnState::Disconnected, false, false),
            ConnErrorAction::Ignore
        );
        assert_eq!(
            decide_conn_error_action(&lost, ConnState::Disconnected, true, true),
            ConnErrorAction::Ignore
        );

        // 网络变更总是立即触发零退避重连
        assert_eq!(
            decide_conn_error_action(&net, ConnState::Connected, false, false),
            ConnErrorAction::ImmediateNetworkReconnect
        );
        assert_eq!(
            decide_conn_error_action(&net, ConnState::Connecting, true, true),
            ConnErrorAction::ImmediateNetworkReconnect
        );

        // 不可重试错误（如鉴权被拒）无论已连接还是重连中均立即停止
        assert_eq!(
            decide_conn_error_action(&auth, ConnState::Connected, false, false),
            ConnErrorAction::FailAndStop
        );
        assert_eq!(
            decide_conn_error_action(&auth, ConnState::Connecting, false, true),
            ConnErrorAction::FailAndStop
        );

        // 已连接时收到可重试错误 → 安排自动重连
        assert_eq!(
            decide_conn_error_action(&retryable, ConnState::Connected, false, false),
            ConnErrorAction::ScheduleReconnect {
                prefix: "连接中断"
            }
        );

        // 重连进行中再次失败 → 延续退避并使用「重连失败」前缀
        assert_eq!(
            decide_conn_error_action(&retryable, ConnState::Connecting, false, true),
            ConnErrorAction::ScheduleReconnect {
                prefix: "重连失败"
            }
        );
        assert_eq!(
            decide_conn_error_action(&lost, ConnState::Connecting, false, true),
            ConnErrorAction::ScheduleReconnect {
                prefix: "重连失败"
            }
        );
        assert_eq!(
            decide_conn_error_action(&retryable, ConnState::Connecting, true, true),
            ConnErrorAction::AlreadyScheduled
        );
    }
}
