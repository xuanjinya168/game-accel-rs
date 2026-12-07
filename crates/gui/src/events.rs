//! Asynchronous event polling, reconnect scheduling, and error-action classification for the GUI.

use crate::admin::{AdminApiErr, AdminEvent};
use crate::storage::{SubscriptionEntry, save_config};
use crate::tray::TrayCmd;
use crate::{AsyncEvent, ConnState, GameAccelApp, NavTab, ProbeState};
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
    // `TunnelLost` means the backend already established the primary tunnel and then lost it:
    // always schedule auto-reconnect even if both events happened between two UI frames while
    // `state` was still `Connecting` with `reconnect_in_progress == false`.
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
    /// A retryable connect failure, or a non-retryable one outside a reconnect streak.
    fn fail_connect(&mut self, err: &str) {
        self.push_log(format!("连接异常: {err}"));
        self.stop_connect();
    }

    /// An established tunnel dropped (or a reconnect attempt failed): schedule the next
    /// attempt with backoff, or give up once the attempt budget is exhausted.
    fn on_tunnel_lost(&mut self, reason: &str) {
        let now = Instant::now();
        if self.reconnect.dropped(now).is_some() {
            let attempt = self.reconnect.attempt();
            let secs = self.reconnect.countdown(now);
            self.push_log(format!("{reason}，{secs} 秒后自动重连（第 {attempt} 次）"));
            // Keep the system proxy on: the next attempt restores the local listener.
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

    /// While a reconnect is parked in backoff (no session running), watch the default route:
    /// when the network comes back on a new address or the machine wakes from sleep, fire the
    /// next attempt immediately and reset the backoff instead of sleeping out up to 30s.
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
                AsyncEvent::ConnError(sid, err) => {
                    if sid != self.session_id {
                        if should_surface_stale_conn_error(&err) {
                            let msg = err.message();
                            self.push_log(format!("网络恢复异常: {msg}"));
                            self.show_toast(format!("网络恢复异常：{msg}"));
                            if self.state == ConnState::Disconnected {
                                self.last_error = Some(msg.to_string());
                            }
                        }
                        continue;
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
                            // Proactive teardown after a NIC switch / wake-from-sleep: reconnect
                            // right away with a fresh backoff budget instead of continuing the
                            // previous failure streak.
                            self.push_log(format!("{msg}（已重置重连退避）"));
                            self.reconnect.network_changed(Instant::now());
                            self.state = ConnState::Connecting;
                            self.telemetry.clear_instant_rates();
                        }
                        ConnErrorAction::AlreadyScheduled => {
                            // Already scheduled by the stats watcher for this same failure.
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
                AsyncEvent::ConnEnded(sid) => {
                    if sid != self.session_id {
                        continue;
                    }
                    // Normally the stats watcher below handles the drop. This only matters
                    // when the session died before this frame ever observed it as connected.
                    if self.state == ConnState::Connecting && !self.reconnect.is_waiting() {
                        if self.reconnect.in_progress() {
                            self.on_tunnel_lost("重连失败: 连接建立后立即被关闭");
                        } else {
                            self.fail_connect("连接建立后立即被服务端关闭");
                        }
                    }
                }
                AsyncEvent::Tray(cmd) => match cmd {
                    TrayCmd::Show => {
                        self.window_hidden_to_tray = false;
                        self.close_tray_popover();
                        crate::tray::wake_window(ctx);
                        if self.cfg.show_floating_pill {
                            self.floating_pill_raise_frames = 8;
                        }
                    }
                    TrayCmd::ToggleConnect => match self.state {
                        ConnState::Disconnected => self.start_connect(),
                        ConnState::Connecting | ConnState::Connected => self.stop_connect(),
                    },
                    TrayCmd::TogglePopover(px, py) => {
                        if self.tray_popover_open {
                            self.close_tray_popover();
                        } else {
                            let ppp = ctx.pixels_per_point().max(1.0);
                            let monitor_size = ctx.input(|i| i.viewport().monitor_size);
                            let pop_h =
                                crate::views::tray_popover::desired_popover_height(&self.cfg);
                            self.tray_popover_pos = crate::tray::clamp_popover_position(
                                px,
                                py,
                                crate::views::tray_popover::TRAY_POPOVER_W,
                                pop_h,
                                ppp,
                                monitor_size,
                            );
                            self.tray_popover_stage = crate::tray::PopupStage::HiddenSetup;
                            self.tray_popover_ever_focused = false;
                            self.tray_popover_search.clear();
                            self.tray_popover_open = true;
                        }
                    }
                    TrayCmd::Quit => {
                        self.stop_connect();
                        self.really_quit = true;
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                },
                AsyncEvent::SingleInstanceWake { auto_connect } => {
                    self.window_hidden_to_tray = false;
                    self.close_tray_popover();
                    crate::tray::wake_window(ctx);
                    if self.cfg.show_floating_pill {
                        self.floating_pill_raise_frames = 8;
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
                AsyncEvent::SubFetched { url, result } => {
                    self.sub_loading = false;
                    match result {
                        Ok(nodes) => {
                            let total = nodes.len();
                            let added = self.merge_imported_nodes(nodes, Some(url.clone()));
                            let now = Local::now().format("%Y-%m-%d %H:%M").to_string();
                            if let Some(sub) =
                                self.cfg.subscriptions.iter_mut().find(|s| s.url == url)
                            {
                                sub.last_updated = Some(now);
                            } else {
                                self.cfg.subscriptions.push(SubscriptionEntry {
                                    name: format!("订阅 {}", self.cfg.subscriptions.len() + 1),
                                    url,
                                    last_updated: Some(now),
                                });
                            }
                            save_config(&self.cfg);
                            self.show_toast(format!(
                                "订阅同步成功：共 {total} 个节点（新增 {added}）"
                            ));
                            self.push_log(format!("订阅同步成功：共 {total} 个节点"));
                        }
                        Err(e) => {
                            self.show_toast(format!("订阅拉取失败: {e}"));
                            self.push_log(format!("订阅拉取失败: {e}"));
                        }
                    }
                }
                #[cfg(target_os = "macos")]
                AsyncEvent::ResidentStatus(status) => {
                    self.resident_service = crate::ResidentServiceUi::Ready(status);
                }
                #[cfg(target_os = "macos")]
                AsyncEvent::ResidentDone { verb, result } => {
                    match result {
                        Ok(()) => {
                            let msg = format!("常驻网络助手已{verb}");
                            self.push_log(msg.clone());
                            self.show_toast(msg);
                        }
                        Err(e) => {
                            self.push_log(format!("常驻网络助手{verb}失败: {e}"));
                            self.show_toast(format!("常驻网络助手{verb}失败"));
                        }
                    }
                    // Re-probe either way: a cancelled authorization leaves the previous state.
                    self.resident_service = crate::ResidentServiceUi::Unknown;
                    self.request_resident_status(ctx);
                }
                AsyncEvent::Admin(aev) => self.handle_admin_event(aev),
            }
        }

        if self.state == ConnState::Connecting && self.stats.connected.load(Ordering::Relaxed) {
            self.state = ConnState::Connected;
            self.last_error = None;
            self.reconnect.connected(Instant::now());
            // `acquire` may have installed or upgraded the resident helper during this connect;
            // invalidate a cached `Ready` probe so Settings re-checks once when viewed, without
            // disturbing an in-flight probe (`Pending`) or authorization (`Busy`).
            #[cfg(target_os = "macos")]
            if matches!(self.resident_service, crate::ResidentServiceUi::Ready(_)) {
                self.resident_service = crate::ResidentServiceUi::Unknown;
            }
            if self.reconnect.in_progress() {
                self.show_toast("自动重连成功");
            }
        }

        // The tunnel can die without the client returning an error (idle timeout, server
        // restart, network switch). stats.connected is cleared by the client on exit.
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

        if self.active_tab == NavTab::Admin
            && !self.admin.busy
            && self
                .admin
                .is_logged_in_for(&self.cfg.active_admin_server_id)
            && self
                .admin
                .last_refresh
                .is_some_and(|t| t.elapsed() >= Duration::from_secs(5))
        {
            self.admin_refresh();
        }
    }

    fn handle_admin_event(&mut self, aev: AdminEvent) {
        match aev {
            AdminEvent::LoginResult { server_id, result } => {
                self.admin.busy = false;
                if self.cfg.active_admin_server_id != server_id {
                    return;
                }
                match result {
                    Ok(cookie) => {
                        self.admin.logged_in_server_id = Some(server_id);
                        self.admin.session_cookie = Some(cookie);
                        self.admin.login_pass.clear();
                        self.admin.login_error = None;
                        self.show_toast("已登录服务端管理后台");
                        self.admin_refresh();
                    }
                    Err(e) => {
                        self.admin.login_error = Some(e.clone());
                        self.show_toast(format!("登录失败: {e}"));
                    }
                }
            }
            AdminEvent::DashboardData { server_id, result } => {
                self.admin.busy = false;
                if !self.admin.is_logged_in_for(&server_id) {
                    return;
                }
                match result {
                    Ok((ov, links)) => {
                        if !self.admin.node_form_synced || !self.admin.node_form_dirty {
                            self.admin.sync_node_form_from(&ov);
                        }
                        self.admin.overview = Some(ov);
                        self.admin.links = links;
                        self.admin.last_refresh = Some(Instant::now());
                    }
                    Err(AdminApiErr::Unauthorized) => {
                        self.admin.clear_session();
                        self.admin.login_error = Some("会话已过期，请重新登录".to_string());
                        self.show_toast("管理会话已过期，请重新登录");
                    }
                    Err(AdminApiErr::Message(e)) => {
                        self.show_toast(format!("刷新失败: {e}"));
                    }
                }
            }
            AdminEvent::LogsData { server_id, result } => {
                if !self.admin.is_logged_in_for(&server_id) {
                    return;
                }
                match result {
                    Ok(resp) => {
                        self.admin.logs_enabled = resp.enabled;
                        self.admin.logs_total_buffered = resp.total_buffered;
                        self.admin.logs = resp.logs;
                    }
                    Err(AdminApiErr::Unauthorized) => {
                        self.admin.clear_session();
                        self.admin.login_error = Some("会话已过期，请重新登录".to_string());
                    }
                    Err(AdminApiErr::Message(e)) => {
                        self.show_toast(format!("日志拉取失败: {e}"));
                    }
                }
            }
            AdminEvent::LogsToggled { server_id, result } => {
                self.admin.busy = false;
                if !self.admin.is_logged_in_for(&server_id) {
                    return;
                }
                match result {
                    Ok(enabled) => {
                        self.admin.logs_enabled = enabled;
                        self.show_toast(if enabled {
                            "已开启服务端访问日志记录"
                        } else {
                            "已暂停服务端访问日志记录"
                        });
                        self.admin_refresh_logs();
                    }
                    Err(AdminApiErr::Unauthorized) => {
                        self.admin.clear_session();
                        self.admin.login_error = Some("会话已过期，请重新登录".to_string());
                    }
                    Err(AdminApiErr::Message(e)) => {
                        self.show_toast(format!("切换日志开关失败: {e}"));
                    }
                }
            }
            AdminEvent::NodeSettingsSaved { server_id, result } => {
                self.admin.busy = false;
                if !self.admin.is_logged_in_for(&server_id) {
                    return;
                }
                match result {
                    Ok(ov) => {
                        self.admin.sync_node_form_from(&ov);
                        self.admin.overview = Some(ov);
                        self.show_toast("节点对外参数已保存，分享链接已同步更新");
                        self.admin_refresh();
                    }
                    Err(AdminApiErr::Unauthorized) => {
                        self.admin.clear_session();
                        self.admin.login_error = Some("会话已过期，请重新登录".to_string());
                    }
                    Err(AdminApiErr::Message(e)) => {
                        self.show_toast(format!("保存节点设置失败: {e}"));
                    }
                }
            }
            AdminEvent::PasswordUpdated { server_id, result } => {
                self.admin.busy = false;
                if !self.admin.is_logged_in_for(&server_id) {
                    return;
                }
                match result {
                    Ok(()) => {
                        self.admin.clear_session();
                        self.admin.login_error = None;
                        self.show_toast("管理密码已更新，请使用新密码重新登录");
                    }
                    Err(AdminApiErr::Unauthorized) => {
                        self.admin.clear_session();
                        self.admin.login_error = Some("会话已过期，请重新登录".to_string());
                    }
                    Err(AdminApiErr::Message(e)) => {
                        self.show_toast(format!("更新密码失败: {e}"));
                    }
                }
            }
            AdminEvent::MutationResult {
                server_id,
                ok_msg,
                result,
            } => {
                self.admin.busy = false;
                if !self.admin.is_logged_in_for(&server_id) {
                    return;
                }
                match result {
                    Ok(()) => {
                        self.admin.confirm_action = None;
                        self.show_toast(ok_msg);
                        self.admin_refresh();
                    }
                    Err(AdminApiErr::Unauthorized) => {
                        self.admin.clear_session();
                        self.admin.login_error = Some("会话已过期，请重新登录".to_string());
                        self.show_toast("管理会话已过期，请重新登录");
                    }
                    Err(AdminApiErr::Message(e)) => {
                        self.show_toast(format!("操作失败: {e}"));
                    }
                }
            }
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
        // First connect succeeded + dropped between two UI frames (`Connecting`, not in streak):
        assert_eq!(
            decide_conn_error_action(&lost, ConnState::Connecting, false, false),
            ConnErrorAction::ScheduleReconnect {
                prefix: "连接中断"
            }
        );
        // Stats watcher already scheduled backoff on the previous frame -> log only:
        assert_eq!(
            decide_conn_error_action(&lost, ConnState::Connecting, true, true),
            ConnErrorAction::AlreadyScheduled
        );
        // Plain initial handshake failure (`Other`) still stops without looping:
        let other = ConnectError::Other("握手超时".into());
        assert_eq!(
            decide_conn_error_action(&other, ConnState::Connecting, false, false),
            ConnErrorAction::FailAndStop
        );
    }
}
