use crate::admin::{AdminApiErr, AdminEvent};
use crate::logger;
use crate::storage::{self, ProxyMode, SubscriptionEntry, save_config};
use crate::sys_proxy;
use crate::tray::TrayCmd;
use crate::{AsyncEvent, ConnState, GameAccelApp, NavTab, ProbeState, relaunch_as_admin};
use chrono::Local;
use client::classify;
use client::rules::{DomesticEgress, RouteMode};
use client::socks5::ClientStats;
use client::{ClientOptions, UpstreamOptions, probe_node_rtt, run_client_with_shutdown};
use eframe::egui;
use protocol::share::{NodeProfile, parse_import_text};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};

impl GameAccelApp {
    pub(crate) fn show_toast(&mut self, msg: impl Into<String>) {
        self.toast = Some((msg.into(), Instant::now()));
    }

    /// Persist `cfg.custom_rules` and hot-swap them into any running `Router` immediately.
    pub(crate) fn apply_custom_rules(&mut self) {
        self.custom_rules_cell.replace(&self.cfg.custom_rules);
        save_config(&self.cfg);
    }

    pub(crate) fn open_custom_rules_modal(&mut self) {
        self.custom_rules_modal = Some(crate::views::custom_rules::CustomRulesModalState::new(
            &self.cfg.custom_rules,
            self.cfg.route_mode,
        ));
    }

    pub(crate) fn push_log(&mut self, msg: impl AsRef<str>) {
        let s = msg.as_ref();
        let level = if s.contains("异常") || s.contains("失败") || s.contains("无效") {
            "ERROR"
        } else {
            "INFO"
        };
        logger::log_line(level, s);
        let ts = Local::now().format("%H:%M:%S");
        self.logs.push(format!("[{ts}] {s}"));
        if self.logs.len() > 500 {
            let drain_count = self.logs.len() - 500;
            self.logs.drain(0..drain_count);
        }
    }

    pub(crate) fn start_connect(&mut self) {
        self.pending_mode_reconnect = None;
        self.connect(false);
    }

    pub(crate) fn switch_active_node(&mut self, node_id: String) {
        if self.cfg.active_node_id == node_id {
            return;
        }
        self.cfg.active_node_id = node_id;
        save_config(&self.cfg);
        if self.state != ConnState::Disconnected {
            self.stop_connect();
            self.start_connect();
            if let Some(n) = self.cfg.active_node() {
                self.show_toast(format!("已切换至「{}」并重新建立加速", n.name));
            }
        } else if let Some(n) = self.cfg.active_node() {
            self.show_toast(format!("已选用节点「{}」", n.name));
        }
    }

    pub(crate) fn switch_route_mode(&mut self, mode: storage::RouteMode) {
        if self.cfg.route_mode == mode {
            return;
        }
        // When entering Dual mode with no domestic exit chosen yet, auto-pick another node
        // if available so dual-node routing works immediately in 1 click.
        if mode == RouteMode::Dual
            && self.cfg.domestic_node().is_none()
            && let Some(other) = self
                .cfg
                .nodes
                .iter()
                .find(|n| n.id != self.cfg.active_node_id)
                .or_else(|| self.cfg.nodes.first())
        {
            self.cfg.domestic_node_id = Some(other.id.clone());
        }

        self.cfg.route_mode = mode;
        self.route_mode_cell.set(mode);
        save_config(&self.cfg);

        // Entering Dual mode requires dialing the secondary node if it wasn't already dialled
        // in the current session. Leaving Dual (Dual -> Rule/Global/Direct) is hot & instant.
        let desired_secondary = self.desired_secondary_node_id();
        if self.state != ConnState::Disconnected
            && mode == RouteMode::Dual
            && desired_secondary != self.session_secondary_node_id
        {
            self.push_log("已切换为「双节点分流」，正在建立国内节点隧道...");
            self.show_toast("已切换为「双节点分流」，正在连接国内节点...");
            self.stop_connect();
            self.start_connect();
            return;
        }

        let msg = format!("分流模式已切换为「{}」（对新连接立即生效）", mode.label());
        self.push_log(msg.clone());
        self.toast = Some((msg, Instant::now()));
    }

    pub(crate) fn switch_domestic_node(&mut self, node_id: String) {
        if self.cfg.domestic_node_id.as_deref() == Some(node_id.as_str()) {
            return;
        }
        self.cfg.domestic_node_id = Some(node_id);
        save_config(&self.cfg);
        let name = self
            .cfg
            .domestic_node()
            .map(|n| n.name.clone())
            .unwrap_or_else(|| "未知节点".to_string());
        if self.state != ConnState::Disconnected && self.cfg.route_mode == RouteMode::Dual {
            self.push_log(format!("国内出口已切换为「{name}」，正在重新建立连接..."));
            self.show_toast(format!("国内出口已切换为「{name}」"));
            self.stop_connect();
            self.start_connect();
        } else {
            self.push_log(format!("国内出口已设为「{name}」"));
            self.show_toast(format!("国内出口已设为「{name}」"));
        }
    }

    /// Returns `Some(id)` when `Dual` mode needs a distinct secondary tunnel; `None` if not
    /// in `Dual` mode, no domestic node is chosen, or the user chose the same node as primary.
    fn desired_secondary_node_id(&self) -> Option<String> {
        if self.cfg.route_mode != RouteMode::Dual {
            return None;
        }
        let dom = self.cfg.domestic_node()?;
        let active_id = self.cfg.active_node().map(|n| n.id.as_str())?;
        if dom.id == active_id {
            None
        } else {
            Some(dom.id.clone())
        }
    }

    pub(crate) fn switch_proxy_mode(&mut self, mode: ProxyMode) {
        if self.cfg.proxy_mode == mode {
            return;
        }
        #[cfg(target_os = "macos")]
        {
            self.cfg.proxy_mode = mode;
            save_config(&self.cfg);
            if self.state == ConnState::Disconnected {
                return;
            }
            // Tear down the active session cleanly (so its macOS network helper restores
            // routes / system proxy and releases `local_session_lock`) before reconnecting
            // in the new mode.
            let mode_label = match mode {
                ProxyMode::Tun => "游戏 TUN",
                ProxyMode::SystemProxy => "系统代理",
                ProxyMode::Manual => "仅端口",
            };
            self.stop_connect();
            self.state = ConnState::Connecting;
            self.pending_mode_reconnect = Some(Instant::now() + Duration::from_millis(250));
            self.push_log(format!("正在切换为{mode_label}模式并重新建立连接..."));
            self.show_toast(format!("正在切换为{mode_label}模式..."));
        }
        #[cfg(not(target_os = "macos"))]
        self.switch_proxy_mode_active(mode);
    }

    #[cfg(not(target_os = "macos"))]
    fn switch_proxy_mode_active(&mut self, mode: ProxyMode) {
        // TUN needs admin rights: ask first, and only switch once the user agrees to restart
        // elevated (the current mode stays untouched if they cancel).
        if mode == ProxyMode::Tun && !self.is_admin {
            self.tun_admin_prompt = Some(crate::TunAdminPrompt {
                auto_connect: self.state != ConnState::Disconnected,
                wake: true,
            });
            return;
        }
        let prev = self.cfg.proxy_mode;
        self.cfg.proxy_mode = mode;
        save_config(&self.cfg);

        if self.state == ConnState::Disconnected {
            return;
        }

        // SystemProxy <-> Manual share the exact same QUIC + local mixed proxy session:
        // hot-toggle Windows system proxy without dropping the tunnel.
        if prev != ProxyMode::Tun && mode != ProxyMode::Tun {
            match mode {
                ProxyMode::SystemProxy => {
                    let listen = self.cfg.listen_addr.trim().to_string();
                    match sys_proxy::enable_system_proxy(&listen, self.cfg.proxy_guard) {
                        Ok(()) => {
                            self.sys_proxy_flag.store(true, Ordering::SeqCst);
                            self.push_log(format!("已热切换为系统代理模式: {listen}"));
                            self.show_toast("已切换为系统代理模式");
                        }
                        Err(e) => {
                            self.push_log(format!("开启系统代理失败: {e:#}"));
                            self.show_toast("开启系统代理失败");
                        }
                    }
                }
                ProxyMode::Manual => {
                    if self.sys_proxy_flag.swap(false, Ordering::SeqCst) {
                        match sys_proxy::disable_system_proxy() {
                            Ok(()) => {
                                self.push_log("已热切换为本地端口模式（已关闭系统代理）");
                                self.show_toast("已切换为本地端口模式");
                            }
                            Err(e) => {
                                self.push_log(format!("关闭系统代理失败: {e:#}"));
                                self.show_toast("关闭系统代理失败");
                            }
                        }
                    } else {
                        self.show_toast("已切换为本地端口模式");
                    }
                }
                ProxyMode::Tun => unreachable!(),
            }
            return;
        }

        // Transitions involving TUN require tearing down the old session first so the
        // local listener port and Wintun adapter finish releasing before reconnecting.
        let mode_label = match mode {
            ProxyMode::Tun => "TUN 全局",
            ProxyMode::SystemProxy => "系统代理",
            ProxyMode::Manual => "本地端口",
        };
        self.stop_connect();
        self.state = ConnState::Connecting;
        self.pending_mode_reconnect = Some(Instant::now() + Duration::from_millis(450));
        self.push_log(format!("正在切换为{mode_label}模式并重新建立连接..."));
        self.show_toast(format!("正在切换为{mode_label}模式..."));
    }

    /// (attempt, seconds until it fires) while a reconnect is pending or in flight.
    pub(crate) fn reconnect_status(&self) -> Option<(u32, u64)> {
        self.reconnect.in_progress().then(|| {
            (
                self.reconnect.attempt(),
                self.reconnect.countdown(Instant::now()),
            )
        })
    }

    fn connect(&mut self, reconnect: bool) -> bool {
        self.last_error = None;
        let Some(node) = self.cfg.active_node().cloned() else {
            let err = "请先在「节点与订阅」中添加至少一个节点".to_string();
            self.last_error = Some(err.clone());
            self.push_log(err);
            return false;
        };

        let server = node.server.trim().to_string();
        if let Err(e) = client::validate_server_addr(&server) {
            let err = format!(
                "节点地址格式无效：{}（{e}，支持 IP:端口 或 域名:端口）",
                node.server
            );
            self.last_error = Some(err.clone());
            self.push_log(err);
            return false;
        }
        let listen: SocketAddr = match self.cfg.listen_addr.trim().parse() {
            Ok(a) => a,
            Err(_) => {
                let err = format!("本地端口格式无效：{}", self.cfg.listen_addr);
                self.last_error = Some(err.clone());
                self.push_log(err);
                return false;
            }
        };

        if !cfg!(target_os = "macos") && self.cfg.proxy_mode == ProxyMode::Tun && !self.is_admin {
            if reconnect {
                let err = "TUN 模式需要管理员权限，请以管理员身份重启".to_string();
                self.last_error = Some(err.clone());
                self.push_log(err);
            } else {
                // User clicked connect: offer to restart elevated and connect automatically.
                self.tun_admin_prompt = Some(crate::TunAdminPrompt {
                    auto_connect: true,
                    wake: true,
                });
            }
            return false;
        }

        if !reconnect {
            save_config(&self.cfg);
        }
        self.session_secondary_node_id = None;
        self.session_id = self.session_id.wrapping_add(1);
        let session_id = self.session_id;
        // Allocate fresh stats per session so a winding-down previous task cannot
        // reset `connected` or counters of the newly started session.
        self.stats = Arc::new(ClientStats::default());
        self.telemetry.reset();
        self.state = ConnState::Connecting;

        if !cfg!(target_os = "macos") && self.cfg.proxy_mode == ProxyMode::SystemProxy {
            match sys_proxy::enable_system_proxy(&listen.to_string(), self.cfg.proxy_guard) {
                Ok(()) => {
                    if !self.sys_proxy_flag.swap(true, Ordering::SeqCst) {
                        self.push_log(format!("已开启 Windows 系统代理: {listen}"));
                    }
                }
                Err(e) => {
                    self.push_log(format!("开启系统代理失败: {e:#}"));
                }
            }
        }

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        if let Ok(mut guard) = self.shutdown_slot.lock() {
            *guard = Some(shutdown_tx);
        }

        let (raw_log_tx, mut raw_log_rx) = mpsc::unbounded_channel::<String>();
        let ev_tx_log = self.event_tx.clone();
        self.rt.spawn(async move {
            while let Some(line) = raw_log_rx.recv().await {
                let _ = ev_tx_log.send(AsyncEvent::Log(line));
            }
        });

        let (secondary, domestic, dialed_secondary_id) = if self.cfg.route_mode == RouteMode::Dual {
            match self.cfg.domestic_node().cloned() {
                Some(dom) if dom.id == node.id => (None, DomesticEgress::Primary, None),
                Some(dom) if client::validate_server_addr(dom.server.trim()).is_ok() => (
                    Some(upstream_options(&dom)),
                    DomesticEgress::Secondary,
                    Some(dom.id),
                ),
                Some(dom) => {
                    self.push_log(format!(
                        "国内出口「{}」地址无效，国内流量暂回退直连",
                        dom.name
                    ));
                    (None, DomesticEgress::Direct, None)
                }
                None => {
                    self.push_log("尚未选择国内出口节点，国内流量暂回退直连");
                    (None, DomesticEgress::Direct, None)
                }
            }
        } else {
            (None, DomesticEgress::Direct, None)
        };
        self.session_secondary_node_id = dialed_secondary_id;

        let opts = ClientOptions {
            primary: upstream_options(&node),
            secondary,
            domestic,
            listen,
            enable_tun: self.cfg.proxy_mode == ProxyMode::Tun,
            route_mode: self.route_mode_cell.clone(),
            custom_rules: self.custom_rules_cell.clone(),
            rules_dir: Some(storage::config_dir().join("rules")),
        };
        let stats = self.stats.clone();
        let ev_tx = self.event_tx.clone();
        #[cfg(target_os = "macos")]
        let macos_mode = match self.cfg.proxy_mode {
            ProxyMode::Tun => Some(client::macos_network::Mode::Tun),
            ProxyMode::SystemProxy => Some(client::macos_network::Mode::SystemProxy {
                guard: self.cfg.proxy_guard,
            }),
            ProxyMode::Manual => None,
        };

        self.rt.spawn(async move {
            #[cfg(target_os = "macos")]
            let result = if let Some(mode) = macos_mode {
                client::run_client_macos(opts, stats, Some(raw_log_tx), shutdown_rx, mode).await
            } else {
                run_client_with_shutdown(opts, stats, Some(raw_log_tx), shutdown_rx).await
            };
            #[cfg(not(target_os = "macos"))]
            let result = run_client_with_shutdown(opts, stats, Some(raw_log_tx), shutdown_rx).await;
            if let Err(e) = result {
                let _ = ev_tx.send(AsyncEvent::ConnError(session_id, classify(&e)));
            } else {
                let _ = ev_tx.send(AsyncEvent::ConnEnded(session_id));
            }
        });
        true
    }

    pub(crate) fn stop_connect(&mut self) {
        self.reconnect.reset();
        self.pending_mode_reconnect = None;
        self.session_secondary_node_id = None;
        self.session_id = self.session_id.wrapping_add(1);
        if let Ok(mut guard) = self.shutdown_slot.lock()
            && let Some(tx) = guard.take()
        {
            let _ = tx.send(true);
        }
        self.state = ConnState::Disconnected;
        self.stats = Arc::new(ClientStats::default());
        self.telemetry.reset();

        if self.sys_proxy_flag.swap(false, Ordering::SeqCst) {
            match sys_proxy::disable_system_proxy() {
                Ok(()) => {
                    self.push_log("已自动关闭 Windows 系统代理");
                }
                Err(e) => {
                    self.push_log(format!("关闭系统代理失败: {e:#}"));
                }
            }
        }
    }

    pub(crate) fn toggle_auto_launch(&mut self, enabled: bool, ctx: &egui::Context) {
        if self.auto_launch_busy {
            return;
        }
        self.auto_launch_busy = true;
        let is_admin = self.is_admin;
        let tx = self.event_tx.clone();
        let ctx = ctx.clone();
        self.rt.spawn_blocking(move || {
            let result =
                crate::autostart::set_auto_launch(enabled, is_admin).map_err(|e| format!("{e:#}"));
            let _ = tx.send(AsyncEvent::AutoLaunchDone { enabled, result });
            ctx.request_repaint();
        });
    }

    pub(crate) fn probe_single_node(&mut self, node: NodeProfile) {
        let server = node.server.trim().to_string();
        if client::validate_server_addr(&server).is_err() {
            self.probes
                .insert(node.id.clone(), ProbeState::Err("地址无效".into()));
            return;
        }
        self.probes.insert(node.id.clone(), ProbeState::Probing);
        let ev_tx = self.event_tx.clone();
        self.rt.spawn(async move {
            let res = probe_node_rtt(
                &server,
                node.sni.trim(),
                node.token.trim(),
                node.insecure,
                node.protocol,
            )
            .await
            .map_err(|e| format!("{e:#}"));
            let _ = ev_tx.send(AsyncEvent::ProbeResult {
                node_id: node.id,
                result: res,
            });
        });
    }

    pub(crate) fn probe_all_nodes(&mut self) {
        let nodes = self.cfg.nodes.clone();
        for n in nodes {
            self.probe_single_node(n);
        }
        self.show_toast("已开始对全部节点进行延迟测速...");
    }

    pub(crate) fn fetch_subscription(&mut self, url: String) {
        let url_trimmed = url.trim().to_string();
        if !url_trimmed.starts_with("http://") && !url_trimmed.starts_with("https://") {
            self.show_toast("订阅地址必须以 http:// 或 https:// 开头");
            return;
        }
        let is_panel_alias = is_tunnel_panel_url(&url_trimmed);
        let is_connected = self.state == ConnState::Connected;
        if is_panel_alias && !is_connected {
            self.show_toast("请先连接加速隧道，再同步 panel.gacl.local 隧道内订阅");
            return;
        }
        let proxy_url = is_connected.then(|| local_proxy_url(&self.cfg.listen_addr));
        self.sub_loading = true;
        let ev_tx = self.event_tx.clone();
        self.rt.spawn(async move {
            let res: Result<Vec<NodeProfile>, String> = async {
                let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(12));
                if let Some(ref p_url) = proxy_url {
                    let proxy = reqwest::Proxy::all(p_url)
                        .map_err(|e| format!("构造本地代理地址失败 ({p_url}): {e}"))?;
                    builder = builder.proxy(proxy);
                }
                let client = builder.build().map_err(|e| e.to_string())?;
                let resp = client
                    .get(&url_trimmed)
                    .send()
                    .await
                    .map_err(|e| e.to_string())?;
                let status = resp.status();
                let body = resp.text().await.map_err(|e| e.to_string())?;
                if !status.is_success() {
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&body)
                        && let Some(msg) = v.get("error").and_then(|m| m.as_str())
                    {
                        return Err(msg.to_string());
                    }
                    return Err(format!("HTTP {}", status.as_u16()));
                }
                parse_import_text(&body).map_err(|e| format!("{e:#}"))
            }
            .await;

            let _ = ev_tx.send(AsyncEvent::SubFetched {
                url: url_trimmed,
                result: res,
            });
        });
    }

    pub(crate) fn merge_imported_nodes(
        &mut self,
        incoming: Vec<NodeProfile>,
        source: Option<String>,
    ) -> usize {
        let mut added = 0usize;
        for mut n in incoming {
            n.source = source.clone();
            if let Some(existing) = self.cfg.nodes.iter_mut().find(|x| x.id == n.id) {
                *existing = n;
            } else {
                self.cfg.nodes.push(n);
                added += 1;
            }
        }
        if self.cfg.active_node().is_none()
            && let Some(first) = self.cfg.nodes.first()
        {
            self.cfg.active_node_id = first.id.clone();
        }
        save_config(&self.cfg);
        added
    }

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
                AsyncEvent::Admin(aev) => match aev {
                    AdminEvent::LoginResult { server_id, result } => {
                        self.admin.busy = false;
                        if self.cfg.active_admin_server_id != server_id {
                            continue;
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
                            continue;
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
                            continue;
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
                            continue;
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
                            continue;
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
                            continue;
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
                            continue;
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
                },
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
}

impl GameAccelApp {
    /// Drive periodic update checks and surface a one-time toast for a new version.
    pub(crate) fn tick_updater(&mut self, ctx: &egui::Context) {
        let rt = self.rt.clone();
        self.updater
            .tick_auto_check(self.cfg.auto_check_update, &rt, ctx);
        if let crate::updater::UpdateStatus::Available(info) = self.updater.status()
            && self.update_notified.as_deref() != Some(info.version.as_str())
        {
            self.update_notified = Some(info.version.clone());
            // macOS 只能跳转下载，不能一键安装，措辞要跟着平台走。
            let action = if cfg!(target_os = "macos") {
                "可在「设置 → 更新与数据」中前往下载"
            } else {
                "可在「设置 → 更新与数据」中一键升级"
            };
            self.push_log(format!("发现新版本 v{}，{action}", info.version));
            self.show_toast(format!("发现新版本 v{}，{action}", info.version));
        }
    }

    /// Restore network state, launch the downloaded installer and exit so it can replace files.
    pub(crate) fn install_update(&mut self, installer: &std::path::Path) {
        if self.state != ConnState::Disconnected {
            self.stop_connect();
        }
        save_config(&self.cfg);
        match crate::updater::launch_installer(installer, self.is_admin) {
            Ok(()) => {
                logger::log_line("INFO", "已启动新版本安装程序，退出当前版本以完成升级");
                self.single_instance.take();
                self.really_quit = true;
                std::thread::spawn(|| {
                    // Leave a moment for async teardown (routes / proxy) before exiting.
                    std::thread::sleep(Duration::from_millis(400));
                    crate::hard_exit(0);
                });
            }
            Err(e) => {
                self.push_log(format!("{e:#}"));
                self.show_toast(format!("{e:#}"));
            }
        }
    }
}

impl GameAccelApp {
    /// Restart this app elevated (UAC). The current session is only torn down once the
    /// elevated instance has actually been started, so cancelling UAC changes nothing.
    pub(crate) fn restart_as_admin(&mut self, auto_connect: bool) {
        save_config(&self.cfg);
        let args = if auto_connect {
            "--replace-instance --connect"
        } else {
            "--replace-instance"
        };
        match relaunch_as_admin(args) {
            Ok(()) => {
                logger::log_line("INFO", "已以管理员身份启动新实例，当前实例退出");
                self.single_instance.take();
                if self.state != ConnState::Disconnected {
                    self.stop_connect();
                }
                self.really_quit = true;
                std::thread::spawn(|| {
                    // Let async teardown (listener, routes, system proxy) finish first.
                    std::thread::sleep(Duration::from_millis(400));
                    crate::hard_exit(0);
                });
            }
            Err(e) => {
                self.push_log(format!("以管理员身份重启：{e}"));
                self.show_toast(e);
            }
        }
    }

    /// "TUN needs admin — restart elevated?" confirmation dialog.
    pub(crate) fn render_tun_admin_prompt(&mut self, ctx: &egui::Context, p: crate::ThemePalette) {
        use crate::widgets::{aligned_row, modal_dialog, primary_btn, soft_btn};
        use eframe::egui::{Align, Layout, RichText};

        let (auto_connect, wake) = {
            let Some(prompt) = self.tun_admin_prompt.as_mut() else {
                return;
            };
            (prompt.auto_connect, std::mem::take(&mut prompt.wake))
        };
        if wake {
            self.window_hidden_to_tray = false;
            self.close_tray_popover();
            crate::tray::wake_window(ctx);
        }

        let mut confirm = false;
        let mut cancel = false;
        let dismissed = modal_dialog(
            ctx,
            "tun_admin_prompt",
            "需要管理员权限",
            380.0,
            p,
            |ui| {
                ui.label(
                    RichText::new(if auto_connect {
                        "启用 TUN 全局虚拟网卡需要管理员权限，授权重启后将自动开启加速。"
                    } else {
                        "启用 TUN 全局虚拟网卡需要管理员权限，是否现在重启程序？"
                    })
                    .size(crate::theme::FONT_SM)
                    .color(p.text_secondary),
                );
                ui.add_space(14.0);
                aligned_row(ui, 30.0, |ui| {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if primary_btn(ui, "管理员重启", p).clicked() {
                            confirm = true;
                        }
                        if soft_btn(ui, "取消", p).clicked() {
                            cancel = true;
                        }
                    });
                });
            },
        );

        if confirm {
            self.tun_admin_prompt = None;
            self.cfg.proxy_mode = ProxyMode::Tun;
            self.restart_as_admin(auto_connect);
        } else if cancel || dismissed {
            self.tun_admin_prompt = None;
            if self.cfg.proxy_mode == ProxyMode::Tun {
                self.cfg.proxy_mode = ProxyMode::SystemProxy;
                save_config(&self.cfg);
                self.show_toast("已取消，已改回系统代理");
            } else {
                self.show_toast("已取消，继续使用当前模式");
            }
        }
    }
}

fn upstream_options(node: &NodeProfile) -> UpstreamOptions {
    UpstreamOptions {
        server: node.server.trim().to_string(),
        server_name: node.sni.trim().to_string(),
        token: node.token.trim().to_string(),
        protocol: node.protocol,
        game_dup: node.game_dup,
        insecure: node.insecure,
        brutal_mbps: node.brutal_mbps,
    }
}

fn is_tunnel_panel_url(url: &str) -> bool {
    let rest = url
        .trim()
        .strip_prefix("http://")
        .or_else(|| url.trim().strip_prefix("https://"))
        .unwrap_or("");
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    let host = if let Some(inner) = hostport.strip_prefix('[') {
        inner.split(']').next().unwrap_or("")
    } else {
        hostport.split(':').next().unwrap_or("")
    };
    host.eq_ignore_ascii_case("panel.gacl.local") || host == "198.18.0.1"
}

fn local_proxy_url(listen_addr: &str) -> String {
    let addr = listen_addr.trim();
    if let Some(port) = addr.strip_prefix("0.0.0.0:") {
        format!("http://127.0.0.1:{port}")
    } else if let Some(port) = addr.strip_prefix("[::]:") {
        format!("http://[::1]:{port}")
    } else {
        format!("http://{addr}")
    }
}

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

#[cfg(target_os = "macos")]
impl GameAccelApp {
    /// Probe the resident helper once per session; further calls wait for the result.
    pub(crate) fn request_resident_status(&mut self, ctx: &egui::Context) {
        if !matches!(self.resident_service, crate::ResidentServiceUi::Unknown) {
            return;
        }
        self.resident_service = crate::ResidentServiceUi::Pending;
        let tx = self.event_tx.clone();
        let ctx = ctx.clone();
        self.rt.spawn(async move {
            let status = client::macos_network::resident_service_status().await;
            let _ = tx.send(AsyncEvent::ResidentStatus(status));
            ctx.request_repaint();
        });
    }

    /// Install, upgrade, or remove the resident helper. Disallowed while a tunnel session is
    /// active so uninstalling never kills a live lease and triggers an auto-reconnect reinstall.
    pub(crate) fn toggle_resident_service(&mut self, ctx: &egui::Context) {
        if self.state != ConnState::Disconnected {
            self.show_toast("请先断开加速后再安装、升级或卸载常驻网络助手");
            return;
        }
        let crate::ResidentServiceUi::Ready(status) = self.resident_service else {
            return;
        };
        let (install, verb) = match status {
            client::macos_network::ResidentServiceStatus::NotInstalled => (true, "安装"),
            client::macos_network::ResidentServiceStatus::NeedsUpgrade => (true, "升级"),
            client::macos_network::ResidentServiceStatus::Running
            | client::macos_network::ResidentServiceStatus::InstalledNotRunning => (false, "卸载"),
        };
        self.resident_service = crate::ResidentServiceUi::Busy;
        let tx = self.event_tx.clone();
        let ctx = ctx.clone();
        self.rt.spawn(async move {
            let result = tokio::task::spawn_blocking(move || {
                if install {
                    client::macos_network::install_resident_service()
                } else {
                    client::macos_network::uninstall_resident_service()
                }
            })
            .await;
            let result = match result {
                Ok(Ok(())) => Ok(()),
                Ok(Err(e)) => Err(format!("{e:#}")),
                Err(e) => Err(format!("常驻网络助手任务异常中止: {e}")),
            };
            let _ = tx.send(AsyncEvent::ResidentDone { verb, result });
            ctx.request_repaint();
        });
    }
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

#[cfg(test)]
mod tests {
    use super::{
        ConnErrorAction, ConnState, decide_conn_error_action, is_tunnel_panel_url, local_proxy_url,
        should_surface_stale_conn_error,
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

    #[test]
    fn detects_tunnel_panel_subscription_urls() {
        assert!(is_tunnel_panel_url("http://panel.gacl.local/sub/abc123"));
        assert!(is_tunnel_panel_url("http://PANEL.GACL.LOCAL:9090/sub/abc"));
        assert!(is_tunnel_panel_url("http://198.18.0.1/sub/abc123"));
        assert!(!is_tunnel_panel_url("https://www.goldpeak.top/sub/abc"));
        assert!(!is_tunnel_panel_url(
            "https://panel.gacl.local.evil.com/sub"
        ));
    }

    #[test]
    fn normalizes_wildcard_listen_addr_for_local_proxy() {
        assert_eq!(local_proxy_url("127.0.0.1:2080"), "http://127.0.0.1:2080");
        assert_eq!(local_proxy_url("0.0.0.0:2080"), "http://127.0.0.1:2080");
        assert_eq!(local_proxy_url("[::]:2080"), "http://[::1]:2080");
    }
}
