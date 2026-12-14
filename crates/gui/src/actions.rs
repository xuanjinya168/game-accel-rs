use crate::logger;
use crate::platform::{autostart, sys_proxy, updater};
use crate::storage::{self, ProxyMode, save_config};
use crate::{AsyncEvent, ConnState, GameAccelApp, ProbeState, relaunch_as_admin};
use chrono::Local;
use client::classify;
use client::rules::{DomesticEgress, RouteMode};
use client::socks5::ClientStats;
use client::{ClientOptions, UpstreamOptions, probe_node_rtt, run_client_with_shutdown};
use eframe::egui;
use protocol::share::{
    NodeProfile, ParsedSubscription, parse_subscription_text, parse_subscription_userinfo,
};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};

impl GameAccelApp {
    pub(crate) fn show_toast(&mut self, msg: impl Into<String>) {
        self.toast = Some((msg.into(), Instant::now()));
    }

    /// 把 `cfg.custom_rules` 存下来，并立刻热替换进任何正在跑的 `Router`。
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
        // 进入双节点模式时如果还没选国内出口，有别的节点就自动挑一个，
        // 这样点一次就能立刻按双节点分流。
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

        // 进入双节点模式时，如果当前会话还没拨过副节点，就需要拨它。
        // 离开双节点（双节点到规则、全局或直连）是热的、立刻生效。
        let desired_secondary = self.desired_secondary_node_id();
        if route_switch_needs_reconnect(
            self.state,
            mode,
            desired_secondary.as_deref(),
            self.session_secondary_node_id.as_deref(),
        ) {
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

    /// `Dual` 模式需要一条不同的副隧道时返回 `Some(id)`；不在 `Dual` 模式、
    /// 没选国内节点，或用户选了和主节点相同的节点时返回 `None`。
    fn desired_secondary_node_id(&self) -> Option<String> {
        desired_secondary_for(
            self.cfg.route_mode,
            self.cfg.active_node().map(|n| n.id.as_str()),
            self.cfg.domestic_node().map(|n| n.id.as_str()),
        )
    }

    pub(crate) fn switch_proxy_mode(&mut self, mode: ProxyMode) {
        let prev = self.cfg.proxy_mode;
        match decide_proxy_mode_switch(
            self.state,
            prev,
            mode,
            cfg!(target_os = "macos"),
            self.is_admin,
        ) {
            ProxyModeSwitchPlan::Noop => {}
            ProxyModeSwitchPlan::NeedAdminPrompt => {
                // TUN 需要管理员权限：先问，用户同意以提升权限重启之后才切换
                // （取消的话当前模式保持不动）。
                self.tun_admin_prompt = Some(crate::TunAdminPrompt {
                    auto_connect: self.state != ConnState::Disconnected,
                    wake: true,
                });
            }
            ProxyModeSwitchPlan::SaveOnly => {
                self.cfg.proxy_mode = mode;
                save_config(&self.cfg);
                #[cfg(target_os = "macos")]
                logger::log_line("DEBUG", "macOS 切换接管模式：当前未连接，仅保存配置");
            }
            #[cfg(not(target_os = "macos"))]
            ProxyModeSwitchPlan::HotToggleSystemProxy => {
                self.cfg.proxy_mode = mode;
                save_config(&self.cfg);
                self.hot_toggle_windows_system_proxy(mode);
            }
            #[cfg(target_os = "macos")]
            ProxyModeSwitchPlan::HotToggleSystemProxy => unreachable!(),
            ProxyModeSwitchPlan::ReconnectAfter(delay) => {
                self.cfg.proxy_mode = mode;
                save_config(&self.cfg);
                let mode_label = proxy_mode_switch_label(mode, cfg!(target_os = "macos"));
                #[cfg(target_os = "macos")]
                logger::log_line(
                    "INFO",
                    &format!(
                        "macOS 切换接管模式：{mode_label}（先断开旧会话，等待网络恢复后重连）"
                    ),
                );
                self.stop_connect();
                self.state = ConnState::Connecting;
                self.pending_mode_reconnect = Some(Instant::now() + delay);
                self.push_log(format!("正在切换为{mode_label}模式并重新建立连接..."));
                self.show_toast(format!("正在切换为{mode_label}模式..."));
            }
        }
    }

    #[cfg(not(target_os = "macos"))]
    fn hot_toggle_windows_system_proxy(&mut self, mode: ProxyMode) {
        // 系统代理和手动模式共用同一条 QUIC 加本地混合代理会话：
        // 热切换 Windows 系统代理，不拆隧道。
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
    }

    /// 重连等待中或进行中时，返回（第几次尝试，还有多少秒触发）。
    pub(crate) fn reconnect_status(&self) -> Option<(u32, u64)> {
        self.reconnect.in_progress().then(|| {
            (
                self.reconnect.attempt(),
                self.reconnect.countdown(Instant::now()),
            )
        })
    }

    pub(crate) fn connect(&mut self, reconnect: bool) -> bool {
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
                // 用户点了连接：提议以提升权限重启，并自动连接。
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
        self.session_primary_node_id = Some(node.id.clone());
        self.session_secondary_node_id = None;
        self.session_id = self.session_id.wrapping_add(1);
        let session_id = self.session_id;
        // 每个会话分配新的统计，这样正在收尾的上一个任务
        // 不能把新会话的 `connected` 或计数清掉。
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
        #[cfg(target_os = "macos")]
        logger::log_line(
            "INFO",
            &format!(
                "macOS 连接：接管模式 {macos_mode:?}，系统代理防覆写守护 {}",
                self.cfg.proxy_guard
            ),
        );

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
        self.session_primary_node_id = None;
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
                autostart::set_auto_launch(enabled, is_admin).map_err(|e| format!("{e:#}"));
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

    pub(crate) fn open_admin_web_panel(&mut self) {
        let raw_url = self
            .cfg
            .active_admin_server()
            .map(|s| s.base_url.as_str())
            .unwrap_or("http://198.18.0.1");
        let is_connected = self.state == ConnState::Connected;
        match resolve_admin_panel_url(
            raw_url,
            is_connected,
            self.cfg.proxy_mode,
            &self.cfg.listen_addr,
        ) {
            Ok(url) => {
                updater::open_url(&url);
                self.push_log(format!("已在浏览器打开服务端 Web 面板: {url}"));
                self.show_toast("已在浏览器打开服务端 Web 面板");
            }
            Err(msg) => {
                self.show_toast(msg);
            }
        }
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
        self.nodes_ui.sub_loading = true;
        let ev_tx = self.event_tx.clone();
        self.rt.spawn(async move {
            let res: Result<ParsedSubscription, String> = async {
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
                let userinfo_hdr = resp
                    .headers()
                    .get("subscription-userinfo")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                let body = resp.text().await.map_err(|e| e.to_string())?;
                if !status.is_success() {
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&body)
                        && let Some(msg) = v.get("error").and_then(|m| m.as_str())
                    {
                        return Err(msg.to_string());
                    }
                    return Err(format!("HTTP {}", status.as_u16()));
                }
                let mut parsed = parse_subscription_text(&body).map_err(|e| format!("{e:#}"))?;
                if let Some(hdr) = userinfo_hdr {
                    let (used, limit, exp) = parse_subscription_userinfo(&hdr);
                    if parsed.traffic_used_gb.is_none() {
                        parsed.traffic_used_gb = used;
                    }
                    if parsed.traffic_limit_gb.is_none() {
                        parsed.traffic_limit_gb = limit;
                    }
                    if parsed.expire_at.is_none() {
                        parsed.expire_at = exp;
                    }
                }
                Ok(parsed)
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
    ) -> MergeNodesReport {
        let report = merge_nodes_into_config(&mut self.cfg, incoming, source.as_deref());
        save_config(&self.cfg);
        let need_primary_reconnect = report.removed_active_id.as_deref().is_some_and(|id| {
            session_dials_deleted_node(self.state, self.session_primary_node_id.as_deref(), id)
        });
        let need_domestic_reconnect = report.removed_domestic_id.as_deref().is_some_and(|id| {
            session_dials_deleted_domestic(
                self.state,
                self.session_secondary_node_id.as_deref(),
                id,
            )
        });
        if need_primary_reconnect {
            self.stop_connect();
            if self.cfg.active_node().is_some() {
                self.push_log("订阅同步移除了已下线的主节点，正在切换至新节点重新连接...");
                self.start_connect();
            } else {
                self.push_log("订阅同步移除了当前主节点且已无可用节点，已断开加速");
            }
        } else if need_domestic_reconnect {
            self.push_log("订阅同步移除了已下线的国内出口节点，正在重新建立连接...");
            self.stop_connect();
            self.start_connect();
        }
        report
    }

    pub(crate) fn save_node(&mut self, saved: NodeProfile) {
        let saved_id = saved.id.clone();
        if let Some(existing) = self.cfg.nodes.iter_mut().find(|n| n.id == saved.id) {
            *existing = saved;
        } else {
            self.cfg.nodes.push(saved);
        }
        if self.cfg.active_node().is_none() {
            self.cfg.active_node_id = saved_id;
        }
        save_config(&self.cfg);
        self.nodes_ui.editor = None;
        self.show_toast("节点已保存");
    }

    pub(crate) fn delete_node(&mut self, id: &str) {
        let was_domestic = self.cfg.domestic_node_id.as_deref() == Some(id);
        let was_active = self.cfg.active_node_id == id;
        self.cfg.nodes.retain(|n| n.id != id);
        if was_domestic {
            self.cfg.domestic_node_id = None;
        }
        if was_active {
            self.cfg.active_node_id = self
                .cfg
                .nodes
                .first()
                .map(|n| n.id.clone())
                .unwrap_or_default();
        }
        save_config(&self.cfg);
        // 会话还在拿这个节点当国内出口：必须重连，否则界面显示「尚未选择国内出口」，
        // 国内流量却还在走已经删掉的节点。
        if session_dials_deleted_domestic(self.state, self.session_secondary_node_id.as_deref(), id)
        {
            self.push_log("国内出口节点已删除，正在重新建立连接...");
            self.stop_connect();
            self.start_connect();
            if self.state != ConnState::Disconnected {
                self.show_toast("节点已删除，正在重新建立加速");
            } else {
                self.show_toast("节点已删除");
            }
        } else {
            self.show_toast("节点已删除");
        }
    }

    pub(crate) fn delete_subscription(&mut self, url: &str) {
        self.cfg.subscriptions.retain(|s| s.url != url);
        self.nodes_ui.sub_delete_confirm = None;
        save_config(&self.cfg);
        self.show_toast("已删除订阅");
    }

    pub(crate) fn open_log_file(&self) {
        let log_path = logger::log_file_path();
        #[cfg(target_os = "windows")]
        {
            let _ = std::process::Command::new("notepad").arg(log_path).spawn();
        }
        #[cfg(target_os = "macos")]
        {
            let _ = std::process::Command::new("/usr/bin/open")
                .args(["-t"])
                .arg(log_path)
                .spawn();
        }
    }

    pub(crate) fn open_config_dir(&self) {
        let dir = storage::config_dir();
        let _ = std::fs::create_dir_all(&dir);
        #[cfg(target_os = "windows")]
        {
            let _ = std::process::Command::new("explorer").arg(dir).spawn();
        }
        #[cfg(target_os = "macos")]
        {
            let _ = std::process::Command::new("/usr/bin/open").arg(dir).spawn();
        }
    }

    /// 导出脱敏诊断包（summary + 脱敏配置 + 日志尾部）到配置目录下的 `diagnostics/` 并定位该文件。
    pub(crate) fn export_diagnostic_bundle(&mut self) {
        let snapshot = crate::platform::diagnostics::DiagnosticSnapshot {
            conn_state: self.state,
            transport: self.stats.transport_summary(),
            quality: (self.state == ConnState::Connected).then(|| self.stats.link_quality()),
            last_recovery: self.reconnect.last_recovery,
            is_admin: self.is_admin,
            last_error: self.last_error.clone(),
            recent_ui_logs: self.logs.clone(),
        };
        let out_dir = storage::config_dir().join("diagnostics");
        let log_path = logger::log_file_path();
        match crate::platform::diagnostics::export_diagnostic_zip(
            &self.cfg, &snapshot, &log_path, &out_dir,
        ) {
            Ok(zip_path) => {
                let name = zip_path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| zip_path.display().to_string());
                self.push_log(format!("已导出脱敏诊断包: {}", zip_path.display()));
                self.show_toast(format!("已导出脱敏诊断包：{name}"));
                #[cfg(target_os = "windows")]
                {
                    let _ = std::process::Command::new("explorer")
                        .arg(format!("/select,{}", zip_path.display()))
                        .spawn();
                }
                #[cfg(target_os = "macos")]
                {
                    let _ = std::process::Command::new("/usr/bin/open")
                        .arg("-R")
                        .arg(&zip_path)
                        .spawn();
                }
            }
            Err(err) => {
                let msg = format!("导出诊断包失败: {err}");
                self.push_log(msg.clone());
                self.show_toast(msg);
            }
        }
    }
}

impl GameAccelApp {
    /// 驱动周期性的更新检查，有新版本时只提示一次。
    pub(crate) fn tick_updater(&mut self, ctx: &egui::Context) {
        let rt = self.rt.clone();
        self.updater
            .tick_auto_check(self.cfg.auto_check_update, &rt, ctx);
        if let updater::UpdateStatus::Available(info) = self.updater.status()
            && self.update_notified.as_deref() != Some(info.version.as_str())
        {
            self.update_notified = Some(info.version.clone());
            let action = if info.can_download() {
                "可在「设置 → 更新与数据」中一键升级"
            } else {
                "可在「设置 → 更新与数据」中前往下载"
            };
            self.push_log(format!("发现新版本 v{}，{action}", info.version));
            self.show_toast(format!("发现新版本 v{}，{action}", info.version));
        }
    }

    /// 恢复网络状态，启动下载好的安装包或完成 macOS 应用包替换，然后退出以切换到新版本。
    pub(crate) fn install_update(
        &mut self,
        ctx: &egui::Context,
        info: &updater::ReleaseInfo,
        installer: &std::path::Path,
    ) {
        if self.updater.status().is_busy() {
            return;
        }
        if self.state != ConnState::Disconnected {
            self.stop_connect();
        }
        save_config(&self.cfg);
        self.updater
            .set_status(ctx, updater::UpdateStatus::Installing(info.clone()));

        #[cfg(target_os = "macos")]
        {
            self.push_log(format!(
                "正在安装 v{}，等待网络清理并校验安装镜像…",
                info.version
            ));
            let info = info.clone();
            let installer = installer.to_path_buf();
            let tx = self.event_tx.clone();
            let ctx = ctx.clone();
            self.rt.spawn(async move {
                client::wait_for_macos_network_cleanup().await;
                let dmg = installer.clone();
                let result = tokio::task::spawn_blocking(move || updater::install_macos_dmg(&dmg))
                    .await
                    .map_err(|e| format!("安装任务异常中断：{e}"))
                    .and_then(|r| r.map_err(|e| format!("{e:#}")));
                let _ = tx.send(AsyncEvent::MacosUpdateInstalled {
                    info,
                    installer,
                    result,
                });
                ctx.request_repaint();
            });
        }

        #[cfg(not(target_os = "macos"))]
        match updater::launch_installer(installer, self.is_admin) {
            Ok(()) => {
                logger::log_line("INFO", "已启动新版本安装程序，退出当前版本以完成升级");
                self.single_instance.take();
                self.really_quit = true;
                std::thread::spawn(|| {
                    // 退出前给异步拆卸（路由、代理）留一点时间。
                    std::thread::sleep(Duration::from_millis(400));
                    crate::hard_exit(0);
                });
            }
            Err(e) => {
                self.updater.set_status(
                    ctx,
                    updater::UpdateStatus::Ready {
                        info: info.clone(),
                        installer: installer.to_path_buf(),
                    },
                );
                self.push_log(format!("{e:#}"));
                self.show_toast(format!("{e:#}"));
            }
        }
    }
}

impl GameAccelApp {
    /// 以提升权限重启这个应用（UAC）。只有提升后的实例真的启动了，才拆当前会话，
    /// 所以取消 UAC 什么都不会变。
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
                    // 先让异步拆卸（监听、路由、系统代理）做完。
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

    /// 「TUN 需要管理员，是否以提升权限重启？」确认对话框。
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

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct MergeNodesReport {
    pub(crate) added: usize,
    pub(crate) removed: usize,
    pub(crate) removed_active_id: Option<String>,
    pub(crate) removed_domestic_id: Option<String>,
}

fn session_dials_deleted_node(
    state: ConnState,
    session_node_id: Option<&str>,
    deleted_node_id: &str,
) -> bool {
    state != ConnState::Disconnected && session_node_id == Some(deleted_node_id)
}

/// 将导入/订阅节点合并进 `AppConfig`；若带有 `source`（订阅 URL），会同步移除该订阅下
/// 已下线的旧节点，同时保留手动节点与其他订阅的节点。
/// `incoming` 为空时跳过清理，防止上游临时返回空列表误删本地节点。
fn merge_nodes_into_config(
    cfg: &mut storage::AppConfig,
    incoming: Vec<NodeProfile>,
    source: Option<&str>,
) -> MergeNodesReport {
    let mut report = MergeNodesReport::default();
    if incoming.is_empty() {
        return report;
    }
    let prev_active_id = cfg.active_node_id.clone();
    let incoming_ids: std::collections::HashSet<String> =
        incoming.iter().map(|n| n.id.clone()).collect();

    if let Some(src_url) = source {
        let before = cfg.nodes.len();
        cfg.nodes
            .retain(|n| n.source.as_deref() != Some(src_url) || incoming_ids.contains(&n.id));
        report.removed = before.saturating_sub(cfg.nodes.len());
    }

    for mut n in incoming {
        n.source = source.map(str::to_string);
        if let Some(existing) = cfg.nodes.iter_mut().find(|x| x.id == n.id) {
            *existing = n;
        } else {
            cfg.nodes.push(n);
            report.added += 1;
        }
    }

    if let Some(dom_id) = cfg.domestic_node_id.clone()
        && !cfg.nodes.iter().any(|n| n.id == dom_id)
    {
        cfg.domestic_node_id = None;
        report.removed_domestic_id = Some(dom_id);
    }

    if !cfg.nodes.iter().any(|n| n.id == cfg.active_node_id) {
        if !prev_active_id.is_empty() {
            report.removed_active_id = Some(prev_active_id);
        }
        cfg.active_node_id = source
            .and_then(|src| {
                cfg.nodes
                    .iter()
                    .find(|n| n.source.as_deref() == Some(src))
                    .map(|n| n.id.clone())
            })
            .or_else(|| cfg.nodes.first().map(|n| n.id.clone()))
            .unwrap_or_default();
    }

    report
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProxyModeSwitchPlan {
    Noop,
    NeedAdminPrompt,
    SaveOnly,
    HotToggleSystemProxy,
    ReconnectAfter(Duration),
}

fn decide_proxy_mode_switch(
    state: ConnState,
    prev: ProxyMode,
    next: ProxyMode,
    is_macos: bool,
    is_admin: bool,
) -> ProxyModeSwitchPlan {
    if prev == next {
        return ProxyModeSwitchPlan::Noop;
    }
    if !is_macos && next == ProxyMode::Tun && !is_admin {
        return ProxyModeSwitchPlan::NeedAdminPrompt;
    }
    if state == ConnState::Disconnected {
        return ProxyModeSwitchPlan::SaveOnly;
    }
    if is_macos {
        // 先干净地拆掉当前会话（让 macOS 网络助手恢复路由与系统代理），再按新模式重连。
        return ProxyModeSwitchPlan::ReconnectAfter(Duration::from_millis(250));
    }
    if prev != ProxyMode::Tun && next != ProxyMode::Tun {
        return ProxyModeSwitchPlan::HotToggleSystemProxy;
    }
    // 涉及 TUN 的切换必须先拆掉旧会话，让本地监听端口和 Wintun 适配器释放完再重连。
    ProxyModeSwitchPlan::ReconnectAfter(Duration::from_millis(450))
}

fn proxy_mode_switch_label(mode: ProxyMode, is_macos: bool) -> &'static str {
    match (mode, is_macos) {
        (ProxyMode::Tun, true) => "游戏 TUN",
        (ProxyMode::Tun, false) => "TUN 全局",
        (ProxyMode::SystemProxy, _) => "系统代理",
        (ProxyMode::Manual, true) => "仅端口",
        (ProxyMode::Manual, false) => "本地端口",
    }
}

fn desired_secondary_for(
    route_mode: RouteMode,
    active_id: Option<&str>,
    domestic_id: Option<&str>,
) -> Option<String> {
    if route_mode != RouteMode::Dual {
        return None;
    }
    let dom = domestic_id?;
    let active = active_id?;
    if dom == active {
        None
    } else {
        Some(dom.to_string())
    }
}

fn route_switch_needs_reconnect(
    state: ConnState,
    new_mode: RouteMode,
    desired_secondary: Option<&str>,
    session_secondary: Option<&str>,
) -> bool {
    state != ConnState::Disconnected
        && new_mode == RouteMode::Dual
        && desired_secondary != session_secondary
}

/// 正在跑的会话是否把被删的节点当作国内出口在拨。
fn session_dials_deleted_domestic(
    state: ConnState,
    session_secondary: Option<&str>,
    deleted_id: &str,
) -> bool {
    state != ConnState::Disconnected && session_secondary == Some(deleted_id)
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

fn resolve_admin_panel_url(
    raw_url: &str,
    is_connected: bool,
    proxy_mode: ProxyMode,
    listen_addr: &str,
) -> Result<String, &'static str> {
    let trimmed = raw_url.trim();
    let normalized = if trimmed.is_empty() {
        "http://198.18.0.1".to_string()
    } else if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else if trimmed.contains("://") {
        return Err("管理面板地址仅支持 http:// 或 https://");
    } else {
        format!("http://{trimmed}")
    };
    if is_tunnel_panel_url(&normalized) {
        if !is_connected {
            return Err("请先连接加速隧道，再打开隧道内 Web 管理面板");
        }
        if proxy_mode == ProxyMode::Manual {
            return Ok(local_panel_url(listen_addr, &normalized));
        }
        return Ok(rewrite_panel_alias_to_tun_ip(&normalized));
    }
    Ok(normalized)
}

/// 将 `panel.gacl.local` 改写为服务端已原生支持的纯 IP 隧道别名 `198.18.0.1`
/// （保留端口与路径），避免系统浏览器在 TUN 模式或 macOS 系统代理（`*.local` 绕过表）下触发 DNS/mDNS 失败。
fn rewrite_panel_alias_to_tun_ip(url: &str) -> String {
    let (scheme, rest) = if let Some(r) = url.strip_prefix("http://") {
        ("http://", r)
    } else if let Some(r) = url.strip_prefix("https://") {
        ("https://", r)
    } else {
        return url.to_string();
    };
    let split_idx = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, suffix) = rest.split_at(split_idx);
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, hp)) => (Some(u), hp),
        None => (None, authority),
    };
    let (host, port_part) = match hostport.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (hostport, None),
    };
    if !host.eq_ignore_ascii_case("panel.gacl.local") {
        return url.to_string();
    }
    let mut out = String::with_capacity(url.len());
    out.push_str(scheme);
    if let Some(u) = userinfo {
        out.push_str(u);
        out.push('@');
    }
    out.push_str("198.18.0.1");
    if let Some(p) = port_part {
        out.push(':');
        out.push_str(p);
    }
    out.push_str(suffix);
    out
}

/// 「仅端口」模式下系统浏览器不经过 TUN 也不走系统代理，改为访问本地回环混合端口，
/// 由客户端 `http_proxy` 将回环来源的相对路径请求透明转发至主隧道内管理面板。
fn local_panel_url(listen_addr: &str, tunnel_url: &str) -> String {
    let base = local_proxy_url(listen_addr);
    let rest = tunnel_url
        .strip_prefix("http://")
        .or_else(|| tunnel_url.strip_prefix("https://"))
        .unwrap_or("");
    let suffix = rest.find(['/', '?', '#']).map(|i| &rest[i..]).unwrap_or("");
    if suffix.is_empty() {
        format!("{base}/")
    } else if suffix.starts_with('/') {
        format!("{base}{suffix}")
    } else {
        format!("{base}/{suffix}")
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

#[cfg(target_os = "macos")]
impl GameAccelApp {
    /// 每个会话探测一次游戏加速；之后的调用等这次结果。
    pub(crate) fn request_resident_status(&mut self, ctx: &egui::Context) {
        if !matches!(self.resident_service, crate::ResidentServiceUi::Unknown) {
            return;
        }
        self.resident_service = crate::ResidentServiceUi::Pending;
        logger::log_line("DEBUG", "macOS 游戏加速：开始探测状态");
        let tx = self.event_tx.clone();
        let ctx = ctx.clone();
        self.rt.spawn(async move {
            let status = client::macos_network::resident_service_status().await;
            let _ = tx.send(AsyncEvent::ResidentStatus(status));
            ctx.request_repaint();
        });
    }

    /// 安装、升级或移除游戏加速。隧道会话还在时不允许做，
    /// 这样卸载不会杀掉还活着的租约，再触发自动重连时的重新安装。
    pub(crate) fn toggle_resident_service(&mut self, ctx: &egui::Context) {
        if self.state != ConnState::Disconnected {
            self.show_toast("请先断开加速后再安装、升级或卸载游戏加速");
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
        logger::log_line(
            "INFO",
            &format!("macOS 游戏加速：开始{verb}（当前状态 {status:?}）"),
        );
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
                Err(e) => Err(format!("游戏加速任务异常中止: {e}")),
            };
            let _ = tx.send(AsyncEvent::ResidentDone { verb, result });
            ctx.request_repaint();
        });
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ConnState, Duration, ProxyMode, ProxyModeSwitchPlan, RouteMode, decide_proxy_mode_switch,
        desired_secondary_for, is_tunnel_panel_url, local_proxy_url, resolve_admin_panel_url,
        route_switch_needs_reconnect, session_dials_deleted_domestic,
    };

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

    #[test]
    fn resolves_admin_panel_url_across_proxy_modes() {
        // 默认空值 / 老配置 panel.gacl.local 在 TUN 与系统代理下自动改写为免 DNS 的 198.18.0.1
        assert_eq!(
            resolve_admin_panel_url("", true, ProxyMode::Tun, "127.0.0.1:1080"),
            Ok("http://198.18.0.1".to_string())
        );
        assert_eq!(
            resolve_admin_panel_url(
                "http://panel.gacl.local",
                true,
                ProxyMode::SystemProxy,
                "127.0.0.1:1080"
            ),
            Ok("http://198.18.0.1".to_string())
        );
        assert_eq!(
            resolve_admin_panel_url(
                "http://PANEL.GACL.LOCAL:9090/logs?q=1",
                true,
                ProxyMode::Tun,
                "127.0.0.1:1080"
            ),
            Ok("http://198.18.0.1:9090/logs?q=1".to_string())
        );
        // 仅端口模式下自动走本地回环混合端口反代
        assert_eq!(
            resolve_admin_panel_url(
                "http://panel.gacl.local",
                true,
                ProxyMode::Manual,
                "0.0.0.0:2080"
            ),
            Ok("http://127.0.0.1:2080/".to_string())
        );
        assert_eq!(
            resolve_admin_panel_url(
                "http://198.18.0.1/foo?bar=1",
                true,
                ProxyMode::Manual,
                "127.0.0.1:1080"
            ),
            Ok("http://127.0.0.1:1080/foo?bar=1".to_string())
        );
        // 未连接隧道时拒绝打开隧道内面板
        assert!(resolve_admin_panel_url("", false, ProxyMode::Tun, "127.0.0.1:1080").is_err());
        assert!(
            resolve_admin_panel_url(
                "http://198.18.0.1:9090",
                false,
                ProxyMode::Manual,
                "127.0.0.1:1080"
            )
            .is_err()
        );
        // 自定义外部面板地址不受模式和连接状态限制
        assert_eq!(
            resolve_admin_panel_url(
                "panel.example.com:8443",
                false,
                ProxyMode::Manual,
                "127.0.0.1:1080"
            ),
            Ok("http://panel.example.com:8443".to_string())
        );
        assert_eq!(
            resolve_admin_panel_url(
                "  https://panel.example.com/admin  ",
                false,
                ProxyMode::Tun,
                "127.0.0.1:1080"
            ),
            Ok("https://panel.example.com/admin".to_string())
        );
        assert!(
            resolve_admin_panel_url(
                "ftp://panel.example.com",
                true,
                ProxyMode::Tun,
                "127.0.0.1:1080"
            )
            .is_err()
        );
    }

    #[test]
    fn deleting_the_dialed_domestic_node_requires_reconnect() {
        assert!(session_dials_deleted_domestic(
            ConnState::Connected,
            Some("cn-01"),
            "cn-01"
        ));
        assert!(session_dials_deleted_domestic(
            ConnState::Connecting,
            Some("cn-01"),
            "cn-01"
        ));
        assert!(!session_dials_deleted_domestic(
            ConnState::Disconnected,
            Some("cn-01"),
            "cn-01"
        ));
        assert!(!session_dials_deleted_domestic(
            ConnState::Connected,
            Some("cn-02"),
            "cn-01"
        ));
        assert!(!session_dials_deleted_domestic(
            ConnState::Connected,
            None,
            "cn-01"
        ));
    }

    #[test]
    fn desired_secondary_skips_non_dual_or_same_as_active() {
        assert_eq!(
            desired_secondary_for(RouteMode::Rule, Some("hk-1"), Some("cn-1")),
            None
        );
        assert_eq!(
            desired_secondary_for(RouteMode::Dual, Some("hk-1"), Some("hk-1")),
            None
        );
        assert_eq!(
            desired_secondary_for(RouteMode::Dual, Some("hk-1"), None),
            None
        );
        assert_eq!(
            desired_secondary_for(RouteMode::Dual, Some("hk-1"), Some("cn-1")),
            Some("cn-1".to_string())
        );
    }

    #[test]
    fn route_switch_only_reconnects_when_entering_dual_with_new_secondary() {
        assert!(route_switch_needs_reconnect(
            ConnState::Connected,
            RouteMode::Dual,
            Some("cn-1"),
            None
        ));
        assert!(route_switch_needs_reconnect(
            ConnState::Connecting,
            RouteMode::Dual,
            Some("cn-2"),
            Some("cn-1")
        ));
        // 已经拨着同一个国内节点，或者离开 Dual，或者未连接，都无需重连
        assert!(!route_switch_needs_reconnect(
            ConnState::Connected,
            RouteMode::Dual,
            Some("cn-1"),
            Some("cn-1")
        ));
        assert!(!route_switch_needs_reconnect(
            ConnState::Connected,
            RouteMode::Rule,
            None,
            Some("cn-1")
        ));
        assert!(!route_switch_needs_reconnect(
            ConnState::Disconnected,
            RouteMode::Dual,
            Some("cn-1"),
            None
        ));
    }

    #[test]
    fn decide_proxy_mode_switch_handles_windows_and_macos_policies() {
        // 同模式空操作
        assert_eq!(
            decide_proxy_mode_switch(
                ConnState::Connected,
                ProxyMode::SystemProxy,
                ProxyMode::SystemProxy,
                false,
                false
            ),
            ProxyModeSwitchPlan::Noop
        );
        // Windows 非管理员切 TUN 必须先弹提权确认（无论是否连接）
        assert_eq!(
            decide_proxy_mode_switch(
                ConnState::Disconnected,
                ProxyMode::SystemProxy,
                ProxyMode::Tun,
                false,
                false
            ),
            ProxyModeSwitchPlan::NeedAdminPrompt
        );
        // Windows 系统代理 <-> 仅端口热切换不拆隧道
        assert_eq!(
            decide_proxy_mode_switch(
                ConnState::Connected,
                ProxyMode::SystemProxy,
                ProxyMode::Manual,
                false,
                false
            ),
            ProxyModeSwitchPlan::HotToggleSystemProxy
        );
        // Windows 管理员涉及 TUN 的切换走 450ms 延迟重连
        assert_eq!(
            decide_proxy_mode_switch(
                ConnState::Connected,
                ProxyMode::SystemProxy,
                ProxyMode::Tun,
                false,
                true
            ),
            ProxyModeSwitchPlan::ReconnectAfter(Duration::from_millis(450))
        );
        // macOS 连接态任意接管模式切换均先恢复网络，250ms 后重连
        assert_eq!(
            decide_proxy_mode_switch(
                ConnState::Connected,
                ProxyMode::SystemProxy,
                ProxyMode::Manual,
                true,
                false
            ),
            ProxyModeSwitchPlan::ReconnectAfter(Duration::from_millis(250))
        );
        // macOS 未连接切 TUN 仅保存配置，不弹 Windows UAC 框
        assert_eq!(
            decide_proxy_mode_switch(
                ConnState::Disconnected,
                ProxyMode::Manual,
                ProxyMode::Tun,
                true,
                false
            ),
            ProxyModeSwitchPlan::SaveOnly
        );
    }

    #[test]
    fn subscription_sync_prunes_removed_nodes_and_preserves_other_sources() {
        use super::{NodeProfile, merge_nodes_into_config, storage};
        let mk = |id: &str, src: Option<&str>| NodeProfile {
            id: id.to_string(),
            name: id.to_string(),
            server: "1.2.3.4:443".to_string(),
            sni: "example.com".to_string(),
            token: "tok".to_string(),
            protocol: protocol::share::NodeProtocol::Gacl,
            game_dup: true,
            insecure: false,
            brutal_mbps: 0,
            source: src.map(str::to_string),
        };
        let sub_a = "https://a.example.com/sub/1";
        let sub_b = "https://b.example.com/sub/2";
        let mut cfg = storage::AppConfig {
            nodes: vec![
                mk("manual-1", None),
                mk("a-old", Some(sub_a)),
                mk("a-keep", Some(sub_a)),
                mk("b-1", Some(sub_b)),
            ],
            active_node_id: "a-old".to_string(),
            domestic_node_id: Some("a-old".to_string()),
            ..storage::AppConfig::default()
        };

        let report = merge_nodes_into_config(
            &mut cfg,
            vec![mk("a-keep", None), mk("a-new", None)],
            Some(sub_a),
        );
        assert_eq!(report.added, 1);
        assert_eq!(report.removed, 1);
        assert_eq!(report.removed_active_id.as_deref(), Some("a-old"));
        assert_eq!(report.removed_domestic_id.as_deref(), Some("a-old"));
        assert!(cfg.nodes.iter().any(|n| n.id == "manual-1"));
        assert!(cfg.nodes.iter().any(|n| n.id == "b-1"));
        assert!(cfg.nodes.iter().any(|n| n.id == "a-keep"));
        assert!(cfg.nodes.iter().any(|n| n.id == "a-new"));
        assert!(!cfg.nodes.iter().any(|n| n.id == "a-old"));
        // 活动节点被移除后优先回退到同订阅剩余首节点
        assert_eq!(cfg.active_node_id, "a-keep");
        assert_eq!(cfg.domestic_node_id, None);

        // 上游返回空列表时不得清空现有节点
        let empty_report = merge_nodes_into_config(&mut cfg, Vec::new(), Some(sub_a));
        assert_eq!(empty_report.added, 0);
        assert_eq!(empty_report.removed, 0);
        assert_eq!(cfg.nodes.len(), 4);
    }
}
