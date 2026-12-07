use crate::logger;
use crate::storage::{self, ProxyMode, save_config};
use crate::sys_proxy;
use crate::{AsyncEvent, ConnState, GameAccelApp, ProbeState, relaunch_as_admin};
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

#[cfg(test)]
mod tests {
    use super::{is_tunnel_panel_url, local_proxy_url};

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
