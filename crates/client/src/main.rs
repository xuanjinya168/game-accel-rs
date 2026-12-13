use anyhow::Result;
use clap::Parser;
use client::rules::{CustomRulesCell, DomesticEgress, RouteMode, RouteModeCell};
use client::socks5::ClientStats;
use client::{ClientOptions, UpstreamOptions, classify, run_client_with_shutdown};
use protocol::share::NodeProtocol;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tracing::warn;

#[derive(Parser, Debug)]
#[command(
    name = "game-accel-client",
    about = "Minimal QUIC/UDP game accelerator & proxy client"
)]
struct Args {
    /// 服务端地址（`IP:port`、`[IPv6]:port` 或 `domain:port`）
    #[arg(short, long, default_value = "127.0.0.1:4433")]
    server: String,

    #[arg(long, default_value = "localhost")]
    server_name: String,

    #[arg(short, long, default_value = "127.0.0.1:1080")]
    listen: SocketAddr,

    #[arg(short, long, default_value = "dev-secret-token")]
    token: String,

    /// 传输协议：gacl、hysteria2（hy2）或 anytls
    #[arg(long, default_value = "gacl", value_parser = parse_protocol)]
    protocol: NodeProtocol,

    #[arg(long, default_value_t = true)]
    game_dup: bool,

    /// 开启 TUN 模式。macOS 上请从 GameAccel 应用启动 TUN，以便完成授权。
    #[arg(long, default_value_t = false)]
    tun: bool,

    #[arg(long, default_value_t = false)]
    insecure: bool,

    /// 只给 TCP 车道用的可选 Brutal 拥塞控制目标速率，单位 Mbps（0 表示默认 BBR）
    #[arg(long, default_value_t = 0)]
    brutal_mbps: u32,

    /// 路由模式：rule（中国直连、其余走代理的分流）、global 或 direct
    #[arg(long, default_value = "rule", value_parser = parse_route_mode)]
    route: RouteMode,

    /// 国内（CN）出口：direct 或 node（node 需要 --secondary）
    #[arg(long, default_value = "direct", value_parser = parse_domestic)]
    domestic: DomesticEgress,

    /// 国内节点地址；设置后会启用副隧道
    #[arg(long)]
    secondary: Option<String>,

    /// 国内节点 SNI（默认用 --server-name）
    #[arg(long)]
    secondary_server_name: Option<String>,

    /// 国内节点认证令牌（默认用 --token）
    #[arg(long)]
    secondary_token: Option<String>,

    /// 国内节点协议（默认用 --protocol）
    #[arg(long, value_parser = parse_protocol)]
    secondary_protocol: Option<NodeProtocol>,

    /// 放 direct-list.txt、proxy-list.txt、geoip-cn.txt 的目录，用来覆盖内置规则
    #[arg(long)]
    rules_dir: Option<std::path::PathBuf>,
}

fn parse_protocol(s: &str) -> Result<NodeProtocol, String> {
    match s.to_ascii_lowercase().as_str() {
        "gacl" => Ok(NodeProtocol::Gacl),
        "hy2" | "hysteria2" => Ok(NodeProtocol::Hysteria2),
        "anytls" => Ok(NodeProtocol::AnyTls),
        other => Err(format!(
            "unknown protocol '{other}' (gacl|hy2|hysteria2|anytls)"
        )),
    }
}

fn parse_route_mode(s: &str) -> Result<RouteMode, String> {
    match s.to_ascii_lowercase().as_str() {
        "rule" => Ok(RouteMode::Rule),
        "dual" => Ok(RouteMode::Dual),
        "global" => Ok(RouteMode::Global),
        "direct" => Ok(RouteMode::Direct),
        other => Err(format!(
            "unknown route mode '{other}' (rule|dual|global|direct)"
        )),
    }
}

fn parse_domestic(s: &str) -> Result<DomesticEgress, String> {
    match s.to_ascii_lowercase().as_str() {
        "direct" => Ok(DomesticEgress::Direct),
        "node" | "secondary" => Ok(DomesticEgress::Secondary),
        other => Err(format!("unknown domestic egress '{other}' (direct|node)")),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let args = Args::parse();
    let (tx, mut rx) = watch::channel(false);
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            let _ = tx.send(true);
        }
    });
    let stats = Arc::new(ClientStats::default());

    let secondary = args.secondary.map(|server| UpstreamOptions {
        server,
        server_name: args
            .secondary_server_name
            .clone()
            .unwrap_or_else(|| args.server_name.clone()),
        token: args
            .secondary_token
            .clone()
            .unwrap_or_else(|| args.token.clone()),
        protocol: args.secondary_protocol.unwrap_or(args.protocol),
        game_dup: args.game_dup,
        insecure: args.insecure,
        brutal_mbps: 0,
    });
    let domestic = if secondary.is_some()
        && (args.route == RouteMode::Dual || args.domestic == DomesticEgress::Secondary)
    {
        DomesticEgress::Secondary
    } else {
        DomesticEgress::Direct
    };

    let opts = ClientOptions {
        primary: UpstreamOptions {
            server: args.server,
            server_name: args.server_name,
            token: args.token,
            protocol: args.protocol,
            game_dup: args.game_dup,
            insecure: args.insecure,
            brutal_mbps: args.brutal_mbps,
        },
        secondary,
        domestic,
        listen: args.listen,
        enable_tun: args.tun,
        route_mode: RouteModeCell::new(args.route),
        custom_rules: CustomRulesCell::empty(),
        rules_dir: args.rules_dir,
    };

    // 已建立的会话掉了就重连（和 GUI 一样）：`NetworkChanged` 或 `TunnelLost`，
    // 例如主隧道在 1 秒路由监视确认 2 次采样之前就发现了网卡切换。
    // `Ok(())` 严格只留给调用方要求的停止。
    // 恢复期间，暂时的建立失败（DNS 还没回来、握手超时）按退避继续重试；
    // 永久性的（认证被拒绝、端口被占用）仍然退出。
    let mut policy = CliReconnect::default();
    loop {
        let started = std::time::Instant::now();
        let err =
            match run_client_with_shutdown(opts.clone(), stats.clone(), None, rx.clone()).await {
                Ok(()) => return Ok(()),
                Err(e) => e,
            };
        if *rx.borrow() {
            return Ok(());
        }
        let class = classify(&err);
        match policy.on_session_end(&class, started.elapsed()) {
            Some(pause) => {
                warn!("{}；{} ms 后重新连接", class.message(), pause.as_millis());
                tokio::select! {
                    _ = rx.changed() => {
                        if *rx.borrow() {
                            return Ok(());
                        }
                    }
                    _ = tokio::time::sleep(pause) => {}
                    _ = client::netwatch::wait_for_usable_route_change(), if pause > client::netwatch::POLL_INTERVAL * 2 => {
                        policy.step = 0;
                        warn!("本地网络已恢复，提前结束退避并重试");
                    }
                }
            }
            None => return Err(err),
        }
    }
}

/// 会话因错误结束之后，CLI 的重连决定。
#[derive(Debug, Default)]
struct CliReconnect {
    /// 已建立的会话掉了（`NetworkChanged` 或 `TunnelLost`）之后置上；
    /// 会话稳定保持 `STABLE_AFTER` 之后清掉。
    recovering: bool,
    step: u32,
}

impl CliReconnect {
    const STABLE_AFTER: Duration = Duration::from_secs(60);
    const BASE: Duration = Duration::from_millis(500);
    const MAX: Duration = Duration::from_secs(30);

    /// 下一次尝试之前要等的时间；`None` 表示带着这个错误退出。
    fn on_session_end(
        &mut self,
        err: &client::ConnectError,
        ran_for: Duration,
    ) -> Option<Duration> {
        if ran_for >= Self::STABLE_AFTER {
            self.recovering = false;
            self.step = 0;
        }
        if err.is_network_change() || err.is_tunnel_lost() {
            self.recovering = true;
        } else if !(self.recovering && err.is_retryable()) {
            return None;
        }
        let pause = Self::BASE
            .saturating_mul(1u32 << self.step.min(6))
            .min(Self::MAX);
        self.step = self.step.saturating_add(1);
        Some(pause)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use client::ConnectError;

    fn other() -> ConnectError {
        ConnectError::Other("解析节点域名失败".into())
    }
    fn changed() -> ConnectError {
        ConnectError::NetworkChanged {
            detail: "检测到网络切换".into(),
        }
    }

    #[test]
    fn transient_errors_after_network_change_keep_retrying_with_backoff() {
        let mut p = CliReconnect::default();
        let long = Duration::from_secs(600);
        let quick = Duration::from_millis(50);
        assert_eq!(
            p.on_session_end(&changed(), long),
            Some(Duration::from_millis(500))
        );
        // 网络还没回来：DNS 失败或握手超时不得退出。
        assert_eq!(
            p.on_session_end(&other(), quick),
            Some(Duration::from_secs(1))
        );
        assert_eq!(
            p.on_session_end(&other(), quick),
            Some(Duration::from_secs(2))
        );
        for _ in 0..10 {
            assert!(p.on_session_end(&other(), quick).unwrap() <= Duration::from_secs(30));
        }
        // 永久性错误即使在恢复中也要退出。
        let auth = ConnectError::AuthRejected { detail: "x".into() };
        assert_eq!(p.on_session_end(&auth, quick), None);
    }

    fn tunnel_lost() -> ConnectError {
        ConnectError::TunnelLost {
            detail: "主隧道 AnyTLS 连接已断开".into(),
        }
    }

    #[test]
    fn primary_tunnel_drop_before_netwatch_enters_recovery_and_keeps_retrying() {
        let mut p = CliReconnect::default();
        // 隧道先掉（例如 TUN 关掉时 Wi-Fi 切换导致套接字重置，早于 netwatch 的
        // 2 乘 1 秒确认）：CLI 必须进入恢复，并在 DNS 和连接错误中继续重试。
        assert_eq!(
            p.on_session_end(&tunnel_lost(), Duration::from_secs(15)),
            Some(Duration::from_millis(500))
        );
        assert_eq!(
            p.on_session_end(&other(), Duration::from_millis(100)),
            Some(Duration::from_secs(1))
        );
        assert_eq!(
            p.on_session_end(&other(), Duration::from_millis(100)),
            Some(Duration::from_secs(2))
        );
    }

    #[test]
    fn ordinary_errors_outside_recovery_exit_like_before() {
        let mut p = CliReconnect::default();
        assert_eq!(p.on_session_end(&other(), Duration::from_secs(5)), None);
        // 恢复后的会话后来保持稳定，就重置恢复状态：下一次普通错误会退出。
        assert!(
            p.on_session_end(&changed(), Duration::from_secs(5))
                .is_some()
        );
        assert_eq!(p.on_session_end(&other(), Duration::from_secs(120)), None);
    }
}
