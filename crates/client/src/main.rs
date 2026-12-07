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
    /// Server address (`IP:port`, `[IPv6]:port`, or `domain:port`)
    #[arg(short, long, default_value = "127.0.0.1:4433")]
    server: String,

    #[arg(long, default_value = "localhost")]
    server_name: String,

    #[arg(short, long, default_value = "127.0.0.1:1080")]
    listen: SocketAddr,

    #[arg(short, long, default_value = "dev-secret-token")]
    token: String,

    /// Transport protocol: gacl, hysteria2 (hy2), or anytls
    #[arg(long, default_value = "gacl", value_parser = parse_protocol)]
    protocol: NodeProtocol,

    #[arg(long, default_value_t = true)]
    game_dup: bool,

    /// Enable TUN mode. On macOS, start TUN from the GameAccel app to authorize it.
    #[arg(long, default_value_t = false)]
    tun: bool,

    #[arg(long, default_value_t = false)]
    insecure: bool,

    /// Optional Brutal congestion-control target rate in Mbps for TCP lane only (0 = BBR default)
    #[arg(long, default_value_t = 0)]
    brutal_mbps: u32,

    /// Routing mode: rule (split CN direct / rest proxied), global, or direct
    #[arg(long, default_value = "rule", value_parser = parse_route_mode)]
    route: RouteMode,

    /// Domestic (CN) egress: direct or node (node requires --secondary)
    #[arg(long, default_value = "direct", value_parser = parse_domestic)]
    domestic: DomesticEgress,

    /// Domestic node address; enables the secondary tunnel
    #[arg(long)]
    secondary: Option<String>,

    /// Domestic node SNI (defaults to --server-name)
    #[arg(long)]
    secondary_server_name: Option<String>,

    /// Domestic node auth token (defaults to --token)
    #[arg(long)]
    secondary_token: Option<String>,

    /// Domestic node protocol (defaults to --protocol)
    #[arg(long, value_parser = parse_protocol)]
    secondary_protocol: Option<NodeProtocol>,

    /// Directory with direct-list.txt / proxy-list.txt / geoip-cn.txt overriding built-in rules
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

    // Reconnect (like the GUI) whenever an established session drops (`NetworkChanged` or
    // `TunnelLost`, e.g. when the primary tunnel notices a NIC switch before the 2s route
    // watcher confirms 2 samples). `Ok(())` is reserved strictly for caller-requested stop.
    // While recovering, transient setup failures (DNS not back yet, handshake timeout) keep
    // retrying with backoff; permanent ones (auth rejected, port in use) still exit.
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
                }
            }
            None => return Err(err),
        }
    }
}

/// CLI reconnect decision after a session ends with an error.
#[derive(Debug, Default)]
struct CliReconnect {
    /// Set once an established session drops (`NetworkChanged` or `TunnelLost`); cleared once
    /// a session stays up `STABLE_AFTER`.
    recovering: bool,
    step: u32,
}

impl CliReconnect {
    const STABLE_AFTER: Duration = Duration::from_secs(60);
    const BASE: Duration = Duration::from_millis(500);
    const MAX: Duration = Duration::from_secs(30);

    /// Wait before the next attempt, or `None` to exit with the error.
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
        // Network not back yet: DNS failure / handshake timeout must NOT exit.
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
        // Permanent errors still exit even while recovering.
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
        // Tunnel drops first (e.g. socket reset on Wi-Fi switch with TUN off, before netwatch's
        // 2x2s confirmation): CLI must enter recovery and keep retrying through DNS/connect errors.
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
        // A recovered session that later stays up resets recovery: next plain error exits.
        assert!(
            p.on_session_end(&changed(), Duration::from_secs(5))
                .is_some()
        );
        assert_eq!(p.on_session_end(&other(), Duration::from_secs(120)), None);
    }
}
