use anyhow::{Context, Result};
use clap::parser::ValueSource;
use clap::{CommandFactory, FromArgMatches, Parser};
use server::{ServerOptions, run_server};
use std::net::SocketAddr;
use std::path::PathBuf;
use tracing::warn;

#[derive(Parser, Debug)]
#[command(
    name = "game-accel-server",
    about = "All-in-one QUIC/UDP + AnyTLS/TCP game accelerator & built-in Web Admin Panel"
)]
struct Args {
    /// QUIC UDP 监听地址
    #[arg(short, long, default_value = "0.0.0.0:8443")]
    listen: SocketAddr,

    /// 可选的 AnyTLS TCP/TLS 监听地址（例如 "0.0.0.0:443" 或 "0.0.0.0:8444"；"none" 表示关闭）
    #[arg(long, default_value = "none")]
    tcp_listen: String,

    /// 可选的七层 TCP 回退后端（例如本地 Nginx 的 "127.0.0.1:8080"），给非 AnyTLS 的 HTTPS 请求用
    #[arg(long)]
    tcp_fallback: Option<SocketAddr>,

    /// 内置 Web 管理面板的 TCP 监听地址（默认只听回环；"none" 表示关闭）
    #[arg(long, default_value = "127.0.0.1:9090")]
    panel_listen: String,

    /// 持久化面板和多链接状态的 JSON 文件
    #[arg(long, default_value = "/etc/game-accel/data.json")]
    data_file: PathBuf,

    /// 初始链接令牌，只在数据文件还不存在时使用（省略则随机）。
    /// 优先用 `GACL_TOKEN` 环境变量（例如通过 0600 的 systemd `EnvironmentFile`）：
    /// 命令行参数对每个本地用户都能通过 `ps` 看见。
    #[arg(short, long, env = "GACL_TOKEN", hide_env_values = true)]
    token: Option<String>,

    /// 初始 Web 面板管理员密码，只在数据文件还不存在时使用
    /// （省略则随机）。出于同样的原因，优先用 `GACL_PANEL_PASS` 环境变量。
    #[arg(long, env = "GACL_PANEL_PASS", hide_env_values = true)]
    panel_pass: Option<String>,

    /// 写进生成的 gacl:// 链接里的公网 IP 或域名
    #[arg(long, default_value = "127.0.0.1")]
    public_host: String,

    /// 写进生成的 gacl:// 链接里的 TLS SNI 域名
    #[arg(long, default_value = "localhost")]
    sni: String,

    /// PEM 证书链路径（fullchain.pem）
    #[arg(long)]
    cert: Option<PathBuf>,

    /// PEM 私钥路径（privkey.pem）
    #[arg(long)]
    key: Option<PathBuf>,

    /// 省略 --cert 和 --key 时，自签证书的 SAN 域名
    #[arg(long, default_value = "localhost")]
    dev_domain: String,

    /// 可选的静态网站根目录，经 HTTP/3 提供给未认证的探测和浏览器
    #[arg(long)]
    masquerade_dir: Option<PathBuf>,

    /// 专用 TCP QUIC 车道可选的 Brutal 拥塞控制目标速率，单位 Mbps（0 表示默认 BBR）。
    /// 任何能发数据报的 UDP 车道（游戏 UDP 加被代理的 HTTP/3）都永久钉在 BBR 上。
    #[arg(long, default_value_t = 0)]
    brutal_mbps: u32,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let _ = rustls::crypto::ring::default_provider().install_default();
    let matches = Args::command().get_matches();
    let args = Args::from_arg_matches(&matches)?;
    for (id, flag) in [("token", "--token"), ("panel_pass", "--panel-pass")] {
        if matches.value_source(id) == Some(ValueSource::CommandLine) {
            warn!(
                "{flag} was passed on the command line, which every local user can read via `ps`; \
                 use the GACL_TOKEN / GACL_PANEL_PASS env vars (0600 EnvironmentFile) instead"
            );
        }
    }

    let tcp_listen =
        if args.tcp_listen.eq_ignore_ascii_case("none") || args.tcp_listen.trim().is_empty() {
            None
        } else {
            Some(
                args.tcp_listen.parse::<SocketAddr>().with_context(|| {
                    format!("invalid --tcp-listen address: {}", args.tcp_listen)
                })?,
            )
        };

    run_server(ServerOptions {
        listen: args.listen,
        tcp_listen,
        tcp_fallback: args.tcp_fallback,
        panel_listen: args.panel_listen,
        data_file: args.data_file,
        token: args.token,
        panel_pass: args.panel_pass,
        public_host: args.public_host,
        sni: args.sni,
        cert: args.cert,
        key: args.key,
        dev_domain: args.dev_domain,
        masquerade_dir: args.masquerade_dir,
        brutal_mbps: args.brutal_mbps,
    })
    .await
}
