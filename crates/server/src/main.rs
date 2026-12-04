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
    /// QUIC UDP listen address
    #[arg(short, long, default_value = "0.0.0.0:8443")]
    listen: SocketAddr,

    /// Optional AnyTLS TCP/TLS listen address (e.g. "0.0.0.0:443" or "0.0.0.0:8444"; "none" to disable)
    #[arg(long, default_value = "none")]
    tcp_listen: String,

    /// Optional L7 TCP fallback backend (e.g. "127.0.0.1:8080" for local Nginx) for non-AnyTLS HTTPS requests
    #[arg(long)]
    tcp_fallback: Option<SocketAddr>,

    /// Built-in Web Admin Panel TCP listen address (default loopback-only; use "none" to disable)
    #[arg(long, default_value = "127.0.0.1:9090")]
    panel_listen: String,

    /// Persistent panel & multi-link state JSON file
    #[arg(long, default_value = "/etc/game-accel/data.json")]
    data_file: PathBuf,

    /// Initial link token, only used when data-file does not exist yet (random if omitted).
    /// Prefer the `GACL_TOKEN` env var (e.g. via a 0600 systemd `EnvironmentFile`):
    /// command-line arguments are visible to every local user through `ps`.
    #[arg(short, long, env = "GACL_TOKEN", hide_env_values = true)]
    token: Option<String>,

    /// Initial Web Panel admin password, only used when data-file does not exist yet
    /// (random if omitted). Prefer the `GACL_PANEL_PASS` env var for the same reason.
    #[arg(long, env = "GACL_PANEL_PASS", hide_env_values = true)]
    panel_pass: Option<String>,

    /// Public IP or domain embedded into generated gacl:// links
    #[arg(long, default_value = "127.0.0.1")]
    public_host: String,

    /// TLS SNI domain embedded into generated gacl:// links
    #[arg(long, default_value = "localhost")]
    sni: String,

    /// Path to PEM certificate chain (fullchain.pem)
    #[arg(long)]
    cert: Option<PathBuf>,

    /// Path to PEM private key (privkey.pem)
    #[arg(long)]
    key: Option<PathBuf>,

    /// Self-signed cert SAN domain when --cert/--key are omitted
    #[arg(long, default_value = "localhost")]
    dev_domain: String,

    /// Optional static web root directory served over HTTP/3 to unauthenticated probes/browsers
    #[arg(long)]
    masquerade_dir: Option<PathBuf>,

    /// Optional Brutal congestion-control target rate in Mbps for dedicated TCP QUIC lanes (0 = BBR default).
    /// Any datagram-capable UDP lane (game UDP + proxied HTTP/3) is permanently pinned to BBR.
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
