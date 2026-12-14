use crate::relay::{ClientStats, TUN_FLOW_MIN};
use crate::rules::{DOMESTIC_DNS, DnsRoute, Route, Router};
use crate::tun_pkt::{TunIngressPacket, TunIngressParser, build_udp_ip_packets_into};
use crate::tunnel::{TunnelSession, Tunnels};
#[cfg(not(target_os = "macos"))]
use anyhow::bail;
use anyhow::{Context, Result};
use bytes::Bytes;
use dashmap::DashMap;
use futures_util::{SinkExt, StreamExt};
use netstack_smoltcp::StackBuilder;
use protocol::dedup::DedupWindow;
use protocol::frame::{TargetAddr, UdpFrame};
use protocol::unix_now_secs as now_secs;
#[cfg(any(target_os = "windows", test))]
use std::net::Ipv6Addr;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
#[cfg(any(target_os = "windows", test))]
use std::path::Path;
#[cfg(target_os = "windows")]
use std::path::PathBuf;
#[cfg(target_os = "windows")]
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

const TUN_UDP_IDLE_TIMEOUT_SECS: u64 = 180;
const TUN_DNS_IDLE_TIMEOUT_SECS: u64 = 15;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[cfg(not(target_os = "macos"))]
const TUN_NAME: &str = "GameAccel";
#[cfg(not(target_os = "macos"))]
const TUN_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 88, 2);
#[cfg(target_os = "windows")]
const TUN_GW: Ipv4Addr = Ipv4Addr::new(10, 0, 88, 1);
// TUN 子网的广播地址，当作非单播丢掉。macOS 上来自
// `macos_network::TUN_BROADCAST`（`198.18.1.1/30` 对应 `.3`）。
#[cfg(not(target_os = "macos"))]
const TUN_BROADCAST: Ipv4Addr = Ipv4Addr::new(10, 0, 88, 255);
#[cfg(not(target_os = "macos"))]
const TUN_PREFIX: u8 = 24;
#[cfg(target_os = "windows")]
const TUN_IPV6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0x0088, 0, 0, 0, 0, 2);
#[cfg(target_os = "windows")]
const TUN_IPV6_PREFIX: u8 = 64;

/// Windows TUN 路由崩溃恢复日志：异常强退（如 `taskkill /F`、断电）后，
/// 下次启动时按记录幂等清理残留的主机防回环路由与半默认路由。
/// 通过 `(pid, nonce)` 标识会话归属，防止异步收尾的旧 `RouteGuard` 误删新会话的路由与日志。
#[cfg(any(target_os = "windows", test))]
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct WinTunJournal {
    #[serde(default)]
    pid: u32,
    #[serde(default)]
    nonce: u64,
    #[serde(default)]
    server_v4: Vec<Ipv4Addr>,
    #[serde(default)]
    server_v6: Vec<Ipv6Addr>,
    #[serde(default)]
    ipv6_routes_installed: bool,
    #[serde(default)]
    tun_if_index: u32,
    #[serde(default)]
    phys_v6_if_index: Option<u32>,
    #[serde(default)]
    phys_v4: Option<(Ipv4Addr, u32)>,
    #[serde(default)]
    gateway_v6: Option<Ipv6Addr>,
    // 低两位为 IPv4 的两条 /1，高两位为 IPv6。None 兼容旧版日志。
    #[serde(default)]
    halves: Option<u8>,
}

#[cfg(target_os = "windows")]
fn next_journal_nonce() -> u64 {
    static NEXT_NONCE: AtomicU64 = AtomicU64::new(1);
    NEXT_NONCE.fetch_add(1, Ordering::Relaxed)
}

#[cfg(any(target_os = "windows", test))]
fn journal_matches_owner(disk: &WinTunJournal, owner: &WinTunJournal) -> bool {
    disk.pid == owner.pid && disk.nonce == owner.nonce
}

#[cfg(any(target_os = "windows", test))]
fn write_win_tun_journal(path: &Path, journal: &WinTunJournal) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(journal)?)?;
    std::fs::rename(tmp, path)?;
    Ok(())
}

#[cfg(any(target_os = "windows", test))]
fn load_win_tun_journal(path: &Path) -> Option<WinTunJournal> {
    let text = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

#[cfg(target_os = "windows")]
fn win_tun_journal_path() -> Option<PathBuf> {
    let base = std::env::var_os("APPDATA")?;
    Some(
        PathBuf::from(base)
            .join("game-accel")
            .join("win-tun-journal.json"),
    )
}

/// 解析 `netsh interface ipv6 show route` 输出，返回最低跃点数的物理默认 IPv6 网关
/// `(gateway_str, phys_if_index)`（自动跳过回环与指定 `tun_if_index`）。
/// 若调用方已通过 `GetBestInterfaceEx` 确定了 `preferred_if_index`，则严格按该网卡匹配，
/// 确保防回环路由与出站 `IPV6_UNICAST_IF` 绑定落在同一张物理网卡，不被 Hyper-V/WSL/其他 VPN 干扰。
#[cfg(any(target_os = "windows", test))]
fn parse_windows_ipv6_default_gateway(
    output: &str,
    tun_if_index: u32,
    preferred_if_index: Option<u32>,
) -> Option<(String, u32)> {
    let mut best: Option<(u32, String, u32)> = None;
    for line in output.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 || cols[3] != "::/0" {
            continue;
        }
        let Ok(metric) = cols[2].parse::<u32>() else {
            continue;
        };
        let Ok(if_idx) = cols[4].parse::<u32>() else {
            continue;
        };
        if if_idx == 0 || if_idx == 1 || if_idx == tun_if_index {
            continue;
        }
        if let Some(pref) = preferred_if_index
            && if_idx != pref
        {
            continue;
        }
        let gw = cols[5];
        if gw.parse::<Ipv6Addr>().is_err() {
            continue;
        }
        if best.as_ref().is_none_or(|(m, _, _)| metric < *m) {
            best = Some((metric, gw.to_string(), if_idx));
        }
    }
    best.map(|(_, gw, idx)| (gw, idx))
}

#[cfg(target_os = "windows")]
fn detect_physical_gateway_v6(
    tun_if_index: u32,
    preferred_if_index: Option<u32>,
) -> Option<(String, u32)> {
    let out = run_hidden("netsh", &["interface", "ipv6", "show", "route"]).ok()?;
    parse_windows_ipv6_default_gateway(&out, tun_if_index, preferred_if_index)
}

#[cfg(any(windows, test))]
fn rollback_routes<T>(entries: &mut Vec<T>, mut remove: impl FnMut(&T) -> Result<()>) {
    entries.retain(|entry| match remove(entry) {
        Ok(()) => false,
        Err(error) => {
            warn!("清理路由失败，保留记录以便重试: {error:#}");
            true
        }
    });
}

#[cfg(any(windows, test))]
const HALF_ROUTES: [&str; 4] = ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"];

#[cfg(windows)]
fn change_route(add: bool, prefix: &str, index: u32, gateway: Option<IpAddr>) -> Result<()> {
    let family = if prefix.contains(':') { "ipv6" } else { "ipv4" };
    let iface = format!("interface={index}");
    let hop = gateway.map(|g| format!("nexthop={g}"));
    let mut args = vec![
        "interface",
        family,
        if add { "add" } else { "delete" },
        "route",
        prefix,
        &iface,
    ];
    if let Some(hop) = &hop {
        args.push(hop);
    }
    if add {
        args.push(if prefix.ends_with("/1") {
            "metric=5"
        } else {
            "metric=1"
        });
    }
    args.push("store=active");
    if let Err(error) = run_hidden("netsh", &args) {
        if add {
            return Err(error);
        }
        // 网卡退出或重启后，已消失的路由也算回滚成功。无法确认时保留记录。
        let table = run_hidden(
            "netsh",
            &["interface", family, "show", "route", "store=active"],
        )?;
        let mut parsed = false;
        for row in table.lines() {
            let cols: Vec<_> = row.split_whitespace().collect();
            if cols.len() < 6 || cols[4].parse::<u32>().is_err() {
                continue;
            }
            parsed = true;
            if cols[3] == prefix
                && cols[4].parse() == Ok(index)
                && gateway.is_none_or(|g| cols[5].parse() == Ok(g))
            {
                return Err(error);
            }
        }
        if !parsed {
            return Err(error);
        }
    }
    Ok(())
}

#[cfg(windows)]
fn rollback_halves(j: &mut WinTunJournal, mask: u8) -> Result<()> {
    let index = j.tun_if_index;
    rollback_halves_with(j, mask, |i, prefix| {
        change_route(false, prefix, index, (i < 2).then_some(TUN_GW.into()))
    })
}

#[cfg(any(windows, test))]
fn rollback_halves_with(
    j: &mut WinTunJournal,
    mask: u8,
    mut remove: impl FnMut(usize, &str) -> Result<()>,
) -> Result<()> {
    let bits = j
        .halves
        .get_or_insert(if j.ipv6_routes_installed { 15 } else { 3 });
    for (i, prefix) in HALF_ROUTES.iter().enumerate().rev() {
        let bit = 1 << i;
        if *bits & mask & bit == 0 {
            continue;
        }
        match remove(i, prefix) {
            Ok(()) => *bits &= !bit,
            Err(e) => warn!("回滚 {prefix} 失败: {e:#}"),
        }
    }
    anyhow::ensure!(*bits & mask == 0, "部分 TUN 路由尚未清理");
    Ok(())
}

#[cfg(windows)]
fn cleanup_windows_routes(path: &Path, j: &mut WinTunJournal) -> Result<()> {
    let halves = rollback_halves(j, 15);
    let phys = j.phys_v4;
    rollback_routes(&mut j.server_v4, |v4| {
        if let Some((gw, idx)) = phys {
            return change_route(false, &format!("{v4}/32"), idx, Some(gw.into()));
        }
        // 旧版没有记录下一跳，只处理能在活动表中匹配旧版 metric 的主机路由。
        let table = run_hidden(
            "netsh",
            &["interface", "ipv4", "show", "route", "store=active"],
        )?;
        let prefix = format!("{v4}/32");
        for row in table.lines() {
            let c: Vec<_> = row.split_whitespace().collect();
            if c.len() >= 6 && c[2] == "1" && c[3] == prefix {
                return change_route(false, &prefix, c[4].parse()?, Some(c[5].parse()?));
            }
        }
        Ok(())
    });
    let gateway = j.gateway_v6.map(IpAddr::V6);
    let index = j.phys_v6_if_index;
    rollback_routes(&mut j.server_v6, |v6| {
        change_route(
            false,
            &format!("{v6}/128"),
            index.context("缺少 IPv6 接口索引")?,
            gateway,
        )
    });
    if halves.is_err() || !j.server_v4.is_empty() || !j.server_v6.is_empty() {
        write_win_tun_journal(path, j)?;
        bail!("部分 Windows 路由清理失败，已保留恢复日志");
    }
    std::fs::remove_file(path)?;
    Ok(())
}

#[cfg(windows)]
fn lock_journal(path: &Path) -> Result<std::fs::File> {
    std::fs::create_dir_all(path.parent().context("恢复日志目录无效")?)?;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path.with_extension("lock"))?;
    file.try_lock().context("另一个 TUN 会话正在使用路由")?;
    Ok(file)
}

#[cfg(windows)]
fn recover_locked(path: &Path) -> Result<()> {
    if !path.try_exists()? {
        return Ok(());
    }
    let mut journal = load_win_tun_journal(path).context("无法读取上次的 Windows 路由恢复记录")?;
    info!("正在清理上次 Windows TUN 会话的残留路由");
    cleanup_windows_routes(path, &mut journal)
}

// 启动恢复和自动连接可能在两个阻塞任务上同时开始。先串行恢复，再由文件锁跨进程保护活动会话。
#[cfg(windows)]
static ROUTE_RECOVERY: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(windows)]
pub fn recover_stale_windows_tun_routes() {
    let _guard = ROUTE_RECOVERY.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(path) = win_tun_journal_path()
        && path.exists()
        && let Err(error) = lock_journal(&path).and_then(|_lock| recover_locked(&path))
    {
        warn!("Windows TUN 启动恢复未完成: {error:#}");
    }
}

#[cfg(not(target_os = "windows"))]
pub fn recover_stale_windows_tun_routes() {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum TunnelSlot {
    Primary,
    Secondary,
}

type TunUdpMap = Arc<DashMap<(SocketAddr, TunnelSlot), Arc<TunUdpSession>>>;
type DirectUdpMap = Arc<DashMap<(SocketAddr, Option<SocketAddr>), Arc<TunDirectUdpSession>>>;

async fn await_opt<T>(
    opt: &mut Option<JoinHandle<T>>,
) -> std::result::Result<T, tokio::task::JoinError> {
    match opt {
        Some(h) => h.await,
        None => std::future::pending().await,
    }
}

/// 检查当前进程在 Windows 上是否有管理员权限。
pub fn is_elevated() -> bool {
    #[cfg(target_os = "windows")]
    {
        Command::new("net")
            .args(["session"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
    #[cfg(target_os = "macos")]
    {
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        true
    }
}

#[cfg(target_os = "windows")]
fn run_hidden(program: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .with_context(|| format!("failed to execute {program}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!(
            "{program} {:?} failed: {} {}",
            args,
            stdout.trim(),
            stderr.trim()
        );
    }
    Ok(stdout)
}

/// 探测 Windows 上当前默认的 IPv4 物理网关。
#[cfg(target_os = "windows")]
fn detect_physical_gateway() -> Result<(Ipv4Addr, u32)> {
    let table = run_hidden(
        "netsh",
        &["interface", "ipv4", "show", "route", "store=active"],
    )?;
    let preferred = crate::direct::detect_physical_interface_v4();
    table
        .lines()
        .filter_map(|row| {
            let c: Vec<_> = row.split_whitespace().collect();
            if c.len() < 6 || c[3] != "0.0.0.0/0" {
                return None;
            }
            let gw: Ipv4Addr = c[5].parse().ok()?;
            let idx: u32 = c[4].parse().ok()?;
            if gw == TUN_GW || gw.is_unspecified() {
                return None;
            }
            Some((
                (preferred != Some(idx), c[2].parse::<u32>().ok()?),
                (gw, idx),
            ))
        })
        .min_by_key(|(rank, _)| *rank)
        .map(|(_, pair)| pair)
        .context("无法自动检测物理默认网关，请检查网络连接")
}

/// RAII 守卫：把每个节点的服务端 IP 绑到物理网关，并在 TUN 接口上安装
/// 半默认路由（IPv4 `0.0.0.0/1`、`128.0.0.0/1`，存在物理 IPv6 时同时安装 `::/1`、`8000::/1`），
/// 同时把路由写入崩溃恢复日志。
#[cfg(not(target_os = "macos"))]
struct RouteGuard {
    #[cfg(target_os = "windows")]
    journal: WinTunJournal,
    #[cfg(target_os = "windows")]
    journal_path: PathBuf,
    #[cfg(windows)]
    _lock: std::fs::File,
    #[cfg(windows)]
    finished: bool,
}

#[cfg(not(target_os = "macos"))]
impl RouteGuard {
    #[cfg(target_os = "windows")]
    fn install(server_ips: &[IpAddr], tun_if_index: u32, phys_if6: Option<u32>) -> Result<Self> {
        let journal_path = win_tun_journal_path().context("缺少 APPDATA，无法保存 TUN 恢复日志")?;
        let lock = {
            let _guard = ROUTE_RECOVERY.lock().unwrap_or_else(|e| e.into_inner());
            let lock = lock_journal(&journal_path)?;
            recover_locked(&journal_path).map_err(|error| crate::ConnectError::NetworkCleanup {
                detail: format!("上次 Windows TUN 路由恢复失败: {error:#}"),
            })?;
            lock
        };
        let (gw, idx) = detect_physical_gateway()?;
        let journal = WinTunJournal {
            pid: std::process::id(),
            nonce: next_journal_nonce(),
            tun_if_index,
            phys_v4: Some((gw, idx)),
            halves: Some(0),
            ..Default::default()
        };
        write_win_tun_journal(&journal_path, &journal)?;
        let mut guard = Self {
            journal,
            journal_path,
            _lock: lock,
            finished: false,
        };
        for ip in server_ips {
            if let IpAddr::V4(v4) = ip
                && !guard.journal.server_v4.contains(v4)
            {
                change_route(true, &format!("{v4}/32"), idx, Some(gw.into()))
                    .context("添加节点直连防回环路由失败，保留已有路由")?;
                guard.journal.server_v4.push(*v4);
                guard.persist()?;
            }
        }

        let _ = run_hidden(
            "netsh",
            &[
                "interface",
                "ip",
                "set",
                "dns",
                &format!("name={TUN_NAME}"),
                "static",
                "1.1.1.1",
            ],
        );
        let _ = run_hidden(
            "netsh",
            &[
                "interface",
                "ip",
                "add",
                "dns",
                &format!("name={TUN_NAME}"),
                "8.8.8.8",
                "index=2",
            ],
        );

        // 若宿主存在物理 IPv6 默认出口，同步安装 IPv6 防回环与半默认路由，避免双栈环境 IPv6 泄漏。
        // 优先严格匹配 `GetBestInterfaceEx` 选出的物理 IPv6 网卡，避免与出站 socket 绑定分叉。
        let phys_v6_gw = detect_physical_gateway_v6(tun_if_index, phys_if6);
        if let Some((ref gw_v6, phys_v6_idx)) = phys_v6_gw {
            guard.journal.phys_v6_if_index = Some(phys_v6_idx);
            guard.journal.gateway_v6 = Some(gw_v6.parse()?);
            for ip in server_ips {
                if let IpAddr::V6(v6) = ip
                    && !guard.journal.server_v6.contains(v6)
                {
                    change_route(
                        true,
                        &format!("{v6}/128"),
                        phys_v6_idx,
                        guard.journal.gateway_v6.map(IpAddr::V6),
                    )?;
                    guard.journal.server_v6.push(*v6);
                    guard.persist()?;
                }
            }
            if let Err(e) = run_hidden(
                "netsh",
                &[
                    "interface",
                    "ipv6",
                    "set",
                    "dnsservers",
                    &format!("name={TUN_NAME}"),
                    "static",
                    "2606:4700:4700::1111",
                    "primary",
                ],
            ) {
                warn!("设置 Windows TUN IPv6 DNS 失败（将继续使用 IPv4 DNS）: {e:#}");
            }
        }

        for (i, prefix) in HALF_ROUTES.iter().enumerate() {
            if i >= 2 && phys_v6_gw.is_none() {
                break;
            }
            if let Err(e) =
                change_route(true, prefix, tun_if_index, (i < 2).then_some(TUN_GW.into()))
            {
                if i < 2 {
                    return Err(e);
                }
                rollback_halves(&mut guard.journal, 12)?;
                guard.persist()?;
                warn!("IPv6 路由安装失败，仅接管 IPv4: {e:#}");
                break;
            }
            *guard.journal.halves.get_or_insert(0) |= 1 << i;
            guard.journal.ipv6_routes_installed = i == 3;
            guard.persist()?;
        }
        Ok(guard)
    }

    #[cfg(windows)]
    fn persist(&self) -> Result<()> {
        write_win_tun_journal(&self.journal_path, &self.journal)
    }

    fn finish(&mut self) -> Result<()> {
        #[cfg(windows)]
        {
            if self.finished {
                return Ok(());
            }
            self.finished = true;
            if let Some(disk) = load_win_tun_journal(&self.journal_path)
                && !journal_matches_owner(&disk, &self.journal)
            {
                return Ok(());
            }
            cleanup_windows_routes(&self.journal_path, &mut self.journal)?;
        }
        Ok(())
    }

    #[cfg(not(target_os = "windows"))]
    fn install(_server_ips: &[IpAddr], _tun_if_index: u32, _phys_if6: Option<u32>) -> Result<Self> {
        Ok(Self {})
    }
}

#[cfg(not(target_os = "macos"))]
impl Drop for RouteGuard {
    fn drop(&mut self) {
        if let Err(error) = self.finish() {
            warn!("TUN 路由回滚失败: {error:#}");
        }
    }
}

struct TunUdpSession {
    flow_id: u16,
    tunnel: Arc<TunnelSession>,
    tx_seq: AtomicU16,
    last_active: Arc<AtomicU64>,
    idle_timeout_secs: AtomicU64,
    rx_task: JoinHandle<()>,
    stats: Arc<ClientStats>,
}

impl Drop for TunUdpSession {
    fn drop(&mut self) {
        self.rx_task.abort();
        self.tunnel.release_flow(self.flow_id);
        self.stats
            .active_udp
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                Some(v.saturating_sub(1))
            })
            .ok();
    }
}

struct TunDirectUdpSession {
    socket: Arc<tokio::net::UdpSocket>,
    last_active: Arc<AtomicU64>,
    idle_timeout_secs: AtomicU64,
    alive: Arc<AtomicBool>,
    rx_task: JoinHandle<()>,
}

impl TunDirectUdpSession {
    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire) && !self.rx_task.is_finished()
    }
}

impl Drop for TunDirectUdpSession {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Release);
        self.rx_task.abort();
    }
}

#[allow(clippy::too_many_arguments)]
fn get_or_create_direct_udp_session(
    direct_map: &DirectUdpMap,
    router_udp: &Arc<Router>,
    out_tx: &mpsc::Sender<(Bytes, SocketAddr, SocketAddr, bool)>,
    local_src: SocketAddr,
    actual_dst: SocketAddr,
    spoof_reply_src: Option<SocketAddr>,
    now: u64,
    #[cfg(test)] injected_recv_errors: Option<Arc<std::sync::atomic::AtomicU32>>,
) -> Option<Arc<TunDirectUdpSession>> {
    let direct_idle_secs = if actual_dst.port() == 53 {
        TUN_DNS_IDLE_TIMEOUT_SECS
    } else {
        TUN_UDP_IDLE_TIMEOUT_SECS
    };
    let direct_key = (local_src, spoof_reply_src);
    if let Some(existing) = direct_map.get(&direct_key).map(|e| e.clone()) {
        // 只复用接收循环还活着的会话；否则发出的包会一直刷新一只听不见的套接字上的 `last_active`。
        if existing.is_alive() {
            existing.last_active.store(now, Ordering::Relaxed);
            existing
                .idle_timeout_secs
                .fetch_max(direct_idle_secs, Ordering::Relaxed);
            return Some(existing);
        }
        debug!("TUN direct UDP rx task for {local_src} ended; rebuilding session");
        direct_map.remove_if(&direct_key, |_, v| Arc::ptr_eq(v, &existing));
    }

    let socket = router_udp.dialer.bind_udp_for(actual_dst);
    let sock = match socket {
        Ok(s) => Arc::new(s),
        Err(e) => {
            warn!("TUN bind direct UDP failed: {e}");
            return None;
        }
    };
    let last_active = Arc::new(AtomicU64::new(now));
    let alive = Arc::new(AtomicBool::new(true));
    let last_active_rx = last_active.clone();
    let alive_rx = alive.clone();
    let sock_rx = sock.clone();
    let out_tx_direct = out_tx.clone();
    let router_rx = router_udp.clone();
    let map_rx = Arc::downgrade(direct_map);
    let rx_handle = tokio::spawn(async move {
        // 完整的 64 KiB 数据报缓冲：更小的话，Windows 在大应答上会让 `recv_from` 失败，
        // 错误是 WSAEMSGSIZE（10040）。
        let mut buf = vec![0u8; 65_535];
        let mut err_tracker = protocol::udp::RecvErrorTracker::new();
        loop {
            #[cfg(test)]
            if let Some(rem) = &injected_recv_errors
                && rem
                    .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
                    .is_ok()
            {
                let sim = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
                match err_tracker.on_err(&sim) {
                    protocol::udp::RecvErrorAction::Continue => continue,
                    protocol::udp::RecvErrorAction::AbortSession => break,
                }
            }

            let (n, src) = match sock_rx.recv_from(&mut buf).await {
                Ok(v) => {
                    err_tracker.on_ok();
                    v
                }
                Err(e) => match err_tracker.on_err(&e) {
                    protocol::udp::RecvErrorAction::Continue => {
                        if err_tracker.streak() == 1 {
                            debug!("TUN direct UDP recv for {local_src} transient error: {e}");
                        }
                        continue;
                    }
                    protocol::udp::RecvErrorAction::AbortSession => {
                        warn!(
                            "TUN direct UDP recv for {local_src} exiting after {} error(s) ({e}); next send will rebuild",
                            err_tracker.streak().max(1)
                        );
                        break;
                    }
                },
            };
            last_active_rx.store(now_secs(), Ordering::Relaxed);
            let data = Bytes::copy_from_slice(&buf[..n]);
            if src.port() == 53 {
                router_rx.record_dns_answer(&data);
            }
            let reply_src = match spoof_reply_src {
                Some(orig) if src == actual_dst => orig,
                _ => SocketAddr::new(src.ip().to_canonical(), src.port()),
            };
            if out_tx_direct
                .send((data, reply_src, local_src, false))
                .await
                .is_err()
            {
                break;
            }
        }
        // 立刻清掉我们这条死会话，空闲套接字也不必再等回收器。
        // 此时任务还未返回，is_finished() 仍为 false。仅移除本代会话。
        alive_rx.store(false, Ordering::Release);
        if let Some(map) = map_rx.upgrade() {
            map.remove_if(&direct_key, |_, v| Arc::ptr_eq(&v.alive, &alive_rx));
        }
    });
    let session = Arc::new(TunDirectUdpSession {
        socket: sock,
        last_active,
        idle_timeout_secs: AtomicU64::new(direct_idle_secs),
        alive,
        rx_task: rx_handle,
    });
    direct_map.insert(direct_key, session.clone());
    // 多线程运行时上，接收任务可能在插入之前就退出。
    if !session.is_alive() {
        direct_map.remove_if(&direct_key, |_, v| Arc::ptr_eq(v, &session));
        return None;
    }
    Some(session)
}

pub(crate) fn classify_udp_tx_exit(
    res: std::result::Result<bool, tokio::task::JoinError>,
) -> anyhow::Error {
    match res {
        Ok(true) => crate::error::ConnectError::TunnelLost {
            detail: "TUN UDP 主隧道连接已断开".to_string(),
        }
        .into(),
        other => anyhow::anyhow!("TUN UDP 上行任务异常退出 ({other:?})"),
    }
}

struct DialerIfGuard(Arc<Router>);

impl Drop for DialerIfGuard {
    fn drop(&mut self) {
        self.0.dialer.set_interface(None);
        self.0.dialer.set_ipv6_interface(None);
        crate::direct::clear_active_tun_physical_interfaces();
    }
}

/// 暂时性的 Windows Wintun 创建错误：NDIS/PnP 还在异步拆掉上一个同名适配器（`GameAccel`）。
#[cfg(any(not(target_os = "macos"), test))]
fn is_retryable_wintun_create_error(err: &std::io::Error) -> bool {
    // 1247 = ERROR_ALREADY_INITIALIZED ("试图进行初始操作，但是初始化已完成。")
    // 183 表示 ERROR_ALREADY_EXISTS
    matches!(err.raw_os_error(), Some(1247 | 183))
}

#[cfg(not(target_os = "macos"))]
fn build_tun_device_sync(tun_mtu: u16) -> std::io::Result<tun_rs::AsyncDevice> {
    let mut builder = tun_rs::DeviceBuilder::new()
        .name(TUN_NAME)
        .ipv4(TUN_IP, TUN_PREFIX, None);

    #[cfg(target_os = "windows")]
    {
        // RFC 8200 要求 IPv6 最小 MTU 为 1280；注意当前 `tun_pkt` 的 IPv6 UDP 路径不做分片/重组
        //（与 macOS TUN 一致），单包超过 ~1232 字节的 IPv6 UDP 属于已知限制。
        builder = builder
            .ipv6(TUN_IPV6, TUN_IPV6_PREFIX)
            .mtu_v4(tun_mtu)
            .mtu_v6(tun_mtu.max(1280));
        if let Ok(exe) = std::env::current_exe()
            && let Some(dir) = exe.parent()
        {
            let candidate = dir.join("wintun.dll");
            if candidate.is_file() {
                builder = builder.wintun_file(candidate.to_string_lossy().into_owned());
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        builder = builder.mtu(tun_mtu);
    }

    builder.build_async()
}

async fn drop_tun_device_cleanly(dev: tun_rs::AsyncDevice) {
    // `AsyncDevice::drop` 会触发 tun-rs 的中断事件并调用 `inner.shutdown()`，
    // 唤醒后台读线程，从而跑到 `WinTunAdapter::drop`（`WintunCloseAdapter`）。
    let _ = tokio::task::spawn_blocking(move || drop(dev)).await;
    // 给 tun-rs 被中断的后台读线程和 Windows NDIS 一点时间，
    // 在下一个会话再用这个适配器名字之前，先把 WintunCloseAdapter 做完。
    #[cfg(target_os = "windows")]
    tokio::time::sleep(Duration::from_millis(120)).await;
}

/// 在 Tokio 异步工作线程池之外创建 Wintun/TUN 设备。遇到暂时的 Windows PnP 拆卸重叠
///（操作系统错误 1247 或 183）时可以取消并重试。
/// 创建之前或创建期间被要求关闭则返回 `Ok(None)`。
#[cfg(not(target_os = "macos"))]
async fn create_tun_device_cancellable(
    tun_mtu: u16,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<Option<tun_rs::AsyncDevice>> {
    const MAX_ATTEMPTS: usize = 6;
    const RETRY_DELAY: Duration = Duration::from_millis(250);

    for attempt in 1..=MAX_ATTEMPTS {
        if *shutdown_rx.borrow() {
            return Ok(None);
        }
        let build_res = tokio::task::spawn_blocking(move || build_tun_device_sync(tun_mtu))
            .await
            .context("创建 Wintun 虚拟网卡任务异常中止")?;

        match build_res {
            Ok(dev) => {
                if *shutdown_rx.borrow() {
                    drop_tun_device_cleanly(dev).await;
                    return Ok(None);
                }
                return Ok(Some(dev));
            }
            Err(e) if attempt < MAX_ATTEMPTS && is_retryable_wintun_create_error(&e) => {
                warn!(
                    "Wintun 网卡仍在释放中（{e}），{}ms 后重试 ({attempt}/{MAX_ATTEMPTS})",
                    RETRY_DELAY.as_millis()
                );
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            return Ok(None);
                        }
                    }
                    _ = tokio::time::sleep(RETRY_DELAY) => {}
                }
            }
            Err(e) => {
                return Err(e).context(
                    "创建 Wintun 虚拟网卡失败（请确认同目录存在 wintun.dll 且已用管理员身份运行）",
                );
            }
        }
    }
    Ok(None)
}

pub(crate) async fn run_tun_mode(
    #[cfg(not(target_os = "macos"))] server_ips: Vec<IpAddr>,
    tunnels: Arc<Tunnels>,
    stats: Arc<ClientStats>,
    router: Arc<Router>,
    log_tx: Option<mpsc::UnboundedSender<String>>,
    mut shutdown_rx: watch::Receiver<bool>,
    #[cfg(target_os = "macos")] prepared: Option<crate::macos_network::TunDevice>,
    ready: tokio::sync::oneshot::Sender<()>,
) -> Result<()> {
    let emit = |msg: String| {
        info!("{}", msg);
        if let Some(tx) = &log_tx {
            let _ = tx.send(msg);
        }
    };

    if *shutdown_rx.borrow() {
        return Ok(());
    }

    #[cfg(not(target_os = "macos"))]
    if !is_elevated() {
        bail!("TUN 模式需要管理员权限，请点击「以管理员身份重启」后再开启 TUN");
    }

    #[cfg(not(target_os = "macos"))]
    let tun_mtu = tunnels.preferred_tun_mtu();
    #[cfg(not(target_os = "macos"))]
    let Some(dev) = create_tun_device_cancellable(tun_mtu, &mut shutdown_rx).await? else {
        return Ok(());
    };

    #[cfg(not(target_os = "macos"))]
    let if_index = dev.if_index().context("获取 TUN 网卡索引失败")?;
    #[cfg(not(target_os = "macos"))]
    let phys_if = crate::direct::detect_physical_interface_v4().filter(|&idx| idx != if_index);
    #[cfg(not(target_os = "macos"))]
    let phys_if6 = crate::direct::detect_physical_interface_v6().filter(|&idx| idx != if_index);
    #[cfg(target_os = "macos")]
    let (dev, tun_mtu, phys_if, phys_if6, tun_name) = {
        use std::os::fd::IntoRawFd;
        let prepared = prepared.context("macOS 网络助手未提供 TUN 设备")?;
        let dev = unsafe { tun_rs::AsyncDevice::from_fd(prepared.device.into_raw_fd()) }
            .context("无法接收 macOS utun 设备")?;
        let tun_mtu = dev.mtu()?;
        tracing::debug!(
            interface = %prepared.name,
            mtu = tun_mtu,
            ipv4_index = prepared.ipv4,
            ipv6_index = ?prepared.ipv6,
            "macOS TUN：已接管网络助手提供的 utun 设备"
        );
        (
            dev,
            tun_mtu,
            Some(prepared.ipv4),
            prepared.ipv6,
            prepared.name,
        )
    };
    router.dialer.set_interface(phys_if);
    router.dialer.set_ipv6_interface(phys_if6);
    crate::direct::set_active_tun_physical_interfaces(phys_if, phys_if6);
    let _dialer_guard = DialerIfGuard(router.clone());

    #[cfg(not(target_os = "macos"))]
    let mut route_guard =
        tokio::task::spawn_blocking(move || RouteGuard::install(&server_ips, if_index, phys_if6))
            .await
            .context("安装 TUN 路由任务异常中止")??;
    #[cfg(not(target_os = "macos"))]
    if *shutdown_rx.borrow() {
        let restored = tokio::task::spawn_blocking(move || route_guard.finish()).await;
        drop_tun_device_cleanly(dev).await;
        return restored.context("路由恢复任务异常")?.map_err(|e| {
            crate::ConnectError::NetworkCleanup {
                detail: format!("{e:#}"),
            }
            .into()
        });
    }
    #[cfg(not(target_os = "macos"))]
    emit(format!(
        "TUN 虚拟网卡已启动 ({TUN_NAME} {TUN_IP}/{TUN_PREFIX}, MTU {tun_mtu}, 物理出口网卡 {:?}, 智能分流已启用)",
        phys_if
    ));
    #[cfg(target_os = "macos")]
    emit(format!(
        "macOS TUN 虚拟网卡已启动 ({tun_name}, MTU {tun_mtu})"
    ));

    let dev = Arc::new(dev);

    // `netstack-smoltcp` 只用来做用户态 TCP；UDP 在 `tun_pkt` 里直接解析和重组，
    // 这样 IPv4 分片（例如来自 Hyper-V 虚拟机，或大于 TUN_MTU 的 QUIC）
    // 不可能把 `netstack-smoltcp` 的 UDP 流弄断，从而悄悄黑洞掉 TUN 适配器。
    let (stack, runner, _udp_socket, tcp_listener) = StackBuilder::default()
        .enable_tcp(true)
        .enable_udp(false)
        .mtu(tun_mtu as usize)
        .build()
        .context("初始化用户态 TCP/IP 协议栈失败")?;

    let mut runner_task = runner.map(tokio::spawn);
    let (mut stack_sink, mut stack_stream) = stack.split();

    let (udp_in_tx, mut udp_in_rx) = mpsc::channel::<(Vec<u8>, SocketAddr, SocketAddr)>(2048);
    let (udp_egress_tx, mut udp_egress_rx) = mpsc::channel::<Vec<u8>>(2048);

    let ingress_stats = stats.clone();
    let dev_in = dev.clone();
    let mut tun_to_stack = Some(tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        #[cfg(target_os = "macos")]
        let broadcast = crate::macos_network::TUN_BROADCAST;
        #[cfg(not(target_os = "macos"))]
        let broadcast = TUN_BROADCAST;
        let mut parser = TunIngressParser::new(broadcast);
        let mut udp_dropped: u64 = 0;
        loop {
            match dev_in.recv(&mut buf).await {
                Ok(n) if n > 0 => match parser.parse(&buf[..n]) {
                    TunIngressPacket::Udp { payload, src, dst } => {
                        match udp_in_tx.try_send((payload, src, dst)) {
                            Ok(()) => {}
                            Err(mpsc::error::TrySendError::Full(_)) => {
                                ingress_stats
                                    .udp_queue_drops
                                    .fetch_add(1, Ordering::Relaxed);
                                udp_dropped += 1;
                                if udp_dropped == 1 || udp_dropped.is_multiple_of(500) {
                                    warn!(
                                        "TUN UDP ingress queue full, dropped {udp_dropped} packets so far"
                                    );
                                }
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => {
                                warn!("TUN UDP ingress channel closed, stopping TUN reader");
                                break;
                            }
                        }
                    }
                    TunIngressPacket::Tcp(pkt) => {
                        if let Err(e) = stack_sink.send(pkt).await {
                            if e.kind() == std::io::ErrorKind::InvalidInput {
                                debug!("ignoring invalid TCP IP packet from TUN: {e}");
                                continue;
                            }
                            warn!("TUN TCP stack sink closed: {e}");
                            break;
                        }
                    }
                    TunIngressPacket::Drop => {}
                },
                Ok(_) => continue,
                Err(e) => {
                    warn!("tun recv ended: {e}");
                    break;
                }
            }
        }
    }));

    // 单一的串行 Wintun 写端，同时服务游戏 UDP 应答（优先）和 TCP 栈的输出。
    let dev_out = dev.clone();
    let mut stack_to_tun = Some(tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                udp_pkt = udp_egress_rx.recv() => {
                    let Some(frame) = udp_pkt else {
                        break;
                    };
                    if let Err(e) = dev_out.send(&frame).await {
                        debug!("tun udp send error: {e}");
                    }
                }
                tcp_pkt = stack_stream.next() => {
                    match tcp_pkt {
                        Some(Ok(frame)) => {
                            if let Err(e) = dev_out.send(&frame).await {
                                debug!("tun tcp send error: {e}");
                            }
                        }
                        Some(Err(e)) => {
                            warn!("netstack stream error: {e}");
                            break;
                        }
                        None => {
                            warn!("netstack stream closed");
                            break;
                        }
                    }
                }
            }
        }
    }));

    let tcp_task = if let Some(mut listener) = tcp_listener {
        let tunnels_tcp = tunnels.clone();
        let stats = stats.clone();
        let router = router.clone();
        Some(tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                let stream = tokio::select! {
                    next = listener.next() => {
                        let Some((stream, _, _)) = next else { break };
                        stream
                    }
                    result = connections.join_next(), if !connections.is_empty() => {
                        if let Some(Err(error)) = result {
                            warn!("tun tcp task failed: {error}");
                        }
                        continue;
                    }
                };
                let tunnels_tcp = tunnels_tcp.clone();
                let stats = stats.clone();
                let router = router.clone();
                connections.spawn(async move {
                    if let Err(e) = handle_tun_tcp(stream, tunnels_tcp, stats, router).await {
                        debug!("tun tcp ended: {:#}", e);
                    }
                });
            }
        }))
    } else {
        None
    };

    let tun_flow_ids: TunUdpMap = Arc::new(DashMap::new());
    let direct_flow_ids: DirectUdpMap = Arc::new(DashMap::new());
    let next_tun_flow = Arc::new(AtomicU16::new(TUN_FLOW_MIN));

    let reaper_flows = tun_flow_ids.clone();
    let reaper_direct = direct_flow_ids.clone();
    let reaper_task = tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        loop {
            tick.tick().await;
            let now = now_secs();
            reaper_flows.retain(|_, session| {
                now.saturating_sub(session.last_active.load(Ordering::Relaxed))
                    < session.idle_timeout_secs.load(Ordering::Relaxed)
            });
            reaper_direct.retain(|_, session| {
                now.saturating_sub(session.last_active.load(Ordering::Relaxed))
                    < session.idle_timeout_secs.load(Ordering::Relaxed)
            });
        }
    });

    let (out_tx, mut out_rx) = mpsc::channel::<(Bytes, SocketAddr, SocketAddr, bool)>(1024);

    let tunnels_udp = tunnels.clone();
    let stats_tx = stats.clone();
    let flow_map = tun_flow_ids.clone();
    let direct_map = direct_flow_ids.clone();
    let next_flow = next_tun_flow.clone();
    let router_udp = router.clone();
    let out_tx_tunnel = out_tx.clone();

    let mut udp_tx_task = Some(tokio::spawn(async move {
        let mut primary_closed = false;
        while let Some((payload, local_src, remote_dst)) = udp_in_rx.recv().await {
            let now = now_secs();

            // DNS：国内名字直连阿里 DNS；境外查询走主隧道。其余问路由器要出口分桶。
            let (route, direct_target): (Route, Option<(SocketAddr, Option<SocketAddr>)>) =
                if remote_dst.port() == 53 {
                    match router_udp.decide_dns_query(&payload) {
                        DnsRoute::Domestic => {
                            (Route::Direct, Some((DOMESTIC_DNS, Some(remote_dst))))
                        }
                        DnsRoute::Direct => (Route::Direct, Some((remote_dst, None))),
                        DnsRoute::Proxy => (Route::Primary, None),
                    }
                } else {
                    let route = router_udp.decide_ip_sync(remote_dst.ip());
                    let direct = (route == Route::Direct
                        || tunnels_udp.for_route_live_udp(route).is_none())
                    .then_some((remote_dst, None));
                    (route, direct)
                };
            if let Some((actual_dst, spoof_reply_src)) = direct_target {
                let Some(d_session) = get_or_create_direct_udp_session(
                    &direct_map,
                    &router_udp,
                    &out_tx,
                    local_src,
                    actual_dst,
                    spoof_reply_src,
                    now,
                    #[cfg(test)]
                    None,
                ) else {
                    continue;
                };

                // 这里绝不等套接字变得可写：这个循环服务每一条 TUN UDP 流，
                // 一只饱和的套接字只能丢掉它自己的数据报。
                match protocol::udp::try_send_to(&d_session.socket, &payload, actual_dst) {
                    protocol::udp::TrySend::Sent(_) => {}
                    protocol::udp::TrySend::WouldBlock => {
                        stats_tx.udp_queue_drops.fetch_add(1, Ordering::Relaxed);
                    }
                    protocol::udp::TrySend::Failed(e) => {
                        stats_tx.udp_send_drops.fetch_add(1, Ordering::Relaxed);
                        debug!("tun direct udp send to {actual_dst} failed: {e}");
                    }
                }
                continue;
            }

            // 进隧道的 UDP 路径：按这个数据报的路由挑选出口隧道。
            let Some(tunnel_udp) = tunnels_udp.for_route_live_udp(route) else {
                warn!("TUN UDP route {route:?} has no tunnel, dropping packet from {local_src}");
                continue;
            };
            let slot = if tunnels_udp.is_primary(&tunnel_udp) {
                TunnelSlot::Primary
            } else {
                TunnelSlot::Secondary
            };
            let flow_key = (local_src, slot);

            let flow_idle_secs = if remote_dst.port() == 53 {
                TUN_DNS_IDLE_TIMEOUT_SECS
            } else {
                TUN_UDP_IDLE_TIMEOUT_SECS
            };
            let session = match flow_map.get(&flow_key).map(|e| e.clone()) {
                Some(existing)
                    if Arc::ptr_eq(&existing.tunnel, &tunnel_udp)
                        && !existing.rx_task.is_finished() =>
                {
                    existing.last_active.store(now, Ordering::Relaxed);
                    existing
                        .idle_timeout_secs
                        .fetch_max(flow_idle_secs, Ordering::Relaxed);
                    existing
                }
                stale => {
                    if stale.is_some() {
                        flow_map.remove(&flow_key);
                    }
                    drop(stale);
                    let (f_tx, mut f_rx) = mpsc::channel::<UdpFrame>(256);
                    let Some(fid) = tunnel_udp.reserve_tun_flow(&next_flow, f_tx) else {
                        warn!("TUN UDP flow_id space exhausted, dropping packet from {local_src}");
                        continue;
                    };

                    let last_active = Arc::new(AtomicU64::new(now));
                    let last_active_rx = last_active.clone();
                    let out_tx_clone = out_tx_tunnel.clone();
                    let router_hint = router_udp.clone();
                    let dedup_rx = tunnel_udp.should_dedup_rx();
                    let rx_handle = tokio::spawn(async move {
                        let mut dedup = DedupWindow::new();
                        while let Some(frame) = f_rx.recv().await {
                            if dedup_rx && !dedup.check_and_insert(frame.seq) {
                                continue;
                            }
                            last_active_rx.store(now_secs(), Ordering::Relaxed);
                            if let TargetAddr::Ip(remote_src) = frame.addr {
                                if remote_src.port() == 53 {
                                    router_hint.record_dns_answer(&frame.payload);
                                }
                                if out_tx_clone
                                    .send((frame.payload, remote_src, local_src, true))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                        }
                    });

                    stats_tx.active_udp.fetch_add(1, Ordering::Relaxed);
                    let session = Arc::new(TunUdpSession {
                        flow_id: fid,
                        tunnel: tunnel_udp.clone(),
                        tx_seq: AtomicU16::new(0),
                        last_active,
                        idle_timeout_secs: AtomicU64::new(flow_idle_secs),
                        rx_task: rx_handle,
                        stats: stats_tx.clone(),
                    });
                    flow_map.insert(flow_key, session.clone());
                    session
                }
            };

            let seq = session.tx_seq.fetch_add(1, Ordering::Relaxed);
            if !session.tunnel.send_udp(
                session.flow_id,
                seq,
                TargetAddr::Ip(remote_dst),
                Bytes::from(payload),
                &stats_tx,
            ) {
                flow_map.remove(&flow_key);
                if slot == TunnelSlot::Primary {
                    warn!("TUN UDP primary tunnel closed, stopping TUN UDP tx loop");
                    primary_closed = true;
                    break;
                }
                // 副（国内）车道在会话中途死了：只丢掉这条副车道的流，
                // 后续包退回直连，不拆掉 TUN 数据面。
                warn!(
                    "TUN UDP secondary tunnel closed for {local_src}; releasing flow to fall back direct"
                );
                continue;
            }
        }
        primary_closed
    }));

    let stats_rx = stats.clone();
    let mut udp_rx_task = Some(tokio::spawn(async move {
        let next_ip_id = AtomicU16::new(1);
        let mut pkts: Vec<Vec<u8>> = Vec::with_capacity(4);
        while let Some((data, remote_src, local_dst, count_rx)) = out_rx.recv().await {
            let len = data.len() as u64;
            pkts.clear();
            build_udp_ip_packets_into(
                &data,
                remote_src,
                local_dst,
                tun_mtu as usize,
                &next_ip_id,
                &mut pkts,
            );
            let mut sent_ok = !pkts.is_empty();
            for pkt in pkts.drain(..) {
                if udp_egress_tx.send(pkt).await.is_err() {
                    sent_ok = false;
                    break;
                }
            }
            if !sent_ok {
                if udp_egress_tx.is_closed() {
                    warn!("TUN UDP egress channel closed");
                    break;
                }
                continue;
            }
            if count_rx {
                stats_rx.rx_bytes.fetch_add(len, Ordering::Relaxed);
            }
        }
    }));

    let mut fatal_err: Option<anyhow::Error> = None;
    if ready.send(()).is_err() {
        debug!("TUN：会话已取消，跳过就绪通知");
    }
    tokio::select! {
        _ = async {
            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                if shutdown_rx.changed().await.is_err() {
                    break;
                }
            }
        } => {}
        res = await_opt(&mut tun_to_stack) => {
            tun_to_stack = None;
            if !*shutdown_rx.borrow() {
                fatal_err = Some(anyhow::anyhow!("TUN 读包任务异常退出 ({res:?})"));
            }
        }
        res = await_opt(&mut stack_to_tun) => {
            stack_to_tun = None;
            if !*shutdown_rx.borrow() {
                fatal_err = Some(anyhow::anyhow!("TUN 写包任务异常退出 ({res:?})"));
            }
        }
        res = await_opt(&mut udp_tx_task) => {
            udp_tx_task = None;
            if !*shutdown_rx.borrow() {
                fatal_err = Some(classify_udp_tx_exit(res));
            }
        }
        res = await_opt(&mut udp_rx_task) => {
            udp_rx_task = None;
            if !*shutdown_rx.borrow() {
                fatal_err = Some(anyhow::anyhow!("TUN UDP 下行任务异常退出 ({res:?})"));
            }
        }
        res = await_opt(&mut runner_task) => {
            runner_task = None;
            if !*shutdown_rx.borrow() {
                fatal_err = Some(anyhow::anyhow!("TUN TCP 协议栈异常退出 ({res:?})"));
            }
        }
    }

    // 中止并等待每一个持有 `Arc<AsyncDevice>` 的任务，让 `AsyncDevice::drop` 就在这里跑
    // （触发 tun-rs 的中断事件和 `WintunCloseAdapter`），然后再放开进程级会话锁。
    reaper_task.abort();
    if let Some(t) = tun_to_stack.take() {
        t.abort();
        let _ = t.await;
    }
    if let Some(t) = stack_to_tun.take() {
        t.abort();
        let _ = t.await;
    }
    if let Some(t) = tcp_task {
        t.abort();
        let _ = t.await;
    }
    if let Some(t) = udp_tx_task.take() {
        t.abort();
        let _ = t.await;
    }
    if let Some(t) = udp_rx_task.take() {
        t.abort();
        let _ = t.await;
    }
    if let Some(t) = runner_task.take() {
        t.abort();
        let _ = t.await;
    }
    let _ = reaper_task.await;

    tun_flow_ids.clear();
    direct_flow_ids.clear();

    // 在放开进程级会话锁或打出已恢复日志之前，先把系统路由恢复完，并彻底关掉 Wintun 适配器。
    #[cfg(not(target_os = "macos"))]
    let restored = tokio::task::spawn_blocking(move || route_guard.finish()).await;
    match Arc::try_unwrap(dev) {
        Ok(owned_dev) => drop_tun_device_cleanly(owned_dev).await,
        Err(shared_dev) => {
            let _ = tokio::task::spawn_blocking(move || drop(shared_dev)).await;
            #[cfg(target_os = "windows")]
            tokio::time::sleep(Duration::from_millis(120)).await;
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        restored
            .context("路由恢复任务异常")?
            .map_err(|e| crate::ConnectError::NetworkCleanup {
                detail: format!("{e:#}"),
            })?;
        emit("TUN 虚拟网卡与系统路由已安全还原".to_string());
    }
    if let Some(err) = fatal_err {
        return Err(err);
    }
    Ok(())
}

async fn handle_tun_tcp(
    mut stream: netstack_smoltcp::TcpStream,
    tunnels: Arc<Tunnels>,
    stats: Arc<ClientStats>,
    router: Arc<Router>,
) -> Result<()> {
    let mut dst = *stream.remote_addr();
    let is_panel_ip = dst.ip() == IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1));

    let mut first_chunk: Vec<u8> = Vec::new();
    let dns_route = if dst.port() == 53 {
        // DNS over TCP 以两字节长度开头，后面才是查询。
        // 拼接时保留这个帧，包括长度前缀。
        let route = tokio::time::timeout(Duration::from_secs(3), async {
            let mut length = [0; 2];
            stream.read_exact(&mut length).await?;
            first_chunk.extend_from_slice(&length);
            first_chunk.resize(2 + u16::from_be_bytes(length) as usize, 0);
            stream.read_exact(&mut first_chunk[2..]).await
        })
        .await
        .context("读取 TCP DNS 查询超时")?;
        route?;
        Some(match router.decide_dns_query(&first_chunk[2..]) {
            DnsRoute::Domestic => {
                dst = DOMESTIC_DNS;
                Route::Direct
            }
            DnsRoute::Direct => Route::Direct,
            DnsRoute::Proxy => Route::Primary,
        })
    } else {
        None
    };
    let route = if let Some(route) = dns_route {
        route
    } else if is_panel_ip {
        Route::Primary
    } else if router.mode().is_split()
        && matches!(dst.port(), 80 | 443)
        && !router.has_dns_hint(dst.ip())
    {
        let mut buf = vec![0u8; 4096];
        if let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_millis(50), stream.read(&mut buf)).await
            && n > 0
        {
            first_chunk.extend_from_slice(&buf[..n]);
        }
        if let Some((_, host)) = protocol::sniff::sniff_first_packet(&first_chunk) {
            router.decide(&TargetAddr::Domain(host, dst.port())).await
        } else {
            router.decide(&TargetAddr::Ip(dst)).await
        }
    } else {
        router.decide(&TargetAddr::Ip(dst)).await
    };
    // 这条路由没有隧道（直连，或国内车道已经没了），就直接拨出去。
    let Some(tunnel) = tunnels.for_route(route) else {
        let mut upstream =
            tokio::time::timeout(Duration::from_secs(10), router.dialer.connect_tcp(dst))
                .await
                .context("direct tun tcp timeout")?
                .with_context(|| format!("direct tun tcp connect {dst}"))?;
        if !first_chunk.is_empty() {
            upstream.write_all(&first_chunk).await?;
        }
        protocol::io::splice_half_close(stream, upstream, crate::relay::HALF_CLOSE_IDLE_TIMEOUT)
            .await;
        return Ok(());
    };

    let (mut quic_send, quic_recv) = tunnel.open_tcp(&TargetAddr::Ip(dst)).await?;
    if !first_chunk.is_empty() {
        quic_send.write_all(&first_chunk).await?;
        stats
            .tx_bytes
            .fetch_add(first_chunk.len() as u64, Ordering::Relaxed);
    }

    tunnel
        .relay_tcp(stream, quic_send, quic_recv, stats, None)
        .await
        .with_context(|| format!("tcp to {dst}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{
        CustomRulesCell, DomesticEgress, DomesticEgressCell, RouteMode, RouteModeCell, RuleData,
    };
    use std::sync::atomic::AtomicU32;

    #[test]
    fn wintun_retryable_create_errors() {
        assert!(is_retryable_wintun_create_error(
            &std::io::Error::from_raw_os_error(1247)
        ));
        assert!(is_retryable_wintun_create_error(
            &std::io::Error::from_raw_os_error(183)
        ));
        assert!(!is_retryable_wintun_create_error(
            &std::io::Error::from_raw_os_error(126)
        ));
    }

    #[test]
    fn parse_windows_ipv6_default_gateway_picks_lowest_metric_non_tun() {
        let sample = "\
Publish  Type      Met  Prefix                    Idx  Gateway/Interface Name
-------  --------  ---  ------------------------  ---  ------------------------
No       Manual    5    ::/0                       99  fe80::1
No       Manual    256  ::/0                       28  fe80::de65:55ff:fe59:a100
No       Manual    100  ::/0                       12  fe80::abcd:1234
No       System    256  ::1/128                     1  Loopback Pseudo-Interface 1
";
        assert_eq!(
            parse_windows_ipv6_default_gateway(sample, 99, None),
            Some(("fe80::abcd:1234".to_string(), 12))
        );
        // 指定首选物理接口时，严格按该接口匹配（避免选到 Hyper-V / 其他网卡）
        assert_eq!(
            parse_windows_ipv6_default_gateway(sample, 99, Some(28)),
            Some(("fe80::de65:55ff:fe59:a100".to_string(), 28))
        );
        assert_eq!(
            parse_windows_ipv6_default_gateway(sample, 99, Some(77)),
            None
        );
        assert_eq!(
            parse_windows_ipv6_default_gateway("No Manual 256 ::1/128 1 lo", 99, None),
            None
        );
    }

    #[test]
    fn partial_install_only_removes_owned_halves_and_keeps_failed_records() {
        let mut journal = WinTunJournal {
            halves: Some(0b0111),
            ..Default::default()
        };
        let mut calls = Vec::new();
        let result = rollback_halves_with(&mut journal, 0b1111, |i, prefix| {
            calls.push(prefix.to_owned());
            anyhow::ensure!(i != 1, "busy");
            Ok(())
        });
        assert!(result.is_err());
        assert_eq!(calls, ["::/1", "128.0.0.0/1", "0.0.0.0/1"]);
        assert_eq!(journal.halves, Some(2));
        rollback_halves_with(&mut journal, 15, |i, _| {
            assert_eq!(i, 1);
            Ok(())
        })
        .unwrap();
        assert_eq!(journal.halves, Some(0));
        let mut legacy: WinTunJournal =
            serde_json::from_str(r#"{"ipv6_routes_installed":true}"#).unwrap();
        rollback_halves_with(&mut legacy, 12, |i, _| {
            assert!(i >= 2);
            Ok(())
        })
        .unwrap();
        assert_eq!(legacy.halves, Some(3));
    }

    #[cfg(windows)]
    #[test]
    fn recovery_lock_protects_a_live_session() {
        let path =
            std::env::temp_dir().join(format!("game-accel-lock-{}.json", std::process::id()));
        let first = lock_journal(&path).unwrap();
        assert!(lock_journal(&path).is_err());
        drop(first);
        drop(lock_journal(&path).unwrap());
        std::fs::remove_file(path.with_extension("lock")).unwrap();
    }

    #[test]
    fn rollback_only_retries_the_failed_routes() {
        let mut pending = vec![1, 2, 3];
        rollback_routes(&mut pending, |id| {
            anyhow::ensure!(*id != 2, "busy");
            Ok(())
        });
        assert_eq!(pending, [2]);
        rollback_routes(&mut pending, |_| Ok(()));
        assert!(pending.is_empty());
    }

    #[test]
    fn win_tun_journal_roundtrips_to_disk() {
        let path = std::env::temp_dir().join(format!(
            "ga-win-tun-journal-test-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let j = WinTunJournal {
            pid: 1234,
            nonce: 7,
            server_v4: vec![Ipv4Addr::new(203, 0, 113, 10)],
            server_v6: vec![Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)],
            ipv6_routes_installed: true,
            tun_if_index: 42,
            phys_v6_if_index: Some(28),
            halves: Some(15),
            ..Default::default()
        };
        write_win_tun_journal(&path, &j).unwrap();
        let loaded = load_win_tun_journal(&path).unwrap();
        assert_eq!(loaded, j);
        assert!(journal_matches_owner(&loaded, &j));
        let newer = WinTunJournal {
            nonce: 8,
            ..j.clone()
        };
        assert!(!journal_matches_owner(&loaded, &newer));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn tun_udp_tx_primary_close_preserves_tunnel_lost() {
        let err = classify_udp_tx_exit(Ok(true));
        assert!(crate::classify(&err).is_tunnel_lost());
        let plain = classify_udp_tx_exit(Ok(false));
        assert!(!crate::classify(&plain).is_tunnel_lost());
    }

    /// 零星的 ICMP 或 10054 错误（少于 `MAX_CONSECUTIVE_RECV_ERRORS`）不得重建直连
    /// UDP 会话；持续的错误串（达到 `MAX_CONSECUTIVE_RECV_ERRORS`）必须结束 `rx_task`，
    /// 即使发送还在刷新 `last_active`。这样紧接着的下一次发送会重建一只新套接字并恢复应答。
    #[tokio::test]
    async fn direct_udp_sporadic_errors_keep_socket_and_sustained_errors_rebuild_and_recover() {
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            while let Ok((n, peer)) = echo.recv_from(&mut buf).await {
                let _ = echo.send_to(&buf[..n], peer).await;
            }
        });

        let router = Arc::new(Router::new(
            RouteModeCell::new(RouteMode::Direct),
            DomesticEgressCell::new(DomesticEgress::Direct),
            CustomRulesCell::empty(),
            RuleData::shared(None),
        ));
        let direct_map: DirectUdpMap = Arc::new(DashMap::new());
        let (out_tx, mut out_rx) = mpsc::channel::<(Bytes, SocketAddr, SocketAddr, bool)>(32);
        let local_src: SocketAddr = "10.0.88.2:55000".parse().unwrap();
        let inject = Arc::new(AtomicU32::new(3));

        // 1. 3 次零星可恢复错误（少于 8 次）加 1 次真实回显：同一只套接字保持活着
        let s1 = get_or_create_direct_udp_session(
            &direct_map,
            &router,
            &out_tx,
            local_src,
            echo_addr,
            None,
            100,
            Some(inject.clone()),
        )
        .unwrap();
        let port1 = s1.socket.local_addr().unwrap().port();
        assert!(matches!(
            protocol::udp::try_send_to(&s1.socket, b"ping-1", echo_addr),
            protocol::udp::TrySend::Sent(6)
        ));
        let (reply1, src1, dst1, _) = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("sporadic errors must not kill direct UDP replies")
            .unwrap();
        assert_eq!(&reply1[..], b"ping-1");
        assert_eq!((src1, dst1), (echo_addr, local_src));

        // 之后的发送仍然复用同一只套接字（零星错误不会重建）。
        let s1_reused = get_or_create_direct_udp_session(
            &direct_map,
            &router,
            &out_tx,
            local_src,
            echo_addr,
            None,
            101,
            Some(inject.clone()),
        )
        .unwrap();
        assert!(Arc::ptr_eq(&s1, &s1_reused));
        assert_eq!(s1_reused.socket.local_addr().unwrap().port(), port1);

        // 2. 连续错误达到 `MAX_CONSECUTIVE_RECV_ERRORS`：
        //    继续发送以刷新 `last_active`，再唤醒 `rx_task` 去撞上这串错误。
        inject.store(
            protocol::udp::MAX_CONSECUTIVE_RECV_ERRORS,
            Ordering::Release,
        );
        let _ = protocol::udp::try_send_to(&s1.socket, b"trigger", echo_addr);
        for _ in 0..100 {
            if !s1.is_alive() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!s1.is_alive(), "sustained recv errors must exit rx_task");

        assert!(
            direct_map.is_empty(),
            "dead session retained until next packet"
        );

        // 3. 紧接着的下一个发出的包必须重建一个全新会话，并恢复应答
        let s2 = get_or_create_direct_udp_session(
            &direct_map,
            &router,
            &out_tx,
            local_src,
            echo_addr,
            None,
            105,
            Some(inject),
        )
        .unwrap();
        assert!(!Arc::ptr_eq(&s1, &s2), "dead session must be replaced");
        assert!(s2.is_alive());
        while out_rx.try_recv().is_ok() {}
        assert!(matches!(
            protocol::udp::try_send_to(&s2.socket, b"ping-recovered", echo_addr),
            protocol::udp::TrySend::Sent(14)
        ));
        let (reply2, _, _, _) = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("rebuilt direct UDP session must restore reply delivery")
            .unwrap();
        assert_eq!(&reply2[..], b"ping-recovered");
        // 接收任务不能强持有会话表，否则取消整个 TUN 时套接字会一直存活。
        let weak = Arc::downgrade(&direct_map);
        drop(direct_map);
        assert!(weak.upgrade().is_none());
        echo_task.abort();
    }
}
