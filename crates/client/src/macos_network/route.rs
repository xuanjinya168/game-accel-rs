//! macOS routing-table mutations, pinned-route recovery journal, and `utun` device lifecycle.

use super::settings;
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::ffi::CString;
use std::fs;
use std::io::{self, Read};
use std::net::IpAddr;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

const TUN_IPV4: std::net::Ipv4Addr = std::net::Ipv4Addr::new(198, 18, 1, 1);
const TUN_PREFIX: u8 = 30;
pub(crate) const TUN_BROADCAST: std::net::Ipv4Addr =
    std::net::Ipv4Addr::from_bits(TUN_IPV4.to_bits() | (u32::MAX >> TUN_PREFIX));

pub(super) const TUN_PREFIXES: [(&str, &str, &str); 4] = [
    ("-inet", "0.0.0.0/1", "1.1.1.1"),
    ("-inet", "128.0.0.0/1", "203.0.113.9"),
    ("-inet6", "::/1", "2001:db8::9"),
    ("-inet6", "8000::/1", "9000::9"),
];

const ROUTE_COMMAND_TIMEOUT: Duration = Duration::from_secs(5);

fn route(args: &[&str]) -> Result<String> {
    #[cfg(test)]
    {
        if let Some(result) = tests::mock_route(args) {
            return result;
        }
        ensure!(
            args.get(1) == Some(&"get"),
            "unit tests require a mock for route mutations"
        );
    }
    let mut child = Command::new("/sbin/route")
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .context("无法运行 macOS route")?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_task = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stdout_pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        buf
    });
    let stderr_task = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stderr_pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        buf
    });
    let deadline = std::time::Instant::now() + ROUTE_COMMAND_TIMEOUT;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if std::time::Instant::now() >= deadline {
            if let Ok(pgid) = libc::pid_t::try_from(child.id()) {
                unsafe {
                    libc::killpg(pgid, libc::SIGKILL);
                }
            } else {
                let _ = child.kill();
            }
            let _ = child.wait();
            let _ = stdout_task.join();
            let _ = stderr_task.join();
            bail!(
                "macOS route {} 执行超时（超过 {} 秒）",
                args.join(" "),
                ROUTE_COMMAND_TIMEOUT.as_secs()
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let stdout = stdout_task.join().unwrap_or_default();
    let stderr = stderr_task.join().unwrap_or_default();
    parse_route_output(
        args,
        std::process::Output {
            status,
            stdout,
            stderr,
        },
    )
}

fn parse_route_output(args: &[&str], result: std::process::Output) -> Result<String> {
    let diagnostic = String::from_utf8_lossy(&result.stderr);
    // Darwin route get may report a routing-socket failure with exit status zero.
    ensure!(
        result.status.success() && diagnostic.trim().is_empty(),
        "macOS route {} ({}): {}",
        args.join(" "),
        result.status,
        diagnostic.trim()
    );
    let output = String::from_utf8(result.stdout)?;
    if args.get(1) == Some(&"get") {
        ensure!(
            get_field(&output, "destination:").is_some() && get_field(&output, "flags:").is_some(),
            "macOS route {} 返回了不完整的路由信息",
            args.join(" ")
        );
    }
    Ok(output)
}

fn get_field<'a>(output: &'a str, field: &str) -> Option<&'a str> {
    output
        .lines()
        .find_map(|line| line.trim().strip_prefix(field))
        .map(str::trim)
}

fn route_get(destination: &str, ipv6: bool) -> Result<String> {
    route(&[
        "-n",
        "get",
        if ipv6 { "-inet6" } else { "-inet" },
        destination,
    ])
}

fn route_interface(destination: &str, ipv6: bool) -> Result<String> {
    let info = route_get(destination, ipv6)?;
    Ok(get_field(&info, "interface:")
        .context("未找到 macOS 出口网卡")?
        .to_owned())
}

fn interface_index(name: &str) -> Result<u32> {
    let name = CString::new(name)?;
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    ensure!(index != 0, "macOS 出口网卡已失效");
    Ok(index)
}

pub(super) struct PhysicalGateway {
    interface: String,
    index: u32,
    gateway: String,
}

fn physical_gateway(ipv6: bool) -> Result<PhysicalGateway> {
    let info = route_get("default", ipv6)?;
    let interface = get_field(&info, "interface:").context("找不到物理出口")?;
    let gateway = get_field(&info, "gateway:").context("找不到物理网关")?;
    ensure!(!interface.starts_with("utun"), "默认路由已由其他 VPN 接管");
    Ok(PhysicalGateway {
        index: interface_index(interface)?,
        interface: interface.to_owned(),
        gateway: gateway.to_owned(),
    })
}

pub(super) fn physical_interfaces() -> Result<(PhysicalGateway, Option<PhysicalGateway>)> {
    // A VPN can capture traffic using two /1 prefixes while leaving default intact.
    for (_, _, probe) in TUN_PREFIXES {
        match route_interface(probe, probe.contains(':')) {
            Ok(interface) => ensure!(
                !interface.starts_with("utun"),
                "当前有其他 VPN 正在接管流量，请先断开它再启动 GameAccel TUN"
            ),
            Err(error) if probe.contains(':') && error.to_string().contains("not in table") => (),
            Err(error) => return Err(error),
        }
    }
    let ipv6 = match physical_gateway(true) {
        Ok(gateway) => Some(gateway),
        Err(error) if error.to_string().contains("not in table") => None,
        Err(error) => return Err(error),
    };
    Ok((physical_gateway(false)?, ipv6))
}

struct Routes {
    interface: String,
    prefixes: Vec<(&'static str, &'static str)>,
}

pub(super) fn owns_tun_prefix(family: &str, prefix: &str, interface: &str) -> Result<bool> {
    let info = route(&["-n", "get", family, "-net", prefix])?;
    let destination = get_field(&info, "destination:");
    let network = prefix.trim_end_matches("/1");
    let mask = if family == "-inet" {
        "128.0.0.0"
    } else {
        "8000::"
    };
    Ok(
        (destination == Some(network) || (destination == Some("default") && network == "0.0.0.0"))
            && get_field(&info, "mask:") == Some(mask)
            && get_field(&info, "interface:") == Some(interface)
            && get_field(&info, "flags:")
                .is_some_and(|flags| flags.contains("STATIC") && !flags.contains("IFSCOPE")),
    )
}

#[derive(Serialize, Deserialize)]
struct PinnedRoute {
    #[serde(alias = "server")]
    destination: IpAddr,
    gateway: String,
    interface: String,
    #[serde(default)]
    scoped_half: bool,
}

impl PinnedRoute {
    fn command(&self, action: &str) -> Result<String> {
        let family = if self.destination.is_ipv6() {
            "-inet6"
        } else {
            "-inet"
        };
        let target = if self.scoped_half {
            format!("{}/1", self.destination)
        } else {
            self.destination.to_string()
        };
        let mut args = vec!["-n", action, family];
        if self.scoped_half {
            args.extend(["-net", "-ifscope", &self.interface]);
        } else {
            args.push("-host");
        }
        args.push(&target);
        if action != "get" {
            args.push(&self.gateway);
        }
        route(&args)
    }

    fn matches(&self, info: &str) -> bool {
        let flags = get_field(info, "flags:").unwrap_or_default();
        let destination_matches = match get_field(info, "destination:") {
            Some("default") => self.destination.is_unspecified(),
            Some(ip) => ip.parse::<IpAddr>().ok() == Some(self.destination),
            None => false,
        };
        let prefix_matches = if self.scoped_half {
            let mask = if self.destination.is_ipv6() {
                "8000::"
            } else {
                "128.0.0.0"
            };
            flags.contains("IFSCOPE") && get_field(info, "mask:") == Some(mask)
        } else {
            flags.contains("HOST")
        };
        destination_matches
            && prefix_matches
            && flags.contains("STATIC")
            && get_field(info, "gateway:") == Some(&self.gateway)
            && get_field(info, "interface:") == Some(&self.interface)
    }
}

pub(super) fn restore_pinned_routes(path: &Path) -> Result<()> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    let mut entries: Vec<PinnedRoute> = serde_json::from_slice(&bytes)?;
    while let Some(entry) = entries.last() {
        // A detached interface takes its scoped routes with it.
        if !entry.scoped_half || interface_index(&entry.interface).is_ok() {
            match entry.command("get") {
                Ok(info) if entry.matches(&info) => {
                    entry.command("delete")?;
                }
                Ok(_) => (),
                Err(error) if error.to_string().contains("not in table") => (),
                Err(error) => return Err(error),
            }
        }
        entries.pop();
        // Never revisit a completed entry if a subsequent deletion needs a retry.
        if !entries.is_empty() {
            settings::write_journal(path, &serde_json::to_vec(&entries)?)?;
        }
    }
    fs::remove_file(path)?;
    Ok(())
}

struct NodeRoutes(PathBuf);

impl NodeRoutes {
    fn add(&self, pinned: &mut Vec<PinnedRoute>, entry: PinnedRoute) -> Result<()> {
        match entry.command("get") {
            Ok(info) if entry.matches(&info) => return Ok(()),
            Ok(_) => (),
            Err(error) if error.to_string().contains("not in table") => (),
            Err(error) => return Err(error),
        }
        pinned.push(entry);
        settings::write_journal(&self.0, &serde_json::to_vec(pinned)?)?;
        if let Err(error) = pinned.last().unwrap().command("add") {
            pinned.pop();
            settings::write_journal(&self.0, &serde_json::to_vec(pinned)?)?;
            return Err(error);
        }
        Ok(())
    }
}

impl Drop for NodeRoutes {
    fn drop(&mut self) {
        let _ = restore_pinned_routes(&self.0);
    }
}

impl Routes {
    fn add(&mut self, family: &'static str, prefix: &'static str) -> Result<()> {
        route(&[
            "-n",
            "add",
            family,
            "-net",
            prefix,
            "-interface",
            &self.interface,
        ])?;
        self.prefixes.push((family, prefix));
        Ok(())
    }

    fn clear(&mut self) -> Result<()> {
        let mut failed = Vec::new();
        let mut remaining = Vec::new();
        for (family, prefix) in self.prefixes.drain(..).rev() {
            let result = owns_tun_prefix(family, prefix, &self.interface).and_then(|ours| {
                if ours {
                    route(&[
                        "-n",
                        "delete",
                        family,
                        "-net",
                        prefix,
                        "-interface",
                        &self.interface,
                    ])?;
                }
                Ok(())
            });
            if let Err(error) = result
                && !error.to_string().contains("not in table")
            {
                failed.push(error.to_string());
                remaining.push((family, prefix));
            }
        }
        remaining.reverse();
        self.prefixes = remaining;
        ensure!(
            failed.is_empty(),
            "撤销 macOS 路由失败：{}",
            failed.join("；")
        );
        Ok(())
    }
}

impl Drop for Routes {
    fn drop(&mut self) {
        let _ = self.clear();
    }
}

pub(super) struct Tun {
    dns: settings::TemporaryDns,
    routes: Routes,
    nodes: NodeRoutes,
    pub(super) device: tun_rs::SyncDevice,
    pub(super) ipv4: u32,
    pub(super) ipv6: Option<u32>,
}

impl Tun {
    pub(super) fn start(servers: &[IpAddr], mtu: u16, route_journal: PathBuf) -> Result<Self> {
        ensure!(
            !servers.is_empty() && servers.len() <= 2 && (1280..=9000).contains(&mtu),
            "TUN 请求无效"
        );
        let (physical4, physical6) = physical_interfaces()?;
        let nodes = NodeRoutes(route_journal);
        let mut pinned = Vec::new();
        for server in servers
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
        {
            if server.is_loopback() {
                continue;
            }
            let address = server.to_string();
            let info = route_get(&address, server.is_ipv6())?;
            let interface = get_field(&info, "interface:").context("找不到节点出口")?;
            ensure!(!interface.starts_with("utun"), "节点流量已被其他 VPN 接管");
            if get_field(&info, "flags:")
                .is_some_and(|flags| flags.contains("HOST") && flags.contains("STATIC"))
            {
                continue;
            }
            if let Some(gateway) = get_field(&info, "gateway:")
                && gateway
                    .split('%')
                    .next()
                    .is_some_and(|ip| ip.parse::<IpAddr>().is_ok())
            {
                nodes.add(
                    &mut pinned,
                    PinnedRoute {
                        destination: server,
                        gateway: gateway.to_owned(),
                        interface: interface.to_owned(),
                        scoped_half: false,
                    },
                )?;
            }
        }
        let device = tun_rs::DeviceBuilder::new()
            .associate_route(false)
            .ipv4(
                TUN_IPV4,
                TUN_PREFIX,
                Some(std::net::Ipv4Addr::new(198, 18, 1, 2)),
            )
            .ipv6("fd57:4741:434c::1", 64)
            .mtu(mtu)
            .build_sync()
            .context("创建 macOS utun 设备失败")?;
        let name = device.name()?;
        let mut routes = Routes {
            interface: name.clone(),
            prefixes: Vec::new(),
        };
        for (family, prefix, probe) in TUN_PREFIXES {
            routes.add(family, prefix)?;
            let physical = if family == "-inet" {
                Some(&physical4)
            } else {
                physical6.as_ref()
            };
            if let Some(egress) = physical {
                let interface = egress.interface.as_str();
                let gateway = egress.gateway.as_str();
                nodes.add(
                    &mut pinned,
                    PinnedRoute {
                        destination: prefix.trim_end_matches("/1").parse()?,
                        gateway: gateway.to_owned(),
                        interface: interface.to_owned(),
                        scoped_half: true,
                    },
                )?;
                let scoped = route(&["-n", "get", family, "-ifscope", interface, probe])?;
                ensure!(
                    get_field(&scoped, "interface:") == Some(interface),
                    "{probe} 无法通过绑定的物理网卡直连"
                );
            }
            // An existing node host route legitimately wins over the half-default.
            if !servers.contains(&probe.parse::<IpAddr>()?) {
                ensure!(
                    route_interface(probe, family == "-inet6")? == name,
                    "{probe} 的 macOS TUN 路由未生效"
                );
            }
        }
        for server in servers.iter().filter(|ip| !ip.is_loopback()) {
            ensure!(
                route_interface(&server.to_string(), server.is_ipv6())? != name,
                "远端节点路由会回到 TUN"
            );
        }
        let dns = settings::TemporaryDns::install(&name)?;
        Ok(Self {
            dns,
            routes,
            nodes,
            device,
            ipv4: physical4.index,
            ipv6: physical6.map(|gateway| gateway.index),
        })
    }

    pub(super) fn finish(self) -> Result<()> {
        let Self {
            dns,
            mut routes,
            nodes,
            device,
            ..
        } = self;
        drop(dns);
        let restore = routes.clear();
        drop(device);
        restore.and(restore_pinned_routes(&nodes.0))
    }
}

#[cfg(test)]
mod tests {
    use super::super::ipc::SocketDirectory;
    use super::*;
    use anyhow::anyhow;

    // The helper runs synchronously. Isolating scripts by thread allows parallel tests
    // to verify real journal writes and cleanup ordering without changing host routes.
    type RouteStep = (String, Result<String>);
    thread_local! {
        static COMMANDS: std::cell::RefCell<Option<std::collections::VecDeque<RouteStep>>> = const { std::cell::RefCell::new(None) };
    }

    pub(super) fn mock_route(args: &[&str]) -> Option<Result<String>> {
        COMMANDS.with_borrow_mut(|commands| {
            let commands = commands.as_mut()?;
            let actual = args.join(" ");
            Some(match commands.pop_front() {
                Some((expected, result)) if expected == actual => result,
                Some((expected, _)) => panic!("expected {expected}, got {actual}"),
                None => Err(anyhow!("unexpected route command: {actual}")),
            })
        })
    }

    fn scripted(steps: Vec<RouteStep>, run: impl FnOnce()) {
        COMMANDS.set(Some(steps.into()));
        run();
        assert!(COMMANDS.take().unwrap().is_empty(), "unused route commands");
    }

    #[test]
    fn capture_routes_only_delete_owned_unscoped_halves() {
        for (family, prefix, _) in TUN_PREFIXES {
            let network = prefix.trim_end_matches("/1");
            let dest = if network == "0.0.0.0" {
                "default"
            } else {
                network
            };
            let mask = if family == "-inet" {
                "128.0.0.0"
            } else {
                "8000::"
            };
            let owned = format!(
                "destination: {dest}\nmask: {mask}\ninterface: utun4\nflags: <UP,DONE,STATIC,PRCLONING>"
            );
            for (info, delete) in [
                (owned.clone(), true),
                (owned.replace("utun4", "utun5"), false),
                (owned.replace("STATIC", "STATIC,IFSCOPE"), false),
                (
                    owned.replace(&format!("mask: {mask}"), "mask: default"),
                    false,
                ),
                (owned.replace("STATIC", "HOST"), false),
            ] {
                let mut steps = vec![(format!("-n get {family} -net {prefix}"), Ok(info))];
                if delete {
                    steps.push((
                        format!("-n delete {family} -net {prefix} -interface utun4"),
                        Ok(String::new()),
                    ));
                }
                scripted(steps, || {
                    let mut routes = Routes {
                        interface: "utun4".into(),
                        prefixes: vec![(family, prefix)],
                    };
                    routes.clear().unwrap();
                    assert!(routes.prefixes.is_empty());
                });
            }
        }
    }

    #[test]
    fn partial_install_and_failed_recovery_preserve_the_journal() {
        let dir = SocketDirectory::create().unwrap();
        let path = dir.0.join("routes.json");
        let make_entry = |ip: &str| PinnedRoute {
            destination: ip.parse().unwrap(),
            gateway: "192.0.2.1".into(),
            interface: "lo0".into(),
            scoped_half: false,
        };
        let get = |addr| format!("-n get -inet -host {addr}");
        let change = |action, addr| format!("-n {action} -inet -host {addr} 192.0.2.1");
        let a = "192.0.2.2";
        let b = "192.0.2.3";
        let owned = format!(
            "destination: {a}\ngateway: 192.0.2.1\ninterface: lo0\nflags: <UP,STATIC,HOST>"
        );
        scripted(
            vec![
                (get(a), Err(anyhow!("not in table"))),
                (change("add", a), Ok(String::new())),
                (get(b), Err(anyhow!("not in table"))),
                (change("add", b), Err(anyhow!("add failed"))),
                (get(a), Ok(owned.clone())),
                (change("delete", a), Err(anyhow!("delete failed"))),
            ],
            || {
                let guard = NodeRoutes(path.clone());
                let mut entries = Vec::new();
                guard.add(&mut entries, make_entry(a)).unwrap();
                assert!(guard.add(&mut entries, make_entry(b)).is_err());
                drop(guard);
                let saved: Vec<PinnedRoute> =
                    serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
                assert_eq!(saved.len(), 1);
                assert_eq!(saved[0].destination, make_entry(a).destination);
            },
        );
        scripted(
            vec![(get(a), Err(anyhow!("routing socket read failed")))],
            || {
                assert!(restore_pinned_routes(&path).is_err());
                assert!(path.exists());
            },
        );
        scripted(
            vec![
                (get(a), Ok(owned)),
                (change("delete", a), Ok(String::new())),
            ],
            || {
                restore_pinned_routes(&path).unwrap();
                assert!(!path.exists());
                restore_pinned_routes(&path).unwrap();
            },
        );
    }

    #[test]
    fn resumed_recovery_skips_completed_and_replaced_scoped_routes() {
        let dir = SocketDirectory::create().unwrap();
        let path = dir.0.join("routes.json");
        let entry = |address: &str| PinnedRoute {
            destination: address.parse().unwrap(),
            gateway: "fe80::1%lo0".into(),
            interface: "lo0".into(),
            scoped_half: true,
        };
        fs::write(
            &path,
            serde_json::to_vec(&[entry("::"), entry("8000::")]).unwrap(),
        )
        .unwrap();
        let observed = |destination| {
            format!(
                "destination: {destination}\nmask: 8000::\ngateway: fe80::1%lo0\ninterface: lo0\nflags: <UP,STATIC,GATEWAY,IFSCOPE>"
            )
        };
        scripted(
            vec![
                (
                    "-n get -inet6 -net -ifscope lo0 8000::/1".into(),
                    Ok(observed("8000::")),
                ),
                (
                    "-n delete -inet6 -net -ifscope lo0 8000::/1 fe80::1%lo0".into(),
                    Ok(String::new()),
                ),
                (
                    "-n get -inet6 -net -ifscope lo0 ::/1".into(),
                    Err(anyhow!("routing socket unavailable")),
                ),
            ],
            || {
                assert!(restore_pinned_routes(&path).is_err());
            },
        );
        let saved: Vec<PinnedRoute> = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].destination, entry("::").destination);
        scripted(
            vec![(
                "-n get -inet6 -net -ifscope lo0 ::/1".into(),
                Ok(observed("::").replace("interface: lo0", "interface: en1")),
            )],
            || {
                restore_pinned_routes(&path).unwrap();
                assert!(!path.exists());
            },
        );
    }

    #[test]
    fn legacy_recovery_skips_route_after_gateway_replacement() {
        let dir = SocketDirectory::create().unwrap();
        let path = dir.0.join("routes.json");
        fs::write(
            &path,
            r#"[{"server":"203.0.113.5","gateway":"192.0.2.1","interface":"lo0"}]"#,
        )
        .unwrap();
        scripted(
            vec![(
                "-n get -inet -host 203.0.113.5".into(),
                Ok("destination: 203.0.113.5\ngateway: 192.0.2.10\ninterface: lo0\nflags: <UP,HOST,STATIC>".into()),
            )],
            || {
                restore_pinned_routes(&path).unwrap();
                assert!(!path.exists());
            },
        );
    }

    #[test]
    fn route_get_rejects_zero_exit_with_diagnostic_or_missing_record() {
        use std::os::unix::process::ExitStatusExt;
        for diagnostic in [
            "route: writing to routing socket: not in table",
            "read from routing socket",
            "",
        ] {
            let output = std::process::Output {
                status: std::process::ExitStatus::from_raw(0),
                stdout: Vec::new(),
                stderr: diagnostic.as_bytes().to_vec(),
            };
            assert!(parse_route_output(&["-n", "get"], output).is_err());
        }
    }

    #[test]
    fn scoped_cleanup_requires_matching_prefix_scope_and_gateway() {
        let entry = PinnedRoute {
            destination: "0.0.0.0".parse().unwrap(),
            gateway: "192.168.1.1".into(),
            interface: "en1".into(),
            scoped_half: true,
        };
        let route = "destination: default\nmask: 128.0.0.0\ngateway: 192.168.1.1\ninterface: en1\nflags: <UP,GATEWAY,STATIC,IFSCOPE>";
        assert!(entry.matches(route));
        assert!(!entry.matches(&route.replace(",IFSCOPE", "")));
        assert!(!entry.matches(&route.replace("128.0.0.0", "default")));
        assert!(!entry.matches(&route.replace("192.168.1.1", "192.168.2.1")));
        let legacy: PinnedRoute = serde_json::from_str(
            r#"{"server":"1.2.3.4","gateway":"192.168.1.1","interface":"en1"}"#,
        )
        .unwrap();
        assert!(!legacy.scoped_half);
    }

    #[test]
    fn tun_subnet_uses_its_own_directed_broadcast() {
        assert_eq!(TUN_BROADCAST, std::net::Ipv4Addr::new(198, 18, 1, 3));
    }
}
