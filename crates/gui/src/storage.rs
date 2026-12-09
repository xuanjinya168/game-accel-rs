use crate::theme::ThemeMode;
pub use client::rules::{CustomRule, CustomRuleAction, RouteMode};
use protocol::share::NodeProfile;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};

/// 当前 `AppConfig` 结构版本，用于受控的向后兼容迁移。
pub const CURRENT_SCHEMA_VERSION: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProxyMode {
    Tun,
    SystemProxy,
    Manual,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum TrayStyle {
    #[default]
    Panel,
    Menu,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum PillLightStyle {
    Off,
    #[default]
    Glow,
    Ripple,
    Orbit,
    Bars,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubscriptionEntry {
    pub name: String,
    pub url: String,
    pub last_updated: Option<String>,
    #[serde(default)]
    pub expire_at: Option<String>,
    #[serde(default)]
    pub traffic_used_gb: Option<f64>,
    #[serde(default)]
    pub traffic_limit_gb: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminServerProfile {
    pub id: String,
    pub name: String,
    pub base_url: String,
    #[serde(default = "default_true")]
    pub via_tunnel: bool,
    #[serde(default = "default_admin_user")]
    pub username: String,
}

fn default_true() -> bool {
    true
}

fn default_admin_user() -> String {
    "admin".to_string()
}

impl AdminServerProfile {
    pub fn default_tunnel() -> Self {
        Self {
            id: "default-tunnel".to_string(),
            name: "当前加密隧道服务端".to_string(),
            base_url: "http://198.18.0.1".to_string(),
            via_tunnel: true,
            username: "admin".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    /// 配置文件结构版本（老版本缺省为 0，启动时自动迁移至 `CURRENT_SCHEMA_VERSION`）。
    #[serde(default)]
    pub schema_version: u32,
    pub nodes: Vec<NodeProfile>,
    pub active_node_id: String,
    #[serde(default)]
    pub subscriptions: Vec<SubscriptionEntry>,
    pub proxy_mode: ProxyMode,
    pub listen_addr: String,
    pub theme_mode: ThemeMode,
    #[serde(default = "default_true")]
    pub show_admin_menu: bool,
    #[serde(default)]
    pub admin_servers: Vec<AdminServerProfile>,
    #[serde(default)]
    pub active_admin_server_id: String,
    /// 分流：规则（中国直连）、双节点（中国走国内节点）、全局或直连。
    #[serde(default)]
    pub route_mode: RouteMode,
    /// `route_mode == RouteMode::Dual` 时选用的国内出口节点 ID。
    #[serde(default)]
    pub domestic_node_id: Option<String>,
    /// 最高优先级的用户自定义分流规则（压过内置名单，可热更新）。
    #[serde(default)]
    pub custom_rules: Vec<CustomRule>,
    /// 托盘右键行为：浮动弹层，或原生右键菜单。
    #[serde(default)]
    pub tray_style: TrayStyle,
    /// 桌面浮动迷你速度胶囊是否可见。
    #[serde(default)]
    pub show_floating_pill: bool,
    #[serde(default)]
    pub floating_pill_light: PillLightStyle,
    /// 保存的浮动速度胶囊逻辑屏幕位置 `[x, y]`。
    #[serde(default)]
    pub floating_pill_pos: Option<[f32; 2]>,
    /// 浮动速度卡片始终置顶。
    #[serde(default = "default_true")]
    pub floating_pill_always_on_top: bool,
    /// 另一个应用全屏时自动藏起浮动速度卡片。
    #[serde(default = "default_true")]
    pub floating_pill_hide_fullscreen: bool,
    /// 停靠到屏幕边缘时自动把浮动速度卡片收进去。
    #[serde(default)]
    pub floating_pill_edge_hide: bool,
    /// 锁定浮动速度卡片的位置，避免误拖。
    #[serde(default)]
    pub floating_pill_locked: bool,
    /// 自动到 GitHub Releases 检查有没有新版本。
    #[serde(default = "default_true")]
    pub auto_check_update: bool,
    /// 用户登录时自动启动 GameAccel。
    #[serde(default)]
    pub auto_launch: bool,
    /// 通过 `--autostart` 启动时自动开始加速。
    #[serde(default)]
    pub auto_connect_on_start: bool,
    /// 系统代理模式连接期间，周期性核对操作系统的系统代理设置，
    /// 被别的应用改掉就重新写上。
    #[serde(default)]
    pub proxy_guard: bool,
    /// 仅 macOS：在顶部菜单栏状态图标旁边显示紧凑的实时上下行速度。
    #[serde(default = "default_true")]
    pub macos_menubar_speed: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        let default_srv = AdminServerProfile::default_tunnel();
        let active_admin_server_id = default_srv.id.clone();
        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            active_node_id: String::new(),
            nodes: Vec::new(),
            subscriptions: Vec::new(),
            // 不需要管理员权限就能用；选了 TUN 再要提升权限。
            #[cfg(not(target_os = "macos"))]
            proxy_mode: ProxyMode::SystemProxy,
            #[cfg(target_os = "macos")]
            proxy_mode: ProxyMode::Manual,
            listen_addr: "127.0.0.1:1080".to_string(),
            theme_mode: ThemeMode::Light,
            show_admin_menu: true,
            admin_servers: vec![default_srv],
            active_admin_server_id,
            route_mode: RouteMode::default(),
            domestic_node_id: None,
            custom_rules: Vec::new(),
            #[cfg(target_os = "macos")]
            tray_style: TrayStyle::Menu,
            #[cfg(not(target_os = "macos"))]
            tray_style: TrayStyle::default(),
            show_floating_pill: false,
            floating_pill_light: PillLightStyle::default(),
            floating_pill_pos: None,
            floating_pill_always_on_top: true,
            floating_pill_hide_fullscreen: true,
            floating_pill_edge_hide: false,
            floating_pill_locked: false,
            auto_check_update: true,
            auto_launch: false,
            auto_connect_on_start: false,
            proxy_guard: false,
            macos_menubar_speed: true,
        }
    }
}

impl AppConfig {
    pub fn active_node(&self) -> Option<&NodeProfile> {
        self.nodes
            .iter()
            .find(|n| n.id == self.active_node_id)
            .or_else(|| self.nodes.first())
    }

    /// `RouteMode::Dual` 选用的国内出口节点（节点池里的任意一个）。
    pub fn domestic_node(&self) -> Option<&NodeProfile> {
        let id = self.domestic_node_id.as_deref()?;
        self.nodes.iter().find(|n| n.id == id)
    }

    pub fn ensure_default_admin_server(&mut self) {
        if self.admin_servers.is_empty() {
            let s = AdminServerProfile::default_tunnel();
            self.active_admin_server_id = s.id.clone();
            self.admin_servers.push(s);
        } else if !self
            .admin_servers
            .iter()
            .any(|s| s.id == self.active_admin_server_id)
        {
            self.active_admin_server_id = self.admin_servers[0].id.clone();
        }
    }

    pub fn active_admin_server(&self) -> Option<&AdminServerProfile> {
        self.admin_servers
            .iter()
            .find(|s| s.id == self.active_admin_server_id)
            .or_else(|| self.admin_servers.first())
    }

    pub fn active_admin_server_mut(&mut self) -> &mut AdminServerProfile {
        self.ensure_default_admin_server();
        let idx = self
            .admin_servers
            .iter()
            .position(|s| s.id == self.active_admin_server_id)
            .unwrap_or(0);
        &mut self.admin_servers[idx]
    }
}

/// 旧的 v0.1 单节点配置，用来自动迁移。
#[derive(Deserialize)]
struct LegacyConfigV1 {
    server_addr: String,
    server_name: String,
    listen_addr: String,
    token: String,
    game_dup: bool,
    auto_sys_proxy: bool,
    #[serde(default)]
    enable_tun: bool,
    insecure: bool,
    theme_mode: ThemeMode,
}

pub fn config_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    if let Some(base) = std::env::var_os("HOME") {
        return PathBuf::from(base).join("Library/Application Support/GameAccel");
    }
    let base = std::env::var("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."));
    base.join("game-accel")
}

pub fn config_path() -> PathBuf {
    config_dir().join("config.json")
}

/// 按版本号将老配置平滑迁移到最新结构；返回是否发生了需要落盘的改动。
fn migrate_config(cfg: &mut AppConfig) -> bool {
    let mut changed = false;

    if !cfg.nodes.is_empty() && cfg.active_node().is_none() {
        cfg.active_node_id = cfg.nodes[0].id.clone();
        changed = true;
    }

    let prev_admin_len = cfg.admin_servers.len();
    let prev_active_admin = cfg.active_admin_server_id.clone();
    cfg.ensure_default_admin_server();
    if cfg.admin_servers.len() != prev_admin_len || cfg.active_admin_server_id != prev_active_admin
    {
        changed = true;
    }

    if cfg.schema_version < 2 {
        // v2：将历史默认的 `http://panel.gacl.local` 隧道面板地址升级为免 DNS 的 `http://198.18.0.1`
        for srv in &mut cfg.admin_servers {
            if srv.via_tunnel
                && srv
                    .base_url
                    .trim()
                    .eq_ignore_ascii_case("http://panel.gacl.local")
            {
                srv.base_url = "http://198.18.0.1".to_string();
            }
        }
        cfg.schema_version = CURRENT_SCHEMA_VERSION;
        changed = true;
    }

    // macOS 上自定义托盘面板看不见视口外面的点击。
    #[cfg(target_os = "macos")]
    if cfg.tray_style == TrayStyle::Panel {
        cfg.tray_style = TrayStyle::Menu;
        changed = true;
    }

    changed
}

/// 将损坏的配置文件备份为同目录的 `config.json.corrupt.<时间戳>`，避免下次保存覆盖原有数据。
fn backup_corrupt_config(path: &Path) -> Option<PathBuf> {
    let parent = path.parent()?;
    let base_name = path.file_name()?.to_string_lossy();
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S").to_string();
    let mut backup = parent.join(format!("{base_name}.corrupt.{stamp}"));
    let mut suffix = 1u32;
    while backup.exists() {
        backup = parent.join(format!("{base_name}.corrupt.{stamp}.{suffix}"));
        suffix += 1;
    }
    if std::fs::rename(path, &backup).is_ok() {
        return Some(backup);
    }
    if std::fs::copy(path, &backup).is_ok() {
        return Some(backup);
    }
    None
}

pub fn load_config_from_with_notice(path: &Path) -> (AppConfig, Option<String>) {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return (AppConfig::default(), None);
        }
        Err(err) => {
            let msg = format!("读取配置文件失败（{err}），已临时使用默认配置");
            crate::logger::log_line("WARN", &msg);
            return (AppConfig::default(), Some(msg));
        }
    };

    if let Ok(mut cfg) = serde_json::from_str::<AppConfig>(&text) {
        if migrate_config(&mut cfg)
            && let Err(err) = save_config_to(path, &cfg)
        {
            crate::logger::log_line("WARN", &format!("写回迁移后的配置失败: {err}"));
        }
        return (cfg, None);
    }

    // 从 v0.1 单节点配置无缝迁移
    if let Ok(old) = serde_json::from_str::<LegacyConfigV1>(&text) {
        let node = NodeProfile {
            id: "migrated-default".to_string(),
            name: format!("默认节点 ({})", old.server_name),
            server: old.server_addr,
            sni: old.server_name,
            token: old.token,
            protocol: protocol::share::NodeProtocol::Gacl,
            game_dup: old.game_dup,
            insecure: old.insecure,
            brutal_mbps: 0,
            source: None,
        };
        let proxy_mode = if old.enable_tun {
            ProxyMode::Tun
        } else if old.auto_sys_proxy {
            ProxyMode::SystemProxy
        } else {
            ProxyMode::Manual
        };
        let mut migrated = AppConfig {
            schema_version: CURRENT_SCHEMA_VERSION,
            active_node_id: node.id.clone(),
            nodes: vec![node],
            proxy_mode,
            listen_addr: old.listen_addr,
            theme_mode: old.theme_mode,
            show_admin_menu: false,
            ..AppConfig::default()
        };
        migrate_config(&mut migrated);
        if let Err(err) = save_config_to(path, &migrated) {
            crate::logger::log_line("WARN", &format!("保存 v0.1 迁移配置失败: {err}"));
        }
        return (migrated, None);
    }

    let notice = match backup_corrupt_config(path) {
        Some(backup) => format!(
            "配置文件已损坏，原文件已备份至 {}，当前已恢复默认配置",
            backup.display()
        ),
        None => "配置文件已损坏且备份失败，当前已恢复默认配置".to_string(),
    };
    crate::logger::log_line("WARN", &notice);
    (AppConfig::default(), Some(notice))
}

pub fn load_config_with_notice() -> (AppConfig, Option<String>) {
    load_config_from_with_notice(&config_path())
}

pub fn save_config_to(path: &Path, cfg: &AppConfig) -> std::io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        std::fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    let text = serde_json::to_string_pretty(cfg)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let tmp = path.with_extension("json.tmp");
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    {
        let mut file = opts.open(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
        }
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

pub fn save_config(cfg: &AppConfig) {
    if let Err(err) = save_config_to(&config_path(), cfg) {
        crate::logger::log_line("WARN", &format!("保存配置失败: {err}"));
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_speed(bytes_per_sec: f64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    if bytes_per_sec >= MB {
        format!("{:.2} MB/s", bytes_per_sec / MB)
    } else if bytes_per_sec >= KB {
        format!("{:.1} KB/s", bytes_per_sec / KB)
    } else {
        format!("{:.0} B/s", bytes_per_sec)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AdminServerProfile, AppConfig, CURRENT_SCHEMA_VERSION, PillLightStyle, ProxyMode,
        load_config_from_with_notice, save_config_to,
    };
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn unique_temp_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("ga-storage-test-{tag}-{}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn pill_light_style_off_serde_and_default() {
        assert_eq!(PillLightStyle::default(), PillLightStyle::Glow);
        let json = serde_json::to_string(&PillLightStyle::Off).unwrap();
        assert_eq!(json, "\"Off\"");
        let parsed: PillLightStyle = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, PillLightStyle::Off);
    }

    #[test]
    fn legacy_admin_server_config_roundtrips_and_active_mut_recovers_default() {
        let mut cfg = AppConfig::default();
        cfg.admin_servers.clear();
        cfg.active_admin_server_id.clear();
        let active = cfg.active_admin_server_mut();
        assert_eq!(active.base_url, "http://198.18.0.1");
        active.base_url = "https://panel.example.com:8443".to_string();

        let json = serde_json::to_string(&cfg).unwrap();
        let mut parsed: AppConfig = serde_json::from_str(&json).unwrap();
        parsed.ensure_default_admin_server();
        assert_eq!(
            parsed.active_admin_server().unwrap().base_url,
            "https://panel.example.com:8443"
        );
    }

    #[test]
    fn save_config_to_writes_atomically_without_leaving_tmp_file() {
        let dir = unique_temp_dir("atomic");
        let path = dir.join("config.json");
        let cfg = AppConfig {
            listen_addr: "127.0.0.1:2080".to_string(),
            ..AppConfig::default()
        };

        save_config_to(&path, &cfg).unwrap();
        assert!(path.exists());
        assert!(!path.with_extension("json.tmp").exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let (loaded, notice) = load_config_from_with_notice(&path);
        assert!(notice.is_none());
        assert_eq!(loaded.listen_addr, "127.0.0.1:2080");
        assert_eq!(loaded.schema_version, CURRENT_SCHEMA_VERSION);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_config_backs_up_corrupt_json_and_emits_notice() {
        let dir = unique_temp_dir("corrupt");
        let path = dir.join("config.json");
        std::fs::write(&path, "{ broken json !!!").unwrap();

        let (loaded, notice) = load_config_from_with_notice(&path);
        assert_eq!(loaded.schema_version, CURRENT_SCHEMA_VERSION);
        let notice = notice.expect("corrupt config should emit user notice");
        assert!(notice.contains("备份"), "unexpected notice: {notice}");

        let backups: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("config.json.corrupt.")
            })
            .collect();
        assert_eq!(backups.len(), 1);
        assert_eq!(
            std::fs::read_to_string(backups[0].path()).unwrap(),
            "{ broken json !!!"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_config_migrates_schema_v0_tunnel_panel_url_to_v2() {
        let dir = unique_temp_dir("schema-v2");
        let path = dir.join("config.json");
        let legacy = AppConfig {
            schema_version: 0,
            admin_servers: vec![AdminServerProfile {
                id: "default-tunnel".to_string(),
                name: "当前加密隧道服务端".to_string(),
                base_url: "http://panel.gacl.local".to_string(),
                via_tunnel: true,
                username: "admin".to_string(),
            }],
            ..AppConfig::default()
        };
        save_config_to(&path, &legacy).unwrap();

        let (loaded, notice) = load_config_from_with_notice(&path);
        assert!(notice.is_none());
        assert_eq!(loaded.schema_version, CURRENT_SCHEMA_VERSION);
        assert_eq!(
            loaded.active_admin_server().unwrap().base_url,
            "http://198.18.0.1"
        );

        // 迁移后已写回磁盘，再次读取无需变更且幂等
        let persisted: AppConfig =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(persisted.schema_version, CURRENT_SCHEMA_VERSION);
        assert_eq!(
            persisted.active_admin_server().unwrap().base_url,
            "http://198.18.0.1"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_config_migrates_legacy_v1_single_node_file() {
        let dir = unique_temp_dir("legacy-v1");
        let path = dir.join("config.json");
        let v1 = r#"{
            "server_addr": "1.2.3.4:443",
            "server_name": "hk.example.com",
            "listen_addr": "127.0.0.1:1088",
            "token": "secret-tok",
            "game_dup": true,
            "auto_sys_proxy": true,
            "enable_tun": false,
            "insecure": false,
            "theme_mode": "Dark"
        }"#;
        std::fs::write(&path, v1).unwrap();

        let (loaded, notice) = load_config_from_with_notice(&path);
        assert!(notice.is_none());
        assert_eq!(loaded.schema_version, CURRENT_SCHEMA_VERSION);
        assert_eq!(loaded.nodes.len(), 1);
        assert_eq!(loaded.nodes[0].server, "1.2.3.4:443");
        assert_eq!(loaded.proxy_mode, ProxyMode::SystemProxy);
        assert_eq!(loaded.listen_addr, "127.0.0.1:1088");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
