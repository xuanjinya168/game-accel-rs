use crate::theme::ThemeMode;
pub use client::rules::{CustomRule, CustomRuleAction, RouteMode};
use protocol::share::NodeProfile;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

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
            base_url: "http://panel.gacl.local".to_string(),
            via_tunnel: true,
            username: "admin".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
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

pub fn load_config() -> AppConfig {
    let path = config_path();
    let Ok(text) = std::fs::read_to_string(&path) else {
        return AppConfig::default();
    };

    if let Ok(mut cfg) = serde_json::from_str::<AppConfig>(&text) {
        if !cfg.nodes.is_empty() && cfg.active_node().is_none() {
            cfg.active_node_id = cfg.nodes[0].id.clone();
        }
        cfg.ensure_default_admin_server();
        // macOS 上自定义托盘面板看不见视口外面的点击。
        #[cfg(target_os = "macos")]
        if cfg.tray_style == TrayStyle::Panel {
            cfg.tray_style = TrayStyle::Menu;
            save_config(&cfg);
        }
        return cfg;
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
        let migrated = AppConfig {
            active_node_id: node.id.clone(),
            nodes: vec![node],
            proxy_mode,
            listen_addr: old.listen_addr,
            theme_mode: old.theme_mode,
            show_admin_menu: false,
            ..AppConfig::default()
        };
        save_config(&migrated);
        return migrated;
    }

    AppConfig::default()
}

pub fn save_config(cfg: &AppConfig) {
    let path = config_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(text) = serde_json::to_string_pretty(cfg) {
        let _ = std::fs::write(path, text);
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
    use super::{AppConfig, PillLightStyle};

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
        assert_eq!(active.base_url, "http://panel.gacl.local");
        active.base_url = "https://panel.example.com:8443".to_string();

        let json = serde_json::to_string(&cfg).unwrap();
        let mut parsed: AppConfig = serde_json::from_str(&json).unwrap();
        parsed.ensure_default_admin_server();
        assert_eq!(
            parsed.active_admin_server().unwrap().base_url,
            "https://panel.example.com:8443"
        );
    }
}
