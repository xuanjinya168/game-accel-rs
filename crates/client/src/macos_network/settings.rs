use super::private_file;
use anyhow::{Context, Result, anyhow, ensure};
use core_foundation::array::CFArray;
use core_foundation::base::{CFType, TCFType};
use core_foundation::data::CFData;
use core_foundation::dictionary::{CFDictionary, CFMutableDictionary};
use core_foundation::number::CFNumber;
use core_foundation::propertylist::{
    CFPropertyList, create_data, create_with_data, kCFPropertyListBinaryFormat_v1_0,
    kCFPropertyListImmutable,
};
use core_foundation::string::CFString;
use std::ffi::c_void;
use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::ptr;

type Ref = *const c_void;
pub(super) type Dictionary = CFDictionary<CFString, CFType>;

#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    fn SCDynamicStoreCreate(allocator: Ref, name: Ref, callback: Ref, context: Ref) -> Ref;
    fn SCDynamicStoreCopyValue(store: Ref, key: Ref) -> Ref;
    fn SCDynamicStoreCopyProxies(store: Ref) -> Ref;
    fn SCDynamicStoreAddTemporaryValue(store: Ref, key: Ref, value: Ref) -> u8;
    fn SCDynamicStoreRemoveValue(store: Ref, key: Ref) -> u8;
    fn SCPreferencesCreate(allocator: Ref, name: Ref, prefs_id: Ref) -> Ref;
    fn SCPreferencesLock(preferences: Ref, wait: u8) -> u8;
    fn SCPreferencesUnlock(preferences: Ref) -> u8;
    fn SCPreferencesCommitChanges(preferences: Ref) -> u8;
    fn SCPreferencesApplyChanges(preferences: Ref) -> u8;
    fn SCNetworkServiceCopy(preferences: Ref, service_id: Ref) -> Ref;
    fn SCNetworkServiceCopyProtocol(service: Ref, protocol: Ref) -> Ref;
    fn SCNetworkProtocolGetConfiguration(protocol: Ref) -> Ref;
    fn SCNetworkProtocolSetConfiguration(protocol: Ref, configuration: Ref) -> u8;
}

fn owned(object: Ref, description: &str) -> Result<CFType> {
    ensure!(!object.is_null(), "{description}");
    Ok(unsafe { CFType::wrap_under_create_rule(object) })
}

fn store() -> Result<CFType> {
    let app = CFString::new("GameAccel");
    owned(
        unsafe { SCDynamicStoreCreate(ptr::null(), app.as_CFTypeRef(), ptr::null(), ptr::null()) },
        "无法读取 macOS 网络状态",
    )
}

pub(super) fn primary_service() -> Result<String> {
    let store = store()?;
    for family in ["IPv4", "IPv6"] {
        let key = CFString::new(&format!("State:/Network/Global/{family}"));
        let value = unsafe { SCDynamicStoreCopyValue(store.as_CFTypeRef(), key.as_CFTypeRef()) };
        if value.is_null() {
            continue;
        }
        // This key is a SystemConfiguration dictionary of network service attributes.
        let dictionary = unsafe { Dictionary::wrap_under_create_rule(value.cast()) };
        if let Some(service) = dictionary
            .find(CFString::new("PrimaryService"))
            .and_then(|service| service.downcast::<CFString>())
        {
            return Ok(service.to_string());
        }
    }
    Err(anyhow!("没有可用的 macOS 网络服务"))
}

pub(super) struct TemporaryDns {
    store: CFType,
    key: CFString,
}

impl TemporaryDns {
    pub(super) fn install(interface: &str) -> Result<Self> {
        let store = store()?;
        let key = CFString::new(&format!(
            "State:/Network/Service/local.game-accel.{interface}/DNS"
        ));
        let servers = CFArray::from_CFTypes(&[
            CFString::new("1.1.1.1"),
            CFString::new("2606:4700:4700::1111"),
        ]);
        let domains = CFArray::from_CFTypes(&[CFString::new("")]);
        let dns = Dictionary::from_CFType_pairs(&[
            (CFString::new("ServerAddresses"), servers.as_CFType()),
            (
                CFString::new("SupplementalMatchDomains"),
                domains.as_CFType(),
            ),
            (
                CFString::new("SupplementalMatchDomainsNoSearch"),
                CFNumber::from(1).as_CFType(),
            ),
            (
                CFString::new("InterfaceName"),
                CFString::new(interface).as_CFType(),
            ),
        ]);
        let added = unsafe {
            SCDynamicStoreAddTemporaryValue(
                store.as_CFTypeRef(),
                key.as_CFTypeRef(),
                dns.as_CFTypeRef(),
            )
        };
        ensure!(added != 0, "无法启用 macOS TUN DNS");
        Ok(Self { store, key })
    }
}

impl Drop for TemporaryDns {
    fn drop(&mut self) {
        unsafe { SCDynamicStoreRemoveValue(self.store.as_CFTypeRef(), self.key.as_CFTypeRef()) };
    }
}

struct Preferences(CFType);

impl Preferences {
    fn lock() -> Result<Self> {
        let label = CFString::new("GameAccel");
        let preferences = owned(
            unsafe { SCPreferencesCreate(ptr::null(), label.as_CFTypeRef(), ptr::null()) },
            "无法打开 macOS 网络偏好设置",
        )?;
        ensure!(
            unsafe { SCPreferencesLock(preferences.as_CFTypeRef(), 0) } != 0,
            "macOS 网络设置正在被其他程序修改"
        );
        Ok(Self(preferences))
    }

    fn proxy_for_service(&self, service: &str) -> Result<Option<CFType>> {
        let id = CFString::new(service);
        let service = unsafe { SCNetworkServiceCopy(self.0.as_CFTypeRef(), id.as_CFTypeRef()) };
        if service.is_null() {
            return Ok(None);
        }
        let service = owned(service, "无法读取 macOS 网络服务")?;
        let proxy = CFString::new("Proxies");
        let protocol =
            unsafe { SCNetworkServiceCopyProtocol(service.as_CFTypeRef(), proxy.as_CFTypeRef()) };
        if protocol.is_null() {
            return Ok(None);
        }
        Ok(Some(owned(protocol, "当前 macOS 网络服务不支持系统代理")?))
    }

    fn set_proxy(&self, proxy: &CFType, config: &Dictionary) -> Result<()> {
        unsafe {
            ensure!(
                SCNetworkProtocolSetConfiguration(proxy.as_CFTypeRef(), config.as_CFTypeRef()) != 0,
                "无法设置 macOS 系统代理"
            );
            ensure!(
                SCPreferencesCommitChanges(self.0.as_CFTypeRef()) != 0,
                "无法保存 macOS 系统代理"
            );
            ensure!(
                SCPreferencesApplyChanges(self.0.as_CFTypeRef()) != 0,
                "无法应用 macOS 系统代理"
            );
        }
        Ok(())
    }
}

impl Drop for Preferences {
    fn drop(&mut self) {
        unsafe { SCPreferencesUnlock(self.0.as_CFTypeRef()) };
    }
}

fn configuration(proxy: &CFType) -> Dictionary {
    let current = unsafe { SCNetworkProtocolGetConfiguration(proxy.as_CFTypeRef()) };
    if current.is_null() {
        return Dictionary::from_CFType_pairs(&[]);
    }
    unsafe { Dictionary::wrap_under_get_rule(current.cast()) }
}

fn copy_dictionary(dictionary: &Dictionary) -> CFMutableDictionary<CFString, CFType> {
    let (keys, values) = dictionary.get_keys_and_values();
    let mut copy = CFMutableDictionary::with_capacity(keys.len() as isize);
    for (key, value) in keys.into_iter().zip(values) {
        unsafe {
            copy.set(
                CFString::wrap_under_get_rule(key.cast()),
                CFType::wrap_under_get_rule(value),
            );
        }
    }
    copy
}

const PROXY_BYPASS_LIST: [&str; 8] = [
    "127.0.0.1",
    "localhost",
    "*.local",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "::1",
];

fn merged_exceptions(before: &Dictionary) -> CFArray<CFString> {
    let mut entries: Vec<String> = Vec::new();
    if let Some(existing) = before
        .find(CFString::new("ExceptionsList"))
        .and_then(|value| value.downcast::<CFArray>())
    {
        for ptr in existing.iter() {
            let item = unsafe { CFType::wrap_under_get_rule(*ptr) };
            if let Some(s) = item.downcast::<CFString>() {
                let text = s.to_string();
                if !entries.iter().any(|e| e.eq_ignore_ascii_case(&text)) {
                    entries.push(text);
                }
            }
        }
    }
    for default_entry in PROXY_BYPASS_LIST {
        if !entries
            .iter()
            .any(|e| e.eq_ignore_ascii_case(default_entry))
        {
            entries.push(default_entry.to_string());
        }
    }
    let cf_entries: Vec<CFString> = entries.iter().map(|s| CFString::new(s)).collect();
    CFArray::from_CFTypes(&cf_entries)
}

fn proxy_settings(listen: SocketAddr, before: &Dictionary) -> Dictionary {
    let mut applied = CFMutableDictionary::new();
    for kind in ["HTTP", "HTTPS", "SOCKS"] {
        applied.set(
            CFString::new(&format!("{kind}Enable")),
            CFNumber::from(1).as_CFType(),
        );
        applied.set(
            CFString::new(&format!("{kind}Proxy")),
            CFString::new(&listen.ip().to_string()).as_CFType(),
        );
        applied.set(
            CFString::new(&format!("{kind}Port")),
            CFNumber::from(i32::from(listen.port())).as_CFType(),
        );
    }
    for key in ["ProxyAutoConfigEnable", "ProxyAutoDiscoveryEnable"] {
        applied.set(CFString::new(key), CFNumber::from(0).as_CFType());
    }
    applied.set(
        CFString::new("ExceptionsList"),
        merged_exceptions(before).as_CFType(),
    );
    applied.set(
        CFString::new("ExcludeSimpleHostnames"),
        CFNumber::from(1).as_CFType(),
    );
    applied.to_immutable()
}

pub(super) fn proxy_is_effective(applied: &Dictionary) -> bool {
    let current = unsafe { SCDynamicStoreCopyProxies(ptr::null()) };
    if current.is_null() {
        return false;
    }
    let current = unsafe { Dictionary::wrap_under_create_rule(current.cast()) };
    ["HTTP", "HTTPS", "SOCKS"].iter().all(|kind| {
        ["Enable", "Proxy", "Port"].iter().all(|field| {
            let key = CFString::new(&format!("{kind}{field}"));
            current
                .find(&key)
                .zip(applied.find(&key))
                .is_some_and(|(a, b)| *a == *b)
        })
    })
}

fn merge_proxy(
    current: &Dictionary,
    before: &Dictionary,
    applied: &Dictionary,
    restore: bool,
) -> Dictionary {
    let mut result = copy_dictionary(current);
    let (keys, values) = applied.get_keys_and_values();
    for (key, value) in keys.into_iter().zip(values) {
        let key = unsafe { CFString::wrap_under_get_rule(key.cast()) };
        let value = unsafe { CFType::wrap_under_get_rule(value) };
        if !restore {
            result.set(key, value);
        } else if current.find(&key).is_some_and(|current| *current == value) {
            if let Some(original) = before.find(&key) {
                result.set(key, (*original).clone());
            } else {
                result.remove(key);
            }
        }
    }
    result.to_immutable()
}

pub(super) struct State {
    root: PathBuf,
    _lock: File,
}

impl State {
    pub(super) fn lock() -> Result<Self> {
        let root = PathBuf::from("/private/var/db/gameaccel-network");
        match fs::DirBuilder::new().mode(0o700).create(&root) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
        let metadata = fs::symlink_metadata(&root)?;
        ensure!(
            metadata.is_dir() && metadata.uid() == 0 && metadata.mode() & 0o077 == 0,
            "GameAccel 恢复目录权限无效"
        );
        let lock = private_file(&root.join("lock"))?;
        ensure!(
            unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
            "另一 GameAccel 会话正在使用 macOS 网络设置"
        );
        Ok(Self { root, _lock: lock })
    }

    fn journal(&self) -> PathBuf {
        self.root.join("proxy.plist")
    }

    pub(super) fn route_journal(&self) -> PathBuf {
        self.root.join("routes.json")
    }

    pub(super) fn enable_proxy(&self, service: &str, listen: SocketAddr) -> Result<Dictionary> {
        let preferences = Preferences::lock()?;
        let proxy = preferences
            .proxy_for_service(service)?
            .context("活跃的 macOS 网络服务已变更或不支持系统代理")?;
        let before = configuration(&proxy);
        let applied = proxy_settings(listen, &before);
        let new = merge_proxy(&before, &before, &applied, false);
        let journal = Dictionary::from_CFType_pairs(&[
            (CFString::new("service"), CFString::new(service).as_CFType()),
            (CFString::new("before"), before.as_CFType()),
            (CFString::new("applied"), applied.as_CFType()),
        ]);
        let bytes = create_data(journal.as_CFTypeRef(), kCFPropertyListBinaryFormat_v1_0)
            .map_err(|e| anyhow!("无法保存代理恢复记录：{e:?}"))?;
        write_journal(&self.journal(), bytes.bytes())?;
        drop(journal);
        let result = preferences.set_proxy(&proxy, &new);
        drop(preferences);
        let result = result.and_then(|()| {
            for _ in 0..20 {
                if proxy_is_effective(&applied) {
                    return Ok(());
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(anyhow!("macOS 未将 GameAccel 应用为当前系统代理"))
        });
        if result.is_err() {
            self.restore_proxy()?;
        }
        result.map(|()| applied)
    }

    /// Re-apply our proxy fields when an external tool overwrote them while the session is active.
    pub(super) fn ensure_proxy_applied(&self, service: &str, applied: &Dictionary) -> Result<()> {
        if proxy_is_effective(applied) {
            return Ok(());
        }
        let preferences = Preferences::lock()?;
        if let Some(proxy) = preferences.proxy_for_service(service)? {
            let current = configuration(&proxy);
            let merged = merge_proxy(&current, &current, applied, false);
            if merged != current {
                preferences.set_proxy(&proxy, &merged)?;
            }
        }
        Ok(())
    }

    pub(super) fn restore_proxy(&self) -> Result<()> {
        let path = self.journal();
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        let (plist, _) = create_with_data(CFData::from_buffer(&bytes), kCFPropertyListImmutable)
            .map_err(|e| anyhow!("无效的代理恢复记录：{e:?}"))?;
        let plist = unsafe { CFPropertyList::wrap_under_create_rule(plist) };
        let journal: Dictionary = unsafe {
            let untyped = plist
                .downcast::<CFDictionary>()
                .context("无效的代理恢复记录格式")?;
            Dictionary::wrap_under_get_rule(untyped.as_concrete_TypeRef())
        };
        let service = journal
            .find(CFString::new("service"))
            .and_then(|value| value.downcast::<CFString>())
            .context("代理恢复记录缺少网络服务")?;
        let dictionary = |key: &str| -> Result<Dictionary> {
            let value = journal
                .find(CFString::new(key))
                .and_then(|value| value.downcast::<CFDictionary>())
                .context("代理恢复记录缺少设置")?;
            Ok(unsafe { Dictionary::wrap_under_get_rule(value.as_concrete_TypeRef()) })
        };
        let preferences = Preferences::lock()?;
        if let Some(proxy) = preferences.proxy_for_service(&service.to_string())? {
            let current = configuration(&proxy);
            let merged = merge_proxy(
                &current,
                &dictionary("before")?,
                &dictionary("applied")?,
                true,
            );
            if merged != current {
                preferences.set_proxy(&proxy, &merged)?;
            }
        }
        fs::remove_file(path)?;
        Ok(())
    }
}

pub(super) fn write_journal(path: &Path, data: &[u8]) -> Result<()> {
    let temporary = path.with_extension("pending");
    let mut file = private_file(&temporary)?;
    file.set_len(0)?;
    file.write_all(data)?;
    file.sync_all()?;
    fs::rename(&temporary, path)?;
    File::open(path.parent().context("无效的恢复记录路径")?)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restoring_proxy_preserves_later_edits_and_absent_settings() {
        let old = Dictionary::from_CFType_pairs(&[
            (CFString::new("HTTPPort"), CFNumber::from(8888).as_CFType()),
            (
                CFString::new("ProxyAutoConfigEnable"),
                CFNumber::from(1).as_CFType(),
            ),
        ]);
        let applied = proxy_settings("127.0.0.1:1080".parse().unwrap(), &old);
        let installed = merge_proxy(&old, &old, &applied, false);
        let mut changed = copy_dictionary(&installed);
        changed.set(CFString::new("HTTPPort"), CFNumber::from(9090).as_CFType());
        let restored = merge_proxy(&changed.to_immutable(), &old, &applied, true);
        let expected = Dictionary::from_CFType_pairs(&[
            (CFString::new("HTTPPort"), CFNumber::from(9090).as_CFType()),
            (
                CFString::new("ProxyAutoConfigEnable"),
                CFNumber::from(1).as_CFType(),
            ),
        ]);
        assert_eq!(expected, restored);
    }

    #[test]
    fn bypass_list_preserves_existing_exceptions_and_restores_cleanly() {
        let orig_list =
            CFArray::from_CFTypes(&[CFString::new("*.corp.local"), CFString::new("localhost")]);
        let old = Dictionary::from_CFType_pairs(&[(
            CFString::new("ExceptionsList"),
            orig_list.as_CFType(),
        )]);
        let applied = proxy_settings("127.0.0.1:1080".parse().unwrap(), &old);
        let installed = merge_proxy(&old, &old, &applied, false);
        let installed_list = installed
            .find(CFString::new("ExceptionsList"))
            .and_then(|v| v.downcast::<CFArray>())
            .unwrap();
        let strings: Vec<String> = installed_list
            .iter()
            .filter_map(|ptr| unsafe { CFType::wrap_under_get_rule(*ptr) }.downcast::<CFString>())
            .map(|s| s.to_string())
            .collect();
        assert!(strings.iter().any(|s| s == "*.corp.local"));
        assert!(strings.iter().any(|s| s == "192.168.0.0/16"));
        assert_eq!(
            strings
                .iter()
                .filter(|s| s.eq_ignore_ascii_case("localhost"))
                .count(),
            1
        );
        let restored = merge_proxy(&installed, &old, &applied, true);
        assert_eq!(old, restored);
    }
}
