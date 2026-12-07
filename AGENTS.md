# AGENTS.md

这份文件给在 `game-accel-rs` 仓库中协作的 coding agent 使用。先读完再动手。目标是正确、所有权清晰、跨平台安全、改动面最小，而不是展示技巧。

人类开发者从 [docs/development.md](docs/development.md) 进入；本文件是协作时的硬性约定。

若任务涉及 CI、平台兼容或历史故障细节，以 `.github/workflows/release.yml`、`scripts/` 和 `docs/` 中的具体说明为准；发现冲突时先指出再改代码。

## 仓库架构

Cargo workspace（`edition = "2024"`，提交 `Cargo.lock`）。四个 crate：`protocol`（无 GUI）、`client`（数据面）、`server`（Linux 服务端）、`gui`（包名 `game-accel-gui`，二进制 `game-accel`，只做界面和调度）。可复用的网络和协议逻辑放进 `protocol` 或 `client`，不要堆在 GUI 里。

代码地图如下。会话路径和流程图见 [docs/development.md](docs/development.md)。发版说明是 `docs/releases/vX.Y.Z.md`。

### 代码地图

| crate | 文件 | 改什么 |
| --- | --- | --- |
| `protocol` | `frame.rs`，`auth.rs` | GACL 帧和认证 |
| `protocol` | `hy2.rs`，`anytls.rs` | Hysteria2、AnyTLS |
| `protocol` | `udp.rs` | 可恢复 UDP 错误。Unix 用 `libc::` 常量，不要写死 Linux errno |
| `protocol` | `pacer.rs`，`brutal.rs` | UDP 双发。Brutal 只用于 TCP 车道 |
| `protocol` | `happy_eyeballs.rs`，`share.rs` | 多地址拨号、分享链接 |
| `protocol` | `dedup.rs`，`sniff.rs`，`io.rs` | 去重、首包嗅探、TCP 半关闭 |
| `client` | `lib.rs`，`error.rs` | 会话生命周期、`ConnectError` |
| `client` | `quic.rs`，`tunnel.rs`，`anytls/` | 建连和协议无关收发 |
| `client` | `relay.rs`，`socks5.rs`，`http_proxy.rs` | flow id、本地混合代理 |
| `client` | `rules.rs` | 分流。名单在 `crates/client/data/` |
| `client` | `direct.rs`，`tun_mode.rs`，`tun_pkt.rs` | 物理网卡直连、虚拟网卡 |
| `client` | `netwatch.rs` | 切网和休眠 |
| `client` | `macos_network/` | 路由 `route.rs`，系统配置 `settings.rs`，传 fd `ipc.rs`，plist `resident.rs`，握手 `mod.rs` |
| `server` | `lib.rs`，`main.rs` | `run_server` 编排；`main.rs` 只做 clap |
| `server` | `store.rs`，`nat.rs`，`dns.rs`，`masquerade.rs` | 持久化、UDP NAT、DNS、伪装站 |
| `gui` | `main.rs`，`actions.rs`，`events.rs` | 窗口入口、用户操作、重连分类 |
| `gui` | `views/`，`tray/`，`theme.rs` | 页面、托盘、颜色和字体 |
| `gui` | `sys_proxy.rs`，`autostart.rs`，`single_instance.rs` | Windows 系统代理、开机自启、单实例 |
| `gui` | `macos_launch_guard.rs`，`updater.rs`，`storage.rs` | 安装位置、更新、`config.json` |

## 快速命令

默认在仓库根目录执行，命令与 `.github/workflows/release.yml` 保持一致。不要只跑单个 crate 就宣称全仓库通过，除非改动明确只影响该 crate 且你已说明范围。

```bash
# 格式
cargo fmt --all
cargo fmt --all -- --check

# Lint（警告视为错误）
cargo clippy --workspace --all-targets -- -D warnings

# 测试
cargo test --workspace
# 按 crate 快速验证
cargo test -p protocol -p server
cargo test -p client -p game-accel-gui

# 编译检查（不需要产物时优先用 check）
cargo check --workspace --all-targets

# Win32 静态守卫（改 crates/gui 必跑，CI 硬门禁）
node scripts/check-win32-guards.mjs

# Linux 服务端脚本检查（改 scripts/*.sh 或 scripts/gacl 必跑，CI 硬门禁）
shellcheck scripts/install.sh scripts/gacl scripts/smoke-test.sh scripts/package-macos.sh scripts/verify-macos-network.sh
```

改完后至少在本地通过：`cargo fmt --all -- --check`、`cargo clippy ... -- -D warnings`、受影响 crate 的 `cargo test`，以及对应的守卫脚本。不要为了让检查变绿而删测试、加 `#[ignore]` 或大范围 `#[allow(...)]`。

## 跨平台纪律（Windows / macOS / Linux）

本仓库同时面向 **Windows x64**、**macOS arm64**（客户端/GUI）和 **Linux x86_64**（服务端）。

- **非当前宿主平台的 `#[cfg]` 分支不会被本地 `cargo check` / `clippy` 编译**（例如在 Windows 上改 `#[cfg(target_os = "macos")]` 代码）。修改跨平台代码时，必须人工逐行核对目标平台分支的：
  - import 是否在目标平台可见且无未使用警告；
  - 可变绑定优先用 `let x = ...; #[cfg(...)] let x = ...;` 遮蔽，避免在另一平台触发 `unused_mut`；
  - 条件返回不要在另一平台留下 `unreachable_code`；
  - 平台专属 FFI / crate API 签名（`core-foundation`、`libc`、`tray-icon`、Win32 API）必须核实后再写。
- **平台实现严格隔离，改一端不破坏另一端**：
  - Windows GUI：Win11 DWM 圆角 / Win10 `SetWindowRgn`、Wintun、`WS_EX_LAYERED` 弹窗、注册表系统代理；严禁触发 `check-win32-guards.mjs` 拦截的 `DWMNCRP_DISABLED` 或 `as i32 as isize` 符号扩展陷阱。
  - macOS GUI / 客户端：无边框窗口走透明帧缓冲和透明清屏。TUN 与系统代理只通过 `crates/client/src/macos_network` 修改；断开和异常路径必须能恢复路由和代理。细节见 [docs/development.md](docs/development.md)。
  - Linux 服务端：保持与 `scripts/install.sh`、`scripts/gacl` 的参数与行为一致。

## 代码风格、依赖与错误处理

- `rustfmt` 是唯一格式标准，不要手调与 `rustfmt` 冲突的排版。
- 命名遵循 Rust 惯例（`UpperCamelCase` / `snake_case` / `SCREAMING_SNAKE_CASE`）；可见性能 `pub(crate)` 就不要 `pub`。
- **所有权优先**：先理清谁拥有、谁借用，避免无必要的 `clone()`、`to_vec()`、`to_string()`；共享状态显式选型（channel、原子类型或有边界的 `Arc` / `DashMap`），不要默认套 `Arc<Mutex<T>>`。
- **用类型表达非法状态**：优先 `enum` 和明确状态机，少用零散 `bool` 组合或字符串约定。
- **错误处理**：全仓库统一沿用 `anyhow::Result` 传播错误；仅当调用方必须按失败类别做分支（如 `client::ConnectError` 区分重试、网络切换、清理失败、认证拒绝）时定义手写 `enum`。不要引入 `thiserror` 等第二套错误栈。
- 不要把 `unwrap()` / `expect()` / `panic!` 当作正常控制流，只用于“到达即程序 bug”的不变式。外部输入、网络 I/O、路由/代理清理错误必须显式处理或上报，不要静默吞掉。
- **依赖克制**：遵守现有 `edition = "2024"` 与依赖栈（`tokio`、`quinn`、`rustls` + `ring`、`eframe`、`tracing`），不要引入冗余依赖或第二套异步/日志/TLS 生态。
- **`unsafe` 最小化**：能安全实现就不用 `unsafe`；必须使用时缩到最小范围，封装在独立函数/模块内，并用注释写清安全不变量（前提条件、内存/句柄生命周期、为何无数据竞争）。

## 测试、日志与安全

- 行为变更与 bug 修复必须补对应单元测试，优先先复现再修；并发、超时、取消、网络恢复与边界条件不能只测正常路径。
- 测试必须独立可重复，不依赖真实外网、固定本机状态或手工配置。
- 使用现有 `tracing` / GUI `logger` 栈，不要在提交中保留 `println!` / `dbg!` 调试输出。
- 严禁把真实节点地址、令牌、密钥、证书、VPS 凭据或本机运行日志写入源码、测试或提交信息；不要默认关闭 TLS 证书校验或跳过认证。

## 读文件与工作方式

- 分析与排查代码时，每次调用 `read_file` 一次性读取足够大的连续范围（建议 **200–800 行**，≤800 行的文件直接整文件读取，省略 `StartLine` / `EndLine`）。
- 禁止把同一个文件拆成多个短短的二三十行片段反复分批读取；多个需要对照查看的文件在同一轮并行读取。
- 优先最小完整改动：完成当前任务所需的代码、测试和文档，不顺手重构无关代码，不重排无关 `Cargo.toml` 字段。
- 发现范围外的架构问题或风险时先指出，由用户决定是否顺带处理。
- 发版提交时同步更新：根 `Cargo.toml` 的 `[workspace.package].version`、`Cargo.lock` 与 `docs/releases/vX.Y.Z.md`，再打对应 `vX.Y.Z` tag。

## 完成前检查

- [ ] `cargo fmt --all -- --check` 通过
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` 通过
- [ ] 受影响 crate 的 `cargo test` 通过
- [ ] 修改 `crates/gui` 时已跑通 `node scripts/check-win32-guards.mjs`
- [ ] 修改 `scripts/install.sh`、`scripts/gacl`、`scripts/smoke-test.sh`、`scripts/package-macos.sh` 或 `scripts/verify-macos-network.sh` 时已过 `shellcheck`
- [ ] 跨平台 `#[cfg]` 分支已人工核对无编译/lint 隐患
- [ ] 无多余依赖、无多余 `pub`/`unsafe`、无调试输出、无敏感信息或无关改动
