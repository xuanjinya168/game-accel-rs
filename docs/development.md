# 开发文档

给改这个仓库的人看。约束在 [AGENTS.md](AGENTS.md)，这里只讲代码怎么走。

和 workflow、脚本不一致时，以 workflow 和脚本为准，并先改本文。

## 目录

1. [仓库](#仓库里有什么)
2. [流量从哪进来](#运行时怎么串起来)
3. [一次会话](#数据面)
4. [失败以后](#失败怎么分类)
5. [打开哪个文件](#各-crate-里该打开哪个文件)
6. [构建和 CI](#构建和-ci)
7. [三端差异](#平台差异)
8. [发版](#发版)

其它文件：

| 文件 | 什么时候看 |
| --- | --- |
| `AGENTS.md` | 动手前的约束：所有权、错误处理、`#[cfg]`、提交前检查 |
| `docs/macos-network-acceptance.md` | 改了 macOS 路由或系统代理，要在真机上验收 |
| `docs/releases/vX.Y.Z.md` | 发版。tag 必须和文件名一致，CI 拿它当 Release 正文 |
| `docs/design/desktop-ui-preview.html` | 对静态界面稿。不是运行时规格 |

## 仓库里有什么

Cargo workspace，`edition = "2024"`，版本在根 `Cargo.toml` 的 `[workspace.package]`。`Cargo.lock` 要提交。

| 路径 | 包名 / 产物 | 职责 |
| --- | --- | --- |
| `crates/protocol` | `protocol` | 协议和共享网络原语。无 GUI、无平台 FFI。GACL、Hysteria2、AnyTLS 的帧和认证，UDP 去重，双发 pacer，Happy Eyeballs，半关闭拼接，可恢复 UDP 错误，分享链接解析 |
| `crates/client` | 库 `client`，二进制 `client`（clap 名 `game-accel-client`） | 数据面。QUIC 双通道、AnyTLS 连接池、本地 HTTP/SOCKS5、分流、TUN、物理网卡防回环、切网检测、macOS 特权网络助手 |
| `crates/server` | 二进制 `server`（clap 名 `game-accel-server`） | Linux 上的接入服务。QUIC / Hysteria2 / AnyTLS、Full-Cone UDP NAT、DNS 单飞缓存、伪装站点、管理面板和访问日志 |
| `crates/gui` | 包名 `game-accel-gui`，二进制 `game-accel` | eframe 0.31（glow）桌面壳。界面、连接状态机、托盘、悬浮球、系统代理、权限和开机自启。可复用的网络逻辑不要写在这里 |
| `scripts/` | — | 安装、打包、冒烟和静态守卫 |
| `packaging/windows/installer.iss` | — | Windows 安装包脚本 |
| `.github/workflows/release.yml` | — | PR、`main` 和 `v*` tag 的门禁与打包 |

workspace 的 `default-members` 只有 `crates/gui`。根目录的 `cargo build` / `cargo run` 只编桌面客户端，不会顺带编服务端。

## 运行时怎么串起来

```text
游戏或应用
    |  TUN 网卡 / 系统代理 / 手动 SOCKS、HTTP
    v
game-accel（GUI）或 client（CLI）
    |  分流：规则 / 双路 / 全局 / 直连
    v
主节点，以及可选的国内节点
    |  gacl（QUIC）/ hysteria2 / anytls
    v
server
    |  Full-Cone UDP NAT 或 TCP 出口
    v
目标主机
```

GUI 不自己实现隧道。它调用 `client` 库，并根据接管模式让操作系统把流量送进本地监听端口。

三种接管模式在 `crates/gui/src/storage.rs` 的 `ProxyMode`：

| 模式 | 枚举 | 行为 |
| --- | --- | --- |
| 游戏 TUN | `Tun` | 建虚拟网卡，按路由表接管。Windows 用 Wintun，需要管理员；macOS 用 `utun`，由特权 helper 授权 |
| 系统代理 | `SystemProxy` | 写系统代理，适合会读系统代理的程序。通配监听地址会收成回环地址再写入 |
| 仅端口 | `Manual` | 只开本地 HTTP/SOCKS5，不改系统网络 |

分流模式是 `client::rules::RouteMode`：`rule`（国内直连、其余代理）、`dual`、`global`、`direct`。国内出口可以是直连，也可以是 `--secondary` 指定的第二台节点。

CLI 默认值（只用于本地调试，不要把真实 token 写进命令行或仓库）：

- 客户端：`--server 127.0.0.1:4433`，`--listen 127.0.0.1:1080`，`--protocol gacl`，`--route rule`
- 服务端：QUIC `--listen 0.0.0.0:8443`，管理面板 `--panel-listen 127.0.0.1:9090`，状态文件 `/etc/game-accel/data.json`

服务端的 `--token` / `--panel-pass` 会出现在 `ps` 里。用环境变量 `GACL_TOKEN`、`GACL_PANEL_PASS`。

## 数据面

GUI 和 CLI 最后都进 `crates/client/src/lib.rs` 的 `run_client`。对外只有两个入口：`run_client_with_shutdown`（不改系统网络）和 `run_client_macos`（TUN 或系统代理，先向特权 helper 要租约）。macOS 上如果调用方自己把 `enable_tun` 设为 true 却没走 `run_client_macos`，会直接拒绝。

```mermaid
flowchart TD
  start["GUI connect 或 CLI main"] --> which{"macOS 且要接管系统网络?"}
  which -->|是| macos["run_client_macos"]
  which -->|否| plain["run_client_with_shutdown"]
  macos --> lockEarly["先拿 local_session_lock"]
  plain --> dial
  lockEarly --> dial["拨主节点；双节点模式同时拨国内节点"]
  dial --> bind["绑定本地 HTTP 和 SOCKS5"]
  bind --> takeover{"接管模式"}
  takeover -->|Manual| serve["serve_mixed_proxy"]
  takeover -->|Windows TUN| wintun["本进程创建 Wintun 并装半默认路由"]
  takeover -->|macOS TUN 或系统代理| lease["向 helper 要 Lease"]
  wintun --> serve
  lease --> serve
  serve --> watch["netwatch 每秒看源地址"]
  watch --> stop["shutdown 或隧道死亡"]
  stop --> cleanup["停 TUN，macOS 等待租约 finish"]
  cleanup --> classify["resolve_session_exit"]
```

`run_client` 里这几步的顺序不能倒：

1. 装一个内部 shutdown。调用方把外部 shutdown 置位时记成「用户主动停」，最后返回 `Ok(())`，不进重连。
2. macOS 在拨号前拿进程级 `local_session_lock`。新会话的 DNS 和握手不能走在旧 TUN 路由还没撤掉的时候。Windows 把这把锁留到拨号成功之后，用来串行本地监听端口、Wintun 和系统路由。
3. 主节点必达。只有分流是双节点、并且国内出口选的是第二台节点时，才同时拨国内节点。主节点失败时立即取消副节点拨号。主节点认证成功后最多再等 1.5 秒，副节点超时或断线时国内流量回退直连。双节点模式下独立重拨副节点，间隔从 1 秒翻倍到 30 秒，稳定运行 30 秒后重置。认证拒绝时停止重拨。恢复后新 TCP 连接和后续 UDP 数据报使用新隧道。
4. 绑定 `listen` 上的混合代理。分流表在这里加载一次，TUN 和本地代理共用同一个 `Router` 和 `DirectDialer`。
5. 需要接管系统时再申请 macOS 租约或创建 Wintun。Windows 和 macOS 都要等 TUN 转发任务就绪才发布已连接状态。直连套接字钉到拨号前看到的物理网卡上，避免「直连」又被半默认路由吸回虚拟网卡。
6. `netwatch` 每秒看一次「访问主节点会选中的本机源地址」。基线取自 TUN 初始化之前。连续两次看到相同的新地址或无路由，或者两次采样的墙钟或单调钟间隔达到 16 秒（可能休眠），主动拆会话。这比干等 QUIC 空闲超时更早。
7. 退出时先停看门狗，再等 TUN 任务结束。macOS 还要等租约 `finish` 确认路由和代理已经还原。还原失败变成 `ConnectError::NetworkCleanup`。切网、睡眠、强退和重复接管的实机步骤在 `docs/macos-network-acceptance.md` 第 5 节。

上游协议在 `protocol::share::NodeProtocol`：

| 协议 | 传输 | 代码 |
| --- | --- | --- |
| `gacl` | 两条 QUIC。一条只承载 TCP 流，一条只承载 UDP 数据报 | `client/src/quic.rs` 建连，`tunnel.rs` 发帧 |
| `hysteria2` | 同样两条 QUIC。认证和 UDP 走 HTTP/3 | `protocol/src/hy2.rs` |
| `anytls` | 控制连接、TCP 会话池和 UDP 共享连接分别使用 TLS，UoT 流共用 TCP 拥塞控制 | `client/src/anytls/` |

三个协议都按 IPv4、IPv6 交错的顺序尝试最多 4 个地址，间隔 250 毫秒，单次握手上限 8 秒。失败时立即尝试下一个，认证拒绝时终止。单地址遇到可重试错误时再试一次。QUIC 必须在同一个候选地址上完成两条连接的认证。

TCP 车道可以用 Brutal 限速（`brutal_mbps > 0`），UDP 车道使用 BBR。GACL 保留配置字段 `game_dup` 和帧标志 `FLAG_GAME_MODE`。打开开关后，小于 200 字节的 UDP 载荷都可参与自适应双发，包含端口 53 和 443。实际发送取决于该方向的丢包和发送队列余量。原包优先，余量不足 32 KiB 加副本长度时放弃副本。

QUIC 的空闲超时是 `protocol::MAX_IDLE_TIMEOUT`（10 秒），保活间隔 3 秒。这是「路径已经黑了」的下限。切网和唤醒应由 `netwatch` 更早发现。

AnyTLS 的数据会话池和控制连接是分开的，不要套用上面的 QUIC 超时。遥测每 1 秒采样一次，定时器错过的节拍用 `Skip` 丢掉，避免一次心跳卡住之后把积压的探测一次补发出去。主副节点各自探测，抖动估计只使用新样本。控制连接通常每 3 秒发一次心跳，入队和回包共用超时预算，取最近 RTT 的 6 倍，限制在 2 到 5 秒。首次超时后下一次给足 5 秒。发现控制连接关闭会在下一次采样触发恢复。底层 TLS 还在时，单次心跳超时只记 `warn`，不拆隧道、也不动 TUN。连续 2 次超时，或控制连接自己断了，先在 8 秒内静默重拨一条新的控制连接换掉旧的，已有数据会话和 macOS / Windows 的 TUN 路由保持不断。只有重拨失败才关掉整个客户端，看门狗的断开原因里带上具体原因（连续心跳超时、重建失败或超时）。服务端发来 `CMD_ALERT` 时记成 `AuthRejected`，立刻断开，不再静默重拨。

AnyTLS UoT 连接每 3 秒检查一次。仍有活动流、上次检查后开过短流或上次探测未成功时，独立发送心跳。连续两次心跳失败后只关闭这条共享 UDP 连接，由后续流量重新拨号。游戏本身长时间没有应答不会触发这个判断。开流先预留 SYN 和目标地址两条命令所需的队列空间，成功后才启动 SYNACK 计时。复用的 UoT 流等不到 SYNACK 时只关闭该流。服务端会话的 5 分钟空闲计时由任一方向成功收发刷新，持续下载不会因上行安静而被清退。

Hysteria2 按会话 ID 和数据包 ID 重组 UDP 分片。每条连接只保留 512 组未完整的包，每组最多 65535 字节。收到新分片时清理超过 5 秒的旧组，容量不足时先淘汰最早的一组。完整包才进入目标解析。GACL 和 Hysteria2 的域名转发任务随数据报接收循环退出而取消，每条连接最多并发 32 个。

TCP 转发缓冲区每个方向初始 8 KiB，满读后逐级翻倍，最大 64 KiB。在一端结束后对另一方向的每次读写计空闲时间。服务端等待 30 秒，成功写入部分数据也会重新计时。取消转发时同步释放两端，避免后台任务继续占用套接字。

QUIC 客户端在发送至少 512 字节的 UDP 载荷前检查队列，预留 2 KiB 给后续短报文。Hysteria2 按整组分片计算空间。GACL 服务端在独立 NAT 任务中发送至少 512 字节的应答，遇到拥塞时等待 RTT 的八分之一，限于 1 到 5 毫秒。4 毫秒内收到 16 个大包时尝试把该套接字的接收缓冲从 512 KiB 临时调到 4 MiB。系统可能限制实际大小。全进程最多同时扩容 8 个套接字，1 秒没有新突发或 QUIC 排队超时就尝试恢复。

SOCKS5 的每个 UDP ASSOCIATE 最多并发解析 32 个目标，每个目标最多暂存 8 包。同一目标合并查询并按到达顺序发送。IP 目标继续同步分流，IPv4 和 IPv6 分别复用直连套接字。客户端解析结果和 TUN 域名提示有效期为 120 秒，容量不足时从最多 256 条记录中淘汰较旧的 64 条。服务端优先淘汰样本里已过期的结果。

诊断包的 `summary.txt` 和断线日志记录 UDP 入队数、队列丢弃、超长、解析失败、其他发送丢弃和副节点重试次数。入队只表示本地传输层接收了完整数据报。可用 `cargo test --locked -p server --lib udp_lane_ -- --include-ignored --nocapture --test-threads=1` 比较匀速与突发下行，分段看后端发包数、NAT 收包数、QUIC 接收数、客户端收包数，以及同一轮内成功返回的小包 RTT 分位数。

UDP 从应用到节点的路径如下。

```mermaid
flowchart LR
  app["应用进程"] --> ingress{"从哪进来"}
  ingress -->|TUN| parse["tun_pkt 重组 IP 和 UDP"]
  ingress -->|SOCKS5| proxy["socks5.rs"]
  parse --> route["rules.rs 决定 Route"]
  proxy --> route
  route -->|Direct| nic["direct.rs 钉在物理网卡上发出"]
  route -->|Primary 或 Secondary| flow["tunnel.rs 按 flow id 送进对应 QUIC 或 AnyTLS"]
  flow --> node["节点 server"]
  node --> nat["UDP 出口"]
```

TUN 读路径在 `tun_mode.rs` + `tun_pkt.rs`：

- 虚拟网卡读出的 UDP（含 IPv4 分片）由 `TunIngressParser` 自己重组。不要把 UDP 再交回 `netstack-smoltcp`：它遇到分片会结束 UDP 流，整张网卡就哑了。TCP 仍进 smoltcp，拿到流之后再按分流结果转发。
- 写回网卡时，大于 MTU 的 IPv4 UDP 在 `tun_pkt` 里分片。QUIC 模式的 MTU 是 `protocol::TUN_MTU`（1120），保证一整个 UDP 数据报塞得进 QUIC datagram。全是 AnyTLS 时用 `TUN_MTU_TCP`（1400）。
- Windows 在安装首条路由前建立恢复日志并持有文件锁。每次添加成功都更新记录，按接口、前缀和下一跳撤销活动路由。回滚失败保留未清理的记录，下次启动时重试。
- Windows 网卡地址是 `10.0.88.2/24`，网关 `10.0.88.1`。macOS `utun` 是 `198.18.1.1/30`，广播地址是 `198.18.1.3`（`macos_network` 的 `TUN_BROADCAST`）。两边不要共用同一个广播常量。
- SOCKS UDP 的 flow id 用 `SOCKS_FLOW_MIN..SOCKS_FLOW_MAX`，TUN UDP 用 `TUN_FLOW_MIN..TUN_FLOW_MAX`。两段不能重叠。

分流决定在 `rules.rs`，只影响**新**连接。`RouteModeCell` 是一个 `AtomicU8`，GUI 改模式不用重连，除非这次改动需要新拨国内节点。

```mermaid
flowchart TD
  pkt["新连接的目标"] --> lan{"局域网或回环?"}
  lan -->|是| direct["Route::Direct"]
  lan -->|否| mode{"RouteMode"}
  mode -->|direct| direct
  mode -->|global| primary["Route::Primary"]
  mode -->|rule 或 dual| list{"名单"}
  list -->|在 proxy-list| primary
  list -->|在 direct-list 或 geoip-cn| domestic{"国内出口"}
  list -->|未知域名| dns["系统 DNS，约 800ms"]
  dns -->|解析到中国 IP| domestic
  dns -->|否则或超时| primary
  domestic -->|Rule，或 Dual 但国内节点不在| direct
  domestic -->|Dual 且国内节点在线| secondary["Route::Secondary"]
```

直连套接字在 `direct.rs`。TUN 的半默认路由会把所有流量吸进虚拟网卡，所以直连必须钉在物理网卡上：Windows 用 `IP_UNICAST_IF`，macOS 用 `IP_BOUND_IF` / `IPV6_BOUND_IF`。钉的是接口索引，不是事后再加一条条主机路由。节点服务器自己的地址要在装半默认路由之前钉到物理网关，否则节点流量会绕回 TUN。此外，TUN 活动期间 `tun_mode.rs` 会通过 `direct.rs` 登记进程级当前物理出口网卡索引（回环地址自动豁免），供 `probe_node_rtt` 延迟探测以及 TUN 态切模式/重拨时的 QUIC / Hysteria2 / AnyTLS 上游建连复用，避免绕回 TUN。

## 失败怎么分类

`client::ConnectError` 是调用方唯一要分支的错误类型。`classify` 从 `anyhow` 链里把它捞出来；捞不到的变成 `Other`，按可重试处理。不要在 GUI 里解析错误字符串。

| 变体 | 可重试 | 调用方 |
| --- | --- | --- |
| `AuthRejected` | 否 | token 被拒。停下 |
| `PortInUse` | 否 | 本地端口被占。停下 |
| `NetworkControl` | 否 | 授权或安装网络配置失败，需要用户操作，例如取消了管理员密码 |
| `NetworkCleanup` | 否 | 会话已经结束，但撤销路由或系统代理失败。要显示。旧会话的这个错误不能因为 `session_id` 变了就被丢掉 |
| `NetworkChanged` | 是 | 网卡切换或唤醒。清掉退避，立刻重连 |
| `TunnelLost` | 是 | 主隧道建立之后断开。即使界面还来不及画成「已连接」，也要排进自动重连 |
| `Other` | 是 | 握手超时、DNS 失败等。只在已经处于重连过程中才继续；第一次连接失败则停下 |

```mermaid
flowchart TD
  err["会话返回 Err"] --> kind{"ConnectError"}
  kind -->|AuthRejected 或 PortInUse 或 NetworkControl| halt["停下，显示原因"]
  kind -->|NetworkCleanup| show["显示还原失败，不因此重连"]
  kind -->|NetworkChanged| now["退避清零，立即重连"]
  kind -->|TunnelLost| backoff["按退避重连"]
  kind -->|Other 且已经在重连| backoff
  kind -->|Other 且是第一次连接| halt
  ok["返回 Ok"] --> user{"调用方请求了停止?"}
  user -->|是| done["界面回到断开"]
  user -->|否，且有 NetworkCleanup| show
```

GUI 把上表做成 `events.rs` 的 `decide_conn_error_action`。用户点击连接仍在 `actions.rs` 的 `connect`；每帧收结果在 `events.rs` 的 `poll_async`。

GUI 首次自动重连等待 500 毫秒。诊断包中的 `summary.txt` 包含本次连接的 RTT、抖动、可用的 QUIC 丢包率以及最近自动恢复的尝试次数和耗时。耗时从 GUI 检测到掉线开始计算。

CLI（`client/src/main.rs`）自己有一套退避：稳定跑满 60 秒就清零；否则从 500ms 起、每次翻倍、上限 30 秒。长退避中检测到可用默认路由变化或唤醒后会提前重试。认证失败和端口占用直接退出。

### 本地弱网和拥塞回归

在仓库根目录运行，测试仅使用回环地址和临时端口。

```sh
cargo test -p server --lib udp_lane_ -- --include-ignored --nocapture --test-threads=1
cargo test -p server --lib game_udp_survives -- --nocapture
GACL_SOAK_SECONDS=1800 cargo test -p server --lib game_udp_survives -- --nocapture
```

第一条分别模拟匀速和突发下载。对照后端发包、NAT 接收、QUIC 接受、客户端接收、游戏回包五项计数。QUIC 接受的数据报仍可能在传输中丢失。

第二条在认证完成后对双向 QUIC 数据报按 3% 概率注入丢包，默认运行 3 秒。第三条运行 30 分钟。持续时间可设为 3 到 259200 秒，24 小时用 86400，72 小时用 259200。测试要求收到至少 80% 的有效新应答，连续 2 秒无进展、连接关闭或未实际注入丢包均判失败。长测需同步观察测试进程的常驻内存和文件描述符数量，测试本身只断言业务可用性。

实机验收另测 Windows 和 macOS 的 TUN 切网、休眠唤醒、代理与路由还原。记录切网时间、首个成功游戏应答和诊断包内的恢复耗时。回环测试不覆盖系统接管、真实运营商链路或游戏登录状态。

## 各 crate 里该打开哪个文件

`protocol` 没有平台 FFI。改帧格式、认证字节或分享链接时只动这里。

| 文件 | 内容 |
| --- | --- |
| `frame.rs` / `auth.rs` | GACL 帧和认证 |
| `hy2.rs` / `anytls.rs` | Hysteria2、AnyTLS 编解码 |
| `udp.rs` | 可恢复的 `recv_from` 错误、非阻塞发送、套接字缓冲。Unix 用 `libc::EHOSTUNREACH` 这类常量，不要写死 Linux 的 errno 数字 |
| `pacer.rs` / `brutal.rs` | UDP 双发；Brutal 只允许用在 TCP 车道 |
| `happy_eyeballs.rs` | 多地址拨号时 IPv4/IPv6 交错 |
| `share.rs` | 分享链接 |
| `dedup.rs` / `sniff.rs` / `io.rs` | UDP 去重、首包域名嗅探、TCP 半关闭拼接 |

`client` 是数据面。新的转发规则放这里，不要放进 GUI。

| 文件 | 内容 |
| --- | --- |
| `lib.rs` | 会话生命周期、双节点拨号、看门狗、`probe_node_rtt` |
| `quic.rs` | 解析节点地址、QUIC 配置、候选地址竞速 |
| `tunnel.rs` | 给 SOCKS、HTTP、TUN 用的协议无关收发 |
| `relay.rs` | flow id 分配、TCP 拼接、统计 |
| `socks5.rs` / `http_proxy.rs` | 本地混合代理 |
| `rules.rs` | 分流。嵌入名单在 `crates/client/data/`，配置目录里的同名文件可以覆盖 |
| `direct.rs` | 钉在物理网卡上的直连 |
| `tun_mode.rs` / `tun_pkt.rs` | 虚拟网卡读写，IP/UDP 编解码 |
| `netwatch.rs` | 源地址指纹和休眠检测 |
| `macos_network/` | 见下文 |
| `macos_helper_log.rs` | macOS 特权助手文件日志（写进 `/private/var/db/gameaccel-network/helper.log` 并按大小轮转与脱敏） |
| `error.rs` | `ConnectError` |

`server` 的 `main.rs` 只做 clap。监听、认证、NAT 和面板在 `lib.rs` 的 `run_server`。持久化在 `store.rs`，Full-Cone UDP 在 `nat.rs`，DNS 单飞在 `dns.rs`，未认证探测的伪装站在 `masquerade.rs`。管理面板的隧道内名字是 `panel.gacl.local`，TUN 侧地址 `198.18.0.1`。数据文件在 Unix 上收成 `0600`，里面有明文 token。

GUI 只调度和画界面。

| 文件 | 内容 |
| --- | --- |
| `main.rs` | eframe 入口、无边框窗口、macOS helper 子命令分发 |
| `actions.rs` | 用户操作：连接、断开、切换节点和模式、在系统浏览器打开服务端 Web 面板 |
| `events.rs` | 后台事件、重连分类、`poll_async` |
| `reconnect.rs` | 退避时间 |
| `storage.rs` | `config.json` 和旧配置迁移 |
| `views/` | 仪表盘、节点、日志、设置、自定义规则弹层、托盘弹层、悬浮球 |
| `tray/` | 托盘图标和菜单。Win32 弹层在 `tray/win32.rs`，macOS 菜单栏网速在 `tray/menubar_speed.rs` |
| `platform/sys_proxy.rs` | 仅 Windows 注册表系统代理。macOS 不走这里 |
| `platform/autostart.rs` | 开机自启。Windows 计划任务或 HKCU Run；macOS 用户态 LaunchAgent `local.game-accel.gui`，和系统级网络助手不是同一个 plist |
| `platform/single_instance.rs` | 第二次启动只唤醒已有窗口。Windows 用会话互斥量加回环 TCP；Unix / macOS 用配置目录里的 Unix socket（路径放不进 `sockaddr_un` 时改到临时目录）。`--replace-instance`（Windows UAC 重启、macOS 应用内更新交接）最多等 3 秒让即将退出的旧实例放开锁，不去唤醒它 |
| `platform/macos_launch_guard.rs` | DMG、下载目录、App Translocation |
| `platform/macos_power.rs` | macOS 会话期间的 `AppNapGuard`（抑制 App Nap 与定时器合并） |
| `platform/updater.rs` | 应用内更新。Windows 下载并校验 Inno Setup 安装包后静默启动；macOS（Apple Silicon）下载并校验 DMG，等待网络接管释放后挂载提取 `GameAccel.app` 校验签名并原子替换重启（无目录写权限时提权替换，非应用程序目录运行时打开 DMG） |
| `theme.rs` | 颜色和字体。中文字体与等宽字体必须有多个候选路径；加载前先经 `epaint` 校验解析、必需字形与有效墨水轮廓，并按当前系统字体度量自动校准 `y_offset_factor`（比例、等宽及等宽中文回退），加载失败要打日志 |

配置和日志：

- Windows：`%APPDATA%\game-accel\`
- macOS：`~/Library/Application Support/GameAccel/`
- 日志：该目录下 `logs/app.log`

## 构建和 CI

### 本地

需要稳定版 Rust（与 CI 相同，`dtolnay/rust-toolchain@stable`）。在仓库根目录执行。

```bash
cargo run -p game-accel-gui
cargo run -p client -- --help
cargo run -p server -- --help
```

发布配置是 `opt-level = 3`、thin LTO、`codegen-units = 1`、`strip = true`。本地排查用 debug 即可。

打包脚本：

| 平台 | 命令 | 产物 |
| --- | --- | --- |
| Windows x64 | `pwsh -File scripts/package-windows.ps1` | `dist/` 下的便携包和安装包 |
| macOS arm64 | `bash scripts/package-macos.sh` | `dist/GameAccel-*-macOS-arm64-network.dmg` |
| Linux x86_64 服务端 | CI 里 `cargo build --release -p server`，再打进 `game-accel-server-*.tar.gz` | 含 `server`、`scripts/install.sh`、`scripts/gacl` |

`scripts/install.sh` 和 `scripts/gacl` 是 Linux 服务端的安装与控制入口。改它们的参数时，服务端 clap 定义要一起改。

### CI

本地至少跑和改动对应的这些命令。`AGENTS.md` 里的提交前清单是同一套。

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test -p protocol -p server
cargo test -p client -p game-accel-gui
node scripts/check-win32-guards.mjs
```

改了 `scripts/install.sh`、`scripts/gacl`、`scripts/smoke-test.sh`、`scripts/package-macos.sh` 或 `scripts/verify-macos-network.sh` 时再跑：

```bash
shellcheck scripts/install.sh scripts/gacl scripts/smoke-test.sh scripts/package-macos.sh scripts/verify-macos-network.sh
```

CI（`.github/workflows/release.yml`）分这几档：

| Job | 机器 | 做什么 |
| --- | --- | --- |
| Lint (fmt, clippy, shellcheck) | Ubuntu | `fmt`，`protocol` + `server` 的 Clippy，Win32 守卫，shellcheck |
| Lint (clippy: client, GUI) | Windows | `client` 和 `game-accel-gui` 的 Clippy |
| Test (protocol, server) | Ubuntu | 只在 pull request 上跑 debug 测试 |
| Build Windows x64 | Windows | 编译 GUI / CLI；tag 或手动运行时才打包上传 |
| Build Linux x86_64 (Server) | Ubuntu | `protocol` + `server` 的 release 测试，并打包服务端 |
| Build macOS arm64 DMG | macOS 15 | `protocol`、`client`、`game-accel-gui` 的 release Clippy 和测试；tag 或手动运行时才打 DMG |
| Publish GitHub Release | Ubuntu | 只在 `v*` tag 上，汇总前面的产物 |

PR 和普通 `main` 推送不会发布。只有 `v*` tag（以及手动 `workflow_dispatch` 的打包步骤）会上传制品。

有两件容易误判的事：

- 在 Windows 或 Linux 上，`cargo clippy --workspace` **不会编译**另一个操作系统的 `#[cfg]` 分支。macOS 专用代码以 `Build macOS arm64 DMG` 里的 Clippy 为准。改完要自己对一下目标平台的 import、`unused_mut` 和 FFI 签名。
- `cargo test -p server --lib tests::udp_lane_stays_pinned_to_bbr_during_concurrent_h3_download_and_game_udp` 依赖计时，本机负载高时会超时。失败后单独重跑；不要把它当成这次功能改动的默认结论。macOS 上另有两个并行时偶发失败、单独跑稳定的客户端测试，记在 `docs/macos-network-acceptance.md` 第 6 节。tag 打包时 client 测试会设 `RUST_TEST_THREADS=1`。

日志过滤用 `RUST_LOG`（tracing EnvFilter）。不设时默认 `info`。

## 平台差异

### Windows

- TUN 依赖 Wintun，游戏 TUN 需要管理员。普通权限只能走系统代理或仅端口。管理员重启和开机 TUN 走计划任务，见 `main.rs`、`platform/autostart.rs`。
- 系统代理写注册表，并刷新 WinINET。可选的防覆写守护在断开前要先停掉，再还原。
- `node scripts/check-win32-guards.mjs` 是硬门禁，扫的是 `crates/gui/src/**/*.rs` 的原文（注释和字符串也算）。它拦两件事：
  - 不要设置 `DWMNCRP_DISABLED`。关掉 DWM 非客户区渲染后，系统会把标题栏画进客户区。
  - 不要写 `as i32 as isize`。`0x8000_0000u32 as i32 as isize` 在 64 位上是符号扩展，和 `GetWindowLongPtrW` 的返回值对不上。用 `u32 as isize` 做零扩展。

### macOS（Apple Silicon）

桌面客户端和网络 helper 都由 `game-accel` 这个二进制承担。helper 子命令是 `--macos-network-service`、`--macos-network-restore`、`--macos-network-service-install`、`--macos-network-service-uninstall`。

特权网络有两条路，逻辑在 `macos_network/resident.rs`：

1. 已经装好、plist 存在、控制套接字可连、helper 副本的 SHA-256 与当前程序一致：直接连常驻 LaunchDaemon，不再要密码。
2. 否则退回一次性 `osascript ... with administrator privileges`。

```mermaid
flowchart TD
  need["会话需要 TUN 或系统代理"] --> probe{"plist 在，且 helper 的 SHA-256 与当前二进制一致?"}
  probe -->|否| install["安装或升级 LaunchDaemon，最多等 5 秒"]
  probe -->|是，套接字可连| resident["ConnectResident：直接连控制套接字，不弹密码"]
  probe -->|是，但套接字没人听| once["SpawnOneshot：弹一次密码，不重装服务"]
  install -->|套接字起来了| resident
  install -->|超时或连不上| once
  once --> helper["root 进程 --macos-network-helper"]
  resident --> ipc["Unix socket：长度前缀 JSON"]
  helper --> ipc
  ipc --> tun{"模式"}
  tun -->|TUN| fd["SCM_RIGHTS 把 utun fd 交回 GUI 进程"]
  tun -->|系统代理| sc["SystemConfiguration 写 HTTP HTTPS SOCKS"]
  fd --> hold["Lease 一直握着这条连接"]
  sc --> hold
  hold --> end["GUI 关闭连接或主网络服务变了"]
  end --> restore["helper 按 journal 撤销路由和代理，再回 Restored"]
```

模块分工：`mod.rs` 选择路径并完成握手，`ipc.rs` 负责帧和传递 fd，`route.rs` 调 `/sbin/route`，`settings.rs` 写 `SystemConfiguration`，`resident.rs` 只生成 plist 和安装脚本（不调用 macOS API，所以 Windows 上的测试也能编）。

恢复记录在 `/private/var/db/gameaccel-network`（root、0700），和常驻套接字目录分开。代理 journal 是 `proxy.plist`，路由 journal 是 `routes.json`。卸载常驻服务时先跑 `--macos-network-restore`，这个目录故意留下。

GUI 在画出窗口之前处理这些参数，它们不会打开界面：`--macos-network-helper`（一次性助手）、`--macos-network-service`（LaunchDaemon）、`--macos-network-restore`、`--macos-network-service-install`、`--macos-network-service-uninstall`。

固定路径：

| 用途 | 路径 |
| --- | --- |
| LaunchDaemon 标签 | `local.game-accel.network-helper` |
| plist | `/Library/LaunchDaemons/local.game-accel.network-helper.plist` |
| root 拥有的 helper 副本 | `/Library/PrivilegedHelperTools/local.game-accel.network-helper` |
| 控制套接字 | `/private/var/run/gameaccel-network/control` |

不要让 LaunchDaemon 直接执行用户目录里的 `.app`。升级后摘要不一致时要走安装/升级，而不是继续信任旧副本。

无边框主窗口使用透明帧缓冲和透明清屏，圆角才生效。macOS 取消桌面悬浮窗和自定义托盘弹层，改为屏幕顶部原生菜单栏图标（`NSStatusItem`）加可选纯上下双行实时网速（`88×44` 2x Retina 模板图，对应 `44×22 pt`，已加速时仅显示紧凑上下网速、自动适配浅/深色菜单栏，断开时恢复彩色品牌图标）与原生下拉菜单（状态、连接开关、接管模式、分流模式、切换节点、双节点模式下的国内出口、显示主窗口、退出），避免自定义无边框弹窗丢失视口外点击或遮挡系统菜单栏。

从 DMG、下载目录或 AppTranslocation 临时路径启动时，`platform/macos_launch_guard.rs` 会要求先移到 `/Applications`。这是 Gatekeeper 的隔离，不是网络故障。

候选包目前是 ad hoc 签名（`codesign --sign -`），没有公证。换一台 Mac 打开会被 Gatekeeper 拦住，实机验收要在签名方式写清楚的前提下做。步骤见 `docs/macos-network-acceptance.md`。

#### macOS 日志

macOS 还在实机验收阶段，日志默认比 Windows 详细，分两个文件：

| 进程 | 位置 | 内容 |
| --- | --- | --- |
| GUI / 客户端 | `~/Library/Application Support/GameAccel/logs/app.log` | `logger::log_line` 的所有行，加上 `client::macos_network` 的 `tracing` 事件（macOS 上默认 `debug`，见 `gui/src/logger.rs`） |
| 特权助手（一次性 / 常驻 / restore） | `/private/var/db/gameaccel-network/helper.log` | root 私有（0700 目录），要 `sudo` 才能读；超过 4 MiB 轮转到 `helper.log.old`。实现在 `client/src/macos_helper_log.rs` |

- 特权进程在 GUI logger 之前启动，stdout/stderr 又被丢弃（一次性助手重定向到 `/dev/null`，常驻服务走 `launchd` 默认值），所以必须自己写文件；panic 也由 hook 写进同一个文件。
- 一次性助手用 `env -i` 启动、常驻服务由 `launchd` 启动，都拿不到环境变量，因此特权进程固定用 `debug` 级别；高频轮询只打 `trace`，不会刷屏。
- GUI 进程可以用 `RUST_LOG` 覆盖默认过滤器，例如 `RUST_LOG=warn,client::macos_network=trace`。
- 特权日志里会出现节点 IP、路由和系统代理配置（不含令牌、密钥、证书）；`app.log` 里会有系统代理监听地址。

### Linux

服务端是主要目标。`scripts/install.sh` 负责安装，`scripts/gacl` 负责启停和查看。改监听端口、数据文件或面板参数时，两边一起改，并用 `scripts/smoke-test.sh` 核对。

客户端库里的 `#[cfg(unix)]` 也会在 Linux 上编译。只为 macOS 准备的代码要用 `target_os = "macos"`，不要放进宽泛的 `unix` 分支。

## 发版

1. 改根 `Cargo.toml` 的 `[workspace.package].version`，让 `Cargo.lock` 跟着更新。
2. 新增 `docs/releases/vX.Y.Z.md`。文件名必须和 tag 一致，CI 用 `docs/releases/${tag}.md` 当发布说明。
3. 打 `vX.Y.Z` tag 并推送。带连字符的 tag（例如 `v0.4.15-rc.1`）会被标成 pre-release。
4. 等 Windows、Linux、macOS 三个构建都绿，Release job 才会汇总 SHA256 并发布。

不要在发布说明或仓库里写真实节点、token、证书和本机日志。
