# GameAccel macOS 接管验收清单

适用于 Apple Silicon 自用版（ad hoc 签名，无开发者证书）。
配套脚本：`scripts/verify-macos-network.sh`（只读，不修改系统设置，不需要管理员授权）。

## 0. 前置条件

- 这台 Mac 上**不能有其他 VPN 接管默认路由**。`crates/client/src/macos_network/mod.rs` 在启动 TUN 前会检查
  IPv4/IPv6 默认出口，只要任一出口是 `utun*` 就直接拒绝并提示「当前有其他 VPN 正在接管流量」。
  查看方式：`scutil --nc list`、`route -n get -inet 203.0.113.9`、`route -n get -inet6 2001:db8::9`。
- 系统代理模式不依赖路由，可以在其他 VPN 运行时验收。
- 恢复记录目录 `/private/var/db/gameaccel-network` 为 root 私有（0700），要检查它需用 `sudo` 运行脚本。

## 1. 脚本用法

```bash
# 停止/断开后：确认没有任何 GameAccel 残留
./scripts/verify-macos-network.sh --expect baseline

# 系统代理生效时（--listen 换成应用里的本地监听地址）
./scripts/verify-macos-network.sh --expect proxy --listen 127.0.0.1:1080

# 游戏 TUN 生效时（--server 传节点 IP，可重复）
./scripts/verify-macos-network.sh --expect tun --server <节点IP> --probe

# 需要确认恢复记录时加 sudo
sudo ./scripts/verify-macos-network.sh --expect baseline
```

退出码：0 全部通过，1 有失败项，2 参数错误。

系统代理状态用 `networksetup` 读取（按主网络设备映射到服务名，例如 `en1` → `Wi-Fi`）。
不要用动态库的 `State:/Network/Service/<id>/Proxies` 判断：当前活动服务可能根本没有这个键
（返回 `No such key`），会得到假失败。

## 2. 打包与启动

| 项 | 做法 | 期望 |
| --- | --- | --- |
| 镜像完整性 | `hdiutil verify dist/GameAccel-<版本>-macOS-arm64-network.dmg` | verify 成功 |
| ad hoc 签名 | 挂载后 `codesign --verify --strict --deep --verbose=2 GameAccel.app`、`codesign -dv GameAccel.app` | `Signature=adhoc`，`valid on disk` |
| 架构与参数 | `file GameAccel.app/Contents/MacOS/game-accel` | `Mach-O 64-bit executable arm64` |
| 挂载启动 | 从挂载点直接打开应用 | 主界面正常，三种接管模式可见 |
| 安装版授权 | 拖入 `/Applications` 后启动，选模式并「开启加速」 | 出现 macOS 授权弹窗；取消后系统网络设置不变 |
| 回退 | 保留旧 DMG | `dist/GameAccel-<版本>-macOS-arm64.dmg` 仍在 |

## 3. 系统代理（不需要断开其他 VPN）

1. 记录现状：`./scripts/verify-macos-network.sh --expect baseline`（记下 HTTP/HTTPS/SOCKS 与 PAC 的当前值）。
2. 选「系统代理」→「开启加速」→ 完成授权。
3. `sudo ./scripts/verify-macos-network.sh --expect proxy --listen <监听地址>`：HTTP/HTTPS/SOCKS 均指向监听，PAC 与自动发现关闭，`proxy.plist` 已写入。
4. 用遵循系统代理的应用（如浏览器）访问站点，确认流量经过 GameAccel；用 `--noproxy` 的客户端确认直连不受影响。
5. 停止加速后重跑 `baseline`：代理与 PAC 回到第 1 步记录的值，恢复目录无遗留。
6. 变体：接管期间手动改一个代理端口，停止后该手动修改应被保留；GameAccel 自己写的那几项仍要还原。

## 4. 游戏 TUN（必须先断开其他 VPN）

1. 断开其他 VPN，确认 `route -n get -inet6 2001:db8::9` 的出口不是 `utun*`。
2. 选「游戏 TUN」→「开启加速」→ 完成授权。
3. `./scripts/verify-macos-network.sh --expect tun --server <节点IP> --probe`：
   - 四个探测地址（`1.1.1.1`、`203.0.113.9`、`2001:db8::9`、`9000::9`）出口都是 GameAccel 的 utun；
   - 节点 IP 出口**不是**该 utun（无回环）；
   - 局域网网关仍走物理网卡；
   - `--probe`：IPv4/IPv6 TCP 出网、UDP DNS、TCP DNS 均正常。
4. 用无需设置代理的客户端实测：IPv4 TCP、IPv6 TCP、UDP（如 `dig @1.1.1.1`）、DNS 解析。
5. 直连分流与局域网：访问国内站点与局域网设备（如路由器管理页、局域网 NAS），确认未被隧道劫持且可访问。
6. 停止后重跑 `baseline`（建议 `sudo`）：路由、DNS、恢复记录全部还原，断开后能正常上网。

### 分流与恢复验证

- 在同一次 TUN 会话中切换模式，每次使用新建的 TCP 和 UDP 连接验证出口。全局代理访问国内目标应走主节点，双节点分流在国内节点在线时应走国内节点，纯直连访问境外目标应显示本地出口。使用能回报来源 IP 的目标，并事先记录三个出口的地址。
- 使用未配置代理的应用测试。绑定到物理接口的查询（如 `route -n get -inet -ifscope en1 203.0.113.9`，替换实际接口）应走物理出口，普通查询应走 GameAccel utun。双栈环境同时检查 IPv6。
- 停止或退出后，检查本次新增的接口限定路由已撤销，并用 `sudo ./scripts/verify-macos-network.sh --expect baseline` 确认恢复记录已清空。

在两台受控目标主机各运行一个回显服务。选择规则数据中对应国内和境外的公网 IP，目标应与加速节点使用不同的 IP，开放同一端口的 TCP 和 UDP。双栈主机按地址族分别绑定。

```bash
python3 scripts/verify-egress.py serve --bind "$TARGET_BIND_IP" --port 18443
```

关闭自定义规则，预先独立记录本地、主节点、国内节点的公网出口。在测试 Mac 切换 GUI 模式后执行以下命令；每次建立四个新连接，输出目标观测到的来源 IP。分别填入同一地址族的五个地址进行 IPv4 和原生 IPv6 验收。

```bash
python3 scripts/verify-egress.py check --mode "$MODE" \
  --domestic "$CN_TARGET" --foreign "$FOREIGN_TARGET" \
  --local "$LOCAL_EXIT" --primary "$PRIMARY_EXIT" --secondary "$SECONDARY_EXIT"
```

| GUI 模式或事件 | MODE | 国内 TCP/UDP | 境外 TCP/UDP |
| --- | --- | --- | --- |
| 大陆直连 | rule | 本地 | 主节点 |
| 全局代理 | global | 主节点 | 主节点 |
| 双节点，国内节点在线 | dual | 国内节点 | 主节点 |
| 双节点，已连接的国内节点掉线并回退直连 | dual-down | 本地 | 主节点 |
| 纯直连 | direct | 本地 | 本地 |

网卡切换后重新测量本地基线。正常退出、强退和重启前后记录 `netstat -rn`、`scutil --dns`、`scutil --proxy` 和恢复目录内容，逐项比对本次会话涉及的静态路由、服务及代理字段。

## 5. 故障恢复矩阵

每项都要在结束后跑 `sudo ./scripts/verify-macos-network.sh --expect baseline` 并确认能正常上网。

| 场景 | 操作 | 期望 |
| --- | --- | --- |
| 取消授权 | 点「开启加速」后在系统弹窗点取消 | 系统网络设置不变；应用报错且不残留接管痕迹 |
| 端口占用 | 先用其他进程占用本地监听端口再连接 | 报端口占用，不改动系统网络 |
| 节点不可达 | 填一个不可达节点后连接 | 失败并提示，不残留接管痕迹 |
| Wi‑Fi / 有线切换 | 接管期间切换网络 | 旧会话先清理，再按新出口重建；切换后能上网 |
| 睡眠唤醒 | 接管期间合盖再唤醒 | 会话恢复或干净断开，不残留路由/DNS |
| 正常退出 | 托盘退出应用 | 撤销全部改动后退出 |
| 强制退出 | 接管期间 `kill -9` 主程序 | 辅助进程随之撤销；再次启动时按恢复记录清理遗留 |
| 重复接管 | 上一次清理未完成时再次开启 | 只允许一个会话改动系统网络；第二次应等待或报错 |

## UDP 并发回归与突发压力测试

定速回归默认随工作区测试运行。突发压力用例可单独执行，两者使用相同的 4,000 个 1,000 字节 UDP 包、20 个游戏请求和接收门槛。下列命令显示四阶段包数、独立游戏回包数和发送重叠时间。

```bash
cargo test -p server --lib tests::udp_lane_stays_pinned_to_bbr_during_concurrent_h3_download_and_game_udp -- --exact --nocapture
cargo test -p server --lib tests::udp_lane_unpaced_burst_pressure -- --exact --ignored --nocapture
```

`quic_accepted` 记录 QUIC 本地发送 API 已接收的数据报；交付量看 `client_received`。记下压力用例的实际结果，单独与历次突发结果对比。

## 6. 当前已知问题

- **两个偶发失败的测试**：`cargo test -p client` 整套并行运行时，
  `macos_network::tests::handshake_preserves_frames_and_passes_owned_device`（`macos_network/mod.rs:727`
  的 `read_exact`）与 `tests::anytls_client_end_to_end_probe_socks5_tcp_and_udp_loopback`
  （`tests.rs:576`，`accepted=4 > 3`）会间歇失败；两者单独运行均稳定通过。
- **取消授权的语义**：当前实现里取消授权会让本次会话结束并报错（已拨号的节点连接被丢弃），系统网络设置不受影响。
  如果期望的是「保留原有连接」，需要另行确认并修改。

## 发版条件

| 渠道 | 验收条件 |
| --- | --- |
| macOS 候选版 | 版本号、源码提交和标签可追溯；客户端与 GUI Release 测试通过；arm64 DMG 通过镜像校验，挂载后验证应用签名和包内版本；预发布页面列出已知风险并提供 SHA-256。 |
| 正式版 | 在候选版条件上完成 IPv4、原生 IPv6 的四模式 TCP/UDP 出口矩阵，以及节点掉线、切网、退出与重启恢复；记录突发 UDP 压测通过结果或发布负责人接受的具体影响。 |

候选版采用 ad hoc 签名。分发记录应明确签名方式、实机验收状态，以及单独运行突发压力用例的结果。
