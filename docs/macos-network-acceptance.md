# macOS 接管验收

在 Apple Silicon Mac 上检查游戏加速有没有把系统网络接走，以及停掉以后有没有还回去。安装包是 ad hoc 签名，没有开发者证书。

检查脚本是 `scripts/verify-macos-network.sh`。它只读路由、DNS、系统代理和恢复记录，不改系统设置。恢复目录要看内容时才需要 `sudo`。

实现和路径见 [development.md](development.md) 的「平台差异」。

## 目录

1. [开始之前](#开始之前)
2. [用脚本检查](#用脚本检查)
3. [打包和启动](#打包和启动)
4. [系统代理](#系统代理)
5. [游戏 TUN](#游戏-tun)
6. [故障恢复](#故障恢复)
7. [压力测试](#压力测试)
8. [已知问题](#已知问题)
9. [发版前](#发版前)

## 开始之前

- 测游戏 TUN 时，这台 Mac 上不能有别的 VPN 占着默认路由。`crates/client/src/macos_network/route.rs` 在启动前会看 IPv4 和 IPv6 出口，只要有一个是 `utun*` 就拒绝，并提示先断开。可以用 `scutil --nc list`、`route -n get -inet 203.0.113.9`、`route -n get -inet6 2001:db8::9` 自己看。
- 系统代理不改路由，别的 VPN 开着也可以测。
- 恢复记录在 `/private/var/db/gameaccel-network`，root 所有，权限 0700。不带 `sudo` 时脚本会跳过这个目录。
- 复现问题时请把两个日志一起留档：GUI 的 `~/Library/Application Support/GameAccel/logs/app.log`，以及特权助手的 `sudo cat /private/var/db/gameaccel-network/helper.log`（一次性助手、常驻服务、restore 进程和它们的 panic 都在这里）。

## 用脚本检查

```bash
# 停掉之后：不应留下接管痕迹
./scripts/verify-macos-network.sh --expect baseline

# 系统代理开着时。--listen 换成应用里的本地地址
./scripts/verify-macos-network.sh --expect proxy --listen 127.0.0.1:1080

# 游戏 TUN 开着时。--server 是节点 IP，可以写多次
./scripts/verify-macos-network.sh --expect tun --server <节点IP> --probe

# 要看恢复记录
sudo ./scripts/verify-macos-network.sh --expect baseline
```

退出码：0 全部通过，1 有失败项，2 参数错误。

系统代理用 `networksetup` 读，按主网络设备对到服务名，例如 `en1` 对 `Wi-Fi`。不要用动态库里的 `State:/Network/Service/<id>/Proxies`：当前服务可能没有这个键，会得到假失败。

## 打包和启动

| 项 | 做法 | 期望 |
| --- | --- | --- |
| 镜像 | `hdiutil verify dist/GameAccel-<版本>-macOS-arm64-network.dmg` | verify 成功 |
| 签名 | 挂载后 `codesign --verify --strict --deep --verbose=2 GameAccel.app`，再 `codesign -dv GameAccel.app` | `Signature=adhoc`，`valid on disk` |
| 架构 | `file GameAccel.app/Contents/MacOS/game-accel` | `Mach-O 64-bit executable arm64` |
| 从镜像打开 | 不拷到磁盘，直接打开 | 主界面正常，三种接管模式都在 |
| 装到本机 | 拖进 `/Applications` 后选模式并开启加速 | 出现授权框。点取消后，系统网络不变 |
| 回退包 | 看 `dist/` | 旧的 `GameAccel-<版本>-macOS-arm64.dmg` 还在 |

## 系统代理

不用先断开别的 VPN。

1. 先跑 `--expect baseline`，记下 HTTP、HTTPS、SOCKS 和 PAC 的当前值。
2. 选「系统代理」，开启加速，完成授权。
3. `sudo ./scripts/verify-macos-network.sh --expect proxy --listen <监听地址>`。HTTP、HTTPS、SOCKS 都指向这个地址，PAC 和自动发现关闭，`proxy.plist` 已写入。
4. 用会读系统代理的应用（例如浏览器）访问一个站，确认经过游戏加速。用 `--noproxy` 的客户端确认直连还在。
5. 停止后再跑 `baseline`。代理和 PAC 回到第 1 步的值，恢复目录没有残留。
6. 接管期间手动改一个代理端口，再停止。手动改的那一项要留下，游戏加速自己写的项要还原。

## 游戏 TUN

必须先断开别的 VPN。

1. 确认 `route -n get -inet6 2001:db8::9` 的出口不是 `utun*`。
2. 选「游戏 TUN」，开启加速，完成授权。
3. `./scripts/verify-macos-network.sh --expect tun --server <节点IP> --probe`，期望是：
   - `1.1.1.1`、`203.0.113.9`、`2001:db8::9`、`9000::9` 都从游戏加速的 utun 出去。
   - 节点 IP 不从这张 utun 出去。
   - 局域网网关仍走物理网卡。
   - `--probe` 下 IPv4/IPv6 TCP、UDP DNS、TCP DNS 都通。
4. 用不需要设置代理的客户端再看一遍：IPv4 TCP、IPv6 TCP、UDP（例如 `dig @1.1.1.1`）、DNS。
5. 打开一个国内站和一台局域网设备（路由器管理页、NAS）。它们不应被隧道抢走，而且要能打开。
6. 停止后跑 `baseline`，建议加 `sudo`。路由、DNS、恢复记录都还原，本机能正常上网。

### 出口矩阵

同一次 TUN 会话里切换模式。每次都新建 TCP 和 UDP，不要复用旧连接。事先记下本地、主节点、国内节点三个出口地址，目标要能回报来源 IP。

两台受控主机上各起一个回显服务。国内和境外目标用规则数据里对应的公网 IP，不要和加速节点用同一个 IP，TCP 和 UDP 开同一个端口。双栈就按地址族分开绑。

```bash
python3 scripts/verify-egress.py serve --bind "$TARGET_BIND_IP" --port 18443
```

关掉自定义规则，在测试 Mac 上切到对应模式后执行。一次命令建四个新连接，输出目标看到的来源 IP。IPv4 和 IPv6 各跑一遍，五个地址用同一地址族。

```bash
python3 scripts/verify-egress.py check --mode "$MODE" \
  --domestic "$CN_TARGET" --foreign "$FOREIGN_TARGET" \
  --local "$LOCAL_EXIT" --primary "$PRIMARY_EXIT" --secondary "$SECONDARY_EXIT"
```

| 界面上的模式或事件 | MODE | 国内 TCP/UDP | 境外 TCP/UDP |
| --- | --- | --- | --- |
| 大陆直连 | rule | 本地 | 主节点 |
| 全局代理 | global | 主节点 | 主节点 |
| 双节点，国内节点在线 | dual | 国内节点 | 主节点 |
| 双节点，国内节点已掉线并回退直连 | dual-down | 本地 | 主节点 |
| 纯直连 | direct | 本地 | 本地 |

另外两件要单独看：

- 未配置代理的应用。`route -n get -inet -ifscope en1 203.0.113.9`（换成实际网卡）走物理出口，不加 `-ifscope` 的查询走游戏加速的 utun。有 IPv6 时同样查一遍。
- 切过网卡之后，本地基线要重测。正常退出、强退、重启前后各留一份 `netstat -rn`、`scutil --dns`、`scutil --proxy` 和恢复目录，只比对这一次会话动过的静态路由、服务和代理字段。

### 游戏加速

按这个顺序，不要跳：

1. 设置里是「未安装」。第一次开系统代理或游戏 TUN，系统只弹一次管理员密码。
2. 连上后再打开设置，应是「已安装并运行」。退出后马上再开，不再要密码。
3. 本机能看到这三个路径：`/Library/LaunchDaemons/local.game-accel.network-helper.plist`、`/Library/PrivilegedHelperTools/local.game-accel.network-helper`、正在监听的 `/private/var/run/gameaccel-network/control`。plist 里的程序是这份固定副本，不是 `.app` 里的可执行文件。
4. 点「卸载」后再开加速，会再要一次密码。`/private/var/db/gameaccel-network` 还在，路由和系统代理已经恢复。
5. 安装时在密码框点取消：这次加速失败，并且不会马上再弹第二个密码框。

## 故障恢复

每一项结束都跑 `sudo ./scripts/verify-macos-network.sh --expect baseline`，并确认能上网。

| 场景 | 操作 | 期望 |
| --- | --- | --- |
| 取消授权 | 开启加速后在系统弹窗点取消 | 系统网络不变。应用报错，没有接管残留 |
| 端口占用 | 先占用本地监听端口再连接 | 报端口占用，不改系统网络 |
| 节点不可达 | 填一个不可达节点再连接 | 失败并提示，没有接管残留 |
| Wi-Fi / 有线切换 | 接管期间切换网络 | 旧会话先清理，再按新出口重建。切换后能上网 |
| 睡眠唤醒 | 接管期间合盖再打开 | 会话恢复，或干净断开。不留路由和 DNS |
| 正常退出 | 从托盘退出 | 改动全部撤销后进程结束 |
| 强制退出 | 接管期间 `kill -9` 主程序 | 装了常驻服务时，它看到套接字断开就撤销这次的路由和代理，自己继续留在后台。没装时，一次性助手随主进程结束；下次启动按恢复记录清理 |
| 重复接管 | 上次清理还没完就再开 | 只允许一个会话改系统网络。第二次等待或报错 |

## 压力测试

定速回归跟着普通 `cargo test` 走。突发用例要单独跑。两者都是 4,000 个 1,000 字节的 UDP 包、20 个游戏请求，接收门槛相同。命令会打印四阶段包数、独立游戏回包数和发送重叠时间。

```bash
cargo test -p server --lib tests::udp_lane_stays_pinned_to_bbr_during_concurrent_h3_download_and_game_udp -- --exact --nocapture
cargo test -p server --lib tests::udp_lane_unpaced_burst_pressure -- --exact --ignored --nocapture
```

`quic_accepted` 是 QUIC 本地发送接口收下的数据报。交付量看 `client_received`。突发用例的结果单独和以前的记录比，不要和定速用例混在一起。

## 已知问题

- `cargo test -p client` 并行跑时，下面两个会间歇失败，单独跑是稳定的：
  - `macos_network::ipc::tests::handshake_preserves_frames_and_passes_owned_device`（`macos_network/ipc.rs` 的 `read_exact`）
  - `tests::anytls_client_end_to_end_probe_socks5_tcp_and_udp_loopback`（`tests.rs`，`accepted=4 > 3`）
- 取消授权会结束这一次会话并报错，已经拨上的节点连接会丢掉。系统网络不受影响。如果产品上要改成「保留原连接」，需要另改。

## 发版前

| 渠道 | 要满足 |
| --- | --- |
| 候选版 | 版本号、提交和 tag 对得上。客户端和 GUI 的 Release 测试通过。arm64 DMG 能 verify，挂载后签名和包内版本正确。预发布页写明已知风险，并给出 SHA-256 |
| 正式版 | 在候选版之上，做完 IPv4 和原生 IPv6 的四模式 TCP/UDP 出口矩阵，以及节点掉线、切网、退出、重启。突发 UDP 压测有通过记录，或者发布负责人写下接受的具体影响 |

候选版是 ad hoc 签名。分发记录里写清签名方式、实机验收做到哪一步，以及突发压力用例单独跑的结果。
