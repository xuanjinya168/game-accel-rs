# GameAccel

游戏加速的桌面客户端和 Linux 服务端。版本号在根目录 `Cargo.toml` 的 `[workspace.package].version`。

## 先看哪份

| 你要做的事 | 文档 |
| --- | --- |
| 改代码，想知道仓库怎么走 | [docs/development.md](docs/development.md) |
| 动手前要遵守的约束 | [AGENTS.md](AGENTS.md) |
| 在 Mac 上验收 TUN 或系统代理 | [docs/macos-network-acceptance.md](docs/macos-network-acceptance.md) |
| 看某个版本改了什么 | [docs/releases/](docs/releases/) |

## 常用命令

在仓库根目录执行。不写 `-p` 时，`cargo build` 只编桌面客户端。

```bash
cargo run -p game-accel-gui
cargo test -p protocol -p server
cargo test -p client -p game-accel-gui
cargo clippy --workspace --all-targets -- -D warnings
```

Windows 上的 `cargo check` 不会编译 `#[cfg(target_os = "macos")]`。改了这些分支，以 macOS CI 的 Clippy 为准。
