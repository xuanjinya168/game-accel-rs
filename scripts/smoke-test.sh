#!/usr/bin/env bash
# 安装器冒烟测试（Debian/Ubuntu + systemd，需 root；会真实安装再卸载）
#
# 手动工具，不在 CI 里跑（需要 root、systemd 和真实端口）。
#
# 用法（在仓库根目录）：
#   cargo build --release -p server
#   sudo bash scripts/smoke-test.sh                        # 用本地构建的二进制
#   sudo bash scripts/smoke-test.sh --bin-url <tarball>    # 用 Release 包，顺带测下载与 SHA256 校验
#   sudo bash scripts/smoke-test.sh --domain example.com   # 额外测 certbot（需 80 端口空闲、DNS 已指向本机）
#   sudo bash scripts/smoke-test.sh --keep                 # 测完保留安装
#   sudo bash scripts/smoke-test.sh --default-ports        # 用安装器默认端口（443/443/9090）
#
# 覆盖：dry-run 不落地 → 安装 → 服务/端口/伪装回落 → 重跑幂等（不重启）→ --site 伪装页
#       → gacl status/links/passwd → 卸载 → 清理校验
# 不覆盖：HTTP/3 伪装、真实客户端连通、certbot 签发与续签（除非 --domain）
#
# 全程日志：/root/gacl-smoke-<时间戳>.log

set -uo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(dirname "$SRC_DIR")"
LOG="/root/gacl-smoke-$(date +%Y%m%d-%H%M%S).log"
BIN_URL="${GACL_BIN_URL:-}"
WORK_DIR=""

DOMAIN=""; KEEP=0; DEFAULT_PORTS=0; FORCE_OVERWRITE=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain) DOMAIN="${2:-}"; shift 2 ;;
    --domain=*) DOMAIN="${1#*=}"; shift ;;
    --bin-url) BIN_URL="${2:-}"; shift 2 ;;
    --bin-url=*) BIN_URL="${1#*=}"; shift ;;
    --keep) KEEP=1; shift ;;
    --default-ports) DEFAULT_PORTS=1; shift ;;
    --force-overwrite) FORCE_OVERWRITE=1; shift ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) echo "未知参数: $1（--help 查看用法）" >&2; exit 2 ;;
  esac
done

PASS=0; FAIL=0; FAILURES=()
say()  { printf '%s\n' "$*" | tee -a "$LOG"; }
head2() { say ""; say "════════ $* ════════"; }
check() { # <描述> <期望> <实际>
  if [[ "$2" == "$3" ]]; then
    PASS=$((PASS+1)); say "  ✓ $1"
  else
    FAIL=$((FAIL+1)); FAILURES+=("$1（期望 $2，实际 $3）")
    say "  ✗ $1  期望=$2 实际=$3"
  fi
}
check_ok() { # <描述> <命令...>：退出码为 0 记 PASS
  local desc="$1"; shift
  local out rc=0
  out="$("$@" 2>&1)" || rc=$?
  printf '%s\n' "$out" >>"$LOG"
  if [[ $rc -eq 0 ]]; then
    PASS=$((PASS+1)); say "  ✓ $desc"
  else
    FAIL=$((FAIL+1)); FAILURES+=("$desc（退出码 $rc）")
    say "  ✗ $desc（退出码 $rc）"; say "    $(head -3 <<<"$out" | tr '\n' ' ')"
  fi
}
# 安装器在 WORK_DIR 里执行：本地构建模式下它从当前目录取 ./server，
# 下载模式下 GACL_BIN_URL 生效（此时 WORK_DIR 只是个空目录）。
run_installer() { # 参数原样传给 install.sh
  INSTALL_OUT="$(cd "$WORK_DIR" && GACL_BIN_URL="$BIN_URL" bash "$SRC_DIR/install.sh" "$@" 2>&1)"
  INSTALL_RC=$?
  printf '%s\n' "$INSTALL_OUT" >>"$LOG"
  say "--- install.sh $* → 退出码 $INSTALL_RC ---"
  tail -25 <<<"$INSTALL_OUT" | sed 's/^/    /' | tee -a "$LOG"
}
cleanup() {
  if [[ -n "$WORK_DIR" && -d "$WORK_DIR" ]]; then rm -rf "$WORK_DIR"; fi
  rm -f /tmp/gacl-smoke-body /tmp/gacl-smoke-hdr /tmp/gacl-smoke-body2 \
        /tmp/gacl-smoke-hdr2 /tmp/gacl-smoke-404
  rm -rf /tmp/gacl-smoke-site
}

UNIT=/etc/systemd/system/game-accel-server.service
BIN=/usr/local/bin/game-accel-server
CLI=/usr/local/bin/gacl
DATA_DIR=/etc/game-accel
DATA_FILE=$DATA_DIR/data.json
ENV_FILE=$DATA_DIR/server.env
SYSCTL=/etc/sysctl.d/99-game-accel.conf
SITE=/var/www/gacl-site
INSTALL_LOG=/var/log/gacl-install.log

# ───────────── 0. 环境与安全检查 ─────────────
[[ $EUID -eq 0 ]] || { echo "请用 root 运行: sudo bash $0" >&2; exit 2; }
: >"$LOG" || { echo "无法写入日志 $LOG" >&2; exit 2; }
trap cleanup EXIT
head2 "0. 环境"
say "日志: $LOG"
say "脚本目录: $SRC_DIR"
check "install.sh 存在" yes "$([[ -f "$SRC_DIR/install.sh" ]] && echo yes || echo no)"
check "gacl 存在"       yes "$([[ -f "$SRC_DIR/gacl" ]] && echo yes || echo no)"
if [[ ! -f "$SRC_DIR/install.sh" || ! -f "$SRC_DIR/gacl" ]]; then
  say "缺少 install.sh 或 gacl（本脚本应与它们同在 scripts/ 目录）"
  exit 2
fi
check "systemd 可用" yes "$(command -v systemctl >/dev/null && echo yes || echo no)"
for c in curl tar sha256sum python3 ss; do
  check "依赖 $c" yes "$(command -v "$c" >/dev/null && echo yes || echo no)"
done
NGINX_BEFORE="$(command -v nginx 2>/dev/null || echo none)"

# 不允许覆盖已有安装（会丢掉别人的数据）
existing=no
if [[ -e "$BIN" || -e "$UNIT" || -d "$DATA_DIR" ]]; then existing=yes; fi
if [[ "$existing" == "yes" && "$FORCE_OVERWRITE" != "1" ]]; then
  say ""
  say "检测到本机已有 GameAccel 安装（$BIN / $UNIT / $DATA_DIR）。"
  say "本测试会真实安装再卸载，为避免破坏现有环境已中止。"
  say "确认可以覆盖请加 --force-overwrite。"
  exit 2
fi
check "本机无既有安装" no "$existing"

# 二进制来源：默认本地构建；--bin-url 时走下载 + SHA256 校验
WORK_DIR="$(mktemp -d)"
if [[ -n "$BIN_URL" ]]; then
  say "二进制来源: 下载 ${BIN_URL}（含 SHA256 校验）"
else
  LOCAL_BIN=""
  for cand in "$REPO_ROOT/target/release/server" "$REPO_ROOT/target/debug/server"; do
    if [[ -x "$cand" ]]; then LOCAL_BIN="$cand"; break; fi
  done
  if [[ -z "$LOCAL_BIN" ]]; then
    say "未找到本地构建的服务端二进制。请先执行："
    say "  cargo build --release -p server"
    say "或用 --bin-url <release tarball> 测试下载与 SHA256 校验路径。"
    exit 2
  fi
  cp "$LOCAL_BIN" "$WORK_DIR/server"
  chmod +x "$WORK_DIR/server"
  say "二进制来源: 本地构建 ${LOCAL_BIN}（不测下载与 SHA256；加 --bin-url 可测）"
fi

PORT_ARGS=(--udp 8443 --tcp 8444 --panel 9090)
if [[ "$DEFAULT_PORTS" == "1" ]]; then PORT_ARGS=(); fi
DOMAIN_ARGS=()
if [[ -n "$DOMAIN" ]]; then DOMAIN_ARGS=(--domain "$DOMAIN"); fi
say "端口参数: ${PORT_ARGS[*]:-<安装器默认>}   域名: ${DOMAIN:-<无，自签证书>}"

# ───────────── 1. dry-run 不应留下任何痕迹 ─────────────
head2 "1. --dry-run"
run_installer --yes --dry-run "${PORT_ARGS[@]}" "${DOMAIN_ARGS[@]}"
check "dry-run 退出码" 0 "$INSTALL_RC"
check "dry-run 输出含标记" yes "$(grep -q 'dry-run' <<<"$INSTALL_OUT" && echo yes || echo no)"
check "dry-run 后二进制未安装" no "$([[ -e "$BIN" ]] && echo yes || echo no)"
check "dry-run 后 unit 未创建"  no "$([[ -e "$UNIT" ]] && echo yes || echo no)"
check "dry-run 后数据目录未创建" no "$([[ -d "$DATA_DIR" ]] && echo yes || echo no)"
check "dry-run 后未写安装日志" no "$([[ -e "$INSTALL_LOG" ]] && echo yes || echo no)"

# ───────────── 2. 正式安装 ─────────────
head2 "2. 正式安装"
run_installer --yes "${PORT_ARGS[@]}" "${DOMAIN_ARGS[@]}"
check "安装退出码" 0 "$INSTALL_RC"
if [[ $INSTALL_RC -ne 0 ]]; then
  say ""
  say "安装失败，后续检查跳过。完整输出见 $LOG"
  say "通过 $PASS 项，失败 $FAIL 项"
  exit 1
fi

check "二进制已安装"   yes "$([[ -x "$BIN" ]] && echo yes || echo no)"
check "unit 已写入"    yes "$([[ -f "$UNIT" ]] && echo yes || echo no)"
check "gacl 已安装"    yes "$([[ -x "$CLI" ]] && echo yes || echo no)"
check "data.json 已生成" yes "$([[ -f "$DATA_FILE" ]] && echo yes || echo no)"
check "server.env 权限 600" 600 "$(stat -c '%a' "$ENV_FILE" 2>/dev/null || echo 缺失)"
check "数据目录权限 700"   700 "$(stat -c '%a' "$DATA_DIR" 2>/dev/null || echo 缺失)"
check "sysctl 已写入"  yes "$([[ -f "$SYSCTL" ]] && echo yes || echo no)"
check "安装日志已写入" yes "$([[ -f "$INSTALL_LOG" ]] && echo yes || echo no)"
check_ok "服务 active" systemctl is-active --quiet game-accel-server

UDP_PORT="$(grep -oE -- '--listen 0\.0\.0\.0:[0-9]+' "$UNIT" | grep -oE '[0-9]+$' || true)"
TCP_PORT="$(grep -oE -- '--tcp-listen 0\.0\.0\.0:[0-9]+' "$UNIT" | grep -oE '[0-9]+$' || true)"
PANEL_PORT="$(grep -oE -- '--panel-listen 127\.0\.0\.1:[0-9]+' "$UNIT" | grep -oE '[0-9]+$' || true)"
say "  实际端口: UDP=${UDP_PORT:-无} TCP=${TCP_PORT:-无} PANEL=${PANEL_PORT:-无}"
check "UDP 端口在监听"  yes "$(ss -lun 2>/dev/null | awk 'NR>1{print $4}' | grep -qE "[:.]${UDP_PORT}\$" && echo yes || echo no)"
check "面板端口仅本地监听" yes "$(ss -ltn 2>/dev/null | awk 'NR>1{print $4}' | grep -qx "127.0.0.1:${PANEL_PORT}" && echo yes || echo no)"
if [[ -n "$TCP_PORT" ]]; then
  check "TCP 端口在监听" yes "$(ss -ltn 2>/dev/null | awk 'NR>1{print $4}' | grep -qE "[:.]${TCP_PORT}\$" && echo yes || echo no)"
fi

# 伪装回落：未鉴权 HTTPS 请求由服务端自己接管（不需要 nginx）。
# 注意：无域名且未给 --site 时不传 --masquerade-dir，服务端对未鉴权请求直接关闭连接
# （run_fallback 只在 masquerade_dir 存在时才回响应），所以这里期望连不上。
if [[ -n "$TCP_PORT" ]]; then
  head2 "2b. 伪装回落（TCP ${TCP_PORT}，未配置伪装目录）"
  body=/tmp/gacl-smoke-body; hdr=/tmp/gacl-smoke-hdr
  code="$(curl -sk --http1.1 --max-time 10 -D "$hdr" -o "$body" -w '%{http_code}' \
    "https://127.0.0.1:${TCP_PORT}/" 2>/dev/null || true)"
  say "  HTTP 状态码: ${code:-000}"
  if [[ -n "$DOMAIN" ]]; then
    check "有域名+伪装页 → 200" 200 "$code"
    check "返回占位页内容" yes "$(grep -q 'Welcome' "$body" 2>/dev/null && echo yes || echo no)"
    check "响应头伪装成 nginx" yes "$(grep -qi '^server: nginx' "$hdr" 2>/dev/null && echo yes || echo no)"
  else
    check "无伪装目录 → 服务端关闭连接" 000 "${code:-000}"
  fi
fi
check "未新增 nginx" "$NGINX_BEFORE" "$(command -v nginx 2>/dev/null || echo none)"

# ───────────── 3. 重跑应幂等且不重启 ─────────────
head2 "3. 重跑幂等"
before_bin="$(sha256sum "$BIN" | awk '{print $1}')"
before_unit="$(sha256sum "$UNIT" | awk '{print $1}')"
before_start="$(systemctl show -p ExecMainStartTimestampMonotonic --value game-accel-server)"
run_installer --yes "${PORT_ARGS[@]}" "${DOMAIN_ARGS[@]}"
check "重跑退出码" 0 "$INSTALL_RC"
check "二进制未被重装" "$before_bin" "$(sha256sum "$BIN" | awk '{print $1}')"
check "unit 内容未变"   "$before_unit" "$(sha256sum "$UNIT" | awk '{print $1}')"
check "服务未被重启"    "$before_start" "$(systemctl show -p ExecMainStartTimestampMonotonic --value game-accel-server)"
check "输出含跳过提示" yes "$(grep -qE '无变化|跳过' <<<"$INSTALL_OUT" && echo yes || echo no)"
check_ok "重跑后服务仍 active" systemctl is-active --quiet game-accel-server

# ───────────── 3b. --site 伪装回落（无域名、无 certbot 也能测）─────────────
# 这是「不需要 nginx」的核心路径：--masquerade-dir 由服务端自己在 AnyTLS TCP 回落上提供。
if [[ -n "$TCP_PORT" ]]; then
  head2 "3b. --site 伪装回落"
  SITE_TMP=/tmp/gacl-smoke-site
  mkdir -p "$SITE_TMP"
  printf '<!doctype html><html><head><title>Smoke</title></head><body><h1>smoke-site-marker</h1></body></html>\n' \
    > "$SITE_TMP/index.html"
  run_installer --yes "${PORT_ARGS[@]}" --site "$SITE_TMP"
  check "--site 安装退出码" 0 "$INSTALL_RC"
  check "unit 含 --masquerade-dir" yes "$(grep -q -- "--masquerade-dir ${SITE_TMP}" "$UNIT" && echo yes || echo no)"
  check_ok "--site 后服务 active" systemctl is-active --quiet game-accel-server

  body=/tmp/gacl-smoke-body2; hdr=/tmp/gacl-smoke-hdr2
  code="$(curl -sk --http1.1 --max-time 10 -D "$hdr" -o "$body" -w '%{http_code}' \
    "https://127.0.0.1:${TCP_PORT}/" 2>/dev/null || true)"
  say "  /            → HTTP ${code:-000}"
  check "伪装页 → 200" 200 "${code:-000}"
  check "返回自定义页面内容" yes "$(grep -q 'smoke-site-marker' "$body" 2>/dev/null && echo yes || echo no)"
  check "响应头伪装成 nginx" yes "$(grep -qi '^server: nginx' "$hdr" 2>/dev/null && echo yes || echo no)"
  code404="$(curl -sk --http1.1 --max-time 10 -o /tmp/gacl-smoke-404 -w '%{http_code}' \
    "https://127.0.0.1:${TCP_PORT}/no-such-path" 2>/dev/null || true)"
  say "  /no-such-path → HTTP ${code404:-000}"
  check "不存在的路径 → 404" 404 "${code404:-000}"
fi

# ───────────── 4. gacl ─────────────
head2 "4. gacl"
status_out="$(gacl status 2>&1)"; status_rc=$?
printf '%s\n' "$status_out" >>"$LOG"
check "gacl status 退出码" 0 "$status_rc"
check "status 显示运行中" yes "$(grep -q '运行中' <<<"$status_out" && echo yes || echo no)"
check "status 只提示密码已加密" yes "$(grep -q '已加密存储' <<<"$status_out" && echo yes || echo no)"
check "status 不泄露密码哈希" no "$(grep -q 'pbkdf2\$' <<<"$status_out" && echo yes || echo no)"

links_out="$(gacl links 2>&1)"; links_rc=$?
printf '%s\n' "$links_out" >>"$LOG"
check "gacl links 退出码" 0 "$links_rc"
check "links 含 gacl://" yes "$(grep -q 'gacl://' <<<"$links_out" && echo yes || echo no)"
check "links 含 hysteria2://" yes "$(grep -q 'hysteria2://' <<<"$links_out" && echo yes || echo no)"
if [[ -n "$TCP_PORT" ]]; then
  check "links 含 anytls://" yes "$(grep -q 'anytls://' <<<"$links_out" && echo yes || echo no)"
fi

pw_out="$(printf 'smoke123456\nsmoke123456\n' | gacl passwd 2>&1)"; pw_rc=$?
printf '%s\n' "$pw_out" >>"$LOG"
check "gacl passwd 退出码" 0 "$pw_rc"
# 服务端在启动时把明文 admin_pass 重新哈希并落盘，需要等它写完（实测是竞态，不是缺陷）
for _ in $(seq 1 30); do
  if grep -qF 'pbkdf2$' "$DATA_FILE" 2>/dev/null; then break; fi
  sleep 0.5
done
check "密码已哈希为 pbkdf2" yes "$(grep -qF 'pbkdf2$' "$DATA_FILE" 2>/dev/null && echo yes || echo no)"
check "密码未明文落盘" no "$(grep -qF 'smoke123456' "$DATA_FILE" 2>/dev/null && echo yes || echo no)"
check_ok "改密后服务仍 active" systemctl is-active --quiet game-accel-server

# ───────────── 5. 卸载 ─────────────
if [[ "$KEEP" == "1" ]]; then
  head2 "5. 卸载（已跳过 --keep）"
  say "  已保留安装。手动卸载: gacl uninstall"
else
  head2 "5. 卸载"
  un_out="$(gacl uninstall --yes 2>&1)"; un_rc=$?
  printf '%s\n' "$un_out" >>"$LOG"
  say "$un_out" | tail -12 | sed 's/^/    /' | tee -a "$LOG"
  check "卸载退出码" 0 "$un_rc"
  check "unit 已删除"   no "$([[ -e "$UNIT" ]] && echo yes || echo no)"
  check "unit 备份已删除" no "$([[ -e "${UNIT}.bak" ]] && echo yes || echo no)"
  check "二进制已删除" no "$([[ -e "$BIN" ]] && echo yes || echo no)"
  check "gacl 已删除"  no "$([[ -e "$CLI" ]] && echo yes || echo no)"
  check "sysctl 已删除" no "$([[ -e "$SYSCTL" ]] && echo yes || echo no)"
  check "sysctl 备份已删除" no "$([[ -e "${SYSCTL}.bak" ]] && echo yes || echo no)"
  check "数据目录已删除" no "$([[ -d "$DATA_DIR" ]] && echo yes || echo no)"
  check "安装日志已删除" no "$([[ -e "$INSTALL_LOG" ]] && echo yes || echo no)"
  check "伪装目录已删除" no "$([[ -d "$SITE" ]] && echo yes || echo no)"
  check "服务已不存在" no "$(systemctl list-unit-files 2>/dev/null | grep -q '^game-accel-server' && echo yes || echo no)"
fi

# ───────────── 汇总 ─────────────
head2 "汇总"
say "通过 $PASS 项，失败 $FAIL 项"
if [[ $FAIL -gt 0 ]]; then
  say ""
  say "失败项："
  for f in "${FAILURES[@]}"; do say "  - $f"; done
fi
say ""
say "未覆盖：HTTP/3 伪装、真实客户端连通、certbot 签发与续签（除非用了 --domain）"
say "日志: $LOG"
[[ $FAIL -eq 0 ]]
