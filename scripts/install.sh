#!/usr/bin/env bash
set -euo pipefail

# GameAccel All-in-One 服务端安装器
#
# 流程：预检（只读，不改系统）→ 装二进制（校验 SHA256）→ 写配置（幂等，覆盖前备份）→ 启动。
#
# 伪装站点由服务端自己提供：--masquerade-dir 同时覆盖 QUIC/HTTP3 与 AnyTLS TCP 回落
# （见 crates/server/src/anytls.rs 的 run_fallback），因此不需要 Nginx / Hugo。
# 证书用 certbot --standalone（需要 80 端口空闲），或用 --cert/--key 指向已有证书。
#
# 用法：
#   install.sh --domain example.com                     # 其余参数交互补齐
#   install.sh --domain example.com --udp 443 --tcp 443 --no-site --yes
#   install.sh --domain example.com --site /srv/www    # 用自己的静态目录做伪装
#   install.sh --uninstall
#   GACL_BIN_URL=https://.../game-accel-server-vX-linux-x86_64.tar.gz bash install.sh
#
# 完整参数见 --help。GACL_* 环境变量继续兼容（等价于对应 flag 的默认值）。

# ───────────────────────── 常量 ─────────────────────────
BIN_PATH="/usr/local/bin/game-accel-server"
CLI_PATH="/usr/local/bin/gacl"
SERVICE_NAME="game-accel-server"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
DATA_DIR="/etc/game-accel"
DATA_FILE="${DATA_DIR}/data.json"
ENV_FILE="${DATA_DIR}/server.env"
SYSCTL_FILE="/etc/sysctl.d/99-game-accel.conf"
SITE_DIR="/var/www/gacl-site"
SITE_MARKER="${SITE_DIR}/.gacl-managed"
LOG_FILE="/var/log/gacl-install.log"

RED=$'\033[0;31m'; GREEN=$'\033[0;32m'; YELLOW=$'\033[1;33m'; CYAN=$'\033[0;36m'; NC=$'\033[0m'

# ───────────────────────── 默认值（兼容 GACL_*）─────────────────────────
BIN_URL="${GACL_BIN_URL:-}"
DOMAIN="${GACL_DOMAIN:-${GACL_SNI:-}}"
PUBLIC_HOST="${GACL_PUBLIC_HOST:-}"
UDP_PORT="${GACL_UDP_PORT:-}"
TCP_PORT="${GACL_TCP_PORT:-}"
PANEL_PORT="${GACL_PANEL_PORT:-9090}"
PANEL_SET=0
if [[ -n "${GACL_PANEL_PORT:-}" ]]; then PANEL_SET=1; fi
SITE_ARG="${GACL_MASQUERADE_DIR:-}"
SITE_ENABLED=1
if [[ "${GACL_DEPLOY_SITE:-1}" == "0" ]]; then SITE_ENABLED=0; fi
CERT_ARG=""; KEY_ARG=""; EMAIL=""
FORCE=0; DRY_RUN=0; ASSUME_YES=0; UNINSTALL=0
SKIP_DNS="${GACL_SKIP_DNS_CHECK:-0}"; SKIP_CHECKSUM=0

# ───────────────────────── 输出与日志 ─────────────────────────
_ts() { date '+%Y-%m-%d %H:%M:%S'; }
say() {
  local level="$1" color="$2"; shift 2
  printf '%s[%s]%s %s\n' "$color" "$level" "$NC" "$*"
  # --dry-run 不应留下任何痕迹，日志也不写
  if [[ "$DRY_RUN" != "1" ]]; then
    # 整个分组重定向 stderr：日志目录不存在时也不能把 shell 的重定向报错漏到终端
    { printf '[%s] [%s] %s\n' "$(_ts)" "$level" "$*" >>"$LOG_FILE"; } 2>/dev/null || true
  fi
}
info() { say INFO "$CYAN" "$@"; }
ok()   { say OK   "$GREEN" "$@"; }
warn() { say WARN "$YELLOW" "$@"; }
die()  { say ERR  "$RED" "$@"; exit 1; }

# 所有会改动系统的动作都走 run / run_q，--dry-run 时只打印不执行。
run() {
  if [[ "$DRY_RUN" == "1" ]]; then printf '%s[dry-run]%s %s\n' "$YELLOW" "$NC" "$*"; return 0; fi
  "$@"
}
# 输出写进日志：成功不刷屏，失败才回显（apt / certbot / systemctl 这类命令用）
run_q() {
  if [[ "$DRY_RUN" == "1" ]]; then printf '%s[dry-run]%s %s\n' "$YELLOW" "$NC" "$*"; return 0; fi
  local out rc=0
  out="$("$@" 2>&1)" || rc=$?
  { printf '%s\n' "$out" >>"$LOG_FILE"; } 2>/dev/null || true
  if [[ $rc -ne 0 ]]; then printf '%s\n' "$out" >&2; return "$rc"; fi
}

# 写入文件（内容来自 stdin）。仅在内容变化时落盘，变化前备份。
# 返回 0 = 已写入；1 = 无变化。调用方必须用 if 判断。
write_if_changed() {
  local path="$1" mode="${2:-644}" tmp changed=1
  tmp="$(mktemp)"
  cat >"$tmp"
  if [[ -f "$path" ]] && cmp -s "$tmp" "$path"; then changed=0; fi
  if [[ "$changed" == "0" ]]; then rm -f "$tmp"; info "无变化，跳过 ${path}"; return 1; fi
  if [[ "$DRY_RUN" == "1" ]]; then
    rm -f "$tmp"; printf '%s[dry-run]%s 写入 %s\n' "$YELLOW" "$NC" "$path"; return 0
  fi
  if [[ -f "$path" ]]; then cp -a "$path" "${path}.bak"; info "已备份 ${path} -> ${path}.bak"; fi
  install -m "$mode" "$tmp" "$path"
  rm -f "$tmp"
  ok "已写入 ${path}"
}

# ───────────────────────── 参数解析 ─────────────────────────
usage() {
  cat <<'EOF'
用法: install.sh [选项]

  --domain <fqdn>       已解析到本机的域名；省略则用自签证书（仅测试）
  --public-host <host>  节点对外连接地址（默认: 域名，否则本机公网 IP）
  --udp <port>          QUIC UDP 监听端口（默认: 443 空闲则 443，否则 8443）
  --tcp <port|none>     AnyTLS TCP 监听端口（默认: 443 空闲则 443，否则 8444；none 禁用）
  --panel <port>        Web 管理后台端口，仅监听 127.0.0.1（默认: 9090）
  --site <dir>          用已有静态目录做伪装站点（不写入任何文件）
  --no-site             不部署伪装站点（服务端对未鉴权请求返回 nginx 风格 404）
  --cert <path>         使用已有证书（需同时给 --key），跳过 certbot
  --key <path>          已有证书的私钥
  --email <addr>        certbot 注册邮箱（用于证书到期提醒）
  --force               忽略"已完成"检测，全部重做
  --skip-dns-check      域名未解析到本机时仍然继续
  --skip-checksum       跳过下载二进制的 SHA256 校验（不推荐）
  --yes                 不交互，未指定的参数取默认值
  --dry-run             只打印将要执行的动作，不改动系统
  --uninstall           卸载（等价于 gacl uninstall）
  -h, --help            显示本帮助

环境变量（等价于对应选项的默认值）:
  GACL_BIN_URL GACL_DOMAIN GACL_PUBLIC_HOST GACL_UDP_PORT GACL_TCP_PORT
  GACL_PANEL_PORT GACL_MASQUERADE_DIR GACL_DEPLOY_SITE GACL_TOKEN
  GACL_PANEL_PASS GACL_SKIP_DNS_CHECK
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain)        DOMAIN="${2:-}"; shift 2 ;;
    --domain=*)      DOMAIN="${1#*=}"; shift ;;
    --public-host)   PUBLIC_HOST="${2:-}"; shift 2 ;;
    --public-host=*) PUBLIC_HOST="${1#*=}"; shift ;;
    --udp)           UDP_PORT="${2:-}"; shift 2 ;;
    --udp=*)         UDP_PORT="${1#*=}"; shift ;;
    --tcp)           TCP_PORT="${2:-}"; shift 2 ;;
    --tcp=*)         TCP_PORT="${1#*=}"; shift ;;
    --panel)         PANEL_PORT="${2:-}"; PANEL_SET=1; shift 2 ;;
    --panel=*)       PANEL_PORT="${1#*=}"; PANEL_SET=1; shift ;;
    --site)          SITE_ARG="${2:-}"; shift 2 ;;
    --site=*)        SITE_ARG="${1#*=}"; shift ;;
    --no-site)       SITE_ENABLED=0; shift ;;
    --cert)          CERT_ARG="${2:-}"; shift 2 ;;
    --cert=*)        CERT_ARG="${1#*=}"; shift ;;
    --key)           KEY_ARG="${2:-}"; shift 2 ;;
    --key=*)         KEY_ARG="${1#*=}"; shift ;;
    --email)         EMAIL="${2:-}"; shift 2 ;;
    --email=*)       EMAIL="${1#*=}"; shift ;;
    --force)         FORCE=1; shift ;;
    --skip-dns-check) SKIP_DNS=1; shift ;;
    --skip-checksum) SKIP_CHECKSUM=1; shift ;;
    --yes|-y)        ASSUME_YES=1; shift ;;
    --dry-run)       DRY_RUN=1; shift ;;
    --uninstall)     UNINSTALL=1; shift ;;
    -h|--help)       usage; exit 0 ;;
    *)               die "未知参数: $1（--help 查看用法）" ;;
  esac
done

# ───────────────────────── 小工具 ─────────────────────────
valid_port() { [[ "$1" =~ ^[0-9]+$ ]] && (( $1 >= 1 && $1 <= 65535 )); }
valid_domain() {
  [[ "$1" =~ ^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$ ]]
}
rand_str() {
  local len="${1:-20}"
  (tr -dc 'A-Za-z0-9' </dev/urandom || true) | head -c "$len"
}
detect_public_ip() {
  curl -fsSL4 --max-time 6 https://ifconfig.me 2>/dev/null \
    || curl -fsSL4 --max-time 6 https://api.ipify.org 2>/dev/null \
    || hostname -I 2>/dev/null | awk '{print $1}'
}
resolve_domain_ipv4s() {
  local domain="$1"
  if command -v getent >/dev/null 2>&1; then
    getent ahostsv4 "$domain" 2>/dev/null | awk '{print $1}' | sort -u
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c 'import socket,sys; print("\n".join(sorted({i[4][0] for i in socket.getaddrinfo(sys.argv[1], None, socket.AF_INET)})))' \
      "$domain" 2>/dev/null || true
  fi
}
# ss 的本地地址在第 4 列（State Recv-Q Send-Q Local Peer）
port_in_use() {
  local proto="$1" port="$2" out
  if [[ "$proto" == "udp" ]]; then out="$(ss -lun 2>/dev/null || true)"; else out="$(ss -ltn 2>/dev/null || true)"; fi
  awk 'NR>1 {print $4}' <<<"$out" | grep -qE "[:.]${port}\$"
}
# 证书在 <days> 天内不会过期则返回 0。
# 用 openssl -checkend 直接判断，不依赖 date -d 的日期格式解析。
cert_valid_for_days() { # <path> <days>
  openssl x509 -checkend $(( $2 * 86400 )) -noout -in "$1" >/dev/null 2>&1
}
ask() {
  local prompt="$1" default="${2:-}" ans=""
  if [[ -n "$default" ]]; then
    read -r -p "${prompt} [${default}]: " ans || true
  else
    read -r -p "${prompt}: " ans || true
  fi
  printf '%s' "${ans:-$default}"
}

# ───────────────────────── 预检（只读）─────────────────────────
EXISTING_EXEC=""
load_existing_unit() {
  EXISTING_EXEC="$(systemctl cat "$SERVICE_NAME" 2>/dev/null | grep -m1 '^ExecStart=' || true)"
}
port_is_ours() { # <flag> <port>
  [[ -n "$EXISTING_EXEC" ]] || return 1
  grep -qE -- "${1} [^ ]*:${2}( |$)" <<<"$EXISTING_EXEC"
}
# 端口可用 = 空闲，或占用者就是本服务自己（升级/重跑场景）
port_usable() { # <proto> <port> <flag>
  port_in_use "$1" "$2" || return 0
  port_is_ours "$3" "$2"
}
default_udp_port() { if port_usable udp 443 --listen; then echo 443; else echo 8443; fi; }
default_tcp_port() { if port_usable tcp 443 --tcp-listen; then echo 443; else echo 8444; fi; }
require_port_free() { # <proto> <port> <label> [flag]
  if port_in_use "$1" "$2"; then
    if [[ -n "${4:-}" ]] && port_is_ours "$4" "$2"; then
      info "端口 $2 ($3) 由本服务占用（升级场景），继续"
      return 0
    fi
    die "端口 $2 ($3) 已被其他进程占用，请换端口或先停掉占用进程"
  fi
}

TMP_DIR=""
cleanup() {
  if [[ -n "$TMP_DIR" && -d "$TMP_DIR" ]]; then rm -rf "$TMP_DIR"; fi
}

BIN_SRC=""; EXTRACT_DIR=""; PUBLIC_IP=""
need_certbot=0; INSTALL_CERTBOT=0; NEED_RESTART=0; LE_CERT=""; CERT_PATH=""; KEY_PATH=""; SITE_ROOT=""

preflight() {
  [[ $EUID -eq 0 ]] || die "请用 root 运行（sudo bash install.sh）"
  # --dry-run 不留痕迹：连日志文件都不创建
  if [[ "$DRY_RUN" != "1" ]]; then
    { printf '[%s] [START] install.sh\n' "$(_ts)" >>"$LOG_FILE"; } 2>/dev/null || true
  fi

  local arch
  arch="$(uname -m)"
  case "$arch" in
    x86_64|amd64) ;;
    aarch64|arm64) ;;
    *) die "暂不支持的架构: ${arch}" ;;
  esac

  command -v systemctl >/dev/null 2>&1 || die "需要 systemd（未找到 systemctl）"
  for cmd in curl tar sha256sum python3 ss; do
    command -v "$cmd" >/dev/null 2>&1 || die "缺少依赖命令: ${cmd}"
  done

  if [[ -z "$PUBLIC_IP" ]]; then PUBLIC_IP="$(detect_public_ip || true)"; fi
  [[ -n "$PUBLIC_IP" ]] || warn "无法探测本机公网 IP，节点地址需要手动指定"
  [[ -n "$PUBLIC_HOST" ]] || die "无法确定节点对外地址，请用 --public-host 指定"

  # 端口与域名校验
  valid_port "$PANEL_PORT" || die "--panel 不是合法端口: ${PANEL_PORT}"
  if [[ -n "$DOMAIN" ]] && ! valid_domain "$DOMAIN"; then
    die "域名格式不合法: ${DOMAIN}"
  fi
  if [[ "$TCP_PORT" != "none" ]] && ! valid_port "$TCP_PORT"; then
    die "--tcp 必须是端口号或 none: ${TCP_PORT}"
  fi
  valid_port "$UDP_PORT" || die "--udp 不是合法端口: ${UDP_PORT}"

  load_existing_unit
  require_port_free udp "$UDP_PORT" "QUIC UDP" --listen
  if [[ "$TCP_PORT" != "none" ]]; then
    require_port_free tcp "$TCP_PORT" "AnyTLS TCP" --tcp-listen
  fi
  require_port_free tcp "$PANEL_PORT" "Web 面板" --panel-listen

  # 证书来源：--cert/--key > 已有有效证书 > certbot > 自签
  if [[ -n "$CERT_ARG" || -n "$KEY_ARG" ]]; then
    [[ -n "$CERT_ARG" && -n "$KEY_ARG" ]] || die "--cert 与 --key 必须同时提供"
    [[ -f "$CERT_ARG" ]] || die "--cert 指定的文件不存在: ${CERT_ARG}"
    [[ -f "$KEY_ARG" ]] || die "--key 指定的文件不存在: ${KEY_ARG}"
    CERT_PATH="$CERT_ARG"; KEY_PATH="$KEY_ARG"
  elif [[ -n "$DOMAIN" ]]; then
    LE_CERT="/etc/letsencrypt/live/${DOMAIN}/fullchain.pem"
    if [[ -f "$LE_CERT" && "$FORCE" != "1" ]] && cert_valid_for_days "$LE_CERT" 30; then
      ok "已有证书 30 天内不会过期，跳过签发: ${LE_CERT}"
      CERT_PATH="$LE_CERT"; KEY_PATH="/etc/letsencrypt/live/${DOMAIN}/privkey.pem"
    else
      need_certbot=1
    fi
  fi

  if [[ "$need_certbot" == "1" ]]; then
    if ! command -v certbot >/dev/null 2>&1; then
      command -v apt-get >/dev/null 2>&1 \
        || die "未找到 certbot，且当前系统不是 Debian/Ubuntu。请手动安装 certbot，或用 --cert/--key 提供已有证书"
      INSTALL_CERTBOT=1
    fi
    require_port_free tcp 80 "certbot HTTP-01 验证"
    check_dns
  fi

  if [[ -n "$SITE_ARG" ]]; then
    [[ -d "$SITE_ARG" ]] || die "--site 指定的目录不存在: ${SITE_ARG}"
  fi

  fetch_binary
}

check_dns() {
  local resolved
  info "检查域名 ${DOMAIN} 的 A 记录..."
  resolved="$(resolve_domain_ipv4s "$DOMAIN" || true)"
  if [[ -n "$resolved" ]] && grep -Fxq "$PUBLIC_IP" <<<"$resolved"; then
    ok "DNS 校验通过: ${DOMAIN} -> ${PUBLIC_IP}"
    return 0
  fi
  if [[ -z "$resolved" ]]; then
    warn "未查询到 ${DOMAIN} 的 IPv4 (A) 记录"
  else
    warn "域名解析为 $(tr '\n' ' ' <<<"$resolved")，本机公网 IP 为 ${PUBLIC_IP}"
  fi
  if [[ "$SKIP_DNS" == "1" ]]; then
    warn "已指定 --skip-dns-check，继续（证书签发大概率会失败）"
    return 0
  fi
  if [[ -t 0 && "$ASSUME_YES" != "1" ]]; then
    local yn=""
    read -r -p "仍要继续申请证书吗? [y/N]: " yn || true
    [[ "$yn" =~ ^[Yy]$ ]] || die "已取消。请先把 A 记录指向 ${PUBLIC_IP} 再重试"
    return 0
  fi
  die "DNS 未指向本机 IP (${PUBLIC_IP})，中止安装（确认无误可加 --skip-dns-check）"
}

fetch_expected_sha256() { # <base_url> <asset_name>
  local sums
  sums="$(curl -fsSL --max-time 30 "${1}/SHA256SUMS.txt" 2>/dev/null || true)"
  [[ -n "$sums" ]] || return 1
  awk -v n="$2" '$2 == n || $2 == "*" n {print $1; exit}' <<<"$sums"
}

fetch_binary() {
  if [[ -z "$BIN_URL" ]]; then
    if [[ -f ./game-accel-server ]]; then BIN_SRC="./game-accel-server"
    elif [[ -f ./server ]]; then BIN_SRC="./server"
    elif [[ -x "$BIN_PATH" ]]; then BIN_SRC=""
    else die "未找到服务端二进制：请设置 GACL_BIN_URL，或把 game-accel-server 放到当前目录"
    fi
    return 0
  fi

  local base="${BIN_URL%/*}" name="${BIN_URL##*/}" pkg actual expected
  TMP_DIR="$(mktemp -d)"
  pkg="${TMP_DIR}/download"
  info "下载服务端: ${BIN_URL}"
  curl -fsSL --retry 3 --max-time 300 "$BIN_URL" -o "$pkg" || die "下载失败: ${BIN_URL}"

  if [[ "$SKIP_CHECKSUM" == "1" ]]; then
    warn "已跳过 SHA256 校验（--skip-checksum）"
  else
    expected="$(fetch_expected_sha256 "$base" "$name" || true)"
    [[ -n "$expected" ]] || die "未能获取 ${base}/SHA256SUMS.txt，无法校验；确认来源可信后可加 --skip-checksum"
    actual="$(sha256sum "$pkg" | awk '{print $1}')"
    [[ "$actual" == "$expected" ]] || die "SHA256 不匹配（期望 ${expected}，实际 ${actual}），已中止"
    ok "SHA256 校验通过"
  fi

  if [[ "$BIN_URL" == *.tar.gz || "$BIN_URL" == *.tgz ]]; then
    EXTRACT_DIR="${TMP_DIR}/x"
    mkdir -p "$EXTRACT_DIR"
    tar -xzf "$pkg" -C "$EXTRACT_DIR"
    BIN_SRC="$(find "$EXTRACT_DIR" -maxdepth 2 -type f \( -name server -o -name game-accel-server \) | head -n 1)"
    [[ -n "$BIN_SRC" ]] || die "压缩包中未找到服务端二进制"
  else
    BIN_SRC="$pkg"
  fi
}

# ───────────────────────── 安装步骤（幂等）─────────────────────────
step_binary() {
  if [[ -z "$BIN_SRC" ]]; then
    ok "保留已安装的二进制 ${BIN_PATH}"
    return 0
  fi
  if [[ -x "$BIN_PATH" ]] && cmp -s "$BIN_SRC" "$BIN_PATH"; then
    ok "二进制与已安装版本一致，跳过"
    return 0
  fi
  run install -m 755 "$BIN_SRC" "$BIN_PATH"
  NEED_RESTART=1
  ok "已安装 ${BIN_PATH}"
}

step_sysctl() {
  local content
  content="$(cat <<'EOF'
net.core.rmem_max = 8388608
net.core.wmem_max = 8388608
net.core.rmem_default = 1048576
net.core.wmem_default = 1048576
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
EOF
)"
  if printf '%s\n' "$content" | write_if_changed "$SYSCTL_FILE" 644; then
    run sysctl --system
    ok "已应用内核 UDP 缓冲与 BBR 参数"
  fi
}

step_data_dir() {
  run mkdir -p "$DATA_DIR"
  run chmod 700 "$DATA_DIR"
  if [[ "$DRY_RUN" != "1" ]]; then
    # 复用已有 token，避免重装时把种子 token 换掉
    local existing_token=""
    if [[ -f "$ENV_FILE" ]]; then
      existing_token="$(grep -m1 '^GACL_TOKEN=' "$ENV_FILE" 2>/dev/null | cut -d= -f2- || true)"
    fi
    local token="${GACL_TOKEN:-${existing_token:-$(rand_str 24)}}"
    local content
    content="# 仅在 data.json 尚不存在时用于初始化；之后以 data.json 为准"$'\n'"GACL_TOKEN=${token}"
    if [[ -n "${GACL_PANEL_PASS:-}" ]]; then
      local esc="${GACL_PANEL_PASS//\\/\\\\}"
      esc="${esc//\"/\\\"}"
      content+=$'\n'"GACL_PANEL_PASS=\"${esc}\""
    fi
    if printf '%s\n' "$content" | write_if_changed "$ENV_FILE" 600; then :; fi
    # 服务端只在首次初始化时套用 GACL_PANEL_PASS；已存在 data.json 时这里显式重置
    if [[ -f "$DATA_FILE" && -n "${GACL_PANEL_PASS:-}" ]]; then
      GACL_NEW_PASS="$GACL_PANEL_PASS" python3 - "$DATA_FILE" <<'PY'
import json, os, sys

path, new_pass = sys.argv[1], os.environ["GACL_NEW_PASS"]
d = json.load(open(path))
d["admin_pass"] = new_pass
tmp = path + ".tmp"
with open(tmp, "w") as f:
    json.dump(d, f, indent=2, ensure_ascii=False)
os.chmod(tmp, 0o600)
os.replace(tmp, path)
PY
      NEED_RESTART=1
      ok "已按 GACL_PANEL_PASS 重置面板密码"
    fi
  fi
}

step_cert() {
  [[ "$need_certbot" == "1" ]] || return 0
  if [[ "$INSTALL_CERTBOT" == "1" ]]; then
    info "安装 certbot..."
    run_q env DEBIAN_FRONTEND=noninteractive apt-get update -qq
    run_q env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq certbot
  fi
  local email_args=(--register-unsafely-without-email)
  if [[ -n "$EMAIL" ]]; then email_args=(--email "$EMAIL"); fi
  info "通过 Let's Encrypt 为 ${DOMAIN} 签发证书（certbot standalone，需要 80 端口）..."
  run_q certbot certonly --standalone -d "$DOMAIN" --cert-name "$DOMAIN" \
    --non-interactive --agree-tos --keep-until-expiring "${email_args[@]}"
  CERT_PATH="$LE_CERT"; KEY_PATH="/etc/letsencrypt/live/${DOMAIN}/privkey.pem"
  NEED_RESTART=1

  # 续签后重启服务端加载新证书。standalone 续签同样需要 80 端口空闲（本安装器不占用 80）。
  run mkdir -p /etc/letsencrypt/renewal-hooks/deploy
  if cat <<'EOF' | write_if_changed /etc/letsencrypt/renewal-hooks/deploy/reload-gacl.sh 755; then :; fi
#!/usr/bin/env bash
systemctl restart game-accel-server >/dev/null 2>&1 || true
EOF
  run systemctl enable --now certbot.timer
  ok "证书就绪，certbot.timer 负责自动续签"
}

step_site() {
  SITE_ROOT=""
  if [[ -n "$SITE_ARG" ]]; then
    SITE_ROOT="$SITE_ARG"
    info "使用自定义伪装目录: ${SITE_ROOT}"
    return 0
  fi
  [[ "$SITE_ENABLED" == "1" && -n "$DOMAIN" ]] || return 0
  SITE_ROOT="$SITE_DIR"
  run mkdir -p "$SITE_DIR"
  if [[ -f "${SITE_DIR}/index.html" && "$FORCE" != "1" ]]; then
    info "已存在 ${SITE_DIR}/index.html，跳过（--force 可覆盖）"
  else
    if cat <<'EOF' | write_if_changed "${SITE_DIR}/index.html" 644; then :; fi
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Welcome</title>
</head>
<body>
<h1>Welcome</h1>
<p>This page is intentionally minimal.</p>
</body>
</html>
EOF
    warn "伪装页是通用占位页，所有部署内容相同；想更像真实站点请用 --site <你的静态目录>"
  fi
  run touch "$SITE_MARKER"
}

step_service() {
  local args=(--listen "0.0.0.0:${UDP_PORT}")
  if [[ "$TCP_PORT" != "none" ]]; then args+=(--tcp-listen "0.0.0.0:${TCP_PORT}"); fi
  args+=(--panel-listen "127.0.0.1:${PANEL_PORT}" --data-file "$DATA_FILE"
         --public-host "$PUBLIC_HOST" --sni "${DOMAIN:-localhost}")
  if [[ -n "$CERT_PATH" ]]; then args+=(--cert "$CERT_PATH" --key "$KEY_PATH"); fi
  if [[ -n "$SITE_ROOT" ]]; then args+=(--masquerade-dir "$SITE_ROOT"); fi

  local unit
  unit="$(cat <<EOF
[Unit]
Description=GameAccel All-in-One QUIC/UDP + AnyTLS/TCP Server & Web Panel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=-${ENV_FILE}
ExecStart=${BIN_PATH} ${args[*]}
Restart=always
RestartSec=3
LimitNOFILE=65535
Environment=RUST_LOG=info

[Install]
WantedBy=multi-user.target
EOF
)"
  local changed=0
  if printf '%s\n' "$unit" | write_if_changed "$SERVICE_FILE" 644; then changed=1; fi
  if [[ "$changed" == "1" ]]; then
    run systemctl daemon-reload
    run systemctl enable "$SERVICE_NAME"
    run systemctl restart "$SERVICE_NAME"
  elif [[ "$NEED_RESTART" == "1" ]]; then
    info "二进制、证书或面板密码已更新，重启服务使变更生效"
    run systemctl restart "$SERVICE_NAME"
  elif [[ "$DRY_RUN" != "1" ]] && ! systemctl is-active --quiet "$SERVICE_NAME"; then
    run systemctl start "$SERVICE_NAME"
  else
    info "服务配置未变化且已在运行，不重启（避免中断现有连接）"
  fi

  [[ "$DRY_RUN" == "1" ]] && return 0
  # 服务初始化（绑定端口、生成 data.json）可能要几秒，最多等 10 秒再判定失败
  local i
  for i in $(seq 1 10); do
    if systemctl is-active --quiet "$SERVICE_NAME"; then break; fi
    sleep 1
  done
  if ! systemctl is-active --quiet "$SERVICE_NAME"; then
    journalctl -u "$SERVICE_NAME" -n 30 --no-pager >&2 || true
    die "服务启动失败，详见 journalctl -u ${SERVICE_NAME} 与 ${LOG_FILE}"
  fi
  ok "服务运行中"
}

step_cli() {
  local -a cands=()
  if [[ -n "$EXTRACT_DIR" ]]; then cands+=("${EXTRACT_DIR}/gacl"); fi
  cands+=("$(dirname "${BASH_SOURCE[0]}")/gacl" "./gacl")
  local src=""
  for c in "${cands[@]}"; do
    if [[ -f "$c" ]]; then src="$c"; break; fi
  done
  if [[ -z "$src" ]]; then
    warn "未找到 gacl 运维脚本（应在压缩包内或脚本同级目录），跳过安装"
    warn "需要运维 CLI 时可手动安装："
    warn "  curl -fsSL https://raw.githubusercontent.com/xuanjinya168/game-accel-rs/main/scripts/gacl -o ${CLI_PATH} && chmod +x ${CLI_PATH}"
    return 0
  fi
  if [[ -f "$CLI_PATH" ]] && cmp -s "$src" "$CLI_PATH"; then
    ok "gacl 未变化，跳过"
    return 0
  fi
  run install -m 755 "$src" "$CLI_PATH"
  ok "已安装 ${CLI_PATH}"
}

# ───────────────────────── 主流程 ─────────────────────────
interactive_fill() {
  [[ -t 0 && "$ASSUME_YES" != "1" ]] || return 0
  if [[ -z "$DOMAIN" ]]; then
    DOMAIN="$(ask "已解析到本机 (${PUBLIC_IP}) 的域名（留空则用自签证书，仅测试）" "")"
  fi
  if [[ -n "$DOMAIN" ]] && ! valid_domain "$DOMAIN"; then
    die "域名格式不合法: ${DOMAIN}"
  fi
  if [[ -z "$PUBLIC_HOST" ]]; then
    PUBLIC_HOST="$(ask "节点对外连接地址" "${DOMAIN:-$PUBLIC_IP}")"
  fi
  if [[ -z "$UDP_PORT" ]]; then
    UDP_PORT="$(ask "QUIC UDP 监听端口" "$(default_udp_port)")"
  fi
  if [[ -z "$TCP_PORT" ]]; then
    TCP_PORT="$(ask "AnyTLS TCP 监听端口（none 禁用）" "$(default_tcp_port)")"
  fi
  if [[ "$PANEL_SET" != "1" ]]; then
    PANEL_PORT="$(ask "Web 管理后台端口（仅 127.0.0.1）" "$PANEL_PORT")"
  fi
  if [[ -z "$SITE_ARG" && "$SITE_ENABLED" == "1" && -n "$DOMAIN" ]]; then
    local yn=""
    read -r -p "部署极简伪装页?（推荐；想更像真实站点请改用 --site <目录>）[Y/n]: " yn || true
    if [[ "$yn" =~ ^[Nn]$ ]]; then SITE_ENABLED=0; fi
  fi
}

apply_defaults() {
  if [[ -z "$PUBLIC_HOST" ]]; then PUBLIC_HOST="${DOMAIN:-$PUBLIC_IP}"; fi
  if [[ -z "$UDP_PORT" ]]; then UDP_PORT="$(default_udp_port)"; fi
  if [[ -z "$TCP_PORT" ]]; then TCP_PORT="$(default_tcp_port)"; fi
}

main() {
  if [[ "$UNINSTALL" == "1" ]]; then
    [[ $EUID -eq 0 ]] || die "请用 root 运行"
    [[ -x "$CLI_PATH" ]] || die "未找到 ${CLI_PATH}，无法自动卸载"
    local -a uninstall_args=()
    if [[ "$ASSUME_YES" == "1" ]]; then uninstall_args+=(--yes); fi
    exec "$CLI_PATH" uninstall "${uninstall_args[@]}"
  fi

  trap cleanup EXIT
  # 先探测公网 IP、读取已有 unit（都只读），供交互提示与默认端口判断使用
  [[ $EUID -eq 0 ]] || die "请用 root 运行（sudo bash install.sh）"
  PUBLIC_IP="$(detect_public_ip || true)"
  load_existing_unit
  interactive_fill
  apply_defaults

  info "预检（不改动系统）..."
  preflight
  ok "预检通过"

  info "安装二进制"; step_binary
  info "内核参数";   step_sysctl
  info "数据目录";   step_data_dir
  info "证书";       step_cert
  info "伪装站点";   step_site
  info "systemd";    step_service
  info "运维 CLI";   step_cli

  echo ""
  ok "GameAccel 安装完成"
  echo -e "  QUIC UDP: ${GREEN}0.0.0.0:${UDP_PORT}${NC}   AnyTLS TCP: ${GREEN}${TCP_PORT}${NC}"
  echo -e "  Web 管理后台（仅 127.0.0.1:${PANEL_PORT}，公网不可扫描）:"
  echo -e "    连入加速器后访问 ${GREEN}http://panel.gacl.local${NC}（TUN 模式 ${GREEN}http://198.18.0.1${NC}）"
  echo -e "  运维命令: ${CYAN}gacl${NC}（status / links / passwd / logs / uninstall）"
  if [[ "$DRY_RUN" != "1" && -x "$CLI_PATH" ]]; then
    for _ in $(seq 1 15); do [[ -f "$DATA_FILE" ]] && break; sleep 1; done
    "$CLI_PATH" links || true
  fi
  echo ""
  info "完整日志: ${LOG_FILE}"
}

main "$@"
