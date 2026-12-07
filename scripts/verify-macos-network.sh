#!/usr/bin/env bash
# GameAccel macOS 接管验收辅助脚本（只读）。
# 只读取路由 / DNS / 系统代理 / 恢复记录，不修改任何系统设置，也不需要管理员授权。
# 用途：在「开启加速」前后分别运行，用同一套断言确认接管生效、以及停止后已完全还原。
#
# 系统代理状态用 `networksetup` 读取：动态库里的
# `State:/Network/Service/<id>/Proxies` 对当前活动服务可能根本不存在（返回 No such key），
# 用它判断会得到假失败。
set -uo pipefail

usage() {
    cat <<'EOF'
用法: scripts/verify-macos-network.sh --expect <baseline|tun|proxy> [选项]

  --expect baseline   停止/断开后：不应残留任何 GameAccel 接管痕迹
  --expect tun        游戏 TUN 生效：半默认路由 + GameAccel DNS + 节点与局域网不回环
  --expect proxy      系统代理生效：HTTP/HTTPS/SOCKS 指向本地监听，PAC 关闭
  --listen <ip:port>  本地混合监听地址（默认 127.0.0.1:1080）
  --server <ip>       节点地址，可重复；用于检查节点流量不回环
  --probe             额外做连通性探测（IPv4/IPv6 TCP、UDP/TCP DNS）
  -h, --help

退出码: 0 全部通过；1 有检查失败；2 参数错误。
恢复记录目录 /private/var/db/gameaccel-network 为 root 私有，如需检查请用 sudo 运行本脚本。
EOF
}

expect=""
listen="127.0.0.1:1080"
probe=0
servers=()

while [ $# -gt 0 ]; do
    case "$1" in
        --expect) expect="${2:-}"; shift 2 ;;
        --listen) listen="${2:-}"; shift 2 ;;
        --server) servers+=("${2:-}"); shift 2 ;;
        --probe) probe=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "未知参数: $1" >&2; usage >&2; exit 2 ;;
    esac
done

case "$expect" in
    baseline|tun|proxy) ;;
    *) echo "必须指定 --expect baseline|tun|proxy" >&2; usage >&2; exit 2 ;;
esac

listen_ip="${listen%:*}"
listen_port="${listen##*:}"
state_dir="/private/var/db/gameaccel-network"

pass=0
fail=0
ok()   { printf 'PASS  %s\n' "$1"; pass=$((pass + 1)); }
bad()  { printf 'FAIL  %s\n' "$1"; fail=$((fail + 1)); }
info() { printf 'INFO  %s\n' "$1"; }

scutil_get() {
    /usr/sbin/scutil <<EOF
open
get $1
d.show
quit
EOF
}

route_if() {
    /sbin/route -n get "-$1" "$2" 2>/dev/null | awk '/interface:/ { print $2; exit }'
}

primary_iface() {
    scutil_get "State:/Network/Global/IPv4" | awk '/PrimaryInterface/ { print $3; exit }'
}

# 把设备名（如 en1）映射成 networksetup 用的服务名（如 Wi-Fi）。
service_for_device() {
    /usr/sbin/networksetup -listnetworkserviceorder 2>/dev/null | awk -v dev="$1" '
        /^\([^)]*\) / { name = substr($0, index($0, ") ") + 2); next }
        /Device: / {
            d = $0
            sub(/^.*Device: /, "", d)
            sub(/[),].*$/, "", d)
            if (d == dev) { print name; exit }
        }'
}

all_service_names() {
    /usr/sbin/networksetup -listallnetworkservices 2>/dev/null \
        | grep -v '^\*' | grep -v '^An asterisk' | grep -v '^$'
}

# proxy_field <服务名> <get 子命令> <字段名>
proxy_field() {
    /usr/sbin/networksetup "$2" "$1" 2>/dev/null \
        | awk -F': ' -v f="$3" '$1 == f { print $2; exit }'
}

proxy_cmd_for() {
    case "$1" in
        HTTP) echo "-getwebproxy" ;;
        HTTPS) echo "-getsecurewebproxy" ;;
        SOCKS) echo "-getsocksfirewallproxy" ;;
    esac
}

pac_enabled() {
    /usr/sbin/networksetup -getautoproxyurl "$1" 2>/dev/null \
        | awk -F': ' '$1 == "Enabled" { print $2; exit }'
}

discovery_state() {
    /usr/sbin/networksetup -getproxyautodiscovery "$1" 2>/dev/null \
        | awk -F': ' '$1 == "Auto Proxy Discovery" { print $2; exit }'
}

# GameAccel 的 utun：带有 local.game-accel.<iface> 临时 DNS 记录的接口。
gameaccel_iface() {
    local iface out
    for iface in $(/sbin/ifconfig -l | tr ' ' '\n' | grep '^utun'); do
        out="$(scutil_get "State:/Network/Service/local.game-accel.$iface/DNS")"
        # 键不存在时 scutil 会打印 "No such key" 加一个空字典，因此以 ServerAddresses 为准。
        case "$out" in
            *ServerAddresses*) echo "$iface"; return 0 ;;
        esac
    done
    return 1
}

has_gameaccel_dns() {
    /usr/sbin/scutil --dns 2>/dev/null | grep -q "game-accel"
}

check_proxy_points_at_listen() {
    local svc="$1" kind cmd enabled host port
    for kind in HTTP HTTPS SOCKS; do
        cmd="$(proxy_cmd_for "$kind")"
        enabled="$(proxy_field "$svc" "$cmd" "Enabled")"
        host="$(proxy_field "$svc" "$cmd" "Server")"
        port="$(proxy_field "$svc" "$cmd" "Port")"
        if [ "$enabled" = "Yes" ] && [ "$host" = "$listen_ip" ] && [ "$port" = "$listen_port" ]; then
            ok "${svc} 的 ${kind} 代理指向 ${listen}"
        else
            bad "${svc} 的 ${kind} 代理未指向 ${listen}（Enabled=${enabled:-无} Server=${host:-无} Port=${port:-无}）"
        fi
    done
    local pac discovery
    pac="$(pac_enabled "$svc")"
    discovery="$(discovery_state "$svc")"
    if [ "${pac:-No}" = "No" ] && [ "${discovery:-Off}" = "Off" ]; then
        ok "${svc} 的 PAC 与自动发现已关闭"
    else
        bad "${svc} 的 PAC/自动发现未关闭（PAC=${pac:-无} Discovery=${discovery:-无}）"
    fi
}

check_no_proxy_at_listen() {
    local svc kind cmd enabled host port hit=0
    for svc in $(all_service_names); do
        for kind in HTTP HTTPS SOCKS; do
            cmd="$(proxy_cmd_for "$kind")"
            enabled="$(proxy_field "$svc" "$cmd" "Enabled")"
            host="$(proxy_field "$svc" "$cmd" "Server")"
            port="$(proxy_field "$svc" "$cmd" "Port")"
            if [ "$enabled" = "Yes" ] && [ "$host" = "$listen_ip" ] && [ "$port" = "$listen_port" ]; then
                bad "${svc} 的 ${kind} 代理仍指向 GameAccel 监听 ${listen}"
                hit=1
            fi
        done
    done
    if [ "$hit" -eq 0 ]; then
        ok "没有任何网络服务把代理指向 GameAccel 监听 ${listen}"
    fi
}

check_state_dir_clean() {
    if [ ! -d "$state_dir" ]; then
        ok "恢复记录目录不存在（无遗留）"
        return
    fi
    if [ ! -r "$state_dir" ]; then
        info "无法读取 ${state_dir}（root 私有），请用 sudo 重跑以确认无遗留记录"
        return
    fi
    local entry leftovers=""
    for entry in "$state_dir"/* "$state_dir"/.[!.]* "$state_dir"/..?*; do
        [[ -e "$entry" || -L "$entry" ]] || continue
        case "${entry##*/}" in
            lock|helper.log|helper.log.old) ;;
            *) leftovers+=" ${entry##*/}" ;;
        esac
    done
    if [ -z "$leftovers" ]; then
        ok "恢复记录目录无遗留文件"
    else
        bad "恢复记录目录仍有遗留：$leftovers"
    fi
}

check_state_dir_has_proxy_journal() {
    if [ ! -r "$state_dir" ]; then
        info "无法读取 ${state_dir}（root 私有），请用 sudo 重跑以确认代理恢复记录已写入"
        return
    fi
    if [ -f "$state_dir/proxy.plist" ]; then
        ok "代理恢复记录已写入 proxy.plist"
    else
        bad "缺少代理恢复记录 proxy.plist"
    fi
}

probe_connectivity() {
    info "连通性探测（--noproxy，验证不依赖系统代理的客户端）"
    local out
    out="$(/usr/bin/curl -4 -sS --noproxy '*' --max-time 10 https://www.cloudflare.com/cdn-cgi/trace 2>&1)"
    if echo "$out" | grep -q '^ip='; then
        ok "IPv4 TCP 出网正常（$(echo "$out" | grep '^ip=' | head -1)）"
    else
        bad "IPv4 TCP 出网失败：$(echo "$out" | head -1)"
    fi
    out="$(/usr/bin/curl -6 -sS --noproxy '*' --max-time 10 https://www.cloudflare.com/cdn-cgi/trace 2>&1)"
    if echo "$out" | grep -q '^ip='; then
        ok "IPv6 TCP 出网正常（$(echo "$out" | grep '^ip=' | head -1)）"
    else
        bad "IPv6 TCP 出网失败：$(echo "$out" | head -1)"
    fi
    if out="$(/usr/bin/dig +notcp +ignore +time=3 +tries=1 +short @1.1.1.1 example.com A)" && echo "$out" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$'; then
        ok "UDP DNS 正常（dig @1.1.1.1）"
    else
        bad "UDP DNS 失败（dig @1.1.1.1）"
    fi
    if out="$(/usr/bin/dig +tcp +time=3 +tries=1 +short @1.1.1.1 example.com A)" && echo "$out" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$'; then
        ok "TCP DNS 正常（dig +tcp @1.1.1.1）"
    else
        bad "TCP DNS 失败（dig +tcp @1.1.1.1）"
    fi
}

iface="$(primary_iface)"
svc=""
if [ -n "$iface" ]; then
    svc="$(service_for_device "$iface")"
fi
info "主网络设备: ${iface:-未找到}   主网络服务: ${svc:-未找到}"
info "监听地址: ${listen}   期望状态: ${expect}"

case "$expect" in
    baseline)
        if has_gameaccel_dns; then
            bad "仍存在 GameAccel DNS 解析器（scutil --dns 命中 game-accel）"
        else
            ok "无 GameAccel DNS 解析器"
        fi
        if tun_if="$(gameaccel_iface)"; then
            bad "仍存在 GameAccel 临时 DNS 记录，接口 ${tun_if}"
        else
            ok "无 GameAccel 临时 DNS 记录"
        fi
        check_no_proxy_at_listen
        check_state_dir_clean
        ;;
    proxy)
        if [ -n "$svc" ]; then
            check_proxy_points_at_listen "$svc"
        else
            bad "找不到主网络服务，无法检查系统代理"
        fi
        check_state_dir_has_proxy_journal
        ;;
    tun)
        if ! tun_if="$(gameaccel_iface)"; then
            bad "未找到 GameAccel 的 utun（缺少 local.game-accel.<utun> DNS 记录）"
            tun_if=""
        else
            ok "GameAccel utun 接口: ${tun_if}"
        fi
        for probe_addr in "inet 1.1.1.1" "inet 203.0.113.9" "inet6 2001:db8::9" "inet6 9000::9"; do
            family="${probe_addr%% *}"
            addr="${probe_addr##* }"
            got="$(route_if "$family" "$addr")"
            if [ -n "$tun_if" ] && [ "$got" = "$tun_if" ]; then
                ok "${addr} 经 ${tun_if} 接管"
            else
                bad "${addr} 出口为 ${got:-无}，期望 ${tun_if}"
            fi
        done
        for server in ${servers+"${servers[@]}"}; do
            family="inet"
            case "$server" in
                *:*) family="inet6" ;;
            esac
            got="$(route_if "$family" "$server")"
            if [ -z "$got" ]; then
                bad "找不到节点 ${server} 的出口"
            elif [ -n "$tun_if" ] && [ "$got" = "$tun_if" ]; then
                bad "节点 ${server} 的路由回到 TUN（回环）"
            else
                ok "节点 ${server} 走 ${got:-物理出口}，未回环"
            fi
        done
        if [ ${#servers[@]} -eq 0 ]; then
            info "未传 --server，跳过节点回环检查"
        fi
        gw="$(/usr/sbin/netstat -rn -f inet | awk '$1 == "default" && $2 ~ /^[0-9.]+$/ { print $2; exit }')"
        if [ -n "$gw" ]; then
            got="$(route_if inet "$gw")"
            case "$got" in
                "") bad "找不到局域网网关 ${gw} 的出口" ;;
                utun*) bad "局域网网关 ${gw} 被 TUN 接管（局域网访问可能中断）" ;;
                *) ok "局域网网关 ${gw} 仍走 ${got}" ;;
            esac
        else
            info "未找到 IPv4 默认网关，跳过局域网检查"
        fi
        ;;
esac

if [ "$probe" -eq 1 ]; then
    probe_connectivity
fi

printf '\n结果: %d 通过, %d 失败\n' "$pass" "$fail"
[ "$fail" -eq 0 ] || exit 1
exit 0
