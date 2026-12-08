#!/bin/sh
# ==============================================================================
# Komari 双系统（Debian / Alpine）安全部署与管理脚本 v2
# 功能：前后端合装 / 单独安装 / 24h三网延迟丢包自动配置 / 精准无损卸载
# 兼容：Debian / Ubuntu (systemd) & Alpine Linux (OpenRC), 支持 curl|sh 管道运行
# 安全：默认禁用 WebSSH & 远程命令执行(RCE) & 静默自动更新，Token 不上命令行
# ==============================================================================

set -u

SERVER_DIR="/opt/komari-server"
SERVER_BIN="${SERVER_DIR}/komari"
SERVER_ENV="${SERVER_DIR}/server.env"
SERVER_CRED="${SERVER_DIR}/.credentials"
SERVER_DATA="${SERVER_DIR}/data"
SERVER_SVC="komari-server"

AGENT_DIR="/opt/komari-agent"
AGENT_BIN="${AGENT_DIR}/komari-agent"
AGENT_CFG="${AGENT_DIR}/config.json"
AGENT_SVC="komari-agent"

KOMARI_USER="komari"
SERVER_REPO="komari-monitor/komari"
AGENT_REPO="komari-monitor/komari-agent"
THEME_REPO="stqfdyr/komari-theme-Lumina"

# 颜色定义
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

OS_TYPE=""
INIT_TYPE=""
ARCH=""
GH_PROXY=""
REPLY_VAL=""
LAST_SRV_PORT=""
LAST_SRV_BIND=""
LAST_ADM_USER=""
LAST_ADM_PASS=""
CREATED_UUID=""
CREATED_TOKEN=""

# ---------------- 基础输出与安全交互函数 ----------------
info()  { printf '%b[信息]%b %s\n' "$CYAN" "$NC" "$1"; }
ok()    { printf '%b[成功]%b %s\n' "$GREEN" "$NC" "$1"; }
warn()  { printf '%b[注意]%b %s\n' "$YELLOW" "$NC" "$1"; }
err()   { printf '%b[错误]%b %s\n' "$RED" "$NC" "$1" >&2; }

# 兼容 curl ... | sh 管道运行：优先从 /dev/tty 读取交互输入
prompt_input() {
    printf '%s' "$1"
    REPLY_VAL=""
    if [ -r /dev/tty ]; then
        if ! read -r REPLY_VAL </dev/tty; then
            err "未检测到交互终端输入，已退出。"
            exit 1
        fi
    elif [ -t 0 ]; then
        if ! read -r REPLY_VAL; then
            err "读取输入结束，已退出。"
            exit 1
        fi
    else
        err "当前为非交互环境且无 /dev/tty，请下载到本地后运行：sh komari.sh"
        exit 1
    fi
}

pause_menu() {
    printf '\n按回车键返回主菜单...'
    if [ -r /dev/tty ]; then
        read -r _dummy </dev/tty || true
    elif [ -t 0 ]; then
        read -r _dummy || true
    fi
}

# POSIX 单引号转义：防止密码含特殊字符时写入 env/配置导致语法错误或注入
sq_escape() {
    printf '%s' "$1" | sed "s/'/'\\\\''/g"
}

# ---------------- 环境与权限检测 ----------------
check_root() {
    if [ "$(id -u)" -ne 0 ]; then
        err "请使用 root 权限运行本脚本（如 sudo sh $0）。"
        exit 1
    fi
}

detect_env() {
    if [ -f /etc/alpine-release ]; then
        OS_TYPE="alpine"
    elif [ -f /etc/debian_version ]; then
        OS_TYPE="debian"
    else
        err "当前系统不受支持，仅支持 Debian/Ubuntu 和 Alpine Linux。"
        exit 1
    fi

    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        INIT_TYPE="systemd"
    elif command -v rc-service >/dev/null 2>&1; then
        INIT_TYPE="openrc"
    else
        err "未检测到 systemd 或 OpenRC 服务管理器。"
        exit 1
    fi

    raw_arch="$(uname -m)"
    case "$raw_arch" in
        x86_64|amd64)   ARCH="amd64" ;;
        aarch64|arm64)  ARCH="arm64" ;;
        *)
            err "不支持的 CPU 架构: $raw_arch（仅支持 amd64 / arm64）。"
            exit 1
            ;;
    esac
}

install_deps() {
    missing=""
    for cmd in curl jq openssl; do
        if ! command -v "$cmd" >/dev/null 2>&1; then
            missing="$missing $cmd"
        fi
    done

    if [ "$OS_TYPE" = "alpine" ]; then
        if [ ! -f /etc/ssl/certs/ca-certificates.crt ]; then
            missing="$missing ca-certificates"
        fi
        if [ ! -d /usr/share/zoneinfo ]; then
            missing="$missing tzdata"
        fi
        if [ -n "$missing" ]; then
            info "正在安装必要依赖:$missing ..."
            apk update >/dev/null 2>&1 || true
            # shellcheck disable=SC2086
            apk add --no-cache $missing >/dev/null 2>&1 || {
                err "依赖安装失败，请检查 Alpine 软件源或网络连接。"
                return 1
            }
        fi
    else
        if [ ! -f /etc/ssl/certs/ca-certificates.crt ]; then
            missing="$missing ca-certificates"
        fi
        if [ -n "$missing" ]; then
            info "正在安装必要依赖:$missing ..."
            export DEBIAN_FRONTEND=noninteractive
            apt-get update -qq >/dev/null 2>&1 || true
            # shellcheck disable=SC2086
            apt-get install -y -qq $missing >/dev/null 2>&1 || {
                err "依赖安装失败，请检查 apt 软件源或网络连接。"
                return 1
            }
        fi
    fi
    return 0
}

# ---------------- 安全工具函数 ----------------
rand_str() {
    len="${1:-16}"
    openssl rand -base64 "$((len * 3))" 2>/dev/null | tr -dc 'A-Za-z0-9' | head -c "$len"
}

# 生成保证同时包含 大写字母 + 小写字母 + 数字 的 20 位强密码（满足 Komari 新版密码规则）
gen_strong_pass() {
    u="$(openssl rand -base64 12 2>/dev/null | tr -dc 'A-Z' | head -c 2)"
    l="$(openssl rand -base64 12 2>/dev/null | tr -dc 'a-z' | head -c 2)"
    d="$(openssl rand -base64 12 2>/dev/null | tr -dc '0-9' | head -c 2)"
    r="$(rand_str 14)"
    [ -z "$u" ] && u="KM"
    [ -z "$l" ] && l="ra"
    [ -z "$d" ] && d="79"
    printf '%s%s%s%s' "$u" "$l" "$d" "$r"
}

is_port_in_use() {
    p="$1"
    if command -v ss >/dev/null 2>&1; then
        ss -lnt 2>/dev/null | awk '{print $4}' | grep -Eq "(:|\])${p}$"
        return $?
    elif command -v netstat >/dev/null 2>&1; then
        netstat -lnt 2>/dev/null | awk '{print $4}' | grep -Eq "(:|\])${p}$"
        return $?
    elif [ -r /proc/net/tcp ]; then
        # 无 ss/netstat 时的极简系统兜底：直接读取内核监听表（0A = LISTEN）
        hex_p="$(printf '%04X' "$p")"
        awk -v hp=":$hex_p" 'NR>1 && $4=="0A" && substr($2, length($2)-4)==hp {found=1; exit} END{exit !found}' \
            /proc/net/tcp /proc/net/tcp6 2>/dev/null
        return $?
    fi
    return 1
}

gen_free_port() {
    i=0
    while [ "$i" -lt 30 ]; do
        hex="$(openssl rand -hex 2 2>/dev/null || printf '64ae')"
        rnd="$((0x$hex))"
        cand="$((20000 + (rnd % 40000)))"
        if ! is_port_in_use "$cand"; then
            printf '%s' "$cand"
            return 0
        fi
        i="$((i + 1))"
    done
    printf '25774'
}

get_public_ip() {
    ip="$(curl -4 -fsSL --max-time 4 https://api.ipify.org 2>/dev/null || true)"
    if [ -z "$ip" ]; then
        ip="$(curl -6 -fsSL --max-time 4 https://api64.ipify.org 2>/dev/null || true)"
    fi
    if [ -z "$ip" ]; then
        ip="<你的服务器IP>"
    fi
    printf '%s' "$ip"
}

ensure_komari_user() {
    if id "$KOMARI_USER" >/dev/null 2>&1; then
        return 0
    fi
    if [ "$OS_TYPE" = "alpine" ]; then
        addgroup -S "$KOMARI_USER" >/dev/null 2>&1 || true
        adduser -S -D -H -G "$KOMARI_USER" -s /sbin/nologin "$KOMARI_USER" >/dev/null 2>&1 || true
    else
        useradd --system --no-create-home --shell /usr/sbin/nologin "$KOMARI_USER" >/dev/null 2>&1 || true
    fi
}

cleanup_komari_user_if_unused() {
    # 仅当前后端全部卸载且无残留进程时才移除低权限用户（兼容 Debian 与 Alpine BusyBox ps）
    if [ -d "$SERVER_DIR" ] || [ -d "$AGENT_DIR" ]; then
        return 0
    fi
    if ! id "$KOMARI_USER" >/dev/null 2>&1; then
        return 0
    fi
    if ps -o user 2>/dev/null | awk 'NR>1 {print $1}' | grep -qx "$KOMARI_USER"; then
        warn "检测到用户 $KOMARI_USER 仍有其他进程，跳过删除该系统用户。"
        return 0
    fi
    if [ "$OS_TYPE" = "alpine" ]; then
        deluser "$KOMARI_USER" >/dev/null 2>&1 || true
        delgroup "$KOMARI_USER" >/dev/null 2>&1 || true
    else
        userdel "$KOMARI_USER" >/dev/null 2>&1 || true
        groupdel "$KOMARI_USER" >/dev/null 2>&1 || true
    fi
}

ask_gh_proxy() {
    printf '\n'
    prompt_input "GitHub 下载加速前缀（直接回车=官方直连，例如 https://ghfast.top/）: "
    GH_PROXY="$REPLY_VAL"
    if [ -n "$GH_PROXY" ]; then
        case "$GH_PROXY" in
            */) : ;;
            *) GH_PROXY="${GH_PROXY}/" ;;
        esac
    fi
}

fetch_release_sha256() {
    repo="$1"
    asset_name="$2"
    digest="$(curl -fsSL --connect-timeout 8 --max-time 15 "https://api.github.com/repos/${repo}/releases/latest" 2>/dev/null \
        | jq -r --arg n "$asset_name" '.assets[] | select(.name == $n) | .digest // empty' 2>/dev/null | head -n 1 || true)"
    case "$digest" in
        sha256:*) printf '%s' "${digest#sha256:}" | tr 'A-F' 'a-f' ;;
        *) printf '' ;;
    esac
}

download_elf_binary() {
    repo="$1"
    asset_name="$2"
    dest="$3"

    url="${GH_PROXY}https://github.com/${repo}/releases/latest/download/${asset_name}"
    sha_url="${url}.sha256"
    tmp_file="$(mktemp /tmp/komari_dl.XXXXXX)"
    tmp_sha=""

    info "正在下载: $url"
    if ! curl -fSL --retry 3 --connect-timeout 15 --max-time 180 "$url" -o "$tmp_file"; then
        rm -f "$tmp_file"
        err "下载失败！如服务器访问 GitHub 受限，可重试并填写加速前缀。"
        return 1
    fi

    # 校验 ELF 魔数（纯 POSIX + 兼容 BusyBox od，不使用 GNU 专属 -N/-An 参数）
    magic="$(dd if="$tmp_file" bs=4 count=1 2>/dev/null | od -tx1 | awk '{for(i=2;i<=NF;i++) printf "%s", tolower($i)}')"
    if [ "$magic" != "7f454c46" ]; then
        rm -f "$tmp_file"
        err "校验失败：下载的文件不是有效的 Linux 可执行程序！"
        return 1
    fi

    # 优先通过 GitHub Release API digest 校验，其次尝试 .sha256 文件
    if command -v sha256sum >/dev/null 2>&1; then
        expected_sha="$(fetch_release_sha256 "$repo" "$asset_name")"
        if [ "${#expected_sha}" -ne 64 ]; then
            tmp_sha="$(mktemp /tmp/komari_sha.XXXXXX)"
            if curl -fsSL --connect-timeout 8 --max-time 20 "$sha_url" -o "$tmp_sha" 2>/dev/null; then
                expected_sha="$(awk '{print $1}' "$tmp_sha" | tr -d '\r\n' | tr 'A-F' 'a-f')"
            fi
            rm -f "$tmp_sha"
        fi

        if [ "${#expected_sha}" -eq 64 ]; then
            actual_sha="$(sha256sum "$tmp_file" | awk '{print $1}' | tr 'A-F' 'a-f')"
            if [ "$expected_sha" != "$actual_sha" ]; then
                rm -f "$tmp_file"
                err "SHA-256 完整性校验不匹配，已中止安装以确保安全！"
                return 1
            fi
            ok "SHA-256 完整性校验通过。"
        fi
    fi

    chmod 755 "$tmp_file"
    mv -f "$tmp_file" "$dest"
    return 0
}

# ---------------- 服务管理封装 ----------------
svc_stop_disable() {
    svc="$1"
    if [ "$INIT_TYPE" = "systemd" ]; then
        if [ -f "/etc/systemd/system/${svc}.service" ]; then
            systemctl stop "$svc" >/dev/null 2>&1 || true
            systemctl disable "$svc" >/dev/null 2>&1 || true
            rm -f "/etc/systemd/system/${svc}.service"
            systemctl daemon-reload >/dev/null 2>&1 || true
        fi
    else
        if [ -f "/etc/init.d/${svc}" ]; then
            rc-service "$svc" stop >/dev/null 2>&1 || true
            rc-update del "$svc" default >/dev/null 2>&1 || true
            rm -f "/etc/init.d/${svc}"
        fi
        rm -f "/run/${svc}.pid"
    fi
}

svc_enable_start() {
    svc="$1"
    if [ "$INIT_TYPE" = "systemd" ]; then
        systemctl daemon-reload
        systemctl enable "$svc" >/dev/null 2>&1
        systemctl restart "$svc"
    else
        chmod 755 "/etc/init.d/${svc}"
        rc-update add "$svc" default >/dev/null 2>&1
        rc-service "$svc" restart
    fi
}

svc_is_active() {
    svc="$1"
    if [ "$INIT_TYPE" = "systemd" ]; then
        systemctl is-active --quiet "$svc" 2>/dev/null
        return $?
    else
        rc-service "$svc" status >/dev/null 2>&1
        return $?
    fi
}

# ---------------- 前端（主控面板）安装 ----------------
write_server_service() {
    listen_addr="$1"
    if [ "$INIT_TYPE" = "systemd" ]; then
        cat > "/etc/systemd/system/${SERVER_SVC}.service" <<EOF
[Unit]
Description=Komari Monitoring Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${KOMARI_USER}
Group=${KOMARI_USER}
WorkingDirectory=${SERVER_DIR}
EnvironmentFile=${SERVER_ENV}
ExecStart=${SERVER_BIN} server -l ${listen_addr}
Restart=on-failure
RestartSec=5s
LimitNOFILE=65535
# 安全沙箱加固
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=${SERVER_DIR}
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true

[Install]
WantedBy=multi-user.target
EOF
    else
        cat > "/etc/init.d/${SERVER_SVC}" <<EOF
#!/sbin/openrc-run

name="Komari Monitoring Server"
description="Komari self-hosted server monitor dashboard"
directory="${SERVER_DIR}"
command="${SERVER_BIN}"
command_args="server -l ${listen_addr}"
command_user="${KOMARI_USER}:${KOMARI_USER}"
command_background="yes"
pidfile="/run/\${RC_SVCNAME}.pid"
output_log="/var/log/komari-server.log"
error_log="/var/log/komari-server.err"

depend() {
    need net
    after firewall
}

start_pre() {
    if [ -f "${SERVER_ENV}" ]; then
        set -a
        . "${SERVER_ENV}"
        set +a
    fi
    checkpath --directory --owner ${KOMARI_USER}:${KOMARI_USER} --mode 0750 "${SERVER_DATA}"
    checkpath --file --owner ${KOMARI_USER}:${KOMARI_USER} --mode 0640 /var/log/komari-server.log /var/log/komari-server.err
}
EOF
        chmod 755 "/etc/init.d/${SERVER_SVC}"
    fi
}

wait_server_ready() {
    port="$1"
    i=0
    info "等待 Komari 主控面板启动就绪..."
    while [ "$i" -lt 25 ]; do
        code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 2 "http://127.0.0.1:${port}/" 2>/dev/null || printf '000')"
        case "$code" in
            200|301|302|307|308|401)
                return 0
                ;;
        esac
        sleep 1
        i="$((i + 1))"
    done
    return 1
}

# 兼容 Komari 1.4+/1.5+/1.6+ 新版首次安装向导接口 /api/install/complete
api_complete_install() {
    port="$1"
    user="$2"
    pass="$3"

    payload="$(jq -nc \
        --arg u "$user" \
        --arg p "$pass" \
        --arg s "Komari Monitor" \
        --arg dsn "file:${SERVER_DATA}/metrics.db?mode=rwc&_txlock=immediate" \
        '{username:$u, password:$p, sitename:$s, metric_dsn:$dsn}')"

    code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 10 \
        -H 'Content-Type: application/json' \
        -d "$payload" \
        "http://127.0.0.1:${port}/api/install/complete" 2>/dev/null || printf '000')"
    case "$code" in
        200|201)
            ok "已自动完成 Komari 面板初始化（账号与指标数据库配置完毕）。"
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

install_server() {
    is_combo="${1:-0}"
    install_deps || return 1
    ensure_komari_user

    printf '\n%b========== 配置 Komari 前端（主控面板） ==========%b\n' "$BOLD" "$NC"

    # 若之前已安装过，读取旧端口避免重装时误报自身端口被占用
    old_port=""
    if [ -f "$SERVER_CRED" ]; then
        # shellcheck disable=SC1090
        . "$SERVER_CRED" 2>/dev/null || true
        old_port="${KOMARI_PORT:-}"
    fi

    default_port="$(gen_free_port)"
    prompt_input "请输入监听端口（直接回车使用随机高位端口 ${default_port}）: "
    srv_port="${REPLY_VAL:-$default_port}"
    case "$srv_port" in
        ''|*[!0-9]*)
            warn "端口格式无效，已回退为 ${default_port}"
            srv_port="$default_port"
            ;;
        *)
            if [ "$srv_port" -lt 1 ] || [ "$srv_port" -gt 65535 ]; then
                warn "端口超出范围，已回退为 ${default_port}"
                srv_port="$default_port"
            fi
            ;;
    esac

    if [ "$srv_port" != "$old_port" ] && is_port_in_use "$srv_port"; then
        warn "端口 ${srv_port} 已被其他程序占用，为避免冲突自动切换为 ${default_port}"
        srv_port="$default_port"
    fi

    printf '请选择监听地址模式：\n'
    printf '  1) 0.0.0.0   （默认，可直接通过 IP:%s 访问）\n' "$srv_port"
    printf '  2) 127.0.0.1 （更安全，仅本机监听，配合 Caddy/Nginx 反代 HTTPS）\n'
    prompt_input "请输入选项 [1-2，直接回车选 1]: "
    if [ "$REPLY_VAL" = "2" ]; then
        bind_ip="127.0.0.1"
    else
        bind_ip="0.0.0.0"
    fi

    default_user="kadm_$(rand_str 5 | tr 'A-Z' 'a-z')"
    prompt_input "管理员用户名（直接回车自动生成 ${default_user}，避免用 admin 防爆破）: "
    adm_user="${REPLY_VAL:-$default_user}"

    default_pass="$(gen_strong_pass)"
    prompt_input "管理员密码（需含大小写+数字，直接回车自动生成 20 位强密码）: "
    adm_pass="${REPLY_VAL:-$default_pass}"

    if [ "$is_combo" = "0" ]; then
        ask_gh_proxy
    fi

    mkdir -p "$SERVER_DIR" "$SERVER_DATA"

    # 若已运行旧实例则先平滑停止再覆盖二进制
    if svc_is_active "$SERVER_SVC"; then
        if [ "$INIT_TYPE" = "systemd" ]; then
            systemctl stop "$SERVER_SVC" >/dev/null 2>&1 || true
        else
            rc-service "$SERVER_SVC" stop >/dev/null 2>&1 || true
        fi
    fi

    download_elf_binary "$SERVER_REPO" "komari-linux-${ARCH}" "$SERVER_BIN" || return 1

    esc_user="$(sq_escape "$adm_user")"
    esc_pass="$(sq_escape "$adm_pass")"

    # 运行环境文件（不含敏感账号密码，避免暴露在进程环境变量中）
    umask 077
    cat > "$SERVER_ENV" <<EOF
GIN_MODE=release
TZ=Asia/Shanghai
KOMARI_LISTEN=${bind_ip}:${srv_port}
EOF

    # 独立管理员凭据记录文件（仅 root 可读 600，不注入进程环境）
    cat > "$SERVER_CRED" <<EOF
KOMARI_LISTEN='${bind_ip}:${srv_port}'
KOMARI_PORT='${srv_port}'
ADMIN_USERNAME='${esc_user}'
ADMIN_PASSWORD='${esc_pass}'
EOF
    umask 022

    chown -R "${KOMARI_USER}:${KOMARI_USER}" "$SERVER_DIR"
    chown root:root "$SERVER_CRED"
    chmod 750 "$SERVER_DIR" "$SERVER_DATA"
    chmod 640 "$SERVER_ENV"
    chmod 600 "$SERVER_CRED"

    write_server_service "${bind_ip}:${srv_port}"
    svc_enable_start "$SERVER_SVC"

    if ! wait_server_ready "$srv_port"; then
        err "Komari 主控面板启动超时，请检查日志（systemd: journalctl -u ${SERVER_SVC} -n 30 / Alpine: cat /var/log/komari-server.err）"
        return 1
    fi

    # 尝试自动完成新版 Komari 首次初始化向导（若是旧版或已初始化则静默跳过）
    api_complete_install "$srv_port" "$adm_user" "$adm_pass" || true

    ok "Komari 前端（主控面板）安装并启动成功！"

    LAST_SRV_PORT="$srv_port"
    LAST_SRV_BIND="$bind_ip"
    LAST_ADM_USER="$adm_user"
    LAST_ADM_PASS="$adm_pass"
    return 0
}

# ---------------- Komari 本地 API 交互（自动建节点 + 24h Ping 监控） ----------------
api_login() {
    port="$1"
    user="$2"
    pass="$3"
    cookie_jar="$4"

    payload="$(jq -nc --arg u "$user" --arg p "$pass" '{username:$u, password:$p}')"
    code="$(curl -sS -o /dev/null -w '%{http_code}' -c "$cookie_jar" \
        -H 'Content-Type: application/json' \
        -d "$payload" \
        "http://127.0.0.1:${port}/api/login" 2>/dev/null || printf '000')"
    [ "$code" = "200" ]
}

api_add_local_client() {
    port="$1"
    cookie_jar="$2"
    node_name="$3"

    payload="$(jq -nc --arg n "$node_name" '{name:$n}')"
    resp="$(curl -fsSL -b "$cookie_jar" \
        -H 'Content-Type: application/json' \
        -d "$payload" \
        "http://127.0.0.1:${port}/api/admin/client/add" 2>/dev/null || true)"

    CREATED_UUID="$(printf '%s' "$resp" | jq -r '.data.uuid // .uuid // empty' 2>/dev/null || true)"
    CREATED_TOKEN="$(printf '%s' "$resp" | jq -r '.data.token // .token // empty' 2>/dev/null || true)"
    [ -n "$CREATED_TOKEN" ]
}

api_add_ping_task() {
    port="$1"
    cookie_jar="$2"
    t_name="$3"
    t_target="$4"
    t_type="$5"
    t_interval="$6"
    client_uuid="${7:-}"

    if [ -n "$client_uuid" ]; then
        payload="$(jq -nc \
            --arg name "$t_name" \
            --arg target "$t_target" \
            --arg type "$t_type" \
            --argjson interval "$t_interval" \
            --arg uuid "$client_uuid" \
            '{name:$name, target:$target, type:$type, interval:$interval, default_on:true, clients:[$uuid]}')"
    else
        payload="$(jq -nc \
            --arg name "$t_name" \
            --arg target "$t_target" \
            --arg type "$t_type" \
            --argjson interval "$t_interval" \
            '{name:$name, target:$target, type:$type, interval:$interval, default_on:true, clients:[]}')"
    fi

    code="$(curl -sS -o /dev/null -w '%{http_code}' -b "$cookie_jar" \
        -H 'Content-Type: application/json' \
        -d "$payload" \
        "http://127.0.0.1:${port}/api/admin/ping/add" 2>/dev/null || printf '000')"
    [ "$code" = "200" ] || [ "$code" = "201" ]
}

setup_24h_ping_tasks() {
    target_uuid="${1:-}"

    if [ ! -f "$SERVER_CRED" ]; then
        err "未检测到已安装的 Komari 前端凭据（${SERVER_CRED}）。"
        return 1
    fi

    # shellcheck disable=SC1090
    . "$SERVER_CRED"
    port="${KOMARI_PORT:-25774}"
    adm_u="${ADMIN_USERNAME:-}"
    adm_p="${ADMIN_PASSWORD:-}"

    printf '\n%b========== 自动配置 24 小时三网延迟与丢包监控 ==========%b\n' "$BOLD" "$NC"
    printf '将自动添加以下 6 项 24 小时延迟/丢包探测任务（间隔 60 秒，并开启新节点默认生效）：\n'
    printf '  1) 电信v4  (202.96.128.86  - 广东电信公共DNS)\n'
    printf '  2) 联通v4  (221.6.4.66     - 江苏联通公共DNS)\n'
    printf '  3) 移动v4  (211.136.192.6  - 广东移动公共DNS)\n'
    printf '  4) 电信v6  (240e:1f:1::1   - 中国电信IPv6)\n'
    printf '  5) 联通v6  (2408:8899::8   - 中国联通IPv6)\n'
    printf '  6) 移动v6  (2409:8088::a   - 中国移动IPv6)\n'
    printf '  （添加后随时可在 Komari 后台“Ping监控”中修改为你所在省份的目标 IP）\n'

    prompt_input "是否立即自动写入以上 24h 三网延迟丢包任务？[Y/n，默认 Y]: "
    case "$REPLY_VAL" in
        n|N) info "已跳过自动创建 Ping 任务。"; return 0 ;;
    esac

    prompt_input "探测类型选择：1) ICMP Ping（默认，最准）  2) TCP Ping（若机器禁 ICMP 选此项）[1-2]: "
    if [ "$REPLY_VAL" = "2" ]; then
        p_type="tcp"
        t_ct4="202.96.128.86:53"
        t_cu4="221.6.4.66:53"
        t_cm4="211.136.192.6:53"
        t_ct6="[240e:1f:1::1]:53"
        t_cu6="[2408:8899::8]:53"
        t_cm6="[2409:8088::a]:53"
    else
        p_type="icmp"
        t_ct4="202.96.128.86"
        t_cu4="221.6.4.66"
        t_cm4="211.136.192.6"
        t_ct6="240e:1f:1::1"
        t_cu6="2408:8899::8"
        t_cm6="2409:8088::a"
    fi

    cookie_jar="$(mktemp /tmp/komari_ck.XXXXXX)"
    chmod 600 "$cookie_jar"

    if ! api_login "$port" "$adm_u" "$adm_p" "$cookie_jar"; then
        rm -f "$cookie_jar"
        warn "自动登录本地 API 失败（如已在网页改过密码或需手动走安装向导属正常情况），请在后台“Ping监控”手动添加。"
        return 1
    fi

    if [ -z "$target_uuid" ]; then
        c_list="$(curl -fsSL -b "$cookie_jar" "http://127.0.0.1:${port}/api/admin/client/list" 2>/dev/null || true)"
        target_uuid="$(printf '%s' "$c_list" | jq -r '(.data // .)[0].uuid // empty' 2>/dev/null || true)"
    fi

    added=0
    for item in \
        "电信v4|${t_ct4}" \
        "联通v4|${t_cu4}" \
        "移动v4|${t_cm4}" \
        "电信v6|${t_ct6}" \
        "联通v6|${t_cu6}" \
        "移动v6|${t_cm6}"
    do
        t_name="${item%%|*}"
        t_addr="${item#*|}"
        if api_add_ping_task "$port" "$cookie_jar" "$t_name" "$t_addr" "$p_type" 60 "$target_uuid"; then
            added="$((added + 1))"
        fi
    done

    rm -f "$cookie_jar"
    if [ "$added" -gt 0 ]; then
        ok "成功创建 ${added}/6 项 24 小时三网延迟与丢包监控任务！"
    else
        warn "未能通过 API 写入任务（可能已存在或接口变化），可在后台“Ping监控”页面手动添加。"
    fi
}

download_lumina_theme() {
    printf '\n'
    prompt_input "是否顺带下载图片同款卡片延迟条主题（Lumina 主题包）到本地备用？[Y/n，默认 Y]: "
    case "$REPLY_VAL" in
        n|N) return 0 ;;
    esac

    info "正在查询 Lumina 最新主题包..."
    zip_url="$(curl -fsSL --max-time 15 "https://api.github.com/repos/${THEME_REPO}/releases/latest" 2>/dev/null \
        | jq -r '.assets[] | select(.name | endswith(".zip")) | .browser_download_url' 2>/dev/null | head -n 1 || true)"

    if [ -z "$zip_url" ]; then
        warn "未能获取 Lumina 主题下载地址，可直接登录 Komari 后台「主题管理 -> 主题市场」一键安装 Lumina 或 Aura 主题。"
        return 0
    fi

    if [ -d "$SERVER_DIR" ]; then
        save_zip="${SERVER_DIR}/Lumina-theme.zip"
    else
        save_zip="/root/Lumina-theme.zip"
    fi

    if curl -fSL --connect-timeout 15 --max-time 60 "${GH_PROXY}${zip_url}" -o "$save_zip" 2>/dev/null; then
        [ -d "$SERVER_DIR" ] && chown "${KOMARI_USER}:${KOMARI_USER}" "$save_zip" 2>/dev/null || true
        ok "Lumina 主题包已下载到: ${save_zip}"
        info "启用方式：登录后台 -> 主题管理 -> 上传该 ZIP（或在内置主题市场搜索安装 Lumina）-> 启用后点击首页右上角滑杆图标绑定 Ping 任务即可。"
    else
        rm -f "$save_zip"
        warn "主题包下载失败，可直接在 Komari 后台内置「主题市场」一键安装。"
    fi
}

# ---------------- 后端（被控 Agent）安装 ----------------
write_agent_service() {
    if [ "$INIT_TYPE" = "systemd" ]; then
        cat > "/etc/systemd/system/${AGENT_SVC}.service" <<EOF
[Unit]
Description=Komari Monitoring Agent (Hardened)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${AGENT_DIR}
ExecStart=${AGENT_BIN} --config ${AGENT_CFG}
Restart=always
RestartSec=5s
# 安全加固（配置文件已强制禁用 WebSSH / RCE / 自动更新，systemd 限制文件系统写入范围）
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=${AGENT_DIR}
ProtectKernelModules=true
ProtectControlGroups=true

[Install]
WantedBy=multi-user.target
EOF
    else
        cat > "/etc/init.d/${AGENT_SVC}" <<EOF
#!/sbin/openrc-run

name="Komari Monitoring Agent (Hardened)"
description="Komari lightweight monitoring agent with WebSSH and auto-update disabled"
directory="${AGENT_DIR}"
command="${AGENT_BIN}"
command_args="--config ${AGENT_CFG}"
command_background="yes"
pidfile="/run/\${RC_SVCNAME}.pid"
output_log="/var/log/komari-agent.log"
error_log="/var/log/komari-agent.err"

depend() {
    need net
    after firewall
}
EOF
        chmod 755 "/etc/init.d/${AGENT_SVC}"
    fi
}

install_agent() {
    auto_endpoint="${1:-}"
    auto_token="${2:-}"
    skip_proxy_prompt="${3:-0}"

    install_deps || return 1

    printf '\n%b========== 配置 Komari 后端（被控 Agent，安全加固版） ==========%b\n' "$BOLD" "$NC"

    if [ -n "$auto_endpoint" ] && [ -n "$auto_token" ]; then
        ag_endpoint="$auto_endpoint"
        ag_token="$auto_token"
        ag_insecure="false"
        info "已自动对接本机主控面板（${ag_endpoint}），跳过手动填写 Token。"
    else
        prompt_input "请输入主控面板地址（如 https://monitor.example.com 或 http://IP:端口）: "
        ag_endpoint="$REPLY_VAL"
        case "$ag_endpoint" in
            http://*|https://*) : ;;
            *)
                err "地址必须以 http:// 或 https:// 开头！"
                return 1
                ;;
        esac
        ag_endpoint="$(printf '%s' "$ag_endpoint" | sed 's:/*$::')"

        prompt_input "请输入面板后台生成的节点 Token: "
        ag_token="$REPLY_VAL"
        if [ -z "$ag_token" ]; then
            err "Token 不能为空！"
            return 1
        fi

        ag_insecure="false"
        case "$ag_endpoint" in
            https://*)
                prompt_input "是否忽略无效/自签名 HTTPS 证书？[y/N，安全起见默认 N]: "
                case "$REPLY_VAL" in
                    y|Y) ag_insecure="true" ;;
                esac
                ;;
        esac
    fi

    if [ "$skip_proxy_prompt" = "0" ]; then
        ask_gh_proxy
    fi

    mkdir -p "$AGENT_DIR"

    if svc_is_active "$AGENT_SVC"; then
        if [ "$INIT_TYPE" = "systemd" ]; then
            systemctl stop "$AGENT_SVC" >/dev/null 2>&1 || true
        else
            rc-service "$AGENT_SVC" stop >/dev/null 2>&1 || true
        fi
    fi

    download_elf_binary "$AGENT_REPO" "komari-agent-linux-${ARCH}" "$AGENT_BIN" || return 1

    # 写入 600 权限的 JSON 配置：强制禁用 WebSSH(含远程RCE) 与静默自动更新
    umask 077
    jq -n \
        --arg endpoint "$ag_endpoint" \
        --arg token "$ag_token" \
        --argjson insecure "$ag_insecure" \
        '{
            endpoint: $endpoint,
            token: $token,
            interval: 3,
            disable_auto_update: true,
            disable_web_ssh: true,
            ignore_unsafe_cert: $insecure
        }' > "$AGENT_CFG"
    umask 022

    chmod 750 "$AGENT_DIR"
    chmod 600 "$AGENT_CFG"

    write_agent_service
    svc_enable_start "$AGENT_SVC"
    sleep 2

    if svc_is_active "$AGENT_SVC"; then
        ok "Komari 后端（被控 Agent）已启动！（已锁定：禁止 WebSSH / 禁止远程执行 / 禁止静默更新）"
    else
        err "Komari Agent 启动失败，请检查日志（systemd: journalctl -u ${AGENT_SVC} -n 30 / Alpine: cat /var/log/komari-agent.err）"
        return 1
    fi
    return 0
}

# ---------------- 组合安装：一键前后端 + 自动监控 ----------------
install_all() {
    ask_gh_proxy
    install_server 1 || return 1

    default_node="$(hostname 2>/dev/null || printf 'Local-Node')"
    printf '\n'
    prompt_input "本机节点显示名称（直接回车默认 ${default_node}）: "
    node_name="${REPLY_VAL:-$default_node}"

    cookie_jar="$(mktemp /tmp/komari_ck.XXXXXX)"
    chmod 600 "$cookie_jar"
    CREATED_UUID=""
    CREATED_TOKEN=""

    if api_login "$LAST_SRV_PORT" "$LAST_ADM_USER" "$LAST_ADM_PASS" "$cookie_jar"; then
        if api_add_local_client "$LAST_SRV_PORT" "$cookie_jar" "$node_name"; then
            ok "已自动在面板注册本机节点「${node_name}」。"
        else
            warn "自动注册本机节点失败，稍后可在面板手动添加节点并执行菜单项 3 安装后端。"
        fi
    else
        warn "自动登录本地 API 失败，请先打开网页完成初始化后再通过菜单项 3 绑定后端。"
    fi
    rm -f "$cookie_jar"

    if [ -n "$CREATED_TOKEN" ]; then
        install_agent "http://127.0.0.1:${LAST_SRV_PORT}" "$CREATED_TOKEN" 1 || true
    fi

    setup_24h_ping_tasks "$CREATED_UUID" || true
    download_lumina_theme || true
    print_server_summary
}

print_server_summary() {
    if [ ! -f "$SERVER_CRED" ]; then
        return 0
    fi
    # shellcheck disable=SC1090
    . "$SERVER_CRED"
    pub_ip="$(get_public_ip)"
    bind_host="${KOMARI_LISTEN%:*}"
    port="${KOMARI_PORT:-${KOMARI_LISTEN##*:}}"

    printf '\n%b================ Komari 部署信息汇总 ================%b\n' "$GREEN" "$NC"
    if [ "$bind_host" = "127.0.0.1" ]; then
        printf '监听地址  : http://127.0.0.1:%s （请使用 Caddy/Nginx 反代并开启 HTTPS）\n' "$port"
    else
        printf '面板地址  : http://%s:%s\n' "$pub_ip" "$port"
        printf '提示      : 如为开放防火墙的云服务器，请确保安全组已放行 TCP %s。\n' "$port"
    fi
    printf '管理账号  : %s\n' "${ADMIN_USERNAME:-（查看 .credentials）}"
    printf '管理密码  : %s\n' "${ADMIN_PASSWORD:-（查看 .credentials）}"
    printf '凭据保存  : %s （仅 root 可读 600）\n' "$SERVER_CRED"
    printf '图片同款UI: 登录后台 -> 主题管理 -> 安装并启用 Lumina 主题 -> 首页右上角滑杆绑定三网 Ping 任务\n'
    printf '%b=====================================================%b\n' "$GREEN" "$NC"
}

# ---------------- 状态查看 ----------------
show_status() {
    printf '\n%b================ Komari 运行状态与安全体检 ================%b\n' "$BOLD" "$NC"
    printf '当前环境  : %s / %s / %s\n' "$OS_TYPE" "$INIT_TYPE" "$ARCH"

    if [ -f "$SERVER_BIN" ]; then
        if svc_is_active "$SERVER_SVC"; then
            printf '前端主控  : %b运行中%b (%s)\n' "$GREEN" "$NC" "$SERVER_SVC"
        else
            printf '前端主控  : %b已停止%b (%s)\n' "$RED" "$NC" "$SERVER_SVC"
        fi
        if [ -f "$SERVER_CRED" ]; then
            # shellcheck disable=SC1090
            . "$SERVER_CRED"
            printf '  ├─ 监听 : %s\n' "${KOMARI_LISTEN:-未知}"
            printf '  ├─ 账号 : %s\n' "${ADMIN_USERNAME:-未知}"
            printf '  └─ 密码 : %s\n' "${ADMIN_PASSWORD:-未知}"
        fi
    else
        printf '前端主控  : 未安装\n'
    fi

    if [ -f "$AGENT_BIN" ]; then
        if svc_is_active "$AGENT_SVC"; then
            printf '后端被控  : %b运行中%b (%s)\n' "$GREEN" "$NC" "$AGENT_SVC"
        else
            printf '后端被控  : %b已停止%b (%s)\n' "$RED" "$NC" "$AGENT_SVC"
        fi
        if [ -f "$AGENT_CFG" ]; then
            ep="$(jq -r '.endpoint // "未知"' "$AGENT_CFG" 2>/dev/null)"
            no_ssh="$(jq -r '.disable_web_ssh' "$AGENT_CFG" 2>/dev/null)"
            no_upd="$(jq -r '.disable_auto_update' "$AGENT_CFG" 2>/dev/null)"
            printf '  ├─ 上报地址 : %s\n' "$ep"
            printf '  ├─ 禁用WebSSH/RCE : %s\n' "$no_ssh"
            printf '  └─ 禁用静默更新   : %s\n' "$no_upd"
        fi
    else
        printf '后端被控  : 未安装\n'
    fi
    printf '%b===========================================================%b\n' "$BOLD" "$NC"
}

# ---------------- 精准无损卸载 ----------------
uninstall_server() {
    skip_confirm="${1:-0}"
    if [ "$skip_confirm" = "0" ]; then
        printf '\n'
        warn "即将彻底卸载 Komari 前端（主控面板及其数据目录 ${SERVER_DIR}），不会影响本机其他服务。"
        prompt_input "确认卸载前端？请输入 y 确认 [y/N]: "
        case "$REPLY_VAL" in
            y|Y) : ;;
            *) info "已取消卸载。"; return 0 ;;
        esac
    fi

    info "正在停止并移除前端服务 (${SERVER_SVC})..."
    svc_stop_disable "$SERVER_SVC"
    rm -rf "$SERVER_DIR"
    rm -f /var/log/komari-server.log /var/log/komari-server.err
    cleanup_komari_user_if_unused
    ok "Komari 前端（主控面板）已卸载干净，未触碰任何其他程序。"
}

uninstall_agent() {
    skip_confirm="${1:-0}"
    if [ "$skip_confirm" = "0" ]; then
        printf '\n'
        warn "即将彻底卸载 Komari 后端（被控 Agent 及配置 ${AGENT_DIR}），不会影响本机其他服务。"
        prompt_input "确认卸载后端？请输入 y 确认 [y/N]: "
        case "$REPLY_VAL" in
            y|Y) : ;;
            *) info "已取消卸载。"; return 0 ;;
        esac
    fi

    info "正在停止并移除后端服务 (${AGENT_SVC})..."
    svc_stop_disable "$AGENT_SVC"
    rm -rf "$AGENT_DIR"
    rm -f /var/log/komari-agent.log /var/log/komari-agent.err
    cleanup_komari_user_if_unused
    ok "Komari 后端（被控 Agent）已卸载干净，未触碰任何其他程序。"
}

uninstall_all() {
    printf '\n'
    warn "即将一键彻底卸载 Komari 前端 + 后端（仅删除 Komari 自身服务与 /opt/komari-* 目录）。"
    prompt_input "确认全部卸载？请输入 y 确认 [y/N]: "
    case "$REPLY_VAL" in
        y|Y) : ;;
        *) info "已取消卸载。"; return 0 ;;
    esac

    uninstall_agent 1
    uninstall_server 1
    ok "Komari 前后端已全部清理完毕！"
}

# ---------------- 主菜单 ----------------
main_menu() {
    while true; do
        clear 2>/dev/null || true
        printf '%b==================================================%b\n' "$CYAN" "$NC"
        printf '%b   Komari 探针管理脚本 v2 (Debian + Alpine 双系统) %b\n' "$BOLD" "$NC"
        printf '%b   系统: %-8s | 服务: %-8s | 架构: %-6s%b\n' "$CYAN" "$OS_TYPE" "$INIT_TYPE" "$ARCH" "$NC"
        printf '%b==================================================%b\n' "$CYAN" "$NC"
        printf '  %b1.%b 一键安装前后端（主控 + 本机被控 + 24h三网监控）\n' "$GREEN" "$NC"
        printf '  %b2.%b 仅安装前端（Komari 主控面板）\n' "$GREEN" "$NC"
        printf '  %b3.%b 仅安装后端（Komari 被控 Agent，安全加固）\n' "$GREEN" "$NC"
        printf '  ------------------------------------------------\n'
        printf '  %b4.%b 查看运行状态 / 登录密码 / 安全体检\n' "$CYAN" "$NC"
        printf '  %b5.%b 单独配置 24h 三网延迟丢包任务 & 下载图片同款主题\n' "$CYAN" "$NC"
        printf '  ------------------------------------------------\n'
        printf '  %b6.%b 一键卸载前后端（彻底清理，不误伤其他程序）\n' "$RED" "$NC"
        printf '  %b7.%b 仅卸载前端（主控面板）\n' "$YELLOW" "$NC"
        printf '  %b8.%b 仅卸载后端（被控 Agent）\n' "$YELLOW" "$NC"
        printf '  ------------------------------------------------\n'
        printf '  %b0.%b 退出脚本\n' "$BOLD" "$NC"
        printf '%b==================================================%b\n' "$CYAN" "$NC"

        prompt_input "请输入操作编号 [0-8]: "
        case "$REPLY_VAL" in
            1) install_all; pause_menu ;;
            2)
                install_server 0 && {
                    setup_24h_ping_tasks "" || true
                    download_lumina_theme || true
                    print_server_summary
                }
                pause_menu
                ;;
            3) install_agent "" "" 0; pause_menu ;;
            4) show_status; pause_menu ;;
            5)
                ask_gh_proxy
                setup_24h_ping_tasks "" || true
                download_lumina_theme || true
                pause_menu
                ;;
            6) uninstall_all; pause_menu ;;
            7) uninstall_server 0; pause_menu ;;
            8) uninstall_agent 0; pause_menu ;;
            0) printf '已退出。\n'; exit 0 ;;
            *) warn "无效编号，请重新输入。"; sleep 1 ;;
        esac
    done
}

check_root
detect_env
main_menu
