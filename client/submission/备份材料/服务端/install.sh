#!/usr/bin/env bash
# TunP2P 服务端一键安装/升级脚本。在服务器上执行：
#     sudo bash /opt/tunp2p/install.sh
# 它会问你要一样东西：1panel 建库时生成的那个数据库口令。其余全自动，可反复执行（升级就再跑一遍）。
set -euo pipefail

BIN=/opt/tunp2p/bin/tunp2p-server
ENV_FILE=/opt/tunp2p/env
UNIT=/etc/systemd/system/tunp2p.service
SIGNAL_PORT=8443
ADMIN_PORT=9001
DB_NAME=tunp2p
DB_USER=tunp2p

say() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
die() { printf '\n\033[1;31m× %s\033[0m\n' "$*" >&2; exit 1; }

[ "$(id -u)" = "0" ] || die "请用 sudo 运行：sudo bash $0"

say "检查二进制"
[ -f "$BIN" ] || die "找不到 $BIN
请先把本地 dist/tunp2p-server-linux-amd64 传到服务器 /opt/tunp2p/bin/ 并重命名为 tunp2p-server
（1panel 左侧「文件」进 /opt/tunp2p/bin/ 上传，再右键重命名）。"
# 先给执行权限：不加这一步，权限不够会报“ permission denied”，而旧版本的判断会把它误说成“不是新版”
chmod 755 "$BIN" 2>/dev/null || die "$BIN 存在但改不了权限。执行：ls -l $BIN ；必要时 sudo chown root:root $BIN"

MAGIC=$(od -An -tx1 -N4 "$BIN" | tr -d ' 
')
[ "$MAGIC" = "7f454c46" ] || {
  printf '   前 4 字节 %s
' "$MAGIC"
  [ "$MAGIC" = "4d5a0000" -o "${MAGIC#4d5a}" != "$MAGIC" ] && die "$BIN 是 Windows 程序（.exe）。Linux 要用文件名里带 linux 的那个。"
  die "$BIN 不是 Linux 可执行文件（多半上传中断或传成文本）。重传并核对大小/SHA256。"
}
# ELF 第 19-20 字节是 CPU 架构：3e=x86_64，b7=ARM64。架构不对时执行会失败，
# 以前的判断把它误报成“不是新版”，所以先单独查这一项。
MACHINE=$(od -An -tx1 -j18 -N2 "$BIN" | tr -d ' 
' | cut -c1-2)
ARCH=$(uname -m)
case "$ARCH" in
  x86_64)  WANT=3e ;;
  aarch64|arm64) WANT=b7 ;;
  *) die "不认识这台机器的 CPU 架构：$ARCH。把 uname -m 的输出发我，我编对应版本。" ;;
esac
if [ "$MACHINE" != "$WANT" ]; then
  case "$MACHINE" in
    3e) GOT="x86_64（amd64）"; WANTFILE="tunp2p-server-linux-amd64" ;;
    b7) GOT="ARM64"; WANTFILE="tunp2p-server-linux-arm64" ;;
    *) GOT="未知($MACHINE)"; WANTFILE="对应架构的版本" ;;
  esac
  die "架构不匹配：这个文件是 $GOT 的，而你的服务器是 $ARCH。
     请改传 dist/$WANTFILE，传上去后重命名为 tunp2p-server。
     （怎么看大小与哈希：stat -c %s $BIN ; sha256sum $BIN）"
fi
grep -aq 'admin-listen' "$BIN" || die "$BIN 里没有 -admin-listen 参数，是旧协议的 tunp2p-signal。
     只部署 dist/tunp2p-server-linux-$([ "$WANT" = 3e ] && echo amd64 || echo arm64)。"
printf '   架构 %s ✓   大小 %s 字节   SHA256 %s
' "$ARCH" "$(stat -c %s "$BIN")" "$(sha256sum "$BIN" | cut -c1-16)…"

say "建目录与服务账号"
mkdir -p /opt/tunp2p/{bin,data,backup,retired}
id -u tunp2p >/dev/null 2>&1 || useradd --system --home /opt/tunp2p --shell /usr/sbin/nologin tunp2p
chown -R tunp2p:tunp2p /opt/tunp2p

if [ -f "$ENV_FILE" ]; then
  say "已存在 $ENV_FILE，沿用其中的数据库口令（要改口令就删掉这个文件再跑一次）"
  DB_PASS=$(sed -n 's/^TUNP2P_DSN=.*tunp2p:\([^@]*\)@.*/\1/p' "$ENV_FILE" | head -1)
  [ -n "$DB_PASS" ] || die "$ENV_FILE 里读不到数据库口令；确认格式是 TUNP2P_DSN='tunp2p:<口令>@tcp(127.0.0.1:3306)/$DB_NAME?...'"
else
  printf '\n请输入数据库口令（1panel 建库 $%s 时生成、你复制过的那个；显示时不回显）：' "$DB_NAME"
  read -rs DB_PASS; echo
  [ -n "$DB_PASS" ] || die "没输入口令。先在 1panel「数据库」里建好库 $DB_NAME / 用户 $DB_USER，只允许本地访问。"
fi

say "写配置文件 $ENV_FILE"
cat > "$ENV_FILE" <<EOF
TUNP2P_DSN='${DB_USER}:${DB_PASS}@tcp(127.0.0.1:3306)/${DB_NAME}?parseTime=true&charset=utf8mb4&loc=UTC'
TUNP2P_OWNER_USER=demoowner
TUNP2P_OWNER_PASSWORD=demoowner
EOF
chmod 600 "$ENV_FILE"; chown root:root "$ENV_FILE"

say "测数据库连通（不通过就停下，不会把服务起成一个壳）"
set -a; . "$ENV_FILE"; set +a
if ! "$BIN" -check -db-dsn "$TUNP2P_DSN"; then
  die "连不上数据库。检查三件事：① 1panel 里库名 ${DB_NAME}、用户 ${DB_USER} 是否已建；\
② 用户访问权限是否含 127.0.0.1（本地）；③ 刚才输入的口令对不对。\
想重来一次：rm ${ENV_FILE} && sudo bash $0"
fi

say "写服务单元 $UNIT（原地覆盖旧的；旧的那份已备份）"
[ -f "$UNIT" ] && cp "$UNIT" /opt/tunp2p/retired/tunp2p.service.$(date +%Y%m%d-%H%M%S).old
cat > "$UNIT" <<'EOF'
[Unit]
Description=TunP2P signalling + admin console
After=network-online.target mysql.service
Wants=network-online.target

[Service]
Type=simple
User=tunp2p
Group=tunp2p
EnvironmentFile=/opt/tunp2p/env
ExecStart=/opt/tunp2p/bin/tunp2p-server \
  -listen 127.0.0.1:8443 \
  -admin-listen 127.0.0.1:9001 \
  -db-dsn ${TUNP2P_DSN} \
  -owner-user ${TUNP2P_OWNER_USER} \
  -owner-password ${TUNP2P_OWNER_PASSWORD}
Restart=always
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ProtectHome=true

[Install]
WantedBy=multi-user.target
EOF

say "启动并设为开机自启"
systemctl daemon-reload
systemctl enable tunp2p >/dev/null
systemctl restart tunp2p
sleep 2
systemctl is-active --quiet tunp2p || { journalctl -u tunp2p --no-pager -n 25; die "服务没起来，上面是最后 25 行日志"; }

say "本机自检"
H=$(curl -s -m 8 "http://127.0.0.1:${SIGNAL_PORT}/healthz" || true)
S=$(curl -s -m 8 "http://127.0.0.1:${SIGNAL_PORT}/stats" || true)
A=$(curl -s -o /dev/null -w '%{http_code}' -m 8 "http://127.0.0.1:${ADMIN_PORT}/" || true)
W=$(curl -s -o /dev/null -w '%{http_code}' -m 8 "http://127.0.0.1:${SIGNAL_PORT}/ws" || true)
echo "  /healthz → ${H:-无响应}"
echo "  /stats   → ${S:-无响应}"
echo "  后台 /   → HTTP ${A}"
echo "  旧 /ws   → HTTP ${W}（404 才对）"
case "$H" in *'"status":"ok"'*) ;; *) die "信令没在 127.0.0.1:${SIGNAL_PORT} 上应答，看 journalctl -u tunp2p -n 50";; esac
[ "$A" = "200" ] || die "后台端口没起来，看 journalctl -u tunp2p -n 50"
[ "$W" = "404" ] || echo "  ⚠ /ws 没返回 404：可能还有旧进程活着。跑一下 ss -ltnp | grep -E ':(9000|9001)'"

say "完成"
cat <<'EOF'
服务端已经好了。接下来只剩两件手动的事：

  ① 1panel → 网站 → 你的 p2p.mhzun.top → 设置 → 配置文件：
     按 deploy/服务器部署指引.md 第 4 步，把我给的那整段 location 粘进去替换旧的 location /，
     然后在 1panel 里重载 OpenResty。

  ② 浏览器打开 https://p2p.mhzun.top/admin/ ，用 demoowner / demoowner 登录，
     进去第一件事：设置 → 改密码（≥12 位）。然后把 testuser 这类旧号降级或删掉，再建客户端账号。

客户端（TunP2P.exe）什么都不用改，用你在后台建的那个号登录就行。
以后要升级：把新的 tunp2p-server-linux-amd64 覆盖上传（还是重命名成 tunp2p-server），再跑一遍本脚本即可。
EOF
