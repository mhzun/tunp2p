# TunP2P 交接文档（给下一个 AI / 下一轮会话）

> 目的：把 2026-11-07 这一整轮的工作完整交接，接手方不需要重新读对话就能继续干活。
> 写作原则：只写**已经验证为真**的东西；没跑过的会明确标"未验证"。行号会漂移，所以引用以"文件 + 符号名"为准。

---

## 0. 三份工作区（都在本机，非 git 仓库）

| 路径 | 内容 |
| --- | --- |
| `G:\File\Project\P2P Tools` | 客户端：`launcher.py`（Python 外壳）、`frontend\dist`（原生 HTML/CSS/JS）、`tunp2p-core\`（Go 核心 + 信令层）、`docs\`（接口契约）、`build.bat`、7 个回归脚本 |
| `G:\File\Project\P2P Tools Server` | 服务端：Go 模块 `tunp2p/server`，`cmd\server`、`internal\{accounts,console,signalsrv,signaling,logging,db,auth,admin,room,signal,netprobe}`、`deploy\`、`dist\` |
| `G:\File\Project\P2P Tools\release\TunP2P\` | 交付目录：`TunP2P.exe` + 同版本 `tunp2p-core.exe` + `运行说明.txt` |

**没有 git。** 误覆盖的文件可从 Qoder 文件历史恢复：`C:\Users\Administrator\.qoder-cn\file-history\<session-id>\*.v1`（本轮就靠它救回了被我覆盖的 `tunp2p_api_contract.py`）。

---

## 1. 当前线上状态（已实测，不是推测）

`https://p2p.mhzun.top` 已由工作区服务端接管：

```
/healthz            → {"status":"ok","version":"0.1.0"}
/stats              → {"connections":N,...,"proto_version":1}
/tunp2p/v1/signal   → 101（WebSocket 升级成功）
/ws（旧协议）        → 404
/api/v1/admin/login（旧无验证码后门）→ 404
/admin/            → 200（新管理后台）
```

服务器上的服务名 **`tunp2p.service`**（原地覆盖旧 unit，不是新增第二个服务），二进制 `/opt/tunp2p/bin/tunp2p-server`，配置 `/opt/tunp2p/env`（root:600），端口都只绑 `127.0.0.1:8443`（信令）与 `127.0.0.1:9001`（后台），TLS 由 nginx/Cloudflare 终止。装机、排障、升级全部写在 `G:\File\Project\P2P Tools Server\deploy\服务器部署指引.md`。

用户已用客户端**登录成功**（托盘在线，服务器 `connections:1`）。

---

## 2. 架构与必须知道的契约

### 2.1 数据流
前端 → `window.pywebview.api.call_core(method, path, payload)` → `launcher.py` → `http://127.0.0.1:<core_port>` + 请求头 `X-Core-Token` → Go 核心 → 核心再对信令服务器说 **v1 WebSocket**。
**前端从不直连信令服务器**（只连本机 `/ws/events`）。接口契约：`docs/core-api.md` + `docs/openapi.json`（29 路径 / 28 schema），一致性由 `tunp2p_api_contract.py` 钉住。

### 2.2 状态语义（本轮修过一个误导性 bug，别退回去看）
- `/api/status` 的 `state` 是**组网状态**：`disconnected|starting|punching|connected|relay|error`；`error` = 连不上信令/建房失败，**不代表核心坏了**（它还在答 HTTP）。
- 外壳另有 `core_state`（`ready|starting|missing|error`）表示**核心进程健康**。
- 托盘状态映射在 `launcher.py: tray_state_for(status, core_alive)`：核心活着 + `error` → `net_error`（"组网失败"，悬停带信令地址）；进程真死了 → `error`（"核心异常"）。前端 `store.js: STATUS_META.net_error`、`ui.js: statusPill`、`app.js: paintChrome` 同语义，**四处必须一致**。

### 2.3 信令协议（服务端与核心必须同版本）
v1：端点 `/tunp2p/v1/signal?device_id=&token=`，帧 `{type,id,data}`，响应 `<type>_ack`，首帧 `login`（**服务端不自动建号**），成员含 `observed_addr`/`static_pub`/`tun_ip`/`subnet`/`psk_generation`，邀请码 `XXXX-YYYY`，`ProtoVersion=1`。定义在 `tunp2p-core/internal/signaling/wire.go`；服务端实现 `P2P Tools Server/internal/signalsrv`（从客户端参考实现原样移植）+ `internal/accounts`。

### 2.4 两个容易咬人的目录怪癖
- 核心的 `TUNP2P_CONFIG_DIR` 是**基目录**，真正读的是 `$TUNP2P_CONFIG_DIR/TunP2P/config.json`。
- 外壳 `find_core_exe()` **优先用 exe 同目录的 `tunp2p-core.exe`**（便于热替换核心），内嵌那份是备胎 → 同目录若留着旧核心会**静默盖掉新构建**（本轮真中过一次）。`build.bat` 现在每次打包都同步核心进 `dist\`。
- 外壳配置在 `%APPDATA%\TunP2P\client.json`，核心在 `%APPDATA%\TunP2P\config.json`（**不要合并**，共用会被核心整体重写抹掉登录凭据）。

---

## 3. 本轮完成的工作

### 3.1 客户端外壳 `launcher.py`
- **托盘退出卡死**：`quit()` 原本在 pystray 回调线程里同步停核心(≤6s)+`icon.stop()` → 线程自锁，图标残留、菜单点不动。改为 `quit()` 立即返回 + `_shutdown()` 独立线程：藏窗口 → 摘图标 → 销毁 → 停核心；`MAIN_EXITED` 8s 兜底 `os._exit`；`Tray.stop()` 先 `visible=False`；`show_window()` 在退出态直接返回（不再闪主界面）。
- **关闭没进托盘**：pywebview 的 `Event.set()` 只把窗口传给**参数名恰为 `window`** 的回调（见 `webview/event.py`），我们写的是 `win` → 无参调用 → TypeError 被 pywebview 吞进日志 → 取消值取不到 → 窗口被真销毁。已提为 `make_closing_handler(bridge, config)` 并改名参数。
- **托盘"核心异常"误导** → `tray_state_for` / `net_error`（见 §2.2）。
- **WebView2 缺失**：新增 `webview2_installed()`（查 EdgeUpdate 客户端 GUID 注册表），缺失时启动即中文提示，而不是让 pywebview 抛 .NET 异常。
- **free_drives 给 C:** → 核心按 `^[ABD-Zabd-z]:?$` 拒 C，候选字母表去掉 C。
- 调试端口 `TUNP2P_DEBUG_PORT` 仅 `>0` 才开；单实例锁名支持 `TUNP2P_INSTANCE_TAG`（测试并行）。

### 3.2 前端 `frontend\dist\assets`
- **桥接握手**：`shellReady()` 检查方法真的注入了（只判断 `window.pywebview.api` 存在会抢跑）；`waitForShell(20s)` + `watchLateShell()`（最多 ~110s 后补握手，成功发 `bridge:ready`，`app.js` 收到后 `connectEvents()+refreshAll()`）；等待期只提示 `bridge:waiting`（黄），不再一上来报红。
- **WS 心跳**：`api.js: startPing/stopPing` 每 20s 发 `{"type":"ping"}`，15s 无回帧判定 socket 假活并关闭重连（核心 45s 无读即断开，之前事件流每 45s 抖一次）。
- **诊断增量渲染**：`connect.js: mergeDiag/runningText/diagCard` 按 key 合并 WS `diagnose` 帧，pending 行显示"…"，跑完不残留。
- **滚动**：`app.css` 的 `.app` 加 `grid-template-rows: minmax(0,1fr)`、`.main` 加 `min-height:0`、`.sidebar` `overflow:auto`（此前 `.view{overflow:auto}` 永远不触发，长页面无法下滑）。
- **文件页空白卡**：不在房间时只留一张说明卡，另两张 `hidden`。
- **接口字段错 4 处**（都是"静默失灵"级）：`games.js` 的 `proto:"UDP+TCP"`（枚举只认 `TCP/UDP/BOTH/""`）、`ports` 发成数组（契约是字符串）、自造 `id`（应由核心发，否则刷新后删除 404）、`glyph/custom` 前端字段入库；`connect.js` 建房漏 `readonly_share`（开关按了没用）。`fromWire()` 负责线格式↔界面格式转换。

### 3.3 Go 核心 `tunp2p-core`
- **`internal/winexec`**：所有助手命令（PowerShell/netsh/ipconfig）统一 `SysProcAttr{HideWindow:true}`（新增 `hidewindow_windows.go`/`hidewindow_other.go` + 单测）→ 桌面上不再一闪一闪弹控制台窗口。
- **诊断并发 + 增量**：`internal/diag` 新增 `Pending` 状态、`Skeleton()`、`RunWith(ctx, onProgress)`，采集改**两波并发**（快的一波先出 3 行，慢的 6 条并发）；`PerCheck 8s → 20s`（注释说明：串行时 9×8 卡 90s，并发后总耗时=最慢一条，预算才给得起）。
- **SMB 探针误报**：`internal/app/diagnose.go: probes.SMB` 的 Local/Mounts/Service 三次 PowerShell 由串行改并发 → 不再被 8s 杀掉谎报"共享命令无法执行"。
- **WS 事件**：`Diagnose` 通过 `e.emit("diagnose", …)` 推增量帧；`docs/openapi.json` EventFrame 加 `diagnose`、`DiagnoseCheck.status` 加 `skip|pending`；`core-api.md` 同步。

### 3.4 服务端 `P2P Tools Server`（方案 B：服务端改到客户端契约）
- v1 信令整包从客户端参考实现移植进来（`internal/signalsrv` + `internal/signaling/wire.go` + `internal/logging`），协议语义一字未改。
- 新增 **`internal/accounts`**：一个接口 + 两个后端（MySQL 复用现有 `users` 表、`Rename` 不换 `MemberID`；文件 `accounts.json`），**登录绝不自动建号**（`Authenticate` 未知用户 → `ErrCredentials`，与错密码同串，防枚举）。
- 新增 **`internal/console`**：`/admin/` 网页后台。服务端出自算题 SVG 人机验证（一次性、3 分钟过期）；同 IP 连错 5 次锁 15 分钟（**在内存**，文件后端也能用）；Bearer 会话在内存（重启即登出）；改密/停用/改名 → 立即踢该账号会话，停用还会 `KickMember` 掐断它已建立的信令连接；账号在线增删改（角色/昵称/改名/停用/删除，含"最后一个 owner 不能降级/停用"、"不能改自己正在用的"等护栏）；实时状态 2s 刷新（成员 ID/设备/远端地址/房间/连接数/房间数/中继帧/Go 版本/库计数）。页面用相对 `API` 前缀，**挂在 `/admin/`（剥前缀）下也能跑**。
- **旧后门已关**：不再挂载旧 `/ws` hub 与 `/api/v1/admin/*`（无验证码登录）。
- `db.Migrate` 增加 `member_bans` 表与 `EnsureColumn`（给老库补 `users.nickname`——`CREATE TABLE IF NOT EXISTS` 对已存在的表无效，这个坑不补会升级后 roster 直接空）。
- `cmd/server/main.go` 重写：`-listen/-admin-listen/-db-dsn/-data/-owner-user/-owner-password/-heartbeat/-check`；owner 引导幂等（缺号才建、存在只修角色），允许短初始口令（`mhzun/mhzun`）但后台挂黄条催改；`-check` 只读自检，专治 DSN/权限。
- `deploy\`：`install.sh`（一键安装/升级：先 `chmod +x` 再判断，读 ELF 头 + **第 19-20 字节架构标记** + 内嵌 `-admin-listen` 字符串，架构不符直说；测库不过就停，不留半坏状态；覆盖 unit 前自动备份）、`selfcheck.py`（接口级 19/19）、`selfcheck_ui.py`（无头 Edge 真点后台 13/13）、`selfcheck_prefix.py`（模拟 nginx 剥前缀挂载 6/6）、`env.example`、`服务器部署指引.md`。
- 交付产物 `dist\tunp2p-server-linux-amd64`（7,958,688 B，SHA256 `e602cfe9…faad2`）、`-linux-arm64`（7,405,728 B，`e1ca7a9a…d05e`）、`-windows-amd64.exe`（本地自测）。
  ⚠️ `dist\` 里 11 月 6 日的 `tunp2p-signal-*` 是旧协议版本，别部署（文档已写警示）。

---

## 4. 验证矩阵（本轮全部真跑过）

| 命令（在 `G:\File\Project\P2P Tools`） | 结果 |
| --- | --- |
| `python tunp2p_api_contract.py` | **35/35**（路由↔文档、每条响应逐字段对 schema、前端 7 个 body 对请求 schema、弹窗控件回查、free_drives 盘符） |
| `python tunp2p_e2e.py`（源码，隐藏窗口） | **46/46** |
| `python tunp2p_e2e.py --exe=dist/TunP2P.exe` | **46/46** |
| `python tunp2p_core_smoke.py` | 26/26 |
| `python tunp2p_config_test.py` | 12/12 |
| `python tunp2p_coreclient_test.py` | 23/23（含 quit 不阻塞、收尾顺序、退出中不弹界面、关闭被取消且不抛异常、`tray_state_for`） |
| `python tunp2p_login_storm.py` | 40/40 真鼠标点击落到登录按钮，无卡死 |
| `python tunp2p_package_check.py` | 包内资源与源码逐字节一致 |
| 服务端 `go test ./...` / `go vet ./...`（在 Server 目录） | 全 ok / 干净（含 accounts 语义测试、验证码一次性、锁定阈值） |
| 核心 `go test ./...`（在 `tunp2p\`） | 全 ok（含并发/分波进度/nil 回调三个新测试） |
| 诊断耗时 A/B | 旧核心 19.7/19.5/20.0s → 新核心 8.0/8.0/8.0s；`文件共享服务` fail(误报) → warn |

跑 Go 前需要 `export PATH="/g/File/Project/P2P Tools/tools/go/bin:$PATH"`（Go 1.27.3；`go.mod` 声明 1.22）；测试脚本用 `PYTHONIOENCODING=utf-8` 前缀防 GBK 乱码。

---

## 5. 踩过的坑（症状 → 根因 → 修法 → 已加的守卫）

| 症状 | 根因 | 修法 / 守卫 |
| --- | --- | --- |
| 托盘"核心异常"，其实核心正常 | 把 `/api/status` 的组网 `error` 当进程健康 | `tray_state_for` + `net_error`；单测 + E2E 断言 |
| 点托盘退出：窗口关了、图标还在、菜单点不动 | 在 pystray 回调线程里阻塞停核心并 `icon.stop()` | 收尾移交独立线程 + `MAIN_EXITED` 兜底；单测验顺序 |
| 点关闭 = 真销毁窗口 | 回调参数名 `win`；pywebview 只给名为 `window` 的参数注窗口 | 改名 + `make_closing_handler` 可测；E2E 真发 `WM_CLOSE` |
| 诊断页"文件共享服务 ✕" | 8s 预算内串行 3 次 PowerShell（每次 ~3.5s 冷启动）被杀 | 并发 + `PerCheck=20s`；A/B 计时为证据 |
| 前端协议/类型写错但界面不报错 | 无契约校验 | `tunp2p_api_contract.py`：body 对 schema、弹窗控件回查 |
| `dist\` 里旧核心悄悄顶掉新构建 | `find_core_exe` 优先同目录 | `build.bat` 每次同步核心进 dist |
| 后台页面 curl 全绿却打不开 | 页面用 GET 取验证码、服务端只注册 POST；绝对路径挂 `/admin/` 下 404 | 无头 Edge 自检 `selfcheck_ui.py`/`selfcheck_prefix.py`（**接口测不出这类**） |
| `install.sh` 报"不是新版服务端" | 上传文件无 x 权限，脚本先运行后 chmod；后又被 CRLF 卡住 | 先 chmod、读 ELF/架构字节；文件已转 LF；文档给出 `sed -i 's/\r$//'` |
| 架构不对却被误报成版本问题 | 只 grep `-admin-listen` 判断 | 读 ELF 第 19-20 字节（`3e`=x86_64、`b7`=ARM64），直说该传哪个 |
| Windows 写的脚本在 Linux 跑不动 | CRLF | 交付脚本必须 LF；`file`/CR 计数校验 |
| DSN 里 `&` 让 shell source 出错 | env 值未加引号 | 写 env 时单引号包住整值；本地测过含 `&!` 的口令往返 |
| 长页面无法下滑 | grid 行缺 `minmax(0,1fr)`、flex 列缺 `min-height:0` | 已补；E2E 断言 `scrollTop` 会变、底边不越视口 |

---

## 6. 待办（按优先级，含未完成原因）

1. **两台机器实测组网**（唯一没做过的端到端）：以管理员运行客户端 → 建房 → 另一台用邀请码加入 → 验打洞成功、成员 `link=direct`、共享挂载与传输。需要第二台 Windows 机器 + 管理员权限（会装 wintun 网卡、写防火墙规则，**未做是因为这会改机器状态**）。
2. **MySQL 路径没连过真库**：本机无 MySQL，只跑通了文件后端。服务端代码/建表/补列逻辑编译与静态检查通过，`install.sh` 用 `-check` 把这条兜住了，但**上线第一次启动务必看 `-check` 与 `journalctl`**。
3. **`signal_scheme` 没做进设置页**：想切 `ws/wss` 只能手改 `%APPDATA%\TunP2P\config.json`。要加就是核心 `SettingsView` 一字段 + 设置页一开关（有意留白：公网客户端不该自己降到明文）。
4. **诊断还能再快**：SMB 那 3 次 PowerShell 可合并成**一次调用**返回 `{service,shares,mappings}`，总耗时有望从 8s 降到 ~4-5s。
5. **后台可再加一层**：Cloudflare Access 或 `location /admin/` 的 IP 白名单。
6. **凭据轮换**：数据库口令、`mhzun` 后台口令（对话里出现过的都按已泄露处理）。旧的 `JWT_SECRET`/`SERVER_TOKEN` 新版不读，但旧进程若在跑仍有效——已停。
7. **清理**：`tunp2p-core\dist\tunp2p-signal-v1-*`（早期"阶段一"过渡产物）已删；`release\TunP2P\tunp2p-core.exe1` 移到了 `G:\UserData\Temp\tunp2p_retired\`。
8. 服务端仓库里 `internal/{signal,admin,room}`（旧协议与旧后台）保留未挂载，等线上稳定一段时间再删。

---

## 7. 常用命令

```bash
# 客户端打包（会顺带同步核心进 dist、刷新 release）
cd "G:\File\Project\P2P Tools" && cmd //c build.bat

# 服务端交叉编译
cd "G:\File\Project\P2P Tools Server"
export PATH="/g/File/Project/P2P Tools/tools/go/bin:$PATH"
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o dist/tunp2p-server-linux-amd64 ./cmd/server
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o dist/tunp2p-server-linux-arm64 ./cmd/server

# 本地起一个文件存储的服务端 + 后台浏览器自检
./dist/tunp2p-server-windows-amd64.exe -listen 127.0.0.1:19252 -admin-listen 127.0.0.1:19251 \
  -data ./tmpdata -owner-user mhzun -owner-password mhzun &
PYTHONIOENCODING=utf-8 python deploy/selfcheck.py --admin http://127.0.0.1:19251 --signal http://127.0.0.1:19252 --with-rename
python deploy/selfcheck_ui.py && python deploy/selfcheck_prefix.py

# 线上验证（不改任何东西）
curl -s https://p2p.mhzun.top/healthz
python deploy/selfcheck.py --admin https://p2p.mhzun.top/admin --signal https://p2p.mhzun.top --user <u> --password '<p>' --with-rename
```

---

## 8. 给接手 AI 的工作守则（用户的明确偏好）

- **全部做完再汇报**，不要中途要状态；文档不要半份。
- 报告里**不许出现没跑过的数字**；给结论要带证据（文件/行/命令输出），并且回答"这是谁的锅"要有依据。
- 用户是这类操作的**外行**：交付物要"传文件 + 粘贴命令"级别，复杂逻辑收进脚本；解释用中文、短。
- 他的核心/服务端曾标"已完成"：改之前先给诊断与方案让他拍板（本轮 SMB 诊断 bug 就是这样：他一句"修"我才动）。
- UI 层面：不要闪控制台窗口、状态文案必须准确（不能把服务器问题写成客户端故障）、退出路径必须干净（图标/进程不能残留）。
- 环境限制：本机 **无 git、无 Docker、无 MySQL、无 node**；有 Edge（可用无头 + CDP 验前端）、Go（tools/go/bin）、Python 3.12、1panel 在远端服务器。写 Linux 脚本必须 LF。
