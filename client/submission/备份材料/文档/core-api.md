# tunp2p-core 本地接口契约

Python 外壳（`launcher.py`）与前端（`frontend/dist`）只依赖本文列出的接口。
**这份文档描述的是已经跑起来的实现**：入口 `tunp2p-core/cmd/tunp2p-core/main.go`，
HTTP/WS 层 `tunp2p-core/internal/httpapi/`（`director.go` 定义类型，`handlers.go` 定义路由与校验，
`server.go` 定义鉴权与错误映射，`events.go` 是 WebSocket 扇出）。

机器可读的同一份契约在 **[`docs/openapi.json`](openapi.json)**：29 条路径、28 个 schema，
含每个字段的名称/类型/枚举/必填性、各类限制值与错误短语。给前端写代码时优先读它，
可以据此直接生成类型与客户端；本文负责解释"为什么是这样"和坑在哪。

两者的一致性由 **`python tunp2p_api_contract.py`** 钉住：它起一个真实核心，把每条路由的响应
逐字段对着 `openapi.json` 比（少字段、多字段、类型不符、枚举不符都算失败），并核对
`handlers.go` 注册的路由是否都写进了文档。**改了接口没改文档，这条回归就会红**
——所以给前端的文档不会跟实现脱节。


前端所有请求都经 `window.pywebview.api.call_core(method, path, payload)` 转发，
外壳再转成对 `127.0.0.1:17899` 的 HTTP 调用，因此**前端从不直接连核心**（WebSocket 除外）。

---

## 1. 进程契约

外壳以子进程方式启动核心，参数如下（`launcher.py: CoreProcess._args`）：

| 参数 | 含义 |
| --- | --- |
| `--listen 127.0.0.1:17899` | 本地 API 监听地址。只允许回环，禁止绑定非回环地址。 |
| `--core-token <token>` | 本次会话的鉴权令牌，`secrets.token_urlsafe(32)` 生成，进程存活期间不变。 |
| `--data-dir <dir>` | 核心私有数据目录（`%APPDATA%\TunP2P\core`）。与 `config` 包的 `TUNP2P_CONFIG_DIR` 语义一致，二者取其一即可。 |
| `--parent-pid <pid>` | 外壳 PID。核心应在父进程消失时自行退出，避免孤儿进程继续占着 wintun 网卡。 |

其他约定：

- **就绪探测**：外壳轮询 `GET /healthz`（无鉴权）直到返回 200，最长 20 秒。
- **启动即拒绝**：`--listen` 解析不到回环地址、端口为 0、或缺令牌又没设 `TUNP2P_CORE_DEV`
  时，`httpapi.New` 直接返回错误、进程退出——不会"先开着再说"。
  `TUNP2P_CORE_DEV=1` 只用于本机手工调试（空令牌匿名可访问），发布版外壳总会传令牌。
- **超时**：`ReadHeaderTimeout` 10s、`WriteTimeout` 120s、`IdleTimeout` 120s、
  请求体上限 1 MiB、`/api/diagnose` 内部预算 90s（`DiagnoseTimeout`）。
  这些都大于外壳客户端的 10/15 秒默认超时：外壳已经放弃的请求，比晚一点完成的更糟。
- **日志**：`internal/logging` 已约定单行 JSON 写 **stderr**；外壳把 stdout+stderr 合并落盘到
  `%APPDATA%\TunP2P\logs\core.log`，stdout 保持干净以便未来做管道控制。
- **退出**：外壳先 `POST /api/shutdown`，等 6 秒核心还没走再 `terminate()`（Windows 上等于
  TerminateProcess），最后 `kill()`。核心收到请求时应拆 TUN 网卡、卸载 SMB 映射、清掉 hosts
  条目与防火墙规则再关监听——这几步没做完就退出，状态会留给下一次启动。
- **崩溃重启**：外壳最多重启 3 次，并向界面推送 `core` 事件。

### 令牌为什么走参数

令牌只对本机回环有效，进程参数在同机可被 `wmic`/任务管理器读到，属于可接受的风险；
如果改成环境变量或 stdin，需要外壳与核心同步改造，目前不做。核心仍必须：
校验每个 `/api/*` 请求，且**绝不**把令牌写进日志。

---

## 2. 鉴权

| 通道 | 携带方式 |
| --- | --- |
| HTTP | 请求头 `X-Core-Token: <token>` |
| WebSocket | 查询串 `ws://127.0.0.1:17899/ws/events?token=<token>`（浏览器无法自定义 WS 请求头） |

- `GET /healthz` 免鉴权，只返回版本、状态和 PID，不泄露任何房间信息。
- 令牌缺失或错误 → `401 {"error": "核心令牌校验失败，请重启客户端"}`。
  这句话是给运维看的：令牌由外壳下发，对不上说明进程对错位了，不是用户输错了什么。
- 查询串里的 `token` **只在 `/ws/events` 上被读取**，其它路径带了也不算；比较走
  SHA-256 摘要 + `ConstantTimeCompare`，且令牌绝不写日志。
- 核心只监听 `127.0.0.1`，并拒绝 `Host` 非回环的请求（防 DNS rebinding）→ `400 {"error": "请求来源不被允许"}`。

## 3. 响应与错误格式

- 成功：`200` + JSON 对象；字段蛇形命名（`tun_ip`、`room_id`）。响应头带
  `Cache-Control: no-store`，且 `<`、`>`、`&` 会被转义——房间名里塞 `</script>` 打不穿前端。
- 失败：`4xx/5xx` + `{"error": "<中文可读短语>"}`。外壳把它包成
  `{ok: false, status, error: {code: "http_4xx", message}}` 交给前端，前端直接展示 `message`，
  **不需要自己映射状态码**。
- 列表接口永远返回包对象并且**空值是空数组而不是 null**（`{"members": []}`），
  `/api/traffic` 的 `up`/`down` 同理：前端按下标画图，null 会把它炸掉。
- 超时：外壳默认 10 秒；`/api/diagnose` 90 秒，`/api/diagnose/fix` 60 秒，`/api/room/create|join` 25/30 秒。

| 状态码 | 正文 `error` | 什么时候出现 |
| --- | --- | --- |
| 400 | `请求来源不被允许` | `Host` 不是回环（DNS rebinding 守卫） |
| 400 | `请求内容格式不正确` | JSON 解析失败，或请求体超过 1 MiB |
| 400 | 各接口的中文校验短语 | 见 §4 各接口，`tunp2p_api_contract.py` 逐条核对 |
| 401 | `核心令牌校验失败，请重启客户端` | 令牌缺失/不匹配 |
| 404 | `接口不存在` | 未知路径，含 `/api/members/{id}/` 里不认的动作段 |
| 405 | `该接口只支持 <METHOD> 请求` | 路径对但方法不对，正文直接说要哪个方法 |
| 4xx/5xx | 引擎错误的原文 | 引擎错误实现了 `StatusError` 时按它的 `HTTPStatus()` 输出 |
| 500 | `核心内部错误` | handler panic 的兜底（进程不会因此退出） |
| 503 | `请求已取消` / `核心正在退出` | context 取消；或关闭中再来连 `/ws/events` |
| 504 | `信令服务响应超时` | 引擎侧 `context.DeadlineExceeded` |

约定：**本程序的错误默认是要给用户看的**，所以不实现 `StatusError` 的错误会带着自己的文本变成
500。不该露出的信息必须在引擎侧就包成 `StatusError`，而不是指望这层过滤。


---

## 4. REST 接口

### 4.1 健康与状态

```
GET /healthz             # 免鉴权
→ {"status": "ok", "version": "0.1.0", "pid": "6012"}
                         # 注意 pid 是字符串，不是数字

GET /api/status          # 前端每秒级轮询 + WS 兜底，字段即状态对象
→ {
  "state": "disconnected | starting | punching | connected | relay | error | missing",
  "room_id": "7K42-QT9M", "invite_code": "7K42-QT9M", "role": "owner | admin | member | \"\"",
  "tun_ip": "10.20.30.1", "subnet": "10.20.30.0/24", "suggested_subnet": "10.20.30.0/24",
  "nickname": "tester", "member_id": "M-1001", "server": "p2p.mhzun.top",
  "link": "direct | relay | \"\"", "uptime_sec": 126,
  "peers_total": 4, "direct_peers": 3, "down_bps": 4718592, "up_bps": 851968,
  "core_version": "0.1.0"
}
                         # 未登录/未进房间时 role、link、room_id 等是空串而不是缺键，
                         # 前端别把它们当必填枚举渲染

GET /api/info            # 本机网络画像，连接页与诊断页共用
→ {
  "hostname": "MH-DESKTOP", "os": "Windows 11 26100",
  "local_ip": "192.168.1.23", "tun_ip": "10.20.30.1", "public_ip": "203.0.113.66:51337",
  "nat_type": "full_cone | restricted | port_restricted | symmetric | unknown",
  "mtu": 1420, "ipv6": "fd00::1234", "adapter": "TunP2P", "driver": "wintun",
  "sessions": 0, "tun_supported": true
}
                         # tun_supported=false 时界面要提示驱动/权限问题

POST /api/shutdown       # 外壳退出前先请核心自己收尾，见 §1「退出」
→ 200 {"ok": true}       # 应答在拆机之前发出；清理有没有报 warn 都不影响状态码
                         # 重复调用仍返回 200；GET 会撞 405
```

`state` 直接决定托盘图标颜色（`disconnected` 红 / `punching` 黄 / `connected`、`relay` 绿 / `error` 红），
所以状态变化必须同时通过 WS `status` 事件广播。

### 4.2 账号与房间

```
POST /api/auth/login      {server, username, password}
→ 200 {"nickname": "tester", "member_id": "M-1001", "status": {…同 /api/status}}
→ 400 {"error": "用户名或密码不能为空"} / {"error": "密码长度超出限制"}   # 密码上限 256 字节
→ 401 {"error": "用户名或密码不正确"}      # 前端据此提示，不返回具体原因细节
                          # 登录只是向服务器注册节点身份，房间数据走点对点

POST /api/auth/logout     {}  → 200 {"ok": true}   # 顺带离开房间

POST /api/auth/refresh    {}  → 200 {"ok": true, "status": {…}}
                          # 机器从睡眠唤醒后外壳调它：令牌可能还有效但房间基本没了，
                          # 所以只回当前状态，让前端自己决定要不要重进房间

POST /api/room/create     {name, subnet, psk, max_members, allow_relay, transport, readonly_share}
→ 200 {…status 对象，state 先为 "punching"，打洞成功后再广播 "connected"}
→ 400 {"error": "房间名不能为空"} / "房间名太长"（上限 48 个字符）/ "网段格式不合法"
                          # subnet 可留空由核心挑；裸网络地址按 /24 处理，只支持 IPv4。
                          # allow_relay 是三态：null 表示沿用配置默认值

POST /api/room/join       {code, psk, nickname, endpoint}
→ 200 {…status 对象}
→ 400 {"error": "邀请码不能为空"}
→ 403 {"error": "PSK 校验失败"}     # 房间满 / 被拉黑也用 4xx + 中文短语
                          # endpoint 让登录页选的服务器同时作用于要加入的房间

POST /api/room/leave      {}  → 200 {"ok": true}   # 拆网卡、清成员、广播 status+members

POST /api/room/rotate-psk {}    → 200 {"psk": "<新密钥>"}
                          # 新 PSK 只在这一个响应里出现，供房主复制；核心日志里永远没有它
```

### 4.3 成员

```
GET /api/members
→ {"members": [{
     "id": "M-1002", "nickname": "阿豪", "hostname": "haohao-pc", "device_name": "HAO-PC",
     "tun_ip": "10.20.30.2", "local_ip": "192.168.31.88", "public_ip": "114.88.20.7:40121",
     "rtt_ms": 27, "loss_pct": 0.4, "role": "owner | admin | member", "link": "direct | relay",
     "path": "direct:udp", "online": true, "last_seen": 1730900000,
     "tx_bytes": 123456, "rx_bytes": 654321, "psk_bound": true
   }]}
   # last_seen 是秒级时间戳（核心统一按秒发）；local_ip / public_ip / path 可缺省
   # 空房间返回 {"members": []}，不是 null

POST /api/members/{id}/kick   {reason}   → 200 {"ok": true}
POST /api/members/{id}/block  {permanent}→ 200 {"ok": true}
POST /api/members/{id}/role   {role}     → 200 {"ok": true}   # 只接受 "admin" / "member"
POST /api/members/{id}/其它   {}         → 404 {"error": "接口不存在"}
```

三个写操作都要广播 `members` 事件，并广播一条 `chat` 系统消息（`{"system": true, …}`），
前端的成员列表与聊天面板靠这两个事件刷新。`{id}` 前端已 `encodeURIComponent`。

### 4.4 聊天

```
GET  /api/chat/history?limit=120      # limit 默认 120，夹在 1..1000，非数字按默认
→ {"messages": [{"id": "C-1", "from": "M-1002", "from_name": "阿豪", "text": "…", "ts": 1730900000}]}
   系统消息：{"id": "C-9", "system": true, "text": "成员 M-1002 已被移出房间", "ts": …}
                          # 系统消息不带 from/from_name；ts 是秒级时间戳

POST /api/chat {text}
→ 200 {…刚发出的消息对象，必须含 id}   # 前端用 id 去重，避免 WS 回环重复渲染
→ 400 {"error": "消息不能为空"} / {"error": "消息太长"}   # 上限 2000 个字符（rune）
                          # 尾部换行会被裁掉，其余原样转发
```

`text` 是**不可信输入**：前端一律转义后渲染（已在成员昵称、聊天内容上验证过 XSS 转义），
核心侧原样存储与转发——在这里改写会让发送者自己的气泡和别人收到的不一致。

### 4.5 文件共享

```
GET  /api/shares
→ {"shares": [{"id": "S1", "owner_id": "M-1002", "owner_name": "阿豪",
               "path": "D:\\Games\\RedAlert2\\MAPS", "alias": "红警地图",
               "readonly": false, "online": true, "mount_count": 2, "bytes_total": 1240000000}]}

POST   /api/shares            {path, alias, readonly}  → 200 {…share 对象}
                             # path 去空格后不能为空 → 400 {"error": "共享目录不能为空"}
PUT    /api/shares/{id}       {readonly}               → 200 {…share 对象}
                             # readonly 传 null 表示不改
DELETE /api/shares/{id}                                → 200 {"ok": true}

GET  /api/mounts
→ {"mounts": [{"share_id": "S1", "drive": "E:", "connected": true,
               "owner_name": "阿豪", "alias": "红警地图", "path": "…", "offline": false}]}
                             # offline=true 是共享方已掉线：盘符还在但连不上

POST   /api/mounts            {share_id, drive}  → 200 {…mount 对象}
→ 400 {"error": "缺少共享 ID"} / {"error": "盘符格式不正确"}
DELETE /api/mounts/{share_id}                    → 200 {"ok": true}
```

- 前端用 `owner_id !== 我的 member_id` 区分「我共享的」和「可用共享」。
- 盘符由外壳 `free_drives()` 枚举空闲盘符后交给用户选择；核心只校验格式
  （单个字母 A–Z，可带冒号，**拒绝系统盘 C**——把 C 映射到网络共享会连带把问这件事的外壳一起弄坏），
  占用与否由外壳与 `net use` 决定。
- 挂载/卸载/权限变更都要广播 `shares` / `mounts` 事件。
- 路径、别名等用户输入交给 PowerShell 助手时一律走环境变量（`$env:NAME` 读回），
  绝不拼进脚本文本；`netsh` 的参数只能来自校验过的机器数据。

### 4.6 游戏预设

```
GET  /api/games/custom  → {"games": [{"id": "G1", "name": "…", "process": "war3.exe",
                                      "proto": "UDP", "ports": "6112,14404", "broadcast": true}]}
POST /api/games/custom  {name, process, proto, ports, broadcast}  → 200 {…含 id}
→ 400 {"error": "游戏名称和进程名不能为空"}
→ 400 {"error": "端口格式不正确"}      # 只接受 6112 / 6112,14404 / 2300-2400，且 1..65535
→ 400 {"error": "协议只能是 TCP 或 UDP"}  # 实际接受 TCP / UDP / BOTH / 空
DELETE /api/games/custom/{id}                                     → 200 {"ok": true}
```

内置四个预设（红警2 / 星际 / CS1.6 / Minecraft）写死在前端 `store.js` 的 `TunP2P.GAMES`，
核心不需要下发；启用预设通过 `POST /api/settings {game_profile, patch_applied}` 生效。

### 4.7 设置

```
GET  /api/settings
→ {"server", "nickname", "psk", "mtu", "punch_timeout", "udp_port",
   "allow_relay", "prefer_ipv6", "auto_reconnect", "block_unencrypted",
   "game_profile", "patch_applied", "auto_firewall", "firewall_restrict_to_tun",
   "dns_enabled", "dns_suffix", "log_level"}
   # 键与核心 config.json 的 JSON 标签一致；未加入房间时 psk 可为空串
   # log_level ∈ debug|info|warn|error

PUT  /api/settings {<恰好一个键>: <值>}   → 200 {…更新后的完整设置}
→ 400 {"error": "每次只能修改一个设置项"}
   # 值是原始 JSON，由引擎按键解释。故意不接受多键：一批里失败一半是这层无法恢复的状态
POST /api/settings {game_profile, patch_applied} → 200 {…设置}
   # 这不是通用写设置入口，只用于"启用某个游戏预设并打补丁"；patch_applied 缺省视为 false
```

`server` 改动时前端会同时写进外壳配置（记住登录服务器），核心只需更新自己的 config.json。

### 4.8 诊断、流量、日志

```
POST /api/diagnose {}    # 外壳给 90 秒；逐项自检，单项失败不会让请求失败
→ {"summary": {"pass": 5, "warn": 2, "fail": 1},
   "checks": [{"key": "udp_outbound", "title": "UDP 出站可达", "status": "pass | warn | fail",
               "detail": "STUN 服务器响应正常", "metric": "RTT 18ms", "suggestion": "…",
               "fixable": true}],
   "done": true}
   # done=false 表示被 DiagnoseTimeout 截断，此时 summary 只覆盖跑完的项
   # fixable 只在可一键修复的行（hosts / firewall）出现，其余行没有这个键
   # 前端目前会带 {"deep": true}：核心接受但忽略，深浅两条路径行为完全一致，别依赖它

POST /api/diagnose/fix {"key": "hosts"}    # 外壳给 60 秒；核心内部预算 45 秒（FixTimeout）
→ {"key": "hosts", "title": "主机名解析", "fixed": true, "status": "pass",
   "detail": "已写入 3 个虚拟主机名", "metric": "3 条"}
   # 只有 fixable 的两个键可修：hosts（重写 hosts 里的房间条目）和
   # firewall（在虚拟网卡上放行 TCP 445 入站并读回校验）。
   # 修不好不算接口失败：返回 200 + fixed:false + status/detail/message 说明原因
   # （安全软件锁定、权限不足、开关被关闭等，message 是给用户的下一步引导）。
   # 其余键一律 400 {"error": "检查项 <key> 不支持一键修复"}——高危项（如注册表）
   # 永远不纳入自动修复，只能由用户自己动手。
   # key 去空格后为空 → 400 {"error": "缺少要修复的检查项"}

GET /api/traffic?window=1h
→ {"period_up", "period_down", "peak_up", "peak_down",
   "total_up", "total_down", "sessions", "relay_ratio",
   "up": [60 个采样], "down": [60 个采样]}      # 前端用采样数组画折线，数组永不为 null
   # window：1d/24h/1w 有专门档位，其余按 Go 的 time.ParseDuration 解析（15m、45s 都行）；
   # 留空或解析失败回落到配置的默认窗口，不报错。采样点数由核心固定为 60

GET /api/logs?limit=300      → {"lines": ["…", "…"]}
   # 默认 300，夹在 1..5000；上限是为了不让一个乱来的调用把几 GB 的日志读进内存
GET /api/logs/export         → text/plain; charset=utf-8
   # 带 Content-Disposition: attachment; filename="tunp2p-core-YYYYMMDD-HHMMSS.log"，前端直接另存
```

### 4.9 WebSocket 事件

```
GET /ws/events?token=<token>     # 升级后单向推送，前端只发 ping
→ 每帧一条 JSON：{"type": "<事件>", "data": {…}}
```

| type | data | 触发时机 |
| --- | --- | --- |
| `status` | 完整状态对象 | 状态、链路、速率、时长变化（每 1 秒采样一次） |
| `members` | `{"members": […]}` | 成员增删、角色变更、连接方式切换 |
| `chat` | 消息对象（含系统消息） | 收到聊天、踢人/拉黑提示 |
| `shares` / `mounts` | 同 REST 的列表对象 | 共享或挂载变化 |
| `transfer` | `{"id","name","dir","peer_name","done","total","speed"}` | SMB 读写进度；同 `id` 多次推送，前端覆盖并过滤已完成 |
| `traffic` | `{"down_bps","up_bps"}` | 速率采样 |
| `room` | 状态对象 | 房间被解散 / 被踢出 |
| `toast` | `{"text","level"}` | 核心想直接提示用户时 |
| `pong` | `{"ts": <毫秒>}` | 回应前端发的 `{"type":"ping"}`，用来区分"活着的核心"和"看着像开着的 socket" |
| `diagnose` | 与 `POST /api/diagnose` 同形状，但 `checks` 是**目前的行快照**、`done:false` | 一键诊断的增量进度：第一帧是 9 行 `status:"pending"` 的骨架（顺序与标题以它为准），之后每完成一波探针就把对应行原位替换。**别拿 `done:false` 的帧统计成败**，pending 不是失败 |

- **升级成功后的第一帧一定是 `status`**：否则每次重连后托盘都要灰一秒。
- 核心每 15 秒 ping 一次，45 秒读不到任何东西就断开；前端无事件 20 秒后自行回落到 REST 轮询。
- 最多 8 个并发连接，超出的用 close code `4000`（TryAgainLater）+ `too many listeners` 拒绝；
  核心正在退出时新连接直接 `503 {"error": "核心正在退出"}`。
- 慢消费者被丢弃而不是缓冲：发送队列 64 帧，连续 64 次投递失败就踢掉这个客户端——
  事件流每秒都有新的 status，最新那帧才值得发，队列增长说明这个渲染进程已经不读了。
- 前端发的帧只有以 `{` 开头且 `type=="ping"` 的会被回应，其余忽略不应答（防止对端用洪水
  逼核心满速写）。
- 前端断线后按 `600ms × 1.7^n`（最多 7 级）退避重连；所以核心重启后不需要主动通知，重连即可自愈。
- 帧必须是**最小长度编码**：负载 <126 用 7 位长度，<65536 用 `126 + 2 字节`。
  用 64 位长度字段编码小负载会被 Chromium 直接判定为 `Invalid frame header` 并断开。

---

## 5. 外壳暴露给前端的 JS API

`launcher.py: JsBridge`，前端经 `TunP2P.api.shellCall(name, …args)` 调用；返回值统一为
`{ok: true, data}` / `{ok: false, error: {code, message}}`（`app_meta` 例外，返回裸对象）。

| 方法 | 用途 |
| --- | --- |
| `call_core(method, path, payload, timeout)` | 转发 HTTP 到核心，自动带 `X-Core-Token` |
| `events_url()` / `app_meta()` | WS 地址；版本、端口、是否管理员、配置目录、`ws_url` |
| `get_prefs()` / `save_prefs(patch, password)` | 外壳配置（服务器、用户名、记住密码、自动登录、关闭最小化）；密码走 DPAPI，`get_prefs` 只返回 `has_password` |
| `take_password()` / `login_succeeded(username)` | 回填已保存密码；记录登录用户 |
| `set_tray_status(state)` / `room_hint(text)` / `is_connected()` / `disconnect()` | 托盘颜色与提示；托盘「断开」反向触发前端 |
| `show_window/hide_window/minimize/quit` / `set_hide_on_close` | 窗口与退出控制（关窗=最小化到托盘） |
| `select_folder()` / `free_drives()` / `open_path(p)` / `open_external(url)` | 目录选择、空闲盘符、资源管理器打开、外部链接 |
| `save_text(name, text)` / `read_shell_log(tail)` | 日志导出与外壳日志读取 |
| `get_autostart()` / `set_autostart(bool)` | HKCU Run 键自启动 |
| `push_event(kind, payload)` | 外壳→前端事件（`core` 生命周期、`app` 唤起） |

---

## 6. 对接与核对

### 给前端（包括替前端写代码的 AI）

按这个顺序接，不要靠猜字段名：

1. 读 [`docs/openapi.json`](openapi.json)：路径、方法、请求体、响应 schema、枚举、限制值、
   错误短语都在里面，可以直接拿来生成 TypeScript 类型或 HTTP 客户端。
2. 所有核心请求走 `TunP2P.api.call_core(method, path, payload, timeout)`（外壳自动加令牌、
   统一包装结果），不要自己 `fetch` 到 `127.0.0.1`——除了 `/ws/events`。
3. 结果判断只看 `ok`；失败时把 `error.message` 直接显示给用户，**不要**按状态码自己编文案，
   核心给的中文短语已经是最终文案。
4. 列表一律是包对象（`{"members": []}`），空值是空数组；`/api/traffic` 的 `up`/`down` 长度固定 60。
5. 时间戳：REST 与 WS 的 `last_seen`/`ts` 是**秒**，只有 `pong.ts` 是**毫秒**；
   `/healthz` 的 `pid` 是**字符串**。
6. 未登录/未进房间时 `role`、`link`、`room_id` 等是空串而不是缺键，别按必填枚举渲染。
7. 昵称、主机名、聊天正文、共享路径都是不可信输入：渲染前必须转义（核心原样转发，不做 HTML 过滤）。
8. `POST /api/chat` 的响应 `id` 与 WS 广播的 `id` 相同，靠它去重；
   `transfer` 事件同一 `id` 会多次推送，覆盖旧值并过滤 `done >= total`。
9. 写设置用 `PUT /api/settings` 且**一次只有一个键**；`POST /api/settings` 是"启用游戏预设"专用。
10. `POST /api/diagnose` 要按 90 秒预算调用（外壳默认 10 秒会把它测成假失败）。
    同一时刻 WS 会推 `diagnose` 增量帧：按 `checks[].key` 合并进表格即可，`done:false` 的帧不是最终结果。

### 怎么核对这份文档没在说谎

```
python tunp2p_api_contract.py     # 起真实核心，逐路由对着 openapi.json 比字段/类型/枚举/错误短语
python tunp2p_core_smoke.py       # 进程生命周期：就绪、鉴权、优雅退出、端口释放
python tunp2p_e2e.py              # 真外壳 + WebView2 驱动每个视图，要求前端零错误
```

改了 `internal/httpapi` 的字段、路由或错误短语，`tunp2p_api_contract.py` 会红；
这时候要么把 `docs/openapi.json` 一起改，要么把实现改回来——**只改本文的文字说明是没用的**，
因为前端读的是 `openapi.json` 和这条回归。

手工起一个核心看真实响应：`tunp2p-core.exe --listen 127.0.0.1:17899 --core-token <随便一个串> --data-dir <临时目录>`，
或直接 `python launcher.py --debug --no-elevate`（跳过 UAC，缺核心时界面显示「核心异常」而不是崩溃）。
