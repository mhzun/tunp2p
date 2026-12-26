# TunP2P 信令协议 v1

本文定义客户端与服务端之间的信令协议。Go 核心的实现位于
`tunp2p-core/internal/signaling`（`wire.go` 只放线格式，`client.go` 放连接与状态机），
参考服务端位于 `tunp2p-core/cmd/tunp2p-signal`。服务端还没上线之前，客户端自测就用这个参考实现。

协议的设计边界只有一条：**服务器负责「找到人」和「成员名单」，不负责「可信身份」**。
公钥由服务器原样转发，身份由握手阶段绑定房间密码的密钥派生来验证；
数据面载荷经 ChaCha20-Poly1305 加密，服务器中转时只能看到密文。
换句话说，一个作恶的服务器可以让打洞失败，但不能冒充某个成员，也不能读内容。

---

## 1. 传输

| 项 | 约定 |
| --- | --- |
| 连接地址 | `wss://<server>/tunp2p/v1/signal`，默认域名 `p2p.mhzun.top`，走 443，URL 里不写端口 |
| 本地自测 | `ws://127.0.0.1:<port>/tunp2p/v1/signal`，由配置项 `signal_scheme` 决定 `wss` / `ws` |
| 帧类型 | 只用 WebSocket 文本帧，一帧一条 JSON |
| 连接参数 | `?token=<会话令牌>&device_id=<安装 ID>`；没有 token 时只允许先发 `login` |
| 帧长上限 | 单帧 65536 字节，超限服务端直接关闭连接（关闭码 1009） |
| 最小长度编码 | 服务端与客户端都必须按 RFC 6455 最小长度写帧头；Chromium 见到 64 位长度编码的小负载会判成 `Invalid frame header` |

路径里的 `v1` 是协议大版本。字段只做**追加**时不必升版本；删除或改语义必须升到 `v2`。

## 2. 帧信封

所有帧共用一个信封：

```json
{"type": "room_join", "id": "r-7", "data": {"code": "7K42-QT9M", "psk": "xxxx"}}
{"type": "room_join_ack", "id": "r-7", "data": {"room": {…}}}
{"type": "error", "id": "r-7", "error": {"code": "psk_mismatch", "message": "PSK 校验失败"}}
```

- `type` 必填。
- `id` 由客户端为每个请求生成（进程内单调递增即可，形如 `r-12`），服务端在对应 `*_ack`
  或 `error` 里原样回填；服务端主动推送的事件不带 `id`。
- 请求的响应类型固定为 `<请求类型>_ack`。`relay_send` 也带 `id`，但客户端不等待响应，
  只在目标不可达时收到一条 `error`。
- 无法解析的 JSON：回 `error code=bad_frame` 并保持连接；未知 `type`：回 `error code=unknown_type`。
  连续 8 帧错误则关闭连接，避免客户端陷入错误重发循环。

## 3. 鉴权

| 帧 | 方向 | 说明 |
| --- | --- | --- |
| `login {username, password, nickname?}` | 客户端 → | 成功回 `login_ack {token, token_expires_at, member_id, nickname, server_time}` |
| `welcome {…}` | 服务端 → | 带 token 连接成功后立刻下发，见 §7 |

- **没有注册帧**：首次登录的账号自动创建，`member_id` 形如 `M-1001`，服务端从此固定不变。
  正式服务端要接自己的账号体系时，只需替换这段实现，线格式不变。
- 密码错误与账号不存在都回同一个 `error code=auth_failed`（`用户名或密码不正确`），
  不区分原因，避免账号枚举。
- 令牌是 `v1.<base64url(payload)>.<base64url(HMAC-SHA256)>`，payload 为
  `{"sub": "M-1001", "did": "<device_id>", "iat": 1730000000, "exp": 1730592000}`。
  服务端密钥在首次启动时随机生成并持久化。令牌与 `device_id` 绑定，换设备必须重新登录。
- 令牌默认 7 天有效。过期或验签失败：先回 `error code=auth_expired`，再用关闭码 4401 断开。
  客户端收到 4401 应清掉本地令牌并回到登录页，而不是无限重连。

## 4. 房间

| 帧 | data | 说明 |
| --- | --- | --- |
| `room_create` | `{name, subnet, psk, max_members, allow_relay, transport, readonly_share}` | 房主创建，回 `room_create_ack {room}` |
| `room_join` | `{code, psk, nickname}` | 回 `room_join_ack {room}` |
| `room_leave` | `{}` | 主动离开，回 `room_leave_ack {}` |
| `room_rename` | `{name}` | 仅房主/管理员 |

- `code` 是 8 位邀请码，形如 `7K42-QT9M`，字符集排除易混字符（去掉 `0O1I`）。
- 虚拟 IP 由服务端分配：`subnet` 的 `.1` 固定给房主，其余成员按从小到大取第一个空闲地址。
  客户端本地不再自行分配，避免两个人拿到同一个地址。
- `room_join` 的失败码固定四种：`room_not_found`、`room_full`、`psk_mismatch`、`banned`，
  都映射到外壳的 4xx 中文提示。
- 成员掉线后其**席位保留 90 秒**（与数据面判死一致），期间标记 `online=false` 且虚拟 IP 不变；
  超时后发 `member_leave`。席位保留让短暂断线不会打乱 SMB 映射和 hosts 记录。
- 房主掉线后房间整体保留 5 分钟宽限：房主用原令牌重连即恢复；超时则对所有成员广播
  `room_closed {reason: "owner_lost"}`。房主主动 `room_leave` 同样广播 `room_closed`
  （`reason: "owner_left"`），因为此时房间已经没有人能踢人或改设置。
- 房间状态只存在内存里，服务端重启即清空（账号与密钥除外）。这是参考实现的已知限制。

### 4.1 PSK 轮换

`psk_rotate {psk}`（仅房主/管理员）→ `psk_rotate_ack {psk, psk_generation}`，
同时向房间内所有成员广播 `psk_updated {psk, psk_generation}`。

服务端保存并转发新密码这一点是有意为之：加入房间时服务端必须能校验密码是否正确
（`403 PSK 校验失败`），所以密码本身对服务端不是秘密。**它的秘密性来自不公开**，
而不是来自对服务器的加密。轮换之后，新密码用于之后的握手；已建立的会话继续用旧密钥，
客户端会主动拆掉会话重做一次握手，这样中途掉线的成员回归时也不会因为密码不同而被锁在门外。

## 5. 成员与在线信息

| 帧 | data |
| --- | --- |
| `presence` | `{nickname, device_name, hostname, os, local_addrs, public_v4, public_v6, static_pub, nat_type}` |
| `roster_get` | `{}` → `roster_get_ack {members}` |
| `member_kick` | `{member_id, reason}`（房主/管理员） |
| `member_ban` | `{member_id, permanent, reason}`（房主/管理员） |
| `member_unban` | `{member_id}` |
| `member_role` | `{member_id, role}`，`role` 取 `admin` / `member` |

服务端推送：`roster {members}`（全量替换）、`member_join` / `member_updated` / `member_leave`（单个成员）。

- `static_pub` 是 32 字节 X25519 公钥的标准 base64。客户端首次运行生成并存入 DPAPI 保护的
  vault，之后不变。服务端**原样转发、不做校验**，校验发生在数据面握手。
- `local_addrs` 是本机所有非回环 IPv4/IPv6 地址（带 UDP 端口，形如 `192.168.1.23:51820`）；
  `public_v4` / `public_v6` 是 STUN 反射地址。服务端还会记录这条 WebSocket 的**源地址**
  `observed_addr`，它是免费的第四个候选，对付对称 NAT 时有用。
- 收到任何成员变更，客户端都要用**全量名单**去替换数据面的 peer 表，而不是逐条增删。
  逐条处理会丢事件，全量替换则自愈。

成员对象：

```json
{"member_id": "M-1002", "nickname": "阿豪", "hostname": "hao-pc", "device_name": "HAO-PC",
 "role": "member", "static_pub": "base64…", "tun_ip": "10.20.30.2",
 "local_addrs": ["192.168.31.88:51820"], "public_v4": "114.88.20.7:40121", "public_v6": "",
 "observed_addr": "114.88.20.7:63211", "nat_type": "port_restricted",
 "online": true, "last_seen": 1730900000}
```

## 6. 中继

| 帧 | data |
| --- | --- |
| `relay_send` | `{to, frame}`，`frame` 是**完整 UDP 帧**的标准 base64 |
| `relay_recv` | `{from, frame}` |

- 服务端只做一件事：按 `to` 找到连接，把 `frame` 原样交给 `relay_recv`，并回填自己记录的
  `from`。它不解密、不改写、也**不再中转第二次**——中继固定一跳，否则房间里的带宽会被
  一条绕圈的帧吃掉。
- 解码后 `frame` 超过 4096 字节 → `error code=frame_too_large`（数据面的分片保证正常帧远小于此）。
- 每连接限速：超过 2 MiB/s 或 2000 帧/s → `error code=relay_rate_limited`，并丢弃该帧。
- 房间 `allow_relay=false`、目标离线、目标就是自己 → 分别回 `relay_disabled` / `member_offline` /
  `invalid_argument`。
- 客户端把收到的 `relay_recv` 交给数据面时，必须同时带上服务端声称的 `from`；数据面会核对
  帧内的发送者 ID，两者不一致就丢弃——这样中继无法替成员说话。

## 7. `welcome` 与心跳

连接完成（带 token 或 `login` 成功后）服务端立刻下发：

```json
{"type": "welcome", "data": {
  "server_version": "0.1.0", "proto_version": 1,
  "member_id": "M-1001", "nickname": "tester",
  "room": {…当前所在房间，没有则为 null},
  "heartbeat_seconds": 20, "max_frame_bytes": 65536,
  "features": {"relay": true, "ipv6": true}}}
```

心跳：服务端每 `heartbeat_seconds`（默认 20）发一帧 `ping {ts}`，客户端必须在 60 秒内回
`pong {ts}`，否则服务端用关闭码 4408 断开。客户端反向也计时：**收到任何帧**都刷新最后活跃时间，
60 秒没有任何帧就判定链路已死，主动断开并重连。

`ping` 是对称的：客户端同样按心跳间隔主动发 `ping {ts}`，服务端照例回 `pong {ts}`，不区分发起方。
客户端要这个往返是为了采样信令 RTT——打洞阶段的候选地址排序、以及诊断页里
「信令服务器响应」那一行的 RTT 数字都来自它。一条只收不发的连接无法证明自己还活着。

重连退避：`1s → 2s → 4s → 8s → 16s → 30s`（封顶 30 秒），最多 10 次，之后停在 30 秒间隔并
把状态置为 `error` 交给界面显示。要求里数据面的重连参数与这里保持一致。

## 8. 错误码

| code | 中文提示 | HTTP 映射 |
| --- | --- | --- |
| `bad_frame` | 信令帧格式不正确 | 400 |
| `unknown_type` | 不支持的信令指令 | 400 |
| `invalid_argument` | 参数不合法 | 400 |
| `auth_required` | 请先登录 | 401 |
| `auth_failed` | 用户名或密码不正确 | 401 |
| `auth_expired` | 登录状态已过期，请重新登录 | 401 |
| `permission_denied` | 没有权限执行该操作 | 403 |
| `psk_mismatch` | PSK 校验失败 | 403 |
| `banned` | 你已被房主移出房间 | 403 |
| `room_not_found` | 房间不存在或邀请码错误 | 404 |
| `not_in_room` | 当前不在任何房间 | 409 |
| `already_in_room` | 已经在一个房间里，请先离开 | 409 |
| `room_full` | 房间人数已满 | 409 |
| `member_offline` | 对方当前不在线 | 409 |
| `relay_disabled` | 该房间未开启中继 | 409 |
| `relay_rate_limited` | 中继流量超限 | 429 |
| `frame_too_large` | 中继帧过大 | 413 |
| `internal` | 信令服务异常 | 500 |

客户端把 `code` 原样保留在错误里，由本地 HTTP 层决定状态码，`message` 直接用服务端给的中文短语。

## 9. 参考服务端

```
tunp2p-signal -listen 127.0.0.1:8443 -data <dir> [-insecure] [-cert x.pem -key x.key]
```

- `-insecure` 必须显式给出才允许明文 `ws://`；带 `-cert/-key` 时走 `wss://`。
  目的是防止有人误把明文中继开到公网。
- `-data` 目录保存 `signal.json`（账号、口令散列、签名密钥）；房间状态不落盘。
- 附带 `GET /healthz` 与 `GET /stats`（连接数、房间数、中继帧计数），供自测时观察。
- 口令散列用 PBKDF2-SHA256（12 万轮，16 字节随机盐），不用明文也不用自己的静态密钥。

## 10. 自测顺序

1. 本机起 `tunp2p-signal -listen 127.0.0.1:8443 -data ./tmp -insecure`。
2. 起两个核心实例，`server=127.0.0.1:8443`、`signal_scheme=ws`，一个 `room_create`、一个 `room_join`。
3. 确认双方 roster 一致、虚拟 IP 不冲突、`/api/status` 里 `link` 从 `punching` 变成 `direct`。
4. 把两端的 UDP 出站都封掉（或改 `-allow-relay`）验证 `link=relay` 下聊天与 SMB 仍可用。
5. 拔掉服务端进程验证重连退避与 `room_closed` 事件。
