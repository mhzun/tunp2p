"""按 docs/openapi.json 逐字段核对真实核心：文档说谎就让回归失败。

存在的理由很简单——前端（以及替前端写代码的 AI）只看文档，而文档是人写的，一定会烂。
这里把两件事钉死：

1. handlers.go 里注册的每一条路由都必须在 openapi.json 里有对应条目（新增接口忘了写文档）；
2. 文档里承诺的每个字段名、类型、枚举、必填性都必须和真实响应一致（改了字段名忘了改文档，
   或者文档写了实现里根本没有的字段）。

运行：python tunp2p_api_contract.py
"""
from __future__ import annotations

import http.client
import json
import re
import socket
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import launcher as L  # noqa: E402

SPEC = json.loads((ROOT / "docs" / "openapi.json").read_text(encoding="utf-8"))
HANDLERS = ROOT / "tunp2p-core" / "internal" / "httpapi" / "handlers.go"

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, bool(ok), detail))
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f"  [{detail[:150]}]" if detail else ""))


def deref(schema: dict) -> dict:
    """只解一层 $ref：文档里的引用都指向 components，不存在环。"""
    seen = 0
    while "$ref" in schema and seen < 8:
        node = SPEC
        for part in schema["$ref"][2:].split("/"):
            node = node[part]
        schema = node
        seen += 1
    return schema


def type_ok(value, want: str) -> bool:
    if want == "object":
        return isinstance(value, dict)
    if want == "array":
        return isinstance(value, list)
    if want == "string":
        return isinstance(value, str)
    if want == "boolean":
        return isinstance(value, bool)
    if want == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if want == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    return True


def validate(value, schema, where: str, problems: list[str]) -> None:
    schema = deref(schema)
    types = schema.get("type")
    if isinstance(types, str):
        types = [types]
    if types and not any(type_ok(value, t) for t in types):
        problems.append(f"{where}: 类型应为 {types}，实际 {type(value).__name__}")
        return
    if "const" in schema and value != schema["const"]:
        problems.append(f"{where}: 值应为 {schema['const']!r}，实际 {value!r}")
    if "enum" in schema and types and "string" in types and value not in schema["enum"]:
        problems.append(f"{where}: {value!r} 不在枚举 {schema['enum']} 里")

    if isinstance(value, dict):
        props = schema.get("properties", {})
        for key in schema.get("required", []):
            if key not in value:
                problems.append(f"{where}.{key}: 文档说必有，响应里没有")
        if schema.get("additionalProperties") is False:
            for key in value:
                if key not in props:
                    problems.append(f"{where}.{key}: 响应里有但文档没写（字段改名或漏写）")
        for key, sub in value.items():
            if key in props:
                validate(sub, props[key], f"{where}.{key}", problems)

    if isinstance(value, list) and "items" in schema:
        for i, item in enumerate(value[:3]):  # 数组只看前几项，形状都一样
            validate(item, schema["items"], f"{where}[{i}]", problems)


def free_port() -> int:
    with socket.socket() as s:
        s.bind((L.CORE_HOST, 0))
        return s.getsockname()[1]


def raw_request(port: int, method: str, path: str, headers: dict, body=None):
    conn = http.client.HTTPConnection(L.CORE_HOST, port, timeout=10)
    try:
        # 想伪造 Host 测来源守卫，就得阻止 http.client 自动补一个真的 Host 头
        skip_host = "Host" in headers
        conn.putrequest(method, path, skip_host=skip_host, skip_accept_encoding=True)
        for key, value in headers.items():
            conn.putheader(key, value)
        conn.endheaders(body.encode("utf-8") if isinstance(body, str) else body)
        resp = conn.getresponse()
        return resp.status, dict(resp.getheaders()), resp.read().decode("utf-8", "replace")
    finally:
        conn.close()


def ws_client_frame(payload: bytes) -> bytes:
    """客户端→服务端的帧必须带掩码，否则 gorilla 直接断开连接。"""
    mask = b"\x00\x00\x00\x01"  # 掩码全零：异或后就是原文，便于核对
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    if len(payload) < 126:
        head = bytes([0x81, 0x80 | len(payload)])
    else:
        head = bytes([0x81, 0xFE]) + len(payload).to_bytes(2, "big")
    return head + mask + masked


def ws_first_frame(port: int, token: str) -> tuple[str, dict, dict]:
    """连上 /ws/events，返回第一帧和一个能继续发 ping 的 socket。"""
    s = socket.create_connection((L.CORE_HOST, port), timeout=5)
    s.sendall((
        f"GET /ws/events?token={token} HTTP/1.1\r\n"
        f"Host: {L.CORE_HOST}:{port}\r\n"
        "Upgrade: websocket\r\nConnection: Upgrade\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n"
    ).encode("ascii"))
    head = s.recv(4096)
    return head, s, {}


def ws_read_frame(sock: socket.socket) -> bytes:
    """读一个服务端文本帧。核心的负载都小于 126 字节或走 126 扩展长度，两种都支持。"""
    hdr = sock.recv(2)
    if len(hdr) < 2:
        raise OSError("帧头不完整")
    ln = hdr[1] & 0x7F
    if ln == 126:
        ext = sock.recv(2)
        ln = int.from_bytes(ext, "big")
    elif ln == 127:
        ln = int.from_bytes(sock.recv(8), "big")
    payload = b""
    while len(payload) < ln:
        chunk = sock.recv(ln - len(payload))
        if not chunk:
            break
        payload += chunk
    return payload


def main() -> int:
    exe = L.find_core_exe()
    check("找到 tunp2p-core.exe", exe is not None, str(exe))
    if exe is None:
        return 1

    port = free_port()
    token = __import__("secrets").token_urlsafe(32)
    core = L.CoreProcess(exe, port, token)
    core.start()
    if not core.wait_ready(20):
        check("核心就绪", False)
        return 1
    client = L.CoreClient(port, token)
    auth = {"X-Core-Token": token}

    # ---- 1. 路由覆盖：handlers.go 注册的每条路径都要在文档里 ----
    src = HANDLERS.read_text(encoding="utf-8")
    registered = set(re.findall(r'mux\.HandleFunc\("(/[^"]*)"', src))
    if "mux.HandleFunc(eventPath" in src:
        # /ws/events 是用常量注册的，正则抓不到，别把它当成文档里的凭空条目
        registered.add("/ws/events")
    spec_paths = set(SPEC["paths"])
    uncovered = []
    for pattern in sorted(registered):
        if pattern in ("/", "/healthz", "/ws/events"):
            continue
        prefix = pattern.rstrip("/") + "/"
        if pattern in spec_paths or any(p.startswith(prefix) for p in spec_paths):
            continue
        uncovered.append(pattern)
    check("handlers.go 的路由全部写进文档", not uncovered, "、".join(uncovered))
    ghost = [p for p in spec_paths if p not in registered
             and not any(p.startswith(r.rstrip("/") + "/") for r in registered)]
    check("文档里没有凭空多出的路由", not ghost, "、".join(ghost))

    # ---- 2. GET 接口的响应形状 ----
    get_shapes = {
        "/healthz": "#/components/schemas/Healthz",
        "/api/status": "#/components/schemas/StatusView",
        "/api/info": "#/components/schemas/InfoView",
        "/api/members": "#/components/schemas/Members",
        "/api/chat/history": "#/components/schemas/ChatHistory",
        "/api/shares": "#/components/schemas/Shares",
        "/api/mounts": "#/components/schemas/Mounts",
        "/api/games/custom": "#/components/schemas/Games",
        "/api/settings": "#/components/schemas/SettingsView",
        "/api/traffic": "#/components/schemas/TrafficView",
        "/api/logs": "#/components/schemas/Logs",
    }
    for path, ref in get_shapes.items():
        got = client.call("GET", path)
        if not got["ok"]:
            check(f"GET {path} 形状", False, str(got.get("error")))
            continue
        problems: list[str] = []
        validate(got["data"], {"$ref": ref}, path, problems)
        check(f"GET {path} 形状", not problems, "；".join(problems))

    # traffic 的两个采样数组是前端画图用的，长度和 null 都要钉住
    traffic = client.call("GET", "/api/traffic")["data"]
    check("traffic 采样数组长度=文档的 traffic_points",
          len(traffic["up"]) == SPEC["x-process-contract"]["limits"]["traffic_points"] == len(traffic["down"]),
          f"up={len(traffic['up'])} down={len(traffic['down'])}")

    status, headers, text = raw_request(port, "GET", "/api/logs/export", auth)
    check("logs/export 是 text/plain 且带 attachment",
          status == 200 and "text/plain" in headers.get("Content-Type", "")
          and "attachment;" in headers.get("Content-Disposition", ""),
          f"{status} {headers.get('Content-Type')} {headers.get('Content-Disposition', '')[:40]}")

    # ---- 3. POST 接口 ----
    diag = client.call("POST", "/api/diagnose", {}, timeout=90)
    problems = []
    if diag["ok"]:
        validate(diag["data"], {"$ref": "#/components/schemas/DiagnoseView"}, "diagnose", problems)
    check("POST /api/diagnose 形状", diag["ok"] and not problems,
          "；".join(problems) or str((diag.get("error") or {}).get("message") or ""))

    # fixable 是前端画「一键修复」按钮的依据：只允许出现在 hosts/firewall 两行，
    # 其余行必须没有这个键（omitempty），否则按钮会画到不该修的行上。
    # 契约测试不真的执行修复——那会改测试机的 hosts/防火墙，成功路径由 Go 单测覆盖。
    if diag["ok"]:
        bad_fix = []
        for row in diag["data"]["checks"]:
            if row["key"] in ("hosts", "firewall"):
                if row.get("fixable") is not True:
                    bad_fix.append(f"{row['key']} 缺 fixable:true")
            elif "fixable" in row:
                bad_fix.append(f"{row['key']} 不该有 fixable")
        check("diagnose 的 fixable 只标 hosts/firewall", not bad_fix, "；".join(bad_fix))

    settings = client.call("GET", "/api/settings")["data"]
    patched = client.call("PUT", "/api/settings", {"punch_timeout": 9})
    problems = []
    if patched["ok"]:
        validate(patched["data"], {"$ref": "#/components/schemas/SettingsView"}, "settings PUT", problems)
    check("PUT /api/settings 单键往返",
          patched["ok"] and not problems and patched["data"]["punch_timeout"] == 9,
          "；".join(problems) or str(patched["data"].get("punch_timeout")))
    client.call("PUT", "/api/settings", {"punch_timeout": settings["punch_timeout"]})

    created = client.call("POST", "/api/games/custom",
                          {"name": "契约探针", "process": "probe.exe", "proto": "UDP",
                           "ports": "6112,14404", "broadcast": False})
    problems = []
    if created["ok"]:
        validate(created["data"], {"$ref": "#/components/schemas/GameView"}, "game", problems)
        client.call("DELETE", f"/api/games/custom/{created['data']['id']}")
    check("POST /api/games/custom 形状", created["ok"] and not problems,
          "；".join(problems) or str((created.get("error") or {}).get("message") or ""))

    # ---- 4. 错误契约：状态码 + 中文短语，前端直接展示这些串 ----
    expect = [
        ("POST", "/api/status", {}, 405, "该接口只支持 GET 请求"),
        ("POST", "/api/chat", {"text": "   "}, 400, "消息不能为空"),
        ("POST", "/api/chat", {"text": "x" * 2001}, 400, "消息太长"),
        ("POST", "/api/room/create", {"name": "  "}, 400, "房间名不能为空"),
        ("POST", "/api/room/create", {"name": "n" * 49}, 400, "房间名太长"),
        ("POST", "/api/room/create", {"name": "ok", "subnet": "abc"}, 400, "网段格式不合法"),
        ("POST", "/api/room/join", {"code": " "}, 400, "邀请码不能为空"),
        ("POST", "/api/auth/login", {"username": "a", "password": ""}, 400, "用户名或密码不能为空"),
        ("POST", "/api/shares", {"path": "  "}, 400, "共享目录不能为空"),
        ("POST", "/api/mounts", {"share_id": ""}, 400, "缺少共享 ID"),
        ("POST", "/api/mounts", {"share_id": "S1", "drive": "C:"}, 400, "盘符格式不正确"),
        ("POST", "/api/games/custom", {"name": "", "process": "p"}, 400, "游戏名称和进程名不能为空"),
        ("POST", "/api/games/custom", {"name": "n", "process": "p", "ports": "0-1"}, 400, "端口格式不正确"),
        ("POST", "/api/games/custom", {"name": "n", "process": "p", "proto": "SCTP"}, 400, "协议只能是 TCP 或 UDP"),
        ("POST", "/api/members/M-1/role", {"role": "owner"}, 400, "角色只能是 admin 或 member"),
        ("POST", "/api/members/M-1/teleport", {}, 404, "接口不存在"),
        ("GET", "/api/nope", None, 404, "接口不存在"),
        ("GET", "/", None, 404, "接口不存在"),
        ("PUT", "/api/settings", {"mtu": 1, "psk": "x"}, 400, "每次只能修改一个设置项"),
        ("POST", "/api/diagnose/fix", {"key": "   "}, 400, "缺少要修复的检查项"),
        ("POST", "/api/diagnose/fix", {"key": "elevation"}, 400, "检查项 elevation 不支持一键修复"),
        ("GET", "/api/diagnose/fix", None, 405, "该接口只支持 POST 请求"),
    ]
    bad = []
    for method, path, body, want_status, want_msg in expect:
        got = client.call(method, path, body, timeout=15)
        if got["status"] != want_status or got.get("error", {}).get("message") != want_msg:
            bad.append(f"{method} {path} → {got['status']} {got.get('error', {}).get('message')}")
    check("校验类错误码与中文短语逐条一致", not bad, "；".join(bad))

    # 方法不对时正文要写明要哪个方法；/api/shutdown 只认 POST
    got = client.call("GET", "/api/shutdown")
    check("GET /api/shutdown → 405", got["status"] == 405 and "POST" in got["error"]["message"],
          str(got["error"]))

    # ---- 5. 鉴权与来源守卫 ----
    status, _, text = raw_request(port, "GET", "/api/status", {})
    body = json.loads(text) if text else {}
    check("缺令牌 → 401 + 固定短语",
          status == 401 and body.get("error") == "核心令牌校验失败，请重启客户端", text[:80])
    status, _, _ = raw_request(port, "GET", "/api/status", {**auth, "Host": "example.com"})
    check("非回环 Host → 400（DNS rebinding 守卫）", status == 400, f"status={status}")
    status, _, _ = raw_request(port, "GET", "/api/shutdown", {"X-Core-Token": "wrong"})
    check("错令牌连 /api/shutdown 也拦住", status == 401, f"status={status}")
    status, _, text = raw_request(port, "GET", "/healthz", {})
    check("/healthz 免鉴权", status == 200 and json.loads(text).get("status") == "ok", text[:60])

    # 令牌不得出现在任何响应体里（日志侧由冒烟脚本另行核对）
    leaked = [p for p in ("/api/status", "/api/info", "/api/logs?limit=5000")
              if token in str(client.call("GET", p))]
    check("响应里不含令牌", not leaked, "、".join(leaked))

    # ---- 6. WebSocket 契约 ----
    head, sock, _ = ws_first_frame(port, token)
    line = head.split(b"\r\n", 1)[0].decode("latin-1")
    check("WS 握手 101", "101" in line, line)
    frame = ws_read_frame(sock)
    first = json.loads(frame.decode("utf-8"))
    check("WS 第一帧必定是 status", first.get("type") == "status", str(first.get("type")))
    problems = []
    validate(first.get("data"), {"$ref": "#/components/schemas/StatusView"}, "ws.status", problems)
    check("WS status 帧形状", not problems, "；".join(problems))
    sock.sendall(ws_client_frame(json.dumps({"type": "ping"}).encode("utf-8")))
    sock.settimeout(3)
    try:
        pong = json.loads(ws_read_frame(sock).decode("utf-8"))
        ok_pong = pong.get("type") == "pong" and isinstance(pong.get("data", {}).get("ts"), int)
    except (OSError, ValueError) as exc:
        ok_pong, pong = False, str(exc)
    check("客户端 ping → 服务端 pong", ok_pong, str(pong)[:80])
    sock.close()

    status, _, _ = raw_request(port, "GET", "/ws/events?token=bad", {})
    check("WS 令牌错误也拦", status == 401, f"status={status}")

    # ---- 7. 前端实际发出的 body 也得对着请求 schema 过 ----
    # 上面那些只证明“核心 ↔ 文档”一致。字段名写错（protocol/proto）、类型写错（ports 发成数组）、
    # 弹窗里的开关根本没进 payload——这三类都不会让界面当场报错，只会静默失灵，
    # 所以这里把 views/*.js 发出的那份 body 原样抄下来对 schema。改了前端请同步这里。
    frontend_bodies = [
        ("views/login.js 的登录", "/api/auth/login",
         {"server": "p2p.mhzun.top", "username": "契约探针", "password": "Probe#2026"}),
        ("views/connect.js 的建房", "/api/room/create",
         {"name": "契约房", "subnet": "10.77.77.0/24", "psk": "0" * 64, "max_members": 8,
          "allow_relay": True, "transport": "udp", "readonly_share": True}),
        ("views/connect.js 的加入", "/api/room/join",
         {"code": "7K42-QT9M", "psk": "0" * 64, "nickname": "契约", "endpoint": "p2p.mhzun.top"}),
        ("views/files.js 的发布", "/api/shares",
         {"path": "D:\\Games\\MAPS", "alias": "地图", "readonly": True}),
        ("views/files.js 的挂载", "/api/mounts", {"share_id": "S1", "drive": "E:"}),
        ("views/members.js 的发言", "/api/chat", {"text": "契约核对"}),
        ("views/games.js 的预设", "/api/games/custom",
         {"name": "契约探针", "process": "probe.exe", "proto": "BOTH", "ports": "6112,14404", "broadcast": False}),
    ]
    bad = []
    for label, path, body in frontend_bodies:
        schema = deref(SPEC["paths"][path]["post"].get("requestBody", {})
                       .get("content", {}).get("application/json", {}).get("schema", {}))
        validate(body, schema, label, bad)
        # 请求体没声明 additionalProperties，这里自己钉：多余字段一律算错
        bad += [f"{label} 有 schema 之外的字段 {k}" for k in body
                if k not in (schema.get("properties") or {})]
    check("前端发出的每个 body 都符合请求 schema", not bad, "；".join(bad)[:300] or f"{len(frontend_bodies)} 个 body 全部命中")

    # 弹窗里的每个控件都必须出现在发出去的 body 里：以前“默认只接受只读文件共享”就是这个开关
    # 画了出来、payload 里却没这个键，用户按了等于没按。
    connect_js = (ROOT / "frontend" / "dist" / "assets" / "views" / "connect.js").read_text("utf-8", errors="replace")
    unwired = []
    for title, path, tail in (("创建房间", "/api/room/create", "}, 25)"), ("加入房间", "/api/room/join", "}, 30)")):
        at = connect_js.find(f'api.post("{path}"')
        if at < 0:
            unwired.append(f"{title}：找不到 {path} 的调用，检查前端是否改了写法")
            continue
        body_src = connect_js[at:connect_js.find(tail, at)]
        sent_keys = set(re.findall(r"(\w+)\s*:", body_src))
        # 只看这一个弹窗自己的控件：往前找到最近的 title: 才是这个 modal 的起点，
        # 否则会把上一个弹窗（建房）的开关算进来，报一堆假失败。
        start = max(connect_js.rfind("title:", 0, at), connect_js.rfind("modal({", 0, at), 0)
        modal = connect_js[start:at]
        for key in set(re.findall(r'data-k="([a-z_]+)"', modal)):
            if f'"{key}"' not in body_src and key not in sent_keys:
                unwired.append(f"{title} 弹窗的 {key} 没进 body")
    check("弹窗里的每个可配置项都真的发给了核心", not unwired, "；".join(unwired) or "建房/加入的开关全部落进 payload")

    # 外壳给的候选盘符必须落在核心接受的正则里：C 是核心明确拒绝的（把系统盘映射到网络共享，
    # 会连带把问这件事的外壳一起弄坏），列出来只会让用户挑到一个必然报错的选项。
    drives = L.JsBridge.free_drives(None)      # 这个方法不碰 self，直接调真实现
    offered = (drives.get("data") or {}).get("free") or []
    bad_drives = [d for d in offered if not re.fullmatch(r"[ABD-Z]:?", d)]
    check("外壳 free_drives 只给核心认的盘符", not bad_drives and offered,
          "越界候选：" + ",".join(bad_drives) if bad_drives else f"{len(offered)} 个候选，无 C")

    # ---- 8. 优雅退出仍然走文档承诺的路径 ----
    t0 = time.monotonic()
    core.stop()
    check("POST /api/shutdown 让核心自行退出",
          core.proc.returncode == 0 and time.monotonic() - t0 < L.CORE_SHUTDOWN_WAIT,
          f"{time.monotonic() - t0:.1f}s code={core.proc.returncode}")

    failed = [n for n, ok, _ in RESULTS if not ok]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} 通过")
    if failed:
        print("失败：" + "、".join(failed))
        print("\n文档与实现不一致时：改实现或改 docs/openapi.json，别只改文字说明。")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
