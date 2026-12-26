"""端到端冒烟：用真实 tunp2p-core.exe 走一遍外壳的核心生命周期。

覆盖 docs/core-api.md §1 的进程契约（四个参数、/healthz 就绪探测、令牌校验、
退出）与前端最常用的读接口。不建房间、不动防火墙，所以不需要管理员权限。
运行：python tunp2p_core_smoke.py
"""

import http.client
import secrets
import socket
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import launcher as L  # noqa: E402

results = []


def check(name, cond, detail=""):
    results.append((name, bool(cond), detail))
    print(("PASS " if cond else "FAIL ") + name + (f"  [{detail}]" if detail else ""))


def free_port() -> int:
    with socket.socket() as s:
        s.bind((L.CORE_HOST, 0))
        return s.getsockname()[1]


def ws_request(token: str, port: int) -> bytes:
    return (
        f"GET /ws/events?token={token} HTTP/1.1\r\n"
        f"Host: {L.CORE_HOST}:{port}\r\n"
        "Upgrade: websocket\r\nConnection: Upgrade\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n"
    ).encode("ascii")


def ws_status_line(port: int, token: str) -> str:
    """返回 WS 升级请求的状态行，用来验证 /ws/events 也认令牌。"""
    with socket.create_connection((L.CORE_HOST, port), timeout=5) as s:
        s.sendall(ws_request(token, port))
        return s.recv(256).decode("latin-1").splitlines()[0]


def main() -> int:
    exe = L.find_core_exe()
    check("找到 tunp2p-core.exe", exe is not None, str(exe))
    if exe is None:
        return 1

    port = free_port()
    token = secrets.token_urlsafe(32)
    core = L.CoreProcess(exe, port, token)
    client = L.CoreClient(port, token)

    started = time.monotonic()
    # core.log 是所有实例共用的一个文件，先记下当前长度：只看本次跑追加的行，
    # 否则上一次运行（比如登录狂点）留下的错误会被算到这次头上。
    log_offset = core.log_path.stat().st_size if core.log_path.exists() else 0
    core.start()
    check("核心进程存活", core.alive(), f"pid={core.proc.pid}")
    check("/healthz 在 20s 内就绪", core.wait_ready(20), f"{time.monotonic() - started:.1f}s")

    resp = client.call("GET", "/healthz")
    check("healthz 免鉴权可用", resp["ok"] and resp["data"].get("status") == "ok", str(resp["data"]))

    status = client.call("GET", "/api/status")
    check("api/status 返回状态机",
          status["ok"] and status["data"].get("state") == "disconnected"
          and status["data"].get("core_version") == "0.1.0",
          str(status["data"])[:160])

    paths = ["/api/info", "/api/settings", "/api/members", "/api/shares",
             "/api/mounts", "/api/games/custom", "/api/traffic?window=1m", "/api/logs"]
    for path in paths:
        got = client.call("GET", path)
        check(f"GET {path}", got["ok"], str(got.get("error") or got["data"])[:120])

    # 诊断的耗时是分钟级的事，外壳与前端都按 90 秒给它的预算；
    # 用 CoreClient 默认的 15 秒会把它测成假失败。
    t0 = time.monotonic()
    diag = client.call("POST", "/api/diagnose", {}, timeout=90)
    detail = f"{time.monotonic() - t0:.0f}s "
    detail += str(diag["data"].get("summary")) if diag["ok"] else str(diag.get("error"))
    check("POST /api/diagnose", diag["ok"], detail)

    bad = L.CoreClient(port, "wrong-token")
    denied = bad.call("GET", "/api/status")
    check("错误令牌被拒", denied.get("status") == 401, str(denied.get("error")))
    check("WS 拒绝错误令牌", "401" in ws_status_line(port, "wrong-token"))
    check("WS 接受正确令牌", "101" in ws_status_line(port, token))

    # 前端保存设置时一次只提交一个键，这里验证读回并恢复原值。
    # PUT 是补丁通道；POST /api/settings 是游戏局域网预设，两者别混。
    before = client.call("GET", "/api/settings")["data"].get("nickname")
    saved = client.call("PUT", "/api/settings", {"nickname": "冒烟测试"})
    check("设置写入并读回",
          saved["ok"] and saved["data"].get("nickname") == "冒烟测试"
          and client.call("GET", "/api/settings")["data"].get("nickname") == "冒烟测试",
          str(saved.get("error") or saved.get("data"))[:160])
    restored = client.call("PUT", "/api/settings", {"nickname": before if before is not None else ""})
    check("原值已还原（不带额外引号）",
          restored["ok"] and client.call("GET", "/api/settings")["data"].get("nickname") == (before or ""),
          str(client.call("GET", "/api/settings")["data"].get("nickname"))[:60])

    proc = core.proc
    # 前端界面始终挂着一条 WS。HTTP 服务器关闭时如果等它结束，退出就会撞满外壳
    # 的等待上限，所以带着活连接也要在预算内走掉。
    held = socket.create_connection((L.CORE_HOST, port), timeout=5)
    held.sendall(ws_request(token, port))
    check("常驻 WS 已连接", "101" in held.recv(256).decode("latin-1").splitlines()[0])

    started = time.monotonic()
    core.stop()
    elapsed = time.monotonic() - started
    # 优雅退出必须由核心自己走完，返回值才是 0；被 TerminateProcess 杀掉会得到 1。
    check("stop() 让核心自行退出", proc.poll() is not None, f"{elapsed:.1f}s code={proc.returncode}")
    check("带着常驻 WS 也在预算内退出", elapsed < L.CORE_SHUTDOWN_WAIT, f"{elapsed:.1f}s")
    held.close()
    check("退出码 0（不是被强杀）", proc.returncode == 0, f"code={proc.returncode}")
    tail = []
    if core.log_path.exists():
        with core.log_path.open("rb") as f:
            f.seek(log_offset)
            tail = [line for line in f.read().decode("utf-8", "replace").splitlines() if line.strip()]
    stopped = [line for line in tail if "core stopped" in line]
    check("核心日志写明了收尾完成", bool(stopped),
          "" if stopped else ("日志尾部未见 core stopped" if tail else "日志为空"))
    errors = [line for line in tail if '"lvl":"error"' in line]
    check("收尾没有报错误", not errors, errors[0][:160] if errors else "")
    with socket.socket() as probe:
        probe.settimeout(3)
        try:
            probe.connect((L.CORE_HOST, port))
            released = False
        except OSError:
            released = True
    check("退出后端口已释放", released)

    failed = [name for name, ok, _ in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} 通过")
    if failed:
        print("失败：" + "、".join(failed))
    print(f"核心日志：{core.log_path}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
