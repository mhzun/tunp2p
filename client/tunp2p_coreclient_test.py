"""CoreClient 快速失败回归：核心缺失/未监听时不能让界面卡住。"""
import json
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, r"G:\File\Project\P2P Tools")
import launcher as L  # noqa: E402

def free_port() -> int:
    """别写死 17899：开发机上往往正跑着一个客户端，那份端口是它的。"""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


PORT = free_port()
results = []


def check(name, cond, detail=""):
    results.append((name, bool(cond), detail))
    print(("PASS " if cond else "FAIL ") + name + (f"  [{detail}]" if detail else ""))


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _run(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            self.rfile.read(n)
        body = json.dumps({"state": "connected", "token_ok": self.headers.get("X-Core-Token") == "tok"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = _run

    def log_message(self, *a):
        pass


def ms(fn):
    t0 = time.perf_counter()
    out = fn()
    return out, (time.perf_counter() - t0) * 1000


# ---- 1. 端口无人监听：立即失败，且结论被缓存 ----
assert not L.port_is_busy(PORT), f"测试前 {PORT} 必须空闲（请关闭客户端/核心）"
c = L.CoreClient(PORT, "tok", alive_check=lambda: False)
r, d1 = ms(lambda: c.call("POST", "/api/auth/login", {"u": 1}, 30))
check("死端口首次调用 < 1s", d1 < 1000, f"{d1:.0f} ms")
check("死端口返回 core_unreachable", r["ok"] is False and r["error"]["code"] == "core_unreachable")
r, d2 = ms(lambda: c.call("POST", "/api/auth/login", {"u": 1}, 30))
check("缓存后再次调用 < 20ms", d2 < 20, f"{d2:.0f} ms")

# ---- 2. 风暴：100 次并发调用总耗时可控 ----
t0 = time.perf_counter()
ts = [threading.Thread(target=lambda: c.call("GET", "/api/status", None, 30)) for _ in range(100)]
[t.start() for t in ts]
[t.join() for t in ts]
storm = (time.perf_counter() - t0) * 1000
check("100 并发调用总耗时 < 1s", storm < 1000, f"{storm:.0f} ms")

# ---- 3. 参数校验仍然优先于探测 ----
r, _ = ms(lambda: c.call("GET", "api/status"))
check("非法 path 直接被拒", r["error"]["code"] == "bad_path")
r, _ = ms(lambda: c.call("GET", "/../etc"))
check("穿越 path 直接被拒", r["error"]["code"] == "bad_path")

# ---- 4. 核心进程在跑：不发探测连接 ----
c2 = L.CoreClient(PORT, "tok", alive_check=lambda: True)
before = c2._open
c2.call("GET", "/api/status", None, 5)
check("进程存活时跳过端口探测", c2._open is before and before is None)

# ---- 5. 端口有人监听（手工启动的核心）：探测放行，请求正常 ----
srv = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
threading.Thread(target=srv.serve_forever, daemon=True).start()
time.sleep(0.2)
c3 = L.CoreClient(PORT, "tok", alive_check=lambda: False)
r, d3 = ms(lambda: c3.call("POST", "/api/auth/login", {"u": 1}, 10))
check("端口在监听则照常请求", r["ok"] and r["data"]["token_ok"], f"{d3:.0f} ms")
check("探测超时不超过 0.25s", c3.PROBE_TIMEOUT <= 0.25, f"{c3.PROBE_TIMEOUT}")

# ---- 6. reset_probe 立即丢弃缓存 ----
srv.shutdown()
srv.server_close()
try:
    srv.socket.close()
except OSError:
    pass
c3.reset_probe()
check("reset_probe 清空缓存", c3._open is None and c3._probed_at == 0.0)
r, d4 = ms(lambda: c3.call("GET", "/api/status", None, 10))
check("复位后重新判定为不可达", r["ok"] is False and r["error"]["code"] == "core_unreachable", f"{d4:.0f} ms")

# ---- 7. 核心文件缺失：外壳直接给 core_missing，不碰网络 ----
core = L.CoreProcess(None, PORT, "tok")
bridge = L.JsBridge(L.Config(), L.CoreClient(PORT, "tok"), core, PORT, "tok")
r, d5 = ms(lambda: bridge.call_core("POST", "/api/auth/login", {"u": 1}, 30))
check("核心 exe 缺失即时失败", r["error"]["code"] == "core_missing" and d5 < 50, f"{d5:.0f} ms {r['error']['code']}")

# ---- 8. 核心进程没在跑：wait_ready 不空转 20s ----
core2 = L.CoreProcess(None, PORT, "tok")
t0 = time.perf_counter()
ready = core2.wait_ready(2.0)  # 进程从未启动 -> alive() False -> 立刻返回
check("核心未运行时 wait_ready 不空转", ready is False and time.perf_counter() - t0 < 1.0,
      f"{(time.perf_counter() - t0) * 1000:.0f} ms")

# ---- 9. 托盘“退出”：不能钉死托盘线程，也不能把主界面闪出来 ----
seq = []  # 三个替身共用一张时间线，分表记录就看不出真实顺序了


class StubWindow:
    def hide(self): seq.append("window.hide")
    def destroy(self): seq.append("window.destroy")
    def restore(self): seq.append("window.show")
    def show(self): seq.append("window.show")
    def evaluate_js(self, script): seq.append("window.js")


class StubTray:
    def stop(self): seq.append("tray.stop")


class StubCore:
    def stop(self): seq.append("core.stop")


bridge2 = L.JsBridge(L.Config(), L.CoreClient(PORT, "tok"), StubCore(), PORT, "tok")
bridge2._window, bridge2._tray = StubWindow(), StubTray()
L.MAIN_EXITED.set()  # 收尾线程等这个标志才不强杀进程；测试里当作界面循环已经退出

t0 = time.perf_counter()
bridge2.quit()  # 模拟从托盘菜单回调里调用
quit_ms = (time.perf_counter() - t0) * 1000
check("quit() 不阻塞托盘回调线程", quit_ms < 200, f"{quit_ms:.0f} ms")
deadline = time.perf_counter() + 3
while time.perf_counter() < deadline and "core.stop" not in seq:
    time.sleep(0.05)
order = [c for c in seq if c != "window.js"]
check("退出收尾顺序：藏窗口→摘图标→销毁→停核心",
      order == ["window.hide", "tray.stop", "window.destroy", "core.stop"], str(order))
seq.clear()
bridge2.show_window()  # 退出过程中再收到“显示主界面”必须不做声
check("退出中不再把主界面弹出来", "window.show" not in seq, str(seq))

# ---- 10. 关闭按钮：必须被取消并隐藏到托盘 ----
# pywebview 的 Event.set() 按“签名里有没有名为 window 的参数”决定怎么调用回调，
# 名字写错就变成无参调用 -> TypeError 被它吞在自己的日志里 -> 取消值拿不到 -> 窗口真被销毁。
import logging  # noqa: E402
import tempfile  # noqa: E402
from pathlib import Path  # noqa: E402

from webview.event import Event  # noqa: E402


class CloseStub:
    def __init__(self): self.hidden = 0
    def hide(self): seq.append("window.hide")
    def evaluate_js(self, script): pass


logged = []


class Catch(logging.Handler):
    def emit(self, record):
        if record.levelno >= logging.ERROR:
            logged.append(record.getMessage())


for name in ("pywebview", "webview", "webview.event"):
    logging.getLogger(name).addHandler(Catch())

cfg = L.Config(Path(tempfile.mkdtemp(prefix="tunp2p_close_")) / "client.json")
cfg.update({"hide_on_close": True})
stub = CloseStub()
bridge3 = L.JsBridge(cfg, L.CoreClient(PORT, "tok"), StubCore(), PORT, "tok")
bridge3._window = stub
ev = Event(stub, True)
ev += L.make_closing_handler(bridge3, cfg)
seq.clear()
cancelled = ev.set()
check("点关闭被取消并隐藏到托盘", cancelled is True and "window.hide" in seq,
      f"cancelled={cancelled} seq={seq}")
check("关闭回调没有抛异常", not logged, str(logged[:1])[:180])

cfg.update({"hide_on_close": False})
seq.clear()
check("关掉“关闭时隐藏”后，关闭不再被取消", ev.set() is False)

# ---- 11. 托盘状态语义：组网失败 ≠ 核心异常 ----
check("核心在跑时 status=error 记为组网失败", L.tray_state_for({"state": "error"}, True) == "net_error",
      L.tray_state_for({"state": "error"}, True))
check("核心进程没了才报核心异常", L.tray_state_for({"state": "error"}, False) == "error")
check("状态字段不认识就兜底未连接", L.tray_state_for({"state": "wat"}, True) == "disconnected")
check("组网失败在托盘状态表里有文案", "net_error" in L.TRAY_STATES, str(L.TRAY_STATES.get("net_error")))

fails = [n for n, ok, _ in results if not ok]
print(f"\n{len(results) - len(fails)}/{len(results)} PASS" + (f"  失败: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
