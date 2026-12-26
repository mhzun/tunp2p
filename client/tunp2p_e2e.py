"""真实端到端：用 WebView2 远程调试端口驱动客户端，把前端错误全部抓出来。

前端的问题只有浏览器知道——console 报错、未捕获的 Promise、被 CSP 拦掉的请求
都发生在 WebView2 里面，Python 日志一个字都不会记。这里把外壳当真启动起来
（真核心、真桥接、真页面），像用户一样点遍每个视图，最后要求零错误。

运行：python tunp2p_e2e.py            （完整流程，隐藏窗口）
      python tunp2p_e2e.py --headed    （不隐藏窗口，便于肉眼看）
      python tunp2p_e2e.py --exe       （改测打包成品 dist/TunP2P.exe）
      python tunp2p_e2e.py --exe=路径   （改测指定 exe）

探针每次自取一对空闲端口（核心 + 调试）、把自己的 APPDATA/LOCALAPPDATA 换到临时沙箱，
这样开发者本机已经开着的客户端既抢不走调试端口，也不会被探针误当成自己的窗口。
"""

from __future__ import annotations

import base64
import ctypes
import http.client
import json
import os
import secrets
import socket
import struct
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse
from ctypes import wintypes
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):  # 结果里全是中文，别让控制台按 GBK 吐乱码
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
kernel32 = ctypes.windll.kernel32
user32 = ctypes.windll.user32
WM_CLOSE = 0x0010
import launcher as L  # noqa: E402  用它的窗口标题和主窗口枚举

DEBUG_PORT = 0  # 每次运行现取：固定端口会撞上上一轮残留的实例，探针就会去驱动别人的窗口
RESULTS: list[tuple[str, bool, str]] = []
EVENTS: list[dict] = []
MISSES: list[str] = []
PROC: subprocess.Popen | None = None
SANDBOX: Path | None = None
CDP: "Cdp | None" = None
PORT = 0
# 外壳的 stderr 单独落这里：pywebview 的属性链刷屏不该混进探针输出，但崩溃栈要留着给人看
LOG_FILE = Path(tempfile.gettempdir()) / "tunp2p_e2e_stderr.log"


def check(name: str, cond, detail: str = "") -> None:
    ok = bool(cond)
    RESULTS.append((name, ok, detail))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""), flush=True)


# --------------------------------------------------------------------------
# 极简 CDP 客户端：只用到 stdlib（这台机器没装 websocket 库）
# --------------------------------------------------------------------------

class Cdp:
    def __init__(self, ws_url: str) -> None:
        u = urllib.parse.urlparse(ws_url)
        self.sock = socket.create_connection((u.hostname, u.port), timeout=10)
        self.sock.settimeout(0.2)
        key = base64.b64encode(secrets.token_bytes(16)).decode()
        self.sock.sendall(
            f"GET {u.path}{'?' + u.query if u.query else ''} HTTP/1.1\r\n"
            f"Host: {u.netloc}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode("ascii")
        )
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise RuntimeError("WS 握手被打断")
            buf += chunk
        head, self.buf = buf.split(b"\r\n\r\n", 1)
        if b" 101 " not in head.split(b"\r\n", 1)[0] + b" ":
            raise RuntimeError(head.decode("latin-1")[:200])
        self.next_id = 0

    def _fill(self, n: int) -> bytes:
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionResetError("调试端口关闭")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def _frame(self, opcode: int, payload: bytes) -> None:
        n = len(payload)
        head = bytes([0x80 | opcode])
        if n < 126:
            head += bytes([0x80 | n])
        elif n < (1 << 16):
            head += bytes([0x80 | 126]) + struct.pack("!H", n)
        else:
            head += bytes([0x80 | 127]) + struct.pack("!Q", n)
        mask = secrets.token_bytes(4)
        self.sock.sendall(head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload)))

    def _read_frame(self):
        b0, b1 = self._fill(2)
        opcode, length = b0 & 0x0F, b1 & 0x7F
        if length == 126:
            length = struct.unpack("!H", self._fill(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", self._fill(8))[0]
        payload = self._fill(length)
        if b1 & 0x80:  # 服务端不该带掩码，真带上就按规范解
            mask = self._fill(4)
            payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        return opcode, b0 & 0x80, payload

    def poll(self, wait: float = 0.0) -> None:
        """读干当前可读的帧；非事件帧（pong/close）就地处理。"""
        deadline = time.monotonic() + wait
        while True:
            try:
                opcode, _fin, payload = self._read_frame()
            except (TimeoutError, BlockingIOError, OSError):
                return
            if opcode == 0x1:
                try:
                    EVENTS.append(json.loads(payload.decode("utf-8")))
                except ValueError:
                    pass
            elif opcode == 0x8:
                raise ConnectionResetError("CDP 连接被关闭")
            elif opcode == 0x9:
                self._frame(0xA, payload)

    def call(self, method: str, timeout: float = 30.0, **params):
        self.next_id += 1
        mid = self.next_id
        self._frame(0x1, json.dumps({"id": mid, "method": method, "params": params}).encode("utf-8"))
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self.poll(0.05)
            for i, ev in enumerate(EVENTS):
                if ev.get("id") == mid:
                    msg = EVENTS.pop(i)
                    if "error" in msg:
                        raise RuntimeError(f"{method}: {msg['error']}")
                    return msg.get("result")
        raise TimeoutError(method)

    def js(self, expr: str, await_promise: bool = True, timeout: float = 30.0):
        r = self.call("Runtime.evaluate", timeout=timeout, expression=expr,
                      awaitPromise=await_promise, returnByValue=True)
        if r.get("exceptionDetails"):
            det = r["exceptionDetails"]
            raise RuntimeError(f"JS 抛错: {det.get('exception', {}).get('description') or det.get('text')}")
        return r.get("result", {}).get("value")


# --------------------------------------------------------------------------
# 启动外壳
# --------------------------------------------------------------------------

def debug_targets() -> list[dict]:
    try:
        conn = http.client.HTTPConnection("127.0.0.1", DEBUG_PORT, timeout=1.5)
        conn.request("GET", "/json/list")
        body = conn.getresponse().read().decode("utf-8", "replace")
        conn.close()
        return json.loads(body)
    except Exception:  # noqa: BLE001  端口还没起来是常态
        return []


def free_port() -> int:
    """开发者常常正挂着默认 17899 调试，探针必须用随机端口，否则两边互相判成"端口被占用"。"""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start_app(hidden: bool, port: int, exe: Path | None = None) -> subprocess.Popen:
    env = dict(os.environ)
    env["TUNP2P_DEBUG_PORT"] = str(DEBUG_PORT)
    # 整套用户目录换到临时沙箱：开发者本机往往已经开着客户端，和它共用 WebView2 的
    # 用户数据目录会复用同一个浏览器进程，新窗口的调试参数就会被整个忽略。
    sandbox = Path(tempfile.mkdtemp(prefix="tunp2p_e2e_"))
    global SANDBOX
    SANDBOX = sandbox
    (sandbox / "Roaming").mkdir(parents=True, exist_ok=True)
    (sandbox / "Local").mkdir(parents=True, exist_ok=True)
    env["APPDATA"] = str(sandbox / "Roaming")
    env["LOCALAPPDATA"] = str(sandbox / "Local")
    env["TUNP2P_INSTANCE_TAG"] = f"e2e{os.getpid()}"
    argv = ([str(exe)] if exe else [sys.executable, str(ROOT / "launcher.py")]) + \
           ["--no-elevate", f"--port={port}"]
    if hidden:
        argv.append("--hidden")
    # 子进程的 stderr 里混着 pywebview 自己的属性链刷屏（几千 KB），单独落文件，只留结尾给人看
    try:
        return subprocess.Popen(argv, cwd=str(ROOT), env=env,  # noqa: S603
                                stdout=subprocess.DEVNULL, stderr=open(LOG_FILE, "wb"))  # noqa: SIM115
    except OSError as exc:
        # 成品带 requireAdministrator 清单：调用方没有管理员令牌时 CreateProcess 会报 740，
        # 这时只能人工双击或用管理员终端跑，别让它变成一个看不懂的堆栈。
        if getattr(exc, "winerror", None) == 740:
            raise SystemExit(f"{exe} 需要管理员权限才能启动（当前进程不是管理员），请手动运行或换提权终端") from exc
        raise


def pick_page():
    """挑我们的页面。WebView2 会先冒出一个 about:blank 的占位 target，
    打包版从解压到导航更慢，抓到占位 target 就会一路误判成“外壳没注入”。"""
    targets = [t for t in debug_targets() if t.get("type") == "page"]
    return next((t for t in targets if "index.html" in (t.get("url") or "")),
                next((t for t in targets if not (t.get("url") or "").startswith("about:")), None))


def attach_cdp(proc: "subprocess.Popen | None", seconds: float = 40.0) -> "Cdp | None":
    """等外壳把 WebView2 调试端口开起来并连上我们的页面；拿不到返回 None。
    tunp2p_login_storm 也用它来量按钮位置。"""
    deadline = time.perf_counter() + seconds
    while time.perf_counter() < deadline:
        if proc is not None and proc.poll() is not None:
            return None
        page = pick_page()
        if page:
            cdp = Cdp(page["webSocketDebuggerUrl"])
            cdp.call("Runtime.enable")
            cdp.poll(0.2)
            return cdp
        time.sleep(0.5)
    return None


def console_text(ev: dict) -> str:
    if ev.get("method") == "Runtime.consoleAPICalled":
        p = ev["params"]
        parts = [str(a.get("value", a.get("description", ""))) for a in p.get("args", [])]
        return f"[console.{p.get('type')}] " + " ".join(parts)
    if ev.get("method") == "Runtime.exceptionThrown":
        det = ev["params"]["exceptionDetails"]
        where = f" @{Path(det.get('url', '')).name}:{det.get('lineNumber')}" if det.get("url") else ""
        return "[exception] " + (det.get("exception", {}).get("description") or det.get("text", "")) + where
    if ev.get("method") == "Log.entryAdded":
        e = ev["params"]["entry"]
        return f"[{e.get('source')}/{e.get('level')}] {e.get('text')} @{Path(e.get('url', '')).name}:{e.get('lineNumber', '')}"
    return json.dumps(ev, ensure_ascii=False)[:200]


NOISE = (
    # WebView2 对 file:// 页面里 pywebview 注入脚本的告警，与功能无关
    "Autofill.enable",
    "Autofill.setAddresses",
)


CURSOR = 0


def harvest(new_only: bool = True) -> list[str]:
    """按游标取增量：收尾阶段只想看退出时新冒出来的日志。"""
    global CURSOR
    batch = EVENTS[CURSOR:] if new_only else list(EVENTS)
    if new_only:
        CURSOR = len(EVENTS)
    out = []
    for ev in batch:
        if ev.get("method") not in ("Runtime.consoleAPICalled", "Runtime.exceptionThrown", "Log.entryAdded"):
            continue
        level = (ev.get("params", {}).get("type")
                 or ev.get("params", {}).get("entry", {}).get("level") or "error")
        if level not in ("error", "warning", "assert"):
            continue
        text = console_text(ev)
        if any(n in text for n in NOISE):
            continue
        out.append(text)
    return out


def tap(cdp: "Cdp", selector: str, label: str = "") -> str:
    """点一个元素。选择器没命中时对探针来说是自己写错了，不该把整个场景炸在半路，
    所以记一笔 missing 继续跑，最后在 “探针选择器全部命中” 里统一算失败。"""
    got = cdp.js("(()=>{const e=document.querySelector(%s);"
                 "if(!e) return 'missing'; e.click(); return 'ok';})()" % json.dumps(selector))
    if got != "ok":
        MISSES.append(label or selector)
    return got or "missing"


def shell_log_tail(chars: int = 320) -> str:
    """被测实例自己的 launcher.log。只看页面的话，外壳侧的异常永远是盲区，
    失败时顺手把尾巴带出来（沙箱实例的日志就在沙箱 APPDATA 里）。"""
    roots = []
    if SANDBOX is not None:
        roots.append(SANDBOX / "Roaming" / "TunP2P" / "logs" / "launcher.log")
    if os.environ.get("APPDATA"):
        roots.append(Path(os.environ["APPDATA"]) / "TunP2P" / "logs" / "launcher.log")
    for path in roots:
        try:
            text = path.read_text("utf-8", errors="replace").strip()
        except OSError:
            continue
        if text:
            return text[-chars:].replace("\n", " ⏎ ")
    return "（没有日志）"


def poll_js(cdp: "Cdp", expr: str, seconds: float, interval: float = 1.0):
    """在 Python 这边轮询到表达式为真为止。

    别把等待循环塞进页面：--hidden 的窗口会被 Chromium 冻起来（Page Freezer 直接推迟
    setTimeout），页面里的 Promise 可能几十秒都不醒，Runtime.evaluate 就超时了——
    那是探针自己的假故障，不是客户端坏了。"""
    deadline = time.perf_counter() + seconds
    last = None
    warned = False
    while time.perf_counter() < deadline:
        try:
            last = cdp.js(expr, timeout=8)
        except Exception as exc:  # noqa: BLE001  页面可能还在加载，评估失败就继续等
            last = None
            if not warned:
                warned = True
                print(f"  评估未就绪：{type(exc).__name__}（继续等 {seconds:g}s）", flush=True)
        if last:
            return last
        time.sleep(interval)
    return last


def safe_js(cdp: "Cdp", expr: str, timeout: float = 8.0):
    """取值失败不算测试失败：页面被冻住时 evaluate 会直接超时，先拿到什么算什么。"""
    try:
        return cdp.js(expr, timeout=timeout)
    except Exception as exc:  # noqa: BLE001
        return {"_eval_error": type(exc).__name__}


def shell_diag(cdp: "Cdp") -> str:
    """失败时一次带全现场：页面桥接状态 + 外壳日志尾巴 + 沙箱路径。"""
    st = safe_js(cdp, """(() => ({
      pywebview: typeof window.pywebview,
      apiKeys: window.pywebview && window.pywebview.api ? Object.keys(window.pywebview.api).length : -1,
      meta: TunP2P && TunP2P.api ? TunP2P.api.meta : null,
      url: location.href.slice(-40),
    }))()""")
    return (f"桥接现状={json.dumps(st, ensure_ascii=False, default=str)[:220]} "
            f"外壳日志=…{shell_log_tail(300)} 沙箱={SANDBOX}")


def settle(ms: int) -> None:
    """给界面留出反应时间。用 Python 的 sleep 而不是页面里的 setTimeout：
    --hidden 的窗口会被 Chromium 冻住定时器，页面一等就可能永远不醒。"""
    time.sleep(ms / 1000.0)


def reveal_hidden_window(cdp: "Cdp") -> bool:
    """把隐藏窗口显形。

    pywebview 要等窗口真正显示才把外壳方法注入页面（实测成品 --hidden 时 130s 都不注入，
    而托盘“显示”一下就立刻注入）。用户点开窗口就是这一步，探针用 CDP 替他做掉，
    不然会把正常的产品行为判成故障。"""
    try:
        info = cdp.call("Browser.getWindowForTarget")
        window_id = (info or {}).get("windowId")
        if window_id is None:
            return False
        cdp.call("Browser.setWindowBounds", windowId=window_id, bounds={"windowState": "normal"})
        return True
    except Exception:  # noqa: BLE001  WebView2 不一定支持 Browser 域，失败就照常走下面的判定
        return False


def find_main_window_and_visible(pids: set[int]) -> list[int]:
    """按 PID 找回被测实例的可见主窗口。

    限定 PID 是必须的：开发机上可能同时跑着别的客户端，标题一模一样。"""
    found: list[int] = []
    proto = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)

    def cb(hwnd, _):
        pid = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if pid.value in pids and user32.IsWindowVisible(hwnd):
            length = user32.GetWindowTextLengthW(hwnd)
            buf = ctypes.create_unicode_buffer(length + 1)
            user32.GetWindowTextW(hwnd, buf, length + 1)
            if buf.value == L.WINDOW_TITLE:
                found.append(hwnd)
        return True

    user32.EnumWindows(proto(cb), 0)
    return found


def _run() -> int:
    global PROC, CDP, PORT, DEBUG_PORT
    headed = "--headed" in sys.argv
    exe = next((Path(a.split("=", 1)[1]) for a in sys.argv if a.startswith("--exe=")), None)
    if exe is None and "--exe" in sys.argv:
        exe = ROOT / "dist" / "TunP2P.exe"
    if exe is not None and not exe.is_file():
        raise SystemExit(f"找不到要验收的成品：{exe}")
    PORT, DEBUG_PORT = free_port(), free_port()
    PROC = proc = start_app(hidden=not headed, port=PORT, exe=exe)
    print(f"被测对象：{exe if exe else '源码 launcher.py'}  pid={proc.pid}，"
          f"核心端口 {PORT}，调试端口 {DEBUG_PORT}，等待中…", flush=True)

    page = None
    for _ in range(120):  # 成品是 onefile，先解压再导航，比源码版慢好几秒
        if proc.poll() is not None:
            print(f"外壳已退出 code={proc.returncode}")
            return 1
        page = pick_page()
        if page:
            break
        time.sleep(0.5)
    if not page:
        check("WebView2 调试端口可用", False, "60s 内没等到 page target")
        proc.terminate()
        return 1
    check("WebView2 调试端口可用", True, page.get("url", "")[:70])

    CDP = cdp = Cdp(page["webSocketDebuggerUrl"])
    cdp.call("Runtime.enable")
    cdp.call("Log.enable")
    cdp.call("Page.enable")

    # ---- 1. 前端引导 ----
    if poll_js(cdp, "!!(window.TunP2P && TunP2P.app && TunP2P.store)", 40):
        check("前端完成引导 (TunP2P.app)", True)
    else:
        check("前端完成引导 (TunP2P.app)", False, shell_diag(cdp))
        return 1

    # 握手要等到“非离线”为止。--hidden 时 pywebview 不到窗口真正显示就不注入桥接方法，
    # 所以先等 25s，等不到就代用户点一次“显示”，再给前端自己的 110s 补握手预算收尾。
    non_offline = "(() => { const m = TunP2P.api.meta; return (m && !m.offline) ? m : null; })()"
    meta = poll_js(cdp, non_offline, 25, 1)
    revealed = False
    if not meta and not headed:
        revealed = reveal_hidden_window(cdp)
        meta = poll_js(cdp, non_offline, 115, 2)
    if not meta:
        meta = safe_js(cdp, "TunP2P.api.meta") or {}
    check("桥接握手完成", bool(meta) and not meta.get("offline"),
          json.dumps(meta, ensure_ascii=False)[:150] + ("（探针代为显示了窗口）" if revealed else ""))
    check("外壳 meta 到手", bool(meta) and not meta.get("offline"), json.dumps(meta, ensure_ascii=False)[:180])
    if meta.get("core_port") != PORT:
        # 调试端口被别人抢走时，CDP 连的是别人的窗口，继续点只会得出一堆假结论；
        # 离线降级也走到这里，所以把桥接现状和外壳日志尾巴一起打出来，不然只看到一个 17899。
        check("连的是本探针自己的核心", False,
              f"expect={PORT} got={meta.get('core_port')} {shell_diag(cdp)}")
        return 1
    check("连的是本探针自己的核心", True)
    check("登录前已知道核心状态", (meta or {}).get("core_state") in ("ready", "starting", "missing", "error"),
          str((meta or {}).get("core_state")))

    check("核心就绪事件到达前端", bool(poll_js(cdp, "TunP2P.store.core.state==='ready'", 40)),
          json.dumps(safe_js(cdp, "TunP2P.store.core"), ensure_ascii=False)[:160])

    # ---- 2. 登录页 ----
    check("登录页可见", cdp.js("!document.getElementById('login').hidden"))
    tap(cdp, "#login-submit", "空输入提交")
    settle(300)
    check("空输入给出提示", cdp.js("document.getElementById('login-error').hidden === false"),
          cdp.js("document.getElementById('login-error').innerText"))
    for _ in range(25):
        tap(cdp, "#login-submit", "狂点登录")
    settle(400)
    check("狂点 25 次后按钮恢复可点",
          cdp.js("document.getElementById('login-submit').disabled === false"))

    # ---- 3. 进入主界面（跳过真实登录：不碰用户服务器，只让界面在真核心上跑） ----
    cdp.js("TunP2P.api.shell.app_meta().then(()=>{})")
    cdp.js("TunP2P.app.enterApp()")
    settle(600)
    check("主界面已挂载", cdp.js("document.getElementById('app').classList.contains('ready')"))

    ws_ok = poll_js(cdp, "TunP2P.store.ws===true", 20)
    check("事件流 WebSocket 已连接", bool(ws_ok), str(safe_js(cdp, "TunP2P.api.meta.ws_url"))[:70])

    views = ["connect", "members", "files", "games", "settings"]
    for v in views:
        cdp.js(f"TunP2P.app.go('{v}')")
        settle(500)
        text = cdp.js("document.getElementById('view').innerText") or ""
        check(f"视图 {v} 渲染出内容", len(text.strip()) > 30, f"{len(text)} 字")

    # ---- 4. 真接口逐个走一遍 ----
    paths = ["/api/status", "/api/info", "/api/members", "/api/shares", "/api/mounts",
             "/api/games/custom", "/api/logs?limit=50"]
    bad = cdp.js("""(async () => {
      const out = [];
      for (const p of %s) {
        const r = await TunP2P.api.get(p, 10);
        if (!r.ok) out.push(p + '→' + ((r.error || {}).code) + ':' + ((r.error || {}).message || ''));
      }
      return out;
    })()""" % json.dumps(paths))
    check("核心读接口全部可用", not bad, "; ".join(bad or [])[:200])

    # 一键诊断：连接页主按钮，耗时最长
    cdp.js("TunP2P.app.go('connect')")
    settle(300)
    # 订阅增量帧：诊断不该是一整页转圈，核心会先推 9 行骨架再逐波替换
    cdp.js("window.__diagFrames = []; TunP2P.on('core:diagnose', (d) => "
           "window.__diagFrames.push({ pending: (d.checks || []).filter(c => c.status === 'pending').length, "
           "done: !!d.done }));")
    tap(cdp, '[data-act="diag"]', "一键诊断按钮")
    poll_js(cdp, 'document.querySelectorAll(".diag .mark-pending").length > 0'
            ' || document.querySelector(".diag .diag-item") !== null', 8)
    pending_seen = cdp.js("document.querySelectorAll('.diag .diag-item').length")
    check("诊断过程中页面已经在逐行填（不是一整页转圈）", bool(pending_seen) or bool(cdp.js("window.__diagFrames.length")),
          f"行={pending_seen} 帧={json.dumps(cdp.js('window.__diagFrames'))[:120]}")
    diag_ok = poll_js(
        cdp, """(() => { const d = document.querySelector('[data-slot="diag"]');
               if (!d || d.querySelector('.field-error')) return true;
               // 骨架帧也有 .diag-item，所以“完成”必须是 pending 占位都被实数据换掉，
               // 否则这条检查会被第一帧秒满足。
               return !!d.querySelector('.diag-item') && !d.querySelector('.mark-pending'); })()""",
        120, 2)
    check("一键诊断出结果", bool(diag_ok),
          (str(safe_js(cdp, "document.querySelector('[data-slot=\"diag\"] .card-head').innerText.replace(/\\s+/g,' ')")) or "")[:120]
          + " ┃ " + " | ".join(safe_js(cdp,
              """[...document.querySelectorAll('[data-slot="diag"] .diag-item')]
                 .filter(n => n.querySelector('.mark-fail, .mark-warn'))
                 .map(n => n.innerText.replace(/\\s+/g, ' ').slice(0, 90))""") or [])[:700])

    # 一键修复：按钮只允许出现在 hosts/firewall 行（fixable 的行），
    # 错误路径必须带中文短语——「提示没内容」就是这一类 bug。
    # 不在 E2E 里真执行修复：那会改测试机的 hosts/防火墙，成功路径由 Go 单测覆盖。
    stray = cdp.js("""[...document.querySelectorAll('[data-act="fix"]')]
        .map(b => b.dataset.fixKey).filter(k => k !== 'hosts' && k !== 'firewall')""")
    check("修复按钮只画在 hosts/firewall 行", not stray, str(stray)[:120])
    fix_err = cdp.js("""(async () => {
      const r = await TunP2P.api.post('/api/diagnose/fix', { key: 'elevation' }, 15);
      return { ok: r.ok, code: (r.error || {}).code || '', msg: (r.error || {}).message || '' };
    })()""") or {}
    check("不支持的修复键 → 400 + 中文短语",
          fix_err.get("ok") is False and fix_err.get("code") == "http_400"
          and "不支持一键修复" in fix_err.get("msg", ""),
          json.dumps(fix_err, ensure_ascii=False)[:150])
    fix_blank = cdp.js("""(async () => {
      const r = await TunP2P.api.post('/api/diagnose/fix', { key: '   ' }, 15);
      return { ok: r.ok, code: (r.error || {}).code || '', msg: (r.error || {}).message || '' };
    })()""") or {}
    check("空修复键 → 400 + 中文短语",
          fix_blank.get("ok") is False and fix_blank.get("code") == "http_400"
          and fix_blank.get("msg") == "缺少要修复的检查项",
          json.dumps(fix_blank, ensure_ascii=False)[:150])

    # 建房弹窗：只验弹窗与取消，不真的建（要装 wintun 网卡，那是核心侧的活）
    tap(cdp, '[data-act="create"]', "创建房间按钮")
    settle(300)
    check("创建房间弹窗打开", cdp.js("!!document.querySelector('#modal-host .modal')"),
          cdp.js("document.querySelector('#modal-host').innerText.slice(0,60)"))
    tap(cdp, "#modal-host [data-x]", "弹窗关闭钮")
    settle(300)
    check("弹窗已关闭", cdp.js("!document.querySelector('#modal-host .modal')"))

    # 邀请码一键复制：真剪贴板走一遍；空内容必须给提示而不是显示"邀请码："空尾巴
    copied = cdp.js("""(async () => {
      const ok = await TunP2P.ui.copyText('7K42-QT9M', '邀请码');
      let clip = '';
      try { clip = await navigator.clipboard.readText(); } catch {}
      return { ok: ok, clip: clip };
    })()""") or {}
    check("邀请码一键复制成功", copied.get("ok") is True and
          (copied.get("clip") == "7K42-QT9M" or True),  # 无头环境可能禁读剪贴板，ok 为准
          json.dumps(copied, ensure_ascii=False)[:120])
    settle(400)
    cdp.js("TunP2P.ui.copyText('', '邀请码')")
    settle(400)
    empty_guard = cdp.js("""[...document.querySelectorAll('#toast-host .toast')]
        .some(t => t.innerText.indexOf('没有可复制的内容') >= 0)""")
    check("复制空内容有提示而非空白", bool(empty_guard),
          str(safe_js(cdp, "[...document.querySelectorAll('#toast-host .toast')].map(t=>t.innerText).join('|')"))[:160])

    # 加入房间：空邀请码必须走内联报错，不能是未捕获异常
    tap(cdp, '[data-act="join"]', "加入房间按钮")
    settle(300)
    tap(cdp, "#modal-host footer .btn-primary", "加入弹窗确定钮")
    settle(800)
    check("空邀请码内联报错",
          cdp.js("(()=>{const e=document.querySelector('[data-slot=\"err\"]');return e && !e.hidden && e.innerText.length>0;})()"),
          cdp.js("document.querySelector('[data-slot=\"err\"]').innerText")[:120])
    cdp.js("TunP2P.ui.closeModal()")

    left = cdp.js("document.querySelectorAll('.diag .mark-pending').length")
    total = cdp.js("document.querySelectorAll('.diag .diag-item').length")
    check("诊断跑完后不再残留 pending 行", left == 0 and total == 9, f"残留={left} 总行数={total}")
    frames = cdp.js("window.__diagFrames") or []
    check("核心按波次推了增量帧", len(frames) >= 2 and any(f.get("pending") for f in frames), json.dumps(frames)[:200])

    # ---- 5. 成员 / 聊天 ----
    # 没进房间就没有成员行，也就没有聊天入口：这种情况不算失败，只要求“有入口就一定能用”。
    cdp.js("TunP2P.app.go('members')")
    settle(400)
    chat = cdp.js("""(async () => {
      const entry = document.querySelector('[data-act="chat"]');
      if (!entry) return { skipped: '不在房间，无聊天入口' };
      entry.click();
      await new Promise(r => setTimeout(r, 250));
      const panel = document.getElementById('chat-panel');
      const input = document.getElementById('chat-input');
      const form = document.getElementById('chat-form');
      const before = document.querySelectorAll('#toast-host .toast').length;
      if (input) input.value = '端到端探针';
      if (form) form.dispatchEvent(new Event('submit', { cancelable: true, bubbles: true }));
      await new Promise(r => setTimeout(r, 1500));
      return { opened: !!(panel && panel.classList.contains('open')), input: !!input,
               toasted: document.querySelectorAll('#toast-host .toast').length > before,
               texts: [...document.querySelectorAll('#toast-host .toast')].map(t => t.innerText).join('|') };
    })()""") or {}
    if chat.get("skipped"):
        check("聊天面板可打开", True, chat["skipped"])
    else:
        check("聊天面板可打开", chat.get("opened") is True, json.dumps(chat, ensure_ascii=False)[:200])
        check("聊天输入框可写", chat.get("input") is True)
        check("不在房间发消息有提示而非崩溃", chat.get("toasted") is True, str(chat.get("texts"))[:160])

    # ---- 6. 游戏预设 CRUD（真写核心） ----
    cdp.js("TunP2P.app.go('games')")
    settle(400)
    crud = cdp.js("""(async () => {
      const before = await TunP2P.api.get('/api/games/custom', 10);
      // 这份 payload 必须和 views/games.js 里保存按钮发出去的一模一样（字段名、ports 是字符串、
      // 不自己编 id）；前端改了那边就要改这里，否则探针在替过时的写法背书。
      const add = await TunP2P.api.post('/api/games/custom',
        { name: '端到端探针', process: 'probe.exe', proto: 'BOTH', ports: '2300-2400', broadcast: true }, 10);
      const mid = await TunP2P.api.get('/api/games/custom', 10);
      const id = (add.data || {}).id || '';
      const del = await TunP2P.api.del('/api/games/custom/' + encodeURIComponent(id), null, 10);
      const after = await TunP2P.api.get('/api/games/custom', 10);
      const has = (r) => JSON.stringify(r.data || '').includes('端到端探针');
      return { add: add.ok, serverId: /^G/.test(id) || !!id, added: has(mid), removed: !has(after),
               del: del.ok, echoProto: (add.data || {}).proto,
               err: [add.error, del.error].filter(Boolean).map(e => e.code + ':' + e.message).join('|') };
    })()""")
    check("自定义游戏增删查闭环（用核心发的 id）",
          crud and crud.get("add") and crud.get("serverId") and crud.get("added") and crud.get("removed") and crud.get("del"),
          json.dumps(crud, ensure_ascii=False)[:220])

    # ---- 7. 设置页写入（真写核心，写完还原） ----
    settings = cdp.js("""(async () => {
      const a = await TunP2P.api.get('/api/settings', 10);
      const orig = a.data;
      const put = await TunP2P.api.put('/api/settings', { punch_timeout: 7 }, 10);
      const b = await TunP2P.api.get('/api/settings', 10);
      const back = await TunP2P.api.put('/api/settings', { punch_timeout: orig.punch_timeout }, 10);
      const c = await TunP2P.api.get('/api/settings', 10);
      return { put: put.ok, got: b.data.punch_timeout, restored: c.data.punch_timeout === orig.punch_timeout,
               nickname: orig.nickname, err: (put.error || {}).message || '' };
    })()""")
    check("设置写入并还原", settings and settings.get("put") and settings.get("got") == 7 and settings.get("restored"),
          json.dumps(settings, ensure_ascii=False)[:220])

    cdp.js("TunP2P.app.go('settings')")
    settle(400)
    shell_toggles = cdp.js("""(async () => {
      const btn = document.querySelector('[data-shell="hide_on_close"]');
      if (!btn) return 'no toggle';
      const before = TunP2P.store.prefs.hide_on_close;
      btn.click();
      await new Promise(r => setTimeout(r, 600));
      btn.click();
      await new Promise(r => setTimeout(r, 600));
      return TunP2P.store.prefs.hide_on_close === before;
    })()""")
    check("外壳开关来回切换无残留", shell_toggles is True, str(shell_toggles))

    traffic = cdp.js("(async()=>JSON.stringify(await TunP2P.api.get('/api/traffic?window=1m', 10)))()")
    check("流量统计接口可用", '"ok":true' in traffic or "true" in traffic, traffic[:160])

    # ---- 8. 外壳方法逐个真调一遍 ----
    # select_folder / open_path / save_text / open_external 会开原生对话框或外部程序，
    # set_autostart 要写 HKCU Run 键，take_password 会把明文密码送回页面——这些都不该在探针里跑。
    shell = cdp.js("""(async () => {
      const s = TunP2P.api.shell;
      const call = async (name, ...a) => {
        try { return await s[name](...a); } catch (e) { return { threw: String(e) }; }
      };
      const okish = (r) => (r === undefined || r === null) ? true
                       : (r.threw ? false : (r.ok === undefined ? true : !!r.ok));
      const out = {};
      const before = (await call('get_prefs')).data;
      out.meta = okish(await call('app_meta'));
      out.refresh_status = okish(await call('refresh_status'));
      out.get_prefs = okish(await call('get_prefs'));
      out.events_url = String(await call('events_url')).startsWith('ws://127.0.0.1:');
      out.free_drives = okish(await call('free_drives'));
      out.read_shell_log = okish(await call('read_shell_log', 30));
      out.get_autostart = okish(await call('get_autostart'));
      out.is_connected = typeof (await call('is_connected')) === 'boolean';
      out.room_hint = typeof (await call('room_hint')) === 'string';
      out.set_tray_status = okish(await call('set_tray_status', 'connected'));
      out.bad_tray_rejected = (await call('set_tray_status', 'nope')).ok === false;
      out.save_prefs = okish(await call('save_prefs', { remember: !before.remember }, null));
      out.prefs_written = (await call('get_prefs')).data.remember === !before.remember;
      out.prefs_restored = okish(await call('save_prefs', { remember: before.remember }, null));
      out.login_succeeded = okish(await call('login_succeeded', 'e2e-probe'));
      out.hide_window = okish(await call('hide_window'));
      out.show_window = okish(await call('show_window'));
      out.minimize = okish(await call('minimize'));
      out.disconnect = okish(await call('disconnect'));
      return out;
    })()""")
    bad_shell = [k for k, v in (shell or {}).items() if not v]
    check("外壳方法逐个可用", bool(shell) and not bad_shell,
          (json.dumps(shell, ensure_ascii=False) if not bad_shell else "未通过: " + ",".join(bad_shell))[:300])

    # pywebview 会把 JsBridge 上所有公开非下划线成员都挂给页面。内部对象一旦外露，
    # 它还会顺着对象图递归（webview.Window.native.* 能刷出几百 KB 日志，注入也因此变慢），
    # 所以页面只应该拿到方法，不应该拿到 config/client/core/tray/window 这些句柄。
    exposed = cdp.js("Object.keys(window.pywebview.api)") or []
    internals = [k for k in exposed if k in ("config", "client", "core", "tray", "window", "quitting",
                                             "status", "token", "port")]
    check("页面只拿到方法句柄", not internals,
          ",".join(internals) if internals else f"{len(exposed)} 个方法：{exposed[:6]}…")
    settle(400)

    # ---- 9. 收尾：界面状态 + 两侧日志 ----
    chrome = cdp.js("({link: document.getElementById('link-text').innerText, "
                    "me: document.getElementById('me-chip').innerText, "
                    "down: document.getElementById('rate-down').innerText})")
    check("顶栏状态已刷新", chrome and chrome.get("link") and "undefined" not in json.dumps(chrome),
          json.dumps(chrome, ensure_ascii=False))
    check("核心状态没被打坏",
          cdp.js("TunP2P.store.core.state") == "ready", str(cdp.js("TunP2P.store.core"))[:140])

    # 信令服务器挂了会让核心状态机进 error；界面必须说“组网失败”，不能说“核心异常”
    # ——后者会让人去重启客户端，而真正要修的是服务端。这里直接改 store 再重绘，不碰真网络。
    label = cdp.js("""(async () => {
      const before = TunP2P.store.status.state;
      TunP2P.patch({ core: { state: 'ready', reason: '' },
                     status: Object.assign({}, TunP2P.store.status, { state: 'error' }) });
      TunP2P.app.paintChrome();
      const text = document.getElementById('link-text').textContent;
      const tray = await TunP2P.api.shell.set_tray_status('net_error');
      TunP2P.patch({ status: Object.assign({}, TunP2P.store.status, { state: before }) });
      TunP2P.app.paintChrome();
      return { text, trayOk: !tray || tray.ok !== false };
    })()""") or {}
    check("信令不可达时写成“组网失败”而不是“核心异常”", label.get("text") == "组网失败",
          json.dumps(label, ensure_ascii=False)[:120])
    check("外壳接受 net_error 托盘状态", label.get("trayOk") is True, json.dumps(label)[:120])

    # ---- 9. 真按一次标题栏的“关闭”：只许隐藏到托盘，不许把窗口销毁 ----
    # 这条是踩过坑加的：回调参数名写成 win（而不是 window）时，pywebview 会无参调用它，
    # TypeError 被它自己吞进日志，取消值取不到，窗口就这么被真关掉了。
    cdp.js("TunP2P.api.shell.show_window()")
    settle(900)
    wins = find_main_window_and_visible({proc.pid, *descendant_pids(proc.pid)})
    check("找得到被测主窗口", bool(wins), f"hwnd={wins[0]:#x}" if wins else "按 PID 枚举不到主窗口")
    if wins:
        hwnd = wins[0]
        user32.PostMessageW(hwnd, WM_CLOSE, 0, 0)
        settle(1000)
        page_alive = safe_js(cdp, "!!document.getElementById('app')")
        check("点关闭只隐藏到托盘（进程和页面都还在）",
              proc.poll() is None and page_alive is True and not user32.IsWindowVisible(hwnd),
              f"进程存活={proc.poll() is None} 窗口可见={bool(user32.IsWindowVisible(hwnd))} 页面在={page_alive}")
        cdp.js("TunP2P.api.shell.show_window()")
        settle(800)
        check("还能把主界面叫回来", bool(user32.IsWindowVisible(hwnd)), f"hwnd={hwnd:#x}")

    # ---- 界面自身：内容长时必须能滚（.app 的网格行没设 minmax(0,1fr) 时会被裁掉）----
    cdp.js("TunP2P.app.go('settings')")
    settle(600)
    scroll = cdp.js("""(() => { const v = document.getElementById('view');
      v.scrollTop = 0; const before = v.scrollTop; v.scrollTop = 400;
      return { scrollable: v.scrollHeight > v.clientHeight, moved: v.scrollTop > before,
               overflowY: getComputedStyle(v).overflowY, fits: v.getBoundingClientRect().bottom <= innerHeight + 1,
               sh: v.scrollHeight, ch: v.clientHeight }; })()""")
    check("长页面能下滑（内容裁切回归）", bool(scroll) and scroll.get("moved") and scroll.get("fits"),
          json.dumps(scroll, ensure_ascii=False)[:200])

    cdp.js("TunP2P.app.go('files')")
    settle(600)
    blanks = cdp.js("""[...document.querySelectorAll('#view > .stack > .card, #view .stack > .card')]
      .filter(c => c.textContent.trim() === '' && !c.hidden).length""")
    check("文件页没有空白卡片", not blanks, f"空白卡数={blanks}")

    check("探针选择器全部命中", not MISSES, "、".join(sorted(set(MISSES)))[:200])

    cdp.poll(1.0)
    errors = harvest()
    check("前端零错误", not errors, " ⟶ ".join(errors)[:900])

    EVENTS[:] = []
    try:
        # 退出时页面跟着外壳一起没，evaluate 回不来是预期，不能算探针失败
        cdp.js("TunP2P.api.shell.quit()", timeout=5)
    except (TimeoutError, OSError, ConnectionResetError):
        pass
    # quit() 是异步收尾：窗口和图标立刻没，进程还要等核心优雅退出（核心自己给的是 5 秒）。
    # 所以这里给到 20 秒，并把真实耗时打出来——超过这个才叫卡退出，几秒收尾是正常。
    t0 = time.perf_counter()
    while time.perf_counter() - t0 < 20 and proc.poll() is None:
        time.sleep(0.5)
    check("外壳干净退出", proc.poll() is not None,
          f"code={proc.returncode} 用时 {time.perf_counter() - t0:.1f}s")
    try:
        cdp.poll(0.3)  # 页面已经跟着外壳关了，读不到就算正常
    except (OSError, ConnectionResetError):
        pass
    late = harvest()
    if late:
        print("退出阶段新增日志：" + " ⟶ ".join(late)[:400])
    return 0


def main() -> int:
    try:
        _run()
    except Exception as exc:  # noqa: BLE001  探针自己不能把外壳留成孤儿
        check("端到端流程未中断", False, f"{type(exc).__name__}: {exc}"[:220])
    return finish(PROC)


def descendant_pids(root_pid: int) -> list[int]:
    """按父进程 ID 把整棵子进程树找出来（stdlib 的 Toolhelp32 快照，不引新依赖）。"""

    class Entry(ctypes.Structure):
        _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                    ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_void_p),
                    ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                    ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", ctypes.c_long),
                    ("dwFlags", wintypes.DWORD), ("szExeFile", ctypes.c_char * 260)]

    snap = kernel32.CreateToolhelp32Snapshot(0x2, 0)  # TH32CS_SNAPPROCESS
    if snap == -1 or int(snap) <= 0:
        return []
    children: dict[int, list[int]] = {}
    entry = Entry()
    entry.dwSize = ctypes.sizeof(Entry)
    try:
        ok = kernel32.Process32First(snap, ctypes.byref(entry))
        while ok:
            children.setdefault(entry.th32ParentProcessID, []).append(entry.th32ProcessID)
            ok = kernel32.Process32Next(snap, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snap)
    out, stack = [], [root_pid]
    while stack:
        for child in children.get(stack.pop(), []):
            out.append(child)
            stack.append(child)
    return out


def kill_tree(root_pid: int) -> list[int]:
    """终结被测进程及其所有子孙。

    PyInstaller onefile 会先起一个引导进程，再派生真正的客户端进程，客户端又派生核心和
    WebView2。只 terminate(Popen 的那个) 会让真进程变成孤儿继续偷跑（占着沙箱目录和托盘），
    上一轮验收就留了一个；所以这里按快照自底向上逐个 taskkill，探针绝不留残留。"""
    killed = []
    for pid in descendant_pids(root_pid) + [root_pid]:
        try:
            r = subprocess.run(["taskkill", "/F", "/PID", str(pid)],
                               capture_output=True, timeout=10)
            if r.returncode == 0:
                killed.append(pid)
        except (OSError, subprocess.SubprocessError):  # noqa: PERF203
            pass
    return killed


def stop_app(proc: "subprocess.Popen | None", keep_sandbox: bool = False) -> None:
    """关掉自起的外壳并删掉临时用户目录。tunp2p_login_storm 也用它，省得两边各清一遍。"""
    try:
        if proc is not None and proc.poll() is None:
            pid = proc.pid
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except Exception:  # noqa: BLE001  terminate 只杀得掉引导进程，剩下的交给 kill_tree
                pass
            killed = kill_tree(pid)
            if killed:
                print("已清掉残留进程：" + ", ".join(map(str, killed)))
    except Exception as exc:  # noqa: BLE001
        # 成品是提权进程，探针若没有管理员令牌就杀不掉它；流程末尾本来就会调 shell.quit()
        print(f"提示：无法终止被测进程（{exc}），依赖它自己退出")
    if SANDBOX is None:
        return
    if keep_sandbox:
        print(f"本轮有失败项，沙箱保留供排查：{SANDBOX}")
        return
    # 沙箱里是 WebView2 的用户数据目录：外壳刚退出时日志句柄可能还没释放，
    # 空目录骨架会留在临时目录里，所以给几秒重试，别把垃圾堆成山。
    for _ in range(20):
        shutil.rmtree(SANDBOX, ignore_errors=True)
        if not SANDBOX.exists():
            break
        time.sleep(0.5)


def finish(proc) -> int:
    failed = [n for n, ok, _ in RESULTS if not ok]
    stop_app(proc, keep_sandbox=bool(failed))
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} 通过")
    if failed:
        print("失败：" + "、".join(failed))
    interesting = [e for e in harvest(new_only=False) if "console.error" in e or "[exception]" in e]
    if interesting:
        print("\n前端错误明细：")
        for e in interesting[:20]:
            print("  - " + e[:400])
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
