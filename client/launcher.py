"""TunP2P 桌面客户端的 Python 外壳层。

职责：托管 Go 核心进程 tunp2p-core.exe、生成/携带 core token、单实例锁、
pywebview 窗口与 JS→核心的 HTTP 转发、pystray 托盘状态与菜单、UAC 提权。
核心对外接口契约见 docs/core-api.md。
"""

from __future__ import annotations

import base64
import csv
import ctypes
import http.client
import json
import logging
import logging.handlers
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
import webbrowser
import winreg
from ctypes import wintypes
from pathlib import Path

import pystray
import pywintypes
import webview
import win32api
import win32con
import win32event
import win32gui
from PIL import Image, ImageDraw

APP_NAME = "TunP2P"
APP_VERSION = "0.1.0"
CORE_EXE_NAME = "tunp2p-core.exe"
CORE_HOST = "127.0.0.1"
DEFAULT_CORE_PORT = 17899
DEFAULT_SERVER = "p2p.mhzun.top"
# 请求核心自行退出的等待上限。核心内部给引擎的收尾预算是 5s，这里多留 1s，
# 超时就退回 terminate()（Windows 上等同强杀），不能让退出按钮一直转圈。
CORE_SHUTDOWN_WAIT = 6
WINDOW_TITLE = f"{APP_NAME} - 虚拟局域网组网工具"
# Global 命名空间能覆盖跨会话（RDP/切换用户）的多开；标准用户无 SeCreateGlobalPrivilege
# 时会创建失败，此时退回 Local 同会话锁。
# TUNP2P_INSTANCE_TAG 给测试/并行实例换一个锁名：开发时经常已经有一个客户端开着，
# 不打标记的话端到端探针连窗口都拿不到（会被当成第二次启动直接唤回旧实例）。
INSTANCE_TAG = re.sub(r"[^0-9A-Za-z_.-]", "", os.environ.get("TUNP2P_INSTANCE_TAG", ""))
_INSTANCE_SUFFIX = f".{INSTANCE_TAG}" if INSTANCE_TAG else ""
INSTANCE_MUTEX_NAMES = (f"Global\\TunP2P.Client.SingleInstance{_INSTANCE_SUFFIX}",
                        f"Local\\TunP2P.Client.SingleInstance{_INSTANCE_SUFFIX}")
WAKE_CLASS_NAME = f"TunP2P.WakeSink{_INSTANCE_SUFFIX}"
WAKE_MESSAGE_NAME = f"TunP2P.ShowMainWindow{_INSTANCE_SUFFIX}"
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
ERROR_ALREADY_EXISTS = 183
CREATE_NO_WINDOW = 0x00000008
# 界面循环退出的信号：_shutdown 在别的线程里等它，等不到就自己结束进程，
# 免得留下“没窗口、没图标、但任务管理器里杀不掉”的僵尸外壳。
MAIN_EXITED = threading.Event()

# 托盘三态：红=断开，黄=打洞中，绿=直连（中继也算已连通，用绿色但带标签区分）
# net_error 和 error 必须分开：/api/status 里的 error 只代表没连上信令/建房失败，
# 核心进程明明还在应答；把它显示成“核心异常”会把人引去重启客户端，真正的问题在服务端。
TRAY_STATES: dict[str, tuple[str, str]] = {
    "disconnected": ("#e5484d", "未连接"),
    "punching": ("#f5a524", "打洞协商中…"),
    "connected": ("#30a46c", "P2P 直连中"),
    "relay": ("#30a46c", "中继转发中"),
    "starting": ("#f5a524", "核心启动中…"),
    "net_error": ("#e5484d", "组网失败"),
    "error": ("#e5484d", "核心异常"),
}


def tray_state_for(status: dict, core_alive: bool) -> str:
    """把核心给的状态翻译成托盘状态。"""
    raw = str((status or {}).get("state") or "disconnected")
    if raw == "error":
        return "error" if not core_alive else "net_error"
    return raw if raw in TRAY_STATES else "disconnected"

IS_FROZEN = getattr(sys, "frozen", False)
SOURCE_ROOT = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
EXECUTABLE_DIR = Path(sys.executable).resolve().parent


def log() -> logging.Logger:
    return logging.getLogger("tunp2p.launcher")


# --------------------------------------------------------------------------
# 配置与凭据
# --------------------------------------------------------------------------

CONFIG_DIR = Path(os.environ.get("APPDATA", str(Path.home()))) / APP_NAME
CONFIG_FILE = CONFIG_DIR / "client.json"
# config.json 归核心：它按自己的结构体整体重写这个文件，共用会把外壳记住的账号密码抹掉
LEGACY_CONFIG_FILE = CONFIG_DIR / "config.json"
CORE_DATA_DIR = CONFIG_DIR / "core"
LOG_DIR = CONFIG_DIR / "logs"

_CONFIG_LOCK = threading.RLock()
CRYPTPROTECT_UI_FORBIDDEN = 0x01


class _DataBlob(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi(data: bytes, protect: bool) -> bytes:
    """CryptProtectData / CryptUnprotectData：密文仅同机同 Windows 用户可解。"""
    func = ctypes.windll.crypt32.CryptProtectData if protect else ctypes.windll.crypt32.CryptUnprotectData
    func.argtypes = [
        ctypes.POINTER(_DataBlob),  # DataBlobIn
        ctypes.c_wchar_p,           # szDataDescr
        ctypes.POINTER(_DataBlob),  # OptionalEntropy
        ctypes.c_void_p,            # pvReserved
        ctypes.c_void_p,            # PromptStruct
        wintypes.DWORD,             # dwFlags
        ctypes.POINTER(_DataBlob),  # DataBlobOut
    ]
    func.restype = wintypes.BOOL

    src = ctypes.create_string_buffer(data, len(data))
    in_blob = _DataBlob(len(data), src)
    out_blob = _DataBlob()
    flags = 0 if protect else CRYPTPROTECT_UI_FORBIDDEN
    if not func(ctypes.byref(in_blob), None, None, None, None, flags, ctypes.byref(out_blob)):
        raise OSError(f"DPAPI {'加密' if protect else '解密'}失败: WinError {ctypes.GetLastError()}")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(out_blob.pbData)


def encrypt_secret(text: str) -> str:
    return base64.b64encode(_dpapi(text.encode("utf-8"), True)).decode()


def decrypt_secret(blob: str) -> str:
    try:
        return _dpapi(base64.b64decode(blob), False).decode("utf-8")
    except OSError:
        return ""


class Config:
    """%APPDATA%\\TunP2P\\client.json，登录页记住的凭据与外壳偏好。"""

    DEFAULTS = {
        "server": DEFAULT_SERVER,
        "username": "",
        "remember": False,
        "autologin": False,
        "password_enc": "",
        "admin_consent": "ask",  # ask | grant | deny
        "hide_on_close": True,
        "core_port": DEFAULT_CORE_PORT,
        "first_run_done": False,
    }

    def __init__(self, path: Path = CONFIG_FILE) -> None:
        self.path = path
        self._data = dict(self.DEFAULTS)
        self.load()

    def load(self) -> None:
        with _CONFIG_LOCK:
            cur = self._read(self.path)
            legacy = {} if self.path == LEGACY_CONFIG_FILE else self._read(LEGACY_CONFIG_FILE)
            # 0.1.0 曾和核心共用 config.json：只把外壳自己的键迁走，核心的字段一个都不碰
            moved = {k: v for k, v in legacy.items() if k in self.DEFAULTS and k not in cur}
            self._data = {**self.DEFAULTS, **cur, **moved}
            if moved:
                self.save()

    @staticmethod
    def _read(path: Path) -> dict:
        try:
            data = json.loads(path.read_text("utf-8"))
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def save(self) -> None:
        with _CONFIG_LOCK:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self._data, ensure_ascii=False, indent=2), "utf-8")
            os.replace(tmp, self.path)

    def get(self, key: str, default=None):
        with _CONFIG_LOCK:
            return self._data.get(key, default)

    def update(self, patch: dict) -> dict:
        with _CONFIG_LOCK:
            self._data.update(patch)
            self.save()
            return dict(self._data)

    def public_prefs(self) -> dict:
        """暴露给前端的视图：绝不包含密文本身。"""
        with _CONFIG_LOCK:
            return {
                "server": self._data["server"],
                "username": self._data["username"],
                "remember": self._data["remember"],
                "autologin": self._data["autologin"],
                "has_password": bool(self._data["password_enc"]),
                "hide_on_close": self._data["hide_on_close"],
                "core_port": self._data["core_port"],
                "first_run": not self._data["first_run_done"],
            }

    @property
    def password(self) -> str:
        with _CONFIG_LOCK:
            blob = self._data["password_enc"]
        return decrypt_secret(blob) if blob else ""


# --------------------------------------------------------------------------
# 权限与单实例
# --------------------------------------------------------------------------

def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except OSError:
        return False


def relaunch_as_admin(extra_args: list[str]) -> bool:
    """ShellExecuteW(runas) 拉起提权实例；返回是否成功交接。"""
    if IS_FROZEN:
        exe, params, workdir = str(Path(sys.executable)), " ".join(extra_args), str(EXECUTABLE_DIR)
    else:
        exe = sys.executable
        params = " ".join([str(Path(__file__).resolve()), *(f'"{a}"' for a in extra_args)])
        workdir = str(SOURCE_ROOT)
    try:
        return win32api.ShellExecute(0, "runas", exe, params, workdir, win32con.SW_SHOWNORMAL) > 32
    except OSError:
        return False


def ensure_dirs() -> None:
    for d in (CONFIG_DIR, CORE_DATA_DIR, LOG_DIR):
        d.mkdir(parents=True, exist_ok=True)


# pywebview 6 启动期会用它内部的 ExceptionInterceptor 打噪声（访问 window.native 的属性链
# 无限递归、CoreWebView2 跨线程），单条 5-6 KB 且与功能无关，会把日志导出和终端刷屏。
LOG_NOISE = (
    "maximum recursion depth exceeded",
    "can only be accessed from the UI thread",
    "Error while processing window.native",
)


class _NoiseFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.getMessage()
        return not any(p in msg for p in LOG_NOISE)


def setup_logging(debug: bool) -> None:
    root = logging.getLogger()
    root.setLevel(logging.DEBUG if debug else logging.INFO)
    handler = logging.handlers.RotatingFileHandler(
        LOG_DIR / "launcher.log", maxBytes=2_000_000, backupCount=5, encoding="utf-8"
    )
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    handler.addFilter(_NoiseFilter())
    root.addHandler(handler)
    if debug:
        console = logging.StreamHandler(sys.stderr)
        console.addFilter(_NoiseFilter())
        root.addHandler(console)
    # pywebview 自己的 'pywebview' logger 另有 stderr handler，不经过 root，得单独挂同一个过滤器
    for h in logging.getLogger("pywebview").handlers:
        h.addFilter(_NoiseFilter())


def port_is_busy(port: int, timeout: float = 0.4) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        return s.connect_ex((CORE_HOST, port)) == 0


def listener_pids(port: int) -> set[int]:
    """占用该端口的 LISTENING 进程 PID；不引 psutil，直接解析 netstat。"""
    try:
        out = subprocess.run(["netstat", "-ano", "-p", "TCP"], capture_output=True, text=True,
                             encoding="gbk", errors="replace", timeout=6,
                             creationflags=CREATE_NO_WINDOW).stdout
    except (OSError, subprocess.SubprocessError):
        return set()
    pids = set()
    for line in out.splitlines():
        cols = line.split()
        if len(cols) < 5 or cols[0].upper() != "TCP" or cols[3].upper() != "LISTENING":
            continue
        if cols[1].rsplit(":", 1)[-1] == str(port) and cols[4].isdigit():
            pids.add(int(cols[4]))
    return pids


def process_exe_name(pid: int) -> str:
    """用 tasklist 查进程名，省掉 psutil 这类额外依赖。"""
    try:
        out = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
                             capture_output=True, text=True, encoding="gbk", errors="replace",
                             timeout=6, creationflags=CREATE_NO_WINDOW).stdout
    except (OSError, subprocess.SubprocessError):
        return ""
    for row in csv.reader(out.splitlines()):
        if row and row[0].lower().endswith(".exe"):
            return row[0].lower()
    return ""


_instance_mutexes: list[int] = []


def acquire_single_instance() -> bool:
    """命名互斥量是主锁；拿不到说明已有实例在跑（同进程重入视为已持有）。"""
    if _instance_mutexes:
        return True
    for name in INSTANCE_MUTEX_NAMES:
        handle = win32event.CreateMutex(None, False, name)
        err = win32api.GetLastError()
        if err == ERROR_ALREADY_EXISTS:
            if handle:
                win32api.CloseHandle(handle)
            log().info("互斥量 %s 已存在：另一实例正在运行", name)
            return False
        if handle:
            # 句柄故意不关闭：进程退出时由系统释放，提前 CloseHandle 会让锁失效。
            _instance_mutexes.append(handle)
            log().info("单实例锁已持有：%s", name)
            return True
        log().warning("无法创建互斥量 %s: WinError %s", name, err)
    log().error("单实例锁全部创建失败，仅依靠端口探测防止核心重复启动")
    return True


def instance_already_running() -> bool:
    """只探测不持锁：提权重启前先挡一遍，免得已经开着还弹 UAC。"""
    for name in INSTANCE_MUTEX_NAMES:
        handle = win32event.CreateMutex(None, False, name)
        err = win32api.GetLastError()
        if not handle:
            continue
        exists = err == ERROR_ALREADY_EXISTS
        win32api.CloseHandle(handle)
        if exists:
            return True
    return False


def handle_existing_instance(args: dict) -> bool:
    """已有实例时唤回它的窗口；返回 True 表示当前进程应该退出。"""
    if not instance_already_running():
        return False
    if args["hidden"]:
        log().info("已有实例，本次为自启动的静默实例，直接退出")
        return True
    if wake_existing_instance():
        log().info("已有实例：已唤醒它的窗口并退出")
        return True
    show_message(APP_NAME, "TunP2P 已经在运行（可在系统托盘找到它）。")
    return True


wake_message_id = win32gui.RegisterWindowMessage(WAKE_MESSAGE_NAME)


class WakeListener:
    """主实例在 HWND_MESSAGE 下挂一个隐形窗口，接收第二实例发来的唤醒请求。

    由主实例自己调 webview 显示窗口，比外部 ShowWindow 可靠：隐藏时 WebView2
    不会重绘，而窗口被托盘收起时外部也拿不到正确的显示状态。
    """

    def __init__(self, on_wake) -> None:
        self.on_wake = on_wake
        self._ready = threading.Event()
        self._quit = threading.Event()
        self._thread = threading.Thread(target=self._loop, name="wake-listener", daemon=True)

    def start(self) -> None:
        self._thread.start()
        self._ready.wait(1.5)

    def stop(self) -> None:
        self._quit.set()
        if not self._thread.is_alive():
            return
        try:
            win32gui.PostThreadMessage(self._thread.ident, win32con.WM_QUIT, 0, 0)
        except (pywintypes.error, TypeError):
            pass

    def _wnd_proc(self, hwnd: int, msg: int, wparam: int, lparam: int):
        if msg == wake_message_id:
            try:
                self.on_wake()
            except Exception as exc:  # noqa: BLE001  唤醒失败不能拖垮消息循环
                log().warning("唤醒主窗口失败: %s", exc)
            return 0
        if msg == win32con.WM_DESTROY:
            win32gui.PostQuitMessage(0)
            return 0
        return win32gui.DefWindowProc(hwnd, msg, wparam, lparam)

    def _loop(self) -> None:
        class_ = win32gui.WNDCLASS()
        class_.lpfnWndProc = self._wnd_proc
        class_.lpszClassName = WAKE_CLASS_NAME
        class_.hInstance = win32api.GetModuleHandle(None)
        try:
            target = win32gui.RegisterClass(class_)
        except pywintypes.error:
            target = WAKE_CLASS_NAME  # 同名类已注册（例如同进程重开监听）
        hwnd = 0
        try:
            hwnd = win32gui.CreateWindowEx(0, target, WAKE_CLASS_NAME, 0, 0, 0, 0, 0,
                                           win32con.HWND_MESSAGE, 0, class_.hInstance, None)
        except pywintypes.error as exc:
            log().warning("唤醒监听窗口创建失败: %s", exc)
        self._ready.set()
        try:
            while not self._quit.is_set():
                try:
                    alive, msg = win32gui.GetMessage(None, 0, 0)
                except pywintypes.error:
                    break
                if alive == 0:  # WM_QUIT
                    break
                win32gui.TranslateMessage(msg)
                win32gui.DispatchMessage(msg)
        finally:
            if hwnd:
                try:
                    win32gui.DestroyWindow(hwnd)  # 必须在本线程销毁，消息循环随即收到 WM_DESTROY
                except pywintypes.error:
                    pass


def wake_existing_instance() -> bool:
    """让已运行实例把窗口带回前台；监听窗口不在时退回直接操作标题窗口。"""
    hwnd = win32gui.FindWindowEx(win32con.HWND_MESSAGE, 0, WAKE_CLASS_NAME, None)
    if hwnd:
        try:
            win32gui.PostMessage(hwnd, wake_message_id, 0, 0)  # 失败时 pywin32 抛异常
            return True
        except pywintypes.error:
            pass
    return foreground_existing_window()


def raise_window_by_title(title: str = WINDOW_TITLE) -> bool:
    """把窗口带回前台；Windows 前台锁拦住时改为闪烁任务栏图标提示用户。"""
    hwnd = win32gui.FindWindow(None, title)
    if not hwnd:
        return False
    try:
        win32gui.SetForegroundWindow(hwnd)
        return True
    except pywintypes.error:
        try:
            win32gui.FlashWindow(hwnd, True)
        except pywintypes.error:
            log().debug("任务栏闪烁失败", exc_info=True)
        return False


def foreground_existing_window() -> bool:
    """兜底路径：直接操作窗口。拿到并显示了窗口就算成功（是否抢到你前台另说）。"""
    hwnd = win32gui.FindWindow(None, WINDOW_TITLE)
    if not hwnd:
        return False
    if win32gui.IsIconic(hwnd):
        win32gui.ShowWindow(hwnd, win32con.SW_RESTORE)
    win32gui.ShowWindow(hwnd, win32con.SW_SHOW)
    raise_window_by_title(WINDOW_TITLE)
    return True


def describe_port_holder(port: int) -> str:
    """端口被占时给出可执行的提示；残留的核心子进程单独说明。"""
    for pid in sorted(listener_pids(port)):
        name = process_exe_name(pid) or f"PID {pid}"
        if name == CORE_EXE_NAME.lower():
            return (f"端口 {port} 被上次异常退出的 {CORE_EXE_NAME}（{name}，PID {pid}）占用。\n"
                    f"请在任务管理器结束该进程后重试，或用 --port=<端口> 换一个端口。")
        return (f"端口 {port} 被 {name}（PID {pid}）占用，核心无法启动。\n"
                f"请关闭该程序，或用 --port=<端口> 换一个端口。")
    return (f"端口 {port} 已被其他程序占用，核心无法启动。\n"
            f"请关闭占用进程，或用 --port=<端口> 换一个端口。")


def apply_autostart(enabled: bool) -> None:
    """HKCU Run 键自启动，附带 --hidden 让开机静默进托盘。"""
    target = (f'"{Path(sys.executable)}" --hidden' if IS_FROZEN
              else f'"{sys.executable}" "{Path(__file__).resolve()}" --hidden')
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
        if enabled:
            winreg.SetValueEx(key, APP_NAME, 0, winreg.REG_SZ, target)
        else:
            try:
                winreg.DeleteValue(key, APP_NAME)
            except FileNotFoundError:
                pass


def autostart_enabled() -> bool:
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as key:
            winreg.QueryValueEx(key, APP_NAME)
        return True
    except OSError:
        return False


# Edge WebView2 运行时在 Edge 更新客户端里登记的组件 GUID，装过就一定有这把键和 pv 版本号。
WEBVIEW2_CLIENT_KEY = r"Software\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
WEBVIEW2_INSTALL_URL = "https://developer.microsoft.com/microsoft-edge/webview2/"


def webview2_installed() -> bool:
    """界面靠 WebView2 渲染。Win11 和更新过的 Win10 都自带，LTSC、精简镜像和老机器可能没有；
    缺了它 pywebview 会在很晚的位置抛一个 .NET 异常，用户只看到一个看不懂的错误框。
    与其那样，不如在起窗口之前就明确告诉他装什么。"""
    for hive, key in ((winreg.HKEY_LOCAL_MACHINE, WEBVIEW2_CLIENT_KEY),
                      (winreg.HKEY_LOCAL_MACHINE, WEBVIEW2_CLIENT_KEY.replace("WOW6432Node\\", "")),
                      (winreg.HKEY_CURRENT_USER, WEBVIEW2_CLIENT_KEY.replace("WOW6432Node\\", ""))):
        try:
            with winreg.OpenKey(hive, key) as handle:
                version, _ = winreg.QueryValueEx(handle, "pv")
        except OSError:
            continue
        if str(version).strip() not in ("", "0.0.0.0"):
            return True
    return False


# --------------------------------------------------------------------------
# 核心进程与 HTTP 转发
# --------------------------------------------------------------------------

def find_core_exe() -> Path | None:
    """优先用 exe 同目录的核心（可单独更新），其次打包内嵌的那份。"""
    for candidate in (EXECUTABLE_DIR / CORE_EXE_NAME, SOURCE_ROOT / CORE_EXE_NAME,
                      SOURCE_ROOT / "core" / CORE_EXE_NAME):
        if candidate.is_file():
            return candidate
    return None


class CoreClient:
    """把前端请求转发到 127.0.0.1:<port>，统一附带 X-Core-Token。"""

    # 本机对未监听的回环端口 connect 要 2s 才返回拒绝（疑似 Winsock LSP 拦截），
    # 核心没跑起来时每次界面操作都会卡这两秒。进程已知不在运行时先用短超时探测，
    # 失败就立即返回，别让前端按钮停在"正在连接服务器…"。
    PROBE_TIMEOUT = 0.25
    TTL_OPEN = 5.0
    TTL_CLOSED = 1.0

    def __init__(self, port: int, token: str, alive_check=None) -> None:
        self.port = port
        self.token = token
        self.alive_check = alive_check
        self._open: bool | None = None
        self._probed_at = 0.0
        self._probe_lock = threading.Lock()

    def reset_probe(self) -> None:
        """核心状态发生变化（启动成功/重启）后丢弃缓存的探测结论。"""
        self._open = None
        self._probed_at = 0.0

    def port_is_open(self) -> bool:
        now = time.monotonic()
        cached_ttl = self.TTL_OPEN if self._open else self.TTL_CLOSED
        if self._open is not None and now - self._probed_at < cached_ttl:
            return self._open
        if not self._probe_lock.acquire(blocking=False):
            return bool(self._open)  # 已有线程在探测，先沿用旧结论
        try:
            with socket.create_connection((CORE_HOST, self.port), timeout=self.PROBE_TIMEOUT):
                open_now = True
        except OSError:
            open_now = False
        finally:
            self._probe_lock.release()
        self._open = open_now
        self._probed_at = time.monotonic()
        return open_now

    def call(self, method: str, path: str, payload=None, timeout: float = 15.0) -> dict:
        method = (method or "GET").upper()
        if not path.startswith("/"):
            return _err("bad_path", "path 必须以 / 开头")
        if ".." in path:
            return _err("bad_path", "path 非法")
        if self.alive_check is not None and not self.alive_check() and not self.port_is_open():
            return _err("core_unreachable", f"本地核心未在 {CORE_HOST}:{self.port} 监听")
        body = None
        headers = {"X-Core-Token": self.token, "Accept": "application/json"}
        if payload is not None and method not in ("GET", "DELETE", "HEAD"):
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json"
        conn = http.client.HTTPConnection(CORE_HOST, self.port, timeout=timeout)
        try:
            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
        except TimeoutError:
            # 读超时和连不上是两回事：建房这类操作核心可能仍在后台做完，
            # 报“无法连接”会让用户以为失败而重复点击。
            return _err("core_timeout", f"本地核心 {timeout:g} 秒内未返回结果（{path}），操作可能仍在后台进行")
        except OSError as exc:
            return _err("core_unreachable", f"无法连接本地核心（{CORE_HOST}:{self.port}）：{exc}")
        finally:
            conn.close()
        data: object
        text = raw.decode("utf-8", "replace")
        try:
            data = json.loads(text) if text else None
        except ValueError:
            data = text
        if 200 <= resp.status < 300:
            return {"ok": True, "status": resp.status, "data": data}
        message = data.get("error") if isinstance(data, dict) else None
        if resp.status == 401:
            message = message or "核心令牌校验失败，请重启客户端"
        return {"ok": False, "status": resp.status,
                "error": {"code": f"http_{resp.status}", "message": str(message or f"HTTP {resp.status}")}}


def _err(code: str, message: str) -> dict:
    return {"ok": False, "status": 0, "error": {"code": code, "message": message}}


class CoreProcess:
    def __init__(self, exe: Path | None, port: int, token: str) -> None:
        self.exe = exe
        self.port = port
        self.token = token
        self.proc: subprocess.Popen | None = None
        self.stopping = False
        self.crash_count = 0
        self.log_path = LOG_DIR / "core.log"

    def _args(self) -> list[str]:
        return [
            str(self.exe),
            "--listen", f"{CORE_HOST}:{self.port}",
            # token 走命令行参数是核心侧约定的传递方式；它只对本机回环地址有效
            "--core-token", self.token,
            "--data-dir", str(CORE_DATA_DIR),
            "--parent-pid", str(os.getpid()),
        ]

    def start(self) -> None:
        if self.exe is None:
            raise FileNotFoundError(CORE_EXE_NAME)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        sink = open(self.log_path, "ab", buffering=0)  # noqa: SIM115  随核心生命周期持有
        self.proc = subprocess.Popen(  # noqa: S603
            self._args(),
            cwd=str(self.exe.parent),
            stdout=sink,
            stderr=subprocess.STDOUT,
            creationflags=CREATE_NO_WINDOW,
            close_fds=True,
        )
        log().info("核心已启动 pid=%s exe=%s port=%s", self.proc.pid, self.exe, self.port)

    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def wait_ready(self, timeout: float = 20.0) -> bool:
        client = CoreClient(self.port, self.token)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if not self.alive():
                return False
            client.reset_probe()
            if client.call("GET", "/healthz", timeout=2)["ok"]:
                return True
            time.sleep(0.3)
        return False

    def stop(self) -> None:
        self.stopping = True
        if self.proc is None or self.proc.poll() is not None:
            return
        # 先让核心自己收尾（拆虚拟网卡、清 hosts、卸载映射、删防火墙规则）：
        # Windows 下 terminate() 就是 TerminateProcess，直接杀会把这堆状态留给
        # 下次启动。核心侧的预算是 5s，这里等到 6s 再兜底。
        client = CoreClient(self.port, self.token, alive_check=self.alive)
        client.call("POST", "/api/shutdown", {}, timeout=3)
        try:
            self.proc.wait(timeout=CORE_SHUTDOWN_WAIT)
            return
        except subprocess.TimeoutExpired:
            log().warning("核心未在 %ss 内自行退出，改用强制结束", CORE_SHUTDOWN_WAIT)
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=6)
            except subprocess.TimeoutExpired:
                log().warning("核心未在 6s 内退出，强制结束")
                self.proc.kill()

    def supervise(self, quitting: threading.Event, bridge: "JsBridge") -> None:
        """核心意外退出时最多自动重启 3 次，之后转为 error 态。"""
        while not quitting.wait(2.0):
            if self.stopping or self.alive():
                continue
            self.crash_count += 1
            if self.crash_count > 3:
                bridge.set_core_state("error", "核心进程反复退出")
                log().error("核心反复退出，停止自动重启")
                return
            log().warning("核心退出，正在重启（第 %s 次）", self.crash_count)
            try:
                self.start()
                bridge._client.reset_probe()
                bridge.set_core_state("starting")
                if self.wait_ready(15):
                    bridge._client.reset_probe()
                    bridge.set_core_state("ready")
            except OSError as exc:
                log().exception("重启核心失败: %s", exc)
                return


# --------------------------------------------------------------------------
# 托盘
# --------------------------------------------------------------------------

def tray_image(state: str) -> Image.Image:
    color = TRAY_STATES.get(state, TRAY_STATES["disconnected"])[0]
    size = 64
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((4, 4, size - 4, size - 4), radius=16, fill=(18, 24, 32, 235))
    d.rounded_rectangle((4, 4, size - 4, size - 4), radius=16, outline=(70, 86, 104, 160), width=2)
    # 两个节点 + 中间连线，连线与中心点颜色表示链路状态
    d.ellipse((14, 26, 26, 38), fill=(226, 232, 240, 255))
    d.ellipse((38, 26, 50, 38), fill=(226, 232, 240, 255))
    d.line((24, 32, 40, 32), fill=color, width=5)
    d.ellipse((26, 24, 38, 40), fill=color)
    return img


class Tray:
    def __init__(self, bridge: "JsBridge") -> None:
        self.bridge = bridge
        self.state = "disconnected"
        self.icon = pystray.Icon(
            APP_NAME,
            icon=tray_image(self.state),
            title=self._tooltip(),
            menu=self._menu(),
        )
        self._running = False

    def _tooltip(self) -> str:
        _, label = TRAY_STATES.get(self.state, TRAY_STATES["disconnected"])
        room = self.bridge.room_hint()
        tip = f"{APP_NAME} · {label}"
        if room:
            tip += f" · 房间 {room}"
        # 组网失败时把信令地址带出来：用户悬停一眼就能看出问题在服务端，不是客户端坏了
        if self.state == "net_error":
            server = self.bridge.server_hint()
            if server:
                tip += f" · 信令 {server}"
        return tip

    def _menu(self) -> pystray.Menu:
        return pystray.Menu(
            pystray.MenuItem("显示主界面", lambda *_: self.bridge.show_window(), default=True),
            pystray.MenuItem("断开连接", lambda *_: self.bridge.disconnect(),
                             enabled=lambda _: self.bridge.is_connected()),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("退出 TunP2P", lambda *_: self.bridge.quit()),
        )

    def start(self) -> None:
        self.icon.run_detached()
        self._running = True
        log().info("系统托盘已启动")

    def stop(self) -> None:
        if not self._running:
            return
        try:
            # 只 stop() 有时仅停掉消息循环，图标还挂在通知区（点了没反应）。
            # 先把 visible 关掉，确保图标真的被摘掉。
            self.icon.visible = False
        except Exception:  # noqa: BLE001  图标已经没了就是我们要的结果
            log().debug("摘除托盘图标失败", exc_info=True)
        try:
            self.icon.stop()
        except Exception:  # noqa: BLE001
            log().debug("停止托盘失败", exc_info=True)
        self._running = False

    def set_state(self, state: str) -> bool:
        if state not in TRAY_STATES or state == self.state:
            return False
        self.state = state
        self.icon.icon = tray_image(state)
        self.icon.title = self._tooltip()
        self.icon.update_menu()
        return True


# --------------------------------------------------------------------------
# 暴露给 JS 的 API
# --------------------------------------------------------------------------

class JsBridge:
    """window.pywebview.api.* 的实现体。"""

    def __init__(self, config: Config, client: CoreClient, core: CoreProcess, port: int, token: str) -> None:
        self._config = config
        self._client = client
        self._core = core
        self._port = port
        self._token = token
        self._window: webview.Window | None = None
        self._tray: Tray | None = None
        self._quitting = threading.Event()
        self._status: dict = {}
        self._manual_state_until = 0.0
        # 核心状态同时走事件推送和 app_meta 拉取：页面脚本加载完成前推的事件会被
        # WebView2 直接丢弃（window.TunP2P 还不存在），只靠推送会漏掉"缺少核心"。
        self._core_state = "starting"
        self._core_reason = ""

    # ---- 核心转发 ----
    def call_core(self, method: str, path: str, payload=None, timeout: float = 15) -> dict:
        try:
            limit = max(1.0, min(float(timeout or 15), 120.0))
        except (TypeError, ValueError):
            limit = 15.0
        if path.startswith("/ws") or path.startswith("ws"):
            return _err("bad_path", "WebSocket 请通过 events_url() 建立")
        if self._core.exe is None:
            # 核心文件都不在，连探测都省了，立刻给前端一个能解释现状的错误
            return _err("core_missing", f"未找到 {CORE_EXE_NAME}，本地核心不可用")
        return self._client.call(method, path, payload, limit)

    def events_url(self) -> str:
        # 浏览器无法给 WebSocket 握手加自定义头，令牌只能放 query
        return f"ws://{CORE_HOST}:{self._port}/ws/events?token={urllib.parse.quote(self._token)}"

    def app_meta(self) -> dict:
        return {
            "app_name": APP_NAME,
            "version": APP_VERSION,
            "core_version": self._status.get("core_version", ""),
            "core_port": self._port,
            "core_running": self._core.alive(),
            "core_state": self._core_state,
            "core_reason": self._core_reason,
            "default_server": DEFAULT_SERVER,
            "is_admin": is_admin(),
            "tray_states": list(TRAY_STATES),
            "config_dir": str(CONFIG_DIR),
            "ws_url": self.events_url(),
        }

    def set_core_state(self, state: str, reason: str = "", **extra) -> None:
        self._core_state = state
        self._core_reason = reason
        self.push_event("core", dict(extra, state=state, reason=reason))

    # ---- 登录页偏好（DPAPI 存在外壳配置里，核心不参与） ----
    def get_prefs(self) -> dict:
        return {"ok": True, "data": self._config.public_prefs()}

    def save_prefs(self, patch: dict, password: str | None = None) -> dict:
        allowed = ("server", "username", "remember", "autologin", "hide_on_close")
        clean = {k: v for k, v in (patch or {}).items() if k in allowed}
        if "server" in clean:
            clean["server"] = str(clean["server"]).strip() or DEFAULT_SERVER
        for flag in ("remember", "autologin", "hide_on_close"):
            if flag in clean:
                clean[flag] = bool(clean[flag])
        if password is not None:
            if clean.get("remember", self._config.get("remember")):
                clean["password_enc"] = encrypt_secret(password)
            else:
                clean["password_enc"] = ""
                clean["autologin"] = False
        elif clean.get("remember") is False:
            clean["password_enc"] = ""
        self._config.update(clean)
        return {"ok": True, "data": self._config.public_prefs()}

    def take_password(self) -> dict:
        """仅在自动登录/用户点击“填充已保存密码”时回传明文。"""
        if not self._config.get("remember"):
            return {"ok": False, "error": {"code": "not_remembered", "message": "未保存密码"}}
        return {"ok": True, "data": {"username": self._config.get("username"), "password": self._config.password}}

    def login_succeeded(self, username: str) -> dict:
        self._config.update({"username": username, "first_run_done": True})
        return {"ok": True}

    # ---- 托盘 ----
    def set_tray_status(self, state: str) -> dict:
        if state not in TRAY_STATES:
            return _err("bad_state", f"未知状态: {state}")
        self._manual_state_until = time.monotonic() + 6.0
        if self._tray:
            self._tray.set_state(state)
        return {"ok": True}

    def is_connected(self) -> bool:
        return self._status.get("state") in ("connected", "relay")

    def room_hint(self) -> str:
        return str(self._status.get("room_id") or "")

    def server_hint(self) -> str:
        """当前正在用的信令地址，供托盘悬停文案用。"""
        return str(self._status.get("server") or self._config.get("server") or "")

    def disconnect(self) -> None:
        result = self._client.call("POST", "/api/room/leave", {})
        if result["ok"] and self._tray:
            self._tray.set_state("disconnected")
        self.push_event("room", {"left": True, "by": "tray"})

    def refresh_status(self) -> dict:
        result = self._client.call("GET", "/api/status", timeout=3)
        if not result["ok"]:
            return result
        self._status = result["data"] if isinstance(result["data"], dict) else {}
        if self._tray and time.monotonic() > self._manual_state_until:
            # 状态字段名两边都叫 error，含义不一样：核心给的 error 是“没连上信令/建房失败”，
            # 进程还在正常应答 HTTP；照抄成“核心异常”会让人去重启客户端，而问题在服务端。
            self._tray.set_state(tray_state_for(self._status, self._core.alive()))
        return result

    # ---- 窗口 ----
    def show_window(self) -> None:
        # 退出收尾期间不能再把窗口弹出来：托盘“退出”和“显示主界面”是同一条消息循环上的，
        # 用户点了退出还看到主界面闪一下，就是这里没设防。
        if self._quitting.is_set():
            return
        if not self._window:
            return
        try:
            self._window.restore()  # 从最小化恢复；已还原时是无害的
        except Exception:  # noqa: BLE001  某些渲染后端不支持 restore
            pass
        # pywebview 6 的 show() 内部会 Activate()；Window.focus 是初始化参数而非方法
        self._window.show()
        raise_window_by_title()

    def hide_window(self) -> dict:
        if self._window:
            self._window.hide()
        return {"ok": True}

    def minimize(self) -> dict:
        if self._window:
            self._window.minimize()
        return {"ok": True}

    def quit(self) -> None:
        if self._quitting.is_set():
            return
        log().info("收到退出请求")
        self._quitting.set()
        self.push_event("app", {"quitting": True})
        # 这里可能正是托盘菜单回调自己：它跑在 pystray 的线程上，在这儿 stop() 图标
        # 等于让那个线程等自己结束消息循环。现场就是窗口关了、图标还挂在托盘里、
        # 菜单点得开但什么都不响应。收尾全部交给独立线程。
        threading.Thread(target=self._shutdown, daemon=True, name="TunP2P-shutdown").start()

    def _shutdown(self) -> None:
        """退出收尾：藏窗口 → 摘图标 → 销毁窗口 → 停核心。

        图标先摘掉，用户点完退出就不该再看到一个能弹但点不动的托盘。停核心放在销毁之后：
        销毁会让界面循环退出，主线程 finally 里也有一次 stop()，这里等一个有界的收尾。"""
        if self._window:
            # 先藏再销毁：销毁会让窗口短暂还原出来，退出时闪一下很奇怪
            try:
                self._window.hide()
            except Exception:  # noqa: BLE001
                log().debug("退出时隐藏窗口失败", exc_info=True)
        if self._tray:
            self._tray.stop()
        if self._window:
            try:
                self._window.destroy()
            except Exception:  # noqa: BLE001
                log().debug("退出时销毁窗口失败", exc_info=True)
        self._core.stop()
        if not MAIN_EXITED.wait(8.0):
            # 界面循环没退出来，进程就会僵在任务管理器里：没窗口、没图标，但杀不掉。
            # 核心带 --parent-pid 看门狗，我们一死它也会自己收摊，不会留下占端口的孤儿。
            log().warning("界面循环 8 秒内没退出，强制结束进程")
            os._exit(0)

    def set_hide_on_close(self, enabled: bool) -> dict:
        self._config.update({"hide_on_close": bool(enabled)})
        return {"ok": True}

    # ---- 文件系统辅助 ----
    def select_folder(self, title: str = "选择要共享的文件夹") -> dict:
        if not self._window:
            return _err("no_window", "窗口尚未就绪")
        try:
            picked = self._window.create_file_dialog(webview.FileDialog.FOLDER, title=title)
        except Exception as exc:  # noqa: BLE001  后端不支持文件夹选择时降级
            return _err("dialog_unsupported", str(exc))
        return {"ok": True, "data": {"paths": list(picked or [])}}

    def free_drives(self) -> dict:
        """给出未被占用的盘符，供成员挂载共享时选择。

        C 不候选：核心按 `^[ABD-Zabd-z]:?$` 直接拒绝它（把系统盘映射到网络共享会连带
        把问这件事的外壳一起弄坏），列出来只会让用户挑到一个必然报错的选项。"""
        mask = ctypes.windll.kernel32.GetLogicalDrives()
        used = [chr(ord("A") + i) for i in range(26) if mask & (1 << i)]
        letters = "ABDEFGHIJKLMNOPQRSTUVWXYZ"  # 没有 C，故意的
        free = [f"{c}:" for c in letters if c not in used]
        return {"ok": True, "data": {"free": free or ["Z:"], "used": used}}

    def read_shell_log(self, tail: int = 400_000) -> dict:
        """导出外壳日志（核心日志由前端直接走 /api/logs/export）。"""
        path = LOG_DIR / "launcher.log"
        try:
            with path.open("rb") as fh:
                fh.seek(0, os.SEEK_END)
                size = fh.tell()
                fh.seek(max(0, size - int(tail)))
                text = fh.read().decode("utf-8", "replace")
            return {"ok": True, "data": {"text": text, "path": str(path), "size": size}}
        except OSError as exc:
            return _err("read_failed", f"读取 {path} 失败：{exc}")

    def open_path(self, path: str) -> dict:
        target = Path(path or "")
        if not target.is_absolute() or not target.exists():
            return _err("bad_path", f"路径不存在：{path}")
        try:
            os.startfile(str(target))  # noqa: S102  用户主动点击打开已挂载的共享目录
        except OSError as exc:
            return _err("open_failed", str(exc))
        return {"ok": True}

    def save_text(self, filename: str, text: str) -> dict:
        if not self._window:
            return _err("no_window", "窗口尚未就绪")
        safe = "".join(c for c in os.path.basename(filename) if c not in '<>:"|?*') or "export.log"
        chosen = self._window.create_file_dialog(webview.FileDialog.SAVE, save_filename=safe,
                                                file_filter=("文本日志 (*.log)", "*.log", "所有文件 (*.*)", "*.*"),
                                                title="导出日志")
        if not chosen:
            return {"ok": False, "error": {"code": "cancelled", "message": "已取消"}}
        target = chosen[0] if isinstance(chosen, (list, tuple)) else chosen
        Path(target).write_text(text, encoding="utf-8")
        return {"ok": True, "data": {"path": str(target)}}

    def open_external(self, url: str) -> dict:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ("https", "http") or parsed.netloc == "":
            return _err("bad_url", "仅允许打开 http(s) 链接")
        webbrowser.open(url)
        return {"ok": True}

    # ---- 自启动 ----
    def get_autostart(self) -> dict:
        return {"ok": True, "data": {"enabled": autostart_enabled()}}

    def set_autostart(self, enabled: bool) -> dict:
        try:
            apply_autostart(bool(enabled))
            return {"ok": True, "data": {"enabled": autostart_enabled()}}
        except OSError as exc:
            return _err("registry", f"写入启动项失败：{exc}")

    def push_event(self, kind: str, payload: dict) -> None:
        if not self._window:
            return
        script = "window.TunP2P && TunP2P.onShellEvent(%s, %s)" % (
            json.dumps(kind), json.dumps(payload, ensure_ascii=False))
        threading.Thread(target=self._safe_js, args=(script,), daemon=True).start()

    def _safe_js(self, script: str) -> None:
        try:
            self._window.evaluate_js(script)
        except Exception as exc:  # noqa: BLE001  窗口销毁后的竞态，忽略即可
            log().debug("evaluate_js 失败: %s", exc)


# --------------------------------------------------------------------------
# 启动流程
# --------------------------------------------------------------------------

def parse_args(argv: list[str]) -> dict:
    args = {"debug": "--debug" in argv, "hidden": "--hidden" in argv,
            "skip_elevate": "--no-elevate" in argv, "port": None}
    for item in argv:
        if item.startswith("--port="):
            try:
                args["port"] = int(item.split("=", 1)[1])
            except ValueError:
                pass
    return args


def request_privilege(config: Config, args: dict) -> None:
    """wintun 建网卡需要管理员权限；首次运行或被授权时通过 UAC 重启自己。"""
    if is_admin() or args["skip_elevate"]:
        return
    consent = config.get("admin_consent")
    if consent == "deny":
        log().warning("未提权运行，TUN 网卡相关功能将不可用")
        return
    if config.get("first_run_done") and consent != "grant":
        return
    extra = ["--no-elevate"] + (["--hidden"] if args["hidden"] else []) + (["--debug"] if args["debug"] else [])
    if relaunch_as_admin(extra):
        log().info("已交接给提权实例，当前实例退出")
        config.update({"admin_consent": "grant"})
        sys.exit(0)
    # 用户在 UAC 里点了“否”
    log().warning("UAC 被拒绝，降级运行")
    config.update({"admin_consent": "deny"})


def show_message(title: str, text: str) -> None:
    try:
        win32gui.MessageBox(0, text, title, win32con.MB_ICONWARNING | win32con.MB_OK)
    except Exception:  # noqa: BLE001  无桌面会话时忽略
        log().warning("%s: %s", title, text)


def frontend_entry() -> Path:
    dist = SOURCE_ROOT / "frontend" / "dist" / "index.html"
    if dist.is_file():
        return dist
    src = SOURCE_ROOT / "frontend" / "src" / "index.html"
    if src.is_file():
        return src
    raise SystemExit(f"未找到前端资源：{dist}")


def boot_core(bridge: JsBridge) -> None:
    core = bridge._core
    if core.exe is None:
        log().error("未找到 %s，前端将以离线状态运行", CORE_EXE_NAME)
        bridge.set_core_state("missing", f"未找到 {CORE_EXE_NAME}")
        return
    try:
        core.start()
    except OSError as exc:
        log().exception("核心启动失败")
        bridge.set_core_state("error", str(exc))
        return
    if core.wait_ready(20):
        bridge._client.reset_probe()
        bridge.set_core_state("ready", "", port=core.port)
    else:
        log().error("核心未能在 20s 内就绪，详见 %s", core.log_path)
        bridge.set_core_state("error", "核心启动超时")
    threading.Thread(target=core.supervise, args=(bridge._quitting, bridge),
                     name="core-supervisor", daemon=True).start()
    threading.Thread(target=status_poller, args=(bridge,), name="tray-status", daemon=True).start()


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])
    config = Config()
    ensure_dirs()
    setup_logging(args["debug"])
    log().info("%s %s 启动 (frozen=%s, admin=%s)", APP_NAME, APP_VERSION, IS_FROZEN, is_admin())

    if handle_existing_instance(args):
        return 0

    request_privilege(config, args)

    if not acquire_single_instance():  # 提权重启的间隙里可能已经有实例挤进来
        wake_existing_instance()
        return 0

    if not webview2_installed():
        log().error("未检测到 Microsoft Edge WebView2 运行时")
        show_message(APP_NAME,
                     "本机缺少 Microsoft Edge WebView2 运行时，界面无法启动。\n\n"
                     "Win11 和更新过的 Win10 一般自带；请安装免费的 WebView2 Runtime Evergreen 后重试：\n"
                     + WEBVIEW2_INSTALL_URL)
        return 1

    port = args["port"] or int(config.get("core_port") or DEFAULT_CORE_PORT)
    if port_is_busy(port):
        show_message(APP_NAME, describe_port_holder(port))
        log().error("端口 %s 被占用，占用者: %s", port, sorted(listener_pids(port)))
        return 1

    token = secrets.token_urlsafe(32)
    client = CoreClient(port, token)
    core = CoreProcess(find_core_exe(), port, token)
    client.alive_check = core.alive  # 核心进程在跑就直接请求，不在跑才做端口探测
    bridge = JsBridge(config, client, core, port, token)

    # 只有显式设了环境变量才开调试端口：WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS 会被
    # pywebview 自己拼的 AdditionalBrowserArguments 覆盖，只能走它这个设置项。
    cdp_port = os.environ.get("TUNP2P_DEBUG_PORT", "")
    if cdp_port.isdigit() and int(cdp_port) > 0:
        webview.settings["REMOTE_DEBUGGING_PORT"] = int(cdp_port)
        log().warning("已开启 WebView2 远程调试端口 %s（仅调试用）", cdp_port)

    window = webview.create_window(
        WINDOW_TITLE,
        url=frontend_entry().as_uri(),
        js_api=bridge,
        width=1200,
        height=780,
        min_size=(920, 620),
        background_color="#0a0f16",
        confirm_close=False,
        hidden=args["hidden"],
        text_select=True,
        resizable=True,
    )
    bridge._window = window
    bridge._tray = Tray(bridge)
    wake = WakeListener(lambda: (bridge.show_window(), bridge.push_event("app", {"shown": True})))

    window.events.closing += make_closing_handler(bridge, config)

    def on_ready() -> None:
        bridge._tray.start()
        wake.start()
        bridge.push_event("app", {"ready": True, "meta": bridge.app_meta()})
        threading.Thread(target=boot_core, args=(bridge,), daemon=True).start()

    try:
        # 显式钉死 WebView2（edgechromium）后端：pywebview 检测不到运行时时会悄悄
        # 回落到 MSHTML（IE 内核），界面会以一个看不懂的 .NET 异常或错乱的排版收场。
        # 上面 webview2_installed() 已经把缺运行时的情况拦在窗口之前，这里再钉一次，
        # 保证渲染路径只有系统自带的 WebView2 这一种。
        webview.start(on_ready, debug=args["debug"], gui="edgechromium")
    finally:
        # 先亮这个标志：_shutdown 在界面循环之外等它，晚了会让它白等 5 秒再强杀自己
        MAIN_EXITED.set()
        bridge._quitting.set()
        wake.stop()
        bridge._core.stop()
        if bridge._tray:
            bridge._tray.stop()
    log().info("外壳退出")
    return 0


def make_closing_handler(bridge: JsBridge, config: Config):
    """关闭按钮的处置：隐藏到托盘，不销毁窗口。

    参数名必须叫 window：pywebview 的 Event.set() 按签名里有没有 `window` 决定要不要把窗口
    传进来（见 webview/event.py）。写成 win 会走“无参调用”分支直接 TypeError，而它把异常吞在
    自己的日志里，取消值取不到，点关闭就真的把窗口销毁了——现场是主界面没了、托盘还挂着。"""
    def on_closing(window: webview.Window | None = None) -> bool:
        win = window or bridge._window
        if bridge._quitting.is_set() or not config.get("hide_on_close", True):
            return True
        if win:
            win.hide()
        bridge.push_event("app", {"hidden": True})
        return False

    return on_closing


def status_poller(bridge: JsBridge) -> None:
    """托盘颜色兜底：前端 WS 不可用（或还没登录）时由外壳轮询核心状态。"""
    while not bridge._quitting.wait(2.0):
        if not bridge._core.alive():
            continue
        try:
            bridge.refresh_status()
        except Exception as exc:  # noqa: BLE001  轮询线程不能崩
            log().debug("状态轮询失败: %s", exc)


if __name__ == "__main__":
    raise SystemExit(main())
