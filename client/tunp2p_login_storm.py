"""登录页狂点复现：真鼠标键盘事件打到真窗口上，检查界面会不会卡死。

和 tunp2p_e2e.py 的分工：那边用 CDP 直接调 DOM，能断言按钮状态；这边走 Win32 输入队列，
测的是“消息泵还转不转”（SendMessageTimeout）——pywebview 的 UI 线程一旦被堵死，只有这里能发现。
没有客户端在跑时它自己启一个沙箱实例，跑完关掉，不会去动开发者正开着的窗口。

用法:  python tunp2p_login_storm.py [--typed]   --typed 先填入用户名/密码再狂点
       python tunp2p_login_storm.py --attach    改为附着到当前已在运行的实例
"""
import argparse
import ctypes
import json
import sys
import tempfile
import time
from ctypes import wintypes
from pathlib import Path

sys.path.insert(0, r"G:\File\Project\P2P Tools")
import launcher as L  # noqa: E402
import tunp2p_e2e as E  # noqa: E402
import win32gui  # noqa: E402

user32 = ctypes.windll.user32
gdi32 = ctypes.windll.gdi32
kernel32 = ctypes.windll.kernel32

INPUT_MOUSE = 0
KEYEVENTF_UNICODE = 0x0004


class MOUSEINPUT(ctypes.Structure):
    _fields_ = [("dx", ctypes.c_long), ("dy", ctypes.c_long), ("mouseData", wintypes.DWORD),
                ("dwFlags", wintypes.DWORD), ("time", wintypes.DWORD), ("dwExtraInfo", ctypes.c_void_p)]


class KEYBDINPUT(ctypes.Structure):
    _fields_ = [("wVk", wintypes.WORD), ("wScan", wintypes.WORD), ("dwFlags", wintypes.DWORD),
                ("time", wintypes.DWORD), ("dwExtraInfo", ctypes.c_void_p)]


class _INPUTUNION(ctypes.Union):
    # 必须同时容纳 MOUSEINPUT 与 KEYBDINPUT：SendInput 校验 cbSize == sizeof(INPUT)，
    # 少了键盘成员会让结构体变小，键盘事件被静默丢弃。
    _fields_ = [("mi", MOUSEINPUT), ("ki", KEYBDINPUT)]


class INPUT(ctypes.Structure):
    _fields_ = [("type", wintypes.DWORD), ("u", _INPUTUNION)]


class POINT(ctypes.Structure):
    _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]


def wait_window(seconds: float = 30.0):
    """等一个可见的客户端窗口；没等到返回 None，由调用方决定是放弃还是自己起一个。"""
    deadline = time.perf_counter() + seconds
    while time.perf_counter() < deadline:
        hwnd = win32gui.FindWindow(None, L.WINDOW_TITLE)
        if hwnd and win32gui.IsWindowVisible(hwnd):
            return hwnd
        time.sleep(0.5)
    return None


def find_window():
    hwnd = wait_window()
    if not hwnd:
        raise SystemExit("窗口未出现")
    return hwnd


def responsive(hwnd, ms=1000):
    res = ctypes.c_uint(0)
    ok = user32.SendMessageTimeoutW(hwnd, 0x0000, 0, 0, 0x0002, ms, ctypes.byref(res))
    return bool(ok)


def raise_hard(hwnd) -> bool:
    """把这个窗口真正带到前台。SetForegroundWindow 受“前台锁”限制，
    非前台进程调它只会闪任务栏；AttachThreadInput 把自己挂到当前前台线程上，
    系统就认这次调用是前台行为。SendInput 打的是屏幕坐标，窗口被别的程序盖住就点空了，
    所以这一步不成，后面的狂点就没有意义。"""
    if win32gui.GetWindowText(win32gui.GetForegroundWindow()) == L.WINDOW_TITLE:
        return True
    user32.SwitchToThisWindow(hwnd, True)
    time.sleep(0.2)
    fg = win32gui.GetForegroundWindow()
    if fg != hwnd:
        tid_self = kernel32.GetCurrentThreadId()
        tid_fg = user32.GetWindowThreadProcessId(fg or hwnd, None)
        if user32.AttachThreadInput(tid_self, tid_fg, True):
            try:
                user32.BringWindowToTop(hwnd)
                user32.SetForegroundWindow(hwnd)
                user32.SetActiveWindow(hwnd)
            finally:
                user32.AttachThreadInput(tid_self, tid_fg, False)
    return win32gui.GetForegroundWindow() == hwnd


def element_center(cdp, selector: str):
    """用页面自己的布局算出元素中心（客户区物理像素），别再靠肉眼量出来的固定坐标：
    窗口尺寸、字体、DPI 一变，固定像素就点到别人家窗口上了。"""
    box = cdp.js("""(() => {
      const e = document.querySelector(%s);
      if (!e) return null;
      const r = e.getBoundingClientRect();
      const d = window.devicePixelRatio || 1;
      return { x: (r.left + r.width / 2) * d, y: (r.top + r.height / 2) * d,
               w: r.width * d, h: r.height * d, dpr: d };
    })()""" % json.dumps(selector))
    if not box:
        return None
    # WebView2 铺满客户区，所以页面坐标就是客户区坐标；但页面 CSS 尺寸是按逻辑像素算的，
    # 高 DPI 下还要乘 devicePixelRatio 才是 SendInput 用的物理像素。
    return round(box["x"]), round(box["y"])


def belongs_to(hwnd: int, root: int) -> bool:
    """点到的窗口是否属于我们（内嵌的 WebView2 子窗口也算）。"""
    seen = set()
    cur = hwnd
    while cur and cur not in seen:
        if cur == root:
            return True
        seen.add(cur)
        cur = user32.GetAncestor(cur, 2)  # GA_PARENT
    return False


def click(hwnd, cx, cy, strict=True):
    sx, sy = win32gui.ClientToScreen(hwnd, (cx, cy))
    pt = POINT(sx, sy)
    under = user32.WindowFromPoint(pt)
    if not belongs_to(under, hwnd):
        msg = f"点击点 ({cx},{cy})→屏幕({sx},{sy}) 落在 hwnd={under:#x}（{win32gui.GetWindowText(under)!r}），不是我们的窗口"
        if strict:
            raise SystemExit(msg + "，已中止以免误点其他程序")
        print("SKIP", msg)
        return False
    user32.SetCursorPos(sx, sy)
    time.sleep(0.01)
    for flag in (0x0002, 0x0004):  # LEFTDOWN / LEFTUP
        inp = INPUT()
        inp.type = INPUT_MOUSE
        inp.u.mi.dwFlags = flag
        if user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(INPUT)) != 1:
            raise SystemExit("SendInput 鼠标事件失败：注入不生效，测试结果不可信")
    return True


def type_text(text):
    for ch in text:
        for up in (False, True):
            inp = INPUT()
            inp.type = 1  # INPUT_KEYBOARD
            inp.u.ki.wScan = ord(ch)
            inp.u.ki.dwFlags = KEYEVENTF_UNICODE | (0x0002 if up else 0)
            if user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(INPUT)) != 1:
                raise SystemExit("SendInput 键盘事件失败：注入不生效，测试结果不可信")
        time.sleep(0.01)


class BITMAPINFOHEADER(ctypes.Structure):
    _fields_ = [("biSize", wintypes.DWORD), ("biWidth", wintypes.LONG),
                ("biHeight", wintypes.LONG), ("biPlanes", wintypes.WORD),
                ("biBitCount", wintypes.WORD), ("biCompression", wintypes.DWORD),
                ("biSizeImage", wintypes.DWORD), ("biXPelsPerMeter", wintypes.LONG),
                ("biYPelsPerMeter", wintypes.LONG), ("biClrUsed", wintypes.DWORD),
                ("biClrImportant", wintypes.DWORD)]


def shot(hwnd, path):
    from PIL import Image
    r = win32gui.GetWindowRect(hwnd)
    w, h = r[2] - r[0], r[3] - r[1]
    hdc = user32.GetDC(hwnd)
    mem = gdi32.CreateCompatibleDC(hdc)
    bmp = gdi32.CreateCompatibleBitmap(hdc, w, h)
    gdi32.SelectObject(mem, bmp)
    ok = user32.PrintWindow(hwnd, mem, 2)  # PW_RENDERFULLCONTENT
    bih = BITMAPINFOHEADER()
    bih.biSize = ctypes.sizeof(BITMAPINFOHEADER)
    bih.biWidth, bih.biHeight, bih.biPlanes, bih.biBitCount = w, -h, 1, 32
    buf = ctypes.create_string_buffer(w * h * 4)
    gdi32.GetDIBits(mem, bmp, 0, h, buf, ctypes.byref(bih), 0)
    gdi32.DeleteObject(bmp)
    gdi32.DeleteDC(mem)
    user32.ReleaseDC(hwnd, hdc)
    Image.frombuffer("RGBA", (w, h), buf, "raw", "BGRA", 0, 1).convert("RGB").save(path)
    print("shot", path, "ok" if ok else "PrintWindow 返回 0")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--typed", action="store_true", help="先填用户名/密码（走真实核心请求路径）")
    ap.add_argument("--clicks", type=int, default=40)
    ap.add_argument("--gap", type=float, default=0.05)
    ap.add_argument("--attach", action="store_true", help="附着到已在运行的实例，不自起沙箱")
    args = ap.parse_args()

    proc = None
    if args.attach:
        hwnd = find_window()
    else:
        hwnd = wait_window(2.0)
        if hwnd:
            print("已有客户端窗口，为避免误点别人，退出。要附着请加 --attach")
            return 0
        E.DEBUG_PORT = E.free_port()  # 自起实例开调试端口，按钮位置才能问页面要
        proc = E.start_app(hidden=False, port=E.free_port())
        print(f"自起沙箱实例 pid={proc.pid}（临时用户目录，跑完即删）")
        hwnd = wait_window(40.0)
        if not hwnd:
            E.stop_app(proc)
            raise SystemExit("自起实例也没等到窗口，先看 " + str(E.LOG_FILE))
    cdp = None
    if not args.attach:
        cdp = E.attach_cdp(proc)  # 只有自起实例才开了调试端口，用来量按钮的真实位置
    if not raise_hard(hwnd):
        fg = win32gui.GetForegroundWindow()
        print(f"置顶失败：前台仍是 {win32gui.GetWindowText(fg)!r}。SendInput 打的是屏幕坐标，"
              f"窗口被盖住就会点空，本轮结果不可信（退出码 2）")
        if proc is not None:
            E.stop_app(proc)
        return 2
    time.sleep(0.5)
    print(f"hwnd={hwnd:#x} client={win32gui.GetClientRect(hwnd)} responsive={responsive(hwnd)} "
          f"cdp={'有' if cdp else '无'}")
    try:
        return run_storm(hwnd, cdp, args)
    finally:
        if proc is not None:
            # 自己起的实例必须自己收掉，否则下一轮会被当成“已有客户端在跑”而唤回旧窗口
            E.stop_app(proc)


def spot(hwnd, cdp, selector: str, fallback):
    """元素中心（客户区坐标）。优先问页面，量不到才退回人工标定的像素。"""
    if cdp is not None:
        try:
            pos = element_center(cdp, selector)
            if pos:
                return pos
        except Exception as exc:  # noqa: BLE001  CDP 只是量位置，挂了不该让整个测试中断
            print("量位置失败，用备用坐标：", exc)
    return fallback


def run_storm(hwnd, cdp, args) -> int:
    tag = "typed" if args.typed else "empty"
    shots = Path(tempfile.gettempdir())

    if args.typed:
        click(hwnd, *spot(hwnd, cdp, "#login-user", (584, 336)))
        type_text("stormer")
        click(hwnd, *spot(hwnd, cdp, "#login-pass", (584, 410)))
        type_text("Passw0rd!")
        time.sleep(0.3)
        shot(hwnd, str(shots / f"tunp2p_storm_{tag}_prefill.png"))

    if not responsive(hwnd):
        print("点击前窗口就已无响应，先排查启动")
        return 1

    # 页面上挂个计数器：真鼠标只有真的落在按钮上才会让 DOM 收到 click，
    # 光看“点下去了”不算数——窗口被盖住时照样发得出 SendInput。
    if cdp is not None:
        cdp.js("window.__stormHits = 0; document.getElementById('login-submit')"
               ".addEventListener('click', () => window.__stormHits++);")

    hangs = 0
    landed = 0
    t0 = time.perf_counter()
    for i in range(args.clicks):
        if i % 10 == 0:
            raise_hard(hwnd)
        if click(hwnd, *spot(hwnd, cdp, "#login-submit", (592, 518)), strict=False):
            landed += 1
        time.sleep(args.gap)
        if i % 10 == 9:
            alive = responsive(hwnd)
            hangs += 0 if alive else 1
            print(f"  click {i+1:3d}  responsive={alive}  t={time.perf_counter()-t0:.1f}s")
    storm_s = time.perf_counter() - t0
    print(f"狂点 {args.clicks} 次耗时 {storm_s:.1f}s")

    # 关键判据：停下来 2 秒后按钮必须恢复可点，且窗口仍能响应
    time.sleep(2.0)
    after = responsive(hwnd)
    print("停手 2s 后 responsive:", after)
    shot(hwnd, str(shots / f"tunp2p_storm_{tag}_after.png"))

    # 再按一次回车走表单提交，确认交互仍然活着
    type_text("\r")
    time.sleep(1.2)
    print("再次提交后 responsive:", responsive(hwnd))
    shot(hwnd, str(shots / f"tunp2p_storm_{tag}_final.png"))

    hits = cdp.js("window.__stormHits") if cdp is not None else None
    enabled = cdp.js("document.getElementById('login-submit').disabled === false") if cdp is not None else True
    print(f"实际落在我们窗口上的点击: {landed}/{args.clicks}，按钮收到 DOM click: {hits}/{args.clicks}")
    print(f"HANGS={hangs} storm={storm_s:.1f}s responsive_after={after} 结束后按钮可用={enabled}")
    if hangs or not after or not enabled:
        return 1
    if hits is not None and hits < args.clicks * 0.9:
        print("点击没能落到按钮上：窗口没在前台或被别的窗口挡住，本轮结果不可信")
        return 1
    return 0 if landed >= args.clicks * 0.9 else 1


if __name__ == "__main__":
    sys.exit(main())
