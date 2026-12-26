"""抓参赛用的真实界面截图。

本地起一个文件存储的服务端（不碰线上库、不用任何真实口令），再让成品客户端真登录、
真建房，用 CDP 截图。后台管理页另起一个无头 Edge 真登录一遍。所有临时账号随机生成，
截图里不会出现任何真实凭据。用完把进程和临时目录清干净。
"""
from __future__ import annotations

import base64
import http.client
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import tunp2p_e2e as E  # noqa: E402

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = E.ROOT
OUT = ROOT / "submission" / "screenshots"
SERVER_EXE = Path(r"G:\File\Project\P2P Tools Server\dist\tunp2p-server-windows-amd64.exe")
CLIENT_EXE = ROOT / "dist" / "TunP2P.exe"
EDGE = next((p for p in [r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                         r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"]
             if Path(p).is_file()), None)

SHOTS: list[tuple[str, bool, str]] = []
PROCS: list[subprocess.Popen] = []
TMPDIRS: list[Path] = []


def note(name: str, ok: bool, detail: str = "") -> None:
    SHOTS.append((name, bool(ok), detail))
    print(("OK   " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""), flush=True)


def http_json(port: int, path: str, timeout: float = 3.0):
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        c.request("GET", path)
        body = c.getresponse().read().decode("utf-8", "replace")
        c.close()
        return json.loads(body)
    except Exception:  # noqa: BLE001  还没起来是常态
        return None


def wait_http(port: int, path: str, seconds: float = 30.0) -> bool:
    end = time.perf_counter() + seconds
    while time.perf_counter() < end:
        if http_json(port, path) is not None:
            return True
        time.sleep(0.4)
    return False


REDACT_JS = r"""(() => {
  if (!document.getElementById('shot-redact')) {
    const s = document.createElement('style'); s.id = 'shot-redact';
    s.textContent = '.shot-redact{background:#7d8ea3!important;color:transparent!important;'
      + 'border-radius:3px!important;text-shadow:none!important;box-shadow:none!important}';
    document.head.appendChild(s);
  }
  const needles = window.__redactNeedles || [];
  const ipRe = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
  const privateIp = (t) => /^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|0\.0\.0\.0)/.test(t);
  const apply = () => {
    let n = 0;
    document.querySelectorAll('dd,code,span,td,div,b,li,p,input').forEach((el) => {
      if (el.children.length) return;
      const t = (el.value || el.textContent || '').trim();
      if (!t || t.length > 90) return;
      const ips = (t.match(ipRe) || []).filter((x) => !privateIp(x));
      if (ips.length || /:\\Users\\/.test(t) || needles.some((x) => x && t.includes(x))) {
        el.classList.add('shot-redact'); n++;
      }
    });
    return n;
  };
  // 界面每秒重绘会把打码类名冲掉，所以挂一个观察器在每次 DOM 变动后补回去
  if (!window.__redactObserver) {
    window.__redactObserver = new MutationObserver(() => { apply(); });
    window.__redactObserver.observe(document.body, { childList: true, subtree: true, characterData: true });
  }
  return apply();
})()"""


def save_shot(cdp: E.Cdp, name: str) -> bool:
    # 这些图要公开发布：公网 IP、内网 IP、机器名和 C:\Users\<账号> 一律先遮掉
    try:
        cdp.js(REDACT_JS, timeout=15)
    except Exception:  # noqa: BLE001  遮不掉就不该发这张图
        note(f"截图 {name}", False, "打码失败，跳过以免泄露公网地址")
        return False
    try:
        r = cdp.call("Page.captureScreenshot", timeout=40, format="png", captureBeyondViewport=False)
        data = base64.b64decode((r or {}).get("data", ""))
    except Exception as exc:  # noqa: BLE001
        note(f"截图 {name}", False, f"{type(exc).__name__}: {exc}")
        return False
    if len(data) < 8000:
        note(f"截图 {name}", False, f"只有 {len(data)} 字节，多半是白屏")
        return False
    (OUT / f"{name}.png").write_bytes(data)
    note(f"截图 {name}", True, f"{len(data) // 1024} KB")
    return True


def set_viewport(cdp: E.Cdp, w: int = 1280, h: int = 860, scale: float = 1.5) -> None:
    cdp.call("Emulation.setDeviceMetricsOverride", width=w, height=h,
             deviceScaleFactor=scale, mobile=False)


def go_view(cdp: E.Cdp, view: str) -> None:
    E.tap(cdp, f'[data-view="{view}"]', f"切到 {view}")
    E.settle(700)


# --------------------------------------------------------------------------
# 客户端
# --------------------------------------------------------------------------

def client_shots() -> None:
    if not CLIENT_EXE.is_file():
        note("成品客户端存在", False, str(CLIENT_EXE))
        return
    if not SERVER_EXE.is_file():
        note("本地服务端存在", False, str(SERVER_EXE))
        return

    sport, aport, cport = E.free_port(), E.free_port(), E.free_port()
    while aport in (sport, cport) or cport == sport:
        cport = E.free_port()
    data = Path(tempfile.mkdtemp(prefix="tunp2p_shots_srv_"))
    TMPDIRS.append(data)
    user = "demo" + secrets.token_hex(2)
    password = secrets.token_urlsafe(18)

    srv = subprocess.Popen(  # noqa: S603
        [str(SERVER_EXE), "-listen", f"127.0.0.1:{sport}", "-admin-listen", f"127.0.0.1:{aport}",
         "-data", str(data), "-owner-user", user, "-owner-password", password],
        stdout=subprocess.DEVNULL, stderr=open(data / "server.log", "wb"),  # noqa: SIM115
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    PROCS.append(srv)
    if not wait_http(sport, "/healthz"):
        note("本地服务端起来了", False, (data / "server.log").read_text("utf-8", "replace")[-400:])
        return
    note("本地服务端起来了", True, f"signal={sport} admin={aport} backend=file")

    # 客户端的核心读 %APPDATA%\TunP2P\config.json；明文 ws 只能在这里声明，
    # 所以必须在进程启动前把沙箱和这份配置写好。
    sandbox = Path(tempfile.mkdtemp(prefix="tunp2p_shots_app_"))
    TMPDIRS.append(sandbox)
    (sandbox / "Roaming" / "TunP2P").mkdir(parents=True, exist_ok=True)
    (sandbox / "Local").mkdir(parents=True, exist_ok=True)
    (sandbox / "Roaming" / "TunP2P" / "config.json").write_text(
        json.dumps({"server": f"127.0.0.1:{sport}", "signal_scheme": "ws"}, ensure_ascii=False), "utf-8")

    env = dict(os.environ)
    env["APPDATA"] = str(sandbox / "Roaming")
    env["LOCALAPPDATA"] = str(sandbox / "Local")
    env["TUNP2P_DEBUG_PORT"] = str(E.free_port())
    env["TUNP2P_INSTANCE_TAG"] = f"shots{os.getpid()}"
    E.DEBUG_PORT = int(env["TUNP2P_DEBUG_PORT"])
    E.SANDBOX = sandbox
    E.PORT = cport
    log = sandbox / "shell.log"
    proc = subprocess.Popen(  # noqa: S603
        [str(CLIENT_EXE), "--no-elevate", f"--port={cport}"], cwd=str(ROOT), env=env,
        stdout=subprocess.DEVNULL, stderr=open(log, "wb"))  # noqa: SIM115
    PROCS.append(proc)
    E.PROC = proc

    cdp = E.attach_cdp(proc, seconds=120)
    if cdp is None:
        note("连上客户端页面", False, log.read_text("utf-8", "replace")[-400:])
        return
    E.CDP = cdp
    note("连上客户端页面", True, f"debug={E.DEBUG_PORT}")
    set_viewport(cdp)
    ready = E.poll_js(cdp, "!!(window.pywebview && window.pywebview.api "
                           "&& Object.keys(window.pywebview.api).length > 3 && window.TunP2P "
                           "&& TunP2P.api && TunP2P.api.meta)", 120, 1.0)
    if not ready:
        note("外壳桥接注入完成", False, E.shell_diag(cdp))
        return
    note("外壳桥接注入完成", True)
    # 探针：记录每次 POST 的真实返回，建房弹窗若没关就能看出是超时还是别的原因
    cdp.js("""(() => {
      const orig = TunP2P.api.post.bind(TunP2P.api);
      window.__posts = [];
      TunP2P.api.post = async (...a) => {
        const t0 = performance.now();
        const r = await orig(...a);
        window.__posts.push({ path: a[0], ok: !!(r && r.ok),
          err: r && r.error ? r.error.message : null, ms: Math.round(performance.now() - t0) });
        return r;
      };
      return 1; })()""")
    E.poll_js(cdp, "TunP2P.store.core.state === 'ready'", 60, 1.0)
    E.settle(1200)

    save_shot(cdp, "01-登录页")

    cdp.js("(()=>{const u=document.getElementById('login-user');"
           "u.value=%s;u.dispatchEvent(new Event('input',{bubbles:true}));"
           "const p=document.getElementById('login-pass');"
           "p.value=%s;p.dispatchEvent(new Event('input',{bubbles:true}));})()"
           % (json.dumps(user), json.dumps(password)))
    E.settle(300)
    E.tap(cdp, "#login-submit", "登录按钮")
    logged = E.poll_js(cdp, "document.getElementById('login').hidden === true "
                            "&& document.getElementById('app').hidden === false", 60, 1.0)
    note("真登录成功（本地服务端）", bool(logged),
         "" if logged else str(E.safe_js(cdp, "document.getElementById('login-error').innerText")))
    if not logged:
        return
    E.settle(1500)
    # 打码用的敏感串取自核心自己报的本机信息，不猜
    needles = cdp.js("""(async () => {
      const r = await TunP2P.api.get('/api/info', 8);
      const i = (r && r.data) || {};
      const st = TunP2P.store.status || {};
      window.__redactNeedles = [i.public_ip, i.local_ip, i.hostname, st.nickname].filter(Boolean);
      return window.__redactNeedles.length;
    })()""")
    note("取到打码用的敏感串", bool(needles), f"{needles} 项")
    save_shot(cdp, "02-连接页-未建房")

    E.tap(cdp, '[data-act="create"]', "创建房间按钮")
    modal_up = E.poll_js(cdp, "!!document.querySelector('.modal input[data-k=name]')", 15, 0.4)
    note("创建房间弹窗打开", bool(modal_up))
    if modal_up:
        save_shot(cdp, "03-创建房间弹窗")
        cdp.js("(()=>{const e=document.querySelector('.modal input[data-k=name]');"
               "e.value='周五联机';e.dispatchEvent(new Event('input',{bubbles:true}));})()")
        E.settle(250)
        click_at = time.perf_counter()
        cdp.js("(()=>{const b=[...document.querySelectorAll('.modal footer .btn')]"
               ".find(x=>x.textContent.trim()==='创建'); if(b) b.click();})()")
    joined = E.poll_js(cdp, "!!(TunP2P.store.status && TunP2P.store.status.room_id)", 75, 1.0)
    note("真建房成功", bool(joined),
         str(E.safe_js(cdp, "JSON.stringify({state:TunP2P.store.status.state,"
                            "room:TunP2P.store.status.room_id,invite:TunP2P.store.status.invite_code,"
                            "tun:TunP2P.store.status.tun_ip})")))
    # 房间建好（WS 推状态）不等于建房的 HTTP 应答已经回到页面：起虚拟网卡要时间。
    # 这里必须等应答真落地，否则会把正常的慢当成“弹窗卡死”。
    answered = E.poll_js(cdp, "window.__posts.some(p=>p.path==='/api/room/create')", 90, 0.5)
    elapsed = time.perf_counter() - click_at if modal_up else 0.0
    note("建房应答回到页面", bool(answered),
         f"{elapsed:.1f}s " + str(E.safe_js(cdp, "JSON.stringify(window.__posts)")))
    invite_up = E.poll_js(cdp, "[...document.querySelectorAll('.modal h3')]"
                               ".some(h=>(h.textContent||'').includes('邀请码'))", 15, 0.4)
    if invite_up:
        E.settle(600)
        save_shot(cdp, "04-邀请码弹窗")
    diag = E.safe_js(cdp, """(() => ({
      posts: window.__posts,
      modals: [...document.querySelectorAll('.modal')].map(m => ({
        title: (m.querySelector('h3')||{}).textContent,
        err: (m.querySelector('[data-slot=err]')||{}).textContent,
        btns: [...m.querySelectorAll('footer .btn')].map(b => b.textContent + (b.disabled ? '(disabled)' : ''))
      }))
    }))()""")
    print("  建房现场：" + json.dumps(diag, ensure_ascii=False)[:600], flush=True)
    stuck = [m for m in (diag or {}).get("modals", []) if "创建房间" in (m.get("title") or "")]
    note("建房后创建弹窗已关闭", not stuck, json.dumps(stuck, ensure_ascii=False)[:300])
    cdp.js("document.querySelectorAll('.modal [data-x]').forEach(b=>b.click()); 1")
    E.settle(600)
    save_shot(cdp, "05-连接页-已建房")

    go_view(cdp, "members")
    save_shot(cdp, "06-成员与聊天")
    go_view(cdp, "files")
    save_shot(cdp, "07-文件共享")
    go_view(cdp, "games")
    save_shot(cdp, "08-游戏预设")
    go_view(cdp, "settings")
    save_shot(cdp, "09-设置")

    go_view(cdp, "connect")
    E.settle(400)
    E.tap(cdp, '[data-act="diag"]', "一键诊断按钮")
    E.poll_js(cdp, "document.querySelectorAll('.diag .diag-item').length > 0", 20, 0.4)
    E.settle(900)
    save_shot(cdp, "10-诊断-进行中")
    done = E.poll_js(cdp, "document.querySelectorAll('.diag .mark-pending').length === 0 "
                          "&& document.querySelectorAll('.diag .diag-item').length > 0", 90, 1.0)
    note("诊断跑完（流式逐行填）", bool(done),
         str(E.safe_js(cdp, "document.querySelectorAll('.diag .diag-item').length")) + " 行")
    E.settle(600)
    save_shot(cdp, "11-诊断-结果")

    errs = E.harvest()
    note("客户端前端零报错", not errs, " ⟶ ".join(errs)[:400])

    # 趁客户端还在房间里抓后台：实时页要能看到一条真在线的会话，空表没有说服力
    admin_shots(aport, user, password)

    E.tap(cdp, '[data-act="leave"]', "离开房间按钮")
    E.settle(1500)


# --------------------------------------------------------------------------
# 后台管理页（无头 Edge 真登录）
# --------------------------------------------------------------------------

def admin_shots(aport: int, user: str, password: str) -> None:
    if not EDGE:
        note("找到 Edge", False, "两个常见安装路径都没有 msedge.exe")
        return
    prof = Path(tempfile.mkdtemp(prefix="tunp2p_shots_edge_"))
    TMPDIRS.append(prof)
    dport = E.free_port()
    browser = subprocess.Popen(  # noqa: S603
        [EDGE, "--headless=new", f"--remote-debugging-port={dport}", f"--user-data-dir={prof}",
         "--no-first-run", "--no-default-browser-check", "--disable-gpu", "--hide-scrollbars",
         f"--window-size=1440,960", "about:blank"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    PROCS.append(browser)

    cdp = None
    end = time.perf_counter() + 40
    while time.perf_counter() < end:
        try:
            c = http.client.HTTPConnection("127.0.0.1", dport, timeout=2)
            c.request("GET", "/json/list")
            targets = json.loads(c.getresponse().read().decode("utf-8", "replace"))
            c.close()
            page = next((t for t in targets if t.get("type") == "page"), None)
            if page:
                cdp = E.Cdp(page["webSocketDebuggerUrl"])
                cdp.call("Runtime.enable")
                cdp.call("Page.enable")
                break
        except Exception:  # noqa: BLE001
            pass
        time.sleep(0.5)
    if cdp is None:
        note("连上无头 Edge", False)
        return
    note("连上无头 Edge", True)
    cdp.call("Emulation.setDeviceMetricsOverride", width=1440, height=960,
             deviceScaleFactor=1.5, mobile=False)
    cdp.call("Page.navigate", url=f"http://127.0.0.1:{aport}/")
    if not E.poll_js(cdp, "!!document.querySelector('input')", 30, 0.5):
        note("后台登录页加载", False)
        return
    E.settle(1200)
    note("后台登录页加载", True)
    save_shot(cdp, "12-后台登录页-人机验证")

    fields = cdp.js("[...document.querySelectorAll('input')].map(i=>({id:i.id,type:i.type}))")
    print("  后台输入框：" + json.dumps(fields, ensure_ascii=False), flush=True)
    # 题面每个字符是单独一个旋转过的 <text>，按 x 递增顺序拼回来就是运维用眼睛看到的算式
    solved = cdp.js(r"""(() => {
      const el = document.getElementById('captcha');
      if (!el || !el.src.startsWith('data:image/svg+xml;base64,')) return null;
      const svg = atob(el.src.split(',')[1]);
      const g = [...svg.matchAll(/>([^<>])<\/text>/g)].map(m => m[1]).join('');
      const m = g.match(/(\d+)([+-])(\d+)=\?/);
      return m ? { expr: g, ans: String(+m[1] + (m[2] === '+' ? 1 : -1) * +m[3]) } : null;
    })()""")
    note("后台验证码题面可解", bool(solved and solved.get("ans")), json.dumps(solved, ensure_ascii=False))
    if not solved:
        return
    cdp.js("""(() => {
      document.getElementById('li-user').value = %s;
      document.getElementById('li-pass').value = %s;
      document.getElementById('li-captcha').value = %s;
      document.getElementById('login-form').dispatchEvent(new Event('submit', {cancelable:true, bubbles:true}));
      return 1; })()""" % (json.dumps(user), json.dumps(password), json.dumps(solved["ans"])))
    inside = E.poll_js(cdp, "document.getElementById('app').hidden === false "
                            "&& document.getElementById('login').hidden === true", 30, 0.8)
    note("后台真登录成功", bool(inside),
         "" if inside else str(E.safe_js(cdp, "document.getElementById('li-msg').innerText")))
    if not inside:
        return
    E.settle(2500)
    save_shot(cdp, "13-后台实时状态")

    for view, name in [("accounts", "14-后台账号管理"), ("settings", "15-后台设置")]:
        hit = cdp.js("(()=>{const e=document.querySelector('.tab[data-view=%s]');"
                     "if(!e) return false; e.click(); return true;})()" % json.dumps(view))
        if hit:
            E.settle(1600)
            save_shot(cdp, name)
        else:
            note(f"截图 {name}", False, f"没找到 tab {view}")


def cleanup() -> None:
    for p in reversed(PROCS):
        try:
            if p.poll() is None:
                E.kill_tree(p.pid)
        except Exception:  # noqa: BLE001
            try:
                p.terminate()
            except Exception:  # noqa: BLE001
                pass
    for d in TMPDIRS:
        shutil.rmtree(d, ignore_errors=True)


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    try:
        client_shots()
    finally:
        cleanup()
    failed = [n for n, ok, _ in SHOTS if not ok]
    print(f"\n截图 {len(SHOTS) - len(failed)}/{len(SHOTS)} 成功 → {OUT}", flush=True)
    if failed:
        print("失败：" + "、".join(failed), flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())