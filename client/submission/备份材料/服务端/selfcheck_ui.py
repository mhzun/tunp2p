"""用无头 Edge（和运维浏览器同一族内核）真点一遍 TunP2P 管理后台。

跑法（Windows：本机起一个文件存储的服务端，不碰数据库也不碰线上）：
    python deploy/selfcheck_ui.py
它自己建号、开内联弹窗改名、改自己的口令并确认旧令牌失效，跑完清掉临时服务与目录。
为什么值得存在：接口用 curl 全绿，也照样漏过"页面用 GET 取验证码、服务端只注册 POST"这种错——
只有真浏览器会立刻撞上来。没装 Edge 的机器打 SKIP 退出，不会假报通过。
"""
import base64
import http.client
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path

CLIENT_REPO = os.environ.get("TUNP2P_CLIENT_REPO", str(Path(__file__).resolve().parents[2] / "P2P Tools"))
sys.path.insert(0, CLIENT_REPO)
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
import tunp2p_e2e as E  # noqa: E402  复用它的 CDP 客户端与进程树清理

SRV = Path(r"G:\File\Project\P2P Tools Server\dist\tunp2p-server-windows-amd64.exe")
DATA = Path(tempfile.mkdtemp(prefix="uicheck_"))
ADMIN_PORT = int(os.environ.get("TUNP2P_UI_ADMIN_PORT", "19151"))
SIGNAL_PORT = int(os.environ.get("TUNP2P_UI_SIGNAL_PORT", "19152"))
DBG_PORT = int(os.environ.get("TUNP2P_UI_CDP_PORT", "19153"))
ADMIN = f"http://127.0.0.1:{ADMIN_PORT}"
results = []


def check(name, cond, detail=""):
    ok = bool(cond)
    results.append((name, ok))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""), flush=True)


srv = subprocess.Popen([str(SRV), "-listen", f"127.0.0.1:{SIGNAL_PORT}",
                        "-admin-listen", f"127.0.0.1:{ADMIN_PORT}", "-data", str(DATA),
                        "-owner-user", "demoowner", "-owner-password", "demoowner"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
time.sleep(1.2)

# 无头 Edge：独立 user-data-dir，绝不干扰桌面上正在用的浏览器
edge = next((p for p in [r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                         r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"] if Path(p).is_file()), None)
if not edge:
    print("SKIP  没找到 Edge：这台机器做不了浏览器级验证（接口级用 deploy/selfcheck.py）")
    sys.exit(0)
prof = Path(tempfile.mkdtemp(prefix="edge_uicheck_"))
browser = subprocess.Popen([edge, "--headless=new", f"--remote-debugging-port={DBG_PORT}",
                            f"--user-data-dir={prof}", "--no-first-run", "--disable-gpu", "about:blank"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def cdp_http(method, path):
    conn = http.client.HTTPConnection("127.0.0.1", DBG_PORT, timeout=5)
    conn.request(method, path)
    r = conn.getresponse()
    body = r.read().decode("utf-8", "replace")
    conn.close()
    return json.loads(body) if body.strip().startswith(("[", "{")) else body


target = None
for _ in range(40):
    try:
        # 新版 Chromium 的 /json/new 要 PUT；先列一下，没有就开一个
        pages = [t for t in cdp_http("GET", "/json/list") if t.get("type") == "page"]
        if pages:
            target = pages[0]
            break
    except Exception:  # noqa: BLE001  端口还没起来
        pass
    time.sleep(0.4)
if not target:
    raise SystemExit("Edge 调试端口没起来")

cdp = E.Cdp(target["webSocketDebuggerUrl"])
cdp.call("Page.enable")
# 在文档创建前挂上异常收集器，否则“页面上没报错”这条断言等于没测
cdp.call("Page.addScriptToEvaluateOnNewDocument",
         source="window.__errs=[];addEventListener('error',e=>window.__errs.push(String(e.message)));"
                "addEventListener('unhandledrejection',e=>window.__errs.push('rejection:'+String(e.reason)));"
                "window.__calls=[];const f=window.fetch;window.fetch=function(u,o){window.__calls.push(String(u).replace(location.origin,'')+(o&&o.method?':'+o.method:''));return f.apply(this,arguments)};")
cdp.call("Runtime.enable")


def js(expr, timeout=30):
    return cdp.js(expr, timeout=timeout)


cdp.call("Log.enable")
events = []
cdp.call("Page.navigate", url=ADMIN + "/")
deadline = time.time() + 3.0
while time.time() < deadline:          # 把导航后前几秒的日志/异常全收下来
    cdp.poll(0.2)
    events.extend(E.EVENTS[-3:])
    E.EVENTS.clear()
print("  页面日志：", json.dumps(events, ensure_ascii=False)[:600])

check("页面加载并跑起了脚本（登录卡片可见）",
      js("!!document.getElementById('login') && !document.getElementById('login').hidden"))
probe = js("""(async () => {
  const r = await fetch('/api/v1/console/captcha', { method: 'POST' });
  const j = await r.json();
  return { status: r.status, ok: !!j.ok, src: document.getElementById('captcha').getAttribute('src'), errs: window.__errs };
})()""")
print("  调试：", json.dumps(probe, ensure_ascii=False)[:260])
syn = js(r"""(async () => {
  const html = await (await fetch('/')).text();
  const blocks = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map(m => m[1]);
  const out = [];
  blocks.forEach((b, i) => { try { new Function(b); } catch (e) { out.push(i + ': ' + String(e).slice(0, 160)); } });
  return { scripts: blocks.length, bad: out, bytes: html.length };
})()""")
print("  语法自检：", json.dumps(syn, ensure_ascii=False)[:400])
print("  当前文档：", json.dumps(js("""({ bytes: document.documentElement.outerHTML.length,
    hasAPI: document.documentElement.outerHTML.includes('var API'),
    hasAsk: document.documentElement.outerHTML.includes('function ask('),
    href: location.href, ready: document.readyState,
    captcha: !!document.getElementById('captcha'),
    src: document.getElementById('captcha') ? document.getElementById('captcha').src.slice(0, 30) : null })"""),
      ensure_ascii=False)[:400])
js("document.getElementById('captcha').click(); 1")
time.sleep(0.8)
print("  点击后 src:", str(js("document.getElementById('captcha').getAttribute('src')"))[:60],
      "| 有脚本异常:", js("window.__errs.length"), js("window.__errs")[:1])
check("验证码图片由脚本自己换上了（src 是 data-uri）",
      js("document.getElementById('captcha').src.startsWith('data:image/svg+xml;base64,')"))
check("脚本把题目 id 挂到了元素上",
      js("!!document.getElementById('captcha').getAttribute('data-id')"))

# 在页面里把题解出来：和运维用眼睛看到的是同一道题
solved = js(r"""(() => {
  const src = document.getElementById('captcha').src;
  const svg = atob(src.split(",")[1]);
  const g = [...svg.matchAll(/>([^<>])<\\/text>/g)].map(m => m[1]).join("");
  const m = g.match(/(\\d+)([+-])(\\d+)=(\\?)/);
  return m ? { expr: g, ans: String(+m[1] + (m[2] === "+" ? 1 : -1) * +m[3]) } : null;
})()""")
check("页面里的题面可解", solved and solved.get("ans"), json.dumps(solved)[:80])

js("""(() => {
  document.getElementById('li-user').value = 'Mhzun';
  document.getElementById('li-pass').value = 'demoowner';
  document.getElementById('li-captcha').value = %s;
  document.getElementById('login-form').dispatchEvent(new Event('submit', {cancelable:true, bubbles:true}));
  return 1;
})()""" % json.dumps(solved["ans"]))
time.sleep(1.5)

check("点登录后切到了仪表盘", js("document.getElementById('app').hidden === false && document.getElementById('login').hidden === true"))
check("顶栏运行时芯片有内容", (lambda t: "协议" in t and "版本" in t)(js("document.getElementById('chips').innerText").replace("\n", " ")),
      js("document.getElementById('chips').innerText.replace(/\\n/g,' ')")[:90])
check("短初始口令的提醒横幅挂出来了", js("document.getElementById('warn-box').innerText.includes('初始')"),
      js("document.getElementById('warn-box').innerText")[:80])
check("实时页：没有连接时给出空态而不是空表",
      js("document.getElementById('sessions').innerText.includes('没有')"), js("document.getElementById('sessions').innerText")[:60])

# 切到账号页并建一个号（走页面的表单，不是接口）
js("""(() => { document.querySelector('.tab[data-view="accounts"]').click();
  document.getElementById('na-user').value = 'uicheck01';
  document.getElementById('na-pass').value = 'UiTest#2026';
  document.getElementById('na-nick').value = '界面验证';
  document.getElementById('new-form').dispatchEvent(new Event('submit', {cancelable:true,bubbles:true}));
  return 1; })()""")
time.sleep(1.2)
print("  建号调试：", json.dumps(js("""({ msg: document.getElementById('new-msg').innerText.slice(0,40),
    calls: window.__calls.filter(c => c.includes('accounts')) })"""), ensure_ascii=False)[:300])
rows = js("document.querySelectorAll('#accounts table > tbody > tr, #accounts table > tr').length")
check("建号后账号表出现了新行", isinstance(rows, int) and rows >= 2, f"行数={rows}")

# 内联弹窗：改昵称（不是 window.prompt，浏览器拦不住）
js("""(() => {
  const tr = [...document.querySelectorAll('#accounts table > tbody > tr, #accounts table > tr')].find(r => r.innerText.includes('uicheck01'));
  if (!tr) return 'no-row';
  [...tr.querySelectorAll('button')].find(b => b.textContent === '昵称').click();
  return !document.getElementById('modal').hidden;
})()""")
time.sleep(0.4)
check("改昵称走的是页内弹窗", js("!document.getElementById('modal').hidden"), js("document.getElementById('md-title').innerText")[:40])
js("""(() => { const i = document.getElementById('md-input'); i.value = '改过名';
  document.getElementById('md-ok').click(); return 1; })()""")
time.sleep(1.0)
check("弹窗确认后表格里出现了新昵称", js("document.getElementById('accounts').innerText.includes('改过名')"),
      js("(document.getElementById('accounts').innerText.match(/改名了|阿?豪|界面验证/)||[]).join('|')")[:60])

# 设置页：改自己的口令（会踢掉当前会话，放最后）
js("""(() => { document.querySelector('.tab[data-view="settings"]').click();
  document.getElementById('pw-old').value = 'demoowner';
  document.getElementById('pw-new').value = 'Mhzun#2026-new';
  document.getElementById('pwd-form').dispatchEvent(new Event('submit', {cancelable:true,bubbles:true}));
  return 1; })()""")
time.sleep(1.5)
check("改完口令被送回登录页（旧令牌失效）", js("document.getElementById('login').hidden === false"),
      js("document.getElementById('pwd-msg').innerText")[:70])
errs = js("window.__errs || []")
check("整个过程页面没有未捕获异常", not errs, str(errs)[:200])

for p in (browser, srv):
    p.terminate()
    try:
        p.wait(timeout=10)
    except Exception:  # noqa: BLE001
        p.kill()
E.kill_tree(srv.pid)
import shutil
shutil.rmtree(DATA, ignore_errors=True)
shutil.rmtree(prof, ignore_errors=True)

failed = [n for n, ok in results if not ok]
print(f"\n{len(results) - len(failed)}/{len(results)} 通过")
if failed:
    print("失败：" + "、".join(failed))
