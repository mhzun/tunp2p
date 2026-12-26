"""验证 /admin/ 挂载：本地起一个“剥前缀”的反代，模拟 1panel/nginx 的 location /admin/ 行为。

如果这一步过不了，文档里那段 nginx 片段就是害你踩坑的东西，所以先自己撞一遍。
"""
import http.client
import json
import re
import subprocess
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, r"G:\File\Project\P2P Tools")
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
import tunp2p_e2e as E  # noqa: E402

SRV = Path(r"G:\File\Project\P2P Tools Server\dist\tunp2p-server-windows-amd64.exe")
ADMIN, SIGNAL, PROXY, DBG = 19401, 19402, 19403, 19404
import tempfile, shutil
DATA = Path(tempfile.mkdtemp(prefix="prefix_"))
results = []


def check(name, cond, detail=""):
    ok = bool(cond)
    results.append((name, ok))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""), flush=True)


srv = subprocess.Popen([str(SRV), "-listen", f"127.0.0.1:{SIGNAL}", "-admin-listen", f"127.0.0.1:{ADMIN}",
                        "-data", str(DATA), "-owner-user", "demoowner", "-owner-password", "demoowner"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)


class Proxy(BaseHTTPRequestHandler):
    """只做一件事：/admin/xxx → 上游 /xxx，和 nginx 的 proxy_pass 带尾斜杠一样。"""

    def _hop(self):
        path = urllib.parse.urlsplit(self.path).path
        tail = path[len("/admin"):] or "/"
        body = None
        if self.headers.get("Content-Length"):
            body = self.rfile.read(int(self.headers["Content-Length"]))
        conn = http.client.HTTPConnection("127.0.0.1", ADMIN, timeout=20)
        headers = {k: v for k, v in self.headers.items() if k.lower() not in ("host", "connection")}
        conn.request(self.command, tail, body=body, headers=headers)
        res = conn.getresponse()
        payload = res.read()
        self.send_response(res.status, res.reason)
        for k, v in res.getheaders():
            if k.lower() not in ("transfer-encoding", "connection"):
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)
        conn.close()

    do_GET = do_POST = do_DELETE = _hop

    def log_message(self, *a):
        pass


proxy = ThreadingHTTPServer(("127.0.0.1", PROXY), Proxy)
threading.Thread(target=proxy.serve_forever, daemon=True).start()
time.sleep(1.5)

edge = next((p for p in [r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                         r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"] if Path(p).is_file()), None)
prof = Path(tempfile.mkdtemp(prefix="edge_prefix_"))
browser = subprocess.Popen([edge, "--headless=new", f"--remote-debugging-port={DBG}",
                            f"--user-data-dir={prof}", "--no-first-run", "--disable-gpu", "about:blank"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

target = None
for _ in range(40):
    try:
        conn = http.client.HTTPConnection("127.0.0.1", DBG, timeout=2)
        conn.request("GET", "/json/list")
        pages = [t for t in json.loads(conn.getresponse().read()) if t.get("type") == "page"]
        conn.close()
        if pages:
            target = pages[0]
            break
    except Exception:  # noqa: BLE001
        pass
    time.sleep(0.4)
if not target:
    raise SystemExit("Edge 调试端口没起来")

cdp = E.Cdp(target["webSocketDebuggerUrl"])
cdp.call("Page.enable")
cdp.call("Runtime.enable")
errs = []
cdp.call("Page.addScriptToEvaluateOnNewDocument",
         source="window.__errs=[];addEventListener('error',e=>window.__errs.push(String(e.message)));")
base = f"http://127.0.0.1:{PROXY}/admin/"
cdp.call("Page.navigate", url=base)
time.sleep(2.0)


def js(expr, timeout=30):
    return cdp.js(expr, timeout=timeout)


check("页面经 /admin/ 前缀能加载", js("!!document.getElementById('login')"))
check("验证码经过前缀也取到了（不是 404）", js("document.getElementById('captcha').src.startsWith('data:image')"),
      js("document.getElementById('captcha').src.slice(0,24)"))
solved = js(r"""(() => {
  const svg = atob(document.getElementById('captcha').src.split(",")[1]);
  const g = [...svg.matchAll(/>([^<>])<\/text>/g)].map(m => m[1]).join("");
  const m = g.match(/(\d+)([+-])(\d+)=(\?)/);
  return m ? String(+m[1] + (m[2] === "+" ? 1 : -1) * +m[3]) : null;
})()""")
js(f"""(() => {{ document.getElementById('li-user').value='demoowner';
  document.getElementById('li-pass').value='demoowner'; document.getElementById('li-captcha').value={json.dumps(solved)};
  document.getElementById('login-form').dispatchEvent(new Event('submit',{{cancelable:true,bubbles:true}})); return 1; }})()""")
time.sleep(1.6)
check("经前缀登录后进了仪表盘", js("document.getElementById('app').hidden === false"))
check("仪表盘芯片取到了运行时数据", js("document.getElementById('chips').innerText.includes('协议')"),
      js("document.getElementById('chips').innerText.replace(/\\n/g,' ')")[:70])
js("""(() => { document.querySelector('.tab[data-view="accounts"]').click();
  document.getElementById('na-user').value = 'prefix01';
  document.getElementById('na-pass').value = 'Prefix#2026';
  document.getElementById('new-form').dispatchEvent(new Event('submit', {cancelable:true,bubbles:true})); return 1; })()""")
time.sleep(1.4)
check("经前缀建号并渲染进表格",
      js("document.getElementById('accounts').innerText.includes('prefix01')"),
      js("document.getElementById('new-msg').innerText")[:60])
check("全程没有未捕获异常", js("(window.__errs||[]).length === 0"), str(js("window.__errs"))[:160])

for p in (browser, srv):
    p.terminate()
    try:
        p.wait(timeout=10)
    except Exception:  # noqa: BLE001
        p.kill()
proxy.shutdown()
E.kill_tree(srv.pid)
shutil.rmtree(DATA, ignore_errors=True)
shutil.rmtree(prof, ignore_errors=True)
bad = [n for n, ok in results if not ok]
print(f"\n{len(results) - len(bad)}/{len(results)} 通过")
if bad:
    print("失败：" + "、".join(bad))
