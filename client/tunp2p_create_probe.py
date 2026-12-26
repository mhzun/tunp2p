"""量「创建房间」到底慢在哪：直接对核心发 POST，旁边每秒打印状态迁移。

不起外壳、不起浏览器，排除桥接因素；核心日志留在临时目录里供对照。
"""
from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import tunp2p_e2e as E  # noqa: E402
import launcher as L  # noqa: E402

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = E.ROOT
SERVER_EXE = Path(r"G:\File\Project\P2P Tools Server\dist\tunp2p-server-windows-amd64.exe")
CORE_EXE = ROOT / "tunp2p-core.exe"


def main() -> None:
    sport, cport = E.free_port(), E.free_port()
    data = Path(tempfile.mkdtemp(prefix="tunp2p_probe_srv_"))
    sandbox = Path(tempfile.mkdtemp(prefix="tunp2p_probe_app_"))
    (sandbox / "Roaming" / "TunP2P").mkdir(parents=True)
    (sandbox / "Roaming" / "TunP2P" / "config.json").write_text(
        json.dumps({"server": f"127.0.0.1:{sport}", "signal_scheme": "ws",
                    **({"dns": {"enabled": False}} if "--no-dns" in sys.argv else {})}), "utf-8")
    user, password = "probe" + secrets.token_hex(2), secrets.token_urlsafe(12)
    token = secrets.token_urlsafe(24)

    srv = subprocess.Popen(
        [str(SERVER_EXE), "-listen", f"127.0.0.1:{sport}", "-admin-listen", f"127.0.0.1:{E.free_port()}",
         "-data", str(data), "-owner-user", user, "-owner-password", password],
        stdout=subprocess.DEVNULL, stderr=open(data / "server.log", "wb"),
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    env = dict(os.environ)
    env["APPDATA"] = str(sandbox / "Roaming")
    env["LOCALAPPDATA"] = str(sandbox / "Local")
    core_log = open(sandbox / "core.log", "wb")
    core = subprocess.Popen(
        [str(CORE_EXE), "--listen", f"127.0.0.1:{cport}", "--core-token", token,
         "--data-dir", str(sandbox / "core"), "--parent-pid", str(os.getpid())],
        cwd=str(ROOT), env=env, stdout=core_log, stderr=subprocess.STDOUT,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    client = L.CoreClient(cport, token)
    t_start = time.perf_counter()

    def ts() -> str:
        return f"{time.perf_counter() - t_start:6.1f}s"

    stop = threading.Event()

    def watch() -> None:
        last = None
        while not stop.is_set():
            r = client.call("GET", "/api/status", None, 3)
            d = (r or {}).get("data") or {}
            key = (d.get("state"), d.get("room_id"))
            if key != last:
                print(f"  {ts()} status state={key[0]} room={key[1]}", flush=True)
                last = key
            stop.wait(0.5)

    try:
        for _ in range(60):
            if client.call("GET", "/healthz", None, 2).get("ok"):
                break
            time.sleep(0.5)
        r = client.call("POST", "/api/auth/login",
                        {"server": f"127.0.0.1:{sport}", "username": user, "password": password}, 15)
        print(f"{ts()} login ok={r.get('ok')}", flush=True)
        th = threading.Thread(target=watch, daemon=True)
        th.start()
        t0 = time.perf_counter()
        r = client.call("POST", "/api/room/create",
                        {"name": "探针房", "subnet": "10.77.77.0/24", "psk": "0" * 64,
                         "max_members": 8, "allow_relay": True, "transport": "udp",
                         "readonly_share": False}, 120)
        print(f"{ts()} CREATE 返回 ok={r.get('ok')} 耗时={time.perf_counter() - t0:.1f}s "
              f"err={(r.get('error') or {}).get('message')}", flush=True)
        stop.set()
        th.join(2)
        client.call("POST", "/api/room/leave", {}, 30)
    finally:
        stop.set()
        E.kill_tree(core.pid)
        E.kill_tree(srv.pid)
        core_log.close()
        print("--- core.log 尾巴 ---", flush=True)
        print((sandbox / "core.log").read_text("utf-8", "replace")[-2500:], flush=True)
        print(f"沙箱留在 {sandbox}", flush=True)


if __name__ == "__main__":
    main()