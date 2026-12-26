"""校验打包进 exe 的前端、核心二进制与源码一致（避免"改了但没打进包"）。"""
import hashlib
import pathlib
import sys

from PyInstaller.archive.readers import CArchiveReader

ROOT = pathlib.Path(r"G:\File\Project\P2P Tools")
sys.path.insert(0, str(ROOT))

bad: list[str] = []
r = CArchiveReader(str(ROOT / "dist" / "TunP2P.exe"))
names = list(r.toc)
print("归档条目数:", len(names))

for rel in ["assets/views/login.js", "assets/api.js", "assets/app.js", "index.html",
            "assets/ui.js", "assets/views/connect.js"]:
    hit = [n for n in names if n.replace("\\", "/").endswith("frontend/dist/" + rel)]
    if not hit:
        bad.append(f"{rel} 未打包")
        print(f"{rel:26s} NOT EMBEDDED")
        continue
    data = r.extract(hit[0])
    local = (ROOT / "frontend" / "dist" / rel).read_bytes()
    same = hashlib.sha256(data).hexdigest() == hashlib.sha256(local).hexdigest()
    print(f"{rel:26s} embedded={len(data):7d} local={len(local):7d} identical={same}")
    if not same:
        bad.append(f"{rel} exe 内是旧版本")
        print("   差异：exe 内是旧版本，需要重新打包")

# 核心二进制同样要对着磁盘上的构建产物核一遍：只比前端会漏掉 Go 侧的改动。
core_hit = [n for n in names if n.replace("\\", "/").lower().endswith("tunp2p-core.exe")]
core = ROOT / "tunp2p-core.exe"
if not core_hit:
    bad.append("tunp2p-core.exe 未打包")
    print("tunp2p-core.exe             NOT EMBEDDED")
elif not core.exists():
    bad.append("磁盘上没有 tunp2p-core.exe，无法比对")
    print("tunp2p-core.exe             embedded 但磁盘缺文件，跳过比对")
else:
    data = r.extract(core_hit[0])
    disk = core.read_bytes()
    same = hashlib.sha256(data).hexdigest() == hashlib.sha256(disk).hexdigest()
    print(f"{'tunp2p-core.exe':26s} embedded={len(data):7d} disk={len(disk):7d} identical={same}")
    if not same:
        bad.append("tunp2p-core.exe exe 内是旧版本")

import launcher  # noqa: E402

src = (ROOT / "launcher.py").read_text(encoding="utf-8")
for marker in ["core_missing", "port_is_open", "set_core_state", "core_state", "CORE_SHUTDOWN_WAIT", "/api/shutdown"]:
    found = marker in src
    print(f"launcher.py 含 {marker}: {found}")
    if not found:
        bad.append(f"launcher.py 缺 {marker}")
print("launcher.log 大小:", (pathlib.Path(launcher.LOG_DIR) / "launcher.log").stat().st_size)

if bad:
    print("\n不一致项:")
    for b in bad:
        print("  -", b)
    sys.exit(1)
print("\n打包内容与源码一致")
