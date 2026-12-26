"""把成品装配成一个可直接交付的目录：release/TunP2P/。

单文件 exe 里已经内嵌了 Python 运行库、前端和核心，理论上拷一个文件就能跑；
但交付时还是给一个目录更省心：同目录放一份同版本核心，运维可以直接替换核心而不必重打客户端
（launcher 找核心时优先用同目录那份），所以要保证两者永远出自同一次构建——这正是本脚本做的事。
"""
from __future__ import annotations

import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
APP_NAME = "TunP2P"
CORE_EXE = "tunp2p-core.exe"
RELEASE = ROOT / "release" / APP_NAME

NOTES = f"""{APP_NAME} 虚拟局域网组网工具 · 成品目录

怎么跑
  双击 {APP_NAME}.exe，首次启动会请求管理员权限（wintun 虚拟网卡需要）。
  关闭主窗口不等于退出：程序收进系统托盘，红=未连接、黄=打洞协商中、绿=已连通。
  托盘右键 → 退出 才会真正结束进程。

这个目录里有什么
  {APP_NAME}.exe      客户端本体，Python 运行库、界面、核心都已内嵌，目标机器不需要装 Python。
  {CORE_EXE}     组网核心。放在这里是为了能单独更新；它和 exe 内嵌的那份出自同一次构建。
  运行说明.txt        本文件。

目标机器的唯一外部依赖
  Microsoft Edge WebView2 运行时。Win11 与更新过的 Win10 自带；
  LTSC、精简镜像或老机器可能没有，缺了会在启动时明确提示，装上即可：
  https://developer.microsoft.com/microsoft-edge/webview2/

常见提示
  “信令服务地址不存在”：本机到信令服务器的 /tunp2p/v1/signal 返回了 404，
  属于服务器侧（服务未部署或版本过旧），不是客户端配置错误。
"""


def main() -> int:
    built = ROOT / "dist" / f"{APP_NAME}.exe"
    core = ROOT / CORE_EXE
    if not built.is_file():
        print(f"找不到客户端成品：{built}\n先运行 build.bat")
        return 1
    if not core.is_file():
        print(f"找不到核心：{core}\n先构建核心或把成品 {CORE_EXE} 放到 {ROOT}")
        return 1

    RELEASE.mkdir(parents=True, exist_ok=True)
    try:
        for src in (built, core):
            dst = RELEASE / src.name
            shutil.copy2(src, dst)
            print(f"  {src.name:<20} {dst.stat().st_size:>12,} 字节")
    except PermissionError:
        # 交付目录里那份 exe 正在被运行（Windows 锁住镜像文件，覆盖不了）。
        # 一句“被占用”太模糊，直接说清是谁、怎么办。
        print(f"覆盖失败：{RELEASE} 里的程序正在运行。\n"
              f"请从系统托盘右键 → 退出 {APP_NAME}（或结束 release 目录起的进程），再跑一次 build.bat。")
        return 1
    # utf-8-sig：不带 BOM 的 UTF-8 在老记事本里是一堆乱码，交付说明不该赌阅读环境
    (RELEASE / "运行说明.txt").write_text(NOTES, encoding="utf-8-sig")
    print(f"成品目录：{RELEASE}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
