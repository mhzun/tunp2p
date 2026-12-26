"""外壳偏好存储回归：client.json 与核心的 config.json 必须互不侵犯。

起因是 0.1.0 把两边都写在 %APPDATA%\\TunP2P\\config.json：核心按自己的结构体整体重写，
外壳记住的账号、密码密文、提权授权就这么被抹掉了。这里把隔离和迁移钉死。
运行：python tunp2p_config_test.py
"""
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import launcher as L  # noqa: E402

results = []


def check(name, cond, detail=""):
    results.append((name, bool(cond), detail))
    print(("PASS " if cond else "FAIL ") + name + (f"  [{detail}]" if detail else ""))


def with_files(legacy_payload):
    """造一个临时目录当 AppData 下的 TunP2P：返回 (client.json, config.json) 两个路径。"""
    tmp = Path(tempfile.mkdtemp(prefix="tunp2p_cfg_"))
    legacy = tmp / "config.json"
    client = tmp / "client.json"
    if legacy_payload is not None:
        legacy.write_text(json.dumps(legacy_payload, ensure_ascii=False), "utf-8")
    return client, legacy


def main() -> int:
    core_only = {"version": 1, "device_id": "abc", "server": "p2p.mhzun.top",
                 "net": {"mtu": 1420}, "nickname": "n"}
    shell_keys = {"username": "mohuanzun", "remember": True, "autologin": False,
                  "password_enc": "cipher-text", "admin_consent": "grant", "hide_on_close": False,
                  "core_port": 18181, "first_run_done": True}

    # ---- 1. 从老的共用文件里迁移外壳自己的键 ----
    client, legacy = with_files({**core_only, **shell_keys})
    real_legacy = L.LEGACY_CONFIG_FILE
    L.LEGACY_CONFIG_FILE = legacy
    try:
        cfg = L.Config(client)
        check("迁移了外壳的登录偏好", cfg.get("username") == "mohuanzun" and cfg.get("password_enc") == "cipher-text",
              str(sorted(cfg._data))[:160])
        check("迁移保留了 core_port", cfg.get("core_port") == 18181, str(cfg.get("core_port")))
        check("没有把核心的字段搬进外壳", "device_id" not in cfg._data and "net" not in cfg._data,
              str(sorted(cfg._data))[:160])
        check("迁移结果已落盘", client.is_file() and json.loads(client.read_text("utf-8"))["username"] == "mohuanzun")

        # ---- 2. 外壳保存偏好绝不能碰核心那份文件 ----
        before = legacy.read_text("utf-8")
        cfg.update({"username": "new-name", "remember": False})
        check("写偏好不改核心配置", legacy.read_text("utf-8") == before)
        check("写偏好只落 client.json",
              json.loads(client.read_text("utf-8"))["username"] == "new-name")
        check("已有 client.json 时不再迁移",
              L.Config(client).get("username") == "new-name")

        # ---- 3. 首次运行（两个文件都没有） ----
        client2, legacy2 = with_files(None)
        L.LEGACY_CONFIG_FILE = legacy2
        fresh = L.Config(client2)
        check("全新环境用默认值", fresh.get("server") == L.DEFAULT_SERVER and fresh.get("admin_consent") == "ask")
        check("全新环境不凭空造 config.json", not legacy2.exists() and not client2.exists())

        # ---- 4. 文件坏了要能活下来 ----
        client3, legacy3 = with_files(None)
        L.LEGACY_CONFIG_FILE = legacy3
        client3.write_text("{ this is not json", "utf-8")
        broken = L.Config(client3)
        check("配置损坏时回退默认值而不是崩溃", broken.get("server") == L.DEFAULT_SERVER)
        client3.write_text("[1,2,3]", "utf-8")
        check("顶层不是对象也回退", L.Config(client3).get("server") == L.DEFAULT_SERVER)

        # ---- 5. 密文不外泄 ----
        client4, legacy4 = with_files({**core_only, **shell_keys})
        L.LEGACY_CONFIG_FILE = legacy4
        c4 = L.Config(client4)
        check("public_prefs 不含密文", "password_enc" not in c4.public_prefs()
              and c4.public_prefs()["has_password"] is True, str(c4.public_prefs())[:160])
    finally:
        L.LEGACY_CONFIG_FILE = real_legacy

    failed = [n for n, ok, _ in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} 通过")
    if failed:
        print("失败：" + "、".join(failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
