#!/usr/bin/env python3
"""TunP2P 服务端自检：对着一个真实跑起来的服务端把后台和信令的关键行为跑一遍。

用法：
    python selfcheck.py --admin http://127.0.0.1:9001 --signal http://127.0.0.1:8443 \
                        --user demoowner --password demoowner

默认只读+建一个临时号再删掉，不会碰你自己的口令。两个会改变状态的检查要显式开：
    --with-lockout   连错 5 次口令验证防爆破（会把**本机 IP 锁 15 分钟**，想清楚再加）
    --with-rename    把临时号改名，验证成员 ID 不跟着变

它不做的事：不测数据面（打洞、虚拟网卡）——那要两台真客户端，属于客户端侧的端到端。
"""
from __future__ import annotations

import argparse
import base64
import json
import re
import sys
import time
import urllib.error
import urllib.request

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

results: list[tuple[str, bool, str]] = []


def check(name: str, cond, detail: str = "") -> None:
    ok = bool(cond)
    results.append((name, ok, detail))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""), flush=True)


def http(url: str, method: str = "GET", body=None, headers=None, timeout: int = 20):
    h = {"Content-Type": "application/json"}
    h.update(headers or {})
    data = None if body is None else json.dumps(body).encode()
    if data is None and method == "POST":
        method = "POST"  # 验证码是 POST 无体：带上 {} 会让 Go 在响应后关掉 keep-alive
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode("utf-8", "replace")
            return r.status, (json.loads(raw) if raw[:1] in "{[" else raw)
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, raw
    except Exception as exc:  # noqa: BLE001
        return 0, {"error": {"code": "transport", "message": f"{type(exc).__name__}: {exc}"}}


def solve_captcha(admin: str) -> tuple[str, str]:
    """把服务端给的 SVG 里的字形读回来算一遍。

    这道题本来就是给人算的，脚本能读也说明它只挡得住懒人、挡不住有心的人——真正拦住
    猜口令的是失败锁定，所以 --with-lockout 才是该验的那一项。
    """
    code, cap = http(admin + "/api/v1/console/captcha", "POST")
    if code != 200 or not cap.get("ok"):
        raise SystemExit(f"拿不到验证码：HTTP {code} {cap}")
    svg = base64.b64decode(cap["data"]["image"].split(",", 1)[1]).decode("utf-8")
    glyphs = "".join(re.findall(r">([^<>])</text>", svg))
    m = re.match(r"(\d+)([+-])(\d+)=(\?)", glyphs)
    if not m:
        raise SystemExit(f"验证码题面读不懂：{glyphs!r}")
    answer = int(m.group(1)) + (1 if m.group(2) == "+" else -1) * int(m.group(3))
    return cap["data"]["id"], str(answer)


def login(admin: str, user: str, password: str):
    cid, ans = solve_captcha(admin)
    return http(admin + "/api/v1/console/login", "POST",
                {"username": user, "password": password, "captcha_id": cid, "captcha_answer": ans})


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--admin", default="http://127.0.0.1:9001", help="后台基址（经 nginx 时填 https://域名/admin/ 去掉尾斜杠）")
    ap.add_argument("--signal", default="http://127.0.0.1:8443", help="信令基址（经 nginx 时填 https://域名）")
    ap.add_argument("--user", default="demoowner")
    ap.add_argument("--password", default="demoowner")
    ap.add_argument("--with-lockout", action="store_true", help="验证防爆破（会锁本机 IP 15 分钟）")
    ap.add_argument("--with-rename", action="store_true", help="验证改名不动成员 ID")
    args = ap.parse_args()
    admin, signal = args.admin.rstrip("/"), args.signal.rstrip("/")

    # 1) 信令侧：必须是 v1 那份实现，否则客户端永远报“信令服务地址不存在”
    code, health = http(signal + "/healthz")
    check("信令 /healthz 活着", code == 200 and health.get("status") == "ok", json.dumps(health)[:120])
    code, stats = http(signal + "/stats")
    check("信令 /stats 报的是协议 v1", code == 200 and stats.get("proto_version") == 1, json.dumps(stats)[:160])
    code, wrong_path = http(signal + "/ws")
    check("旧的 /ws 路径不再存在（说明跑的是新服务端）", code == 404, f"HTTP {code}")

    # 2) 后台的门：验证码 + 口令 + 防爆破
    cid, ans = solve_captcha(admin)
    code, bad = http(admin + "/api/v1/console/login", "POST",
                     {"username": args.user, "password": args.password, "captcha_id": cid, "captcha_answer": "999999"})
    check("验证码错了就拒", code == 400 and bad["error"]["code"] == "captcha", json.dumps(bad.get("error"))[:110])

    code, res = login(admin, args.user, args.password)
    if code != 200 or not res.get("ok"):
        check("能登录后台", False, f"HTTP {code} {json.dumps(res.get('error') or res)[:160]}")
        print("登录不下去，后面的检查都免了。")
        return 1
    check("能登录后台", True, f"角色={res['data']['role']}")
    auth = {"Authorization": "Bearer " + res["data"]["token"]}
    if res["data"].get("password_too_short"):
        print("  ⚠ 当前口令短于 8 位，进「设置」改掉它——这是整台机器的门。")

    code, me = http(admin + "/api/v1/console/me", headers=auth)
    check("带令牌能取到自己", code == 200 and me["data"]["username"] == args.user.lower(), json.dumps(me)[:120])
    code, _ = http(admin + "/api/v1/console/status")
    check("没令牌读不到状态", code == 401, f"HTTP {code}")

    # 3) 账号：只有这里能建号
    tmp = "selfcheck" + str(int(time.time()))[-6:]
    code, made = http(admin + "/api/v1/console/accounts", "POST",
                      {"username": tmp, "password": "Self#Check2026", "nickname": "自检临时号"}, auth)
    check("后台能建客户端账号", code == 200 and made["data"]["member_id"].startswith("M-"), json.dumps(made)[:150])
    member_id = made["data"].get("member_id", "")

    code, dup = http(admin + "/api/v1/console/accounts", "POST",
                     {"username": tmp, "password": "Self#Check2026"}, auth)
    check("重名被拒", code == 409 and dup["error"]["code"] == "exists", json.dumps(dup.get("error"))[:110])

    code, badpw = http(admin + "/api/v1/console/accounts", "POST",
                       {"username": tmp + "x", "password": "short"}, auth)
    check("短口令建号被拒", code == 400 and badpw["error"]["code"] == "bad_password", json.dumps(badpw.get("error"))[:110])

    code, lst = http(admin + "/api/v1/console/accounts", headers=auth)
    check("账号列表读得到临时号", code == 200 and any(a["username"] == tmp for a in lst["data"]["accounts"]),
          f"{len(lst['data']['accounts'])} 个账号")

    code, st = http(admin + "/api/v1/console/status", headers=auth)
    check("状态里有运行时和账号", code == 200 and st["data"]["runtime"]["proto_version"] == 1
          and isinstance(st["data"]["accounts"], list), json.dumps(st["data"]["runtime"])[:160])

    if args.with_rename:
        code, rn = http(admin + "/api/v1/console/accounts/rename", "POST",
                        {"username": tmp, "next": tmp + "2"}, auth)
        check("改名成功", code == 200, json.dumps(rn)[:120])
        tmp += "2"
        _, lst2 = http(admin + "/api/v1/console/accounts", headers=auth)
        kept = [a for a in lst2["data"]["accounts"] if a["username"] == tmp]
        check("改名不动成员 ID", bool(kept) and kept[0]["member_id"] == member_id,
              f"{member_id} → {kept[0]['member_id'] if kept else '查不到'}")

    code, dis = http(admin + "/api/v1/console/accounts/disabled", "POST",
                     {"username": tmp, "disabled": True}, auth)
    check("能停用账号", code == 200, json.dumps(dis)[:100])
    code, en = http(admin + "/api/v1/console/accounts/disabled", "POST",
                    {"username": tmp, "disabled": False}, auth)
    check("能重新启用账号", code == 200, json.dumps(en)[:100])
    code, dele = http(admin + f"/api/v1/console/accounts?username={tmp}", "DELETE", None, auth)
    check("能删掉账号", code == 200, json.dumps(dele)[:100])
    code, gone = http(admin + "/api/v1/console/accounts", headers=auth)
    check("删掉后列表里没有它", not any(a["username"] == tmp for a in gone["data"]["accounts"]))

    # 4) 客户端角色进不了后台
    # 一道题只能交一次，所以 id 和答案取自同一次 solve（分开取会拿两张不同的题）
    cid_u, ans_u = solve_captcha(admin)
    code, asuser = http(admin + "/api/v1/console/login", "POST",
                        {"username": tmp, "password": "Self#Check2026", "captcha_id": cid_u, "captcha_answer": ans_u})
    check("已删的号再也登不进后台", code in (401, 403) and asuser["error"]["code"] in ("bad_credentials", "not_operator"),
          f"HTTP {code} {json.dumps(asuser.get('error'))[:110]}")

    if args.with_lockout:
        last = (0, {})
        for _ in range(6):
            cid2, ans2 = solve_captcha(admin)
            last = http(admin + "/api/v1/console/login", "POST",
                        {"username": args.user, "password": "definitely-wrong",
                         "captcha_id": cid2, "captcha_answer": ans2})
            if last[0] == 429:
                break
        check("连错若干次锁住来源 IP", last[0] == 429 and last[1]["error"]["code"] == "locked",
              f"HTTP {last[0]} {json.dumps(last[1].get('error'))[:110]}")
        if last[0] == 429:
            print("  ℹ 本机 IP 已被锁 15 分钟，这是预期行为；等一会儿或换个出口再验。")

    failed = [r for r in results if not r[1]]
    print(f"\n{len(results) - len(failed)}/{len(results)} 通过")
    if failed:
        print("失败：" + "、".join(n for n, _, _ in failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
