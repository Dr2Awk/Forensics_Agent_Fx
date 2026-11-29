#!/usr/bin/env python3
r"""Windows 安全日志里的登录/账户类事件（dissect 读 evtx，不挂载），导出 CSV 并统计。

用法： dx .pi/skills/e01-image/scripts/logons.py <镜像路径> [--ids 4624,4625] [--out tmp/logons.csv] [--max 30]

默认事件：4624 登录成功、4625 登录失败、4634/4647 注销、4648 显式凭据登录、4672 特权登录、
4720 创建账户、4722 启用账户、4724 重置账户密码、4726 删除账户、4732 加入本地组、4740 账户锁定、
4776 NTLM 验证、1102 清除安全日志。
登录类型：2 本地交互、3 网络、4 批处理、5 服务、7 解锁、8 网络明文、9 新凭据、10 远程交互(RDP)、11 缓存交互。
时间是 UTC。
"""
import argparse
import collections
import csv
import sys
import time

from dissect.target import Target

DEFAULT_IDS = [4624, 4625, 4634, 4647, 4648, 4672, 4720, 4722, 4724, 4726, 4732, 4740, 4776, 1102]
FIELDS = ["TargetUserName", "TargetDomainName", "LogonType", "IpAddress", "IpPort", "WorkstationName",
          "SubjectUserName", "LogonProcessName", "AuthenticationPackageName", "ProcessName", "Status", "SubStatus"]
LOGON_TYPES = {"2": "本地交互", "3": "网络", "4": "批处理", "5": "服务", "7": "解锁", "8": "网络明文",
               "9": "新凭据", "10": "远程交互(RDP)", "11": "缓存交互"}


def g(ev, name):
    v = getattr(ev, name, None)
    return "" if v is None else str(v)


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser()
    ap.add_argument("image")
    ap.add_argument("--ids", help="逗号分隔的事件 ID，默认是登录/账户类常用事件")
    ap.add_argument("--out", help="导出 CSV 路径（UTF-8 BOM）")
    ap.add_argument("--max", type=int, default=30, help="屏幕最多显示条数")
    a = ap.parse_args()
    ids = {int(x) for x in a.ids.split(",")} if a.ids else set(DEFAULT_IDS)

    t0 = time.time()
    t = Target.open(a.image)
    rows = []
    for ev in t.evtx():
        if g(ev, "Channel") != "Security":
            continue
        try:
            eid = int(ev.EventID)
        except (TypeError, ValueError):
            continue
        if eid not in ids:
            continue
        row = {"time_utc": str(ev.ts), "EventID": eid, "RecordID": g(ev, "EventRecordID")}
        for f in FIELDS:
            row[f] = g(ev, f)
        rows.append(row)
    rows.sort(key=lambda r: r["time_utc"])
    print(f"安全日志命中 {len(rows)} 条，用时 {time.time() - t0:.1f} 秒")
    by_id = collections.Counter(r["EventID"] for r in rows)
    print("按事件 ID：" + "，".join(f"{k}×{v}" for k, v in sorted(by_id.items())))
    ok = [r for r in rows if r["EventID"] == 4624]
    if ok:
        lt = collections.Counter(LOGON_TYPES.get(r["LogonType"], r["LogonType"]) for r in ok)
        print("4624 按登录类型：" + "，".join(f"{k}×{v}" for k, v in lt.most_common()))
        users = collections.Counter(r["TargetUserName"] for r in ok)
        print("4624 账户 Top10：" + "，".join(f"{k}×{v}" for k, v in users.most_common(10)))
    ips = collections.Counter(r["IpAddress"] for r in rows if r["IpAddress"] not in ("", "-", "::1", "127.0.0.1"))
    if ips:
        print("来源 IP Top10：" + "，".join(f"{k}×{v}" for k, v in ips.most_common(10)))
    for r in rows[: a.max]:
        print(f"  {r['time_utc']}  {r['EventID']}  用户={r['TargetUserName']}  类型={r['LogonType']}  "
              f"IP={r['IpAddress']}  工作站={r['WorkstationName']}")
    if len(rows) > a.max:
        print(f"  …… 还有 {len(rows) - a.max} 条，用 --ids 缩小范围或 --out 导出")
    if a.out:
        with open(a.out, "w", newline="", encoding="utf-8-sig") as fh:
            w = csv.DictWriter(fh, fieldnames=["time_utc", "EventID", "RecordID"] + FIELDS)
            w.writeheader()
            w.writerows(rows)
        print(f"[CSV] {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
