#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""离线查询 .evtx（调用 Windows 自带 wevtutil，不需要 python-evtx），按事件 ID / 时间 / 字段过滤，输出命名字段。

  python scripts/evtx_query.py <Security.evtx> --stats                        各事件 ID 数量（先看日志里有什么）
  python scripts/evtx_query.py <Security.evtx> --id 4624 --where LogonType=10 --fields TargetUserName,IpAddress
  python scripts/evtx_query.py <Security.evtx> --id 4625 --count-by IpAddress    统计爆破来源
  python scripts/evtx_query.py <System.evtx> --id 7045 --start "2023-05-01 00:00:00" --end "2023-05-02 00:00:00"
  python scripts/evtx_query.py <x.evtx> --id 4688 --grep "powershell|certutil"  在全部字段里正则过滤
选项：--reverse 新的在前  --max N 显示条数(默认 50)  --csv out.csv 全量导出  --tz 8（--start/--end 和输出都按此时区）
      --engine ps  改用 PowerShell Get-WinEvent（中文用户名/路径出现乱码时用）

时间：evtx 内部是 UTC，这里统一换成 --tz 时区（默认北京时间）输出。
"""
import argparse
import collections
import csv
import datetime as dt
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
UTC = dt.timezone.utc


def build_xpath(a, tz):
    sys_conds = []
    if a.id:
        ids = [x.strip() for x in a.id.split(",") if x.strip()]
        sys_conds.append("(" + " or ".join(f"EventID={int(i)}" for i in ids) + ")")
    if a.provider:
        sys_conds.append(f"Provider[@Name='{a.provider}']")
    tc = []
    for op, val in ((">=", a.start), ("<=", a.end)):
        if val:
            t = dt.datetime.fromisoformat(val.replace("/", "-")).replace(tzinfo=tz).astimezone(UTC)
            tc.append(f"@SystemTime{op}'{t.strftime('%Y-%m-%dT%H:%M:%S.000Z')}'")
    if tc:
        sys_conds.append("TimeCreated[" + " and ".join(tc) + "]")
    parts = []
    if sys_conds:
        parts.append("System[" + " and ".join(sys_conds) + "]")
    for w in a.where or []:
        if "=" not in w:
            sys.exit(f"--where 格式应为 字段名=值：{w}")
        k, v = w.split("=", 1)
        parts.append(f"EventData[Data[@Name='{k.strip()}']='{v.strip()}']")
    return "*[" + " and ".join(parts) + "]" if parts else "*"


def decode(b):
    try:
        return b.decode("utf-8")
    except UnicodeDecodeError:
        try:
            return b.decode("mbcs")          # wevtutil 重定向输出用系统 ANSI 代码页（中文系统=GBK）
        except LookupError:
            return b.decode("gb18030", "replace")


def run_wevtutil(path, xpath, a):
    cmd = ["wevtutil", "qe", path, "/lf:true", f"/q:{xpath}", "/f:xml", "/e:Events"]
    if a.reverse:
        cmd.append("/rd:true")
    p = subprocess.run(cmd, capture_output=True)
    if p.returncode != 0:
        msg = decode(p.stderr or p.stdout).strip()
        sys.exit(f"wevtutil 失败（{p.returncode}）：{msg}\n命令：{' '.join(cmd)}")
    return decode(p.stdout)


def run_ps(path, xpath, a):
    q = xpath.replace("'", "''")
    pth = path.replace("'", "''")
    oldest = "" if a.reverse else " -Oldest"
    script = ("[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
              f"$ev = Get-WinEvent -Path '{pth}' -FilterXPath '{q}'{oldest} -ErrorAction SilentlyContinue;"
              "'<Events>'; foreach($e in $ev){ $e.ToXml() }; '</Events>'")
    p = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True)
    if p.returncode != 0:
        sys.exit("PowerShell Get-WinEvent 失败：" + decode(p.stderr).strip())
    return decode(p.stdout)


def parse_time(s, tz):
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?", s or "")
    if not m:
        return s or ""
    t = dt.datetime.fromisoformat(m.group(1)).replace(tzinfo=UTC)
    return t.astimezone(tz).strftime("%Y-%m-%d %H:%M:%S")


def events(xml_text, tz):
    xml_text = xml_text.strip()
    if not xml_text:
        return
    root = ET.fromstring(xml_text)
    for ev in root.iter(NS + "Event"):
        s = ev.find(NS + "System")
        rec = collections.OrderedDict()
        rec["Time"] = parse_time(s.find(NS + "TimeCreated").get("SystemTime"), tz) if s is not None else ""
        rec["EventID"] = (s.findtext(NS + "EventID") or "").strip() if s is not None else ""
        rec["RecordID"] = s.findtext(NS + "EventRecordID") if s is not None else ""
        prov = s.find(NS + "Provider") if s is not None else None
        rec["Provider"] = prov.get("Name") if prov is not None else ""
        rec["Computer"] = s.findtext(NS + "Computer") if s is not None else ""
        sec = s.find(NS + "Security") if s is not None else None
        if sec is not None and sec.get("UserID"):
            rec["UserSID"] = sec.get("UserID")
        ed = ev.find(NS + "EventData")
        if ed is not None:
            for i, d in enumerate(ed.findall(NS + "Data")):
                rec[d.get("Name") or f"Data{i}"] = (d.text or "").strip()
        ud = ev.find(NS + "UserData")
        if ud is not None:
            for child in ud:
                for sub in child.iter():
                    if sub is child:
                        continue
                    tag = sub.tag.split("}")[-1]
                    if sub.text and sub.text.strip():
                        rec[tag] = sub.text.strip()
        yield rec


def short(v, n=160):
    v = v.replace("\r", " ").replace("\n", " ")
    return v if len(v) <= n else v[:n] + "…"


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass
    ap = argparse.ArgumentParser(description="离线 evtx 查询（wevtutil）")
    ap.add_argument("evtx")
    ap.add_argument("--id", help="事件ID，逗号分隔，如 4624,4625")
    ap.add_argument("--provider", help="Provider 名称（同一 ID 不同来源时用）")
    ap.add_argument("--start")
    ap.add_argument("--end")
    ap.add_argument("--where", action="append", help="EventData 精确匹配 字段=值，可重复")
    ap.add_argument("--grep", help="对全部字段做正则过滤（不区分大小写）")
    ap.add_argument("--fields", help="只显示这些字段，逗号分隔")
    ap.add_argument("--count-by", help="按字段计数，逗号分隔多个字段组合")
    ap.add_argument("--stats", action="store_true", help="按事件ID计数")
    ap.add_argument("--reverse", action="store_true")
    ap.add_argument("--max", type=int, default=50)
    ap.add_argument("--csv")
    ap.add_argument("--tz", type=float, default=8)
    ap.add_argument("--engine", choices=["wevtutil", "ps"], default="wevtutil")
    a = ap.parse_args()
    if not os.path.isfile(a.evtx):
        sys.exit(f"找不到文件：{a.evtx}")
    tz = dt.timezone(dt.timedelta(hours=a.tz))
    path = os.path.abspath(a.evtx)
    xpath = build_xpath(a, tz)
    text = (run_ps if a.engine == "ps" else run_wevtutil)(path, xpath, a)
    pat = re.compile(a.grep, re.I) if a.grep else None
    rows = []
    for rec in events(text, tz):
        if pat and not any(pat.search(str(v)) for v in rec.values()):
            continue
        rows.append(rec)
    print(f"[查询] {path}\n[XPath] {xpath}\n[命中] {len(rows)} 条（时间=UTC{a.tz:+g}）")
    if a.stats:
        c = collections.Counter((r["EventID"], r["Provider"]) for r in rows)
        for (eid, prov), n in c.most_common():
            print(f"  {eid:>6}  {n:>7}  {prov}")
        return
    if a.count_by:
        keys = [k.strip() for k in a.count_by.split(",")]
        c = collections.Counter(tuple(r.get(k, "") for k in keys) for r in rows)
        print("  次数\t" + "\t".join(keys))
        for vals, n in c.most_common(a.max):
            print(f"  {n}\t" + "\t".join(vals))
        print(f"  （不同取值 {len(c)} 种）")
        return
    fields = [f.strip() for f in a.fields.split(",")] if a.fields else None
    for r in rows[:a.max]:
        head = f"{r['Time']} | {r['EventID']} | #{r['RecordID']}"
        if fields:
            body = " | ".join(f"{k}={short(r.get(k, ''))}" for k in fields)
        else:
            body = " | ".join(f"{k}={short(v)}" for k, v in r.items()
                              if k not in ("Time", "EventID", "RecordID", "Computer") and v not in ("", "-", "%%1833", None))
        print(f"{head} | {body}")
    if len(rows) > a.max:
        print(f"…… 只显示前 {a.max} 条（--max 调整，或 --csv 导出全部）")
    if a.csv:
        allk = []
        for r in rows:
            for k in r:
                if k not in allk:
                    allk.append(k)
        with open(a.csv, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.DictWriter(f, fieldnames=allk)
            w.writeheader()
            w.writerows(rows)
        print(f"[CSV] {os.path.abspath(a.csv)}")


if __name__ == "__main__":
    main()
