#!/usr/bin/env python3
r"""时间戳换算：自动识别位数和纪元，同时给出北京时间和 UTC，结果写成 YYYY-MM-DD HH:MM:SS。

  python tools\ts.py 1699999999          Unix 秒
  python tools\ts.py 1699999999123       Unix 毫秒
  python tools\ts.py 13345678901234567   Chrome/WebKit 微秒（1601 起）
  python tools\ts.py 133456789012345678  Windows FILETIME（100ns，1601 起）
  python tools\ts.py 721234567.5         Mac/iOS 绝对时间（秒，2001 起）
  python tools\ts.py 3800000000          HFS+ 秒（1904 起）
  python tools\ts.py 638650000000000000  .NET Ticks（100ns，0001 起）
  python tools\ts.py 45600.5             Excel/OLE 日期（1899-12-30 起的天数，会计表格常见）
  python tools\ts.py 0x65f1a2b3          十六进制（大端，按数值读）
  python tools\ts.py "00 d0 2b 6a 5e 12 da 01" --le   十六进制字节按小端读（从十六进制编辑器里抄的字节）
  python tools\ts.py 0x5A6B7C8D --dos    DOS/FAT 打包日期时间（32 位，本地时间，2 秒精度）
  python tools\ts.py 1699999999 --tz 0   换时区（默认 +8）
  python tools\ts.py --to "2026-11-08 12:00:00"   反向：日期 → 各种时间戳

多个解释都落在 1995–2035 年时会全部列出，由你结合题目判断（「先确认秒还是毫秒」）。
"""
import argparse
import datetime as dt
import sys

UTC = dt.timezone.utc
E1970 = dt.datetime(1970, 1, 1, tzinfo=UTC)
E1601 = dt.datetime(1601, 1, 1, tzinfo=UTC)
E2001 = dt.datetime(2001, 1, 1, tzinfo=UTC)
E1904 = dt.datetime(1904, 1, 1, tzinfo=UTC)
E0001 = dt.datetime(1, 1, 1, tzinfo=UTC)
E1899 = dt.datetime(1899, 12, 30, tzinfo=UTC)

KINDS = [
    ("Unix 秒", E1970, 1),
    ("Unix 毫秒", E1970, 1e-3),
    ("Unix 微秒", E1970, 1e-6),
    ("Unix 纳秒", E1970, 1e-9),
    ("Chrome/WebKit 微秒(1601)", E1601, 1e-6),
    ("Windows FILETIME 100ns(1601)", E1601, 1e-7),
    ("Mac/iOS 绝对时间 秒(2001)", E2001, 1),
    ("Mac/iOS 绝对时间 纳秒(2001)", E2001, 1e-9),
    ("HFS+ 秒(1904)", E1904, 1),
    (".NET Ticks 100ns(0001)", E0001, 1e-7),
    ("Excel/OLE 日期 天(1899-12-30)", E1899, 86400),
]


def fmt(t, tz):
    return t.astimezone(dt.timezone(dt.timedelta(hours=tz))).strftime("%Y-%m-%d %H:%M:%S")


def dos_decode(date16, time16):
    y = 1980 + (date16 >> 9)
    mo = (date16 >> 5) & 0xF
    d = date16 & 0x1F
    h = time16 >> 11
    mi = (time16 >> 5) & 0x3F
    s = (time16 & 0x1F) * 2
    return dt.datetime(y, mo, d, h, mi, s)  # 本地时间，没有时区


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass
    ap = argparse.ArgumentParser(description="时间戳换算")
    ap.add_argument("value", nargs="?")
    ap.add_argument("--tz", type=float, default=8)
    ap.add_argument("--to", help="日期时间（按 --tz 时区理解）→ 各种时间戳")
    ap.add_argument("--le", action="store_true", help="把十六进制字节按小端读")
    ap.add_argument("--dos", action="store_true", help="按 DOS/FAT 打包日期时间解释（32 位）")
    a = ap.parse_args()
    if a.to:
        t = dt.datetime.fromisoformat(a.to.replace("/", "-")).replace(tzinfo=dt.timezone(dt.timedelta(hours=a.tz)))
        s = (t - E1970).total_seconds()
        print(f"Unix 秒        {int(s)}")
        print(f"Unix 毫秒      {int(s * 1000)}")
        print(f"Chrome 微秒    {int((t - E1601).total_seconds() * 1e6)}")
        print(f"FILETIME       {int((t - E1601).total_seconds() * 1e7)}")
        print(f"Mac 绝对时间秒 {(t - E2001).total_seconds():.0f}")
        print(f"HFS+ 秒        {(t - E1904).total_seconds():.0f}")
        print(f".NET Ticks     {int((t - E0001).total_seconds() * 1e7)}")
        wall = t.replace(tzinfo=UTC)  # 表格日期没有时区：按墙上时间算
        print(f"Excel 日期     {(wall - E1899).total_seconds() / 86400:.6f}（表格里的本地时间，没有时区）")
        return
    if a.value is None:
        ap.error("请给出时间戳")
    raw = a.value.strip()
    if a.le:
        hx = raw.lower().replace("0x", "").replace(" ", "").replace(":", "").replace("-", "")
        v = int.from_bytes(bytes.fromhex(hx), "little")
        print(f"小端字节 {hx} → 数值 {v}（0x{v:X}）")
    else:
        v = int(raw, 16) if raw.lower().startswith("0x") else float(raw)
    if a.dos:
        v = int(v)
        print(f"输入 {raw} 按 DOS/FAT 打包时间解释（本地时间，无时区，秒数精度 2 秒）")
        for label, d16, t16 in (("高 16 位=日期，低 16 位=时间", v >> 16, v & 0xFFFF),
                                ("高 16 位=时间，低 16 位=日期", v & 0xFFFF, v >> 16)):
            try:
                print(f"  ✔ {label}：{dos_decode(d16, t16):%Y-%m-%d %H:%M:%S}")
            except ValueError:
                print(f"  ✘ {label}：不是合法日期")
        return
    print(f"输入 {raw}（时区 UTC{a.tz:+g}）")
    found = 0
    for name, epoch, unit in KINDS:
        try:
            t = epoch + dt.timedelta(seconds=v * unit)
        except (OverflowError, ValueError):
            continue
        if abs(v * unit) < 2 * 86400:  # 离纪元不到 2 天，基本是错的解释
            continue
        if 1995 <= t.year <= 2035:
            found += 1
            if epoch is E1899:
                print(f"  ✔ {name:30s} {t:%Y-%m-%d %H:%M:%S}   (表格本地时间，没有时区，不再换算)")
            else:
                print(f"  ✔ {name:30s} {fmt(t, a.tz)}   (UTC {fmt(t, 0)})")
    if 0 < v < 2**32 and not found:
        print("  提示：32 位整数也可能是 DOS/FAT 打包时间，加 --dos 再试。")
    if not found:
        print("  没有落在 1995–2035 年的解释，确认数值是否完整（是否被截断/带了小数点后位数、是否要 --le 按小端读）。")


if __name__ == "__main__":
    main()
