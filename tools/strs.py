#!/usr/bin/env python3
r"""从任意二进制文件里提取可读字符串（ASCII 和 UTF-16LE），可按类别或正则过滤。Windows 下代替 strings。

  python tools\strs.py <文件>                    全部字符串（最少 6 个字符）
  python tools\strs.py <文件> --kind url         只要 URL（url / ip / email / domain / key 之一）
  python tools\strs.py <文件> --grep "pass|pwd|token"   正则过滤（不区分大小写）
  python tools\strs.py <文件> --min 4 --max 500  调整长度、限制输出条数
"""
import argparse
import re
import sys

KINDS = {
    "url": r"(?:https?|ftp|wss?)://[\w\-.:@/?#\[\]!$&'()*+,;=%~]+",
    "ip": r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{2,5})?\b",
    "email": r"[\w.+-]+@[\w-]+\.[\w.-]+",
    "domain": r"\b(?:[a-z0-9-]+\.)+(?:com|cn|net|org|io|top|xyz|cc|vip|info|me|app|co)\b",
    "key": r"(?i)(?:pass(?:word)?|pwd|secret|token|key|aes|iv|salt)\s*[:=]\s*\S+",
}


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("--min", type=int, default=6)
    ap.add_argument("--kind", choices=sorted(KINDS))
    ap.add_argument("--grep")
    ap.add_argument("--max", type=int, default=2000)
    a = ap.parse_args()
    data = open(a.file, "rb").read()
    found = []
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % a.min, data):
        found.append((m.start(), m.group().decode("ascii")))
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % a.min, data):
        found.append((m.start(), m.group().decode("utf-16le") + "  [utf16]"))
    found.sort()
    pat = re.compile(KINDS[a.kind], re.I) if a.kind else (re.compile(a.grep, re.I) if a.grep else None)
    n = 0
    seen = set()
    for off, s in found:
        if pat:
            ms = pat.findall(s) if a.kind else ([s] if pat.search(s) else [])
            for x in ms:
                if x not in seen:
                    seen.add(x)
                    n += 1
                    if n <= a.max:
                        print(f"0x{off:08x}  {x}")
        else:
            n += 1
            if n <= a.max:
                print(f"0x{off:08x}  {s}")
    print(f"（共 {n} 条{'，只显示前 %d 条' % a.max if n > a.max else ''}）")


if __name__ == "__main__":
    main()
