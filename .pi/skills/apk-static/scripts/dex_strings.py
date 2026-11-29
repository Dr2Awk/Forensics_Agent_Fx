#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""dex_strings.py — 纯标准库从 APK/DEX 提取字符串常量（jadx 索引没就绪时的快筛兜底）。

  python dex_strings.py <apk_or_dex> [--min N] [--filter 正则]

优先用 jadx MCP 的 search_string_constants / get_strings；本脚本用于：
  - jadx 后台索引还没就绪（poll index_status）时先看有没有 URL/密钥；
  - 加固壳 dex 很小、jadx 解不出时，直接扫 classes*.dex 的字符串池。
只读 zip，不解包不执行。
"""
import re
import sys
import struct
import zipfile


def read_dex_strings(data):
    if data[:4] != b"dex\n":
        return []
    if len(data) < 0x40:
        return []
    str_count = struct.unpack("<I", data[0x38:0x3c])[0]
    str_off = struct.unpack("<I", data[0x3c:0x40])[0]
    out = []
    for i in range(str_count):
        sid_off = str_off + i * 4
        if sid_off + 4 > len(data):
            break
        data_off = struct.unpack("<I", data[sid_off:sid_off + 4])[0]
        if data_off >= len(data):
            continue
        p = data_off
        while p < len(data) and data[p] & 0x80:  # 跳过 ULEB128 长度
            p += 1
        p += 1
        end = data.find(b"\x00", p)
        if end == -1:
            end = len(data)
        out.append(data[p:end].decode("utf-8", errors="replace"))
    return out


def from_apk(apk_path):
    out = []
    with zipfile.ZipFile(apk_path) as zf:
        for name in zf.namelist():
            if re.fullmatch(r"classes\d*\.dex", name):
                out.extend(read_dex_strings(zf.read(name)))
    return out


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    path = sys.argv[1]
    min_len = 4
    filt = None
    args = sys.argv[2:]
    for i, a in enumerate(args):
        if a == "--min" and i + 1 < len(args):
            min_len = int(args[i + 1])
        elif a == "--filter" and i + 1 < len(args):
            filt = re.compile(args[i + 1], re.I)
    if path.lower().endswith((".apk", ".zip", ".jar", ".apks")):
        strings = from_apk(path)
    else:
        with open(path, "rb") as f:
            strings = read_dex_strings(f.read())
    seen = set()
    n = 0
    for s in strings:
        if len(s) < min_len or s in seen:
            continue
        seen.add(s)
        if filt and not filt.search(s):
            continue
        print(s)
        n += 1
    print(f"（去重后 {n} 条）", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
