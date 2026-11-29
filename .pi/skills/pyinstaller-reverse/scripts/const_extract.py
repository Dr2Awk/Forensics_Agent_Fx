#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""const_extract.py — 反序列化 PyInstaller 主脚本/模块，提取常量池并反汇编。

  python const_extract.py <条目文件> [--dis] [--max-str 2000]

<条目文件> 可以是 pyi_extract.py 导出的：
  - s__<主脚本> / m__<模块>   （CArchive 裸 marshal，可能带 0 字节头）
  - pyz_modules/<name>.pyc     （PYZ 解出的 marshal，通常无 pyc 头）

递归遍历 code object，收集字符串常量、bytes 常量、co_names（import/属性名），
可选 dis 反汇编还原控制流。marshal 需本机解释器版本与样本 pyvers 一致。

注意：本脚本需用 pyx（Python 3.13）跑；若样本 pyvers≠3.13，marshal.loads 会失败，
      此时退化为对文件做可打印字符串正则（marshal 里字符串常量是明文存放的）。
"""
import re
import sys
import dis
import types
import marshal

SKIP_HEADERS = (16, 0, 12, 8)  # 依次尝试跳过的头部字节数


def try_load(data):
    for skip in SKIP_HEADERS:
        if skip > len(data):
            continue
        try:
            obj = marshal.loads(data[skip:])
            if isinstance(obj, types.CodeType):
                return obj, skip
        except Exception:  # noqa: BLE001
            continue
    # 再尝试任意 marshal 对象（可能是 tuple/dict）
    for skip in SKIP_HEADERS:
        try:
            return marshal.loads(data[skip:]), skip
        except Exception:  # noqa: BLE001
            continue
    return None, None


def walk_code(code, strings, byts, names, codes, depth=0):
    codes.append(code)
    names.update(getattr(code, "co_names", ()) or ())
    for c in getattr(code, "co_consts", ()) or ():
        if isinstance(c, str):
            strings.add(c)
        elif isinstance(c, bytes):
            byts.add(c)
        elif isinstance(c, types.CodeType) and depth < 40:
            walk_code(c, strings, byts, names, codes, depth + 1)


def regex_fallback(data):
    print("[fallback] marshal 失败，改用可打印字符串正则：")
    out = set()
    for m in re.finditer(rb"[\x20-\x7e]{4,}", data):
        out.add(m.group().decode("ascii"))
    for s in sorted(out):
        print("  ", s)
    print(f"（共 {len(out)} 条）")


IOC_PATS = {
    "url": re.compile(r"(?:https?|ftp|wss?)://[\w\-.:@/?#\[\]!$&'()*+,;=%~]+", re.I),
    "ip": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{2,5})?\b"),
    "ua": re.compile(r"(?i)(mozilla/|user-agent)"),
    "key": re.compile(r"(?i)(pass|pwd|secret|token|key|mutex|cmd|powershell|schtasks)"),
}


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    path = sys.argv[1]
    do_dis = "--dis" in sys.argv
    max_str = 2000
    if "--max-str" in sys.argv:
        max_str = int(sys.argv[sys.argv.index("--max-str") + 1])
    with open(path, "rb") as f:
        data = f.read()
    code, skip = try_load(data)
    if code is None:
        regex_fallback(data)
        return 0
    if not isinstance(code, types.CodeType):
        print(f"[info] marshal 得到 {type(code).__name__}，非 code object：{code!r:.400}")
        return 0
    print(f"[ok] marshal.loads 成功（跳过 {skip} 字节头）")
    strings, byts, names, codes = set(), set(), set(), []
    walk_code(code, strings, byts, names, codes)
    print(f"\n== co_names（import / 调用的名字，{len(names)} 个）==")
    print("  " + ", ".join(sorted(names)))
    print(f"\n== 字符串常量（{len(strings)} 个，显示前 {max_str}）==")
    for s in sorted(strings)[:max_str]:
        print("  ", repr(s))
    if byts:
        print(f"\n== bytes 常量（{len(byts)} 个）==")
        for b in sorted(byts)[:200]:
            print("  ", b[:120])
    # IOC 汇总
    joined = "\n".join(strings)
    print("\n== IOC 快筛 ==")
    for kind, pat in IOC_PATS.items():
        hits = sorted(set(pat.findall(joined))) if kind in ("url", "ip") else \
            sorted({s for s in strings if pat.search(s)})
        if hits:
            print(f"  [{kind}] " + " | ".join(str(h) for h in hits[:30]))
    if do_dis:
        print(f"\n== 反汇编（共 {len(codes)} 个 code object）==")
        for c in codes:
            print(f"\n--- {c.co_name} (argcount={c.co_argcount}) ---")
            try:
                dis.dis(c)
            except Exception as exc:  # noqa: BLE001
                print(f"  dis 失败: {exc}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
