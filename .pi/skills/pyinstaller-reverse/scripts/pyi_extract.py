#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""pyi_extract.py — 纯标准库提取 PyInstaller 可执行文件内部归档（CArchive + PYZ）。

全程只读样本，不执行。无需 pefile：直接在文件尾部 overlay 里搜 MEI cookie。

  python pyi_extract.py <sample.exe> [out_dir]

产物（out_dir，默认 <sample>_pyiout/）：
  _toc.txt              CArchive 条目清单（名字/类型/压缩/大小）
  s__<name>, m__<name>  源脚本 / 模块（裸 marshal 或 pyc；交给 const_extract.py）
  b__<name>, x__<name>  二进制依赖（.pyd/.dll）/ 数据
  pyz_modules/<name>.marshalzlib  从 PYZ 解出的各模块（zlib+marshal）
  pyz_modules/<name>.pyc          能解压的模块（16 字节 pyc 头 + marshal）

关键格式（见 references/format-notes.md）：
  cookie = magic[8] 'MEI\\x0c\\x0b\\x0a\\x0b\\x0e' + pkglen[4BE] + tocoff[4BE]
           + toclen[4BE] + pyvers[4BE] + pylibname[64]  → 共 88 字节
  arc_start = cookie_pos + 88 - pkglen ；校验 arc_start+tocoff+toclen==cookie_pos
  TOC 条目 = '!iIIIBc' (entrylen,pos,dlen,ulen,flag,typcd) + name(entrylen-18)
  压缩标志是字节 0x01（不是字符 '1'），flag==1 时 zlib 解压。
"""
import os
import sys
import zlib
import struct

MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"
ENTRY_HDR = "!iIIIBc"
ENTRY_HDR_LEN = struct.calcsize(ENTRY_HDR)  # 18


def find_cookie(data):
    """返回最后一个 cookie 的位置，没有则 -1。"""
    return data.rfind(MAGIC)


def parse_cookie(data, pos):
    blob = data[pos:pos + 88]
    if len(blob) < 88:
        raise ValueError("cookie 被截断，不是完整的 PyInstaller 归档")
    magic = blob[:8]
    pkglen, tocoff, toclen, pyvers = struct.unpack("!IIII", blob[8:24])
    pylib = blob[24:88].split(b"\x00", 1)[0].decode("ascii", "replace")
    return {
        "magic": magic, "pkglen": pkglen, "tocoff": tocoff,
        "toclen": toclen, "pyvers": pyvers, "pylib": pylib,
    }


def iter_toc(data, arc_start, tocoff, toclen):
    base = arc_start + tocoff
    end = base + toclen
    p = base
    while p < end:
        if p + ENTRY_HDR_LEN > len(data):
            break
        entrylen, dpos, dlen, ulen, flag, typcd = struct.unpack(
            ENTRY_HDR, data[p:p + ENTRY_HDR_LEN])
        if entrylen < ENTRY_HDR_LEN or entrylen > 0x10000:
            break
        nmlen = entrylen - ENTRY_HDR_LEN
        name = data[p + ENTRY_HDR_LEN:p + entrylen].split(b"\x00", 1)[0]
        yield {
            "pos": dpos, "dlen": dlen, "ulen": ulen, "flag": flag,
            "typ": typcd.decode("latin1"),
            "name": name.decode("utf-8", "replace") or "unnamed",
        }
        p += entrylen


def read_entry(data, arc_start, e):
    raw = data[arc_start + e["pos"]:arc_start + e["pos"] + e["dlen"]]
    if e["flag"] == 1:  # 字节 0x01 = zlib 压缩
        try:
            raw = zlib.decompress(raw)
        except Exception as exc:  # noqa: BLE001
            sys.stderr.write(f"[warn] 解压 {e['name']} 失败: {exc}\n")
    return raw


def safe_name(name):
    return "".join(c if c.isalnum() or c in "._-" else "_" for c in name)[:120]


def extract_pyz(blob, out_dir):
    """解析 PYZ（'z' 条目）并导出各模块。兼容 list(新)/dict(旧) 两种 TOC。"""
    import marshal
    if blob[:4] != b"PYZ\x00":
        sys.stderr.write("[warn] PYZ 魔数不符，跳过\n")
        return 0
    toc_pos = struct.unpack("!I", blob[8:12])[0]
    try:
        toc = marshal.loads(blob[toc_pos:])
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write(f"[warn] PYZ TOC 反序列化失败（版本不符?）: {exc}\n")
        return 0
    if isinstance(toc, dict):
        items = [(k, v) for k, v in toc.items()]
    else:
        items = [(e[0], tuple(e[1])) for e in toc]
    os.makedirs(out_dir, exist_ok=True)
    n = 0
    sizes = []
    for name, meta in items:
        try:
            _typ, off, length = meta
        except Exception:  # noqa: BLE001
            continue
        comp = blob[off:off + length]
        try:
            dec = zlib.decompress(comp)
            ext = ".pyc"  # dec 是 marshal 后的 code（无 pyc 头）
        except Exception:
            dec = comp
            ext = ".marshalzlib"
        fn = os.path.join(out_dir, safe_name(str(name)) + ext)
        with open(fn, "wb") as f:
            f.write(dec)
        sizes.append((len(dec), str(name)))
        n += 1
    sizes.sort(reverse=True)
    print(f"  PYZ: 导出 {n} 个模块到 {out_dir}")
    for sz, nm in sizes[:12]:
        print(f"    {sz:>8}  {nm}")
    return n


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass
    path = sys.argv[1]
    out_dir = sys.argv[2] if len(sys.argv) > 2 else os.path.splitext(path)[0] + "_pyiout"
    with open(path, "rb") as f:
        data = f.read()
    cpos = find_cookie(data)
    if cpos < 0:
        print("未找到 MEI cookie：不是 PyInstaller 打包，或已被加壳/修改。")
        print("提示：仍可用 tools/strs.py 看字符串，或按普通 PE 处理。")
        return 2
    ck = parse_cookie(data, cpos)
    arc_start = cpos + 88 - ck["pkglen"]
    ok = (arc_start + ck["tocoff"] + ck["toclen"] == cpos)
    print(f"cookie@0x{cpos:x}  pyvers={ck['pyvers']} (0x{ck['pyvers']:x})  "
          f"pylib={ck['pylib']}  arc_start=0x{arc_start:x}  校验={'OK' if ok else '不一致!'}")
    pv = ck["pyvers"]
    print(f"目标 Python 版本 ≈ {pv // 100}.{pv % 100}；本机 marshal 需同版本才能反序列化。")
    if arc_start < 0:
        print("arc_start<0，归档结构异常，停止。")
        return 2
    os.makedirs(out_dir, exist_ok=True)
    entries = list(iter_toc(data, arc_start, ck["tocoff"], ck["toclen"]))
    toc_lines = []
    pyz_count = 0
    for e in entries:
        flagtxt = "zlib" if e["flag"] == 1 else "raw "
        line = f"{e['typ']}  {flagtxt}  ulen={e['ulen']:>9}  {e['name']}"
        toc_lines.append(line)
        blob = read_entry(data, arc_start, e)
        if e["typ"] == "z":
            print(f"[z] {e['name']}  ({len(blob)} bytes)")
            pyz_count += extract_pyz(blob, os.path.join(out_dir, "pyz_modules"))
        else:
            fn = os.path.join(out_dir, f"{e['typ']}__{safe_name(e['name'])}")
            with open(fn, "wb") as f:
                f.write(blob)
    with open(os.path.join(out_dir, "_toc.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(toc_lines))
    print(f"\n共 {len(entries)} 个 CArchive 条目，PYZ 模块 {pyz_count} 个 → {out_dir}")
    mains = [e["name"] for e in entries if e["typ"] == "s"
             and not e["name"].startswith(("pyi", "pyiboot", "pyimod"))]
    if mains:
        print(f"候选主脚本（'s' 型，非框架前缀）：{', '.join(mains)}")
        print("下一步：python const_extract.py "
              f"{os.path.join(out_dir, 's__' + safe_name(mains[0]))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
