#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""Windows 单文件痕迹解析：Prefetch(.pf) / 快捷方式(.lnk) / 回收站($I*)。纯标准库（Win10+ 压缩 pf 用系统 ntdll 解压）。

  python scripts/winart.py pf  <xxx.pf | Prefetch目录> [--grep 名称] [--files]   程序名/完整路径/运行次数/最近 8 次运行时间
  python scripts/winart.py lnk <xxx.lnk | Recent目录> [--grep 关键词]            目标路径/参数/目标MAC时间/卷序列号/机器名/MAC
  python scripts/winart.py rb  <$Ixxxx | $Recycle.Bin\<SID>目录>                原路径/删除时间/原大小
  通用：--tz 8（默认北京时间）  --max N

口径提醒：pf 的“运行次数/最后运行”是系统记录值；Win10+ 一个 pf 最多保留 8 次时间；同名程序不同路径会有多个 pf（哈希不同）。
LNK 里的三个时间是“目标文件”的时间；LNK 文件自身的创建/修改时间（≈首次/最后打开）另列。
"""
import argparse
import datetime as dt
import glob
import os
import re
import struct
import sys
import uuid

UTC = dt.timezone.utc
E1601 = dt.datetime(1601, 1, 1, tzinfo=UTC)
TZ = dt.timezone(dt.timedelta(hours=8))


def ft2s(ft):
    if not ft or ft <= 0 or ft >= 0x7FFFFFFFFFFFFFFF:
        return ""
    try:
        return (E1601 + dt.timedelta(microseconds=ft // 10)).astimezone(TZ).strftime("%Y-%m-%d %H:%M:%S")
    except (OverflowError, ValueError):
        return ""


def ts2s(sec):
    return dt.datetime.fromtimestamp(sec, UTC).astimezone(TZ).strftime("%Y-%m-%d %H:%M:%S")


def u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def u64(b, o):
    return struct.unpack_from("<Q", b, o)[0]


def files_of(path, pattern):
    if os.path.isdir(path):
        return sorted(glob.glob(os.path.join(path, pattern)))
    return [path]


# ------------------------------------------------------------------ Prefetch
def mam_decompress(d):
    """Win10+ 预取文件：'MAM\\x04' + 解压后大小 + XPRESS Huffman 数据 → 用 ntdll.RtlDecompressBufferEx 解。"""
    import ctypes
    from ctypes import wintypes
    usize = u32(d, 4)
    off = 12 if d[3] & 0x80 else 8                     # 高位置 1 时带 CRC32
    nt = ctypes.WinDLL("ntdll")
    ws, fws = wintypes.ULONG(), wintypes.ULONG()
    if nt.RtlGetCompressionWorkSpaceSize(wintypes.USHORT(4), ctypes.byref(ws), ctypes.byref(fws)) != 0:
        raise RuntimeError("RtlGetCompressionWorkSpaceSize 失败")
    work = ctypes.create_string_buffer(fws.value)
    comp = d[off:]
    cb = (ctypes.c_ubyte * len(comp)).from_buffer_copy(comp)
    out = (ctypes.c_ubyte * usize)()
    fin = wintypes.ULONG()
    st = nt.RtlDecompressBufferEx(wintypes.USHORT(4), out, wintypes.ULONG(usize), cb, wintypes.ULONG(len(comp)),
                                  ctypes.byref(fin), work)
    if st != 0:
        raise RuntimeError(f"解压失败 NTSTATUS=0x{st & 0xffffffff:08x}")
    return bytes(out)[:fin.value]


VOL_ENTRY = {17: 40, 23: 104, 26: 104, 30: 96, 31: 96}


def parse_pf(path):
    return parse_pf_bytes(open(path, "rb").read())


def parse_pf_bytes(d):
    if d[:3] == b"MAM":
        d = mam_decompress(d)
    if d[4:8] != b"SCCA":
        raise ValueError("不是 SCCA 预取格式")
    ver = u32(d, 0)
    exe = d[16:76].decode("utf-16-le", "ignore").split("\x00")[0]
    mo, mc, to, tc, fo, fs, vo, vc, vs = struct.unpack_from("<9I", d, 84)
    if ver == 17:
        runs, count = [u64(d, 120)], u32(d, 144)
    elif ver == 23:
        runs, count = [u64(d, 128)], u32(d, 152)
    else:                                                  # 26 / 30 / 31：8 个时间
        runs = [u64(d, 128 + 8 * i) for i in range(8)]
        count = u32(d, 0xC8) if mo == 0x128 else u32(d, 0xD0)   # Win10 新变体/Win11 次数在 0xC8
    names = [s for s in d[fo:fo + fs].decode("utf-16-le", "ignore").split("\x00") if s]
    full = next((n for n in names if n.upper().endswith("\\" + exe.upper())), "")
    if not full:
        full = next((n for n in names if os.path.basename(n).upper().startswith(exe.upper())
                     and n.upper().endswith((".EXE", ".COM", ".BAT", ".SCR"))), "")
    vols = []
    esz = VOL_ENTRY.get(ver, 96)
    for i in range(vc):
        e = vo + i * esz
        if e + 20 > len(d):
            break
        po, pl = u32(d, e), u32(d, e + 4)
        vols.append((d[vo + po:vo + po + pl * 2].decode("utf-16-le", "ignore"), ft2s(u64(d, e + 8)), f"{u32(d, e + 16):08X}"))
    return {"ver": ver, "exe": exe, "hash": f"{u32(d, 76):08X}", "count": count,
            "runs": [ft2s(x) for x in runs if ft2s(x)], "full": full, "names": names, "vols": vols}


def cmd_pf(a):
    pat = re.compile(a.grep, re.I) if a.grep else None
    rows = []
    for f in files_of(a.path, "*.pf"):
        try:
            r = parse_pf(f)
        except Exception as e:  # noqa: BLE001
            print(f"[失败] {os.path.basename(f)}: {e}")
            continue
        if pat and not pat.search(r["exe"] + " " + r["full"] + " " + os.path.basename(f)):
            continue
        rows.append((f, r))
    rows.sort(key=lambda x: x[1]["runs"][0] if x[1]["runs"] else "", reverse=True)
    for f, r in rows[:a.max]:
        print(f"{os.path.basename(f)} | v{r['ver']} | {r['exe']} | 运行次数={r['count']} | 最后运行={r['runs'][0] if r['runs'] else ''}")
        print(f"   路径={r['full'] or '(未在引用文件列表中找到)'}")
        if len(r["runs"]) > 1:
            print(f"   历次运行(新→旧)={', '.join(r['runs'])}")
        for v in r["vols"]:
            print(f"   卷={v[0]} 序列号={v[2]} 卷创建={v[1]}")
        if a.files:
            for n in r["names"]:
                print(f"      · {n}")
    print(f"（共 {len(rows)} 个 pf{'，只显示 %d' % a.max if len(rows) > a.max else ''}；按最后运行时间倒序）")


# ------------------------------------------------------------------ LNK
def zstr_ansi(b, o):
    s = b[o:].split(b"\x00")[0]
    for enc in ("utf-8", "gbk", "latin-1"):
        try:
            return s.decode(enc)
        except UnicodeDecodeError:
            continue
    return ""


def zstr_u16(b, o):
    out = []
    for j in range(o, len(b) - 1, 2):
        c = u16(b, j)
        if c == 0:
            break
        out.append(chr(c))
    return "".join(out)


DRIVE_TYPES = {0: "未知", 1: "无根目录", 2: "可移动(U盘)", 3: "固定磁盘", 4: "网络", 5: "光驱", 6: "RAM盘"}
KNOWN_FOLDERS = {"20d04fe0-3aea-1069-a2d8-08002b30309d": "此电脑", "59031a47-3f72-44a7-89c5-5595fe6b30ee": "用户目录",
                 "f02c1a0d-be21-4350-88b0-7367fc96ef3c": "网络", "679f85cb-0220-4080-b29b-5540cc05aab6": "快速访问"}


def pidl_path(b):
    """LinkTargetIDList（无 LinkInfo 时的目标）：盘符/目录/文件长名/URL。"""
    names, pos = [], 0
    while pos + 2 <= len(b):
        size = u16(b, pos)
        if size < 3 or pos + size > len(b):
            break
        it = b[pos:pos + size]
        t = it[2]
        if t == 0x1F and len(it) >= 20:
            g = str(uuid.UUID(bytes_le=bytes(it[4:20])))
            names.append(KNOWN_FOLDERS.get(g, "{" + g + "}"))
        elif t & 0x70 == 0x20:
            names.append(it[3:].split(b"\x00")[0].decode("ascii", "ignore"))
        elif t & 0x70 == 0x30:
            nm = ""
            i = it.find(b"\x04\x00\xef\xbe")
            if i >= 4:
                ver = u16(it, i - 2)
                off = i - 4 + 18 + (18 if ver >= 7 else 0) + (2 if ver >= 3 else 0) + (4 if ver >= 9 else 0) + (4 if ver >= 8 else 0)
                nm = zstr_u16(it, off)
            if not nm or not nm.isprintable():
                nm = it[14:].split(b"\x00")[0].decode("latin-1", "ignore") if len(it) > 14 else ""
            names.append(nm)
        elif t == 0x61:                                    # URI 项
            m = re.search(rb"(?:[\x21-\x7e]\x00){8,}", it)
            if m:
                names.append(m.group().decode("utf-16-le"))
            else:
                m = re.search(rb"[\x21-\x7e]{8,}", it)
                if m:
                    names.append(m.group().decode("ascii", "ignore"))
        pos += size
    s = "\\".join(n for n in names if n)
    while "\\\\" in s:
        s = s.replace("\\\\", "\\")
    return s


def parse_lnk(path):
    b = open(path, "rb").read()
    if len(b) < 76 or u32(b, 0) != 0x4C:
        raise ValueError("不是 LNK 文件")
    flags = u32(b, 20)
    r = {"attrs": u32(b, 24), "ctime": ft2s(u64(b, 28)), "atime": ft2s(u64(b, 36)), "mtime": ft2s(u64(b, 44)),
         "size": u32(b, 52)}
    pos = 76
    if flags & 0x1:
        try:
            r["idlist"] = pidl_path(b[pos + 2:pos + 2 + u16(b, pos)])
        except Exception:  # noqa: BLE001
            r["idlist"] = ""
        pos += 2 + u16(b, pos)
    if flags & 0x2 and pos + 28 <= len(b):
        li = b[pos:pos + u32(b, pos)]
        hdr, lflags = u32(li, 4), u32(li, 8)
        vol_off, lbp_off, cnrl_off, cps_off = struct.unpack_from("<4I", li, 12)
        lbp_u = u32(li, 28) if hdr >= 0x24 else 0
        cps_u = u32(li, 32) if hdr >= 0x24 else 0
        base = ""
        if lflags & 1 and vol_off:
            v = li[vol_off:]
            r["drive_type"] = DRIVE_TYPES.get(u32(v, 4), str(u32(v, 4)))
            r["serial"] = f"{u32(v, 8):08X}"
            lo = u32(v, 12)
            r["label"] = zstr_u16(v, u32(v, 16)) if lo == 0x14 else zstr_ansi(v, lo)
            base = zstr_u16(li, lbp_u) if lbp_u else zstr_ansi(li, lbp_off)
        if lflags & 2 and cnrl_off:
            c = li[cnrl_off:]
            net_off = u32(c, 8)
            net = zstr_u16(c, u32(c, 20)) if net_off > 0x14 and len(c) >= 24 else zstr_ansi(c, net_off)
            r["net"] = net
            if u32(c, 4) & 1:
                r["device"] = zstr_ansi(c, u32(c, 12))
            base = base or net + "\\"
        suffix = zstr_u16(li, cps_u) if cps_u else zstr_ansi(li, cps_off)
        r["target"] = base + suffix if suffix and not base.endswith("\\") else base + suffix
        pos += len(li)
    uni = flags & 0x80
    for bit, key in ((0x4, "name"), (0x8, "relpath"), (0x10, "workdir"), (0x20, "args"), (0x40, "icon")):
        if flags & bit and pos + 2 <= len(b):
            n = u16(b, pos)
            pos += 2
            if uni:
                r[key] = b[pos:pos + n * 2].decode("utf-16-le", "ignore")
                pos += n * 2
            else:
                r[key] = zstr_ansi(b[pos:pos + n] + b"\x00", 0)
                pos += n
    while pos + 8 <= len(b):
        size, sig = u32(b, pos), u32(b, pos + 4)
        if size < 8:
            break
        blk = b[pos:pos + size]
        if sig == 0xA0000003 and size >= 0x60:            # TrackerDataBlock
            r["machine"] = blk[16:32].split(b"\x00")[0].decode("ascii", "ignore")
            for k, o in (("droid_file", 48), ("birth_file", 80)):
                try:
                    g = uuid.UUID(bytes_le=bytes(blk[o:o + 16]))
                    if g.version == 1:
                        r[k + "_mac"] = ":".join(f"{(g.node >> s) & 0xff:02x}" for s in range(40, -8, -8))
                except ValueError:
                    pass
        elif sig == 0xA0000001 and size >= 0x314:         # EnvironmentVariableDataBlock
            r["env_target"] = zstr_u16(blk, 8 + 260) or zstr_ansi(blk, 8)
        pos += size
    st = os.stat(path)
    born = getattr(st, "st_birthtime", st.st_ctime)
    r["lnk_ctime"], r["lnk_mtime"] = ts2s(born), ts2s(st.st_mtime)
    return r


def cmd_lnk(a):
    pat = re.compile(a.grep, re.I) if a.grep else None
    rows = []
    for f in files_of(a.path, "*.lnk"):
        try:
            r = parse_lnk(f)
        except Exception as e:  # noqa: BLE001
            print(f"[失败] {os.path.basename(f)}: {e}")
            continue
        text = " ".join(str(v) for v in r.values()) + " " + os.path.basename(f)
        if pat and not pat.search(text):
            continue
        rows.append((f, r))
    rows.sort(key=lambda x: x[1]["lnk_mtime"], reverse=True)
    for f, r in rows[:a.max]:
        tgt = r.get("target") or r.get("env_target") or r.get("idlist") or r.get("relpath") or ""
        print(f"{os.path.basename(f)} → {tgt}")
        extra = []
        for k, label in (("args", "参数"), ("workdir", "起始目录"), ("drive_type", "卷类型"), ("serial", "卷序列号"),
                         ("label", "卷标"), ("net", "网络路径"), ("machine", "机器名(NetBIOS)"), ("droid_file_mac", "MAC")):
            if r.get(k):
                extra.append(f"{label}={r[k]}")
        print(f"   目标时间 创建={r['ctime']} 修改={r['mtime']} 访问={r['atime']} 大小={r['size']}")
        print(f"   LNK自身(文件系统) 创建={r['lnk_ctime']} 修改={r['lnk_mtime']}" + ("  " + " ".join(extra) if extra else ""))
    print(f"（共 {len(rows)} 个 lnk{'，只显示 %d' % a.max if len(rows) > a.max else ''}；按 LNK 修改时间倒序）")


# ------------------------------------------------------------------ $I
def parse_i(path):
    b = open(path, "rb").read()
    ver, size, dtime = struct.unpack_from("<QQQ", b, 0)
    if ver == 1:
        name = b[24:24 + 520].decode("utf-16-le", "ignore").split("\x00")[0]
    elif ver == 2:
        n = u32(b, 24)
        name = b[28:28 + n * 2].decode("utf-16-le", "ignore").rstrip("\x00")
    else:
        raise ValueError(f"未知 $I 版本 {ver}")
    return ver, size, ft2s(dtime), name


def cmd_rb(a):
    fs = [f for f in files_of(a.path, "$I*") if os.path.basename(f).upper().startswith("$I")]
    rows = []
    for f in fs:
        try:
            ver, size, t, name = parse_i(f)
        except Exception as e:  # noqa: BLE001
            print(f"[失败] {os.path.basename(f)}: {e}")
            continue
        rfile = os.path.join(os.path.dirname(f), "$R" + os.path.basename(f)[2:])
        rows.append((t, name, size, os.path.basename(f), os.path.exists(rfile)))
    rows.sort(reverse=True)
    for t, name, size, iname, has_r in rows[:a.max]:
        print(f"{t} | {name} | 原大小={size} | {iname} | $R文件{'在' if has_r else '不在'}")
    print(f"（共 {len(rows)} 条删除记录；时间=移入回收站时间）")


def main():
    global TZ
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass
    ap = argparse.ArgumentParser(description="Prefetch / LNK / 回收站 $I 解析")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("pf", "lnk", "rb"):
        p = sub.add_parser(name)
        p.add_argument("path")
        p.add_argument("--grep")
        p.add_argument("--max", type=int, default=50)
        p.add_argument("--tz", type=float, default=8)
        if name == "pf":
            p.add_argument("--files", action="store_true", help="列出 pf 引用的全部文件")
    a = ap.parse_args()
    TZ = dt.timezone(dt.timedelta(hours=a.tz))
    {"pf": cmd_pf, "lnk": cmd_lnk, "rb": cmd_rb}[a.cmd](a)


if __name__ == "__main__":
    main()
