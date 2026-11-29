#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""离线读注册表 hive（SYSTEM/SOFTWARE/SAM/NTUSER.DAT/UsrClass.dat/Amcache.hve…），纯标准库，不需要 reg load / 管理员。

  python scripts/regview.py report <hive>                     自动识别 hive 类型，输出常考项（主机名/时区/版本/用户/USB/最近文档…）
  python scripts/regview.py ls  <hive> "<键路径>" [--depth 1]   列子键和值（含 LastWrite 时间）
  python scripts/regview.py get <hive> "<键路径>" [值名]        取值（二进制给 hex；--full 不截断）
  python scripts/regview.py find <hive> <正则> [--path 起点] [--max 50]   按键名/值名/值内容搜索
  通用：--tz 8（默认北京时间；--tz 0 = UTC）  --max N（每段最多行数）

键路径不区分大小写，可写 HKLM\SYSTEM\CurrentControlSet\...（自动换成 Select\Current 指向的 ControlSet00N）。
限制：不合并 .LOG1/.LOG2 事务日志（report 会提示“脏 hive”）；结论与 MYOS 解析结果冲突时两个都报。
"""
import argparse
import codecs
import datetime as dt
import re
import struct
import sys
import uuid

UTC = dt.timezone.utc
E1601 = dt.datetime(1601, 1, 1, tzinfo=UTC)
TZ = dt.timezone(dt.timedelta(hours=8))
REG_TYPES = {0: "NONE", 1: "SZ", 2: "EXPAND_SZ", 3: "BINARY", 4: "DWORD", 5: "DWORD_BE", 6: "LINK",
             7: "MULTI_SZ", 8: "RESOURCE_LIST", 9: "FULL_RES_DESC", 10: "RES_REQ_LIST", 11: "QWORD",
             0xFFFF0010: "DEVPROP_FILETIME", 0xFFFF0012: "DEVPROP_STRING", 0xFFFF0007: "DEVPROP_UINT32"}


def ft2s(ft):
    """FILETIME(100ns since 1601 UTC) → 'YYYY-MM-DD HH:MM:SS'（按 --tz）。"""
    if not ft or ft <= 0 or ft >= 0x7FFFFFFFFFFFFFFF:
        return ""
    try:
        return (E1601 + dt.timedelta(microseconds=ft // 10)).astimezone(TZ).strftime("%Y-%m-%d %H:%M:%S")
    except (OverflowError, ValueError):
        return ""


def unix2s(sec):
    if not sec:
        return ""
    try:
        return dt.datetime.fromtimestamp(sec, UTC).astimezone(TZ).strftime("%Y-%m-%d %H:%M:%S")
    except (OverflowError, OSError, ValueError):
        return ""


def systemtime2s(b):
    """SYSTEMTIME(16 字节) → 字符串。注意 NetworkList 里的 SYSTEMTIME 是本地时间，不做时区换算。"""
    if len(b) < 16:
        return ""
    y, mo, _dow, d, h, mi, s, _ms = struct.unpack("<8H", b[:16])
    if not y:
        return ""
    return f"{y:04d}-{mo:02d}-{d:02d} {h:02d}:{mi:02d}:{s:02d}（本地时间）"


class Hive:
    def __init__(self, path):
        with open(path, "rb") as f:
            self.data = f.read()
        if self.data[:4] != b"regf":
            raise SystemExit(f"不是注册表 hive（文件头不是 regf）：{path}")
        self.seq1, self.seq2 = struct.unpack_from("<II", self.data, 4)
        self.root_off = struct.unpack_from("<I", self.data, 36)[0]
        self.name = self.data[48:112].decode("utf-16-le", "ignore").split("\x00")[0]
        self.minor = struct.unpack_from("<I", self.data, 24)[0]

    @property
    def dirty(self):
        return self.seq1 != self.seq2

    def cell(self, off):
        p = 0x1000 + off
        if off in (0, 0xFFFFFFFF) or p + 4 > len(self.data):
            raise ValueError(f"非法 cell 偏移 {off:#x}")
        size = struct.unpack_from("<i", self.data, p)[0]
        size = abs(size)
        if size < 4:
            raise ValueError(f"cell 大小异常 @ {off:#x}")
        return self.data[p + 4:p + size]

    def root(self):
        return Key(self, self.root_off)


class Key:
    __slots__ = ("h", "off", "flags", "last", "n_sub", "sub_off", "n_val", "val_off", "name")

    def __init__(self, hive, off):
        self.h = hive
        self.off = off
        c = hive.cell(off)
        if c[:2] != b"nk":
            raise ValueError(f"{off:#x} 不是 nk 记录")
        self.flags = struct.unpack_from("<H", c, 2)[0]
        self.last = struct.unpack_from("<Q", c, 4)[0]
        self.n_sub = struct.unpack_from("<I", c, 20)[0]
        self.sub_off = struct.unpack_from("<I", c, 28)[0]
        self.n_val = struct.unpack_from("<I", c, 36)[0]
        self.val_off = struct.unpack_from("<I", c, 40)[0]
        nl = struct.unpack_from("<H", c, 72)[0]
        raw = c[76:76 + nl]
        self.name = raw.decode("latin-1") if self.flags & 0x20 else raw.decode("utf-16-le", "replace")

    def _list(self, off, out, depth=0):
        try:
            c = self.h.cell(off)
        except ValueError:
            return
        sig, n = c[:2], struct.unpack_from("<H", c, 2)[0]
        if sig in (b"lf", b"lh"):
            out.extend(struct.unpack_from("<I", c, 4 + i * 8)[0] for i in range(n) if 8 + i * 8 <= len(c))
        elif sig == b"li":
            out.extend(struct.unpack_from("<I", c, 4 + i * 4)[0] for i in range(n) if 8 + i * 4 <= len(c))
        elif sig == b"ri" and depth < 4:
            for i in range(n):
                if 8 + i * 4 <= len(c):
                    self._list(struct.unpack_from("<I", c, 4 + i * 4)[0], out, depth + 1)

    def subkeys(self):
        if not self.n_sub or self.sub_off in (0, 0xFFFFFFFF):
            return []
        offs = []
        self._list(self.sub_off, offs)
        res = []
        for o in offs:
            try:
                res.append(Key(self.h, o))
            except ValueError:
                pass
        return res

    def subkey(self, name):
        n = name.lower()
        for s in self.subkeys():
            if s.name.lower() == n:
                return s
        return None

    def values(self):
        if not self.n_val or self.val_off in (0, 0xFFFFFFFF):
            return []
        try:
            c = self.h.cell(self.val_off)
        except ValueError:
            return []
        res = []
        for i in range(min(self.n_val, len(c) // 4)):
            try:
                res.append(Value(self.h, struct.unpack_from("<I", c, i * 4)[0]))
            except (ValueError, struct.error):
                pass
        return res

    def value(self, name):
        n = (name or "").lower()
        for v in self.values():
            if v.name.lower() == n:
                return v
        return None

    def v(self, name, default=None):
        """取值（已解码）。"""
        x = self.value(name)
        return x.data if x is not None else default


class Value:
    __slots__ = ("name", "type", "raw")

    def __init__(self, hive, off):
        c = hive.cell(off)
        if c[:2] != b"vk":
            raise ValueError("不是 vk 记录")
        nl = struct.unpack_from("<H", c, 2)[0]
        dsize, doff, self.type = struct.unpack_from("<III", c, 4)
        flags = struct.unpack_from("<H", c, 16)[0]
        raw = c[20:20 + nl]
        self.name = (raw.decode("latin-1") if flags & 1 else raw.decode("utf-16-le", "replace")) if nl else ""
        size = dsize & 0x7FFFFFFF
        if dsize & 0x80000000:                      # 数据直接放在偏移字段里（≤4 字节）
            self.raw = struct.pack("<I", doff)[:size]
        elif size == 0:
            self.raw = b""
        else:
            d = hive.cell(doff)
            if size > 16344 and d[:2] == b"db":     # big data：分段存放
                nseg = struct.unpack_from("<H", d, 2)[0]
                lst = hive.cell(struct.unpack_from("<I", d, 4)[0])
                buf = bytearray()
                for i in range(nseg):
                    buf += hive.cell(struct.unpack_from("<I", lst, i * 4)[0])[:16344]
                self.raw = bytes(buf[:size])
            else:
                self.raw = d[:size]

    @property
    def data(self):
        t, b = self.type, self.raw
        if t in (1, 2, 6, 0xFFFF0012):
            return b.decode("utf-16-le", "replace").split("\x00")[0] if len(b) >= 2 else ""
        if t == 7:
            return [s for s in b.decode("utf-16-le", "replace").split("\x00") if s]
        if t in (4, 0xFFFF0007) and len(b) >= 4:
            return struct.unpack_from("<I", b)[0]
        if t == 5 and len(b) >= 4:
            return struct.unpack_from(">I", b)[0]
        if t == 11 and len(b) >= 8:
            return struct.unpack_from("<Q", b)[0]
        if t == 0xFFFF0010 and len(b) >= 8:
            return ft2s(struct.unpack_from("<Q", b)[0])
        return b

    def show(self, full=False):
        d = self.data
        if isinstance(d, (bytes, bytearray)):
            s = d.hex()
            if not full and len(s) > 96:
                s = s[:96] + f"…({len(d)} 字节)"
            guess = utf16_guess(d)
            return s + (f"  ≈「{guess}」" if guess else "")
        if isinstance(d, list):
            return " | ".join(d)
        if isinstance(d, int) and self.type in (4, 11):
            return f"{d} (0x{d:x})"
        return str(d)


def utf16_guess(b):
    """二进制里若开头是 UTF-16 文本（RecentDocs/WordWheelQuery 等），解出来。"""
    if len(b) < 4 or b[1] != 0 and not (0x4e <= b[1] <= 0x9f):
        return ""
    s = b.decode("utf-16-le", "ignore").split("\x00")[0]
    return s if len(s) >= 2 and all(c.isprintable() for c in s) else ""


KNOWN_FOLDERS = {"20d04fe0-3aea-1069-a2d8-08002b30309d": "此电脑", "59031a47-3f72-44a7-89c5-5595fe6b30ee": "用户目录",
                 "f02c1a0d-be21-4350-88b0-7367fc96ef3c": "网络", "031e4825-7b94-4dc3-b131-e946b44c8dd5": "库",
                 "679f85cb-0220-4080-b29b-5540cc05aab6": "快速访问", "450d8fba-ad25-11d0-98a8-0800361b1103": "文档"}


def pidl_names(b):
    """解析 Shell Item ID 列表（PIDL），返回路径各段名（盘符/目录/文件长文件名）。"""
    names, pos = [], 0
    while pos + 2 <= len(b):
        size = struct.unpack_from("<H", b, pos)[0]
        if size < 3 or pos + size > len(b):
            break
        item = b[pos:pos + size]
        t = item[2]
        if t == 0x1F and len(item) >= 20:                      # 根文件夹（GUID）
            g = str(uuid.UUID(bytes_le=bytes(item[4:20])))
            names.append(KNOWN_FOLDERS.get(g, "{" + g + "}"))
        elif t & 0x70 == 0x20:                                  # 卷，如 C:\
            names.append(item[3:].split(b"\x00")[0].decode("ascii", "ignore"))
        elif t & 0x70 == 0x30:                                  # 文件/目录项：优先取 0xBEEF0004 扩展里的长文件名
            long_name = ""
            i = item.find(b"\x04\x00\xef\xbe")
            if i >= 4:
                blk = i - 4                                     # 扩展块：size(2) version(2) 签名(4) …
                ver = struct.unpack_from("<H", item, blk + 2)[0]
                off = blk + 18 + (18 if ver >= 7 else 0) + (2 if ver >= 3 else 0) \
                    + (4 if ver >= 9 else 0) + (4 if ver >= 8 else 0)
                chars = []
                for j in range(off, len(item) - 1, 2):
                    c = struct.unpack_from("<H", item, j)[0]
                    if c == 0:
                        break
                    chars.append(chr(c))
                cand = "".join(chars)
                if cand and all(ch.isprintable() for ch in cand):
                    long_name = cand
            if not long_name and len(item) > 14:
                long_name = item[14:].split(b"\x00")[0].decode("latin-1", "ignore")
            names.append(long_name)
        pos += size
    return [n for n in names if n]


def join_pidl(names):
    s = "\\".join(names)
    while "\\\\" in s:
        s = s.replace("\\\\", "\\")
    return s


# ---------------------------------------------------------------- 路径
PREFIXES = ("hkey_local_machine\\", "hklm\\", "hkey_current_user\\", "hkcu\\", "hkey_users\\", "hku\\")


def current_cs(h):
    sel = h.root().subkey("Select")
    cur = sel.v("Current") if sel else None
    return f"ControlSet{cur:03d}" if isinstance(cur, int) else "ControlSet001"


def open_path(h, path):
    p = (path or "").strip().strip("\\/")
    low = p.lower()
    for pre in PREFIXES:
        if low.startswith(pre):
            p = p[len(pre):]
            break
    parts = [x for x in re.split(r"[\\/]+", p) if x]
    root = h.root()
    if parts and root.subkey(parts[0]) is None and parts[0].lower() in (
            "system", "software", "sam", "security", "amcache", root.name.lower()):
        parts = parts[1:]                                    # 去掉 hive 名本身
    k = root
    for part in parts:
        if part.lower() == "currentcontrolset":
            part = current_cs(h)
        nxt = k.subkey(part)
        if nxt is None:
            return None
        k = nxt
    return k


def walk(k, path="", depth=0, maxdepth=64):
    yield path, k
    if depth >= maxdepth:
        return
    for s in k.subkeys():
        yield from walk(s, f"{path}\\{s.name}" if path else s.name, depth + 1, maxdepth)


# ---------------------------------------------------------------- 命令
def cmd_ls(h, a):
    k = open_path(h, a.path)
    if k is None:
        sys.exit(f"键不存在：{a.path}")

    def show(key, path, depth):
        print(f"[{path or '(root)'}]  LastWrite={ft2s(key.last)}")
        vals = key.values()
        for v in vals[:a.max]:
            print(f"   {v.name or '(默认)'}  [{REG_TYPES.get(v.type, hex(v.type))}]  {v.show(a.full)}")
        if len(vals) > a.max:
            print(f"   …值共 {len(vals)} 个，只显示 {a.max} 个")
        subs = key.subkeys()
        if depth >= a.depth:
            for s in subs[:a.max]:
                print(f"   + {s.name}   ({ft2s(s.last)})")
            if len(subs) > a.max:
                print(f"   …子键共 {len(subs)} 个，只显示 {a.max} 个")
        else:
            for s in subs[:a.max]:
                show(s, f"{path}\\{s.name}" if path else s.name, depth + 1)

    show(k, a.path.strip("\\"), 1)


def cmd_get(h, a):
    k = open_path(h, a.path)
    if k is None:
        sys.exit(f"键不存在：{a.path}")
    vals = k.values() if a.value is None else [x for x in [k.value(a.value)] if x is not None]
    if not vals:
        sys.exit(f"值不存在：{a.value}")
    for v in vals:
        print(f"{v.name or '(默认)'}  [{REG_TYPES.get(v.type, hex(v.type))}]  {v.show(a.full)}")
        if isinstance(v.data, (bytes, bytearray)) and len(v.raw) == 8:
            q = struct.unpack("<Q", v.raw)[0]
            if ft2s(q):
                print(f"   ↳ 按 FILETIME 解读：{ft2s(q)}")


def cmd_find(h, a):
    start = open_path(h, a.path) if a.path else h.root()
    if start is None:
        sys.exit(f"起点键不存在：{a.path}")
    pat = re.compile(a.regex, re.I)
    n = 0
    for path, k in walk(start, a.path.strip("\\") if a.path else ""):
        hit_key = bool(pat.search(k.name))
        if hit_key:
            n += 1
            if n <= a.max:
                print(f"[键] {path}  ({ft2s(k.last)})")
        for v in k.values():
            txt = v.show(False)
            if pat.search(v.name) or pat.search(txt if not isinstance(v.data, bytes) else (utf16_guess(v.raw) or "")):
                n += 1
                if n <= a.max:
                    print(f"[值] {path} → {v.name or '(默认)'} = {txt}")
    print(f"（共 {n} 处命中{'，只显示前 %d' % a.max if n > a.max else ''}）")


def kv(label, val):
    if val not in (None, "", [], b""):
        print(f"  {label}: {val}")


def rep_system(h, a):
    cs = current_cs(h)
    print(f"== SYSTEM（当前控制集 {cs}，由 Select\\Current 决定）")
    r = h.root()
    k = open_path(h, f"{cs}\\Control\\ComputerName\\ComputerName")
    kv("计算机名 ComputerName", k and k.v("ComputerName"))
    k = open_path(h, f"{cs}\\Services\\Tcpip\\Parameters")
    if k:
        kv("Hostname", k.v("Hostname"))
        kv("Domain", k.v("Domain"))
    k = open_path(h, f"{cs}\\Control\\TimeZoneInformation")
    if k:
        bias = k.v("ActiveTimeBias")
        if isinstance(bias, int):
            bias = struct.unpack("<i", struct.pack("<I", bias))[0]
        kv("时区 TimeZoneKeyName", k.v("TimeZoneKeyName") or k.v("StandardName"))
        kv("ActiveTimeBias(分钟, UTC=本地+Bias)", bias)
    k = open_path(h, f"{cs}\\Control\\Windows")
    if k and k.value("ShutdownTime") is not None and len(k.value("ShutdownTime").raw) == 8:
        kv("最后关机时间 ShutdownTime", ft2s(struct.unpack("<Q", k.value("ShutdownTime").raw)[0]))
    setup = r.subkey("Setup")
    if setup:
        for s in setup.subkeys():
            if s.name.lower().startswith("source os"):
                kv(f"升级前系统 {s.name}", f"{s.v('ProductName')} InstallDate={unix2s(s.v('InstallDate') or 0)}")
    print("-- 网卡（Tcpip\\Parameters\\Interfaces）")
    k = open_path(h, f"{cs}\\Services\\Tcpip\\Parameters\\Interfaces")
    for s in (k.subkeys() if k else [])[:a.max]:
        ips = s.v("IPAddress") or []
        dip = s.v("DhcpIPAddress")
        if not ips and not dip:
            continue
        gw = s.v("DefaultGateway") or s.v("DhcpDefaultGateway")
        print(f"  {s.name}: IP={ips or dip} 掩码={s.v('SubnetMask') or s.v('DhcpSubnetMask')} 网关={gw} "
              f"DHCP服务器={s.v('DhcpServer')} DNS={s.v('NameServer') or s.v('DhcpNameServer')} "
              f"租约获得={unix2s(s.v('LeaseObtainedTime') or 0)}")
    print("-- USB 存储（Enum\\USBSTOR；首次/最后接入看 Properties，键 LastWrite 仅作参考）")
    k = open_path(h, f"{cs}\\Enum\\USBSTOR")
    n = 0
    for dev in (k.subkeys() if k else []):
        for inst in dev.subkeys():
            n += 1
            if n > a.max:
                continue
            times = {}
            props = open_path(h, f"{cs}\\Enum\\USBSTOR\\{dev.name}\\{inst.name}\\Properties\\"
                                 "{83da6326-97a6-4088-9453-a1923f573b29}")
            if props:
                for code, label in (("0064", "首次安装"), ("0066", "最后接入"), ("0067", "最后拔出")):
                    p = props.subkey(code)
                    if p:
                        val = p.value("")
                        if val is not None and len(val.raw) >= 8:
                            times[label] = ft2s(struct.unpack_from("<Q", val.raw)[0])
            print(f"  {dev.name} | 序列号={inst.name} | 名称={inst.v('FriendlyName')} | "
                  + " ".join(f"{x}={y}" for x, y in times.items()) + f" | 键LastWrite={ft2s(inst.last)}")
    print(f"  （USBSTOR 共 {n} 个实例）")
    k = open_path(h, f"{cs}\\Enum\\USB")
    if k:
        devs = [f"{d.name}\\{i.name}" for d in k.subkeys() for i in d.subkeys()]
        print(f"-- Enum\\USB 共 {len(devs)} 个实例（含鼠标键盘/内置设备，统计外接设备时要剔除）")
    k = r.subkey("MountedDevices")
    if k:
        print("-- MountedDevices（盘符映射）")
        for v in k.values():
            if not v.name.lower().startswith("\\dosdevices\\"):
                continue
            b = v.raw
            if len(b) == 12:
                desc = f"MBR 磁盘签名={b[:4][::-1].hex()} 分区偏移={struct.unpack_from('<Q', b, 4)[0]}"
            elif b[:8] == b"DMIO:ID:" and len(b) >= 24:
                desc = f"GPT 分区GUID={{{uuid.UUID(bytes_le=bytes(b[8:24]))}}}"
            else:
                desc = b.decode("utf-16-le", "ignore").split("\x00")[0][:120]
            print(f"  {v.name}: {desc}")


def rep_software(h, a):
    print("== SOFTWARE")
    k = open_path(h, "Microsoft\\Windows NT\\CurrentVersion")
    if k:
        for name in ("ProductName", "EditionID", "DisplayVersion", "ReleaseId", "CurrentBuild", "UBR",
                     "RegisteredOwner", "RegisteredOrganization", "ProductId", "SystemRoot"):
            kv(name, k.v(name))
        kv("InstallDate(Unix秒)", unix2s(k.v("InstallDate") or 0))
        it = k.v("InstallTime")
        kv("InstallTime(FILETIME)", ft2s(it) if isinstance(it, int) else None)
        try:
            if int(k.v("CurrentBuild") or 0) >= 22000:
                print("  ⚠ CurrentBuild ≥ 22000 → 实际是 Windows 11（ProductName 仍写 Windows 10 是已知现象）")
        except ValueError:
            pass
        print("  ⚠ 大版本升级后 InstallDate 会变成升级时间；原始安装时间看 SYSTEM\\Setup\\Source OS 子键")
    k = open_path(h, "Microsoft\\Windows NT\\CurrentVersion\\Winlogon")
    if k:
        for name in ("DefaultUserName", "LastUsedUsername", "AutoAdminLogon", "DefaultPassword", "Shell", "Userinit"):
            kv(f"Winlogon {name}", k.v(name))
    k = open_path(h, "Microsoft\\Windows NT\\CurrentVersion\\ProfileList")
    if k:
        print("-- 用户配置文件 ProfileList（SID → 用户目录）")
        for s in k.subkeys():
            kv(s.name, s.v("ProfileImagePath"))
    for rk in ("Microsoft\\Windows\\CurrentVersion\\Run", "Microsoft\\Windows\\CurrentVersion\\RunOnce",
               "Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
               "Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run"):
        k = open_path(h, rk)
        if k and k.values():
            print(f"-- 启动项 {rk}  (LastWrite {ft2s(k.last)})")
            for v in k.values():
                kv(v.name, v.show())
    rows = []
    for base in ("Microsoft\\Windows\\CurrentVersion\\Uninstall", "Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall"):
        k = open_path(h, base)
        for s in (k.subkeys() if k else []):
            name = s.v("DisplayName")
            if name:
                rows.append((name, s.v("DisplayVersion") or "", s.v("InstallDate") or "", ft2s(s.last),
                             s.v("InstallLocation") or ""))
    print(f"-- 已安装软件（Uninstall，共 {len(rows)} 条有 DisplayName；InstallDate=YYYYMMDD，键LastWrite 可作参考）")
    for r in sorted(rows, key=lambda x: x[3], reverse=True)[:a.max]:
        print(f"  {r[0]} | {r[1]} | InstallDate={r[2]} | LastWrite={r[3]} | {r[4]}")
    k = open_path(h, "Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles")
    if k:
        print("-- 连接过的网络 NetworkList\\Profiles（NameType 0x47=无线 0x6=有线 0x17=宽带）")
        for s in k.subkeys()[:a.max]:
            dc, dl = s.value("DateCreated"), s.value("DateLastConnected")
            print(f"  {s.v('ProfileName')} | NameType={hex(s.v('NameType') or 0)} | 首次={systemtime2s(dc.raw) if dc else ''}"
                  f" | 最后={systemtime2s(dl.raw) if dl else ''}")
    k = open_path(h, "Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Signatures\\Unmanaged")
    for s in (k.subkeys() if k else [])[:a.max]:
        mac = s.value("DefaultGatewayMac")
        kv(f"网关MAC {s.v('FirstNetwork')}", mac.raw.hex(":") if mac is not None else None)


def rep_sam(h, a):
    print("== SAM（账户创建时间≈Names\\<用户> 键的 LastWrite；登录次数/最后登录来自 F 值）")
    names = open_path(h, "SAM\\Domains\\Account\\Users\\Names")
    users = open_path(h, "SAM\\Domains\\Account\\Users")
    if names is None or users is None:
        print("  没找到 SAM\\Domains\\Account\\Users")
        return
    for nk in names.subkeys():
        dv = nk.value("")
        rid = dv.type if dv is not None else None
        line = f"  {nk.name} | RID={rid} | Names键LastWrite(≈创建)={ft2s(nk.last)}"
        uk = users.subkey(f"{rid:08X}") if isinstance(rid, int) else None
        if uk:
            f = uk.value("F")
            if f is not None and len(f.raw) >= 68:
                b = f.raw
                acb = struct.unpack_from("<H", b, 56)[0]
                line += (f" | 最后登录={ft2s(struct.unpack_from('<Q', b, 8)[0]) or '从未'}"
                         f" | 改密={ft2s(struct.unpack_from('<Q', b, 24)[0])}"
                         f" | 最后登录失败={ft2s(struct.unpack_from('<Q', b, 40)[0])}"
                         f" | 登录次数={struct.unpack_from('<H', b, 66)[0]}"
                         f" | 失败次数={struct.unpack_from('<H', b, 64)[0]}"
                         f" | {'禁用' if acb & 1 else '启用'}")
            vv = uk.value("V")
            if vv is not None and len(vv.raw) > 0xCC:
                b = vv.raw
                fo, fl = struct.unpack_from("<II", b, 24)
                co, cl = struct.unpack_from("<II", b, 36)
                full = b[0xCC + fo:0xCC + fo + fl].decode("utf-16-le", "ignore")
                cmt = b[0xCC + co:0xCC + co + cl].decode("utf-16-le", "ignore")
                if full:
                    line += f" | 全名={full}"
                if cmt:
                    line += f" | 描述={cmt}"
        print(line)


def mru_ex_order(k):
    v = k.value("MRUListEx")
    if v is None:
        return []
    out = []
    for i in range(0, len(v.raw) - 3, 4):
        x = struct.unpack_from("<I", v.raw, i)[0]
        if x == 0xFFFFFFFF:
            break
        out.append(str(x))
    return out


def rep_ntuser(h, a):
    print("== NTUSER.DAT")
    ex = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer"
    k = open_path(h, ex + "\\RecentDocs")
    if k:
        print(f"-- RecentDocs（MRUListEx 顺序=最近→最早；键 LastWrite={ft2s(k.last)} 只代表第 1 条的打开时间）")
        for i, name in enumerate(mru_ex_order(k)[:a.max], 1):
            v = k.value(name)
            if v is not None:
                print(f"  {i}. {utf16_guess(v.raw)}")
    k = open_path(h, ex + "\\RunMRU")
    if k:
        order = k.v("MRUList") or ""
        print(f"-- RunMRU（Win+R 运行框，MRUList={order}，LastWrite={ft2s(k.last)}）")
        for ch in order[:a.max]:
            kv(ch, k.v(ch))
    k = open_path(h, ex + "\\TypedPaths")
    if k:
        print("-- TypedPaths（资源管理器地址栏，url1 最新）")
        for v in sorted(k.values(), key=lambda x: int(re.sub(r"\D", "", x.name) or 0))[:a.max]:
            kv(v.name, v.data)
    k = open_path(h, ex + "\\WordWheelQuery")
    if k:
        print("-- WordWheelQuery（资源管理器搜索词，最近→最早）")
        for name in mru_ex_order(k)[:a.max]:
            v = k.value(name)
            if v is not None:
                print(f"  {v.raw.decode('utf-16-le', 'ignore').split(chr(0))[0]}")
    k = open_path(h, "Software\\Microsoft\\Internet Explorer\\TypedURLs")
    if k and k.values():
        print("-- IE/Edge(旧) TypedURLs")
        for v in k.values()[:a.max]:
            kv(v.name, v.data)
    k = open_path(h, ex + "\\UserAssist")
    if k:
        print("-- UserAssist（ROT13 已解码；次数/最后运行来自值数据，Win7+ 格式）")
        rows = []
        for g in k.subkeys():
            cnt = g.subkey("Count")
            for v in (cnt.values() if cnt else []):
                name = codecs.decode(v.name, "rot13")
                b = v.raw
                if len(b) >= 68:
                    rows.append((ft2s(struct.unpack_from("<Q", b, 60)[0]), struct.unpack_from("<I", b, 4)[0], name))
                elif len(b) == 16:
                    rows.append((ft2s(struct.unpack_from("<Q", b, 8)[0]), max(struct.unpack_from("<I", b, 4)[0] - 5, 0), name))
        for t, c, name in sorted(rows, reverse=True)[:a.max]:
            print(f"  {t or '-'} | 次数={c} | {name}")
        print(f"  （共 {len(rows)} 条）")
    k = open_path(h, ex + "\\ComDlg32\\LastVisitedPidlMRU")
    if k:
        print("-- LastVisitedPidlMRU（打开/保存对话框：程序 → 最后所在目录）")
        for name in mru_ex_order(k)[:a.max]:
            v = k.value(name)
            if v is not None:
                exe = v.raw.decode("utf-16-le", "ignore").split("\x00")[0]
                off = (len(exe) + 1) * 2
                print(f"  {exe} → {join_pidl(pidl_names(v.raw[off:]))}")
    k = open_path(h, ex + "\\ComDlg32\\OpenSavePidlMRU\\*")
    if k:
        print("-- OpenSavePidlMRU\\*（打开/保存对话框里选过的文件，最近→最早）")
        for name in mru_ex_order(k)[:a.max]:
            v = k.value(name)
            if v is not None:
                print(f"  {join_pidl(pidl_names(v.raw))}")
    k = open_path(h, ex + "\\MountPoints2")
    if k:
        print("-- MountPoints2（该用户挂载过的卷/共享，LastWrite≈最后使用）")
        for s in k.subkeys()[:a.max]:
            print(f"  {s.name}  ({ft2s(s.last)})")
    k = open_path(h, "Software\\Microsoft\\Terminal Server Client")
    if k:
        print("-- 远程桌面（本机主动连出）Terminal Server Client")
        d = k.subkey("Default")
        for v in (d.values() if d else []):
            kv(v.name, v.data)
        sv = k.subkey("Servers")
        for s in (sv.subkeys() if sv else []):
            print(f"  {s.name} 用户={s.v('UsernameHint')}  ({ft2s(s.last)})")
    for rk in ("Software\\Microsoft\\Windows\\CurrentVersion\\Run", "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"):
        k = open_path(h, rk)
        if k and k.values():
            print(f"-- 用户启动项 {rk}")
            for v in k.values():
                kv(v.name, v.show())
    k = open_path(h, "Software\\SimonTatham\\PuTTY\\Sessions")
    if k:
        print("-- PuTTY 会话")
        for s in k.subkeys():
            print(f"  {s.name}: {s.v('UserName') or ''}@{s.v('HostName')}:{s.v('PortNumber')}")
    k = open_path(h, "Software\\WinRAR\\ArcHistory")
    if k:
        print("-- WinRAR 打开过的压缩包")
        for v in k.values()[:a.max]:
            kv(v.name, v.data)
    k = open_path(h, "Network")
    if k and k.subkeys():
        print("-- 映射网络驱动器")
        for s in k.subkeys():
            kv(s.name, s.v("RemotePath"))


def rep_amcache(h, a):
    print("== Amcache.hve（FileId 去掉前 4 个 0 = SHA1；键 LastWrite≈程序首次被记录时间）")
    k = open_path(h, "Root\\InventoryApplicationFile")
    pat = re.compile(a.grep, re.I) if a.grep else None
    rows = []
    for s in (k.subkeys() if k else []):
        path = s.v("LowerCaseLongPath") or s.v("Name") or ""
        if pat and not pat.search(path):
            continue
        fid = s.v("FileId") or ""
        rows.append((ft2s(s.last), path, fid[4:] if isinstance(fid, str) and fid.startswith("0000") else fid,
                     s.v("Size"), s.v("LinkDate") or "", s.v("Publisher") or ""))
    if rows:
        print(f"-- InventoryApplicationFile 共 {len(rows)} 条（按 LastWrite 倒序）")
        for r in sorted(rows, reverse=True)[:a.max]:
            print(f"  {r[0]} | {r[1]} | SHA1={r[2]} | 大小={r[3]} | 链接时间={r[4]} | {r[5]}")
    k = open_path(h, "Root\\File")
    if k:
        n = 0
        print("-- 旧格式 Root\\File（15=路径 101=SHA1）")
        for vol in k.subkeys():
            for s in vol.subkeys():
                path = s.v("15") or ""
                if pat and not pat.search(path):
                    continue
                n += 1
                if n <= a.max:
                    sha = s.v("101") or ""
                    print(f"  {ft2s(s.last)} | {path} | SHA1={sha[4:] if isinstance(sha, str) else sha}")
        print(f"  （共 {n} 条）")


def detect(h):
    r = h.root()
    names = {s.name.lower() for s in r.subkeys()}
    if "select" in names and any(n.startswith("controlset") for n in names):
        return "system"
    if open_path(h, "Microsoft\\Windows NT\\CurrentVersion") is not None:
        return "software"
    if "sam" in names and open_path(h, "SAM\\Domains") is not None:
        return "sam"
    if "inventoryapplicationfile" in {s.name.lower() for s in (r.subkey("Root").subkeys() if r.subkey("Root") else [])} \
            or open_path(h, "Root\\File") is not None:
        return "amcache"
    if open_path(h, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer") is not None:
        return "ntuser"
    if "local settings" in names:
        return "usrclass"
    if "policy" in names:
        return "security"
    return "unknown"


def cmd_report(h, a):
    kind = detect(h)
    print(f"hive 内部名={h.name}  类型={kind}  根键 LastWrite={ft2s(h.root().last)}")
    if h.dirty:
        print("⚠ 脏 hive（序号不一致）：同目录 .LOG1/.LOG2 里的最新改动没合并，个别值可能偏旧；与 MYOS 结果核对。")
    fn = {"system": rep_system, "software": rep_software, "sam": rep_sam, "ntuser": rep_ntuser,
          "amcache": rep_amcache}.get(kind)
    if fn:
        fn(h, a)
    elif kind == "usrclass":
        print("UsrClass.dat：ShellBags 在 Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU，"
              "结构复杂，优先用 MYOS 插件 Win_ShellBag 结果；或 ls 该键手看。")
    else:
        print("未识别类型，用 ls / find 手动看。")


def main():
    global TZ
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass
    ap = argparse.ArgumentParser(description="离线注册表 hive 查看器（纯标准库）")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p):
        p.add_argument("hive")
        p.add_argument("--tz", type=float, default=8, help="输出时区，默认 +8")
        p.add_argument("--max", type=int, default=50)
        p.add_argument("--full", action="store_true", help="二进制值不截断")
    p = sub.add_parser("report"); common(p); p.add_argument("--grep", help="Amcache 路径过滤")
    p = sub.add_parser("ls"); common(p); p.add_argument("path", nargs="?", default=""); p.add_argument("--depth", type=int, default=1)
    p = sub.add_parser("get"); common(p); p.add_argument("path"); p.add_argument("value", nargs="?")
    p = sub.add_parser("find"); common(p); p.add_argument("regex"); p.add_argument("--path", default="")
    a = ap.parse_args()
    TZ = dt.timezone(dt.timedelta(hours=a.tz))
    h = Hive(a.hive)
    {"report": cmd_report, "ls": cmd_ls, "get": cmd_get, "find": cmd_find}[a.cmd](h, a)


if __name__ == "__main__":
    main()
