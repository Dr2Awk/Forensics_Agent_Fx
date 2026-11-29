"""压缩包里面有什么（不解压）：zip / tar / tar.gz / tgz / tar.bz2 / tar.xz / gz（嵌套一层的 zip 也列），7z / rar / iso / cab / wim。
files.tsv 只列到压缩包本身；说"检材里没有某文件"之前，先看压缩包里面。
用法：
  dx tools/arclist.py <镜像> "fs0:/路径/x.zip"       镜像里的压缩包（直接在镜像里读，原件不动）
  dx tools/arclist.py <本地 x.zip>                    本地文件（如 B:\\某.zip、tmp/ 里拷出来的）
  --find 词      只列路径含这个词的成员（不分大小写，可写多次）
  --cat 成员路径  显示一个成员的内容（文本直接显示，二进制给 hex 开头）；加密成员不读
  --name 编号    另写 case/<编号>/arc_<名>.tsv（cs 能搜到压缩包里面的文件名）
时间：zip 自带的修改时间是 DOS 时间（压缩时那台电脑的本地时间，不带时区）；有 UT/NTFS 扩展字段时另给 UTC 换算的北京时间。
加密的成员（zip 加密标志、AES）只列名字、大小、时间（名字本身不加密），标"加密"，本工具不解密。
7z / rar / iso / cab / wim：用本机 Bandizip 的命令行（bz.exe）列成员、--cat 读单个成员。镜像里的包先拷一份到 tmp/arc/（原件不动，
  同一个包第二次直接用拷好的），--stage-max 限制拷多大（默认 4096 MB）。文件名本身也加密了（7z 头加密、rar -hp）时列不出成员，
  工具会说“要口令”；本工具不试口令。"""
import argparse
import datetime as dt
import io
import logging
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

logging.disable(logging.CRITICAL)  # dissect 认分区时的“Failed to detect …”刷屏
ROOT = Path(__file__).resolve().parent.parent
BJ = dt.timezone(dt.timedelta(hours=8))
NEST_MAX = 100 << 20  # 嵌套 zip 读进内存的上限
BZ = next((p for p in (Path(r"C:\Program Files\Bandizip\bz.exe"), Path(r"C:\Program Files (x86)\Bandizip\bz.exe"),
                        Path(r"D:\软件\bandzip\Bandizip\bz.exe"),  # 本机 Bandizip 装在这里（部署时加）
                        Path(shutil.which("bz.exe") or "")) if p.name == "bz.exe" and p.is_file()), None)
BZ_KINDS = ("7z", "rar", "iso", "cab", "wim")
# bz l 的一行：日期 时间 属性 大小 压缩后 名字（日期可能空着；目录的大小是 -1）
BZ_LINE = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}|\s{19}) (\S{4}|\s{4})\s+(-?\d+)\s+(-?\d+) (.*?)\s*$")
METHODS = {0: "存储", 8: "deflate", 9: "deflate64", 12: "bzip2", 14: "lzma", 93: "zstd", 95: "xz", 98: "ppmd", 99: "AES"}


class Seekable(io.RawIOBase):
    """把 dissect 的文件句柄包成 zipfile/tarfile 认的样子"""

    def __init__(self, fh):
        self.fh = fh

    def readable(self):
        return True

    def seekable(self):
        return True

    def read(self, n=-1):
        return self.fh.read(n)

    def readinto(self, b):
        d = self.fh.read(len(b))
        b[: len(d)] = d
        return len(d)

    def seek(self, off, whence=0):
        return self.fh.seek(off, whence)

    def tell(self):
        return self.fh.tell()


def open_src(src: str, spec: str | None):
    """返回 (句柄, 显示用的名字, 本地路径或 None)；镜像里的包没有本地路径"""
    if spec:
        sys.path.insert(0, str(ROOT / "tools"))
        from fslist import resolve  # noqa: E402

        ent, local = resolve(src, spec)
        if local:
            return open(local, "rb"), str(local), Path(local)
        return io.BufferedReader(Seekable(ent.open()), 1 << 20), f"{src} → {spec}", None
    return open(src, "rb"), src, Path(src)


def bj(ts) -> str:
    try:
        return dt.datetime.fromtimestamp(ts, BJ).strftime("%Y-%m-%d %H:%M:%S")
    except (OverflowError, OSError, ValueError):
        return ""


def zname(info: zipfile.ZipInfo) -> str:
    n = info.filename
    if not info.flag_bits & 0x800:  # 没标 UTF-8：Python 按 cp437 解的，中文 Windows 压的多半是 GBK
        try:
            raw = n.encode("cp437")
            for enc in ("utf-8", "gbk"):
                try:
                    return raw.decode(enc)
                except UnicodeDecodeError:
                    continue
        except UnicodeEncodeError:
            pass
    return n


def zextra_utc(extra: bytes) -> str:
    """UT(0x5455) 或 NTFS(0x000a) 扩展字段里的修改时间 → 北京时间"""
    i = 0
    while i + 4 <= len(extra):
        tag, ln = struct.unpack_from("<HH", extra, i)
        body = extra[i + 4: i + 4 + ln]
        if tag == 0x5455 and len(body) >= 5 and body[0] & 1:
            return bj(struct.unpack_from("<I", body, 1)[0])
        if tag == 0x000A and len(body) >= 32:
            j = 4
            while j + 4 <= len(body):
                t2, l2 = struct.unpack_from("<HH", body, j)
                if t2 == 1 and l2 >= 24:
                    ft = struct.unpack_from("<Q", body, j + 4)[0]
                    return bj(ft / 1e7 - 11644473600)
                j += 4 + l2
        i += 4 + ln
    return ""


def list_zip(fh, label: str, rows: list, depth=0):
    z = zipfile.ZipFile(fh)
    if z.comment:
        rows.append((label, "（压缩包注释）", "注释", 0, 0, z.comment.decode("utf-8", "replace")[:200], "", "", "", ""))
    for info in z.infolist():
        name = zname(info)
        enc = bool(info.flag_bits & 1) or info.compress_type == 99
        y, mo, d, h, mi, s = info.date_time
        dos = f"{y:04d}-{mo:02d}-{d:02d} {h:02d}:{mi:02d}:{s:02d}"
        rows.append((label, name, "目录" if info.is_dir() else "文件", info.file_size, info.compress_size, dos,
                     zextra_utc(info.extra), "加密" if enc else "", METHODS.get(info.compress_type, str(info.compress_type)),
                     f"{info.CRC:08x}"))
        if depth == 0 and not enc and not info.is_dir() and name.lower().endswith(".zip") and info.file_size <= NEST_MAX:
            try:
                inner = io.BytesIO(z.read(info))
                list_zip(inner, f"{label}!/{name}", rows, depth + 1)
            except (zipfile.BadZipFile, RuntimeError, NotImplementedError, OSError, EOFError) as e:
                rows.append((f"{label}!/{name}", "（打不开）", "错误", 0, 0, "", "", "", str(e)[:80], ""))
    return z


def tname(s: str) -> str:
    """tar 里的名字不是 UTF-8 时（Windows 上打的包常是 GBK），tarfile 会留下代理字符，打印就崩；按 GBK/Big5 重解"""
    try:
        s.encode("utf-8")
        return s
    except UnicodeEncodeError:
        raw = s.encode("utf-8", "surrogateescape")
        for enc in ("gbk", "big5"):
            try:
                return raw.decode(enc)
            except UnicodeDecodeError:
                continue
        return raw.decode("utf-8", "replace")


def list_tar(fh, label: str, rows: list):
    with tarfile.open(fileobj=fh, mode="r:*") as t:
        for m in t:
            kind = "目录" if m.isdir() else "链接" if (m.issym() or m.islnk()) else "文件"
            rows.append((label, tname(m.name) + (f" -> {tname(m.linkname)}" if m.linkname else ""), kind, m.size, "", "", bj(m.mtime), "",
                         f"{m.uname or m.uid}:{m.gname or m.gid} {oct(m.mode)[-4:]}", ""))


def sniff(fh) -> str:
    head = fh.read(0x8010)  # ISO 的标志在 0x8001
    fh.seek(0)
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return "zip"
    if head[:6] == b"7z\xbc\xaf\x27\x1c":
        return "7z"
    if head[:4] == b"Rar!":
        return "rar"
    if head[:8] == b"MSWIM\x00\x00\x00":
        return "wim"
    if head[:4] == b"MSCF":
        return "cab"
    if head[0x8001:0x8006] == b"CD001":
        return "iso"
    if head[:2] == b"\x1f\x8b" or head[:3] == b"BZh" or head[:6] == b"\xfd7zXZ\x00":
        return "压缩流"
    if len(head) >= 262 and head[257:262] == b"ustar":
        return "tar"
    return "未知"


def stage(fh, local: Path | None, stem: str, limit_mb: int) -> Path | str:
    """bz.exe 只认本地文件：镜像里的包拷一份到 tmp/arc/（原件不动；同名同大小的已经拷过就直接用）。拷不了返回原因"""
    if local:
        return local
    fh.seek(0, 2)
    size = fh.tell()
    fh.seek(0)
    if size > limit_mb << 20:
        return f"包有 {size / 2**20:.0f} MB，超过 --stage-max {limit_mb} MB，没拷出来列（要看就把 --stage-max 调大）"
    d = ROOT / "tmp" / "arc"
    d.mkdir(parents=True, exist_ok=True)
    dst = d / f"{size}_{re.sub(r'[^\w.\-]+', '_', stem)[:80]}"
    if dst.is_file() and dst.stat().st_size == size:
        return dst
    part = dst.with_name(dst.name + ".part")
    with open(part, "wb") as o:
        while chunk := fh.read(8 << 20):
            o.write(chunk)
    part.replace(dst)
    fh.seek(0)
    return dst


def bz_run(args: list, timeout=600) -> tuple[int, str]:
    """跑 bz.exe；stdin 关掉，遇到要口令的包它会直接报错退出，不会卡住等输入"""
    try:
        r = subprocess.run([str(BZ), *args], stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return -1, f"bz.exe 超时（{timeout} 秒）"
    return r.returncode, r.stdout.decode("utf-8", "replace") + r.stderr.decode("utf-8", "replace")


def bz_error(out: str) -> str:
    if re.search(r"password", out, re.I):
        return "要口令"
    errs = [x.strip() for x in out.splitlines() if "ERROR" in x.upper()]
    return errs[-1] if errs else (out.strip().splitlines() or [""])[-1][:200]


def list_bz(path: Path, label: str, rows: list) -> tuple[str, str]:
    """bz l 列成员。返回 (格式, 错误)；错误为空表示列成功"""
    rc, out = bz_run(["l", str(path)])
    m = re.search(r"Archive format:\s*(.+)", out)
    fmt = m.group(1).strip() if m else ""
    if rc != 0:
        return fmt, bz_error(out)
    # RAR4 存的是压缩那台电脑的本地时间；7z、RAR5、WIM、ISO 存 UTC，bz 按本机时区显示
    local_fmt = fmt.upper().startswith("RAR") and "5" not in fmt
    sep = 0
    for line in out.splitlines():
        if line.startswith("-------------------"):
            sep += 1
            continue
        if sep != 1:
            continue
        g = BZ_LINE.match(line)
        if not g:
            continue
        t, attr, size, comp, name = g.groups()
        kind = "目录" if attr.startswith("D") else "文件"
        t = t.strip()
        rows.append((label, name.replace("\\", "/"), kind, max(int(size), 0), max(int(comp), 0),
                     t if local_fmt else "", "" if local_fmt else t, "", fmt, ""))
    return fmt, ""


def _vint(b: bytes, i: int) -> tuple[int, int]:
    v = s = 0
    while True:
        c = b[i]
        i += 1
        v |= (c & 0x7F) << s
        s += 7
        if not c & 0x80:
            return v, i


def rar_meta(path: Path) -> dict | None:
    """自己读 RAR 的块头（bz l 的列表里看不出来的）：成员是否单独加密、这是第几卷、后面还有没有卷、成员是否跨卷。
    只读头、按数据区大小跳过，不解压不解密。RAR5、RAR4 都认；读不了返回 None（不影响列表）。
    2026-11-20 加：数证杯 2025 的分卷包成员单独加了密（rar -p 不带 -hp），bz 照样列得出名字，原来这里一律写“加密 0”，
    pi 以为能直接解；分卷缺卷也看不出来。"""
    try:
        with open(path, "rb") as f:
            sig = f.read(8)
            meta = {"volume": False, "volno": None, "more": None, "hdr_enc": False, "members": {}}
            if sig == b"Rar!\x1a\x07\x01\x00":
                meta["fmt"] = "RAR5"
                for _ in range(100000):
                    pos = f.tell()
                    head = f.read(7)
                    if len(head) < 6:
                        break
                    hsize, k = _vint(head, 4)
                    hstart = pos + k
                    f.seek(hstart)
                    hb = f.read(hsize)
                    if len(hb) < hsize or hsize == 0:
                        break
                    htype, j = _vint(hb, 0)
                    hflags, j = _vint(hb, j)
                    extra = data = 0
                    if hflags & 1:
                        extra, j = _vint(hb, j)
                    if hflags & 2:
                        data, j = _vint(hb, j)
                    if htype == 1:  # 主头
                        af, j = _vint(hb, j)
                        meta["volume"] = bool(af & 1)
                        if af & 2:
                            meta["volno"], j = _vint(hb, j)
                    elif htype == 2:  # 文件头（3 = 服务头，不算成员）
                        ff, j = _vint(hb, j)
                        _usz, j = _vint(hb, j)
                        _attr, j = _vint(hb, j)
                        j += 4 if ff & 2 else 0
                        j += 4 if ff & 4 else 0
                        _ci, j = _vint(hb, j)
                        _os, j = _vint(hb, j)
                        nl, j = _vint(hb, j)
                        name = hb[j:j + nl].decode("utf-8", "replace")
                        enc = False
                        e = hb[hsize - extra:] if extra else b""
                        k = 0
                        while k < len(e):
                            rsize, k2 = _vint(e, k)
                            rtype, _ = _vint(e, k2)
                            enc |= rtype == 1  # 文件加密记录
                            k = k2 + rsize
                        meta["members"][name] = {"enc": enc, "before": bool(hflags & 8), "after": bool(hflags & 0x10)}
                    elif htype == 4:  # 加密头：-hp，后面全是密文
                        meta["hdr_enc"] = True
                        break
                    elif htype == 5:  # 尾头
                        ef, j = _vint(hb, j)
                        meta["more"] = bool(ef & 1)
                        break
                    f.seek(hstart + hsize + data)
                return meta
            if sig[:7] == b"Rar!\x1a\x07\x00":
                meta["fmt"] = "RAR4"
                f.seek(7)
                for _ in range(100000):
                    pos = f.tell()
                    h = f.read(7)
                    if len(h) < 7:
                        break
                    _crc, htype, hflags, hsize = struct.unpack("<HBHH", h)
                    if hsize < 7:
                        break
                    rest = f.read(hsize - 7)
                    add = 0
                    if htype == 0x73:  # 主头
                        meta["volume"] = bool(hflags & 0x0001)
                        if hflags & 0x0080:
                            meta["hdr_enc"] = True
                            break
                        if meta["volume"] and hflags & 0x0100:
                            meta["volno"] = 0
                    elif htype == 0x74 and len(rest) >= 25:  # 文件头
                        pack, _unp, _host, _fcrc, _ft, _ver, _meth, nsize, _attr = struct.unpack("<IIBIIBBHI", rest[:25])
                        off = 25
                        if hflags & 0x100 and len(rest) >= 33:
                            pack |= struct.unpack("<I", rest[25:29])[0] << 32
                            off = 33
                        raw = rest[off:off + nsize]
                        raw = raw.split(b"\0", 1)[0] if hflags & 0x200 else raw
                        try:
                            name = raw.decode("utf-8")
                        except UnicodeDecodeError:
                            name = raw.decode("gbk", "replace")
                        meta["members"][name.replace("\\", "/")] = {
                            "enc": bool(hflags & 0x04), "before": bool(hflags & 0x01), "after": bool(hflags & 0x02)}
                        add = pack
                    elif htype == 0x7B:  # 尾块
                        meta["more"] = bool(hflags & 0x0001)
                        break
                    elif hflags & 0x8000 and len(rest) >= 4:
                        add = struct.unpack("<I", rest[:4])[0]
                    f.seek(pos + hsize + add)
                return meta
    except (OSError, IndexError, struct.error):
        return None
    return None


def rar_note(meta: dict, fname: str) -> str:
    """分卷 / 成员加密的提示（列表头部打印）"""
    out = []
    if meta.get("volume"):
        n = (meta.get("volno") or 0) + 1
        tail = {True: "后面还有卷", False: "这是最后一卷"}.get(meta.get("more"), "")
        cross = [k for k, v in meta["members"].items() if v["before"] or v["after"]]
        m = re.match(r"(?i)(.*\.part)0*\d+(?:\(\d+\))?\.rar$", fname)
        base = m.group(1) if m else re.sub(r"(?i)\.(rar|r\d\d)$", "", fname)
        out.append(f"分卷包：这是第 {n} 卷" + (f"，{tail}" if tail else "") + "。" +
                   (f"跨卷的成员：{'、'.join(cross[:5])}——要同一套分卷全部拷进同一个目录、名字照原样，才解得出；" if cross else "") +
                   f"同名分卷在全盘清单里找：grep -F '{base}' case/<编号>/files.tsv（同一套各卷一样大，只有最后一卷小；大小对不上的是另一套）")
    enc = [k for k, v in meta.get("members", {}).items() if v["enc"]]
    if enc:
        out.append(f"⚠ 成员单独加了密（rar -p，名字看得见、内容要口令）：{'、'.join(enc[:5])}" + (f" 等 {len(enc)} 个" if len(enc) > 5 else "") +
                   "。只用材料里现成的口令；没有就写“需要口令，未解”")
    return "\n".join(out)


def cat_bz(path: Path, member: str):
    rows = []
    fmt, err = list_bz(path, "", rows)
    if err:
        raise SystemExit(f"列不出成员：{err}" + ("（文件名也加密了；只用材料里现成的口令，没有就写“需要口令，未解”）" if err == "要口令" else ""))
    want = member.replace("\\", "/").strip("/")
    names = [r[1] for r in rows if r[2] == "文件"]
    hit = next((n for n in names if n == want), None) or next((n for n in names if n.lower().endswith(want.lower())), None)
    if not hit:
        raise SystemExit(f"压缩包里没有文件 {member}（先不带 --cat 列一遍，路径照抄）")
    out = ROOT / "tmp" / "arc" / f"x_{os.getpid()}"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    try:
        rc, msg = bz_run(["x", "-y", f"-o:{out}", str(path), hit.replace("/", "\\")])
        f = out / hit
        if not f.is_file():
            e = bz_error(msg)
            raise SystemExit(f"{hit} 是加密成员，不读（要口令；材料里没有现成口令就写“需要口令，未解”）" if e == "要口令"
                             else f"bz.exe 没解出 {hit}：{e}")
        with open(f, "rb") as fh:
            data = fh.read(1 << 20)
    finally:
        shutil.rmtree(out, ignore_errors=True)
    show_bytes(data)


def gz_info(fh) -> str:
    h = fh.read(10)
    if len(h) < 10 or h[:2] != b"\x1f\x8b":
        return ""
    flg, mtime = h[3], struct.unpack_from("<I", h, 4)[0]
    if flg & 4:
        xl = struct.unpack("<H", fh.read(2))[0]
        fh.read(xl)
    name = b""
    if flg & 8:
        while (c := fh.read(1)) not in (b"\x00", b""):
            name += c
    fh.seek(0)
    return f"gzip 里的原文件名 {name.decode('latin-1') or '（没记）'}，压缩时间 {bj(mtime) if mtime else '（没记）'}"


def show_member(fh, kind: str, member: str):
    data = None
    if kind == "zip":
        z = zipfile.ZipFile(fh)
        if "!/" in member:  # 套娃 zip 里的成员：外层路径!/内层路径
            outer, member = member.split("!/", 1)
            oi = next((i for i in z.infolist() if zname(i) == outer or zname(i).lower().endswith(outer.lower())), None)
            if not oi or oi.flag_bits & 1 or oi.compress_type == 99 or oi.file_size > NEST_MAX:
                raise SystemExit(f"套着的 {outer} 找不到、加密了或太大（>{NEST_MAX >> 20} MB）")
            z = zipfile.ZipFile(io.BytesIO(z.read(oi)))
        names = {zname(i): i for i in z.infolist()}
        info = names.get(member) or next((i for n, i in names.items() if n.lower().endswith(member.lower())), None)
        if not info:
            raise SystemExit(f"压缩包里没有 {member}（先不带 --cat 列一遍，路径照抄）")
        if info.flag_bits & 1 or info.compress_type == 99:
            raise SystemExit(f"{zname(info)} 是加密成员，不读（要口令；材料里没有现成口令就写“需要口令，未解”）")
        with z.open(info) as m:
            data = m.read(1 << 20)
    else:
        with tarfile.open(fileobj=fh, mode="r:*") as t:
            m = next((x for x in t if tname(x.name) == member or tname(x.name).lower().endswith(member.lower())), None)
            if not m or not m.isfile():
                raise SystemExit(f"压缩包里没有文件 {member}")
            data = t.extractfile(m).read(1 << 20)
    show_bytes(data)


def show_bytes(data: bytes):
    """文本直接显示（UTF-16/UTF-8/GBK 依次试），二进制给前 256 字节的 hex"""
    head = data[:4096]
    if head.count(b"\x00") > max(2, len(head) // 50) and data[:2] not in (b"\xff\xfe", b"\xfe\xff"):
        print(f"[二进制，{len(data)} 字节（最多读 1MB）] 前 256 字节：")
        for off in range(0, min(256, len(data)), 16):
            c = data[off: off + 16]
            print(f"{off:08x}  {c.hex(' '):<48}  {''.join(chr(x) if 32 <= x < 127 else '.' for x in c)}")
        return
    for enc in ("utf-16", "utf-8-sig", "gbk") if data[:2] in (b"\xff\xfe", b"\xfe\xff") else ("utf-8-sig", "gbk"):
        try:
            print(data.decode(enc))
            return
        except UnicodeDecodeError:
            continue
    print(data.decode("utf-8", "replace"))


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("src")
    ap.add_argument("spec", nargs="?")
    ap.add_argument("--find", action="append", default=[])
    ap.add_argument("--cat")
    ap.add_argument("--name")
    ap.add_argument("--stem", help="TSV 文件名用的名字（默认取压缩包文件名）")
    ap.add_argument("--max", type=int, default=200, help="屏幕最多列几行（TSV 不限）")
    ap.add_argument("--stage-max", type=int, default=4096, help="7z/rar/iso/cab/wim 在镜像里时，最多拷多大（MB）出来列")
    a = ap.parse_args()
    fh, label, local = open_src(a.src, a.spec)
    kind = sniff(fh)
    stem = Path((a.spec or a.src).replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]).name
    print(f"压缩包：{label}（格式 {kind}）")
    if kind == "未知":
        print("认不出格式（可能只是改了扩展名、被截断或整个加密了）。能做的：strs.py 看明文字符串、hex 看文件头。")
        return 0
    if kind in BZ_KINDS and not BZ:
        print(f"本机没有 Bandizip（bz.exe），{kind} 的成员列不出。能做的：strs.py 看明文字符串、hex 看文件头"
              + ("；WIM/ESD 用 dx tools/wim.py" if kind == "wim" else "") + "。")
        return 0
    path = stage(fh, local, stem, a.stage_max) if kind in BZ_KINDS else None
    if isinstance(path, str):
        print(path)
        return 0
    if a.cat:
        if kind in BZ_KINDS:
            cat_bz(path, a.cat)
        else:
            show_member(fh, "zip" if kind == "zip" else "tar", a.cat)
        return 0
    rows = []
    try:
        if kind in BZ_KINDS:
            fmt, err = list_bz(path, stem, rows)
            if err == "要口令":
                print("⚠ 文件名也加密了（7z 头加密或 rar 加了 -hp），不输口令列不出成员。"
                      "只用材料里现成的口令；没有就写“需要口令，未解”，口径写包名、大小、格式。")
                return 0
            if err:
                meta = rar_meta(path) if kind == "rar" else None
                if meta and meta.get("volume") and meta.get("volno"):  # 分卷的第 2 卷起：bz 只认从第 1 卷打开
                    print(f"这是分卷包的第 {meta['volno'] + 1} 卷（不是第 1 卷），bz.exe 只能从第 1 卷打开整套；下面是从块头读到的。")
                    for name, mm in meta["members"].items():
                        flags = "、".join(x for x, y in (("续前卷", mm["before"]), ("续到下卷", mm["after"]), ("加密", mm["enc"])) if y)
                        print(f"  成员：{name}" + (f"（{flags}）" if flags else ""))
                    note = rar_note(meta, Path(a.spec or a.src).name.replace("\\", "/").split("/")[-1])
                    if note:
                        print(note)
                    return 0
                print(f"bz.exe 列不出：{err}（可能被截断、分卷不全或只是改了扩展名）")
                return 1
            print(f"bz.exe 识别为 {fmt}" + ("" if local else f"（从镜像拷到 {path.relative_to(ROOT).as_posix()} 列的，原件不动）"))
            meta = rar_meta(path) if kind == "rar" else None
            if meta:
                for i, r in enumerate(rows):
                    mm = meta["members"].get(r[1])
                    if mm and mm["enc"] and r[7] != "加密":
                        rows[i] = r[:7] + ("加密",) + r[8:]
                note = rar_note(meta, Path(a.spec or a.src).name.replace("\\", "/").split("/")[-1])
                if note:
                    print(note)
        elif kind == "zip":
            list_zip(fh, stem, rows)
        else:
            gi = gz_info(fh) if kind == "压缩流" else ""
            try:
                list_tar(fh, stem, rows)
            except tarfile.ReadError:
                print(gi or "压缩流里不是 tar（单个文件压缩）")
                return 0
            if gi:
                print(gi)
    except zipfile.BadZipFile as e:
        print(f"zip 结构读不了：{e}（可能被截断或只是改了扩展名）")
        return 1
    files = [r for r in rows if r[2] == "文件"]
    enc = sum(1 for r in rows if r[7] == "加密")
    print(f"成员 {len(rows)} 个（文件 {len(files)}，加密 {enc}），解压后共 {sum(int(r[3] or 0) for r in files)} 字节")
    if enc:
        print("⚠ 有加密成员：名字、大小、时间能看，内容要口令（只用材料里现成的口令，没有就写“需要口令，未解”）")
    nest = sorted({r[0] for r in rows if "!/" in r[0]})
    if nest:
        print(f"里面还套着 {len(nest)} 个 zip，已展开一层：{'、'.join(n.split('!/', 1)[1] for n in nest[:10])}")
    if kind == "zip":
        print("时间列：DOS=压缩时那台电脑的本地时间（不带时区）；UTC换算=扩展字段里的 UTC 时间换成北京时间（有才有）")
    elif kind in BZ_KINDS:
        off = dt.datetime.now().astimezone().utcoffset()
        tz = "北京时间" if off == dt.timedelta(hours=8) else f"本机时区 UTC{off}（不是 +8，要自己换算）"
        print(f"时间列：7z/RAR5/WIM/ISO 存的是 UTC，bz 按本机时区显示 = {tz}，在“UTC换算”列；"
              "RAR4 存压缩那台电脑的本地时间，在“DOS时间”列。RAR 成员单独加密已从块头读出（“加密”列）；"
              "7z 成员单独加密的话这里看不出，--cat 读不出来时会说")
    want = [w.lower() for w in a.find]
    shown = [r for r in rows if not want or any(w in f"{r[0]}/{r[1]}".lower() for w in want)]
    print("\n路径\t类型\t大小\tDOS时间\tUTC换算(北京)\t加密\t方法")
    for r in shown[: a.max]:
        where = r[1] if r[0] == stem else f"{r[0].split('!/', 1)[1]}!/{r[1]}"
        print(f"{where}\t{r[2]}\t{r[3]}\t{r[5]}\t{r[6]}\t{r[7]}\t{r[8]}")
    if len(shown) > a.max:
        print(f"…还有 {len(shown) - a.max} 行（--find 词 筛，或 --max 调大）")
    if a.name:
        out = ROOT / "case" / a.name
        out.mkdir(parents=True, exist_ok=True)
        tsv = out / f"arc_{a.stem or Path(stem).stem}.tsv"
        with open(tsv, "w", encoding="utf-8", newline="\n") as o:
            o.write("压缩包\t成员路径\t类型\t大小\t压缩后\tDOS时间(本地,无时区)\tUTC换算(北京时间)\t加密\t方法/属主\tCRC32\n")
            for r in rows:
                o.write("\t".join(str(x).replace("\t", " ").replace("\n", " ") for x in r) + "\n")
        print(f"\n已写 {tsv.relative_to(ROOT).as_posix()}（{len(rows)} 行，cs 能搜）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
