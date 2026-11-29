#!/usr/bin/env python3
r"""旧 NTFS 残留扫描：在整块镜像（含空闲区）里找 MFT 记录（FILE0 签名），还原文件名、路径、在用/已删除、时间，
并解析回收站 $I 记录（原路径、原大小、删除时间）、旧卷卷标、下载来源（Zone.Identifier）。只读，不改检材。

什么时候用：
  - U 盘 / SD 卡被格式化过：现在是 FAT32/exFAT，空闲区里还留着以前 NTFS 的 MFT；
  - FAT/exFAT 的空闲区里看到 UTF-16 文件名、$RECYCLE.BIN、$MFT、$Extend、FILE0 这类字样（这就是旧 MFT，不是"文件内容噪声"）；
  - 当前就是 NTFS 的盘不用它：已删除文件走 `dx .pi/skills/e01-image/scripts/deleted.py`。

用法：
  dx tools/mft_carve.py <镜像(E01/raw/dd/img)> [--name <编号>] [--grep 关键词] [--max 80]
  dx tools/mft_carve.py <镜像> --extract <记录号或文件名的一部分> [--out-file tmp/x]
      取出旧卷里某个文件的内容（按 MFT 记录的簇运行表读），打印 MD5/SHA256/SM3 和文件头；取出后要验证完整性
输出：屏幕摘要（按旧 MFT 分组：旧卷标、格式化时间、还在的文件、已删除项清单、回收站 $I 明细）
      + case/<编号>/mft_carve.tsv（全部记录）+ case/<编号>/mft_deleted.txt（已删除项原路径清单，可直接数行数）
时间一律是 UTC；北京时间用 `python tools/ts.py` 换算或 +8 小时。
"""
import argparse
import collections
import datetime as dt
import re
import struct
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHUNK = 32 * 1024 * 1024
EWF_RE = re.compile(r"\.(e|ex|l|lx|s)01$", re.I)
NS_RANK = {1: 0, 3: 0, 0: 1, 2: 2}  # Win32 / Win32&DOS 优先，其次 POSIX，最后 DOS 短名
R_SEG = re.compile(r"^/\$recycle\.bin/[^/]+/\$R([^/]+)(/.*)?$", re.I)  # 回收站内容 $Rxxxxxx[.ext] 及其子项
RECYCLE_TOP = re.compile(r"^/\$recycle\.bin(/[^/]+)?(/[^/]+)?$", re.I)  # 回收站本身、SID 目录、SID 下的直接子项


def natkey(s: str) -> list:
    """自然排序：temp_2 排在 temp_10 前面。"""
    return [(0, int(x)) if x.isdigit() else (1, x.lower()) for x in re.split(r"(\d+)", s) if x != ""]


def open_image(p: str):
    path = Path(p)
    if EWF_RE.search(path.name):
        from dissect.evidence.ewf import EWF, find_files  # dx 环境自带

        ewf = EWF(find_files(path))
        return ewf.open(), ewf.size
    fh = open(path, "rb")
    fh.seek(0, 2)
    size = fh.tell()
    fh.seek(0)
    return fh, size


def ft(v: int) -> str:
    if not v or v > 0x7FFFFFFFFFFFFFFF:
        return ""
    try:
        return (dt.datetime(1601, 1, 1) + dt.timedelta(microseconds=v // 10)).strftime("%Y-%m-%d %H:%M:%S")
    except (OverflowError, ValueError):
        return "?"


def fixup(rec: bytes) -> bytes:
    b = bytearray(rec)
    usa_off, usa_cnt = struct.unpack_from("<HH", b, 4)
    if usa_cnt < 2 or usa_off + 2 * usa_cnt > len(b):
        return bytes(b)
    stride = len(b) // (usa_cnt - 1)
    for i in range(1, usa_cnt):
        pos = i * stride - 2
        b[pos:pos + 2] = b[usa_off + 2 * i:usa_off + 2 * i + 2]
    return bytes(b)


def recycle_info(content: bytes):
    """$I 文件内容 → (原路径, 原大小, 删除时间UTC)；不是 $I 格式返回 None。"""
    if len(content) < 24:
        return None
    ver, osize, dtime = struct.unpack_from("<QQQ", content, 0)
    if ver == 2 and len(content) >= 28:
        n = struct.unpack_from("<I", content, 24)[0]
        orig = content[28:28 + 2 * n].decode("utf-16-le", "replace").rstrip("\x00")
    elif ver == 1:
        orig = content[24:24 + 520].decode("utf-16-le", "replace").split("\x00")[0]
    else:
        return None
    return orig, osize, ft(dtime)


def runlist(b: bytes) -> list:
    """非常驻属性的簇运行表 → [(起始簇号 或 None=稀疏, 簇数), …]。"""
    runs, lcn, i = [], 0, 0
    while i < len(b) and b[i]:
        ls, os_ = b[i] & 15, b[i] >> 4
        i += 1
        n = int.from_bytes(b[i:i + ls], "little")
        i += ls
        if os_:
            lcn += int.from_bytes(b[i:i + os_], "little", signed=True)
            i += os_
            runs.append((lcn, n))
        else:
            runs.append((None, n))
    return runs


def do_extract(fh, groups: dict, want: str, out_file: str) -> int:
    """按旧 MFT 记录里的簇运行表，把文件内容从旧 NTFS 的簇里读出来。
    旧卷的簇大小和起点用 $MFT（记录 0）与 $MFTMirr（记录 1）两处的位置反推，不依赖已被覆盖的引导扇区。"""
    import hashlib

    base, recs = max(groups.items(), key=lambda kv: len(kv[1]))
    by = {}
    for r in recs:
        by.setdefault(r["recno"], r)
    cands = [r for r in recs if r["names"] and (str(r["recno"]) == want or want.lower() in r["names"][0][1].lower())]
    cands = [r for r in cands if r["runs"]] or cands
    if not cands:
        print(f"没找到记录号或文件名含 {want} 的记录。先不带 --extract 跑一遍，看 TSV 里的记录号。")
        return 2
    r = max(cands, key=lambda x: x["data"][1] if x["data"] else 0)
    name, size = r["names"][0][1], (r["data"][1] if r["data"] else 0)
    if not r["runs"]:
        print(f"记录 {r['recno']}（{name}）没有簇运行表：内容是常驻的（就在 MFT 记录里）或运行表在扩展记录里，这里取不了。")
        return 2
    mirror = [b for b, rs_ in groups.items() if b != base and any(x["recno"] == 0 for x in rs_)]
    cs = None
    if mirror and 0 in by and 1 in by and by[0]["runs"] and by[1]["runs"]:
        d_lcn = by[1]["runs"][0][0] - by[0]["runs"][0][0]
        if d_lcn and (mirror[0] - base) % d_lcn == 0:
            cs = (mirror[0] - base) // d_lcn
    how = "由 $MFT 和 $MFTMirr 的位置反推"
    if not cs or cs & (cs - 1) or not 512 <= cs <= 2 ** 21:
        cs, how = 4096, "没能反推，按常见的 4096 假设（结果要核对文件头）"
    vol = base - by[0]["runs"][0][0] * cs if 0 in by and by[0]["runs"] else None
    if vol is None or vol < 0:
        print("没有 $MFT 记录（记录 0）的位置信息，算不出旧卷起点，取不了内容。")
        return 2
    out = Path(out_file) if out_file else ROOT / "tmp" / f"carved_{r['recno']}_{re.sub(r'[^\\w.\\-]+', '_', name)}"
    out.parent.mkdir(parents=True, exist_ok=True)
    left = size
    hs = {"md5": hashlib.md5(), "sha256": hashlib.sha256()}
    try:
        hs["sm3"] = hashlib.new("sm3")
    except ValueError:
        pass
    head = b""
    with open(out, "wb") as o:
        for lcn, n in r["runs"]:
            todo = min(left, n * cs)
            if todo <= 0:
                break
            if lcn is None:
                chunk_iter = [bytes(min(todo, 1 << 24))] * 0
                o.write(bytes(todo))
                for h in hs.values():
                    h.update(bytes(todo))
                left -= todo
                continue
            fh.seek(vol + lcn * cs)
            while todo > 0:
                buf = fh.read(min(todo, 16 << 20))
                if not buf:
                    break
                head = head or buf[:8]
                o.write(buf)
                for h in hs.values():
                    h.update(buf)
                todo -= len(buf)
                left -= len(buf)
    print(f"记录 {r['recno']}：{name}，大小 {size} 字节，{len(r['runs'])} 段簇运行")
    print(f"旧卷起点偏移 {vol}（扇区 {vol // 512}），簇大小 {cs}（{how}）")
    print(f"已写出 {out}（{out.stat().st_size} 字节{'，不完整！' if left else ''}）；文件头 {head.hex(' ')}")
    for k, h in hs.items():
        print(f"  {k.upper()}: {h.hexdigest().upper()}")
    if "sm3" not in hs:
        print("  （这个 Python 的 hashlib 不支持 SM3）")
    print("注意：旧卷的簇在格式化后可能被新文件系统覆盖。先看文件头对不对（zip/apk 是 50 4B 03 04），"
          "再用 unzip -t 或对应工具验证完整性；验证通过才能把哈希当答案。")
    return 0


def parse(rec: bytes) -> dict:
    rec = fixup(rec)
    r = {
        "flags": struct.unpack_from("<H", rec, 0x16)[0],
        "recno": struct.unpack_from("<I", rec, 0x2C)[0],
        "names": [], "si": None, "data": None, "ads": [], "zone": "", "label": "", "runs": [],
    }
    off = struct.unpack_from("<H", rec, 0x14)[0]
    while 0x18 <= off <= len(rec) - 16:
        atype, alen = struct.unpack_from("<II", rec, off)
        if atype == 0xFFFFFFFF or alen < 16 or off + alen > len(rec):
            break
        nonres = rec[off + 8]
        nlen = rec[off + 9]
        noff = struct.unpack_from("<H", rec, off + 10)[0]
        aname = rec[off + noff:off + noff + 2 * nlen].decode("utf-16-le", "replace") if nlen else ""
        if nonres:
            content = b""
            real = struct.unpack_from("<Q", rec, off + 0x30)[0] if alen >= 0x38 else 0
            if atype == 0x80 and not aname and alen >= 0x40:
                r["runs"] = runlist(rec[off + struct.unpack_from("<H", rec, off + 0x20)[0]:off + alen])
        else:
            clen, coff = struct.unpack_from("<IH", rec, off + 0x10)
            content = rec[off + coff:off + coff + clen]
            real = clen
        if atype == 0x10 and len(content) >= 32:
            r["si"] = struct.unpack_from("<QQQQ", content, 0)
        elif atype == 0x30 and len(content) >= 0x42:
            parent = struct.unpack_from("<Q", content, 0)[0] & 0xFFFFFFFFFFFF
            fn_times = struct.unpack_from("<QQQQ", content, 8)
            n, ns = content[0x40], content[0x41]
            name = content[0x42:0x42 + 2 * n].decode("utf-16-le", "replace")
            r["names"].append((ns, name, parent, fn_times))
        elif atype == 0x60 and content:
            r["label"] = content.decode("utf-16-le", "replace")
        elif atype == 0x80:
            if not aname:
                r["data"] = (bool(nonres), real, content)
            else:
                r["ads"].append(aname)
                if aname == "Zone.Identifier" and content:
                    txt = content.decode("utf-8", "replace")
                    zid = re.search(r"ZoneId=(\d)", txt)
                    urls = re.findall(r"(?:HostUrl|ReferrerUrl)=(\S+)", txt)
                    r["zone"] = f"下载来源 ZoneId={zid.group(1) if zid else '?'} " + " ".join(urls)
        off += alen
    r["names"].sort(key=lambda x: NS_RANK.get(x[0], 3))
    return r


def scan(fh, size: int) -> list:
    found = []
    pos = 0
    t0 = time.time()
    tty = sys.stderr.isatty()
    next_report = 4 * 2**30
    while pos < size:
        fh.seek(pos)
        buf = fh.read(CHUNK + 4096)
        if not buf:
            break
        i = buf.find(b"FILE0")
        while i != -1 and i < CHUNK:
            if (pos + i) % 512 == 0 and i + 0x30 <= len(buf):
                rs = struct.unpack_from("<I", buf, i + 0x1C)[0]
                rs = rs if rs in (1024, 4096) else 1024
                rec = buf[i:i + rs]
                if len(rec) == rs:
                    try:
                        r = parse(rec)
                        r["off"], r["rs"] = pos + i, rs
                        found.append(r)
                    except (struct.error, IndexError):
                        pass
            i = buf.find(b"FILE0", i + 1)
        pos += CHUNK
        msg = f"已扫 {min(pos, size) / 2**30:.1f}/{size / 2**30:.1f} GB，找到 {len(found)} 条，{time.time() - t0:.0f} 秒"
        if tty:
            print(f"\r  {msg}", end="", file=sys.stderr, flush=True)
        elif pos >= next_report:
            print(f"  {msg}", file=sys.stderr, flush=True)
            next_report += 4 * 2**30
    if tty:
        print(file=sys.stderr)
    return found


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description="旧 NTFS 残留（MFT 记录 + 回收站 $I）扫描")
    ap.add_argument("image")
    ap.add_argument("--name", help="案件编号，输出到 case/<编号>/mft_carve.tsv（默认用镜像文件名）")
    ap.add_argument("--grep", help="屏幕只显示路径/备注里含这个关键词的（不区分大小写）")
    ap.add_argument("--max", type=int, default=80, help="每组屏幕最多显示多少项（TSV 里是全部）")
    ap.add_argument("--extract", help="取出某个文件的内容：给记录号或文件名的一部分（如 base.apk），按旧 MFT 的簇运行表读")
    ap.add_argument("--out-file", help="--extract 的输出文件（默认 tmp/carved_<记录号>_<文件名>）")
    a = ap.parse_args()

    t0 = time.time()
    fh, size = open_image(a.image)
    found = scan(fh, size)
    print(f"镜像 {a.image}（{size} 字节），扫描用时 {time.time() - t0:.1f} 秒")
    if not found:
        print("没有找到 MFT 记录（FILE0）：盘上没有 NTFS 残留。")
        return 0

    groups = collections.defaultdict(list)
    for r in found:
        groups[r["off"] - r["recno"] * r["rs"]].append(r)
    if a.extract:
        return do_extract(fh, groups, a.extract, a.out_file)
    print(f"找到 MFT 记录 {len(found)} 条，按 MFT 起点分成 {len(groups)} 组（一组 ≈ 一个旧 NTFS 卷的 MFT）")
    if len(found) > 20000:
        print("⚠ 记录很多：这块盘本身多半就是 NTFS。当前 NTFS 的已删除文件用 deleted.py；本工具适合格式化过的小盘。")

    name = a.name or Path(a.image).stem
    out_dir = ROOT / "case" / name
    out_dir.mkdir(parents=True, exist_ok=True)
    tsv = out_dir / "mft_carve.tsv"
    (out_dir / "mft_deleted.txt").unlink(missing_ok=True)  # 每次重写（下面按组追加）
    cols = ["组", "偏移", "记录号", "状态", "路径", "大小", "SI创建UTC", "SI修改UTC", "SI记录改UTC", "SI访问UTC",
            "FN创建UTC", "FN修改UTC", "备注"]
    rows = []
    kw = (a.grep or "").lower()
    scattered = []

    for gi, (base, recs) in enumerate(sorted(groups.items(), key=lambda kv: -len(kv[1])), 1):
        by = {}
        for r in recs:
            by.setdefault(r["recno"], r)
        named = [r for r in recs if r["names"]]
        if len(recs) <= 4 and (set(by) <= {0, 1, 2, 3} or not named):
            scattered.append((gi, base, len(recs), set(by) <= {0, 1, 2, 3}))
        cache = {}

        def path_of(recno, depth=0):
            if recno in cache:
                return cache[recno]
            if recno == 5:
                return ""
            r = by.get(recno)
            if r is None or not r["names"]:
                return f"<记录{recno}>"
            _, nm, parent, _ = r["names"][0]
            p = nm if (parent == recno or depth > 64) else f"{path_of(parent, depth + 1)}/{nm}"
            cache[recno] = p
            return p

        # 回收站：$I<id> 记着原路径，同号的 $R<id> 是内容（文件或整个文件夹）
        recyc = {}
        for r in named:
            nm = r["names"][0][1]
            d = r["data"]
            if nm.upper().startswith("$I") and d and not d[0]:
                info = recycle_info(d[2])
                if info:
                    recyc[nm[2:].upper()] = (*info, nm)

        alive, direct_del, r_only = [], [], []
        deleted = {}  # 原路径 → (是不是文件夹, 删除时间UTC, 原大小)
        dir_ids = set()
        for r in sorted(named, key=lambda x: path_of(x["recno"]).lower()):
            p = "/" + path_of(r["recno"]).lstrip("/")
            is_dir = bool(r["flags"] & 2)
            st = ("在用" if r["flags"] & 1 else "已删除") + ("-目录" if is_dir else "-文件")
            d = r["data"]
            size_ = d[1] if d else ""
            nm = r["names"][0][1]
            note = []
            orig = ""
            if nm.upper().startswith("$I") and nm[2:].upper() in recyc:
                o, s, t, _ = recyc[nm[2:].upper()]
                note.append(f"回收站原路径={o}；原大小={s}；删除时间UTC={t}")
            m = R_SEG.search(p)
            if m and m.group(1).upper() in recyc:
                rest = (m.group(2) or "").replace("/", "\\")
                orig = recyc[m.group(1).upper()][0] + rest
                note.append(f"原路径={orig}")
            if r["zone"]:
                note.append(r["zone"])
            ads = [x for x in r["ads"] if x != "Zone.Identifier"]
            if ads:
                note.append("ADS=" + ",".join(ads))
            if d and not d[0] and 0 < d[1] <= 700 and not nm.upper().startswith("$I"):
                note.append("常驻小文件（内容就在 MFT 记录里）")
            si = r["si"] or (0, 0, 0, 0)
            fnt = r["names"][0][3]
            rows.append([gi, r["off"], r["recno"], st, p, size_, ft(si[0]), ft(si[1]), ft(si[2]), ft(si[3]),
                         ft(fnt[0]), ft(fnt[1]), "；".join(note)])
            if r["recno"] < 16 or p.lower().startswith("/$extend"):
                continue  # NTFS 系统元文件，只进 TSV
            top = RECYCLE_TOP.match(p)
            if top:  # 回收站本体、SID 目录、SID 下的 $I/$R/desktop.ini
                if top.group(2) and re.match(r"\$R", nm, re.I):
                    if nm[2:].upper() in recyc:
                        if is_dir:
                            dir_ids.add(nm[2:].upper())
                    else:
                        r_only.append(nm)
                continue
            if orig:  # 回收站里某个文件夹下面的子项，真名还在
                deleted[orig] = (is_dir, "", size_)
            elif m:  # 在回收站的 $R 文件夹下，但对应的 $I 找不到了
                r_only.append(f"{nm}（在 $R{m.group(1)} 里）")
            elif r["flags"] & 1:
                alive.append((is_dir, p, size_, ft(si[1]), "；".join(note)))
            else:
                direct_del.append((is_dir, p, size_, ft(si[1]), "；".join(note)))
        for key, (o, s, t, _) in recyc.items():
            deleted[o] = (key in dir_ids, t, s)

        if any(g[0] == gi for g in scattered):
            continue
        fmt_time = ft(by[0]["si"][0]) if 0 in by and by[0]["si"] else "?"
        label = by[3]["label"] if 3 in by else ""
        inuse = sum(1 for r in recs if r["flags"] & 1)
        print(f"\n== 组 {gi}：MFT 起点偏移 {base}（扇区 {base // 512}），记录 {len(recs)} 条 ==")
        print(f"  旧卷卷标：{label or '（未找到 $Volume 记录）'}；$MFT 创建时间 UTC（≈格式化成 NTFS 的时间）：{fmt_time}")
        print(f"  在用 {inuse} / 已删除 {len(recs) - inuse}（含系统元文件）。整个旧卷被重新格式化时，\"在用\"只表示格式化前它还在。")

        def lines(items, title):
            items = [x for x in items if not kw or kw in (x[1] + x[4]).lower()]
            if not items:
                return
            print(f"  {title} {len(items)} 项：")
            for is_dir, p, sz, mt, note in items[:a.max]:
                print(f"    [{'目录' if is_dir else '文件'}] {p}" + ("" if is_dir or sz == "" else f"  大小={sz}")
                      + f"  修改UTC={mt}" + (f"  {note}" if note else ""))
            if len(items) > a.max:
                print(f"    …… 还有 {len(items) - a.max} 项，见 TSV 或用 --grep 缩小")

        lines(alive, "格式化前还在的文件和目录（不含系统元文件和回收站）")
        lines(direct_del, "不经回收站、记录标记为已删除的")
        dn = sorted((o for o in deleted if not kw or kw in o.lower()), key=natkey)
        if dn:
            nd = sum(1 for o in dn if deleted[o][0])
            print(f"  进过回收站的已删除项（按原路径去重）{len(dn)} 个：文件 {len(dn) - nd}、文件夹 {nd}")
            bydir = collections.defaultdict(list)
            for o in dn:
                parent, _, leaf = o.rpartition("\\")
                bydir[parent + "\\"].append(leaf + ("（文件夹）" if deleted[o][0] else ""))
            for parent, leaves in bydir.items():
                print(f"    {parent} ：{', '.join(leaves)}")
            with open(out_dir / "mft_deleted.txt", "a", encoding="utf-8") as f:
                for o in dn:
                    is_dir, t, s = deleted[o]
                    f.write(f"{o}\t{'文件夹' if is_dir else '文件'}\t{t}\t{s}\n")
        if recyc:
            print(f"  回收站 $I 明细 {len(recyc)} 条（删除时间 UTC｜原路径｜原大小）：")
            for o, s, t, _ in sorted(recyc.values(), key=lambda v: (v[2], natkey(v[0]))):
                if not kw or kw in o.lower():
                    print(f"    {t}｜{o}｜{s}")
        if r_only:
            print(f"  只有 $R 内容、找不到对应 $I 的 {len(r_only)} 项（原名不可考）：{', '.join(sorted(r_only))}")

    if scattered:
        desc = "、".join(f"组{g}（{n} 条{'，$MFTMirr 备份' if m else '，零散记录'}）" for g, _, n, m in scattered)
        print(f"\n另有 {desc}：多为 $MFTMirr 或 $LogFile 里的记录副本，只进 TSV。")

    with open(tsv, "w", encoding="utf-8-sig", newline="") as f:
        f.write("\t".join(cols) + "\n")
        for row in rows:
            f.write("\t".join(str(x).replace("\t", " ") for x in row) + "\n")
    print(f"\n[TSV] {tsv}（{len(rows)} 行，全部记录，含系统元文件）")
    if (out_dir / "mft_deleted.txt").exists():
        print(f"[清单] {out_dir / 'mft_deleted.txt'}（进过回收站的已删除项：原路径、类型、删除时间 UTC、原大小）")
    print("提示：$I、Zone.Identifier 等常驻内容就在记录里，本工具已解析。要取出某个文件的内容（如旧卷里的 apk、文档）："
          f"dx tools/mft_carve.py \"{a.image}\" --extract <记录号或文件名>，它按旧 MFT 的簇运行表读，"
          "并给出 MD5/SHA256/SM3；旧簇可能已被覆盖，取出后先验证文件头和完整性。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
