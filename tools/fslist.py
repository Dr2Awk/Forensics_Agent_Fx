#!/usr/bin/env python3
r"""全盘文件清单 + 小文本合集：检材里每个文件的路径/大小/时间列进 files.tsv，小文本文件的内容合进 smalltext.txt。
之后找文件、数文件、查配置内容都只要 grep 一次（或用 cs 一起搜）。只读，不改检材。

用法（工作区根目录；dx 是带 dissect 的 Python）：
  dx tools/fslist.py <镜像或目录> --name <编号>       生成 case/<编号>/files.tsv 和 smalltext.txt
        [--max-secs 900] 列清单的时间上限（大 Windows 盘先列 Users、ProgramData，超时就停并注明）
        [--text-kb 64]   小文本的单文件上限；[--text-mb 40] 合集总上限
  dx tools/fslist.py cat <镜像> "fs1:/路径"            打印一个文件（文本直接显示，二进制显示十六进制开头）
  dx tools/fslist.py cp  <镜像> "fs1:/路径" [-o tmp/]  把一个文件拷出来（路径照抄 files.tsv 第 1、2 列）
  dx tools/fslist.py cpmany <镜像> --list <清单> -o <目录> [--max-mb 80]  一次打开镜像拷出清单里的多个文件（每行一个 fsN:/路径），
        拷成 <目录>/<序号><原扩展名>；每个文件打印一行：序号、路径、拷出的文件、字节数、出错原因（ocr index 用它）
  dx tools/fslist.py ls  <镜像> "fs1:/目录"            列一个目录的直接子项（类型、大小、修改时间）
  dx tools/fslist.py ls -R <镜像> "fs1:/目录" [--max 3000]  递归列整棵子树（相对路径）
  dx tools/fslist.py where <镜像> "fs1:/路径"          文件在盘上的位置：每段的簇号、分区内扇区、整盘扇区，起始/结束扇区
        （问“起始扇区、结束扇区、所在簇、物理位置”用它；NTFS、ext、FAT、exFAT；小文件驻留在 MFT 里的给记录所在扇区）
  （子命令写在镜像前后都行；路径用双引号，fsN 照抄 files.tsv 第 1 列）

files.tsv 列：fs、路径、类型(f 文件/d 目录/l 链接)、大小(字节)、修改、访问、变更、创建 —— 时间都是北京时间。
fs 编号是镜像里第几个文件系统（文件头注释写了每个 fs 是什么，例如 fs1 = C 盘）。
smalltext.txt：每个文件以 "==== fs<N>:<路径> | <大小> B | 修改 <时间>" 开头，后面是内容。
"""
import argparse
import datetime as dt
import os
import stat as st
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BJ = dt.timezone(dt.timedelta(hours=8))
BIN_EXT = {
    ".db", ".sqlite", ".sqlite3", ".db-wal", ".db-shm", ".wal", ".shm", ".journal", ".png", ".jpg", ".jpeg", ".gif",
    ".webp", ".bmp", ".ico", ".heic", ".mp3", ".mp4", ".m4a", ".amr", ".aac", ".wav", ".ogg", ".opus", ".silk", ".avi",
    ".mkv", ".mov", ".3gp", ".so", ".dex", ".odex", ".vdex", ".oat", ".art", ".apk", ".jar", ".zip", ".gz", ".xz",
    ".7z", ".rar", ".tar", ".bin", ".dat", ".exe", ".dll", ".sys", ".msi", ".pf", ".evtx", ".lnk", ".ttf", ".otf",
    ".woff", ".woff2", ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".wps", ".et", ".dps", ".pak",
    ".cab", ".mui", ".cat", ".etl", ".edb", ".jfm", ".chk", ".blf", ".regtrans-ms", ".tlb", ".ocx", ".cpl", ".pyc",
    ".class", ".idx", ".pack", ".mdb", ".accdb", ".pst", ".ost", ".vmdk", ".vhd", ".vhdx", ".iso", ".img", ".e01",
    ".lock", ".tflite", ".model", ".onnx", ".pb", ".arsc", ".flat", ".hprof", ".ldb", ".sst",
}
WIN_TEXT_EXT = {
    ".txt", ".log", ".ini", ".cfg", ".conf", ".config", ".json", ".xml", ".csv", ".md", ".yml", ".yaml",
    ".properties", ".ps1", ".bat", ".cmd", ".sh", ".py", ".reg", ".html", ".htm", ".js", ".sql", ".env", ".toml",
    ".url", ".vbs", ".plist", ".rdp", ".ovpn", ".pem", ".key", ".pub", ".sol",
}


def bj(ts):
    try:
        if not ts:
            return ""
        return dt.datetime.fromtimestamp(float(ts), BJ).strftime("%Y-%m-%d %H:%M:%S")
    except (OverflowError, OSError, ValueError):
        return ""


DX = Path(__file__).resolve().parent / "dissect-env" / "Scripts" / "python.exe"


def need_dissect():
    """读镜像要 dissect。用没装它的 Python 跑（bash 里的 python 是 Miniconda）时，换 dx 把同一条命令原样重跑；
    arclist.py、wim.py 也经这里读镜像，一样适用。要在打开任何输出文件之前调用。"""
    try:
        import dissect.target  # noqa: F401

        return
    except ImportError:
        pass
    me = Path(sys.argv[0]) if sys.argv and sys.argv[0] not in ("", "-c") else None
    if (DX.is_file() and me is not None and me.is_file() and not os.environ.get("FSLIST_REEXEC")
            and Path(sys.executable).resolve() != DX.resolve()):
        import subprocess

        print(f"（{sys.executable} 没装 dissect，改用 dx 重跑这条命令）", file=sys.stderr, flush=True)
        sys.stdout.flush()
        raise SystemExit(subprocess.call([str(DX), str(me.resolve())] + sys.argv[1:],
                                         env=dict(os.environ, FSLIST_REEXEC="1")))
    raise SystemExit("读镜像要带 dissect 的 Python：dx tools/…（dx = tools/dissect-env/Scripts/python.exe）")


def open_target(src: str):
    need_dissect()
    from dissect.target import Target

    return Target.open(src)


_FS_CACHE = {}
_T_CACHE = {}


def open_filesystems(src: str):
    """返回 [(文件系统, 分区说明)]。dissect 自己认不出分区时（安卓 UFS 物理镜像 blk0_sda.bin 一类是 4096 字节扇区的 GPT），
    按 4096/512 字节扇区重读分区表，逐个分区认文件系统（ext4/f2fs/fat/exfat/ntfs…）。
    BitLocker/LUKS 卷：case/keys.tsv 里登记过、验证过的密钥由 dissect-env 里的钩子自动用上（tools/volkey.py），
    解开的卷排在普通分区后面。"""
    if src in _FS_CACHE:
        return _FS_CACHE[src]
    t = open_target(src)
    _T_CACHE[src] = t
    fss = list(t.filesystems)
    out = [(fs, "") for fs in fss]
    if not out:
        from dissect.target import filesystem
        from dissect.volume import disk

        for dk in list(t.disks):
            for ss in (4096, 512):
                try:
                    dk.seek(0)  # Target.open 读过这个流，位置不在开头，分区表会认不出
                    d = disk.Disk(dk, sector_size=ss)
                    parts = list(d.partitions)
                except Exception:  # noqa: BLE001
                    continue
                got = []
                for p in parts:
                    try:
                        fs = filesystem.open(p.open())
                    except Exception:  # noqa: BLE001
                        continue
                    got.append((fs, f"分区 {p.name or p.number}（{ss} 字节扇区，起始字节 {p.offset}，{p.size / 2**30:.2f} GB）"))
                if got:
                    out = got
                    break
            if out:
                break
    _FS_CACHE[src] = out
    return out


def enc_notes(name: str, src: str):
    """这块镜像里的 BitLocker/LUKS 卷 → (卷列表, files.tsv 头部的 🔒/🔓 行)，同时记进 case/locks.tsv（tools/volkey.py）。"""
    t = _T_CACHE.get(src)
    if t is None:
        return [], []
    try:
        import volkey
    except ImportError:
        return [], []
    return volkey.note_volumes(name, src, t)


def dec_note(i: int, vols) -> str:
    """fsN 是解开的加密卷时，标在它那行后面。"""
    if not vols:
        return ""
    try:
        import volkey

        return volkey.dec_note(i, vols)
    except Exception:  # noqa: BLE001
        return ""


def locked_hint(src: str) -> str:
    """这块镜像还有没解开的加密卷时，fsN 找不到的报错后面补一句怎么解。"""
    try:
        import volkey

        me = volkey.norm_src(src)
        n = sum(1 for r in volkey.read_tsv(volkey.LOCKS, volkey.LOCK_COLS)
                if r["类型"] in volkey.KIND_CN and r["状态"] != "已解开" and volkey.norm_src(r["来源"]) == me)
    except Exception:  # noqa: BLE001
        return ""
    return (f"。这块镜像还有 {n} 个加密卷（BitLocker/LUKS）没解开，里面的文件系统不在编号里：材料里找到恢复密钥或口令后 "
            f"dx tools/volkey.py add \"<值>\" --where \"<出处>\"") if n else ""


def fs_label(fs, i) -> str:
    kind = str(getattr(fs, "__type__", "?"))
    try:
        names = {x.lower() for x in fs.get("/").listdir() if not x.startswith("$")} - {".", "..", "system volume information"}
    except Exception:  # noqa: BLE001
        names = set()
    if not names:
        return f"fs{i} = {kind}，空分区（只有文件系统元数据，多半是恢复分区）"
    if "recovery" in names and len(names) <= 3:
        return f"fs{i} = {kind}，恢复分区"
    if {"windows", "users"} <= names or "windows" in names:
        what = "Windows 系统盘（C 盘）"
    elif "users" in names:
        what = "有 Users 目录的数据盘"
    elif {"data", "app"} <= names or "dalvik-cache" in names:
        what = "安卓数据分区（/data）"
    elif {"etc", "bin"} <= names or {"etc", "usr"} <= names:
        what = "Linux 根分区"
    elif "efi" in names:
        what = "EFI 引导分区"
    elif {"0", "obb"} & names:
        what = "安卓内部存储（/sdcard，0 = 主用户）"
    else:
        what = f"根目录：{', '.join(sorted(names)[:8]) or '空'}"
    return f"fs{i} = {kind}，{what}"


class Walker:
    def __init__(self, deadline, text_kb, text_mb, out_tsv, out_txt, win):
        self.deadline = deadline
        self.text_max = text_kb * 1024
        self.text_budget = text_mb * 1024 * 1024
        self.tsv = out_tsv
        self.txt = out_txt
        self.win = win
        self.n_files = self.n_dirs = self.n_text = 0
        self.text_bytes = 0
        self.truncated = False
        self.errors = 0

    def want_text(self, path: str, size: int) -> bool:
        if size <= 0 or size > self.text_max or self.text_bytes >= self.text_budget:
            return False
        low = path.lower()
        ext = os.path.splitext(low)[1]
        if ext in BIN_EXT or low.endswith((".db-journal", ".db-wal", ".db-shm")):
            return False
        if self.win:
            if ext not in WIN_TEXT_EXT:
                return False
            if low.startswith("/windows/"):
                return low.startswith("/windows/system32/drivers/etc/")
            if "/appdata/local/microsoft/" in low or "/appdata/local/packages/" in low or "/program files" in low:
                return False
            return True
        return True

    def dump_text(self, fsid, path, size, mtime, read):
        try:
            data = read()
        except Exception:  # noqa: BLE001
            return
        if not data:
            return
        text = None
        if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
            try:
                text = data.decode("utf-16")
            except UnicodeDecodeError:
                text = None
        else:
            head = data[:4096]
            if head.count(b"\x00") > max(2, len(head) // 50):
                return
            for enc in ("utf-8", "gbk"):
                try:
                    text = data.decode(enc)
                    break
                except UnicodeDecodeError:
                    continue
        if text is None:
            return
        text = text.replace("\r", "").replace("\x00", "")
        bad = sum(1 for c in text[:4000] if ord(c) < 9 or 13 < ord(c) < 32)
        if bad > len(text[:4000]) // 20:
            return
        self.txt.write(f"==== {fsid}:{path} | {size} B | 修改 {bj(mtime)}\n{text.rstrip()}\n\n")
        self.n_text += 1
        self.text_bytes += len(data)

    def row(self, fsid, path, kind, size, s):
        self.tsv.write("\t".join([fsid, path, kind, str(size), bj(getattr(s, "st_mtime", 0)), bj(getattr(s, "st_atime", 0)),
                                  bj(getattr(s, "st_ctime", 0)), bj(getattr(s, "st_birthtime", 0) or 0)]) + "\n")

    # ---- dissect 文件系统 ----
    def walk_fs(self, fs, fsid, first=()):
        roots = [p for p in first] + ["/"]
        seen = set()
        for r in roots:
            stack = [r]
            while stack:
                if time.time() > self.deadline:
                    self.truncated = True
                    return
                d = stack.pop()
                if d in seen:
                    continue
                seen.add(d)
                try:
                    entries = list(fs.get(d).scandir())
                except Exception:  # noqa: BLE001
                    self.errors += 1
                    continue
                subdirs = []
                for e in entries:
                    name = e.name
                    if name in (".", ".."):
                        continue
                    p = (d.rstrip("/") + "/" + name) if d != "/" else "/" + name
                    s = _lstat(e)
                    mode = getattr(s, "st_mode", 0) or 0
                    if st.S_ISLNK(mode) or _safe(e.is_symlink):
                        self.row(fsid, p, "l", 0, s)
                        continue
                    is_dir = st.S_ISDIR(mode) if mode else _safe(lambda: e.is_dir(follow_symlinks=False))
                    if is_dir:
                        self.n_dirs += 1
                        self.row(fsid, p, "d", 0, s)
                        if p not in seen:
                            subdirs.append(p)
                        continue
                    size = getattr(s, "st_size", 0) or 0
                    self.n_files += 1
                    self.row(fsid, p, "f", size, s)
                    if self.want_text(p, size):
                        self.dump_text(fsid, p, size, getattr(s, "st_mtime", 0), lambda e=e, size=size: _entry(e).open().read(size))
                stack.extend(sorted(subdirs, reverse=True))

    # ---- 本地目录（例如火眼挂载出来的分区）----
    def walk_dir(self, base: Path, fsid):
        stack = [base]
        while stack:
            if time.time() > self.deadline:
                self.truncated = True
                return
            d = stack.pop()
            try:
                entries = list(os.scandir(d))
            except OSError:
                self.errors += 1
                continue
            subdirs = []
            for e in entries:
                rel = "/" + Path(e.path).relative_to(base).as_posix()
                try:
                    s = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                if e.is_symlink():
                    self.row(fsid, rel, "l", 0, s)
                elif e.is_dir(follow_symlinks=False):
                    self.n_dirs += 1
                    self.row(fsid, rel, "d", 0, s)
                    subdirs.append(Path(e.path))
                else:
                    self.n_files += 1
                    self.row(fsid, rel, "f", s.st_size, s)
                    if self.want_text(rel, s.st_size):
                        self.dump_text(fsid, rel, s.st_size, s.st_mtime, lambda p=e.path: open(p, "rb").read(self.text_max))
            stack.extend(sorted(subdirs, reverse=True))


def _safe(fn):
    try:
        return fn()
    except Exception:  # noqa: BLE001
        return False


def _entry(e):
    """scandir 给的是 DirEntry（有 stat/get），FilesystemEntry 要用 get() 取。"""
    g = getattr(e, "get", None)
    if callable(g):
        try:
            return g()
        except TypeError:
            pass
    return e


def _lstat(e):
    try:
        return e.stat(follow_symlinks=False)
    except TypeError:
        pass
    except Exception:  # noqa: BLE001
        return None
    try:
        return _entry(e).lstat()
    except Exception:  # noqa: BLE001
        return None


def build(src: str, name: str, max_secs: int, text_kb: int, text_mb: int) -> int:
    if not Path(src).is_dir():
        need_dissect()  # 先换好 Python 再开输出文件，免得两个进程写同一份清单
    out = ROOT / "case" / name
    out.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    tsv_p, txt_p = out / "files.tsv", out / "smalltext.txt"
    labels = []
    with open(tsv_p, "w", encoding="utf-8", newline="\n") as tsv, open(txt_p, "w", encoding="utf-8", newline="\n") as txt:
        tsv.write(f"# 文件清单（fslist.py，{dt.datetime.now(BJ):%Y-%m-%d %H:%M:%S} 北京时间）来源：{src}\n")
        p = Path(src)
        if p.is_dir():
            w = Walker(t0 + max_secs, text_kb, text_mb, tsv, txt, win=(p / "Windows").is_dir())
            labels = [f"fs0 = 本地目录 {p}"]
            tsv.write(f"# {labels[0]}\n# fs\t路径\t类型\t大小\t修改\t访问\t变更\t创建\n")
            w.walk_dir(p, "fs0")
        else:
            pairs = open_filesystems(src)
            fss = [fs for fs, _ in pairs]
            vols, vlines = enc_notes(name, src)
            labels = [fs_label(fs, i) + (f"；{desc}" if desc else "") + dec_note(i, vols) for i, (fs, desc) in enumerate(pairs)]
            for lb in labels:
                tsv.write(f"# {lb}\n")
            for ln in vlines:  # 🔒 还锁着的 / 🔓 已解开的 BitLocker、LUKS 卷
                tsv.write(ln + "\n")
            if not fss:
                tsv.write("# ⚠ 没认出任何文件系统（加密分区？未知格式？）。看分区表：wsl -e mmls <镜像>\n")
            tsv.write("# fs\t路径\t类型\t大小\t修改\t访问\t变更\t创建\n")
            w = Walker(t0 + max_secs, text_kb, text_mb, tsv, txt, win=False) if not fss else None
            for i, fs in enumerate(fss):
                is_win = "Windows" in labels[i]
                w2 = Walker(t0 + max_secs, text_kb, text_mb, tsv, txt, win=is_win)
                if w is not None:  # 文本预算在多个文件系统间共用
                    w2.text_bytes = w.text_bytes
                first = ("/Users", "/ProgramData") if is_win else ()
                w2.walk_fs(fs, f"fs{i}", first)
                if w is not None:
                    w2.n_files += w.n_files
                    w2.n_dirs += w.n_dirs
                    w2.n_text += w.n_text
                    w2.errors += w.errors
                    w2.truncated = w2.truncated or w.truncated
                w = w2
                if w.truncated:
                    break
        if w.truncated:
            tsv.write(f"# ⚠ 超过 {max_secs} 秒的上限，清单不完整（Windows 盘已优先列 Users、ProgramData）\n")
    secs = time.time() - t0
    print(f"文件清单：{tsv_p.as_posix()}（{w.n_files} 个文件、{w.n_dirs} 个目录{'，⚠ 超时未列完' if w.truncated else ''}；"
          f"读失败 {w.errors} 处）")
    print(f"小文本合集：{txt_p.as_posix()}（{w.n_text} 个文件，{w.text_bytes / 2**20:.1f} MB）")
    for lb in labels:
        print(f"  {lb}")
    print(f"用时 {secs:.0f} 秒。查文件：grep -i 关键词 {tsv_p.relative_to(ROOT).as_posix()}；查内容：cs 关键词")
    return 0


def resolve(src: str, spec: str):
    if ":" not in spec or not spec.startswith("fs"):
        raise SystemExit('路径要写成 files.tsv 里的样子，例如 "fs1:/Users/mb/Desktop/a.txt"')
    fsid, path = spec.split(":", 1)
    p = Path(src)
    if p.is_dir():
        return None, p / path.lstrip("/")
    fss = open_filesystems(src)
    try:
        fs = fss[int(fsid[2:])][0]
    except (ValueError, IndexError):
        raise SystemExit(f"{src} 里没有 {fsid}：认出 {len(fss)} 个文件系统"
                         + ({0: "", 1: "（只有 fs0）"}.get(len(fss), f"（fs0–fs{len(fss) - 1}）")) + "，编号照抄 files.tsv 第 1 列"
                         + locked_hint(src)) from None
    try:
        return fs.get(path), None
    except Exception as e:  # 路径写错：dissect 抛 FileNotFoundError、NotADirectoryError 等，别让一屏 traceback 占上下文
        p = path.rstrip("/")
        parent = p.rsplit("/", 1)[0] or "/"
        raise SystemExit(f"{fsid} 里没有 {path}（{type(e).__name__}）。看上级目录：dx tools/fslist.py ls \"{src}\" \"{fsid}:{parent}\"；"
                         "路径照抄 files.tsv 第 2 列（分大小写的文件系统要一字不差）") from None


def cmd_cat(src, spec):
    ent, local = resolve(src, spec)
    data = local.read_bytes()[: 1 << 20] if local else ent.open().read(1 << 20)
    head = data[:4096]
    if head.count(b"\x00") > max(2, len(head) // 50) and data[:2] not in (b"\xff\xfe", b"\xfe\xff"):
        print(f"[二进制，{len(data)} 字节（最多读 1MB）] 前 256 字节：")
        for off in range(0, min(256, len(data)), 16):
            chunk = data[off: off + 16]
            print(f"{off:08x}  {chunk.hex(' '):<48}  {''.join(chr(c) if 32 <= c < 127 else '.' for c in chunk)}")
        print('要看全部请用 cp 拷出来再用 xxd / strings / sqlq.py')
        return 0
    for enc in ("utf-16", "utf-8", "gbk") if data[:2] in (b"\xff\xfe", b"\xfe\xff") else ("utf-8", "gbk"):
        try:
            print(data.decode(enc))
            return 0
        except UnicodeDecodeError:
            continue
    print(data.decode("utf-8", "replace"))
    return 0


def cmd_cp(src, spec, outdir):
    ent, local = resolve(src, spec)
    dst_dir = Path(outdir)
    dst_dir.mkdir(parents=True, exist_ok=True)
    name = spec.rstrip("/").rsplit("/", 1)[-1]
    dst = dst_dir / name
    if local:
        dst.write_bytes(local.read_bytes())
    else:
        with ent.open() as fh, open(dst, "wb") as o:
            while True:
                b = fh.read(1 << 20)
                if not b:
                    break
                o.write(b)
    print(f"已拷出：{dst.as_posix()}（{dst.stat().st_size} 字节）")
    return 0


def cmd_cpmany(src, listfile, outdir, max_mb=80):
    """一次打开镜像，拷出清单里的多个文件。单个文件出错只记在它那一行，不影响别的。"""
    specs = [x.strip() for x in Path(listfile).read_text(encoding="utf-8-sig").splitlines() if x.strip()]
    dst_dir = Path(outdir)
    dst_dir.mkdir(parents=True, exist_ok=True)
    p = Path(src)
    fss = None if p.is_dir() else open_filesystems(src)
    cap = max_mb << 20
    for i, spec in enumerate(specs):
        err, dst, n = "", None, 0
        try:
            fsid, path = spec.split(":", 1)
            base = path.rstrip("/").rsplit("/", 1)[-1]
            ext = os.path.splitext(base)[1][:12] if "." in base else ""
            dst = dst_dir / f"{i}{ext}"
            if fss is None:
                fh = open(p / path.lstrip("/"), "rb")
            else:
                fh = fss[int(fsid[2:])][0].get(path).open()
            with fh, open(dst, "wb") as o:
                while True:
                    b = fh.read(1 << 20)
                    if not b:
                        break
                    n += len(b)
                    if n > cap:
                        raise ValueError(f"超过 {max_mb} MB")
                    o.write(b)
        except Exception as e:  # noqa: BLE001  路径写错、坏扇区、超大：记下原因接着拷下一个
            err = " ".join(f"{type(e).__name__}: {e}".split())[:200]
            if dst is not None and dst.exists():
                try:
                    dst.unlink()
                except OSError:
                    pass
            dst = None
        print(f"{i}\t{spec}\t{dst.as_posix() if dst else ''}\t{n if dst else 0}\t{err}", flush=True)
    return 0


def cmd_ls_r(src, spec, max_rows=3000):
    """ls -R：递归列出目录（相对路径），最多 max_rows 行，超出就停并注明。"""
    ent, local = resolve(src, spec)
    n = 0
    print(f"{spec} 递归列表（类型、大小、修改时间北京时间、相对路径；最多 {max_rows} 行）")
    if local:
        for dirpath, dirnames, filenames in os.walk(local):
            dirnames.sort(key=str.lower)
            rel = os.path.relpath(dirpath, local).replace("\\", "/")
            rel = "" if rel == "." else rel + "/"
            for nm in sorted(dirnames, key=str.lower) + sorted(filenames, key=str.lower):
                p = os.path.join(dirpath, nm)
                try:
                    s = os.stat(p, follow_symlinks=False)
                except OSError:
                    continue
                kind = "d" if nm in dirnames else "f"
                print(f"{kind}\t{s.st_size if kind == 'f' else 0}\t{bj(s.st_mtime)}\t{rel}{nm}{'/' if kind == 'd' else ''}")
                n += 1
                if n >= max_rows:
                    print(f"…已到 {max_rows} 行上限，换更深的目录再列，或 grep files.tsv")
                    return 0
        return 0
    stack = [("", ent)]
    while stack:
        prefix, d = stack.pop()
        try:
            kids = [e for e in d.scandir() if e.name not in (".", "..")]
        except Exception as e:  # noqa: BLE001
            print(f"!\t0\t\t{prefix}（读不了：{type(e).__name__}）")
            continue
        kids.sort(key=lambda e: e.name.lower())
        subdirs = []
        for e in kids:
            s = _lstat(e)
            mode = getattr(s, "st_mode", 0) or 0
            is_dir = (st.S_ISDIR(mode) if mode else _safe(lambda: e.is_dir(follow_symlinks=False))) and not st.S_ISLNK(mode)
            kind = "d" if is_dir else ("l" if st.S_ISLNK(mode) else "f")
            print(f"{kind}\t{(getattr(s, 'st_size', 0) or 0) if kind == 'f' else 0}\t{bj(getattr(s, 'st_mtime', 0))}\t{prefix}{e.name}{'/' if is_dir else ''}")
            n += 1
            if n >= max_rows:
                print(f"…已到 {max_rows} 行上限，换更深的目录再列，或 grep files.tsv")
                return 0
            if is_dir:
                subdirs.append((f"{prefix}{e.name}/", _entry(e)))
        stack.extend(reversed(subdirs))
    return 0


def cmd_ls(src, spec):
    ent, local = resolve(src, spec)
    rows = []
    if local:
        for e in os.scandir(local):
            try:
                s = e.stat(follow_symlinks=False)
            except OSError:
                continue
            kind = "l" if e.is_symlink() else ("d" if e.is_dir(follow_symlinks=False) else "f")
            rows.append((kind, e.name, s.st_size if kind == "f" else 0, s.st_mtime))
    else:
        for e in ent.scandir():
            if e.name in (".", ".."):
                continue
            s = _lstat(e)
            mode = getattr(s, "st_mode", 0) or 0
            if st.S_ISLNK(mode) or _safe(e.is_symlink):
                kind = "l"
            elif st.S_ISDIR(mode) if mode else _safe(lambda: e.is_dir(follow_symlinks=False)):
                kind = "d"
            else:
                kind = "f"
            rows.append((kind, e.name, (getattr(s, "st_size", 0) or 0) if kind == "f" else 0, getattr(s, "st_mtime", 0)))
    rows.sort(key=lambda r: (r[0] != "d", r[1].lower()))
    nd = sum(1 for r in rows if r[0] == "d")
    print(f"{spec}：{nd} 个子目录、{len(rows) - nd} 个文件/链接（只列直接子项；修改时间为北京时间）")
    for kind, name, size, mtime in rows:
        print(f"{kind}\t{size}\t{bj(mtime)}\t{name}{'/' if kind == 'd' else ''}")
    return 0


def _vol_base(fs, desc):
    """文件系统在整盘上的起始字节和说明；算不出来时字节为 None（逻辑卷、LUKS 一类偏移不在同一层的）。
    BitLocker 解开的卷：dissect 给的是“解密卷 ← 加密分区”两层、偏移相同；BitLocker 不挪数据（只把开头几个引导扇区另存），
    卷内扇区和分区内扇区一一对应，按同一个起点算。"""
    import re

    v = getattr(fs, "volume", None)
    off = getattr(v, "offset", None)
    if v is None or off is None:
        m = re.search(r"(\d+) 字节扇区，起始字节 (\d+)", desc or "")
        if m:
            return int(m.group(2)), f"{desc}"
        return None, "分区起始不知道（这个文件系统不是直接从分区表认出来的）"
    layers, cur = [], v
    while cur is not None and type(cur).__name__ == "Volume":
        layers.append(cur)
        cur = getattr(cur, "disk", None)
    offs = {getattr(x, "offset", None) for x in layers}
    nm = getattr(v, "name", None)
    what = f"分区 {getattr(v, 'number', '?')}" + (f"「{nm}」" if nm else "")
    if len(offs) > 1:
        return None, f"{what} 在逻辑卷/加密层里（各层偏移不同），整盘扇区没算"
    if len(layers) > 1:
        what += "（BitLocker 一类解开的卷：卷内扇区和分区内扇区一一对应）"
    return off, what


def _runs(fs, ent):
    """返回 (说明, 单位字节, 每扇区字节, 段列表[(文件内单位号, 盘上单位号或 None=稀疏, 个数)], 单位名, 驻留说明)。
    盘上单位号都换成“分区内第几个单位”（FAT 的簇号从数据区算起，这里已换成分区内扇区能直接用的值，见 sec_of）。"""
    kind = str(getattr(fs, "__type__", "?"))
    raw = getattr(ent, "entry", None)
    if kind == "ntfs":
        from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE

        n = fs.ntfs
        attrs = raw.attributes.find("", ATTRIBUTE_TYPE_CODE.DATA)
        if not attrs:
            return None
        if attrs[0].resident:
            rs = n._record_size
            pos = raw.segment * rs
            at, byte = 0, None
            for lcn, cnt in n.mft.get(0).dataruns():
                if lcn is not None and pos < at + cnt * n.cluster_size:
                    byte = lcn * n.cluster_size + (pos - at)
                    break
                at += cnt * n.cluster_size
            return {"kind": kind, "unit": n.cluster_size, "ss": n.sector_size, "uname": "簇号(LCN)", "runs": [],
                    "resident": (raw.segment, byte, rs), "rec": raw.segment, "lead": 0}
        runs, vcn = [], 0
        for lcn, cnt in raw.dataruns():
            runs.append((vcn, lcn, cnt))
            vcn += cnt
        return {"kind": kind, "unit": n.cluster_size, "ss": n.sector_size, "uname": "簇号(LCN)", "runs": runs,
                "rec": raw.segment, "lead": 0}
    if kind in ("ext2", "ext3", "ext4", "extfs"):
        bs = fs.extfs.block_size
        runs, at = [], 0
        for blk, cnt in raw.dataruns():
            runs.append((at, blk, cnt))
            at += cnt
        return {"kind": kind, "unit": bs, "ss": 512, "uname": "块号", "runs": runs, "rec": getattr(raw, "inum", None),
                "lead": 0, "inline": not runs and getattr(raw, "size", 0) > 0}
    if kind == "fat":
        f = fs.fatfs
        spc = f.bpb.BPB_SecPerClus
        runs, at = [], 0
        # 自己顺着 FAT 链走：dissect 的 FAT.runlist() 拿“簇号”去比“簇号 − 2”，连续的簇合不成一段，
        # 链往回跳一个簇（…100→99…）时还会错并成一段
        first = raw.cluster
        for c in (f.fat.chain(first) if first else ()):
            if runs and runs[-1][1] + runs[-1][2] == c:
                runs[-1] = (runs[-1][0], runs[-1][1], runs[-1][2] + 1)
            else:
                runs.append((at, c, 1))
            at += 1
        # 簇号 c 在分区内的扇区 = 数据区起始扇区 + (c − 2) × 每簇扇区数
        return {"kind": kind, "unit": f.cluster_size, "ss": f.bpb.BPB_BytsPerSec, "uname": "簇号", "runs": runs,
                "lead": f.first_data_sector - 2 * spc, "spc": spc}
    if kind == "exfat":
        x = fs.exfat.exfat if hasattr(fs.exfat, "exfat") else fs.exfat
        stream = raw[0].stream
        size, first = stream.data_length, stream.location
        if not size or not first:
            return {"kind": kind, "unit": x.cluster_size, "ss": x.sector_size, "uname": "簇号", "runs": [], "lead": 0}
        spc = x.cluster_size // x.sector_size
        sec_runs = x.runlist(first, True, size) if stream.flags.not_fragmented else x.runlist(first, False)
        runs, at = [], 0
        lead = x.cluster_to_sector(2) - 2 * spc
        for sec, nsec in sec_runs:
            c = (sec - lead) // spc
            runs.append((at, c, nsec // spc))
            at += nsec // spc
        return {"kind": kind, "unit": x.cluster_size, "ss": x.sector_size, "uname": "簇号", "runs": runs,
                "lead": lead, "spc": spc}
    return {"kind": kind, "unsupported": True}


def cmd_where(src, spec):
    """文件的数据在盘上的位置：每一段的簇号、分区内扇区、整盘扇区，起止扇区按几种口径各给一个。"""
    ent, local = resolve(src, spec)
    if local:
        print("目录检材（已经是一堆文件）没有扇区：要扇区号得拿原始镜像（E01/dd）")
        return 1
    fsid = spec.split(":", 1)[0]
    fs, desc = open_filesystems(src)[int(fsid[2:])]
    try:
        size = ent.lstat().st_size
    except Exception:  # noqa: BLE001
        size = 0
    info = _runs(fs, ent)
    if info is None:
        print(f"{spec} 没有数据流（目录或特殊文件）")
        return 1
    if info.get("unsupported"):
        print(f"{info['kind']} 文件系统还没接上。用 TSK 核对：wsl -e istat -r -o <分区起始扇区> <镜像> <inode 号>（-r 打印数据段），"
              "分区起始扇区看 wsl -e mmls <镜像>")
        return 1
    base, what = _vol_base(fs, desc)
    ss, unit = info["ss"], info["unit"]
    per = unit // ss
    lead = info.get("lead", 0)

    def sec_of(u):  # 盘上单位号 → 分区内扇区
        return lead + u * per if info["kind"] in ("fat", "exfat") else u * per

    def ab(s):
        return "" if base is None else str(base // ss + s)

    print(f"{spec} 在盘上的位置（只读，dissect；每扇区 {ss} B，每{'块' if info['uname'] == '块号' else '簇'} {unit} B = {per} 扇区）")
    print(f"文件系统 {info['kind']}；{what}" + ("" if base is None else f"，起始 = 整盘第 {base // ss} 扇区（字节 {base}）"))
    rec = info.get("rec")
    recname = {"ntfs": "MFT 记录号", "fat": "", "exfat": ""}.get(info["kind"], "inode 号")
    print(f"文件大小 {size} B" + (f"；{recname} {rec}" if rec is not None and recname else ""))
    if "resident" in info:
        seg, byte, rs = info["resident"]
        if byte is None:
            print(f"数据驻留在 MFT 记录 {seg} 里（文件小，没有自己的簇），记录位置没算出来")
            return 0
        s = byte // ss
        print(f"数据驻留在 MFT 记录 {seg} 里（文件小，没有自己的簇；记录 {rs} B）：分区内第 {s} 扇区"
              + ("" if base is None else f"，整盘第 {ab(s)} 扇区") + f"（分区内字节 {byte}）")
        return 0
    if info.get("inline"):
        print(f"数据存在 inode {rec} 里（ext4 inline data，没有数据块）")
        return 0
    runs = info["runs"]
    if not runs:
        print("空文件：不占簇/块")
        return 0
    real = [(v, u, c) for v, u, c in runs if u is not None]
    alloc = sum(c for _, _, c in runs)
    print(f"占 {alloc} 个{'块' if info['uname'] == '块号' else '簇'}（{alloc * unit} B）；数据 {len(runs)} 段"
          + ("（有碎片）" if len(real) > 1 else "") + ("，含稀疏段（不占盘）" if len(real) < len(runs) else ""))
    print(f" 段\t文件内序号\t{info['uname']}\t分区内扇区" + ("" if base is None else "\t整盘扇区"))
    for i, (v, u, c) in enumerate(runs, 1):
        if len(runs) > 25 and 15 < i <= len(runs) - 5:
            if i == 16:
                print(f" …中间 {len(runs) - 20} 段省略…")
            continue
        if u is None:
            print(f" {i}\t{v}–{v + c - 1}\t稀疏\t—" + ("" if base is None else "\t—"))
            continue
        s0, s1 = sec_of(u), sec_of(u) + c * per - 1
        print(f" {i}\t{v}–{v + c - 1}\t{u}–{u + c - 1}\t{s0}–{s1}" + ("" if base is None else f"\t{ab(s0)}–{ab(s1)}"))
    if not real:
        print("全是稀疏段，不占盘")
        return 0
    v0, u0, _ = real[0]
    vl, ul, cl = real[-1]
    first = sec_of(u0)
    end_alloc = sec_of(ul) + cl * per - 1
    # 数据末尾：文件最后一个字节所在的扇区（最后一簇后面是簇尾空闲）
    last_unit = max(0, (size - 1) // unit) if size else 0
    end_data = None
    for v, u, c in real:
        if v <= last_unit < v + c:
            end_data = sec_of(u + (last_unit - v)) + ((size - 1) % unit) // ss
    print("起止扇区（同一个文件的几种口径）：")
    print(f" 分区内扇区（X-Ways/WinHex 打开分区时显示的号）：起始 {first}，结束 {end_alloc}（最后一{'块' if info['uname'] == '块号' else '簇'}的末扇区）")
    if base is not None:
        print(f" 整盘扇区（分区内 + {base // ss}）：起始 {ab(first)}，结束 {ab(end_alloc)}")
    if end_data is not None and end_data != end_alloc:
        print(f" 结束扇区只算到数据末尾（后面是簇尾空闲）：分区内 {end_data}" + ("" if base is None else f"，整盘 {ab(end_data)}"))
    print("答题：题目没写“物理/整盘/绝对扇区”时，答分区内、最后一簇末扇区那一组（数证杯 2025 的标准答案就是这种）；"
          "另外几种写进口径。")
    if len(real) > 1:
        print(f"⚠ 文件分成 {len(real)} 段：结束扇区 ≠ 起始扇区 + 扇区数 − 1，要看最后一段")
    sk = {"ntfs": "MFT 记录号", "fat": None, "exfat": None}.get(info["kind"], "inode 号")
    if base is not None and sk and rec is not None:
        print(f"核对：wsl -e istat -r -o {base // ss} <镜像的 WSL 路径> {rec}（TSK 打印同样的数据段；镜像路径写 /mnt/<盘符>/…）")
    return 0


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    import logging

    logging.disable(logging.WARNING)  # dissect 试分区、试文件系统时的“Failed to detect …”每次都刷好几行，结果里用不上
    argv = sys.argv[1:]
    subs = ("cat", "cp", "cpmany", "ls", "where")
    # 容错：<镜像> cat|cp|ls <路径> 这种倒过来的写法也认
    if len(argv) >= 3 and argv[0] not in subs and argv[1] in subs:
        argv = [argv[1], argv[0]] + argv[2:]
    if argv[:1] == ["ls"]:
        rec = any(x in ("-R", "-r", "--recursive") for x in argv[1:])
        mx = int(argv[argv.index("--max") + 1]) if "--max" in argv else 3000
        rest = [x for i, x in enumerate(argv[1:], 1)
                if x not in ("-R", "-r", "--recursive", "--max") and not (i > 1 and argv[i - 1] == "--max")]
        if len(rest) >= 2:
            return cmd_ls_r(rest[0], rest[1], mx) if rec else cmd_ls(rest[0], rest[1])
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__)
        return 0 if argv else 1
    if argv[:1] == ["cat"] and len(argv) >= 3:
        return cmd_cat(argv[1], argv[2])
    if argv[:1] == ["cpmany"] and len(argv) >= 2 and "--list" in argv:
        out = argv[argv.index("-o") + 1] if "-o" in argv else "tmp/cpmany"
        mx = int(argv[argv.index("--max-mb") + 1]) if "--max-mb" in argv else 80
        return cmd_cpmany(argv[1], argv[argv.index("--list") + 1], out, mx)
    if argv[:1] == ["cp"] and len(argv) >= 3:
        out = argv[argv.index("-o") + 1] if "-o" in argv else "tmp"
        return cmd_cp(argv[1], argv[2], out)
    if argv[:1] == ["ls"] and len(argv) >= 3:
        return cmd_ls(argv[1], argv[2])
    if argv[:1] == ["where"] and len(argv) >= 3:
        return cmd_where(argv[1], argv[2])
    if argv[:1] in (["cat"], ["cp"], ["cpmany"], ["ls"], ["where"]) or "--name" not in argv:
        print(__doc__)
        return 1
    ap = argparse.ArgumentParser(description="全盘文件清单 + 小文本合集")
    ap.add_argument("src")
    ap.add_argument("--name", required=True)
    ap.add_argument("--max-secs", type=int, default=900)
    ap.add_argument("--text-kb", type=int, default=64)
    ap.add_argument("--text-mb", type=int, default=40)
    a = ap.parse_args(argv)
    return build(a.src, a.name, a.max_secs, a.text_kb, a.text_mb)


if __name__ == "__main__":
    sys.exit(main())
