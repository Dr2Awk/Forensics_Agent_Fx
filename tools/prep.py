#!/usr/bin/env python3
r"""开赛预处理：认出每块检材的类型，并行跑对应的一键提取，同时算哈希，最后写 case/INDEX.md。只读，不改检材。

用法（工作区根目录；dx 是带 dissect 的 Python）：
  dx tools/prep.py <检材目录或文件>... [--list 官方哈希清单.txt] [--jobs 3] [--only VTM-1,WKH-02] [--no-hash] [--dry]

怎么分流：
  手机提取包（zip / tar / tar.gz / ufdr / 提取出的文件夹 / iTunes 备份）  → tools/leapp.py
  磁盘镜像（E01 / dd / raw / img / vmdk / vhd…；.xz .gz 和"zip 里装着镜像"先解到 tmp/prep/）：
      Windows                    → tools/win_facts.py
      Linux / 树莓派              → tools/linux_facts.py
      安卓数据分区（ext4/f2fs）   → tools/leapp.py --android
      没有操作系统（U 盘、SD 卡） → WSL 的 TSK（mmls/fsstat/fls）+ tools/mft_carve.py，结果在 case/<编号>/usb/
  内存镜像（.vmem .mem .lime .dmp，或文件头像物理内存的 .raw/.bin）→ tools/mem.py（Volatility 3），
      结果在 case/<编号>/mem/summary.md 和 mem/*.tsv；同名的 .vmss/.vmsn 是配套文件，不单独处理
  加密压缩包、7z、rar          → 不自动解，提示你先手动解压，再把解出来的文件交给本脚本
编号取文件名里的 VTM-1、FC-01、WKH-02、COM-01 这类字样；认不出就用文件名。
每块镜像另外列一份全盘文件清单 case/<编号>/files.tsv 和小文本全文 smalltext.txt（tools/fslist.py）。
电脑类镜像（Windows、Linux/树莓派、U 盘）同时交给超级取证大师做计算机取证（tools/myos.py：每轮自动建一个新案件，
  美亚在后台自己跑）；手机不交（本机美亚的手机模块没有授权）。--no-myos 不交。结果由 casemap.py 导到 case/美亚/。
手机检材（提取包、iTunes 备份、安卓分区和整机镜像）同时导进火眼（tools/huoyan.py：每轮一个新案件，和美亚这一轮的
  案件同名；火眼在后台解析，微信这类加密库靠它）。火眼里开着别的案件时不导（免得导错案件），日志里说怎么办。
  --no-huoyan 不导。解析结果由 casemap.py 收到 case/火眼/。
每块检材的屏幕输出在 case/<编号>/prep.log；全部跑完看 case/INDEX.md。--dry 只打印分流计划，不执行。
最后运行 tools/casemap.py：收火眼已解析的结果到 case/火眼/、查美亚案件，写 case/MAP.md（pi 每个会话开头会看到）。
"""
import argparse
import concurrent.futures as cf
import gzip
import io
import lzma
import os
import re
import shutil
import subprocess
import sys
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PY = sys.executable
IMG_EXT = (".e01", ".ex01", ".l01", ".dd", ".raw", ".img", ".bin", ".001", ".vmdk", ".vhd", ".vhdx", ".qcow2", ".dmg")
MEM_EXT = (".vmem", ".mem", ".lime", ".dmp", ".mddramimage", ".vmss", ".vmsn")  # 内存镜像（.raw/.bin 看文件头再定）
ARC_EXT = (".zip", ".tar", ".tar.gz", ".tgz", ".ufdr")
FIRST_SEG_RE = re.compile(r"\.(?:[EeLlSs]x?01|001)$")
SPLIT_RE = re.compile(r"\.(?:[EeLlSs]x?(?:0[2-9]|[1-9]\d)|0(?:0[2-9]|[1-9]\d))$")  # .E02… / .002…：分段，跟着第一段走
ID_RE = re.compile(r"(?<![A-Za-z])([A-Za-z]{2,4})[-_ ]?(\d{1,3})(?!\d)")
PHONE_DIR_HINT = {"manifest.db", "manifest.plist", "private", "data", "android", "dcim", "system", "var", "mobile"}
DATA_EXTS = {".sql", ".xlsx", ".xlsm", ".csv", ".tsv"}  # 数据分析检材：tools/tab2db.py 转成 SQLite
# 不依赖系统时区（本机曾是太平洋时间）：给子进程固定北京时间（CST-8 = UTC+8），并通过 WSLENV 传进 WSL，
# 这样 TSK、ewfinfo 和各脚本打印的"本地时间"都是北京时间。
ENV = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8", TZ="CST-8", WSLENV="TZ")
TIMEOUT = 90 * 60
MYOS_ROUTES = ("win", "linux", "usb", "tree")  # 交给超级取证大师做计算机取证的镜像类型
MYOS_JOBS = []  # [(编号, Popen, 日志文件句柄)]：myos.py add 在后台跑，main() 最后等它们


def myos_add(img: Path, eid: str, out: Path, log):
    """把镜像交给超级取证大师（加检材 + 提交计算机取证），不等它跑完。"""
    fh = open(out / "myos.log", "w", encoding="utf-8", errors="replace")
    try:
        p = subprocess.Popen([PY, "tools/myos.py", "add", str(img), "--as", eid], stdout=fh, stderr=subprocess.STDOUT,
                             cwd=str(ROOT), env=ENV)
    except OSError as e:
        fh.close()
        log(f"超级取证大师：没交上（{e}）")
        return
    MYOS_JOBS.append((eid, p, fh))
    log(f"超级取证大师：已在后台加检材并提交计算机取证（日志 case/{eid}/myos.log）")


HUOYAN_ROUTES = ("android", "android-dump")  # 镜像类的手机检材也导火眼（提取包、iTunes 备份在 kind == "phone" 那里导）
HUOYAN_JOBS = []  # [(编号, Popen, 日志文件句柄)]：huoyan.py add 在后台跑（几块手机检材排队进同一个案件），main() 最后等它们


def huoyan_add(src: Path, eid: str, out: Path, log):
    """把手机检材导进火眼（这一轮的火眼案件，没有就新建），不等解析完。"""
    fh = open(out / "huoyan.log", "w", encoding="utf-8", errors="replace")
    try:
        p = subprocess.Popen([PY, "tools/huoyan.py", "add", str(src), "--as", eid], stdout=fh, stderr=subprocess.STDOUT,
                             cwd=str(ROOT), env=ENV)
    except OSError as e:
        fh.close()
        log(f"火眼：没导（{e}）")
        return
    HUOYAN_JOBS.append((eid, p, fh))
    log(f"火眼：已在后台导入（日志 case/{eid}/huoyan.log）")


APPCRYPT_JOBS = []  # [(编号, Popen, 日志文件句柄)]：appcrypt auto 在后台跑，main() 最后等它们


def appcrypt_auto(src: Path, eid: str, out: Path, log):
    """App 自带加密的取数（SQLCipher 库、Hawk 配置）：只在"提取出的文件夹"上跑（有 data/<包名>/databases、data/app/<包名>）。
    zip/镜像类的手机检材没有现成的文件夹树，等火眼解析完由 casemap 在火眼挂载上跑。"""
    if not src.is_dir() or not (ROOT / "tools" / "appcrypt.py").is_file():
        return
    fh = open(out / "appcrypt.log", "w", encoding="utf-8", errors="replace")
    try:
        p = subprocess.Popen([PY, "tools/appcrypt.py", "auto", str(src), "--image", eid],
                             stdout=fh, stderr=subprocess.STDOUT, cwd=str(ROOT), env=ENV)
    except OSError as e:
        fh.close()
        log(f"appcrypt：没跑（{e}）")
        return
    APPCRYPT_JOBS.append((eid, p, fh))
    log(f"App 自带加密：已在后台解（SQLCipher/Hawk，日志 case/{eid}/appcrypt.log）")


OCR_PY = ROOT / "tools" / "paddleocr-mcp" / ".venv" / "Scripts" / "python.exe"


def ocr_index_auto(eid: str, log) -> list:
    """图片 OCR 索引：files.tsv 列好以后交给后台进程慢慢认（tools/ocr.py index，优先级低于正常，不和提取抢），马上返回。
    结果 case/<编号>/ocr.tsv，cs 能搜图里的字。几块检材排进同一个后台进程，先认完所有检材的相册、截图、聊天图，再认其余的。"""
    if not OCR_PY.is_file() or not (ROOT / "case" / eid / "files.tsv").is_file():
        return []
    try:
        r = subprocess.run([str(OCR_PY), "-I", "-X", "utf8", "tools/ocr.py", "index", eid, "--auto"], cwd=str(ROOT), env=ENV,
                           capture_output=True, timeout=120)
        head = (r.stdout.decode("utf-8", "replace").strip().splitlines() or [f"退出码 {r.returncode}"])[0]
    except (OSError, subprocess.TimeoutExpired) as e:
        head = f"没开起来（{type(e).__name__}）"
    log(f"图片 OCR 索引：{head}")
    return [f"case/{eid}/ocr.tsv（图片里的字，后台在认，cs 能搜；进度 ocr index {eid} --status）"]


OFFICECRYPT_JOBS = []  # [(编号, Popen, 日志句柄)]：officecrypt auto 后台跑，main() 最后等


def officecrypt_auto(src: Path, eid: str, out: Path, log):
    """加密 Office 文档（docx/xlsx/pptx）：用这块检材里现成的口令（密码本 App、同名记录）解开、抽文本。只在文件夹提取上跑。"""
    if not src.is_dir() or not (ROOT / "tools" / "officecrypt.py").is_file():
        return
    fh = open(out / "officecrypt.log", "w", encoding="utf-8", errors="replace")
    try:
        p = subprocess.Popen([PY, "tools/officecrypt.py", "auto", str(src), "--image", eid],
                             stdout=fh, stderr=subprocess.STDOUT, cwd=str(ROOT), env=ENV)
    except OSError as e:
        fh.close()
        log(f"officecrypt：没跑（{e}）")
        return
    OFFICECRYPT_JOBS.append((eid, p, fh))
    log(f"加密 Office 文档：已在后台解（日志 case/{eid}/officecrypt.log）")


DOCTEXT_JOBS = []   # [(编号, Popen, 日志句柄)]：doctext 后台跑，main() 最后等
ARCCRYPT_JOBS = []  # [(编号, Popen, 日志句柄)]：arccrypt 后台跑
DRONE_JOBS = []     # [(编号, Popen, 日志句柄)]：drone auto 后台跑


def drone_auto(eid: str, out: Path, log, src=None):
    """无人机痕迹（大疆飞行记录、航拍照片/视频的 XMP、SRT 字幕、DAT、tlog/ulg、KML/GPX）：按文件名找，命中的才读 → case/<编号>/drone/。
    有 files.tsv 就按它找（镜像里的命中文件用 fslist 拷出来）；没有时（手机 zip/tar 提取包）src 给包的路径，按成员名扫一遍。
    没有无人机痕迹的检材几秒就退出，只在 drone.log 里留一行。"""
    if not (ROOT / "tools" / "drone.py").is_file():
        return
    cmd = [PY, "tools/drone.py", "auto", eid, "--quiet"]
    if not (out / "files.tsv").is_file():
        if src is None or not Path(src).exists():
            return
        cmd += ["--src", str(src)]
    fh = open(out / "drone.log", "w", encoding="utf-8", errors="replace")
    try:
        p = subprocess.Popen(cmd, stdout=fh, stderr=subprocess.STDOUT, cwd=str(ROOT), env=ENV)
    except OSError as e:
        fh.close()
        log(f"drone：没跑（{e}）")
        return
    DRONE_JOBS.append((eid, p, fh))
    log(f"无人机痕迹：已在后台找（日志 case/{eid}/drone.log）")


def doctext_auto(target, eid: str, out: Path, log):
    """没加密的 Office 文档正文 + 藏起来的字（白字/隐藏/极小字）、批注、作者/时间 → doctext.tsv，cs 能搜。
    target 是文件夹（提取包）或镜像路径（从 files.tsv 拉 Office 文档）。"""
    if not (ROOT / "tools" / "doctext.py").is_file():
        return
    fh = open(out / "doctext.log", "w", encoding="utf-8", errors="replace")
    try:
        p = subprocess.Popen([PY, "tools/doctext.py", str(target), "--image", eid],
                             stdout=fh, stderr=subprocess.STDOUT, cwd=str(ROOT), env=ENV)
    except OSError as e:
        fh.close()
        log(f"doctext：没跑（{e}）")
        return
    DOCTEXT_JOBS.append((eid, p, fh))
    log(f"Office 文档正文/隐藏字：已在后台抽（日志 case/{eid}/doctext.log）")


def arccrypt_auto(target, eid: str, out: Path, log):
    """加密压缩包：用这块检材里现成的口令（邮件/便签里明写的、密码本、同名记录）解开，解出的 Office 文档再过 doctext。
    镜像走 arc_*.tsv 挑有加密成员的；文件夹直接扫。"""
    if not (ROOT / "tools" / "arccrypt.py").is_file():
        return
    fh = open(out / "arccrypt.log", "w", encoding="utf-8", errors="replace")
    try:
        p = subprocess.Popen([PY, "tools/arccrypt.py", "auto", str(target), "--image", eid],
                             stdout=fh, stderr=subprocess.STDOUT, cwd=str(ROOT), env=ENV)
    except OSError as e:
        fh.close()
        log(f"arccrypt：没跑（{e}）")
        return
    ARCCRYPT_JOBS.append((eid, p, fh))
    log(f"加密压缩包：已在后台解（日志 case/{eid}/arccrypt.log）")


def bj_now() -> str:
    import datetime as dt

    return (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=8)).strftime("%Y-%m-%d %H:%M:%S")


def ev_id(name: str, used: set) -> str:
    m = ID_RE.search(name)
    base = f"{m.group(1).upper()}-{m.group(2)}" if m else re.sub(r"[^\w\-]+", "_", re.split(r"\.(?=[A-Za-z0-9]+$)", name)[0])[:40]
    base = base.strip("_") or "item"
    i, out = 2, base
    while out in used:
        out, i = f"{base}_{i}", i + 1
    used.add(out)
    return out


def mem_sniff(p: Path) -> bool:
    """文件头像物理内存：崩溃转储 / LiME / ELF core 的魔数，或开头是 x86 实模式中断向量表（前 32 项多数指向 F000/C000 段）。"""
    try:
        with open(p, "rb") as fh:
            head = fh.read(1024)
    except OSError:
        return False
    if head[:8] in (b"PAGEDU64", b"PAGEDUMP") or head[:4] == b"EMiL":
        return True
    if head[:4] == b"\x7fELF" and head[16:18] == b"\x04\x00":  # ELF core（VirtualBox 导出的内存）
        return True
    if len(head) < 1024 or head[510:512] == b"\x55\xaa":
        return False
    segs = [int.from_bytes(head[i + 2:i + 4], "little") for i in range(0, 128, 4)]
    return sum(1 for s in segs if s in (0xF000, 0xC000)) >= 16


def is_memory(p: Path) -> bool:
    n = p.name.lower()
    return n.endswith(MEM_EXT) or n == "hiberfil.sys" or (n.endswith(IMG_EXT) and mem_sniff(p))


def classify(p: Path) -> str:
    if p.is_dir():
        try:
            names = {x.name.lower() for x in list(p.iterdir())[:300]}
        except OSError:
            return "other"
        return "phone" if names & PHONE_DIR_HINT else "dir"
    n = p.name.lower()
    if SPLIT_RE.search(p.name):
        return "segment"
    if n.endswith((".tar.gz", ".tgz", ".tar")):
        return "phone"
    if n.endswith((".xz", ".gz")):
        return "packed"
    if n.endswith((".zip", ".ufdr")):
        try:
            with zipfile.ZipFile(p) as z:
                infos = z.infolist()
        except (zipfile.BadZipFile, OSError):
            return "other"
        if any(i.flag_bits & 1 for i in infos):
            return "encrypted"
        files = [i for i in infos if not i.is_dir()]
        total = sum(i.file_size for i in files) or 1
        # 镜像（含 .E01 .E02 … 分段、.xz 压缩镜像）占了压缩包的大头 → 这是"装着磁盘镜像的 zip"
        # 只认放在压缩包顶上两层以内的镜像；.bin 不算（手机 App 目录里到处是 .bin 缓存）
        zip_img_ext = tuple(e for e in IMG_EXT if e != ".bin") + (".xz",) + MEM_EXT
        members = [i for i in files
                   if i.filename.replace("\\", "/").strip("/").count("/") <= 1
                   and not i.filename.lower().endswith((".tar.gz", ".tgz"))
                   and (i.filename.lower().endswith(zip_img_ext) or SPLIT_RE.search(i.filename))]
        img = sum(i.file_size for i in members)
        if members and len(members) <= 200 and img >= 0.8 * total:
            return "zip-image"
        inner = [i for i in files if i.filename.lower().endswith(ARC_EXT)]
        if inner and sum(i.file_size for i in inner) >= 0.8 * total:
            return "zip-wrapped"  # zip 里又套了一个提取包
        return "phone"
    if n.endswith((".7z", ".rar")):
        return "archive"
    if n.endswith((".vmss", ".vmsn")) and p.with_suffix(".vmem").exists():
        return "mem-companion"
    if is_memory(p):
        return "memory"
    if n.endswith(IMG_EXT):
        return "image"
    return "other"


def collect(paths) -> list:
    items = []
    for raw in paths:
        p = Path(raw)
        if not p.exists():
            print(f"找不到：{p}")
            continue
        kind = classify(p)
        if kind == "dir":
            for c in sorted(p.iterdir()):
                k = classify(c)
                if k == "dir":  # 再下一层；更深的普通文件夹不处理
                    items += [(g, "other" if classify(g) == "dir" else classify(g)) for g in sorted(c.iterdir())]
                else:
                    items.append((c, k))
        else:
            items.append((p, kind))
    return [(p, k) for p, k in items if k not in ("segment",)]


def size_of(p: Path) -> int:
    try:
        if p.is_dir():
            return sum(f.stat().st_size for f in p.rglob("*") if f.is_file())
        return p.stat().st_size
    except OSError:
        return 0


def unpack(p: Path, dest: Path, log, want: str = "image") -> Path:
    """.xz / .gz / zip → 解到 dest。zip 会把全部成员解出来（分段镜像 .E01 .E02 … 要在一起），
    返回要分析的那个文件：want="image" 时是镜像的第一段（或最大的镜像文件），want="archive" 时是里面套的提取包。"""
    dest.mkdir(parents=True, exist_ok=True)
    n = p.name.lower()
    t0 = time.time()
    if n.endswith((".zip", ".ufdr")):
        with zipfile.ZipFile(p) as z:
            files = [i for i in z.infolist() if not i.is_dir()]
            need = sum(i.file_size for i in files)
            free = shutil.disk_usage(dest).free
            if need > free - (5 << 30):
                raise RuntimeError(f"解压 {p.name} 需要 {need / 2**30:.1f} GB，{dest.anchor} 只剩 {free / 2**30:.1f} GB")
            for i in files:
                target = dest / i.filename
                if target.exists() and target.stat().st_size == i.file_size:
                    continue  # 上次已经解过，直接复用
                z.extract(i, dest)
        got = [f for f in dest.rglob("*") if f.is_file()]
        if want == "archive":
            cands = [f for f in got if f.name.lower().endswith(ARC_EXT)]
        else:
            first = sorted(f for f in got if FIRST_SEG_RE.search(f.name))
            cands = first[:1] or [f for f in got if f.name.lower().endswith(IMG_EXT + MEM_EXT + (".xz", ".gz"))
                                  and not f.name.lower().endswith((".tar.gz", ".tgz"))]
        if not cands:
            raise RuntimeError(f"{p.name} 解压后没找到{'提取包' if want == 'archive' else '镜像文件'}，请到 {dest} 看一下")
        out = max(cands, key=lambda f: f.stat().st_size)
        log(f"解压 {p.name} → {dest}（{len(files)} 个文件，{need / 2**30:.2f} GB，{time.time() - t0:.0f} 秒）；分析对象 {out.name}")
        if want == "image" and out.name.lower().endswith((".xz", ".gz")):
            return unpack(out, dest, log)
        return out
    else:
        out = dest / p.name[: p.name.rfind(".")]
        if not out.exists():
            opener = lzma.open if n.endswith(".xz") else gzip.open
            tmp = out.with_name(out.name + ".part")
            with opener(p, "rb") as src, open(tmp, "wb") as dst:
                shutil.copyfileobj(src, dst, 16 << 20)
            tmp.replace(out)
    log(f"解压 {p.name} → {out}（{out.stat().st_size / 2**30:.2f} GB，{time.time() - t0:.0f} 秒）")
    if out.name.lower().endswith((".xz", ".gz")):
        return unpack(out, dest, log)
    return out


def fs_tops(t) -> list:
    """每个文件系统根目录下的名字（小写）。没有操作系统时 t.fs 的根是空的，所以逐个文件系统看。"""
    tops = []
    for fs in t.filesystems:
        try:
            tops.append({x.name.lower() for x in fs.path("/").iterdir()})
        except Exception:  # noqa: BLE001
            tops.append(set())
    return tops


def image_kind(img: Path):
    """返回 (路线, 说明)。路线：win / linux / android / usb / tree / unknown。"""
    try:
        from dissect.target import Target
    except ImportError:
        return "unknown", "这个 Python 里没有 dissect：请用 dx 运行 prep.py"
    try:
        t = Target.open(str(img))
        os_ = str(getattr(t, "os", "") or "").lower()
        fss = [str(getattr(fs, "__type__", "?")) for fs in t.filesystems]
        if "windows" in os_:
            return "win", f"Windows（{', '.join(fss)}）"
        if os_ and os_ not in ("default", "none", "unknown"):
            return "linux", f"{os_}（{', '.join(fss)}）"
        tops = fs_tops(t)
        for top in tops:
            if {"data", "app"} <= top or {"data", "misc"} <= top or "dalvik-cache" in top:
                return "android", f"安卓数据分区（{', '.join(fss)}；根目录有 {', '.join(sorted(top)[:8])}）"
        if fss and all(x.startswith(("fat", "exfat", "ntfs")) for x in fss):
            return "usb", f"没有操作系统（{', '.join(fss)}）"
        if not fss:
            # 安卓 UFS 物理镜像（blk0_sda.bin 一类）是 4096 字节扇区的 GPT，dissect 默认按 512 读不出分区
            try:
                from fslist import open_filesystems

                pairs = open_filesystems(str(img))
            except Exception:  # noqa: BLE001
                pairs = []
            for fs, desc in pairs:
                try:
                    top = {x.lower() for x in fs.get("/").listdir()}
                except Exception:  # noqa: BLE001
                    continue
                if {"data", "app"} <= top or "dalvik-cache" in top:
                    return "android-dump", f"安卓手机物理镜像（{len(pairs)} 个能读的分区；数据分区：{desc}）"
            if pairs:
                return "tree", f"{len(pairs)} 个分区（{'；'.join(d for _, d in pairs[:4])}），没有操作系统"
            return "usb", ("没认出文件系统，按 U 盘路线用 TSK 试（如果其实是内存镜像——UEFI 机器的内存开头没有中断向量表、认不出来——"
                           "改跑 python tools/mem.py <镜像> --name <编号>）")
        seen = "；".join(", ".join(sorted(top)[:8]) for top in tops if top)
        return "tree", f"没有操作系统的 {', '.join(fss)} 分区（根目录：{seen or '空'}），只列目录"
    except Exception as e:  # noqa: BLE001
        return "usb", f"dissect 打不开（{type(e).__name__}: {str(e)[:80]}），按 U 盘路线用 TSK 试"


def tree_route(img: Path, out: Path, log):
    """没有操作系统的 ext 等分区：列两层目录到 case/<编号>/tree.txt。"""
    from fslist import open_filesystems

    lines = []
    for i, (fs, desc) in enumerate(open_filesystems(str(img))):
        lines.append(f"# 文件系统 fs{i}（{getattr(fs, '__type__', '?')}{'；' + desc if desc else ''}）")
        try:
            for d in sorted(fs.path("/").iterdir(), key=lambda x: x.name.lower())[:300]:
                is_dir = d.is_dir()
                lines.append(f"/{d.name}{'/' if is_dir else ''}")
                if is_dir:
                    try:
                        for c in sorted(d.iterdir(), key=lambda x: x.name.lower())[:60]:
                            lines.append(f"    /{d.name}/{c.name}")
                    except Exception:  # noqa: BLE001
                        pass
        except Exception as e:  # noqa: BLE001
            lines.append(f"[列目录失败] {type(e).__name__}: {e}")
    (out / "tree.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    log(f"目录清单 {len(lines)} 行 → tree.txt；读文件用 dx tools/fslist.py ls|cat|cp \"{img}\" \"fs<N>:/路径\"")


ANDROID_TAR_TOPS = ["data", "user", "user_de", "system", "system_ce", "system_de", "misc", "misc_ce", "misc_de"]


def android_tar(img: Path, dst: Path, log, max_file=256 << 20):
    """安卓物理镜像：把数据分区里 ALEAPP 要看的目录（应用私有数据、系统库）打成 tar（路径加 data/ 前缀，和手机上的 /data 一致）。
    照片视频（/data/media）不打包，按 files.tsv 的路径用 fslist.py cp 拷。"""
    import stat as st
    import tarfile

    from fslist import _entry, _lstat, open_filesystems

    data_fs = None
    for fs, desc in open_filesystems(str(img)):
        try:
            top = {x.lower() for x in fs.get("/").listdir()}
        except Exception:  # noqa: BLE001
            continue
        if {"data", "app"} <= top or "dalvik-cache" in top:
            data_fs = fs
            log(f"数据分区：{desc}")
            break
    if data_fs is None:
        return None
    dst.parent.mkdir(parents=True, exist_ok=True)
    n = total = 0
    t0 = time.time()
    with tarfile.open(dst, "w") as tar:
        for top in ANDROID_TAR_TOPS:
            stack = ["/" + top]
            while stack:
                d = stack.pop()
                try:
                    ents = list(data_fs.get(d).scandir())
                except Exception:  # noqa: BLE001
                    continue
                for e in ents:
                    if e.name in (".", ".."):
                        continue
                    p = f"{d}/{e.name}"
                    s = _lstat(e)
                    mode = getattr(s, "st_mode", 0) or 0
                    if st.S_ISDIR(mode):
                        stack.append(p)
                        continue
                    if not st.S_ISREG(mode) or (getattr(s, "st_size", 0) or 0) > max_file:
                        continue
                    try:
                        with _entry(e).open() as fh:
                            data = fh.read()
                    except Exception:  # noqa: BLE001
                        continue
                    ti = tarfile.TarInfo("data" + p)
                    ti.size = len(data)
                    ti.mtime = int(getattr(s, "st_mtime", 0) or 0)
                    tar.addfile(ti, io.BytesIO(data))
                    n += 1
                    total += len(data)
    log(f"打包 {n} 个文件（{total / 2**20:.0f} MB，{time.time() - t0:.0f} 秒）→ {dst}")
    return dst


def wsl_path(p: Path) -> str:
    s = str(p.resolve()).replace("\\", "/")
    m = re.match(r"^([A-Za-z]):/(.*)$", s)
    return f"/mnt/{m.group(1).lower()}/{m.group(2)}" if m else s


def decode_lines(b: bytes) -> str:
    out = []
    for line in b.replace(b"\r", b"").split(b"\n"):
        try:
            out.append(line.decode("utf-8"))
        except UnicodeDecodeError:
            out.append(line.decode("gbk", "replace"))  # FAT 的中文卷标、短文件名是 GBK
    return "\n".join(out)


def tsk(args, out_file: Path, log) -> str:
    try:
        r = subprocess.run(["wsl.exe", "-e", *args], capture_output=True, timeout=600, env=ENV)
        text = decode_lines(r.stdout) + (("\n[stderr] " + decode_lines(r.stderr)) if r.stderr.strip() else "")
    except (OSError, subprocess.TimeoutExpired) as e:
        text = f"[失败] {e}"
    out_file.write_text(text, encoding="utf-8")
    log(f"$ wsl -e {' '.join(args)}  → {out_file.name}")
    return text


def usb_route(img: Path, out: Path, log):
    usb = out / "usb"
    usb.mkdir(parents=True, exist_ok=True)
    wp = wsl_path(img)
    mm = tsk(["mmls", wp], usb / "mmls.txt", log)
    m = re.search(r"Units are in (\d+)-byte sectors", mm)
    ss = int(m.group(1)) if m else 512
    bflag = ["-b", str(ss)] if ss != 512 else []  # 4K 扇区（UFS/新硬盘）：-o 的单位跟着 mmls 走
    parts = []
    for line in mm.splitlines():
        m = re.match(r"^\d+:\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(.*)$", line)
        if m and m.group(1) not in ("Meta", "-------") and "reserved" not in m.group(5).lower():
            parts.append((int(m.group(2)), int(m.group(4))))
    if not parts:
        parts = [(0, 0)]  # 没有分区表：整块就是一个文件系统
    if len(parts) > 6:  # 分区多（手机）先看大的
        parts = sorted(parts, key=lambda x: -x[1])[:6]
    for s, _ in parts:
        fs = tsk(["fsstat", *bflag, "-o", str(s), wp], usb / f"fsstat_{s}.txt", log)
        head = [x for x in fs.splitlines() if re.search(r"File System Type|Volume Label|Volume ID|Volume Serial|Cluster Size|Sector Size", x)]
        log(f"分区 @扇区 {s}（{ss} 字节扇区）：" + "；".join(x.strip() for x in head[:8]))
        allf = tsk(["fls", *bflag, "-r", "-p", "-o", str(s), wp], usb / f"fls_{s}.txt", log)
        dele = tsk(["fls", *bflag, "-r", "-p", "-d", "-o", str(s), wp], usb / f"fls_deleted_{s}.txt", log)
        log(f"  文件/目录 {len(allf.splitlines())} 行，已删除 {len(dele.splitlines())} 行（名字全是 ^ 的 $OrphanFiles 条目是误报）")


def a_fslist_secs(args) -> int:
    return int(getattr(args, "fslist_secs", 900) or 900)


def phone_tools(out: Path, eid: str, log) -> list:
    """手机检材的两份汇总：WhatsApp（iOS/安卓都认）和 iOS App 一览（版本、安装时间候选）。找不到对应数据就不留文件"""
    made = []
    jobs = [("wa.py", [str(out), "--out", str(out)], "whatsapp.txt",
             f"case/{eid}/whatsapp.txt（WhatsApp：账号、会话、群成员与进退群、投票、通话、位置、文件）+ whatsapp_messages.tsv / whatsapp_members.tsv"),
            ("iosapps.py", [str(out)], "ios_apps.txt", f"case/{eid}/ios_apps.txt（iOS App 名称/版本/安装时间候选，带出处）")]
    for tool, argv, name, desc in jobs:
        if not (ROOT / "tools" / tool).is_file():
            continue
        log(f"$ tools/{tool} → {name}")
        try:
            with open(out / name, "w", encoding="utf-8") as fh:
                rc = subprocess.run([PY, f"tools/{tool}", *argv], stdout=fh, stderr=subprocess.STDOUT, cwd=str(ROOT),
                                    env=ENV, timeout=900).returncode
            if rc == 1:  # 没有这类数据
                (out / name).unlink()
            else:
                made.append(desc)
        except (OSError, subprocess.TimeoutExpired) as e:
            log(f"{tool} 失败：{e}")
    return made


def nested_images(img, out: Path, eid: str, log) -> list:
    """files.tsv 里的 .wim/.esd（WinPE、系统安装映像）：tools/wim.py 列出映像里面的文件和小文本，cs 直接能搜到映像里面"""
    made, ft = [], out / "files.tsv"
    if not ft.is_file() or not (ROOT / "tools" / "wim.py").is_file():
        return made
    hits = []
    for line in ft.read_text("utf-8", errors="replace").splitlines():
        c = line.split("\t")
        if len(c) > 3 and c[2] == "f" and re.search(r"\.(wim|esd)$", c[1], re.I) and c[3].isdigit() and int(c[3]) > 1 << 20:
            hits.append((c[0], c[1], int(c[3])))
    seen = set()
    for fsid, path, size in sorted(hits, key=lambda h: h[2])[:6]:
        stem = Path(path).stem
        if (stem.lower(), size) in seen or len(seen) >= 3:  # 同一个文件在两个分区各一份时只看一次
            continue
        seen.add((stem.lower(), size))
        name = f"wim_{stem}.txt"
        log(f"$ tools/wim.py {img} {fsid}:{path} --name {eid} → {name}")
        try:
            with open(out / name, "w", encoding="utf-8") as fh:
                rc = subprocess.run([PY, "tools/wim.py", str(img), f"{fsid}:{path}", "--name", eid], stdout=fh,
                                    stderr=subprocess.DEVNULL, cwd=str(ROOT), env=ENV, timeout=1800).returncode
            made.append(f"case/{eid}/{name}（{path} 映像里面：Windows 以外的文件、小文本、常用命令在不在）+ wim_{stem}.tsv / wim_{stem}_text.txt"
                        + ("" if rc == 0 else f"（退出码 {rc}）"))
        except (OSError, subprocess.TimeoutExpired) as e:
            log(f"wim.py 失败：{e}")
            rc = -1
        if rc != 0 and (ROOT / "tools" / "arclist.py").is_file():
            # DISM 要管理员权限；没有就退一步用 Bandizip 列映像里的文件（不用管理员，cs 也能搜到映像里的文件名）
            astem = re.sub(r"[^\w.\-]+", "_", stem)[:60] + "_wim"
            log(f"$ tools/arclist.py {img} {fsid}:{path} --name {eid} --stem {astem}（wim.py 没跑成，改用 Bandizip）")
            try:
                with open(out / f"arc_{astem}.txt", "w", encoding="utf-8") as fh:
                    rc2 = subprocess.run([PY, "tools/arclist.py", str(img), f"{fsid}:{path}", "--name", eid, "--stem", astem,
                                          "--max", "300", "--stage-max", "4096"], stdout=fh, stderr=subprocess.DEVNULL,
                                         cwd=str(ROOT), env=ENV, timeout=1200).returncode
                made.append(f"case/{eid}/arc_{astem}.txt（wim.py 没跑成，改用 Bandizip 列的 {path} 映像里的文件清单）"
                            + ("" if rc2 == 0 else f"（退出码 {rc2}）"))
            except (OSError, subprocess.TimeoutExpired) as e:
                log(f"arclist.py 失败：{e}")
    return made + nested_archives(img, ft, eid, log)


ARC_RE = re.compile(r"\.(zip|tar|tgz|tar\.gz|tar\.bz2|tar\.xz|7z|rar|iso)$", re.I)
# 系统和程序自带的包（字体、语言包、证书、时区库、缓存）不列；用户放东西的地方先列
ARC_NOISE = re.compile(r"__MACOSX|/(windows|program files[^/]*|programdata|system|usr|lib|opt|node_modules|site-packages|\.git|"
                       r"caches?|modules|models?|res|assets|i18n|fonts?)/|locale|otacerts|tzdata|\.ttf\.zip|\.app/", re.I)
ARC_USER = re.compile(r"download|documents|desktop|users/|home/|sdcard|media/0|/0/|backup|whatsapp|telegram|wechat|weixin|"
                      r"qq|dingtalk|dcim|pictures|recent|share|transfer|inbox|attach", re.I)


def nested_archives(img, ft: Path, eid: str, log, only=None) -> list:
    """files.tsv 里的压缩包：tools/arclist.py 不解压列出成员（名字、大小、时间、加密标志），cs 能搜到压缩包里面的文件名。
    only = 只看这几个 fs（volkey 解开加密卷以后补列卷里的包，已有的 arc_*.txt 不动）"""
    made, out = [], ft.parent
    if not (ROOT / "tools" / "arclist.py").is_file():
        return made
    cands = []
    for line in ft.read_text("utf-8", errors="replace").splitlines():
        c = line.split("\t")
        if only is not None and c[0] not in only:
            continue
        if len(c) > 3 and c[2] == "f" and ARC_RE.search(c[1]) and c[3].isdigit() and 1024 < int(c[3]) <= 8 << 30 \
                and not ARC_NOISE.search(c[1]):
            cands.append((0 if ARC_USER.search(c[1]) else 1, -int(c[3]), c[0], c[1], int(c[3])))
    seen, used, n = set(), set(), 0
    if only is not None:  # 补列：别和已经列过的包重名
        used = {p.stem[4:].lower() for p in out.glob("arc_*.txt")}
    for _, _, fsid, path, size in sorted(cands):
        base = Path(path).name
        if (base.lower(), size) in seen or n >= 8:  # 同一个包在几个分区各一份时只列一次
            continue
        seen.add((base.lower(), size))
        n += 1
        stem, k = re.sub(r"[^\w.\-]+", "_", Path(base).stem)[:60], 2
        while stem.lower() in used:  # 不同目录下同名的包（如好几个 download.zip）各写一份
            stem, k = f"{stem.rsplit('~', 1)[0]}~{k}", k + 1
        used.add(stem.lower())
        name = f"arc_{stem}.txt"
        log(f"$ tools/arclist.py {img} {fsid}:{path} --name {eid} → {name}")
        try:
            with open(out / name, "w", encoding="utf-8") as fh:
                rc = subprocess.run([PY, "tools/arclist.py", str(img), f"{fsid}:{path}", "--name", eid, "--stem", stem, "--max", "300",
                                     "--stage-max", "1024"],  # 7z/rar/iso 要先拷出来给 Bandizip 列，太大的不拷（pi 要看再自己跑）
                                    stdout=fh, stderr=subprocess.DEVNULL, cwd=str(ROOT), env=ENV, timeout=900).returncode
            made.append(f"case/{eid}/{name}（{path} 压缩包里的成员清单，不解压）" + ("" if rc == 0 else f"（退出码 {rc}）"))
        except (OSError, subprocess.TimeoutExpired) as e:
            log(f"arclist.py 失败：{e}")
    return made


def volkey_after(eid: str, run) -> list:
    """fslist 记下了这块镜像的加密卷（case/locks.tsv，tools/volkey.py）：已登记的密钥对还锁着的卷再试一遍（解开了就把卷里的
    文件并进 files.tsv）；还锁着的在 INDEX 里提一句怎么解。"""
    try:
        import volkey
    except ImportError:
        return []

    def mine():
        return [r for r in volkey.read_tsv(volkey.LOCKS, volkey.LOCK_COLS) if r["编号"] == eid and r["类型"] in volkey.KIND_CN]

    rows = mine()
    if any(r["状态"] != "已解开" for r in rows) and volkey.read_tsv(volkey.KEYS, volkey.KEY_COLS):
        run([PY, "tools/volkey.py", "scan", eid, "--quiet"])
        rows = mine()
    out = []
    for r in rows:
        kind = volkey.KIND_CN.get(r["类型"], r["类型"])
        if r["状态"] == "已解开":
            how = f"用 {r['解开用']} 解开" if r["解开用"].startswith("K-") else (r["解开用"] or "已解开")
            out.append(f"case/{eid}/files.tsv 里的 {r['文件系统']}（{kind} 加密卷，{how}）")
        else:
            out.append(f"⚠ {kind} 加密卷没解开（第 {r['卷号']} 个卷，{volkey.gb(r['大小'])}，保护方式：{r['保护方式'] or '?'}）："
                       f"材料里找到恢复密钥或口令后 dx tools/volkey.py add \"<值>\" --where \"<出处>\" --image {eid}")
    return out


def process(item, args, plan_only=False):
    p, kind, eid = item
    out = ROOT / "case" / eid
    logf = out / "prep.log"
    res = {"id": eid, "src": str(p), "kind": kind, "route": "", "status": "", "secs": 0.0, "outputs": []}
    t0 = time.time()

    def log(msg):
        if plan_only:
            return
        with open(logf, "a", encoding="utf-8", errors="replace") as fh:
            fh.write(msg + "\n")

    def run(cmd):
        log("$ " + " ".join(str(c) for c in cmd))
        with open(logf, "a", encoding="utf-8", errors="replace") as fh:
            try:
                return subprocess.run([str(c) for c in cmd], stdout=fh, stderr=subprocess.STDOUT, cwd=str(ROOT),
                                      env=ENV, timeout=TIMEOUT).returncode
            except subprocess.TimeoutExpired:
                fh.write("[超时]\n")
                return "超时"
            except OSError as e:
                fh.write(f"[启动失败] {e}\n")
                return "启动失败"

    try:
        if kind in ("encrypted", "archive"):
            res["route"] = "需要手动解压"
            res["status"] = "跳过：加密压缩包或 7z/rar，请先手动解压，再把解出的文件交给 prep.py"
            return res
        if kind == "other":
            if p.is_file() and p.suffix.lower() in DATA_EXTS and (ROOT / "tools" / "tab2db.py").is_file():
                # 数据分析检材（Excel、CSV、MySQL/Navicat 导出的 .sql）：转成一个 SQLite 库，pi 用 sqlq.py 写 SQL 统计
                res["route"] = "数据表 → tab2db.py（转成 SQLite）"
                if plan_only:
                    return res
                out.mkdir(parents=True, exist_ok=True)
                rc = run([PY, "tools/tab2db.py", p, "--name", eid, "--force"])
                res["status"] = f"退出码 {rc}"
                res["outputs"] = [f"case/{eid}/data.db", f"case/{eid}/tables.txt（表、列、注释、行数、样例）"]
                return res
            res["route"], res["status"] = "未处理", "不是镜像或提取包（文档、表格、哈希清单等自己看）"
            return res
        if kind == "zip-wrapped":
            if plan_only:
                res["route"] = "zip 里套着提取包：先解到 tmp/prep/，再交给 leapp.py"
                return res
            out.mkdir(parents=True, exist_ok=True)
            p = unpack(p, ROOT / "tmp" / "prep" / eid, log, want="archive")
            kind = classify(p)
            if kind not in ("phone", "zip-image", "packed", "image", "memory"):
                res["route"], res["status"] = "zip 里套着压缩包", f"解出 {p.name}，但没认出它是什么（{kind}），请手动处理"
                return res
        if kind == "phone":
            res["route"] = "手机提取包 → leapp.py"
            if plan_only:
                return res
            out.mkdir(parents=True, exist_ok=True)
            if not getattr(args, "no_huoyan", False):
                huoyan_add(p, eid, out, log)  # 火眼在自己的进程里解析，和下面的提取同时进行
            if not getattr(args, "no_appcrypt", False):
                appcrypt_auto(p, eid, out, log)  # App 自带加密（SQLCipher/Hawk），只在文件夹提取上跑，和提取同时进行
            if not getattr(args, "no_officecrypt", False):
                officecrypt_auto(p, eid, out, log)  # 加密 Office 文档，用这块检材里现成的口令解
            rc = run([PY, "tools/leapp.py", p, "--name", eid])
            res["status"], res["outputs"] = f"退出码 {rc}", [f"case/{eid}/（aleapp-*/ileapp-* 报告目录，index.tsv）"]
            if not getattr(args, "no_huoyan", False):
                res["outputs"].append(f"case/火眼/（火眼解析完后由 casemap.py 收进来；导入日志 case/{eid}/huoyan.log）")
            ext = out / "itunes-extract"  # leapp.py 把装着备份的 zip 解到这里
            if p.is_dir() or ext.is_dir():  # 提取出来的文件夹也列一份全盘清单（zip/tar 包里的文件 leapp 已经拷出重点）
                run([PY, "tools/fslist.py", p if p.is_dir() else ext, "--name", eid, "--max-secs", str(a_fslist_secs(args))])
                res["outputs"] += [f"case/{eid}/files.tsv", f"case/{eid}/smalltext.txt"]
                if not getattr(args, "no_ocr", False):
                    res["outputs"] += ocr_index_auto(eid, log)  # 相册、截图、聊天图里的字：后台认，cs 能搜
                if ext.is_dir():
                    res["outputs"].append(f"case/{eid}/itunes-extract/（解开的原始文件，files.tsv 的 fs0 就是这里）")
            if not getattr(args, "no_drone", False):
                drone_auto(eid, out, log, src=p)  # 无人机飞行记录/航拍照片/SRT：有 files.tsv 按它找，zip/tar 包按成员名扫
            base = p if p.is_dir() else ext
            if base.is_dir():
                if not getattr(args, "no_doctext", False):
                    doctext_auto(base, eid, out, log)   # Office 文档正文 + 藏起来的字 → cs
                if not getattr(args, "no_arccrypt", False):
                    arccrypt_auto(base, eid, out, log)  # 加密压缩包：用检材里现成的口令解
            phdb = next((x for x in (base / "var/mobile/Media/PhotoData/Photos.sqlite",
                                     base / "private/var/mobile/Media/PhotoData/Photos.sqlite") if x.is_file()), None) if base.is_dir() else None
            if phdb:  # iOS 相册库：类型、原始文件名、最近删除、导入来源、相册一次列全，cs 直接能搜到
                log(f"$ tools/iosphotos.py {phdb} → ios_photos.txt / ios_photos.tsv")
                try:
                    with open(out / "ios_photos.txt", "w", encoding="utf-8") as fh:
                        subprocess.run([PY, "tools/iosphotos.py", str(phdb), "--rows", "0", "--tsv", str(out / "ios_photos.tsv")],
                                       stdout=fh, stderr=subprocess.STDOUT, cwd=str(ROOT), env=ENV, timeout=600)
                    res["outputs"] += [f"case/{eid}/ios_photos.txt（相册汇总）", f"case/{eid}/ios_photos.tsv（每张照片/视频一行）"]
                except (OSError, subprocess.TimeoutExpired) as e:
                    log(f"iosphotos 失败：{e}")
            res["outputs"] += phone_tools(out, eid, log)
            if base.is_dir() and (out / "files.tsv").is_file():  # 手机里收到/存着的压缩包也列成员
                res["outputs"] += nested_archives(base, out / "files.tsv", eid, log)
            return res
        if kind == "mem-companion":
            res["route"], res["status"] = "VMware 内存的配套文件（.vmss/.vmsn）", "跟着同目录的同名 .vmem 一起用，不单独处理"
            return res
        img = p
        if kind in ("packed", "zip-image"):
            if plan_only:
                res["route"] = "先解压到 tmp/prep/，再按镜像类型分流"
                return res
            out.mkdir(parents=True, exist_ok=True)
            img = unpack(p, ROOT / "tmp" / "prep" / eid, log)
            if is_memory(img):
                kind = "memory"
        if kind == "memory":
            res["route"] = "内存镜像 → mem.py（Volatility 3）"
            if plan_only:
                return res
            out.mkdir(parents=True, exist_ok=True)
            rc = run([PY, "tools/mem.py", img, "--name", eid])
            res["outputs"] = [f"case/{eid}/mem/summary.md", f"case/{eid}/mem/*.tsv"]
            res["status"] = f"退出码 {rc}" + ("（没有符号表或认不出系统，原因见 summary.md）" if rc == 2 else "")
            return res
        route, why = image_kind(img)
        res["route"] = {"win": "Windows 镜像 → win_facts.py", "linux": "Linux 镜像 → linux_facts.py",
                        "android": "安卓数据分区 → leapp.py --android", "usb": "U 盘/SD 卡 → TSK + mft_carve.py",
                        "android-dump": "安卓物理镜像 → 数据分区打包 + leapp.py --android",
                        "tree": "数据分区 → 列目录", "unknown": "没认出"}[route] + f"；{why}"
        if plan_only or route == "unknown":
            res["status"] = "" if plan_only else why
            return res
        out.mkdir(parents=True, exist_ok=True)
        log(f"镜像 {img}：{why}")
        if route in MYOS_ROUTES and not getattr(args, "no_myos", False):
            myos_add(img, eid, out, log)  # 美亚在自己的进程里跑，和下面的提取同时进行
        if route in HUOYAN_ROUTES and not getattr(args, "no_huoyan", False):
            huoyan_add(img, eid, out, log)
        if re.search(r"\.(e|ex|l|lx|s)01$", img.name, re.I):
            # E01 里存着采集信息和采集时算的哈希（"源盘哈希"），和 .E01 文件本身的哈希不是一回事
            info = tsk(["ewfinfo", wsl_path(img)], out / "ewfinfo.txt", log)
            keep = [x.strip() for x in info.splitlines()
                    if re.search(r"Case number|Description|Examiner|Evidence number|Acquisition date|System date|"
                                 r"Bytes per sector|Number of sectors|Media size|MD5|SHA1|SHA256", x)]
            log("E01 采集信息（ewfinfo，时间为北京时间）：" + "；".join(re.sub(r"\s+", " ", x) for x in keep))
        if route == "win":
            rc = run([PY, "tools/win_facts.py", img, "--name", eid])
            res["outputs"] = [f"case/{eid}/win/facts.md", f"case/{eid}/win/*.tsv"]
        elif route == "linux":
            rc = run([PY, "tools/linux_facts.py", img, "--name", eid])
            res["outputs"] = [f"case/{eid}/linux/facts.md", f"case/{eid}/linux/events.tsv", f"case/{eid}/linux/files/"]
        elif route == "android":
            rc = run([PY, "tools/leapp.py", img, "--name", eid, "--android"])
            res["outputs"] = [f"case/{eid}/（aleapp-* 报告目录，index.tsv）"]
            res["outputs"] += phone_tools(out, eid, log)
        elif route == "android-dump":
            tar = android_tar(img, ROOT / "tmp" / "prep" / eid / "userdata.tar", log)
            rc = run([PY, "tools/leapp.py", tar, "--name", eid, "--android"]) if tar else "没找到数据分区"
            res["outputs"] = [f"case/{eid}/（aleapp-* 报告目录，index.tsv）", f"tmp/prep/{eid}/userdata.tar（/data 的应用数据）"]
            res["outputs"] += phone_tools(out, eid, log)
        elif route == "tree":
            tree_route(img, out, log)
            rc = 0
            res["outputs"] = [f"case/{eid}/tree.txt"]
        else:
            usb_route(img, out, log)
            rc = run([PY, "tools/mft_carve.py", img, "--name", eid])
            res["outputs"] = [f"case/{eid}/usb/*.txt", f"case/{eid}/mft_carve.tsv", f"case/{eid}/mft_deleted.txt"]
        # 全盘文件清单 + 小文本全文：找文件、数文件、查配置内容都只要 grep / cs 一次
        rc2 = run([PY, "tools/fslist.py", img, "--name", eid, "--max-secs", str(a_fslist_secs(args))])
        res["outputs"] += [f"case/{eid}/files.tsv", f"case/{eid}/smalltext.txt"]
        res["outputs"] += volkey_after(eid, run)  # BitLocker/LUKS 卷：登记过的密钥再试，还锁着的提示怎么解
        if not getattr(args, "no_ocr", False):
            res["outputs"] += ocr_index_auto(eid, log)  # 图片里的字：后台认，cs 能搜（解开的加密卷里的图也算）
        if not getattr(args, "no_drone", False):
            drone_auto(eid, out, log)  # 无人机飞行记录/航拍照片/SRT/DAT（SD 卡、手机镜像、电脑里的备份）：按 files.tsv 找
        res["outputs"] += nested_images(img, out, eid, log)  # 盘里的 WinPE/安装映像：映像里面的文件也列出来
        if route in ("win", "linux") and (out / "files.tsv").is_file():
            if not getattr(args, "no_doctext", False):
                doctext_auto(img, eid, out, log)    # Office 文档正文 + 白字/隐藏字 → cs（从 files.tsv 拉用户目录的文档）
            if not getattr(args, "no_arccrypt", False):
                arccrypt_auto(img, eid, out, log)   # 加密压缩包：arc_*.tsv 里有加密成员的，用检材里现成的口令解
        if route in MYOS_ROUTES and not getattr(args, "no_myos", False):
            res["outputs"].append(f"case/美亚/{eid}/（美亚取证跑完后由 casemap.py 导出）")
        if route in HUOYAN_ROUTES and not getattr(args, "no_huoyan", False):
            res["outputs"].append(f"case/火眼/（火眼解析完后由 casemap.py 收进来；导入日志 case/{eid}/huoyan.log）")
        res["status"] = f"退出码 {rc}" + ("" if rc2 == 0 else f"；文件清单退出码 {rc2}")
        return res
    except Exception as e:  # noqa: BLE001
        res["status"] = f"出错：{type(e).__name__}: {str(e)[:200]}"
        log(res["status"])
        return res
    finally:
        res["secs"] = time.time() - t0


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description="开赛预处理：分流 + 并行一键提取 + 哈希")
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--list", help="官方哈希清单（文本），交给 hashcheck.py 比对")
    ap.add_argument("--jobs", type=int, default=3, help="同时跑几块检材（默认 3）")
    ap.add_argument("--only", help="只处理这些编号，逗号分隔")
    ap.add_argument("--no-hash", action="store_true")
    ap.add_argument("--dry", action="store_true", help="只打印分流计划")
    ap.add_argument("--fslist-secs", type=int, default=900, help="每块检材列全盘文件清单的时间上限（秒，默认 900）")
    ap.add_argument("--no-myos", action="store_true", help="不把电脑类镜像交给超级取证大师")
    ap.add_argument("--no-huoyan", action="store_true", help="不把手机检材导进火眼")
    ap.add_argument("--no-appcrypt", action="store_true", help="不解 App 自带加密（SQLCipher 库 / Hawk 配置）")
    ap.add_argument("--no-officecrypt", action="store_true", help="不解加密 Office 文档")
    ap.add_argument("--no-doctext", action="store_true", help="不抽 Office 文档正文/隐藏字（白字、vanish、极小字、批注）")
    ap.add_argument("--no-arccrypt", action="store_true", help="不解加密压缩包（用检材里现成的口令）")
    ap.add_argument("--no-ocr", action="store_true", help="不给图片建 OCR 索引（默认后台认，优先级低于正常）")
    ap.add_argument("--no-drone", action="store_true", help="不找无人机痕迹（飞行记录、航拍照片 XMP、SRT 字幕）")
    a = ap.parse_args()

    used = set()
    items = [(p, k, ev_id(p.name, used)) for p, k in collect(a.paths)]
    if a.only:
        want = {x.strip().upper() for x in a.only.split(",")}
        items = [it for it in items if it[2].upper() in want]
    items.sort(key=lambda it: -size_of(it[0]))  # 大的先跑
    if not items:
        print("没有找到可处理的检材。")
        return 1

    print(f"共 {len(items)} 项（大的先跑，同时 {a.jobs} 路）：")
    plans = [process(it, a, plan_only=True) for it in items] if a.dry else None
    for i, (p, k, eid) in enumerate(items):
        route = f"  → {plans[i]['route']}" if plans else ""
        print(f"  {eid:<12} {size_of(p) / 2**20:>10.1f} MB  {k:<10} {p}{route}")
    if a.dry:
        return 0

    (ROOT / "case").mkdir(exist_ok=True)
    try:  # BitLocker/LUKS：case/keys.tsv 里验证过的密钥让 dissect 自动用上（往 dissect-env 装钩子，幂等）
        import volkey

        volkey.install(quiet=True)
    except Exception:  # noqa: BLE001
        pass
    mine = {it[2] for it in items}
    left = [d.name for d in (ROOT / "case").iterdir() if d.is_dir() and d.name not in mine]
    if left:
        print(f"提示：case/ 里还有上一轮留下的 {'、'.join(left[:8])}{' 等' if len(left) > 8 else ''}。"
              "不影响这次运行；正式比赛前建议先运行 reset.cmd 清场。")
    t0 = time.time()
    if not a.no_myos and any(k in ("image", "packed", "zip-image") for _, k, _ in items):
        # 先建好（或打开）这一轮的美亚案件；美亚没开就整轮不交，免得每块检材各等一遍
        try:
            r = subprocess.run([PY, "tools/myos.py", "init"], cwd=str(ROOT), env=ENV, capture_output=True, timeout=180)
            msg = (r.stdout.decode("utf-8", "replace").strip().splitlines() or ["?"])[-1]
            ok = r.returncode == 0
        except (OSError, subprocess.TimeoutExpired) as e:
            msg, ok = f"{type(e).__name__}", False
        print(f"[{time.time() - t0:5.0f}s] 超级取证大师：{msg}" + ("" if ok else "（这一轮不交美亚）"), flush=True)
        a.no_myos = not ok
    results = []
    hash_future = None
    with cf.ThreadPoolExecutor(max_workers=max(1, a.jobs) + 1) as ex:
        if not a.no_hash:
            files = [str(p) for p, k, _ in items if p.is_file()]
            cmd = [PY, "tools/hashcheck.py", *files, "--md5", "--sha1"] + (["--list", a.list] if a.list else [])
            hash_log = ROOT / "case" / "hash.log"
            hash_future = ex.submit(lambda: subprocess.run(cmd, stdout=open(hash_log, "w", encoding="utf-8"),
                                                           stderr=subprocess.STDOUT, cwd=str(ROOT), env=ENV).returncode)
        futs = {ex.submit(process, it, a): it for it in items}
        for f in cf.as_completed(futs):
            r = f.result()
            results.append(r)
            print(f"[{time.time() - t0:5.0f}s] {r['id']}：{r['route']} —— {r['status']}（{r['secs']:.0f} 秒）", flush=True)
        if hash_future is not None:
            print(f"[{time.time() - t0:5.0f}s] 哈希：退出码 {hash_future.result()}，结果在 case/hashes.tsv，日志 case/hash.log", flush=True)

    order = {it[2]: i for i, it in enumerate(items)}
    results.sort(key=lambda r: order[r["id"]])
    lines = ["# 检材预处理结果（prep.py 生成）", "",
             f"生成时间：{bj_now()}（北京时间），总用时 {time.time() - t0:.0f} 秒。各结果文件里的时间以它自己标注的时区为准"
             "（dissect 类是 UTC，TSK 的 fls/fsstat 已按北京时间显示）。", "",
             "| 编号 | 来源 | 路线 | 状态 | 用时(秒) | 结果 |", "|---|---|---|---|---|---|"]
    for r in results:
        lines.append(f"| {r['id']} | {r['src']} | {r['route']} | {r['status']} | {r['secs']:.0f} | {'；'.join(r['outputs'])} |")
    # 只重跑了部分检材（--only 或单个文件）时，保留 INDEX.md 里其他检材那几行
    old_rows, old_ids = [], set()
    idx_p = ROOT / "case" / "INDEX.md"
    if idx_p.exists():
        for x in idx_p.read_text(encoding="utf-8", errors="replace").splitlines():
            m = re.match(r"^\| ([^|]+?) \| ([^|]*?) \| ", x)
            # 有结果目录的留着；没提取、没有目录的单个文件（流量包、APK、程序）只要原文件还在也留着，地图里才有它
            if m and m.group(1) not in mine and m.group(1) not in ("编号", "---") and \
                    ((ROOT / "case" / m.group(1)).is_dir() or (m.group(2).strip() and Path(m.group(2).strip()).exists())):
                old_rows.append(x)
                old_ids.add(m.group(1))
    lines += old_rows
    for r in results + [{"id": i} for i in sorted(old_ids)]:
        logf = ROOT / "case" / r["id"] / "prep.log"
        if logf.exists():
            body = logf.read_text(encoding="utf-8", errors="replace").splitlines()
            lines += ["", f"## {r['id']}（屏幕输出前 60 行，全文见 case/{r['id']}/prep.log）", "", "```", *[x[:300] for x in body[:60]], "```"]
    idx_p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    for eid, p, fh in MYOS_JOBS:  # 交美亚的那几步早就跑完了（只是加检材、提交任务），这里收个尾
        try:
            p.wait(timeout=300)
        except subprocess.TimeoutExpired:
            p.kill()
        fh.close()
        body = (ROOT / "case" / eid / "myos.log").read_text(encoding="utf-8", errors="replace").strip().splitlines()
        print(f"[{time.time() - t0:5.0f}s] 超级取证大师 {eid}：{body[-1] if body else '?'}", flush=True)
    for eid, p, fh in HUOYAN_JOBS:  # 导火眼：第一块要启动火眼、建案（几分钟），后面的排队加进同一个案件；解析在火眼里接着跑
        try:
            p.wait(timeout=1500)
        except subprocess.TimeoutExpired:
            p.kill()
        fh.close()
        body = (ROOT / "case" / eid / "huoyan.log").read_text(encoding="utf-8", errors="replace").strip().splitlines()
        print(f"[{time.time() - t0:5.0f}s] 火眼 {eid}：{body[-1] if body else '?'}", flush=True)
    for eid, p, fh in APPCRYPT_JOBS:  # App 自带加密：反编译找密钥 + 解库/解配置，几分钟
        try:
            p.wait(timeout=1200)
        except subprocess.TimeoutExpired:
            p.kill()
        fh.close()
        body = (ROOT / "case" / eid / "appcrypt.log").read_text(encoding="utf-8", errors="replace").strip().splitlines()
        print(f"[{time.time() - t0:5.0f}s] App 自带加密 {eid}：{body[-1] if body else '?'}", flush=True)
    for eid, p, fh in OFFICECRYPT_JOBS:  # 加密 Office 文档：扫 + 用检材里现成的口令解
        try:
            p.wait(timeout=600)
        except subprocess.TimeoutExpired:
            p.kill()
        fh.close()
        body = (ROOT / "case" / eid / "officecrypt.log").read_text(encoding="utf-8", errors="replace").strip().splitlines()
        print(f"[{time.time() - t0:5.0f}s] 加密 Office {eid}：{body[-1] if body else '?'}", flush=True)
    for eid, p, fh in DOCTEXT_JOBS:  # Office 文档正文 + 隐藏字：抽文本，几十秒到几分钟（镜像要从里面拉文档）
        try:
            p.wait(timeout=900)
        except subprocess.TimeoutExpired:
            p.kill()
        fh.close()
        body = (ROOT / "case" / eid / "doctext.log").read_text(encoding="utf-8", errors="replace").strip().splitlines()
        print(f"[{time.time() - t0:5.0f}s] Office 文档正文/隐藏字 {eid}：{body[-1] if body else '?'}", flush=True)
    for eid, p, fh in ARCCRYPT_JOBS:  # 加密压缩包：用检材里现成的口令逐个试，解出的文档再过 doctext
        try:
            p.wait(timeout=1200)
        except subprocess.TimeoutExpired:
            p.kill()
        fh.close()
        body = (ROOT / "case" / eid / "arccrypt.log").read_text(encoding="utf-8", errors="replace").strip().splitlines()
        print(f"[{time.time() - t0:5.0f}s] 加密压缩包 {eid}：{body[-1] if body else '?'}", flush=True)
    for eid, p, fh in DRONE_JOBS:  # 无人机痕迹：没有的几秒就完（不打印）；有的要拷出来解析，tar 包要顺着读一遍
        try:
            p.wait(timeout=1200)
        except subprocess.TimeoutExpired:
            p.kill()
        fh.close()
        if p.returncode == 1:  # 这块检材里没有无人机痕迹
            continue
        body = (ROOT / "case" / eid / "drone.log").read_text(encoding="utf-8", errors="replace").strip().splitlines()
        print(f"[{time.time() - t0:5.0f}s] {body[-1] if body else '无人机 ' + eid + '：?'}", flush=True)
    # 案件地图：收火眼已解析的结果、导出美亚取证结果，写 case/MAP.md（守卫会把它附在每个会话的第一条消息里）
    try:
        r = subprocess.run([PY, "tools/casemap.py"], cwd=str(ROOT), env=ENV, capture_output=True, timeout=900)
        tail = r.stdout.decode("utf-8", "replace").strip().splitlines()[-1:] or ["?"]
        print(f"[{time.time() - t0:5.0f}s] 案件地图：{tail[0]}", flush=True)
    except (OSError, subprocess.TimeoutExpired) as e:
        print(f"案件地图生成失败：{e}；可以稍后手动运行 python tools/casemap.py")
    print(f"\n全部完成，用时 {time.time() - t0:.0f} 秒。总览：case/INDEX.md；给模型看的地图：case/MAP.md")
    print("火眼 / 美亚里的解析比这里晚跑完的，跑完后双击 map.cmd（或 python tools/casemap.py）再收一次，pi 就能用 cs 搜到。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
