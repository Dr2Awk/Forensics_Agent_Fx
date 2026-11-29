#!/usr/bin/env python3
r"""镜像里套着的镜像（VMware/VirtualBox 虚拟机和快照内存、安卓模拟器磁盘、WSL 的 ext4.vhdx、.vhd/.vhdx/.vmdk、.ova）：
拷成副本，看配置和快照，再交给火眼仿真（BootMagix）或 VMware 跑起来看运行状态。只用标准库；从镜像里读文件时自动换 dx。

规矩：原始检材只读。会改状态的子命令只认 tmp/nested/ 下的副本，而且要先在对话里问用户（说清用哪个副本、做什么），
用户明确同意后才在命令末尾加 --user-approved；不加只打印计划、不执行（退出码 4）。

用法（工作区根目录）：python tools/emu.py <子命令> …      不带子命令 = caps
 只读，直接用：
  caps                          子命令清单（哪些只读、哪些要用户同意）+ 火眼仿真、VMware 在不在
  status                        同上 + 正在运行的虚拟机、tmp/nested/ 里有什么、还剩多少空间
  nested [编号…]                从 case/<编号>/files.tsv 找镜像里套着的镜像，按目录归组，给出拷贝命令和处理路线
  vmx <x.vmx>                   虚拟机配置：系统、内存、磁盘链（缺哪个文件）、网卡 MAC、共享文件夹、加密、
  vmx <镜像> "fsN:/…/x.vmx"       快照树（名称、北京时间、有没有内存）、挂起状态；后一种直接读镜像里的，不用先拷
  vms                           tmp/nested/ 下的虚拟机、火眼仿真建过的虚拟机、VMware 正在运行的
  ip --vm-id N | --vmx <x.vmx>  虚拟机的 IP（VMware DHCP 租约反查，不动客机）
  log [--wait 秒]               最近一次 create / cz-convert（在后台跑）的进度和结果
  cz-info --src <目录>          Clonezilla 镜像里有几块盘
 会改状态（先问用户，同意后加 --user-approved；只认 tmp/nested/ 下的副本）：
  copy <镜像> "fsN:/路径" [--dir] [--name 子目录]   从镜像拷文件（--dir 整个目录）到 tmp/nested/[子目录/]；还要拷的 ≤4 GB 不用问
  copy <检材文件>               检材本身就是 .vhd/.vmdk 之类时，原样拷一份到 tmp/nested/
                                拷贝可续传（.part），每次最多跑 --max-secs 540 秒，没拷完再跑同一条命令；SHA-256 记在 _来源.tsv
  unpack <tmp/nested/x.ova>     .ova 是 tar，解到同名目录（≤4 GB 不用问）
  create --image <副本> [--image <数据盘>…] [--name 名] [--account-action keep|reset|skip] [--nic none|hostonly|nat]
         [--no-start] [--no-openssh] [--cpu N] [--memory MB] [--guest-os 名]
                                火眼仿真把磁盘副本建成虚拟机并启动（Windows/Linux/macOS 系统盘；不支持安卓），存到 tmp/nested/vm/
  start <tmp/nested/…/x.vmx> [--snapshot 快照名] [--net hostonly|none|keep] [--nogui]
                                VMware 打开拷来的虚拟机；--snapshot 先回到那个快照（开机时拍的快照 = 回到当时的运行画面）。
                                开机前自动：备份 .vmx、网卡改仅主机、关共享文件夹和 USB 自动连接、拍快照 pi-as-copied
  stop <x.vmx> [--hard | --suspend]   关机；--suspend 挂起（生成新的 .vmem，可交给 mem.py）
  cz-convert --src <目录>        Clonezilla 镜像转 E01，输出到 tmp/nested/
退出码：0 成功；1 失败；2 参数不对；3 火眼仿真没开；4 没执行（要先问用户，或路径不在 tmp/nested/）；
       10 create 发现 Windows 明文密码，要用户选 keep/reset/skip 后再跑。
"""
import argparse
import datetime as dt
import hashlib
import json
import logging
import ntpath
import os
import re
import shutil
import sqlite3
import stat as st
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS))  # fslist / casemap；python -I 时脚本目录不在 sys.path 里
WS = TOOLS.parent
NESTED = WS / "tmp" / "nested"
VMDIR = NESTED / "vm"
LOGDIR = NESTED / "logs"
BMX = Path(os.environ.get("BOOTMAGIX_DIR", r"D:\BootMagixV4"))
CLI_VM = BMX / "skills" / "create-vm" / "bootmagix-cli.exe"
CLI_CZ = BMX / "skills" / "clonezilla-to-e01" / "bootmagix-cli.exe"
MASTER_EXE = "bootmagix_master.exe"
MASTER_DB = Path(os.environ.get("APPDATA") or Path.home() / "AppData" / "Roaming") / "BootMagix" / "master.db"
FREE_COPY = 4 << 30  # 还要拷 / 解的合计不超过 4 GB 不用问
SPARE = 2 << 30  # 拷完至少还要剩 2 GB
SAFE_SNAP = "pi-as-copied"  # start 第一次开机前拍的快照：拷来时的样子，随时能回来
KEEP_DIR = "_开机前的原文件"  # start 第一次开机前把日志、.nvram、.vmsd 这些会被 VMware 改 / 轮换掉的小文件备份到这里
MAX_HW = 21  # VMware Workstation 17.x 认的最高虚拟硬件版本
BJ = dt.timezone(dt.timedelta(hours=8))
NO_WINDOW = 0x08000000 if os.name == "nt" else 0
DETACHED = (0x00000008 | 0x00000200) if os.name == "nt" else 0  # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
ANDROID_RE = re.compile(r"android|ldplayer|leidian|memu|microvirt|nox|mumu|bluestacks|genymotion|userdata-qemu|\.avd\b|雷电|夜神|逍遥", re.I)


# ---------------------------------------------------------------- 小工具
def out(s=""):
    print(s, flush=True)


def dec(b: bytes) -> str:
    for enc in ("utf-8", "gbk"):
        try:
            return b.decode(enc)
        except UnicodeDecodeError:
            pass
    return b.decode("utf-8", "replace")


def run(cmd, timeout=60):
    """跑命令拿输出。输出写临时文件、不用管道：vmrun start gui 拉起的 VMware 窗口会继承输出句柄，
    用管道就得等到窗口关掉才返回（Windows 上超时也打断不了）。"""
    try:
        with tempfile.TemporaryFile() as fo, tempfile.TemporaryFile() as fe:
            r = subprocess.run([str(c) for c in cmd], stdout=fo, stderr=fe, timeout=timeout, stdin=subprocess.DEVNULL,
                               creationflags=NO_WINDOW)
            fo.seek(0)
            fe.seek(0)
            return r.returncode, dec(fo.read()) + dec(fe.read())
    except FileNotFoundError:
        return -1, f"找不到 {cmd[0]}"
    except subprocess.TimeoutExpired:
        return -1, f"超过 {timeout} 秒没返回"
    except OSError as e:
        return -1, f"{type(e).__name__}: {e}"


def gb(n) -> str:
    n = n or 0
    return f"{n / 2**30:.1f} GB" if n >= 1 << 30 else f"{n / 2**20:.0f} MB" if n >= 1 << 20 else f"{n} B"


def bj(ts) -> str:
    try:
        return dt.datetime.fromtimestamp(float(ts), BJ).strftime("%Y-%m-%d %H:%M:%S") if ts else ""
    except (OverflowError, OSError, ValueError):
        return ""


def rel(p) -> str:
    """工作区里的路径显示成相对路径（正斜杠），别处的原样。"""
    try:
        return Path(os.path.abspath(p)).relative_to(WS).as_posix()
    except ValueError:
        return str(p)


def q(s) -> str:
    """给 bash / PowerShell 都能直接粘贴的参数：带空格、{}、$ 之类的加引号（有 $ 或反引号时用单引号，免得被展开）。"""
    s = str(s)
    if s and not re.search(r"[^\w\-./:\\=+@]", s):
        return s
    return f"'{s}'" if re.search(r"[$`]", s) and "'" not in s else f'"{s}"'


def refuse(msg, code=4):
    out(msg)
    raise SystemExit(code)


def safe_name(s: str) -> str:
    s = re.sub(r'[\\/:*?"<>|\x00-\x1f]+', "_", str(s)).strip(" .")
    s = re.sub(r"\s+", "_", s)
    return (s if s and s not in (".", "..") else "x")[:60]


# ---------------------------------------------------------------- 路径：只认 tmp/nested/ 下的副本
def norm(s) -> Path:
    """git-bash 的 /d/Forensics/… 换成 D:/Forensics/…；相对路径先按当前目录，找不到再按工作区根目录。"""
    s = str(s).strip().strip('"').strip("'")
    m = re.match(r"^/([A-Za-z])(?=/|$)(.*)$", s)
    if m:
        s = f"{m.group(1).upper()}:{m.group(2) or '/'}"
    p = Path(s)
    if not p.is_absolute():
        c = Path.cwd() / p
        p = c if c.exists() else WS / p
    return Path(os.path.abspath(p))


def real(p) -> str:
    return os.path.normcase(os.path.realpath(p))


def nested_ok() -> bool:
    """tmp/nested 本身不能是指向别处的链接（否则“只在副本目录里操作”就形同虚设）。"""
    return not NESTED.exists() or real(NESTED) == os.path.normcase(os.path.abspath(NESTED))


def under(p, base: Path) -> bool:
    return real(p).startswith(real(base) + os.sep)


def under_nested(p) -> bool:
    return nested_ok() and under(p, NESTED)


def need_copy(p: Path, what="这个文件"):
    if not p.exists():
        refuse(f"找不到 {p}", 2)
    if not under_nested(p):
        refuse(f"【未执行】{what}不在 tmp/nested/ 下：{p}\n只对副本做仿真，原始检材不动。先拷一份："
               f"python tools/emu.py copy <镜像> \"fsN:/路径\"（检材本身就是这个文件时：copy <检材文件>），再对 tmp/nested/ 里的副本操作。")


def gate(a, what: str, plan: list):
    """会改状态的操作：没带 --user-approved 就只打印计划。--user-approved 只能在用户明确同意后加（守卫会核对对话）。"""
    if getattr(a, "user_approved", False):
        return
    out(f"【未执行】{what}会改状态，要先在对话里问用户。打算这样做：")
    for x in plan:
        out(f"  - {x}")
    out("把上面几条用一两句话告诉用户，问“可以吗？”；用户明确同意后，同一条命令末尾加 --user-approved 再跑。")
    raise SystemExit(4)


def free_bytes(p: Path) -> int:
    while not p.exists() and p != p.parent:
        p = p.parent
    return shutil.disk_usage(p).free


# ---------------------------------------------------------------- 环境：火眼仿真、VMware
def master_running() -> bool:
    rc, o = run(["tasklist", "/fo", "csv", "/nh", "/fi", f"imagename eq {MASTER_EXE}"], 20)
    return MASTER_EXE.lower() in o.lower()


def pid_alive(pid) -> bool:
    rc, o = run(["tasklist", "/fo", "csv", "/nh", "/fi", f"pid eq {int(pid)}"], 15)
    return f'"{int(pid)}"' in o


def vmrun_path():
    env = os.environ.get("VMRUN")
    if env and Path(env).is_file():
        return Path(env)
    if os.name == "nt":
        import winreg

        for key in (r"SOFTWARE\WOW6432Node\VMware, Inc.\VMware Workstation", r"SOFTWARE\VMware, Inc.\VMware Workstation"):
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key) as k:
                    p = Path(winreg.QueryValueEx(k, "InstallPath")[0]) / "vmrun.exe"
                    if p.is_file():
                        return p
            except OSError:
                pass
    for p in (r"C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe", r"C:\Program Files\VMware\VMware Workstation\vmrun.exe"):
        if Path(p).is_file():
            return Path(p)
    w = shutil.which("vmrun")
    return Path(w) if w else None


def vmrun(args, timeout=120):
    vr = vmrun_path()
    if not vr:
        return -1, "没找到 VMware Workstation 的 vmrun.exe（没装 VMware？）"
    return run([vr, "-T", "ws", *args], timeout)


def running_vms() -> list:
    rc, o = vmrun(["list"], 30)
    return [ln.strip() for ln in o.splitlines()[1:] if ln.strip()] if rc == 0 else []


def env_lines():
    m = master_running()
    out(f"火眼仿真（BootMagix）：{'在运行' if m else '没开 —— create / cz-* 之前请用户以管理员身份打开火眼仿真'}；"
        f"CLI {'在' if CLI_VM.is_file() else '找不到 ' + str(CLI_VM)}")
    vr = vmrun_path()
    out(f"VMware Workstation：{vr.parent if vr else '没找到 vmrun.exe（start / stop 用不了）'}")
    return m, vr


# ---------------------------------------------------------------- 目录抽象：本地目录 / 镜像里的目录
class LocalDir:
    def __init__(self, d: Path):
        self.path = Path(d)
        self.where = rel(d)
        self.items = {}
        for e in os.scandir(d):
            try:
                s = e.stat(follow_symlinks=False)
            except OSError:
                continue
            self.items[e.name.lower()] = (e.name, s.st_size, s.st_mtime, e.is_dir(follow_symlinks=False))

    def read(self, name, off=0, n=1 << 20) -> bytes:
        with open(self.path / name, "rb") as f:
            f.seek(off)
            return f.read(n)


class ImageDir:
    def __init__(self, src: str, fsid: str, dpath: str, ent):
        import fslist

        self.src, self.fsid, self.dpath = src, fsid, dpath.rstrip("/") or "/"
        self.where = f"{src} {fsid}:{self.dpath}/"
        self.items = {}
        for e in ent.scandir():
            if e.name in (".", ".."):
                continue
            s = fslist._lstat(e)
            mode = getattr(s, "st_mode", 0) or 0
            isdir = st.S_ISDIR(mode) if mode else bool(fslist._safe(lambda: e.is_dir(follow_symlinks=False)))
            self.items[e.name.lower()] = (e.name, getattr(s, "st_size", 0) or 0, getattr(s, "st_mtime", 0) or 0, isdir)

    def read(self, name, off=0, n=1 << 20) -> bytes:
        import fslist

        ent, _ = fslist.resolve(self.src, f"{self.fsid}:{self.dpath.rstrip('/')}/{name}")
        with ent.open() as fh:
            fh.seek(off)
            return fh.read(n)


def open_dir(src: str, spec: str):
    """镜像 + "fsN:/目录" → LocalDir / ImageDir。"""
    import fslist

    fslist.need_dissect()
    logging.disable(logging.WARNING)  # dissect 试分区、试文件系统时的“Failed to detect …”
    fsid, dpath = spec.split(":", 1)
    ent, local = fslist.resolve(src, spec)
    return LocalDir(local) if local else ImageDir(src, fsid, dpath, ent)


# ---------------------------------------------------------------- .vmx / .vmsd / .vmdk 解析
def kv(raw: bytes) -> dict:
    d = {}
    for ln in dec(raw).splitlines():
        ln = ln.strip()
        if not ln or ln[0] == "#" or "=" not in ln:
            continue
        k, v = ln.split("=", 1)
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] == '"':
            v = v[1:-1]
        d[k.strip().lower()] = re.sub(r"\|([0-7][0-9A-Fa-f])", lambda m: chr(int(m.group(1), 16)), v)
    return d


def vmdk_desc(dobj, name) -> dict:
    """vmdk 描述符：单独的文本描述文件，或 monolithicSparse 里嵌的那段（头 KDMV，偏移 28 起是描述符的扇区位置和长度）。"""
    try:
        head = dobj.read(name, 0, 1024)
    except OSError:
        return {}
    if head[:4] == b"KDMV":
        off, size = struct.unpack_from("<QQ", head, 28)
        if not off or not size:
            return {"createtype": "sparse"}
        raw = dobj.read(name, off * 512, min(size * 512, 1 << 20))
    elif head[:4] == b"COWD":
        return {"createtype": "ESX COWD"}
    elif b"createType" in head or b"DescriptorFile" in head:
        raw = dobj.read(name, 0, 1 << 20)
    else:
        return {}
    d = {"_extents": []}
    for ln in dec(raw.split(b"\0", 1)[0]).splitlines():
        ln = ln.strip()
        m = re.match(r'^(RW|RDONLY|NOACCESS)\s+(\d+)\s+(\w+)(?:\s+"([^"]*)")?', ln)
        if m:
            d["_extents"].append((m.group(3), int(m.group(2)), m.group(4) or ""))
        elif "=" in ln and not ln.startswith("#"):
            k, v = ln.split("=", 1)
            d[k.strip().lower()] = v.strip().strip('"')
    return d


def is_abs(p: str) -> bool:
    return bool(re.match(r"^(?:[A-Za-z]:|[\\/])", p or ""))


def disk_chain(dobj, fname: str) -> list:
    """从 .vmx 指的那块盘（当前差异盘）顺着 parentFileNameHint 一路走到基础盘。"""
    chain, seen, cur = [], set(), fname
    while cur and len(chain) < 64:
        base = ntpath.basename(cur.replace("/", "\\"))
        it = dobj.items.get(base.lower())
        if not it:
            chain.append({"name": cur, "ok": False, "missing": [cur]})
            break
        name = it[0]
        d = vmdk_desc(dobj, name)
        missing, size = [], it[1]
        for _typ, _sec, f in d.get("_extents", []):
            if f and f.lower() != name.lower():
                e = dobj.items.get(ntpath.basename(f.replace("/", "\\")).lower())
                if e:
                    size += e[1]
                else:
                    missing.append(f)
        chain.append({"name": name, "ok": not missing, "missing": missing, "size": size, "abs": is_abs(cur),
                      "type": d.get("createtype", "?")})
        if name.lower() in seen:
            break
        seen.add(name.lower())
        parent = d.get("parentfilenamehint")
        cur = parent if parent and d.get("parentcid", "ffffffff").lower() != "ffffffff" else None
    return chain


def parse_snaps(sd: dict, items: dict):
    snaps = []
    for k, v in sd.items():
        m = re.match(r"^snapshot(\d+)\.uid$", k)
        if not m:
            continue
        p = f"snapshot{m.group(1)}."
        fn = sd.get(p + "filename", "")
        try:  # 创建时间：createTimeHigh << 32 | createTimeLow（低 32 位按无符号），单位微秒
            t = bj(((int(sd.get(p + "createtimehigh")) << 32) | (int(sd.get(p + "createtimelow")) & 0xFFFFFFFF)) / 1e6)
        except (TypeError, ValueError):
            t = ""
        b = ntpath.basename(fn)
        vmsn = items.get(b.lower()) if b else None
        mem = items.get((b[:-5] + ".vmem").lower()) if b.lower().endswith(".vmsn") else None
        disks = [sd[x] for x in sd if re.match(rf"^{re.escape(p)}disk\d+\.filename$", x)]
        snaps.append({
            "uid": v, "name": sd.get(p + "displayname", ""), "desc": sd.get(p + "description", ""), "time": t,
            "parent": sd.get(p + "parent", ""), "vmsn": b, "vmsn_ok": bool(vmsn),
            "mem": mem[0] if mem else ("（在 .vmsn 里）" if vmsn and vmsn[1] > (64 << 20) else ""),
            "mem_size": mem[1] if mem else (vmsn[1] if vmsn and vmsn[1] > (64 << 20) else 0),
            "disk_missing": [x for x in disks if not items.get(ntpath.basename(x.replace("/", "\\")).lower())],
        })
    return snaps, sd.get("snapshot.current", "")


DISK_KEY = re.compile(r"^((?:scsi|sata|nvme|ide)\d+:\d+)\.filename$")


def analyze(dobj, vmx_name: str) -> dict:
    d = kv(dobj.read(vmx_name, 0, 4 << 20))
    items = dobj.items
    info = {"d": d, "vmx": vmx_name, "disks": [], "cdroms": [], "nics": [], "shares": [], "missing": [], "warn": [],
            "hw": int(re.sub(r"\D", "", d.get("virtualhw.version", "")) or 0),
            "encrypted": any(k in d for k in ("encryption.keysafe", "encryption.data"))}
    for k in sorted(d):
        m = DISK_KEY.match(k)
        if not m:
            continue
        dev, fn = m.group(1), d[k]
        if d.get(f"{dev}.present", "TRUE").upper() == "FALSE":
            continue
        dtype = d.get(f"{dev}.devicetype", "").lower()
        if "cdrom" in dtype or fn.lower().endswith(".iso"):
            img = dtype == "cdrom-image" or fn.lower().endswith(".iso")
            info["cdroms"].append({"dev": dev, "file": fn, "type": dtype or "cdrom", "img": img,
                                   "ok": bool(items.get(ntpath.basename(fn.replace("/", "\\")).lower())) if img else None,
                                   "on": d.get(f"{dev}.startconnected", "TRUE").upper() != "FALSE"})
            continue
        if dtype in ("rawdisk", "plaindisk") or fn.startswith("\\\\.\\"):
            info["warn"].append(f"{dev} 直通的是物理盘 {fn}，副本里没有这块盘")
            continue
        ch = disk_chain(dobj, fn)
        info["disks"].append((dev, fn, ch))
        for j, c in enumerate(ch):
            info["missing"] += c.get("missing") or []
            if c.get("abs") and j == 0:
                info["warn"].append(f"{dev} 指向原电脑上的绝对路径 {fn}（start 会改成同目录的 {c['name']}）")
            elif c.get("abs"):
                info["warn"].append(f"差异盘 {ch[j - 1]['name']} 记的父盘是原电脑上的绝对路径（副本同目录有 {c['name']}）；"
                                    "VMware 开机若报找不到父盘，告诉用户，别自己改差异盘")
    for i in range(10):
        p = f"ethernet{i}."
        if d.get(p + "present", "FALSE").upper() == "TRUE":
            info["nics"].append({"i": i, "type": d.get(p + "connectiontype", "bridged"), "vnet": d.get(p + "vnet", ""),
                                 "mac": d.get(p + "address") or d.get(p + "generatedaddress", ""),
                                 "on": d.get(p + "startconnected", "TRUE").upper() != "FALSE"})
    for k in sorted(d):
        m = re.match(r"^sharedfolder(\d+)\.hostpath$", k)
        if m:
            p = f"sharedfolder{m.group(1)}."
            info["shares"].append({"guest": d.get(p + "guestname", ""), "host": d[k],
                                   "on": d.get(p + "enabled", "TRUE").upper() != "FALSE"})
    info["hgfs_off"] = d.get("isolation.tools.hgfs.disable", "FALSE").upper() == "TRUE"
    info["usb_auto"] = [d[k] for k in d if k.startswith("usb.autoconnect.")]
    wd = d.get("workingdir", "")
    info["workingdir"] = wd if wd not in ("", ".", "./", ".\\") else ""
    vs = d.get("checkpoint.vmstate", "")
    info["suspended"] = ntpath.basename(vs.replace("/", "\\")) if vs else ""
    info["suspended_ok"] = bool(items.get(info["suspended"].lower())) if vs else False
    stem = vmx_name[:-4]
    vmsd = items.get((stem + ".vmsd").lower()) or next((v for k, v in items.items() if k.endswith(".vmsd")), None)
    info["snaps"], info["current"] = parse_snaps(kv(dobj.read(vmsd[0], 0, 4 << 20)), items) if vmsd and vmsd[1] else ([], "")
    snap_mem = {s["mem"].lower() for s in info["snaps"] if s["mem"]}
    info["vmem"] = [v for k, v in items.items() if k.endswith(".vmem") and k not in snap_mem]
    info["lck"] = [v[0] for k, v in items.items() if k.endswith(".lck") and v[3]]
    return info


def show_vmx(info: dict, where: str):
    d = info["d"]
    out(f"{where}{info['vmx']}")
    out(f"  名称「{d.get('displayname', '?')}」 系统 {d.get('guestos', '?')}  内存 {d.get('memsize', '?')} MB  CPU {d.get('numvcpus', '1')}  "
        f"虚拟硬件 v{info['hw'] or '?'}  固件 {d.get('firmware', 'bios')}" + (f"  BIOS UUID {d['uuid.bios']}" if d.get("uuid.bios") else ""))
    if d.get("annotation"):
        out(f"  备注：{d['annotation'][:300]}")
    if info["encrypted"]:
        out("  ⚠ 虚拟机已加密（encryption.keySafe）：开机要密码。密码在别的题里找；找到后请用户自己在 VMware 里输入（start 不代输密码）")
    if info["hw"] > MAX_HW:
        out(f"  ⚠ 虚拟硬件 v{info['hw']} 比本机 VMware 认的 v{MAX_HW} 新，start 可能打不开")
    for dev, fn, ch in info["disks"]:
        s = " → ".join(c["name"] + (f"（{gb(c['size'])}）" if c.get("size") else "") + ("" if c["ok"] else "【缺】") for c in ch)
        out(f"  磁盘 {dev}：{s}" + ("（当前差异盘 → … → 基础盘）" if len(ch) > 1 else ""))
    for c in info["cdroms"]:
        if c["img"]:
            out(f"  光驱 {c['dev']}：{c['file']}" + ("" if c["ok"] else "（副本里没有，start 会断开）"))
    for n in info["nics"]:
        out(f"  网卡 ethernet{n['i']}：{n['type']}{(' ' + n['vnet']) if n['vnet'] else ''}  MAC {n['mac'] or '?'}"
            + ("" if n["on"] else "（开机不连接）"))
    for s in info["shares"]:
        out(f"  共享文件夹：{s['guest']} ← 宿主机 {s['host']}" + ("" if s["on"] and not info["hgfs_off"] else "（已关）"))
    if info["usb_auto"]:
        out(f"  USB 自动连接：{'；'.join(info['usb_auto'])}（start 会去掉，免得抢走本机的 U 盾 / 加密狗）")
    if info["workingdir"]:
        out(f"  ⚠ workingDir = {info['workingdir']}：快照 / 挂起文件当时存在那个目录，不在这里")
    for w in info["warn"]:
        out(f"  ⚠ {w}")
    if info["missing"]:
        out(f"  ⚠ 缺文件：{'、'.join(dict.fromkeys(info['missing']))}（磁盘链不全，开不了机；从镜像把同目录的文件补拷齐）")
    if info["suspended"]:
        out(f"  挂起状态：{info['suspended']}" + ("（在；开机会从挂起那一刻接着跑）" if info["suspended_ok"] else "（缺）"))
    for v in info["vmem"]:
        out(f"  内存文件：{v[0]}（{gb(v[1])}，挂起或运行时的内存 → python tools/mem.py <这个 .vmem> --name <编号>-mem）")
    if info["lck"]:
        out(f"  锁目录：{'、'.join(info['lck'])}（做镜像时这台虚拟机很可能正开着）")
    if info["snaps"]:
        out(f"  快照 {len(info['snaps'])} 个（北京时间；“有内存”= 开机时拍的，回到它就是当时的运行画面）：")
        by = {s["uid"]: s for s in info["snaps"]}
        kids = {}
        for s in info["snaps"]:
            kids.setdefault(s["parent"] if s["parent"] in by else "", []).append(s)

        def walk(pid, depth):
            for s in sorted(kids.get(pid, []), key=lambda x: x["time"]):
                mem = f"有内存 {s['mem']}" + (f"（{gb(s['mem_size'])}）" if s["mem_size"] else "") if s["mem"] else "关机快照（没有内存）"
                bad = ("；.vmsn 缺" if not s["vmsn_ok"] else "") + (f"；缺盘 {'、'.join(s['disk_missing'])}" if s["disk_missing"] else "")
                out(f"  {'  ' * depth}- 「{s['name']}」 {s['time']}  {mem}{bad}"
                    + ("  ← 当前（现在的磁盘从这个快照往后写）" if s["uid"] == info["current"] else ""))
                if s["desc"]:
                    out(f"  {'  ' * depth}    说明：{s['desc'][:200]}")
                walk(s["uid"], depth + 1)

        walk("", 0)
    else:
        out("  快照：没有")


# ---------------------------------------------------------------- 后台任务（create / cz-convert）
STAGE = {"discovering": "找火眼仿真", "connecting": "连接火眼仿真后端", "auth": "登录", "env_check": "检查 VMware 环境",
         "mounting": "只读挂载镜像", "detecting_os": "识别操作系统", "detecting_ssh": "检测 SSH 端口", "detecting_account": "检测账户",
         "creating": "创建虚拟机", "starting": "启动虚拟机", "resolving_ip": "查 IP", "done": "结束", "querying": "查询镜像里的磁盘",
         "converting": "转换"}
HINT = {
    "discovery_failed": "火眼仿真没开（或不是管理员身份）：请用户打开火眼仿真，再跑同一条命令",
    "auth_failed": "火眼仿真登录失败：请用户在火眼仿真界面确认已登录、许可有效",
    "env_check_failed": "VMware / Hyper-V 环境冲突：请用户在火眼仿真界面里处理",
    "mount_failed": "挂载失败：镜像坏了、空间不够，或是加密盘（BitLocker/LUKS 找到恢复密钥或口令后用 dx tools/volkey.py add 只读解开再静态看；"
                    "VeraCrypt 请用户在取证软件里解密）",
    "guest_os_unknown": "认不出系统：加 --guest-os \"Windows 10 x64\" 之类再试；或先 fslist 看看盘里到底是什么",
    "vm_dir_exists": "tmp/nested/vm/ 下已有同名目录：换 --name",
    "create_failed": "火眼仿真后端报错，看上面的说明；常见是 VMware 没装好或空间不够",
    "start_failed": "虚拟机建好了但没开起来：请用户在火眼仿真或 VMware 里手动开机看报错",
    "save_path_empty": "没给保存位置（emu.py 本该自动给 tmp/nested/vm/）",
    "info_failed": "不是有效的 Clonezilla 镜像目录（要有 disk、*-pt.sf、*-ptcl-img.* 这些文件）",
    "disk_not_found": "Clonezilla 镜像里没有磁盘",
    "dest_invalid": "输出目录不可写",
    "convert_failed": "这块盘转换失败，后面的盘会继续转",
    "vmx_lookup_failed": "火眼仿真里没有这个 ID：python tools/emu.py vms 看建过的虚拟机",
}


def spawn_job(kind: str, cmd: list, argv: list) -> Path:
    """厂商 CLI 放到后台跑，并脱离当前进程树（两跳）：pi 的命令超时被杀时，火眼仿真建到一半的虚拟机不会跟着被打断。
    进度写 <log>（NDJSON），退出码写 <log>.rc。"""
    LOGDIR.mkdir(parents=True, exist_ok=True)
    log = LOGDIR / f"{dt.datetime.now(BJ).strftime('%Y%m%d-%H%M%S')}-{kind}.ndjson"
    Path(f"{log}.cmd.json").write_text(json.dumps({"kind": kind, "cmd": [str(c) for c in cmd], "argv": argv,
                                                   "start": time.time()}, ensure_ascii=False), "utf-8")
    log.touch()
    subprocess.Popen([sys.executable, str(Path(__file__).resolve()), "_hop", str(log)], creationflags=DETACHED,
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True, cwd=str(WS))
    return log


def _hop(log: str) -> int:
    subprocess.Popen([sys.executable, str(Path(__file__).resolve()), "_watch", log], creationflags=DETACHED,
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True, cwd=str(WS))
    return 0


def _watch(log: str) -> int:
    rc = 127
    try:
        meta = json.loads(Path(f"{log}.cmd.json").read_text("utf-8"))
        with open(log, "ab") as o, open(f"{log}.err", "ab") as e:
            p = subprocess.Popen(meta["cmd"], stdout=o, stderr=e, stdin=subprocess.DEVNULL, creationflags=NO_WINDOW, cwd=str(WS))
            Path(f"{log}.pid").write_text(str(p.pid), "utf-8")
            rc = p.wait()
    except Exception as ex:  # noqa: BLE001
        with open(f"{log}.err", "a", encoding="utf-8") as e:
            e.write(f"emu.py 后台任务没起来：{type(ex).__name__}: {ex}\n")
    tmp = Path(f"{log}.rc.tmp")
    tmp.write_text(str(rc), "utf-8")
    os.replace(tmp, f"{log}.rc")
    return 0


class Job:
    def __init__(self):
        self.result, self.prompt, self.errors, self.pct = None, None, [], -1

    def feed(self, ev: dict):
        t, stg, msg = ev.get("type"), ev.get("stage", ""), str(ev.get("message", ""))
        if t == "stage":
            out(f"· {STAGE.get(stg, stg)}…" + (f" {msg}" if stg == "converting" and msg else ""))
        elif t == "progress":
            p = int(ev.get("progress") or 0)
            if p // 10 != self.pct // 10 or p == 100:
                disk = f"[{ev.get('index')}/{ev.get('total')}] {ev.get('disk')} " if ev.get("disk") else ""
                out(f"  {disk}{p}%")
            self.pct = p
        elif t == "info":
            if "挂载点" in msg:
                return
            us = ev.get("usernames") or []
            out(f"  {msg}" + (f"：{'、'.join(us)}" if us and not any(u in msg for u in us) else ""))
        elif t == "warn":
            out(f"  注意：{msg}")
        elif t == "error":
            self.errors.append(ev)
            code = ev.get("code", "")
            out(f"  失败（{code}）：{msg}" + (f"\n  → {HINT[code]}" if code in HINT else ""))
        elif t == "prompt":
            self.prompt = ev
        elif t == "result":
            self.result = ev


def rerun_cmd(argv: list, action: str) -> str:
    keep, skip = [], False
    for x in argv:
        if skip:
            skip = False
            continue
        if x == "--account-action":
            skip = True
            continue
        if x.startswith("--account-action=") or x == "--user-approved":
            continue
        keep.append(x)
    return "python tools/emu.py " + " ".join(q(x) for x in keep + ["--account-action", action, "--user-approved"])


def finish(job: Job, rc: int, log: Path, meta: dict) -> int:
    kind = meta.get("kind", "")
    if kind == "create" and (rc == 10 or job.prompt):
        out("【停下来了】火眼仿真在系统盘里认出了 Windows 账户的明文密码（这些密码本身可能就是题目答案，记进 WP）：")
        for acc in (job.prompt or {}).get("accounts") or []:
            out(f"  用户 {acc.get('username', '?')}  密码 {acc.get('password') or '（无明文）'}  NTHash {acc.get('nthash') or '-'}"
                f"  最后登录 {acc.get('lastLoginTime') or '-'}")
        out("问用户选一个：keep = 保留原密码（用上面的密码登录）；reset = 全部清空（会改虚拟机里的 SAM）；"
            "skip = 不改密码，用补丁绕过登录（会改启动逻辑）。用户选好后跑（挂载有缓存，很快）：")
        out("  " + rerun_cmd(meta.get("argv") or [], "<keep|reset|skip>"))
        return 10
    if kind == "create" and rc == 0 and job.result:
        r = job.result
        vm = r.get("vm") or {}
        loc = vm.get("location") or ""
        out(f"建好了：虚拟机「{vm.get('displayName', '?')}」 ID {vm.get('id', '?')}，目录 {rel(loc) if loc else '?'}，"
            + ("已启动（VMware 窗口应已弹出，请用户看画面）" if r.get("started") else "没启动"))
        us = r.get("usernames") or []
        if us:
            out(f"账户：{'、'.join(us)}（选 reset / 自动重置的：Windows 密码为空，Linux 是 123456；选 keep 用原密码）")
        ssh = r.get("sshPorts")
        out("SSH：" + (f"Linux 客机监听 {ssh}" if ssh else "Windows 客机已启用 OpenSSH（22 端口）；Linux 没报端口就按 22"))
        out(f"下一步：等 30–60 秒，python tools/emu.py ip --vm-id {vm.get('id', 'N')}；要在里面执行命令，请用户把 IP 和账户加进 ssh MCP"
            "（open-config-ui），只跑只读命令，取出的文件放 tmp/nested/<子目录>/from-guest/；"
            "开过机的系统时间戳已经变了，时间类答案以静态副本为准；看完 python tools/emu.py stop <vmx>（先问用户）。")
        return 0
    if kind == "cz" and job.result:
        for x in job.result.get("results") or []:
            out(f"  {x.get('disk')} → {rel(x['dest']) if x.get('dest') else '?'}  {x.get('status')}  {gb(x.get('sizeBytes') or 0)}"
                + (f"  {x.get('error')}" if x.get("error") else ""))
        out("下一步：dx tools/fslist.py <生成的 .e01> --name <编号>-子名")
        return 0 if rc == 0 else 1
    try:
        err = Path(f"{log}.err").read_bytes()[-1500:]
    except OSError:
        err = b""
    if err.strip():
        out("CLI 的错误输出：" + dec(err).strip())
    if rc == 3:
        out("火眼仿真没开：请用户以管理员身份打开火眼仿真，再跑同一条命令。")
    out(f"失败（退出码 {rc}）。完整记录：{rel(log)}")
    return rc if rc in (1, 2, 3) else 1


def follow(log: Path, wait: float) -> int:
    try:
        meta = json.loads(Path(f"{log}.cmd.json").read_text("utf-8"))
    except (OSError, ValueError):
        meta = {}
    job, pos, buf, t0 = Job(), 0, b"", time.time()
    rcf = Path(f"{log}.rc")
    while True:
        done = rcf.exists()
        try:
            with open(log, "rb") as fh:
                fh.seek(pos)
                chunk = fh.read()
        except OSError:
            chunk = b""
        pos += len(chunk)
        buf += chunk
        *lines, buf = buf.split(b"\n")
        if done and buf.strip():
            lines.append(buf)
            buf = b""
        for ln in lines:
            ln = ln.strip()
            if not ln:
                continue
            try:
                ev = json.loads(dec(ln))
            except ValueError:
                out(f"  {dec(ln)[:300]}")
                continue
            if isinstance(ev, dict):
                job.feed(ev)
        if done:
            try:
                rc = int(rcf.read_text("utf-8").strip() or "1")
            except (OSError, ValueError):
                rc = 1
            return finish(job, rc, log, meta)
        if time.time() - t0 >= wait:
            pid = Path(f"{log}.pid")
            if pid.exists() and not pid_alive(pid.read_text("utf-8").strip() or 0) and not rcf.exists():
                out(f"后台进程已经不在了，也没留下退出码（被杀了？）。记录：{rel(log)}")
                return 1
            mins = (time.time() - float(meta.get("start") or time.time())) / 60
            out(f"还在后台跑（已 {mins:.0f} 分钟，记录 {rel(log)}）。过一会儿看结果：python tools/emu.py log --wait 300")
            return 0
        time.sleep(1)


# ---------------------------------------------------------------- 子命令：只读
CAPS = [
    ("只读，直接用", [
        ("status", "火眼仿真 / VMware 在不在、正在运行的虚拟机、tmp/nested/ 里有什么和剩余空间"),
        ("nested [编号…]", "case/*/files.tsv 里镜像套镜像的清单 + 拷贝命令 + 处理路线"),
        ('vmx <x.vmx> | <镜像> "fsN:/…/x.vmx"', "虚拟机配置、磁盘链、网卡 MAC、快照树（可直接读镜像里的）"),
        ("vms", "tmp/nested/ 下和火眼仿真里的虚拟机"),
        ("ip --vm-id N | --vmx <x.vmx>", "虚拟机 IP（DHCP 租约反查）"),
        ("log [--wait 秒]", "create / cz-convert 后台任务的进度和结果"),
        ("cz-info --src <目录>", "Clonezilla 镜像里的盘"),
    ]),
    ("会改状态：先问用户，同意后加 --user-approved（只认 tmp/nested/ 下的副本）", [
        ('copy <镜像> "fsN:/路径" [--dir] [--name 子目录]', "从镜像拷到 tmp/nested/（还要拷的 ≤4 GB 不用问）"),
        ("unpack <tmp/nested/x.ova>", "解开 .ova（≤4 GB 不用问）"),
        ("create --image <副本> …", "火眼仿真建虚拟机并启动（Windows/Linux/macOS 系统盘）"),
        ("start <x.vmx> [--snapshot 快照名]", "VMware 打开拷来的虚拟机，可先回到某个快照"),
        ("stop <x.vmx> [--hard | --suspend]", "关机 / 挂起"),
        ("cz-convert --src <目录>", "Clonezilla 转 E01"),
    ]),
]


def cmd_caps(a):
    out("python tools/emu.py <子命令>（完整用法：python tools/emu.py help）")
    for title, rows in CAPS:
        out(title + "：")
        for c, h in rows:
            out(f"  {c:<44} {h}")
    env_lines()
    return 0


def cmd_help(a):
    out(__doc__)
    return 0


def dir_size(p: Path) -> int:
    n = 0
    for dp, _dn, fn in os.walk(p):
        for f in fn:
            try:
                n += os.lstat(os.path.join(dp, f)).st_size
            except OSError:
                pass
    return n


def cmd_status(a):
    env_lines()
    vms = running_vms()
    out(f"VMware 正在运行 {len(vms)} 台" + "".join(f"\n  {rel(v)}" for v in vms))
    if not nested_ok():
        out(f"⚠ {rel(NESTED)} 是指向别处的链接，emu.py 的改状态子命令都会拒绝；请用户删掉这个链接")
    if NESTED.is_dir():
        ents = sorted(NESTED.iterdir(), key=lambda p: p.name.lower())
        out(f"{rel(NESTED)}/：{len(ents)} 项")
        for p in ents[:40]:
            out(f"  {p.name}{'/' if p.is_dir() else ''}  {gb(dir_size(p) if p.is_dir() else p.stat().st_size)}")
    else:
        out(f"{rel(NESTED)}/ 还没有（copy 时自动建）")
    out(f"剩余空间：{gb(free_bytes(NESTED))}")
    return 0


VM_FILE = re.compile(r"\.(vmx|vmsd|vmsn|vmem|vmss|vbox|vbox-prev)$", re.I)


def route_for(kind: str) -> str:
    if kind.startswith("安卓模拟器"):
        return ("安卓模拟器：火眼仿真不支持安卓，只做静态——拷出数据盘（data / sdcard 那块 .vmdk/.vdi/.qcow2/.img；模拟器导出的 .ova 先 emu.py unpack）→ "
                "dx tools/fslist.py tmp/nested/<子目录>/<盘> --name <编号>-模拟器，App 数据在 /data/data/<包名>/，照片在 /data/media/0/；"
                "读出 /data 就够答题，不用跑起来。")
    if kind.startswith("WSL"):
        return ("WSL / Docker：dx tools/fslist.py tmp/nested/<编号>/ext4.vhdx --name <编号>-wsl"
                "（/etc、/home、/root、服务配置、shell 历史都在盘里，不用跑起来；case/ 下已有这块盘的编号就不用再拷）。")
    if kind.startswith("虚拟机"):
        return ("虚拟机 / 快照：先 emu.py vmx 看快照树（不用拷）；拷整个目录后，静态 dx tools/fslist.py tmp/nested/<子目录>/<x>.vmx --name <编号>-vm"
                "（读的是当前状态）；快照或挂起时的内存 python tools/mem.py tmp/nested/<子目录>/<x>.vmem --name <编号>-mem（同名 .vmsn/.vmss 留在旁边）；"
                "要看运行画面：问用户 → emu.py start <x.vmx> --snapshot <快照名> --user-approved。.ova 先 emu.py unpack。")
    if kind.startswith("加密"):
        return ("加密容器 / BitLocker：口令或恢复密钥在别的题里找。.bek 是 BitLocker 启动密钥文件，直接交给 "
                "dx tools/volkey.py add \"fsN:/路径/x.BEK\" --where \"<出处>\" --image <编号>（BitLocker/LUKS 卷都这样自己只读解开）；"
                "VeraCrypt/TrueCrypt 容器（.hc/.tc）找到口令后请用户在取证软件里解密挂载；不爆破。")
    if kind.startswith("安卓备份"):
        return ".ab：adb 备份（开头 4 行文本头，之后是 zlib 压缩的 tar；加密的要口令）。"
    return ("磁盘镜像 / 光盘：dx tools/fslist.py tmp/nested/<编号>/<x> --name <编号>-子名；认不出文件系统多半是 BitLocker / LUKS / VeraCrypt"
            "（口令在别的题里找；清单头部标 🔒 的 BitLocker/LUKS 卷找到值后 dx tools/volkey.py add \"<值>\" --where \"<出处>\" --image <编号>-子名）；"
            "是 Windows / Linux 系统盘又要看运行状态：问用户 → emu.py create --image tmp/nested/<编号>/<x> --user-approved。")


def cmd_nested(a):
    import casemap as cm

    case = WS / "case"
    dirs = [case / e for e in a.ids] if a.ids else sorted({p.parent for p in case.glob("*/files.tsv")})
    kinds_seen, n_all = [], 0
    for d in dirs:
        ft = d / "files.tsv"
        if not ft.is_file():
            out(f"{d.name}：没有 files.tsv（先 dx tools/fslist.py <镜像> --name {d.name}）")
            continue
        src, hits = "", []
        with open(ft, encoding="utf-8", errors="replace") as fh:
            for ln in fh:
                if ln.startswith("#"):
                    m = re.search(r"来源：(.+)$", ln.strip())
                    if m and not src:
                        src = m.group(1).strip()
                    continue
                c = ln.rstrip("\n").split("\t")
                if len(c) < 4 or c[2] != "f" or not cm.NEST_RE.search(c[1]) or cm.NEST_NOISE.search(c[1]):
                    continue
                size = int(c[3]) if c[3].isdigit() else 0
                if not cm.NEST_TINY_OK.search(c[1]) and size < (50 << 20 if cm.NEST_BIG.search(c[1]) else 1 << 20):
                    continue
                hits.append((c[0], c[1], size))
        if not hits:
            continue
        # 虚拟机目录（有 .vmx/.vmsn/.vmem/.vbox，或同目录两块以上磁盘）整个目录一起拷；第二遍把这些目录的全部文件数出来
        per_dir = {}
        for fs, p, size in hits:
            per_dir.setdefault((fs, p.rsplit("/", 1)[0]), []).append((p, size))
        vm_dirs = {k for k, v in per_dir.items() if any(VM_FILE.search(p) for p, _ in v) or len(v) >= 2}
        listing = {k: [] for k in vm_dirs}
        if vm_dirs:
            with open(ft, encoding="utf-8", errors="replace") as fh:
                for ln in fh:
                    if ln.startswith("#"):
                        continue
                    c = ln.rstrip("\n").split("\t")
                    if len(c) < 4:
                        continue
                    k = (c[0], c[1].rsplit("/", 1)[0])
                    if k in listing:
                        listing[k].append((c[1].rsplit("/", 1)[-1], c[2], int(c[3]) if c[3].isdigit() else 0))
        out(f"== {d.name}（来源 {src or '?'}）==")
        i = 0
        for (fs, dp), files in sorted(listing.items()):
            i += 1
            kind = next((k for rx, k in cm.NEST_KIND if rx.search(dp + "/" + files[0][0])), "虚拟机")
            if ANDROID_RE.search(dp):
                kind = "安卓模拟器"
            fl = [f for f in files if f[1] == "f"]
            total = sum(s for _, _, s in fl)
            cnt = lambda ext: sum(1 for n, _, _ in fl if n.lower().endswith(ext))  # noqa: E731
            vmx = next((n for n, _, _ in fl if n.lower().endswith(".vmx")), "")
            sub = safe_name(f"{d.name}-{dp.rsplit('/', 1)[-1]}")
            out(f"[{i}] {kind}目录 {fs}:{dp}/ —— {len(fl)} 个文件，{gb(total)}；.vmx {cnt('.vmx')}、磁盘 {cnt('.vmdk') + cnt('.vdi') + cnt('.vhd') + cnt('.vhdx')}、"
                f"快照 .vmsn {cnt('.vmsn')}、内存 .vmem {cnt('.vmem')}、挂起 .vmss {cnt('.vmss')}"
                + (f"、子目录 {sum(1 for f in files if f[1] == 'd')}" if any(f[1] == "d" for f in files) else ""))
            if vmx:
                out(f"    看配置和快照（不用拷）：python tools/emu.py vmx {q(src)} {q(f'{fs}:{dp}/{vmx}')}")
            out(f"    拷整个目录：python tools/emu.py copy {q(src)} {q(f'{fs}:{dp}/')} --dir --name {q(sub)}"
                + ("（超过 4 GB，要先问用户）" if total > FREE_COPY else ""))
            kinds_seen.append(kind)
        for fs, p, size in sorted(hits, key=lambda x: -x[2]):
            if (fs, p.rsplit("/", 1)[0]) in vm_dirs:
                continue
            i += 1
            kind = next((k for rx, k in cm.NEST_KIND if rx.search(p)), "磁盘镜像 / 光盘 / 容器")
            if ANDROID_RE.search(p):
                kind = "安卓模拟器"
            out(f"[{i}] {kind}：{fs}:{p}（{gb(size)}）")
            out(f"    拷：python tools/emu.py copy {q(src)} {q(f'{fs}:{p}')} --name {q(d.name)}"
                + ("（超过 4 GB，要先问用户）" if size > FREE_COPY else ""))
            kinds_seen.append(kind)
        n_all += i
    if not n_all:
        out("case/*/files.tsv 里没找到镜像里套着的镜像（files.tsv 还没生成的检材先跑 fslist）。")
        return 0
    out("处理路线（拷到 tmp/nested/ 之后；先静态，后仿真）：")
    seen = set()
    for k in kinds_seen:
        r = route_for(k)
        if r not in seen:
            seen.add(r)
            out(f"  - {r}")
    out("  - 要跑起来的（create / start）先问用户，说清用哪个副本；开过机的系统时间戳会变，时间类答案以静态副本为准。")
    return 0


def cmd_vmx(a):
    if a.spec:
        spec = a.spec
        if not re.match(r"^fs\d+:", spec):
            refuse('路径要写成 files.tsv 里的样子，例如 "fs0:/Users/x/Documents/Virtual Machines/Win10/Win10.vmx"', 2)
        fsid, p = spec.split(":", 1)
        dp, name = (p.rsplit("/", 1) + [""])[:2] if "/" in p else ("/", p)
        dobj = open_dir(a.target, f"{fsid}:{dp or '/'}")
        if name.lower() not in dobj.items:
            refuse(f"{dobj.where} 里没有 {name}（看目录：dx tools/fslist.py ls {q(a.target)} {q(f'{fsid}:{dp}')}）", 2)
        info = analyze(dobj, dobj.items[name.lower()][0])
        show_vmx(info, f"{a.target} {fsid}:{dp}/")
        total = sum(v[1] for v in dobj.items.values() if not v[3])
        out(f"整个目录 {len([v for v in dobj.items.values() if not v[3]])} 个文件，{gb(total)}。拷出来：python tools/emu.py copy {q(a.target)} "
            f"{q(f'{fsid}:{dp}/')} --dir --name {q(safe_name(dp.rsplit('/', 1)[-1]))}" + ("（超过 4 GB，要先问用户）" if total > FREE_COPY else ""))
        return 0
    p = norm(a.target)
    if p.is_dir():
        cands = sorted(p.glob("*.vmx"))
        if not cands:
            refuse(f"{p} 里没有 .vmx", 2)
        p = cands[0]
    if not p.is_file():
        refuse(f"找不到 {p}（镜像里的 .vmx 要写成：vmx <镜像> \"fsN:/…/x.vmx\"）", 2)
    info = analyze(LocalDir(p.parent), p.name)
    show_vmx(info, rel(p.parent) + "/")
    run_set = {real(v) for v in running_vms()}
    out("VMware：" + ("正在运行" if real(p) in run_set else "没在运行"))
    if under_nested(p):
        mems = [s for s in info["snaps"] if s["mem"] and s["name"] != SAFE_SNAP]
        pick = next((s for s in mems if s["uid"] == info["current"]), None) or (max(mems, key=lambda s: s["time"]) if mems else None)
        out(f"开机看运行画面（先问用户）：python tools/emu.py start {q(rel(p))}"
            + (f" --snapshot {q(pick['name'])}" if pick else "") + " --user-approved")
    return 0


def bmx_vms():
    if not MASTER_DB.is_file():
        return None
    with tempfile.TemporaryDirectory() as td:
        for suf in ("", "-wal", "-shm"):
            s = Path(f"{MASTER_DB}{suf}")
            if s.is_file():
                shutil.copyfile(s, Path(td) / f"m.db{suf}")
        con = sqlite3.connect(Path(td) / "m.db")
        try:
            cols = [r[1] for r in con.execute("pragma table_info(vm)")]
            want = [c for c in ("id", "display_name", "guest_o_s", "location", "create_at") if c in cols]
            if not want:
                return []
            return [dict(zip(want, r)) for r in con.execute(f"select {','.join(want)} from vm order by id")]
        except sqlite3.Error:
            return None
        finally:
            con.close()


def cmd_vms(a):
    run_set = {real(v) for v in running_vms()}
    found = sorted(NESTED.rglob("*.vmx")) if NESTED.is_dir() else []
    out(f"{rel(NESTED)}/ 下的虚拟机：{len(found)} 台")
    for p in found:
        try:
            info = analyze(LocalDir(p.parent), p.name)
        except OSError as e:
            out(f"  {rel(p)}（读不了：{e}）")
            continue
        state = "运行中" if real(p) in run_set else ("挂起" if info["suspended"] else "关机")
        out(f"  {rel(p)}：「{info['d'].get('displayname', '?')}」 {info['d'].get('guestos', '?')}，{state}，快照 {len(info['snaps'])} 个"
            + ("，火眼仿真建的" if under(p, VMDIR) else ""))
    rows = bmx_vms()
    if rows is None:
        out("火眼仿真的虚拟机列表：读不了（没装或没用过火眼仿真）")
    else:
        out(f"火眼仿真建过的虚拟机：{len(rows)} 台")
        for r in rows:
            out(f"  ID {r.get('id')}  「{r.get('display_name', '')}」 {r.get('guest_o_s', '')}  {r.get('location', '')}  {r.get('create_at', '')}")
    others = [v for v in running_vms() if not under_nested(v)]
    if others:
        out("VMware 里还在跑、但不在 tmp/nested/ 下的：" + "；".join(others))
    return 0


def cmd_ip(a):
    if not CLI_VM.is_file():
        refuse(f"找不到 {CLI_VM}", 1)
    if a.vm_id is not None:
        args, vmx = ["get-ip", "--vm-id", str(a.vm_id)], None
    elif a.vmx:
        vmx = norm(a.vmx)
        args = ["get-ip", "--vmx", str(vmx)]
    else:
        refuse("要 --vm-id N（create 结果里的 ID）或 --vmx <x.vmx>", 2)
    rc, o = run([CLI_VM, *args], 90)
    res, nev, errs = None, 0, []
    for ln in o.splitlines():
        try:
            ev = json.loads(ln)
        except ValueError:
            continue
        if not isinstance(ev, dict):
            continue
        nev += 1
        if ev.get("type") == "result":
            res = ev
        elif ev.get("type") in ("warn", "error"):
            if ev["type"] == "error":
                errs.append(ev.get("code", ""))
            out(f"{'注意' if ev['type'] == 'warn' else '失败'}：{ev.get('message', '')}" + (f"（{HINT[ev.get('code')]}）" if ev.get("code") in HINT else ""))
    got = False
    for i in (res or {}).get("interfaces") or []:
        got = got or bool(i.get("ip"))
        out(f"{i.get('name')}  {i.get('mac')}  {i.get('connectionType')}  IP {i.get('ip') or '（还没有）'}" + ("（租约已过期）" if i.get("expired") else ""))
    if not res and not nev and rc != 0:
        out(o.strip()[-1500:])
    if rc == 3:
        out("火眼仿真没开：请用户以管理员身份打开火眼仿真；--vmx 的话也可以等 VMware Tools 报 IP。")
    if vmx and not got:
        rc2, o2 = vmrun(["getGuestIPAddress", str(vmx)], 30)
        if rc2 == 0 and o2.strip():
            got = True
            out(f"VMware Tools 报告的 IP：{o2.strip()}")
    if not got and res:
        out("还没拿到 IP：刚开机要等 30–60 秒客机拿到 DHCP 地址再查；桥接 / 静态 IP 查不到，请用户在虚拟机里看（ipconfig / ip a）。")
    return 0 if got or (res and not errs) else 1


def cmd_log(a):
    if a.file:
        p = norm(a.file)
    else:
        logs = sorted(LOGDIR.glob("*.ndjson"), key=lambda x: x.stat().st_mtime) if LOGDIR.is_dir() else []
        p = logs[-1] if logs else None
    if not p or not p.exists():
        refuse("还没有 create / cz-convert 的记录（tmp/nested/logs/ 是空的）", 1)
    out(f"记录：{rel(p)}")
    return follow(p, max(0.0, a.wait))


def cz_events(o: str):
    for ln in o.splitlines():
        try:
            ev = json.loads(ln)
        except ValueError:
            continue
        if isinstance(ev, dict):
            yield ev


def cmd_cz_info(a):
    if not CLI_CZ.is_file():
        refuse(f"找不到 {CLI_CZ}", 1)
    src = norm(a.src)
    rc, o = run([CLI_CZ, "info", "--src", str(src)], 120)
    ok = False
    for ev in cz_events(o):
        if ev.get("type") == "result":
            ok = True
            for d in ev.get("disks") or []:
                out(f"  {d.get('name')}  {d.get('sizeHuman') or gb(d.get('sizeBytes') or 0)}")
        elif ev.get("type") in ("error", "warn", "info"):
            out(f"  {ev.get('message', '')}" + (f"（{HINT[ev.get('code')]}）" if ev.get("code") in HINT else ""))
    if not ok and rc != 0:
        out(o.strip()[-1500:])
    if rc == 3:
        out("火眼仿真没开：请用户以管理员身份打开火眼仿真。")
    return rc


# ---------------------------------------------------------------- 子命令：会改状态
def image_items(ent, prefix=""):
    """镜像里一个目录下的全部文件（递归，跳过链接）：[(相对路径, 大小, 修改, 访问, 打开函数, 镜像里的路径)]"""
    import fslist

    items, stack = [], [(prefix, ent)]
    while stack:
        pre, d = stack.pop()
        try:
            kids = [e for e in d.scandir() if e.name not in (".", "..")]
        except Exception as ex:  # noqa: BLE001
            out(f"  （读不了 {pre or '/'}：{type(ex).__name__}，跳过）")
            continue
        for e in kids:
            s = fslist._lstat(e)
            mode = getattr(s, "st_mode", 0) or 0
            if st.S_ISLNK(mode) or fslist._safe(e.is_symlink):
                continue
            if st.S_ISDIR(mode) if mode else fslist._safe(lambda: e.is_dir(follow_symlinks=False)):
                stack.append((f"{pre}{e.name}/", fslist._entry(e)))
            else:
                fe = fslist._entry(e)
                items.append((f"{pre}{e.name}", getattr(s, "st_size", 0) or 0, getattr(s, "st_mtime", 0) or 0,
                              getattr(s, "st_atime", 0) or 0, fe.open))
    return items


def local_items(p: Path):
    if p.is_file():
        s = p.stat()
        return [(p.name, s.st_size, s.st_mtime, s.st_atime, lambda: open(p, "rb"))]
    items = []
    for dp, _dn, fn in os.walk(p):
        for f in fn:
            fp = Path(dp) / f
            try:
                s = fp.lstat()
            except OSError:
                continue
            if st.S_ISREG(s.st_mode):
                items.append((fp.relative_to(p).as_posix(), s.st_size, s.st_mtime, s.st_atime, lambda fp=fp: open(fp, "rb")))
    return items


def cmd_copy(a):
    if a.spec:
        if not re.match(r"^fs\d+:", a.spec):
            refuse('镜像里的路径要写成 files.tsv 里的样子，例如 "fs0:/Users/x/Documents/a.vhdx"（fsN 照抄第 1 列）', 2)
        import fslist

        fslist.need_dissect()  # 没有 dissect 时换 dx 重跑整条命令
        logging.disable(logging.WARNING)
        ent, local = fslist.resolve(a.src, a.spec)
        name0 = a.spec.split(":", 1)[1].rstrip("/").rsplit("/", 1)[-1] or "root"
        if local:
            if local.is_dir() and not a.dir:
                refuse(f"{a.spec} 是目录：整个目录拷要加 --dir", 2)
            items, is_dir = local_items(local), local.is_dir()
        else:
            is_dir = bool(fslist._safe(lambda: ent.is_dir()))
            if is_dir and not a.dir:
                refuse(f"{a.spec} 是目录：整个目录拷要加 --dir（虚拟机要整个目录：.vmx、.vmdk 链、.vmsd/.vmsn/.vmem）", 2)
            if is_dir:
                items = image_items(ent)
            else:
                s = fslist._lstat(ent)
                items = [(name0, getattr(s, "st_size", 0) or 0, getattr(s, "st_mtime", 0) or 0, getattr(s, "st_atime", 0) or 0, ent.open)]
        where = f"{a.src} 的 {a.spec}"
    else:
        p = norm(a.src)
        if not p.exists():
            refuse(f"找不到 {p}（镜像里的文件要写成：copy <镜像> \"fsN:/路径\"）", 2)
        if under_nested(p):
            refuse(f"{rel(p)} 已经在 tmp/nested/ 下了，不用再拷", 0)
        is_dir, name0 = p.is_dir(), p.name
        if is_dir and not a.dir:
            refuse(f"{p} 是目录：整个目录拷要加 --dir", 2)
        items, where = local_items(p), str(p)
    if not items:
        refuse(f"{where} 里没有文件", 1)
    if len(items) > 50000:
        refuse(f"{where} 有 {len(items)} 个文件，像是整块盘：列清单用 dx tools/fslist.py，别整盘拷", 2)
    sub = safe_name(a.name) if a.name else (safe_name(name0) if is_dir else "")
    dest = NESTED / sub if sub else NESTED
    if not nested_ok():
        refuse(f"{rel(NESTED)} 是指向别处的链接，拒绝写入；请用户删掉这个链接", 4)
    total = sum(x[1] for x in items)
    todo = []
    for it in items:
        dst = dest / it[0]
        if dst.is_file() and dst.stat().st_size == it[1]:
            continue
        part = dst.with_name(dst.name + ".part")
        have = part.stat().st_size if part.is_file() else 0
        todo.append((it, max(0, it[1] - (have if have <= it[1] else 0))))
    remaining = sum(r for _, r in todo)
    free = free_bytes(dest)
    plan = [f"从 {where} 拷 {len(items)} 个文件（共 {gb(total)}，还要拷 {gb(remaining)}）到 {rel(dest)}/；本盘剩 {gb(free)}",
            "只读检材，写的是副本；可续传，每次最多跑 %d 秒，没拷完再跑同一条命令" % int(a.max_secs)]
    if not todo:
        out(f"都已经拷好了：{rel(dest)}/（{len(items)} 个文件，{gb(total)}）")
        return 0
    if remaining + SPARE > free:
        refuse(f"空间不够：还要 {gb(remaining)}，{rel(NESTED)} 所在的盘只剩 {gb(free)}（至少留 {gb(SPARE)}）", 1)
    if remaining > FREE_COPY:
        gate(a, f"拷 {gb(remaining)}", plan)
    dest.mkdir(parents=True, exist_ok=True)
    man = dest / "_来源.tsv"
    if not man.exists():
        man.write_text("# emu.py copy 的拷贝记录（北京时间）：拷贝时间、来源、文件、大小、SHA-256、原修改时间\n", "utf-8")
    t0 = last = time.time()
    copied, nfile = 0, 0
    for (rp, size, mtime, atime, opener), _r in todo:
        dst = dest / rp
        dst.parent.mkdir(parents=True, exist_ok=True)
        part = dst.with_name(dst.name + ".part")
        have = part.stat().st_size if part.is_file() else 0
        if have > size:
            part.unlink()
            have = 0
        h = hashlib.sha256()
        if have:
            with open(part, "rb") as f:
                for b in iter(lambda: f.read(8 << 20), b""):
                    h.update(b)
        with opener() as fi, open(part, "ab") as fo:
            if have:
                fi.seek(have)
            while True:
                b = fi.read(8 << 20)
                if not b:
                    break
                fo.write(b)
                h.update(b)
                copied += len(b)
                now = time.time()
                if now - last >= 30:
                    last = now
                    out(f"  已拷 {gb(copied)} / {gb(remaining)}（{copied / max(now - t0, 1) / 2**20:.0f} MB/s）当前 {rp}")
                if now - t0 >= a.max_secs:
                    fo.flush()
                    out(f"本次到时间了（{int(a.max_secs)} 秒）：已拷 {gb(copied)}，还剩 {gb(remaining - copied)}。"
                        f"再跑同一条命令接着拷（.part 续传）。")
                    return 0
        got = part.stat().st_size
        os.replace(part, dst)
        if mtime:
            try:
                os.utime(dst, (atime or mtime, mtime))
            except (OSError, OverflowError, ValueError):
                pass
        with open(man, "a", encoding="utf-8") as m:
            m.write("\t".join([bj(time.time()), where, rp, str(got), h.hexdigest(), bj(mtime)]) + "\n")
        if got != size:
            out(f"  ⚠ {rp} 拷出 {got} 字节，清单上是 {size}（镜像里这个文件可能不完整）")
        nfile += 1
    out(f"拷完：{nfile} 个文件（{gb(copied)}）→ {rel(dest)}/；原修改时间已保留，SHA-256 记在 {rel(man)}")
    names = [x[0] for x in items]
    vmx = next((n for n in names if n.lower().endswith(".vmx")), "")
    if vmx:
        out(f"下一步：python tools/emu.py vmx {q(rel(dest / vmx))}（快照树、磁盘链全不全）；静态：dx tools/fslist.py {q(rel(dest / vmx))} --name <编号>-vm")
    for n in names:
        if n.lower().endswith(".vmem"):
            out(f"内存：python tools/mem.py {q(rel(dest / n))} --name <编号>-mem")
    for n in names:
        if re.search(r"\.(vhdx?|vmdk|vdi|qcow2?|img|e01)$", n, re.I) and not vmx:
            out(f"静态：dx tools/fslist.py {q(rel(dest / n))} --name <编号>-子名")
        elif n.lower().endswith(".ova"):
            out(f".ova：python tools/emu.py unpack {q(rel(dest / n))}")
    return 0


def cmd_unpack(a):
    ova = norm(a.ova)
    need_copy(ova, ".ova ")
    if not tarfile.is_tarfile(ova):
        refuse(f"{rel(ova)} 不是 tar（.ova 应该是 tar 包）", 1)
    dest = ova.with_suffix("")
    with tarfile.open(ova) as tf:
        members = tf.getmembers()
        total = sum(m.size for m in members if m.isfile())
        if total + SPARE > free_bytes(dest):
            refuse(f"空间不够：要 {gb(total)}，只剩 {gb(free_bytes(dest))}", 1)
        if total > FREE_COPY:
            gate(a, f"解包 {gb(total)}", [f"把 {rel(ova)} 解到 {rel(dest)}/（{len(members)} 个文件，{gb(total)}）"])
        dest.mkdir(parents=True, exist_ok=True)
        tf.extractall(dest, filter="data")
    out(f"解到 {rel(dest)}/：")
    for m in members:
        if m.isfile():
            out(f"  {m.name}  {gb(m.size)}")
    disks = [m.name for m in members if m.isfile() and re.search(r"\.(vmdk|vhdx?|vdi|img|qcow2?)$", m.name, re.I)]
    for n in disks:
        out(f"静态：dx tools/fslist.py {q(rel(dest / n))} --name <编号>-子名")
    if disks:
        out("要跑起来：Windows / Linux 系统盘 → 问用户 → python tools/emu.py create --image <上面的盘> --user-approved；"
            "安卓 x86 的 .ova 火眼仿真不支持，只做静态。")
    return 0


def cmd_create(a):
    imgs = [norm(x) for x in a.image]
    for p in imgs:
        need_copy(p, "要仿真的镜像")
        if not p.is_file():
            refuse(f"{rel(p)} 不是文件（--image 给镜像文件本身：.e01/.vmdk/.vhd/.vhdx/.dd/.img…）", 2)
    if not CLI_VM.is_file():
        refuse(f"找不到火眼仿真的命令行 {CLI_VM}", 1)
    name = safe_name(a.name or imgs[0].stem)
    base, i = name, 2
    while (VMDIR / name).exists():
        name, i = f"{base}-{i}", i + 1
    cmd = [CLI_VM, "create"]
    for p in imgs:
        cmd += ["--image", str(p)]
    cmd += ["--name", name, "--save-path", str(VMDIR), "--cpu", str(a.cpu), "--memory", str(a.memory), "--timeout", a.timeout]
    if a.guest_os:
        cmd += ["--guest-os", a.guest_os]
    nics = []
    for n in a.nic or []:
        if n.strip().lower() in ("", "none", "off", "无", "禁用"):
            nics = [""]
            break
        nics.append(n.strip())
    for n in nics:
        cmd += ["--nic", n]
    if a.account_action:
        cmd += ["--account-action", a.account_action]
    if a.no_openssh:
        cmd.append("--openssh=false")
    if a.no_start:
        cmd.append("--no-start")
    nic_desc = ("不要网卡" if nics == [""] else "、".join(nics) if nics else "两张仅主机网卡（火眼仿真默认：只和本机通，不上外网）")
    act = {"keep": "保留原密码", "reset": "全部清空（改虚拟机里的 SAM）", "skip": "不改密码，补丁绕过登录（改启动逻辑）",
           "prompt": "认出明文密码就先停下来问"}[a.account_action or "prompt"]
    plan = [f"火眼仿真只读挂载副本 {rel(imgs[0])}（{gb(imgs[0].stat().st_size)}）当系统盘"
            + (f"，数据盘 {'、'.join(rel(p) for p in imgs[1:])}" if imgs[1:] else "") + "；改动只写进虚拟机自己的差异盘",
            f"虚拟机存到 {rel(VMDIR / name)}/，CPU {a.cpu} 核、内存 {a.memory} MB，网卡：{nic_desc}",
            f"Windows 账户密码：{act}；Windows 客机{'不' if a.no_openssh else '会'}装 OpenSSH（之后可经 ssh MCP 进去执行命令）",
            "建完不启动" if a.no_start else "建完就启动，VMware 窗口会弹出来"]
    if any(ANDROID_RE.search(str(p)) for p in imgs):
        plan.append("⚠ 看路径像安卓模拟器的盘：火眼仿真不支持安卓，多半认不出系统")
    if any(n.split(":")[0].lower() in ("nat", "bridge", "bridged") for n in nics):
        plan.append("⚠ nat / bridge 会让虚拟机连上外网（证据里的程序可能联网同步、自毁），用户明确要才用")
    gate(a, "用火眼仿真建虚拟机", plan)
    if not master_running():
        refuse("火眼仿真没开：请用户以管理员身份打开火眼仿真（BootMagix），再跑同一条命令。", 3)
    if free_bytes(VMDIR) < (10 << 30):
        out(f"注意：{rel(NESTED)} 所在的盘只剩 {gb(free_bytes(VMDIR))}，虚拟机开起来写差异盘会越来越大")
    VMDIR.mkdir(parents=True, exist_ok=True)
    log = spawn_job("create", cmd, a.argv)
    out(f"已交给火眼仿真（后台跑，记录 {rel(log)}），最多等 {int(a.wait)} 秒：")
    return follow(log, a.wait)


VMX_LINE = re.compile(r"^\s*([^=#\s][^=]*?)\s*=")


class VmxFile:
    def __init__(self, p: Path):
        self.p = p
        raw = p.read_bytes()
        self.enc = "utf-8"
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            self.enc, text = "gbk", raw.decode("gbk", "replace")
        self.lines = text.splitlines()

    def keys(self):
        return [m.group(1).lower() for ln in self.lines if (m := VMX_LINE.match(ln))]

    def get(self, key):
        for ln in self.lines:
            m = VMX_LINE.match(ln)
            if m and m.group(1).lower() == key.lower():
                return ln.split("=", 1)[1].strip().strip('"')
        return None

    def set(self, key, value):
        for i, ln in enumerate(self.lines):
            m = VMX_LINE.match(ln)
            if m and m.group(1).lower() == key.lower():
                self.lines[i] = f'{m.group(1)} = "{value}"'
                return
        self.lines.append(f'{key} = "{value}"')

    def drop(self, pred):
        self.lines = [ln for ln in self.lines if not ((m := VMX_LINE.match(ln)) and pred(m.group(1).lower()))]

    def save(self):
        self.p.write_bytes(("\n".join(self.lines) + "\n").encode(self.enc, "replace"))


def harden_vmx(vmx: Path, info: dict, net: str) -> list:
    """开机前改副本的 .vmx：断外网、关共享文件夹 / USB 自动连接、不改 UUID 和 MAC、自动回答对话框、缺的光盘断开。"""
    f, done = VmxFile(vmx), []
    for n in info["nics"]:
        p = f"ethernet{n['i']}"
        if net == "hostonly" and n["type"].lower() != "hostonly":
            f.set(f"{p}.connectionType", "hostonly")
            f.drop(lambda k, p=p: k == f"{p}.vnet")
            done.append(f"{p} {n['type']} → 仅主机")
        elif net == "none" and n["on"]:
            f.set(f"{p}.startConnected", "FALSE")
            done.append(f"{p} 开机不连接")
    if info["shares"] or not info["hgfs_off"]:
        f.set("isolation.tools.hgfs.disable", "TRUE")
        for k in f.keys():
            m = re.match(r"^(sharedfolder\d+)\.present$", k)
            if m:
                f.set(f"{m.group(1)}.enabled", "FALSE")
        if info["shares"]:
            done.append("共享文件夹关闭（免得客机写到本机的盘）")
    if info["usb_auto"]:
        f.drop(lambda k: k.startswith("usb.autoconnect."))
        done.append("去掉 USB 自动连接")
    for c in info["cdroms"]:
        if c["on"] and (not c["img"] or not c["ok"]):
            f.set(f"{c['dev']}.startConnected", "FALSE")
            done.append(f"光驱 {c['dev']} 开机不连接（{'副本里没有这个镜像' if c['img'] else '不连本机光驱'}）")
    for k in f.keys():
        if re.match(r"^(serial|parallel)\d+\.present$", k) and (f.get(k) or "").upper() == "TRUE":
            f.set(k.replace(".present", ".startConnected"), "FALSE")
    for dev, fn, ch in info["disks"]:
        if is_abs(fn) and ch and ch[0]["ok"]:
            f.set(f"{dev}.fileName", ch[0]["name"])
            done.append(f"{dev} 的绝对路径改成同目录的 {ch[0]['name']}")
    if info["workingdir"]:
        f.set("workingDir", ".")
        done.append("workingDir 改成虚拟机目录")
    vs = f.get("checkpoint.vmState")
    if vs and is_abs(vs):
        f.set("checkpoint.vmState", ntpath.basename(vs.replace("/", "\\")))
    f.set("uuid.action", "keep")
    f.set("msg.autoAnswer", "TRUE")
    f.save()
    return done


def cmd_start(a):
    vmx = norm(a.vmx)
    need_copy(vmx, "这个虚拟机")
    if vmx.suffix.lower() != ".vmx":
        refuse("start 要给 .vmx（火眼仿真建的在 tmp/nested/vm/<名>/ 下）", 2)
    if not vmrun_path():
        refuse("没找到 VMware Workstation 的 vmrun.exe", 1)
    info = analyze(LocalDir(vmx.parent), vmx.name)
    if info["encrypted"]:
        refuse("虚拟机已加密：开机要密码。密码在别的题里找，找到后请用户自己在 VMware 里打开（这里不代输密码）。", 1)
    if info["missing"]:
        refuse(f"磁盘链不全，缺：{'、'.join(dict.fromkeys(info['missing']))}。把镜像里同目录的文件补拷齐（emu.py copy … --dir）再开。", 1)
    if real(vmx) in {real(v) for v in running_vms()}:
        refuse("这台已经在运行（看 VMware 窗口）。要换快照先 python tools/emu.py stop <vmx>。", 0)
    snap = None
    if a.snapshot:
        ss = info["snaps"]
        cand = [s for s in ss if s["name"] == a.snapshot] or [s for s in ss if s["name"].lower() == a.snapshot.lower()] \
            or [s for s in ss if s["uid"] == a.snapshot]
        if not cand:
            refuse(f"没有叫「{a.snapshot}」的快照。有：{'、'.join(s['name'] for s in ss) or '（没有快照）'}", 2)
        if len(cand) > 1:
            refuse(f"有 {len(cand)} 个快照都叫「{a.snapshot}」，请用户在 VMware 的快照管理器里手动选", 2)
        snap = cand[0]
        if snap["disk_missing"] or not snap["vmsn_ok"]:
            refuse(f"快照「{snap['name']}」的文件不全（{'、'.join(snap['disk_missing']) or snap['vmsn']}），回不去", 1)
    has_safe = any(s["name"] == SAFE_SNAP for s in info["snaps"])
    plan = [f"第一次开机前备份：{vmx.name} → {vmx.name}.orig，日志、.nvram、.vmsd → {KEEP_DIR}/（VMware 开机会轮换日志、删掉最旧的）；"
            f"改副本的 .vmx：网卡{'改仅主机' if a.net == 'hostonly' else '开机不连接' if a.net == 'none' else '不动'}、"
            "关共享文件夹和 USB 自动连接、不改 UUID/MAC、自动回答 VMware 的对话框"]
    if not has_safe:
        plan.append(f"拍快照 {SAFE_SNAP}（保存拷来时的状态，之后随时 --snapshot {SAFE_SNAP} 回来）")
    if snap:
        plan.append(f"回到快照「{snap['name']}」（{snap['time']}，{'有内存：开机就是当时的运行画面' if snap['mem'] else '关机快照：从那时的磁盘冷启动'}）")
    elif info["suspended"]:
        plan.append("从挂起那一刻接着跑（.vmss 会被 VMware 用掉；内存要静态分析的话先 mem.py）")
    plan.append(f"VMware 开机（{'后台，无窗口' if a.nogui else '弹出 VMware 窗口，请用户看画面'}）")
    if info["hw"] > MAX_HW:
        plan.append(f"⚠ 虚拟硬件 v{info['hw']} 比本机 VMware 认的 v{MAX_HW} 新，可能开不了")
    gate(a, "用 VMware 打开虚拟机副本", plan)
    orig = vmx.with_name(vmx.name + ".orig")
    if not orig.exists():
        shutil.copy2(vmx, orig)
        small = [p for p in vmx.parent.iterdir() if p.is_file() and re.search(r"\.(log|scoreboard|nvram|vmsd|vmxf)$", p.name, re.I)]
        if small:
            keep = vmx.parent / KEEP_DIR
            keep.mkdir(exist_ok=True)
            for p in small:
                shutil.copy2(p, keep / p.name)
            out(f"  开机前的 {len(small)} 个日志 / .nvram / .vmsd 备份到 {rel(keep)}/（之后看原来的日志看这里）")
    for x in harden_vmx(vmx, info, a.net):
        out(f"  .vmx：{x}")
    for name in info["lck"]:
        p = vmx.parent / name
        p.rename(p.with_name(p.name + ".pi-bak"))
        out(f"  锁目录 {name} 改名（做镜像时虚拟机开着留下的）")
    if not has_safe:
        out(f"· 拍快照 {SAFE_SNAP}…")
        rc, o = vmrun(["snapshot", str(vmx), SAFE_SNAP], 1800)
        if rc != 0:
            refuse(f"拍快照失败：{o.strip()[-600:]}\n没开机。可能是 VMware 版本太旧或磁盘链有问题；请用户在 VMware 里打开看报错。", 1)
    if snap:
        out(f"· 回到快照「{snap['name']}」…")
        rc, o = vmrun(["revertToSnapshot", str(vmx), snap["name"]], 1800)
        if rc != 0:
            refuse(f"回快照失败：{o.strip()[-600:]}", 1)
        harden_vmx(vmx, analyze(LocalDir(vmx.parent), vmx.name), a.net)  # 回快照会把 .vmx 换回快照里存的配置，再改一遍
    out("· 开机…")
    rc, o = vmrun(["start", str(vmx), "nogui" if a.nogui else "gui"], 600)
    if rc != 0:
        refuse(f"开机失败：{o.strip()[-800:]}\n（虚拟硬件太新、缺文件、或 VMware 弹了对话框；请用户在 VMware 里打开这个 .vmx 看提示）", 1)
    if real(vmx) not in {real(v) for v in running_vms()}:
        refuse("vmrun 说开机成功，但运行列表里没有这台：可能刚开就关了，或者 VMware 弹了对话框。请用户看 VMware 窗口；"
               f"VMware 的记录在 {rel(vmx.parent / 'vmware.log')}", 1)
    out(f"已开机：{rel(vmx)}" + ("" if a.nogui else "，VMware 窗口里就是虚拟机画面——请用户看，需要的话截图存到 tmp/nested/ 下给 ocr"))
    out(f"之后：python tools/emu.py ip --vmx {q(rel(vmx))} 查 IP（客机要有 DHCP）；要那一刻的内存 → emu.py stop --suspend 后跑 mem.py；"
        f"关机 → emu.py stop；回到拷来时的样子 → emu.py start … --snapshot {SAFE_SNAP}（都要先问用户）。"
        "开过机的系统时间戳已经变了，时间类答案以静态副本为准。")
    return 0


def cmd_stop(a):
    vmx = norm(a.vmx)
    need_copy(vmx, "这个虚拟机")
    mode = "挂起（内存写进新的 .vmem/.vmss，之后能接着跑）" if a.suspend else "强制断电" if a.hard else "正常关机（客机要有 VMware Tools；没有就加 --hard）"
    gate(a, "关机 / 挂起虚拟机", [f"{rel(vmx)}：{mode}"])
    t0 = time.time()
    if a.suspend:
        rc, o = vmrun(["suspend", str(vmx), "hard"], 1800)
    else:
        rc, o = vmrun(["stop", str(vmx), "hard" if a.hard else "soft"], 600)
    if rc != 0:
        refuse(f"失败：{o.strip()[-600:]}" + ("" if a.hard or a.suspend else "\n没装 VMware Tools 的客机正常关机不了：加 --hard（对副本来说就是拔电源）"), 1)
    out(f"已{'挂起' if a.suspend else '关机'}：{rel(vmx)}")
    if a.suspend:
        for p in sorted(vmx.parent.glob("*.vmem")):
            if p.stat().st_mtime >= t0 - 5:
                out(f"内存：python tools/mem.py {q(rel(p))} --name <编号>-mem（同目录的 .vmss 留着）")
    return 0


def cmd_cz_convert(a):
    if not CLI_CZ.is_file():
        refuse(f"找不到 {CLI_CZ}", 1)
    src = norm(a.src)
    if not src.is_dir():
        refuse(f"找不到目录 {src}", 2)
    dest = norm(a.dest) if a.dest else NESTED / safe_name(src.name + "-e01")
    if not under_nested(dest / "x"):
        refuse(f"【未执行】输出目录要在 tmp/nested/ 下：{dest}", 4)
    gate(a, "Clonezilla 转 E01", [f"只读 {src}，每块盘转成一个 E01 写到 {rel(dest)}/（大盘要很久，后台跑）"])
    if not master_running():
        refuse("火眼仿真没开：请用户以管理员身份打开火眼仿真，再跑同一条命令。", 3)
    dest.mkdir(parents=True, exist_ok=True)
    log = spawn_job("cz", [CLI_CZ, "convert", "--src", str(src), "--dest", str(dest)], a.argv)
    out(f"已交给火眼仿真（后台跑，记录 {rel(log)}），最多等 {int(a.wait)} 秒：")
    return follow(log, a.wait)


# ---------------------------------------------------------------- 入口
def build_parser():
    ap = argparse.ArgumentParser(prog="python tools/emu.py", allow_abbrev=False,
                                 description="镜像里套着的镜像：拷副本、看配置/快照、仿真。只读子命令直接用；改状态的先问用户，同意后加 --user-approved")
    sp = ap.add_subparsers(dest="cmd")

    def sub(name, h, gated=False):
        p = sp.add_parser(name, help=h, allow_abbrev=False)
        if gated:
            p.add_argument("--user-approved", action="store_true", help="用户已在对话里明确同意（守卫会核对）")
        return p

    sub("caps", "子命令清单")
    sub("help", "完整用法")
    sub("status", "环境和 tmp/nested/ 现状")
    sub("nested", "镜像里套着的镜像").add_argument("ids", nargs="*", help="case/ 下的检材编号，不写 = 全部")
    p = sub("vmx", "解析 .vmx 和快照")
    p.add_argument("target", help=".vmx 文件，或镜像")
    p.add_argument("spec", nargs="?", help='镜像里的 .vmx："fsN:/…/x.vmx"')
    sub("vms", "列虚拟机")
    p = sub("ip", "虚拟机 IP")
    p.add_argument("--vm-id", type=int)
    p.add_argument("--vmx")
    p = sub("log", "后台任务的进度和结果")
    p.add_argument("file", nargs="?")
    p.add_argument("--wait", type=float, default=0, help="最多等几秒")
    sub("cz-info", "Clonezilla 镜像信息").add_argument("--src", required=True)
    p = sub("copy", "拷到 tmp/nested/", True)
    p.add_argument("src", help="镜像（或检材文件本身）")
    p.add_argument("spec", nargs="?", help='镜像里的路径 "fsN:/…"')
    p.add_argument("--dir", action="store_true", help="整个目录")
    p.add_argument("--name", help="tmp/nested/ 下的子目录名")
    p.add_argument("--max-secs", type=float, default=540)
    sub("unpack", "解开 .ova", True).add_argument("ova")
    p = sub("create", "火眼仿真建虚拟机", True)
    p.add_argument("--image", action="append", required=True)
    p.add_argument("--name")
    p.add_argument("--cpu", type=int, default=2)
    p.add_argument("--memory", type=int, default=4096)
    p.add_argument("--nic", action="append")
    p.add_argument("--guest-os")
    p.add_argument("--account-action", choices=("prompt", "keep", "reset", "skip"))
    p.add_argument("--no-openssh", action="store_true")
    p.add_argument("--no-start", action="store_true")
    p.add_argument("--timeout", default="30m", help="火眼仿真 CLI 的总超时")
    p.add_argument("--wait", type=float, default=480, help="前台最多等几秒（之后 log 看）")
    p = sub("start", "VMware 开机", True)
    p.add_argument("vmx")
    p.add_argument("--snapshot")
    p.add_argument("--net", choices=("hostonly", "none", "keep"), default="hostonly")
    p.add_argument("--nogui", action="store_true")
    p = sub("stop", "关机 / 挂起", True)
    p.add_argument("vmx")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--hard", action="store_true")
    g.add_argument("--suspend", action="store_true")
    p = sub("cz-convert", "Clonezilla 转 E01", True)
    p.add_argument("--src", required=True)
    p.add_argument("--dest")
    p.add_argument("--wait", type=float, default=480)
    return ap


CMDS = {"caps": cmd_caps, "help": cmd_help, "status": cmd_status, "nested": cmd_nested, "vmx": cmd_vmx, "vms": cmd_vms,
        "ip": cmd_ip, "log": cmd_log, "cz-info": cmd_cz_info, "copy": cmd_copy, "unpack": cmd_unpack, "create": cmd_create,
        "start": cmd_start, "stop": cmd_stop, "cz-convert": cmd_cz_convert}


def main():
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass
    argv = sys.argv[1:]
    if argv[:1] == ["_hop"] and len(argv) == 2:
        return _hop(argv[1])
    if argv[:1] == ["_watch"] and len(argv) == 2:
        return _watch(argv[1])
    a = build_parser().parse_args(argv or ["caps"])
    a.argv = argv
    return CMDS[a.cmd or "caps"](a)


if __name__ == "__main__":
    sys.exit(main())
