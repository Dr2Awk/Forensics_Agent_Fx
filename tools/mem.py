#!/usr/bin/env python3
r"""内存镜像一条命令出结果：Volatility 3 常用插件并行跑完，每个插件一张 TSV（时间已换成北京时间），
外加 summary.md（系统版本、采集时间、计算机名/用户/IP、进程树+命令行、网络连接、命令行历史、可疑内存、自启动、UserAssist、
虚拟币地址）。虚拟币地址是 addrscan 按字节扫整个镜像（不靠符号表，明文、UTF-16、base64 编码过的都认），全部在 mem/mem_addrs.txt。
只读，不改镜像。

用法（工作区根目录）：
  python tools/mem.py <内存镜像> --name <编号>      输出到 case/<编号>/mem/（summary.md + 每个插件一张 .tsv）
        [--full]       另跑耗时或输出很大的插件（handles、ldrmodules、psxview、modules、driverscan、mftscan、timeliner）
        [--jobs 4]     同时跑几个插件            [--timeout 900]  单个插件的时间上限（秒）
        [--online]     本地符号包里没有这个内核又能联网时用：从微软符号服务器下这一个 PDB，转成符号表存进 vol3
  python tools/mem.py <内存镜像> --name <编号> --find 关键词 [--find 另一个] [--pid N]
        哪个进程的内存里有这个字符串：英文按 ASCII+UTF-16LE 不分大小写，中文自动加 UTF-8/UTF-16LE/GBK；按进程列出命中
  python tools/mem.py <内存镜像> --name <编号> --run windows.dumpfiles --pid 1234
        单跑一个插件（--run 后面原样写插件名和它的参数）；自动加 -o case/<编号>/mem/out/，结果另存一张 TSV
  python tools/mem.py <内存镜像> --name <编号> --addrs
        只重扫虚拟币地址（5 GB 约几分钟），写 mem/mem_addrs.txt 和 .tsv，更新 summary.md 里那一节；完整跑时已自动扫（--no-addrs 不扫）
  vol -f <镜像> <插件> …   原生命令也能用（tools/bin/vol 已固定符号缓存、默认离线；全局参数写在插件名前面）
常用的单跑：
  导出进程的 exe        --run windows.pslist --pid N --dump
  导出进程内存          --run windows.memmap --pid N --dump
  按文件名导出文件      grep -i 文件名 case/<编号>/mem/filescan.tsv 拿 Offset，再 --run windows.dumpfiles --virtaddr 0x…
  注册表某个键          --run windows.registry.printkey --key "Software\Microsoft\Windows\CurrentVersion\Run"
  用自己的 YARA 规则    --run windows.vadyarascan --yara-file 规则.yar [--pid N]
                        （vol 的 --yara-string 只收一个字符串，不收整条规则：--yara-string abc --wide --insensitive）
  整个物理内存搜字节    dx tools/yarascan.py --str 关键词 <内存镜像>（给文件偏移，不分进程）
格式：raw/dd/mem、.vmem（同目录有 .vmss/.vmsn 更好）、crash dump(.dmp)、LiME、ELF core（VirtualBox）。
不支持 hiberfil.sys、pagefile.sys、用户态 minidump（MDMP）：这些先做字符串检索（/skill:memory-exam 最后一节）。
"""
import argparse
import csv
import datetime as dt
import io
import os
import re
import shlex
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VOL = ROOT / "tools" / "dissect-env" / "Scripts" / "vol.exe"
CACHE = ROOT / "tools" / "vol-cache"
BJ = dt.timezone(dt.timedelta(hours=8))
RUNKEY = r"Microsoft\Windows\CurrentVersion"
WIN = [  # (输出名, 插件, 参数…)
    ("pslist", "windows.pslist"), ("pstree", "windows.pstree"), ("psscan", "windows.psscan"),
    ("cmdline", "windows.cmdline"), ("envars", "windows.envars"), ("getsids", "windows.getsids"),
    ("sessions", "windows.sessions"), ("netscan", "windows.netscan"), ("netstat", "windows.netstat"),
    ("malfind", "windows.malware.malfind"), ("svcscan", "windows.svcscan"), ("cmdscan", "windows.cmdscan"),
    ("consoles", "windows.consoles"), ("dlllist", "windows.dlllist"), ("filescan", "windows.filescan"),
    ("mutantscan", "windows.mutantscan"), ("hivelist", "windows.registry.hivelist"),
    ("userassist", "windows.registry.userassist"), ("scheduled_tasks", "windows.registry.scheduled_tasks"),
    ("shimcache", "windows.shimcachemem"), ("amcache", "windows.registry.amcache"),
    ("reg_run_user", "windows.registry.printkey", "--key", "Software\\" + RUNKEY + "\\Run"),
    ("reg_runonce_user", "windows.registry.printkey", "--key", "Software\\" + RUNKEY + "\\RunOnce"),
    ("reg_run_machine", "windows.registry.printkey", "--key", RUNKEY + "\\Run"),
    ("reg_runonce_machine", "windows.registry.printkey", "--key", RUNKEY + "\\RunOnce"),
    ("reg_run_wow64", "windows.registry.printkey", "--key", "Wow6432Node\\" + RUNKEY + "\\Run"),
    ("reg_version", "windows.registry.printkey", "--key", r"Microsoft\Windows NT\CurrentVersion"),
    ("reg_computername", "windows.registry.printkey", "--key", r"ControlSet001\Control\ComputerName\ComputerName"),
    ("reg_timezone", "windows.registry.printkey", "--key", r"ControlSet001\Control\TimeZoneInformation"),
    ("reg_interfaces", "windows.registry.printkey", "--key", r"ControlSet001\Services\Tcpip\Parameters\Interfaces",
     "--recurse"),
]
WIN_FULL = [
    ("handles", "windows.handles"), ("ldrmodules", "windows.malware.ldrmodules"), ("psxview", "windows.malware.psxview"),
    ("modules", "windows.modules"), ("driverscan", "windows.driverscan"), ("mftscan", "windows.mftscan.MFTScan"),
    ("timeliner", "timeliner"),
]
LINUX = [
    ("pslist", "linux.pslist"), ("pstree", "linux.pstree"), ("psaux", "linux.psaux"), ("bash", "linux.bash"),
    ("sockstat", "linux.sockstat"), ("ip_addr", "linux.ip.Addr"), ("envars", "linux.envars"),
    ("malfind", "linux.malware.malfind"), ("lsmod", "linux.lsmod"), ("mountinfo", "linux.mountinfo"),
    ("boottime", "linux.boottime"), ("kmsg", "linux.kmsg"),
]
BUILDS = {
    7600: "Windows 7 / Server 2008 R2", 7601: "Windows 7 SP1 / Server 2008 R2 SP1", 9200: "Windows 8 / Server 2012",
    9600: "Windows 8.1 / Server 2012 R2", 10240: "Windows 10 1507", 10586: "Windows 10 1511",
    14393: "Windows 10 1607 / Server 2016", 15063: "Windows 10 1703", 16299: "Windows 10 1709", 17134: "Windows 10 1803",
    17763: "Windows 10 1809 / Server 2019", 18362: "Windows 10 1903", 18363: "Windows 10 1909",
    19041: "Windows 10 2004–22H2（这几个版本内核号相同，看注册表 DisplayVersion）", 20348: "Windows Server 2022",
    22000: "Windows 11 21H2", 22621: "Windows 11 22H2/23H2（看注册表 DisplayVersion）", 22631: "Windows 11 23H2",
    26100: "Windows 11 24H2 / Server 2025",
}
PRODUCT_TYPE = {"NtProductWinNt": "工作站", "NtProductLanManNt": "域控制器", "NtProductServer": "服务器"}
TIME_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})(?:\.\d+)?(?: UTC|\+00:00|Z)$")
NA = {"", "-", "N/A", "None"}


def to_bj(v: str):
    m = TIME_RE.match(v.strip())
    if not m:
        return None
    t = dt.datetime.strptime(f"{m.group(1)} {m.group(2)}", "%Y-%m-%d %H:%M:%S").replace(tzinfo=dt.timezone.utc)
    return t.astimezone(BJ).strftime("%Y-%m-%d %H:%M:%S")


def filetime_bj(v):
    try:
        n = int(v)
        if n <= 0:
            return ""
        return (dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc) + dt.timedelta(microseconds=n // 10)).astimezone(BJ) \
            .strftime("%Y-%m-%d %H:%M:%S")
    except (ValueError, OverflowError):
        return ""


def unix_bj(v):
    try:
        n = int(v)
        return dt.datetime.fromtimestamp(n, BJ).strftime("%Y-%m-%d %H:%M:%S") if n > 0 else ""
    except (ValueError, OverflowError, OSError):
        return ""


# ---------- 调 vol ----------
def vol_cmd(img, plugin_args, online=False, out_dir=None, verbose=False):
    cmd = [str(VOL), "--cache-path", str(CACHE)]
    if not online:
        cmd.append("--offline")
    if verbose:
        cmd.append("-v")
    cmd += ["-q", "-r", "csv"]
    if out_dir:
        cmd += ["-o", str(out_dir)]
    return cmd + ["-f", str(img), *plugin_args]


def run_vol(cmd, timeout):
    env = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
    t = time.time()
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout, env=env)
        return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace"), time.time() - t
    except subprocess.TimeoutExpired as e:
        return -1, (e.stdout or b"").decode("utf-8", "replace"), f"超过 {timeout} 秒，已停止", time.time() - t


def parse_csv(text):
    """vol 的 CSV（反斜杠转义）→ (表头, 行)；UTC 时间换成北京时间并在列名后标“(北京)”；全是 0 的 TreeDepth 列去掉。"""
    i = 0
    while True:
        i = text.find("TreeDepth,", i)
        if i < 0:
            return None, []
        if i == 0 or text[i - 1] == "\n":
            break
        i += 1
    rows = list(csv.reader(io.StringIO(text[i:], newline=""), escapechar="\\"))
    if not rows:
        return None, []
    header, body = rows[0], [r for r in rows[1:] if r]
    conv = set()
    for r in body:
        for j, v in enumerate(r):
            b = to_bj(v)
            if b:
                r[j] = b
                conv.add(j)
    header = [h + ("(北京)" if j in conv else "") for j, h in enumerate(header)]
    if header and header[0] == "TreeDepth" and all((r[0] if r else "0") == "0" for r in body):
        header, body = header[1:], [r[1:] for r in body]
    return header, body


def cell(x: str) -> str:
    return str(x).replace("\t", " ").replace("\r", "").replace("\n", " | ")


def write_tsv(path: Path, header, body):
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\t".join(cell(h) for h in header) + "\n")
        for r in body:
            fh.write("\t".join(cell(x) for x in r) + "\n")


def short_err(err: str) -> str:
    lines = [ln.strip() for ln in err.splitlines() if ln.strip() and not ln.startswith(("Volatility 3 Framework", "Progress"))]
    keep = [ln for ln in lines if re.search(r"Unsatisfied|unable|Error|error|exception|超过|not|No ", ln)] or lines
    return " / ".join(keep[-2:])[:220]


class Table:
    def __init__(self, header, rows):
        self.h, self.rows = header or [], rows or []

    def idx(self, *names):
        for n in names:
            for j, h in enumerate(self.h):
                if h == n or h.startswith(n + "("):
                    return j
        return None

    def get(self, r, *names, default=""):
        j = self.idx(*names)
        return r[j] if j is not None and j < len(r) else default


# ---------- 系统识别 ----------
def sniff(img: Path) -> str:
    try:
        with open(img, "rb") as fh:
            head = fh.read(8)
    except OSError:
        return ""
    if head[:4].lower() in (b"hibr", b"wake", b"rstr"):
        return "hiberfil（休眠文件，vol3 不支持；先用别的工具转成 raw，或直接做字符串检索）"
    if head[:4] == b"MDMP":
        return "用户态 minidump（MDMP，只含一个进程，vol3 不支持；做字符串检索）"
    if head[:8] in (b"PAGEDU64", b"PAGEDUMP"):
        return "Windows 崩溃转储（vol3 支持）"
    if head[:4] == b"EMiL":
        return "LiME（Linux 内存，vol3 支持）"
    if head[:4] == b"\x7fELF":
        return "ELF core（VirtualBox 等导出的内存，vol3 支持）"
    return ""


def missing_symbol(err: str):
    m = re.search(r"download/symbols/([^/\s]+\.pdb)/([0-9A-Fa-f]{33,40})/", err)
    return (m.group(1), m.group(2)) if m else None


# ---------- 摘要 ----------
def reg_values(t: Table, key_suffix=None):
    """printkey 结果里的值（不要子键行）：[(键, 名, 类型, 数据, 写入时间)]"""
    out = []
    for r in t.rows:
        typ = t.get(r, "Type")
        if typ in ("Key", "") or t.get(r, "Name") in NA:
            continue
        key = t.get(r, "Key")
        if key_suffix and not key.lower().endswith(key_suffix.lower()):
            continue
        out.append((key, t.get(r, "Name"), typ, t.get(r, "Data"), t.get(r, "Last Write Time")))
    return out


def summarize_windows(T, img, plugins_meta, info_rows):
    L = []
    info = {r[0]: r[1] for r in info_rows if len(r) >= 2}
    mm = info.get("Major/Minor", "")
    build = int(mm.split(".")[-1]) if re.match(r"^\d+\.\d+$", mm) else 0
    ver = reg_values(T["reg_version"], r"Microsoft\Windows NT\CurrentVersion")
    v = {name: data for _, name, _, data, _ in ver}
    prod = " ".join(x for x in (v.get("ProductName", ""), v.get("DisplayVersion") or v.get("ReleaseId", ""),
                                v.get("CSDVersion", "")) if x and x not in NA)
    cb = v.get("CurrentBuild") or v.get("CurrentBuildNumber") or ""
    ubr = v.get("UBR", "")
    L.append("## 系统")
    L.append(f"- 版本：{prod or '（注册表里没读到 ProductName）'}"
             + (f"，CurrentBuild {cb}{'.' + ubr if ubr and ubr not in NA else ''}" if cb else "")
             + f"；内核 build {build or '?'}（{BUILDS.get(build, '对照表里没有')}），"
             + f"{'64' if info.get('Is64Bit') == 'True' else '32'} 位，{PRODUCT_TYPE.get(info.get('NtProductType', ''), info.get('NtProductType', ''))}")
    if cb.isdigit() and int(cb) >= 22000 and "Windows 10" in prod:
        L.append("  - 注意：Windows 11 的注册表 ProductName 也写“Windows 10”，以 CurrentBuild ≥ 22000 为准，是 Windows 11")
    if v.get("EditionID"):
        L.append(f"- 版本类型 EditionID：{v['EditionID']}；RegisteredOwner：{v.get('RegisteredOwner', '')}")
    inst = unix_bj(v.get("InstallDate", "")) or filetime_bj(v.get("InstallTime", ""))
    if inst:
        L.append(f"- 系统安装时间（注册表 InstallDate/InstallTime）：{inst}")
    st = info.get("SystemTime", "")
    L.append(f"- 采集时间（windows.info SystemTime，即内存镜像制作时刻）：{to_bj(st) or st}")
    ps = T["pslist"]
    boot = next((ps.get(r, "CreateTime") for r in ps.rows if ps.get(r, "PID") == "4"), "")
    if boot:
        L.append(f"- 开机时间（System 进程创建时间）：{boot}")
    cn = [d for _, n, _, d, _ in reg_values(T["reg_computername"]) if n == "ComputerName"]
    ev = T["envars"]
    envd = {}
    for r in ev.rows:
        envd.setdefault(ev.get(r, "Variable").upper(), {}).setdefault(ev.get(r, "Value"), 0)
        envd[ev.get(r, "Variable").upper()][ev.get(r, "Value")] += 1
    def top(k):
        d = envd.get(k, {})
        return ", ".join(x for x, _ in sorted(d.items(), key=lambda kv: -kv[1])[:4])
    L.append(f"- 计算机名：{', '.join(dict.fromkeys(cn)) or '?'}（注册表）；环境变量 COMPUTERNAME={top('COMPUTERNAME') or '?'}"
             + (f"；USERDOMAIN={top('USERDOMAIN')}" if top("USERDOMAIN") else "")
             + (f"；USERDNSDOMAIN={top('USERDNSDOMAIN')}" if top("USERDNSDOMAIN") else "")
             + (f"；LOGONSERVER={top('LOGONSERVER')}" if top("LOGONSERVER") else ""))
    tz = {n: d for _, n, _, d, _ in reg_values(T["reg_timezone"])}
    if tz:
        def signed(x):
            try:
                n = int(x)
                return n - (1 << 32) if n >= 1 << 31 else n
            except ValueError:
                return None
        b = signed(tz.get("ActiveTimeBias", tz.get("Bias", "")))
        L.append(f"- 时区（注册表）：TimeZoneKeyName={tz.get('TimeZoneKeyName', '?')}"
                 + (f"，ActiveTimeBias={b} 分钟 → UTC{'+' if -b >= 0 else '-'}{abs(b) / 60:g}" if b is not None else ""))
    nics = {}
    for key, n, _, d, _ in reg_values(T["reg_interfaces"]):
        if n in ("IPAddress", "DhcpIPAddress", "SubnetMask", "DhcpSubnetMask", "DefaultGateway", "DhcpDefaultGateway",
                 "NameServer", "DhcpNameServer", "DhcpServer", "Domain", "DhcpDomain") and d and d not in NA:
            d = d.replace("\x00", " ").strip()
            if d and d not in ("0.0.0.0", ""):
                nics.setdefault(key.rsplit("\\", 1)[-1], []).append(f"{n}={d}")
    for k, vals in list(nics.items())[:6]:
        L.append(f"- 网卡 {k}：{'；'.join(vals)}")
    ss = T["sessions"]
    users = sorted({ss.get(r, "User Name") for r in ss.rows} - NA)
    profiles = sorted(envd.get("USERPROFILE", {}).keys())
    L.append(f"- 会话里的用户（sessions）：{', '.join(users) or '无'}")
    if profiles:
        L.append(f"- 用户目录（环境变量 USERPROFILE）：{', '.join(profiles)}")
    gs = T["getsids"]
    accts = sorted({f"{gs.get(r, 'Name')}（{gs.get(r, 'SID')}）" for r in gs.rows if gs.get(r, "SID").startswith("S-1-5-21-")})
    if accts:
        L.append(f"- 进程令牌里的账户（getsids，S-1-5-21-…）：{'; '.join(accts[:12])}")

    # 进程树
    pt = T["pstree"]
    psc = T["psscan"]
    live = {ps.get(r, "PID") for r in ps.rows}
    extra = [r for r in psc.rows if psc.get(r, "PID") not in live]
    L.append(f"\n## 进程树（pstree，{len(pt.rows)} 个进程；psscan 另找到 {len(extra)} 个 pslist 里没有的，多数是已退出的）")
    L.append("```")
    for r in pt.rows:
        depth = int(pt.get(r, "TreeDepth", default="0") or 0)
        cmd = pt.get(r, "Cmd")
        cmd = cmd if cmd not in NA else pt.get(r, "Path")
        L.append(f"{'  ' * depth}{pt.get(r, 'PID')} {pt.get(r, 'ImageFileName')}  ppid={pt.get(r, 'PPID')}  "
                 f"{pt.get(r, 'CreateTime')}  {(cmd if cmd not in NA else '')[:160]}")
    L.append("```")
    for r in extra[:30]:
        L.append(f"- psscan：{psc.get(r, 'PID')} {psc.get(r, 'ImageFileName')} ppid={psc.get(r, 'PPID')} "
                 f"创建 {psc.get(r, 'CreateTime')} 退出 {psc.get(r, 'ExitTime')}")

    # 网络
    ns = T["netscan"] if T["netscan"].rows else T["netstat"]
    rows = ns.rows
    act = [r for r in rows if ns.get(r, "State") not in ("LISTENING", "") and ns.get(r, "ForeignAddr") not in ("*", "0.0.0.0", "::")]
    act.sort(key=lambda r: (ns.get(r, "State") != "ESTABLISHED", "v6" in ns.get(r, "Proto")))
    lis = [r for r in rows if ns.get(r, "State") == "LISTENING"]
    udp = [r for r in rows if ns.get(r, "Proto").upper().startswith("UDP")]
    L.append(f"\n## 网络连接（netscan，{len(rows)} 条；有远端的 {len(act)} 条）")
    if act:
        L.append("| 协议 | 本地 | 远端 | 状态 | PID | 进程 | 创建 |")
        L.append("|---|---|---|---|---|---|---|")
        for r in act[:60]:
            L.append(f"| {ns.get(r, 'Proto')} | {ns.get(r, 'LocalAddr')}:{ns.get(r, 'LocalPort')} | "
                     f"{ns.get(r, 'ForeignAddr')}:{ns.get(r, 'ForeignPort')} | {ns.get(r, 'State')} | {ns.get(r, 'PID')} | "
                     f"{ns.get(r, 'Owner')} | {ns.get(r, 'Created')} |")
        if len(act) > 60:
            L.append(f"（还有 {len(act) - 60} 条，看 netscan.tsv）")
    far = {}
    for r in act:
        a = ns.get(r, "ForeignAddr")
        if a and not a.startswith(("127.", "::1", "fe80", "0.0.0.0")):
            far[a] = far.get(a, 0) + 1
    if far:
        L.append("- 远端地址（次数）：" + ", ".join(f"{a}({n})" for a, n in sorted(far.items(), key=lambda kv: -kv[1])[:20]))
    lp = sorted({(int(ns.get(r, "LocalPort")) if ns.get(r, "LocalPort").isdigit() else 0, ns.get(r, "Owner"))
                 for r in lis})
    if lp:
        L.append(f"- TCP 监听端口（{len(lp)} 个）：" + "；".join(f"{p} {o}" for p, o in lp[:80]))
    if udp:
        by = {}
        for r in udp:
            by.setdefault(ns.get(r, "Owner"), set()).add(ns.get(r, "LocalPort"))
        L.append(f"- UDP（{len(udp)} 条）：" + "；".join(
            f"{o} {len(p)} 个端口" + (f"（{','.join(sorted(p, key=lambda x: int(x) if x.isdigit() else 0)[:6])}）" if len(p) <= 6 else "")
            for o, p in sorted(by.items(), key=lambda kv: -len(kv[1]))[:20]))

    # 命令历史
    L.append("\n## 命令行历史（cmdscan / consoles）")
    got = 0
    for name in ("cmdscan", "consoles"):
        t = T[name]
        for r in t.rows:
            prop, data = t.get(r, "Property"), t.get(r, "Data")
            if data in NA or not re.search(r"Cmd|Command_|Dump|Title|Application", prop):
                continue
            L.append(f"- [{name}] {t.get(r, 'PID')} {t.get(r, 'Process')} {prop}：{data[:300]}")
            got += 1
            if got >= 80:
                break
    if not got:
        L.append("- 没有（cmdscan/consoles 找不到 conhost 里的命令历史；cmd 命令也可能在 cmdline、envars 或字符串里）")

    # malfind
    mf = T["malfind"]
    L.append(f"\n## 可疑内存（malfind，{len(mf.rows)} 处；可执行又可写、不对应文件的内存块）")
    for r in mf.rows[:40]:
        hx = mf.get(r, "Hexdump").replace("|", " ").split()
        mz = len(hx) >= 2 and hx[0].lower() == "4d" and hx[1].lower() == "5a"
        L.append(f"- {mf.get(r, 'PID')} {mf.get(r, 'Process')} 起始 {mf.get(r, 'Start VPN')} {mf.get(r, 'Protection')}"
                 f"{'  开头是 MZ（注入的 PE）' if mz else ''}"
                 + (f"  {mf.get(r, 'Notes')}" if mf.get(r, "Notes") not in NA else ""))
    if mf.rows:
        L.append("  判断：浏览器、.NET、杀软的 JIT 内存常被报出来；开头是 MZ 或进程本不该有 RWX 的才重点看。导出：--run windows.malware.malfind --pid N --dump")

    # 自启动
    L.append("\n## 自启动")
    runs = []
    for name in ("reg_run_user", "reg_runonce_user", "reg_run_machine", "reg_runonce_machine", "reg_run_wow64"):
        for key, n, _, d, lw in reg_values(T[name]):
            runs.append(f"- {key}：{n} = {d[:200]}（键写入 {lw}）")
    hl = T["hivelist"]
    uh = sorted({hl.get(r, "FileFullPath") for r in hl.rows if re.search(r"\\Users\\[^\\]+\\ntuser\.dat$", hl.get(r, "FileFullPath"), re.I)})
    L += runs or ["- Run/RunOnce：没有值（键是空的，或那部分注册表页不在内存里）"]
    L.append(f"- 内存里加载着的用户注册表：{', '.join(uh) if uh else '没有（没人登录或已注销，用户级的 Run、UserAssist 读不到）'}")
    sv = T["svcscan"]
    seen, odd = set(), []
    for r in sv.rows:
        b = sv.get(r, "Binary (Registry)")
        b = b if b not in NA else sv.get(r, "Binary")
        n = sv.get(r, "Name")
        if (b in NA or n in seen or b.startswith(("\\Driver\\", "\\FileSystem\\"))
                or re.search(r"\\windows\\|systemroot|system32|\\drivers\\", b, re.I)):
            continue
        seen.add(n)
        odd.append(f"- 服务 {n}（{sv.get(r, 'Display')}）{sv.get(r, 'State')} {sv.get(r, 'Start')}：{b[:200]}")
    L.append(f"- 不在系统目录的服务 {len(odd)} 个" + ("：" if odd else ""))
    L += odd[:40]
    stt = T["scheduled_tasks"]
    tasks = []
    for r in stt.rows:
        act_ = stt.get(r, "Action")
        if stt.get(r, "Action Type") != "Exec" or re.search(r"%windir%|%systemroot%|\\windows\\", act_, re.I):
            continue
        tasks.append(f"- 计划任务 {stt.get(r, 'Task Name')}：{act_} {stt.get(r, 'Action Arguments') if stt.get(r, 'Action Arguments') not in NA else ''}"
                     f"（创建 {stt.get(r, 'Creation Time')}，上次运行 {stt.get(r, 'Last Run Time')}）")
    L.append(f"- 不在系统目录的计划任务 {len(tasks)} 个" + ("：" if tasks else ""))
    L += tasks[:30]

    # UserAssist
    ua = T["userassist"]
    items = [r for r in ua.rows if ua.get(r, "Name") not in NA and ua.get(r, "Last Updated") not in NA]
    items.sort(key=lambda r: ua.get(r, "Last Updated"), reverse=True)
    L.append(f"\n## UserAssist（用户双击运行过的程序，{len(items)} 条，按最后运行时间倒序）")
    for r in items[:30]:
        hive = ua.get(r, "Hive Name")
        m = re.search(r"\\Users\\([^\\]+)\\", hive, re.I)
        L.append(f"- {ua.get(r, 'Last Updated')}  次数 {ua.get(r, 'Count')}  {ua.get(r, 'Name')}"
                 + (f"（用户 {m.group(1)}）" if m else ""))
    return L


def summarize_linux(T, banner):
    L = ["## 系统", f"- 内核 banner：{banner}"]
    bt = T.get("boottime")
    if bt and bt.rows:
        L.append(f"- 开机时间：{bt.rows[0][-1]}")
    pa = T.get("psaux") or T.get("pslist")
    L.append(f"\n## 进程（{len(pa.rows)} 个）")
    L.append("```")
    for r in pa.rows[:300]:
        L.append("\t".join(r)[:200])
    L.append("```")
    for name, title in (("bash", "bash 历史"), ("sockstat", "网络连接"), ("ip_addr", "网卡地址")):
        t = T.get(name)
        if t and t.rows:
            L.append(f"\n## {title}（{name}，{len(t.rows)} 行）")
            L += ["- " + "  ".join(x for x in r if x not in NA)[:220] for r in t.rows[:80]]
    return L


# ---------- 主流程 ----------
def run_set(img, plist, outdir, args, T, meta):
    def one(spec):
        name, plugin, *extra = spec
        rc, out, err, secs = run_vol(vol_cmd(img, [plugin, *extra], args.online), args.timeout)
        h, rows = parse_csv(out)
        return name, plugin, rc, h, rows, err, secs

    with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as ex:
        futs = [ex.submit(one, s) for s in plist]
        for f in as_completed(futs):
            name, plugin, rc, h, rows, err, secs = f.result()
            T[name] = Table(h, rows)
            if h is not None:
                write_tsv(outdir / f"{name}.tsv", h, rows)
                meta.append((name, plugin, len(rows), secs, "成功" if rc == 0 else f"部分（rc={rc}）"))
                print(f"  ✓ {name:<20} {len(rows):>6} 行 {secs:5.1f} 秒", flush=True)
            else:
                meta.append((name, plugin, 0, secs, "失败：" + short_err(err)))
                print(f"  ✗ {name:<20} 失败 {secs:5.1f} 秒：{short_err(err)}", flush=True)


ADDR_HEAD = "## 虚拟币地址"


def addr_start(img: Path, outdir: Path):
    """后台开始按字节扫整个镜像里的虚拟币地址（addrscan，不靠符号表），返回进程；addr_lines() 等它扫完、出 summary.md 的一节"""
    try:
        with open(outdir / "mem_addrs.txt", "w", encoding="utf-8") as fh:
            return subprocess.Popen([sys.executable, "-X", "utf8", str(ROOT / "tools" / "addrscan.py"), str(img),
                                     "--tsv", str(outdir / "mem_addrs.tsv"), "--max", "100"],
                                    stdout=fh, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
    except OSError as e:
        print(f"（虚拟币地址扫描没起来：{e}）")
        return None


def addr_lines(proc, outdir: Path, timeout: int = 3600) -> list:
    if proc is None:
        return []
    if proc.poll() is None:
        print("等整个镜像的虚拟币地址扫描结束…", flush=True)
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        return ["", ADDR_HEAD, f"- {timeout} 秒没扫完，停了。单独重扫：`python tools/mem.py <镜像> --name {outdir.parent.name} --addrs`"]
    tsv = outdir / "mem_addrs.tsv"
    rows = []
    if tsv.is_file():
        for ln in tsv.read_text(encoding="utf-8", errors="replace").splitlines()[1:]:
            c = ln.split("\t")
            if len(c) >= 8:
                rows.append(c)
    try:
        rel = outdir.relative_to(ROOT).as_posix()
    except ValueError:
        rel = outdir.as_posix()
    out = ["", f"{ADDR_HEAD}（addrscan 按字节扫整个镜像，不靠符号表：明文、UTF-16、base64 编码过的都认）"]
    if not rows:
        tail = (proc.returncode and (outdir / "mem_addrs.txt").read_text(encoding="utf-8", errors="replace")[-300:].strip()) or ""
        return out + [f"- 没找到过了校验或写在正文里的地址{('（扫描报错：' + tail + '）') if tail else ''}。"
                      f"全部候选（含二进制里碰巧像地址的串）：`python tools/addrscan.py <镜像> --all`"]
    ok = [r for r in rows if "不通过" not in r[2]]
    enc = [r for r in rows if "base64" in r[2]]
    av = [r for r in rows if "只在杀毒软件特征库附近" in r[2]]
    out.append(f"- {len(rows)} 个：过了校验的 {len(ok)} 个，没过校验但写在正文里的 {len(rows) - len(ok)} 个；全部见 {rel}/mem_addrs.txt（表 mem_addrs.tsv）"
               + (f"。{len(enc)} 个是 base64 编码存的（解出来才看到；cs 搜地址本身搜不到镜像原文，只在这里）" if enc else ""))
    if av:
        out.append(f"- 其中 {len(av)} 个只出现在杀毒软件特征库附近（旁边 2 KB 内有 Trojan:…/Ransom:… 这类病毒名：Defender 特征库载入内存后，"
                   f"病毒样本里的钱包地址成片出现），多半不是用户的，下面不列")
    out.append("- 出处 @0x… 是镜像文件里的偏移（物理内存，不分进程）；要知道是哪个进程，用 `--find <地址或那段编码串>`")
    rows = [r for r in rows if r not in av]
    if not rows:
        out.append("- 除了特征库里的，没有别的地址")
    rows.sort(key=lambda r: ("不通过" in r[2], "base64" not in r[2], -int(r[3]) if r[3].isdigit() else 0))
    for r in rows[:12]:
        offs = " ".join(re.findall(r"@0x[0-9a-f]+", r[6])[:2])
        out.append(f"- {r[0]} `{r[1]}`［{r[2]}］出现 {r[3]} 次 {offs}")
        out.append(f"  上下文：{r[7][:300]}")
    if len(rows) > 12:
        out.append(f"- …还有 {len(rows) - 12} 个，见 mem_addrs.txt")
    return out


def addr_splice(sm: Path, sec: list, img: Path):
    """--addrs：把 summary.md 里旧的虚拟币地址一节换成新的（放在“各插件输出”前面）；没有 summary.md 就新写一个"""
    if not sec:
        return
    new = "\n".join(sec).strip("\n")
    if not sm.is_file():
        sm.write_text(f"# 内存镜像摘要（mem.py --addrs，{dt.datetime.now(BJ):%Y-%m-%d %H:%M:%S} 北京时间）\n- 镜像：{img}\n\n{new}\n",
                      encoding="utf-8")
        return
    txt = sm.read_text(encoding="utf-8", errors="replace")
    txt = re.sub(r"\n*^" + re.escape(ADDR_HEAD) + r".*?(?=^## |\Z)", "\n\n", txt, flags=re.M | re.S)
    m = re.search(r"^## 各插件输出", txt, re.M)
    if m:
        txt = txt[: m.start()].rstrip("\n") + "\n\n" + new + "\n\n" + txt[m.start():]
    else:
        txt = txt.rstrip("\n") + "\n\n" + new + "\n"
    sm.write_text(txt, encoding="utf-8")


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    argv = sys.argv[1:]
    run_args = None
    if "--run" in argv:
        k = argv.index("--run")
        run_args, argv = argv[k + 1:], argv[:k]
        if len(run_args) == 1 and " " in run_args[0]:
            run_args = [x.strip('"') for x in shlex.split(run_args[0], posix=False)]
    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument("image", nargs="?")
    ap.add_argument("--name")
    ap.add_argument("--full", action="store_true")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--timeout", type=int, default=900)
    ap.add_argument("--online", action="store_true")
    ap.add_argument("--find", action="append", default=[])
    ap.add_argument("--pid", action="append", default=[])
    ap.add_argument("--addrs", action="store_true")
    ap.add_argument("--no-addrs", action="store_true")
    ap.add_argument("-h", "--help", action="store_true")
    a = ap.parse_args(argv)
    if a.help or not a.image:
        print(__doc__)
        return 0 if a.help else 1
    img = Path(a.image).resolve()
    if not img.is_file():
        print(f"找不到镜像文件：{img}")
        return 1
    if not VOL.is_file():
        print(f"没有 Volatility 3：{VOL}")
        return 1
    name = a.name or re.sub(r"[^\w.-]", "_", img.stem)
    outdir = ROOT / "case" / name / "mem"
    outdir.mkdir(parents=True, exist_ok=True)
    CACHE.mkdir(parents=True, exist_ok=True)

    if a.find:  # 哪个进程的内存里有这个字符串
        sys.path.insert(0, str(ROOT / "tools"))
        from yarascan import build_source  # noqa: E402

        src, legend = build_source(a.find, [], [])
        rf = outdir / "find_rule.yar"
        rf.write_text(src, encoding="utf-8")
        pids = [p for x in a.pid for p in re.split(r"[,\s]+", x) if p]
        rc, out, err, secs = run_vol(vol_cmd(img, ["windows.vadyarascan", "--yara-file", str(rf)]
                                             + (["--pid", *pids] if pids else []), a.online), a.timeout)
        h, rows = parse_csv(out)
        if h is None:
            print(f"失败（{secs:.0f} 秒）：{short_err(err) or out[-500:]}")
            return 1
        t = Table(h, rows)
        tag = re.sub(r"[^\w.-]+", "_", "_".join(a.find))[:60]
        tsv = outdir / f"find_{tag}.tsv"
        write_tsv(tsv, h, rows)
        for ident, what in legend:
            print(f"  {ident} = {what}")
        groups = {}
        for r in rows:
            groups.setdefault((t.get(r, "PID"), t.get(r, "ImageFileName")), []).append(r)
        print(f"命中 {len(rows)} 处，{len(groups)} 个进程（只搜进程的用户态内存；内核、已释放的内存、文件缓存里的搜不到，"
              f"那些用 dx tools/yarascan.py --str … <镜像> 扫整个文件）")
        for (pid, pname), rs in sorted(groups.items(), key=lambda kv: -len(kv[1])):
            ex = "；".join(f"{t.get(r, 'Component')}@{t.get(r, 'Offset')}" for r in rs[:4])
            print(f"- PID {pid} {pname}：{len(rs)} 处（{ex}{' …' if len(rs) > 4 else ''}）")
        print(f"用时 {secs:.0f} 秒；表：{tsv.relative_to(ROOT).as_posix()}（Value 列是命中处的十六进制）")
        return 0

    if run_args is not None:  # 单跑一个插件
        if not run_args:
            print("--run 后面要写插件名，例如 --run windows.pslist --pid 1234 --dump")
            return 1
        dump = outdir / "out"
        dump.mkdir(exist_ok=True)
        before = set(dump.iterdir())
        rc, out, err, secs = run_vol(vol_cmd(img, run_args, a.online, out_dir=dump), a.timeout)
        h, rows = parse_csv(out)
        tag = re.sub(r"[^\w.-]+", "_", "_".join(run_args))[:80]
        if h is None:
            print(f"失败（{secs:.0f} 秒）：{short_err(err) or out[-500:]}")
            if missing_symbol(err):
                pdb, guid = missing_symbol(err)
                print(f"本地符号包里没有这个内核（{pdb} {guid}）；能联网就加 --online")
            return 1
        tsv = outdir / f"run_{tag}.tsv"
        write_tsv(tsv, h, rows)
        print("\t".join(h))
        for r in rows[:80]:
            print("\t".join(cell(x)[:200] for x in r))
        if len(rows) > 80:
            print(f"…共 {len(rows)} 行，全部在 {tsv.relative_to(ROOT).as_posix()}")
        new = sorted(set(dump.iterdir()) - before)
        if new:
            print(f"导出了 {len(new)} 个文件到 {dump.relative_to(ROOT).as_posix()}/：" + ", ".join(p.name for p in new[:20]))
        print(f"用时 {secs:.0f} 秒；表：{tsv.relative_to(ROOT).as_posix()}")
        return 0

    if a.addrs:  # 只重扫虚拟币地址
        t0 = time.time()
        print(f"按字节扫 {img.name}（{img.stat().st_size / 2**30:.2f} GB）里的虚拟币地址（明文、UTF-16、base64）…", flush=True)
        sec = addr_lines(addr_start(img, outdir), outdir)
        addr_splice(outdir / "summary.md", sec, img)
        print("\n".join(sec).strip("\n"))
        print(f"\n用时 {time.time() - t0:.0f} 秒；全部：{(outdir / 'mem_addrs.txt').relative_to(ROOT).as_posix()}；summary.md 那一节已更新")
        return 0

    t0 = time.time()
    kind = sniff(img)
    print(f"内存镜像：{img}（{img.stat().st_size / 2**30:.2f} GB）{('；' + kind) if kind else ''}")
    proc = None if a.no_addrs else addr_start(img, outdir)  # 和插件同时跑，最后收
    if "不支持" in kind:
        print("vol3 处理不了这种文件。")
        sec = addr_lines(proc, outdir)
        addr_splice(outdir / "summary.md", sec, img)
        print("\n".join(sec))
        return 2
    if not (CACHE / "identifier.cache").is_file():
        print("（符号索引还没建：第一次运行要先扫一遍符号包，约 4 分钟）", flush=True)
    rc, out, err, secs = run_vol(vol_cmd(img, ["windows.info"], a.online, verbose=True), a.timeout)
    h, info_rows = parse_csv(out)
    T, meta = {}, []
    head = [f"# 内存镜像摘要（mem.py，{dt.datetime.now(BJ):%Y-%m-%d %H:%M:%S} 北京时间）",
            f"- 镜像：{img}（{img.stat().st_size / 2**30:.2f} GB）{('；' + kind) if kind else ''}",
            "- 下面的时间都已换成北京时间（UTC+8）。各插件的完整输出是同目录的 .tsv（第一行是列名，可以 grep / cs 搜）", ""]
    if h is not None and info_rows:
        write_tsv(outdir / "info.tsv", h, info_rows)
        meta.append(("info", "windows.info", len(info_rows), secs, "成功"))
        print(f"Windows 内核已识别（{secs:.0f} 秒）。并行跑 {len(WIN) + (len(WIN_FULL) if a.full else 0)} 个插件（{a.jobs} 路）…", flush=True)
        plist = WIN + (WIN_FULL if a.full else [])
        run_set(img, plist, outdir, a, T, meta)
        for spec in plist:
            T.setdefault(spec[0], Table([], []))
        body = summarize_windows(T, img, meta, info_rows)
    else:
        ms = missing_symbol(err)
        if ms:
            pdb, guid = ms
            msg = (f"这是 Windows 内存，但本地符号包里没有它的内核符号：{pdb}，GUID+Age = {guid}。\n"
                   f"符号包覆盖到 2024 年中左右的版本（官方包 + JPCERT 包）。"
                   + ("加了 --online 也没下到（联网失败？）。" if a.online else "能联网的话加 --online 重跑（只从微软符号服务器下这一个 PDB）。")
                   + "\n不能联网：进程名、命令行、URL、文件路径等改用字符串检索（/skill:memory-exam 最后一节），并在答案里写明没有符号表。")
            print(msg)
            sec = addr_lines(proc, outdir)
            print("\n".join(sec))
            (outdir / "summary.md").write_text("\n".join(head + ["## 没有符号表", msg] + sec) + "\n", encoding="utf-8")
            return 2
        rc2, out2, err2, secs2 = run_vol(vol_cmd(img, ["banners.Banners"], a.online), a.timeout)
        bh, brows = parse_csv(out2)
        bt = Table(bh, brows)
        banners = [bt.get(r, "Banner") for r in brows]
        if bh is not None:
            write_tsv(outdir / "banners.tsv", bh, brows)
        lin = next((b for b in banners if "Linux version" in b), "")
        mac = next((b for b in banners if "Darwin" in b), "")
        if lin:
            print(f"Linux 内存：{lin[:160]}")
            rc3, out3, err3, _ = run_vol(vol_cmd(img, ["linux.pslist"], a.online), a.timeout)
            if parse_csv(out3)[0] is None:
                msg = ("本地没有这个 Linux 内核的符号表（ISF）。vol3 要用 dwarf2json 从同版本、带调试信息的 vmlinux 生成，"
                       "比赛现场基本做不到；如果题目附带了 .json/.json.xz 符号文件，放进 "
                       "tools/dissect-env/Lib/site-packages/volatility3/symbols/linux/ 再重跑。\n"
                       "现在能做的：字符串检索（bash 命令、IP、URL、用户名），见 /skill:memory-exam 最后一节。")
                print(msg)
                sec = addr_lines(proc, outdir)
                print("\n".join(sec))
                (outdir / "summary.md").write_text("\n".join(head + ["## 系统", f"- 内核 banner：{lin}", "", "## 没有符号表", msg] + sec)
                                                   + "\n", encoding="utf-8")
                return 2
            run_set(img, LINUX, outdir, a, T, meta)
            for spec in LINUX:
                T.setdefault(spec[0], Table([], []))
            body = summarize_linux(T, lin)
        else:
            msg = (f"认不出系统。{('看到 macOS 内核：' + mac) if mac else 'windows.info 和 banners 都没结果'}；"
                   f"可能是格式不支持或镜像不完整。vol 的报错：{short_err(err)}")
            print(msg)
            sec = addr_lines(proc, outdir)
            print("\n".join(sec))
            (outdir / "summary.md").write_text("\n".join(head + [msg] + sec) + "\n", encoding="utf-8")
            return 2
    meta.sort(key=lambda m: m[0])
    tail = ["\n## 各插件输出", "| 名字 | 插件 | 行数 | 秒 | 状态 |", "|---|---|---|---|---|"]
    tail += [f"| {n}.tsv | {p} | {c} | {s:.0f} | {st} |" for n, p, c, s, st in meta]
    tail += ["", "下一步常用：导出进程 exe `--run windows.pslist --pid N --dump`；按文件名导出 grep filescan.tsv 拿 Offset 后 "
             "`--run windows.dumpfiles --virtaddr 0x…`；查注册表 `--run windows.registry.printkey --key \"…\"`"]
    text = "\n".join(head + body + addr_lines(proc, outdir) + tail) + "\n"
    (outdir / "summary.md").write_text(text, encoding="utf-8")
    lines = text.splitlines()
    print()
    print("\n".join(lines[:160]))
    if len(lines) > 160:
        print(f"…（摘要共 {len(lines)} 行，全文见下面的文件）")
    print(f"\n摘要：{(outdir / 'summary.md').relative_to(ROOT).as_posix()}；各插件表在 {outdir.relative_to(ROOT).as_posix()}/；"
          f"总用时 {time.time() - t0:.0f} 秒")
    return 0


if __name__ == "__main__":
    sys.exit(main())
