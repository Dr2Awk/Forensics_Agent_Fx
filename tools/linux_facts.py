#!/usr/bin/env python3
r"""Linux / 树莓派（Kali）镜像一键提取事实（dissect，不挂载，只读）。
为美亚杯 WKH-02 / WKH-03 这类"讲座现场热点"设备准备，普通 Linux 服务器也能用。

用法（在工作区根目录）：
  dx tools/linux_facts.py <镜像> [--name WKH-02] [--out <输出目录>] [--no-copy]
镜像：.img/.dd/.raw/.E01/.vmdk/.qcow2 等（树莓派 SD 卡镜像通常是 .img，先把 zip 解压出来）

产出（默认 case/<名字>/linux/）：
  facts.md      完整报告（系统、用户、热点/DHCP/DNS 配置、租约、服务、计划任务、历史命令、
                软件包与安装记录、网站目录、SSH、用户文件清单、日志里的关键事件、时间提示）
  events.tsv    日志与 journal 里和热点/DHCP/客户端/时间同步/SSH 登录/sudo 命令/新建用户有关的行（来源、行号、原文）
  macs.tsv      日志/租约/配置里出现过的 MAC 地址：次数、首次出现的来源和原文
  boots.tsv     开机记录（journal 里每个 boot_id 一行：最早/最晚一条的时间、条数、内核版本、硬件型号、有没有联网校时、推算的开机时刻、时钟记录）
  browser_history.tsv  Firefox / Chromium 的访问记录（有浏览器时才有）
  files/        拷出的关键文件，保留原路径（配置、日志（.gz 已解压）、历史、网站、用户文件、浏览器历史库；
                树莓派启动分区的 config.txt、cmdline.txt、首次开机配置在 files/boot_fsN/）
屏幕只打印摘要；要细节就 grep facts.md / events.tsv / files/。
时间：脚本输出的换算时间一律标明 UTC 或北京时间；syslog 行首时间是设备本地时间、没有年份。
树莓派没有硬件时钟（fake-hwclock），联网校时前的日志时间可能停在上次关机时刻——做时间线先看"时间提示"。
"""
import datetime as dt
import gzip
import io
import re
import shutil
import sqlite3
import sys
import tempfile
import time
from collections import OrderedDict
from pathlib import Path
from urllib.parse import unquote

from dissect.target import Target

ROOT = Path(__file__).resolve().parent.parent
BJ = dt.timezone(dt.timedelta(hours=8))
MAC_RE = re.compile(r"\b([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\b")
# 一整段「xx:xx:…」先整段取出来，再按段数认（直接按 6 段截会截出不存在的 MAC）
_HEXRUN_RE = re.compile(r"\b[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5,}\b")


def find_macs(text: str) -> list[str]:
    """一行里的 MAC（小写）。6 段就是 MAC；
    7 段且以 01 开头是 DHCP 客户端标识（01 + MAC）；
    14 段以 00:01:00:01 开头是 DUID（类型 + 时间 4 段 + MAC），10 段以 00:03:00:01 开头也是 DUID（类型 + MAC）；
    防火墙日志的 MAC= 是 目的 MAC 6 段 + 源 MAC 6 段 + 协议号，两个都要；
    其他长度（密钥指纹等）不是 MAC。"""
    out = []
    for m in _HEXRUN_RE.finditer(text):
        g = m.group(0).lower().split(":")
        n = len(g)
        if n == 6:
            out.append(g)
        elif n == 7 and g[0] == "01":
            out.append(g[1:])
        elif n == 14 and g[:4] == ["00", "01", "00", "01"]:
            out.append(g[8:])
        elif n == 10 and g[:4] == ["00", "03", "00", "01"]:
            out.append(g[4:])
        elif n >= 12 and text[max(0, m.start() - 4):m.start()].upper() == "MAC=":
            out += [g[:6], g[6:12]]
    return [":".join(x) for x in out]


# 时钟被拨动的记录：没有硬件时钟的树莓派靠这些判断哪一段日志时间是假的
CLOCK_RE = re.compile(r"restored from recorded timestamp|System clock time unset|Initial clock synchronization|Contacted time server|"
                      r"Synchronized to time server|Time has been changed|Clock change detected|System clock w(?:rong|as stepped)|"
                      r"Selected source|step time server|adjust time server|fake-hwclock", re.I)
# 其中说明「已经联网校过时」的
SYNC_RE = re.compile(r"Initial clock synchronization|Synchronized to time server|System clock w(?:rong|as stepped)|Selected source|"
                     r"step time server|adjust time server", re.I)


def _span(sec: float) -> str:
    """秒数写成 +1 天 02:03:04 / -00:10:01。"""
    s = int(abs(sec))
    d, s = divmod(s, 86400)
    return ("+" if sec >= 0 else "-") + (f"{d} 天 " if d else "") + f"{s // 3600:02d}:{s % 3600 // 60:02d}:{s % 60:02d}"
# 只在日志和 journal 里找这些事件（配置、源码、许可证文本里的同名词不算）
EVENT_RE = re.compile(
    r"hostapd|dnsmasq|AP-STA-|AP-ENABLED|AP-DISABLED|IEEE 802\.11|EAPOL|WPA:|"
    r"DHCP(?:ACK|OFFER|REQUEST|DISCOVER|RELEASE|INFORM|NAK)|dhcpcd|dhclient|"
    r"\bssid\b|\bwlan\d|\bwlx[0-9a-f]+|\bmon\d|airbase|bettercap|mitmproxy|wifiphisher|airgeddon|eaphammer|"
    r"sslstrip|arpspoof|ettercap|"
    r"Time has been changed|timesyncd|Synchronized to time server|fake-hwclock|System clock|chronyd|ntpdate|"
    r"sudo:.*COMMAND=|new user: name=|useradd(?:\[\d+\])?:|"
    r"Accepted (?:password|publickey)|Failed password|Invalid user|"
    r"New USB device found|usb \d+-[\d.]+: (?:Product|Manufacturer|SerialNumber):|"
    # 开关机、硬件型号
    r"Linux version \d|Machine model:|Journal (?:started|stopped)|Startup finished in|System is (?:powering down|rebooting)|"
    r"Reached target .*(?:Power.?Off|Reboot|Shutdown|Halt)|reboot: (?:Power down|Restarting system)|"
    # 这台设备当客户端连别的网络、插 U 盘、图形界面和终端登录
    r"CTRL-EVENT-(?:CONNECTED|DISCONNECTED)|Trying to associate with|wpa_supplicant|"
    r"Activation: (?:starting connection|successful)|\bwl[px]\w+|\beth\d|Attached SCSI|logical blocks|usb-storage|"
    r"pam_unix\((?:sshd|login|lightdm|gdm[-\w]*|sddm|su|su-l|xrdp-sesman):session\): session (?:opened|closed)|"
    r"New session \S+ of user",
    re.I,
)
EVENT_KINDS = ("AP-STA-CONNECTED", "AP-STA-DISCONNECTED", "AP-ENABLED", "IEEE 802.11", "DHCPACK", "DHCPDISCOVER",
               "Time has been changed", "Synchronized to time server", "New USB device found",
               "Accepted password", "Accepted publickey", "Failed password", "Invalid user",
               "Linux version", "Journal started", "Journal stopped", "System is powering down", "System is rebooting",
               "CTRL-EVENT-CONNECTED", "session opened")
# 树莓派官方的网卡厂商前缀（板载有线/无线网卡）；外接 USB 网卡是别的厂商前缀
PI_OUI = ("b8:27:eb", "dc:a6:32", "e4:5f:01", "d8:3a:dd", "2c:cf:67", "28:cd:c1", "88:a2:9e")
# 启动分区（FAT）里和答题有关的文件：硬件配置、内核参数、首次开机时烧录工具写进去的主机名/用户/WiFi/时区
BOOT_NAMES = ("config.txt", "cmdline.txt", "issue.txt", "firstrun.sh", "user-data", "network-config", "meta-data",
              "userconf.txt", "userconf", "wpa_supplicant.conf", "custom.toml", "ssh", "ssh.txt")
SHADOW_ALG = {"1": "md5crypt（hashcat -m 500）", "5": "sha256crypt（hashcat -m 7400）", "6": "sha512crypt（hashcat -m 1800）",
              "y": "yescrypt（Debian/Kali 新版默认）", "gy": "gost-yescrypt", "7": "scrypt",
              "2a": "bcrypt", "2b": "bcrypt", "2y": "bcrypt"}
SNIFF_MAX = 8000  # 最多看这么多个"没有扩展名或扩展名不认识"的文件的文件头
MAC_EXT = {".txt", ".csv", ".tsv", ".log", ".conf", ".cfg", ".ini", ".json", ".yaml", ".yml", ".xml", ".lst",
           ".list", ".py", ".sh", ".rules", ""}
NOTABLE_PKGS = {
    "hostapd", "dnsmasq", "isc-dhcp-server", "udhcpd", "bettercap", "mitmproxy", "wifiphisher", "airgeddon",
    "aircrack-ng", "eaphammer", "hostapd-wpe", "wifipumpkin3", "fluxion", "kismet", "ettercap-graphical",
    "ettercap-text-only", "responder", "sslstrip", "dsniff", "macchanger", "tcpdump", "tshark", "wireshark",
    "apache2", "nginx", "lighttpd", "php", "mariadb-server", "default-mysql-server", "mysql-server", "sqlite3",
    "python3-flask", "nodejs", "openvpn", "wireguard", "tor", "proxychains4", "iptables", "nftables",
    "network-manager", "dhcpcd5", "openssh-server", "netcat-traditional", "ncat", "socat", "ngrok",
    "frp", "realvnc-vnc-server", "xrdp", "anydesk", "teamviewer",
}
TEXT_EXT = {".py", ".sh", ".txt", ".csv", ".tsv", ".json", ".log", ".conf", ".cfg", ".ini", ".yaml", ".yml",
            ".php", ".html", ".htm", ".js", ".css", ".md", ".xml", ".sql", ".service", ".rules", ".lst", ".list"}
DATA_EXT = {".db", ".sqlite", ".sqlite3", ".pcap", ".pcapng", ".cap", ".hccapx", ".22000", ".key", ".pem",
            ".crt", ".ovpn", ".xlsx", ".xls", ".docx", ".doc", ".pdf", ".zip", ".7z", ".rar", ".tar", ".gz",
            ".jpg", ".jpeg", ".png", ".bmp", ".gif", ".apk", ".flow", ".mitm", ".har",
            ".p12", ".cer", ".der", ".pub", ".netxml", ".kismet", ".realm", ".kdbx"}
SKIP_DIRS = {".cache", ".npm", ".cargo", ".rustup", ".gradle", ".m2", "node_modules", "__pycache__", ".git",
             "site-packages", "dist-packages", ".mozilla", ".BurpSuite", ".java", ".wine", ".vscode-server",
             ".trae-server", ".trae-aicc", ".cursor-server", ".windsurf-server", ".npminstall_tarball", ".sts4",
             ".pyenv", ".nvm", "venv", ".venv", ".gem", ".bundle"}
SKIPPED = []  # walk 时没展开的缓存目录，写进报告，需要时人工看
MAX_COPY = 50 * 1024 * 1024
TOTAL_COPY_CAP = 1500 * 1024 * 1024
USER_COPY_MAX = 3000


def utc(ts):
    try:
        return dt.datetime.fromtimestamp(float(ts), dt.timezone.utc)
    except Exception:  # noqa: BLE001
        return None


def fmt(d):
    if d is None:
        return "?"
    return f"{d.astimezone(dt.timezone.utc):%Y-%m-%d %H:%M:%S} UTC（北京 {d.astimezone(BJ):%Y-%m-%d %H:%M:%S}）"


def sniff(head: bytes) -> str:
    """按文件头认类型。Linux 上抓包、数据库、mitmproxy 流量、脚本、笔记常常没有扩展名，只看扩展名会漏。"""
    if head[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
        return "pcap"
    if head[:4] == b"\x0a\x0d\x0d\x0a":
        return "pcapng"
    if head[:16] == b"SQLite format 3\x00":
        return "sqlite"
    if re.match(rb"\d{2,8}:\d{1,2}:[a-z_]{2,20};", head):
        return "mitmproxy"
    if head[:2] == b"\x1f\x8b" or head[:4] == b"PK\x03\x04" or head[:6] in (b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07"):
        return "archive"
    if not head or b"\x00" in head or head[:4] == b"\x7fELF":
        return ""
    txt = head.decode("utf-8", "replace")
    ctrl = sum(1 for c in txt if c == "�" or (ord(c) < 32 and c not in "\t\n\r\x1b"))
    return "text" if ctrl * 50 <= len(txt) else ""


def epoch_guess(v):
    """整数像时间戳（秒/毫秒/微秒）就换算，不像返回 None。"""
    if not isinstance(v, int) or isinstance(v, bool):
        return None
    for div in (1, 1000, 1_000_000):
        if 946684800 <= v / div <= 4102444800:  # 2000 年到 2100 年
            return utc(v / div)
    return None


def sqlite_query(files: dict, main: str, sql=None, max_rows=300):
    """files = {文件名: 内容}（库和它的 -wal）。放到临时目录里查，不动拷出来的那份。
    sql 为空时返回 [(表名, 列名, 行)]，否则返回行列表；库坏了或表不存在返回 []。"""
    d = tempfile.mkdtemp(prefix="lf_")
    con = None
    try:
        for n, b in files.items():
            Path(d, n).write_bytes(b)
        con = sqlite3.connect(str(Path(d, main)))
        con.text_factory = lambda b: b.decode("utf-8", "replace")
        if sql:
            return con.execute(sql).fetchmany(max_rows)
        out = []
        for (tb,) in con.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchall():
            cur = con.execute(f'SELECT * FROM "{tb}"')
            out.append((tb, [c[0] for c in cur.description], cur.fetchmany(max_rows)))
        return out
    except Exception:  # noqa: BLE001
        return []
    finally:
        if con is not None:
            con.close()
        shutil.rmtree(d, ignore_errors=True)


class Img:
    def __init__(self, path):
        self.t = Target.open(path)
        self.base = self.t.fs
        if not self._p("/etc").exists():
            # 系统没认出来：在各个文件系统里找带 /etc/os-release 的那个当根
            for f in self.t.filesystems:
                try:
                    if f.path("/etc/os-release").exists() or f.path("/etc/passwd").exists():
                        self.base = f
                        break
                except Exception:  # noqa: BLE001
                    continue

    def _p(self, p):
        return self.base.path(p)

    def p(self, p):
        return self._p(p)

    def exists(self, p):
        try:
            return self._p(p).exists()
        except Exception:  # noqa: BLE001
            return False

    def read(self, p, limit=None):
        try:
            data = self._p(p).read_bytes()
        except Exception:  # noqa: BLE001
            return None
        if limit:
            data = data[:limit]
        return data

    def text(self, p, limit=None):
        b = self.read(p, limit)
        return None if b is None else b.decode("utf-8", "replace")

    def ls(self, p):
        try:
            return sorted(self._p(p).iterdir(), key=lambda x: x.name)
        except Exception:  # noqa: BLE001
            return []

    def head(self, p, n=4096):
        try:
            with self._p(p).open("rb") as fh:
                return fh.read(n)
        except Exception:  # noqa: BLE001
            return b""

    def boot_fs(self):
        """树莓派的启动分区：根目录有 config.txt 或 cmdline.txt 的文件系统，返回 [(序号, 文件系统)]。
        树莓派系统的 fstab 用 PARTUUID=（Kali 用 LABEL=）指它，dissect 两种都不会把 FAT 挂到 /boot/firmware，
        所以不能只看合并后的根目录，要直接到各个文件系统里找。"""
        out = []
        for i, f in enumerate(self.t.filesystems):
            try:
                if f.path("/config.txt").exists() or f.path("/cmdline.txt").exists():
                    out.append((i, f))
            except Exception:  # noqa: BLE001
                continue
        return out

    def walk(self, p, max_entries=20000, max_depth=8):
        """不跟随符号链接，跳过缓存目录。产出 (路径字符串, stat 或 None, 是否目录)。"""
        out = []
        stack = [(self._p(p), 0)]
        while stack and len(out) < max_entries:
            cur, depth = stack.pop()
            try:
                kids = list(cur.iterdir())
            except Exception:  # noqa: BLE001
                continue
            for k in kids:
                try:
                    if k.is_symlink():
                        out.append((str(k), None, False))
                        continue
                    isdir = k.is_dir()
                except Exception:  # noqa: BLE001
                    continue
                st = None
                try:
                    st = k.stat()
                except Exception:  # noqa: BLE001
                    pass
                out.append((str(k), st, isdir))
                if isdir and depth < max_depth:
                    if k.name in SKIP_DIRS:
                        SKIPPED.append(str(k))
                    else:
                        stack.append((k, depth + 1))
                if len(out) >= max_entries:
                    break
        return out


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    args = sys.argv[1:]
    if not args or args[0] in ("-h", "--help"):
        print(__doc__)
        return 1

    def opt(flag, default=None):
        if flag in args:
            i = args.index(flag)
            v = args[i + 1]
            del args[i:i + 2]
            return v
        return default

    name = opt("--name")
    out_dir = opt("--out")
    no_copy = "--no-copy" in args
    args = [a for a in args if a != "--no-copy"]
    image = args[0]
    name = name or re.sub(r"[^\w\-.]+", "_", Path(image).stem)[:40]
    out = Path(out_dir) if out_dir else ROOT / "case" / name / "linux"
    files_dir = out / "files"
    out.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    img = Img(image)
    t = img.t
    md = []  # facts.md 内容
    summary = []  # 屏幕摘要
    copied = {"bytes": 0, "n": 0}
    events = []  # (source, lineno, text)
    macs = OrderedDict()  # mac -> [count, first_source, first_text]

    def H(title):
        md.append(f"\n## {title}\n")

    def copy_bytes(src_path, data):
        if no_copy or data is None:
            return None
        if copied["bytes"] + len(data) > TOTAL_COPY_CAP:
            return None
        rel = src_path.lstrip("/").replace(":", "_")
        dst = files_dir / rel
        try:
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(data)
        except Exception:  # noqa: BLE001
            return None
        copied["bytes"] += len(data)
        copied["n"] += 1
        return dst

    def scan_text(source, text, ev=False):
        """MAC 地址到处都收；事件（ev=True）只从日志里收。"""
        for i, line in enumerate(text.splitlines(), 1):
            if ev and EVENT_RE.search(line):
                events.append((source, i, line.strip()[:400]))
            for m in find_macs(line):
                k = m.lower()
                if k in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
                    continue
                if k not in macs:
                    macs[k] = [0, f"{source}:{i}", line.strip()[:200]]
                macs[k][0] += 1

    def show_file(p, max_lines=120, strip_comments=True, scan=True):
        txt = img.text(p, limit=MAX_COPY)
        if txt is None:
            return False
        copy_bytes(p, txt.encode("utf-8"))
        lines = [l for l in txt.splitlines() if l.strip() and not (strip_comments and l.lstrip().startswith("#"))]
        md.append(f"\n### {p}（{len(txt)} 字节，有效行 {len(lines)}）\n```")
        md.extend(l[:300] for l in lines[:max_lines])
        if len(lines) > max_lines:
            md.append(f"...（其余 {len(lines) - max_lines} 行见 files/{p.lstrip('/')}）")
        md.append("```")
        if scan:
            scan_text(p, txt)
        return True

    def show_bytes(label, data, copy_as, max_lines=80):
        """和 show_file 一样，但内容已经在手里（启动分区的文件不在合并后的根目录下）。注释行也留着。"""
        txt = data.decode("utf-8", "replace")
        copy_bytes(copy_as, data)
        lines = [l for l in txt.splitlines() if l.strip()]
        md.append(f"\n### {label}（{len(data)} 字节，有效行 {len(lines)}）\n```")
        md.extend(l[:300] for l in lines[:max_lines])
        if len(lines) > max_lines:
            md.append(f"...（其余 {len(lines) - max_lines} 行见 files/{copy_as.lstrip('/')}）")
        md.append("```")
        scan_text(label, txt)

    # ---------- 1. 系统 ----------
    H("1. 系统")
    osrel = img.text("/etc/os-release") or ""
    pretty = re.search(r'^PRETTY_NAME="?([^"\n]+)', osrel, re.M)
    hostname = (img.text("/etc/hostname") or "").strip()
    tz = (img.text("/etc/timezone") or "").strip()
    try:
        lt = img.p("/etc/localtime")
        lt_target = str(lt.readlink()) if lt.is_symlink() else "(不是链接)"
    except Exception:  # noqa: BLE001
        lt_target = "?"
    # 系统实际生效的是 /etc/localtime（glibc 读它）；/etc/timezone 只是 Debian 系的记录，可能没同步
    lt_zone = lt_target.split("zoneinfo/", 1)[1] if "zoneinfo/" in lt_target else ""
    if not lt_zone:
        raw_lt = img.read("/etc/localtime") or b""
        if raw_lt.startswith(b"TZif"):
            tail = raw_lt.rstrip(b"\n").rsplit(b"\n", 1)[-1].decode("ascii", "replace")
            lt_zone = f"(TZif 文件，POSIX 规则 {tail}；如 CST-8 = UTC+8)"
    eff_tz = lt_zone or tz or "?"
    tz_note = ""
    if lt_zone and tz and not lt_zone.startswith("(") and lt_zone != tz:
        tz_note = f"⚠ /etc/timezone={tz} 与 /etc/localtime→{lt_zone} 不一致：系统实际按 /etc/localtime（{lt_zone}）记本地时间"
    fhc = (img.text("/etc/fake-hwclock.data") or "").strip()
    rpi_issue = (img.text("/etc/rpi-issue") or img.text("/boot/issue.txt") or img.text("/boot/firmware/issue.txt") or "").strip()
    machine_id = (img.text("/etc/machine-id") or "").strip()
    sys_rows = [
        ("dissect 识别", f"os={getattr(t, 'os', '?')} hostname={_safe(lambda: t.hostname)} version={_safe(lambda: t.version)}"),
        ("os-release", pretty.group(1) if pretty else "(无)"),
        ("/etc/hostname", hostname or "(无)"),
        ("/etc/timezone", tz or "(无)"),
        ("/etc/localtime →", lt_target),
        ("fake-hwclock.data（最后一次保存的时间，UTC）", fhc or "(无：不是树莓派系统或没装 fake-hwclock)"),
        ("树莓派镜像信息 rpi-issue", rpi_issue.replace("\n", " ")[:200] or "(无)"),
        ("machine-id", machine_id or "(无)"),
        ("分区/文件系统", _safe(lambda: ", ".join(f"{v.name}:{v.size}" for v in t.volumes)) + " | " + _safe(lambda: ", ".join(str(f.__type__) for f in t.filesystems))),
    ]
    for k, v in sys_rows:
        md.append(f"- {k}：{v}")
    summary.append(f"系统：{pretty.group(1) if pretty else '?'}；主机名 {hostname or '?'}；生效时区 {eff_tz}" + (f"；{tz_note}" if tz_note else ""))
    if fhc:
        summary.append(f"fake-hwclock 最后保存：{fhc}（UTC）——树莓派无硬件时钟，校时前日志时间可能不准")
    clock_at = len(summary)  # 树莓派的「时钟/开机」摘要行最后插在这里：案件地图只抄摘要的前几行，这条要靠前
    kernels = sorted({x.name for d in ("/lib/modules", "/usr/lib/modules") for x in img.ls(d)})
    md.append(f"- 内核版本（/lib/modules 下的目录名；实际启动的是哪个看 journal 的 Linux version 行）：{', '.join(kernels) or '(无)'}")
    for p in ("/etc/os-release", "/etc/debian_version", "/etc/issue"):
        if img.exists(p):
            show_file(p, max_lines=30, strip_comments=False, scan=False)
    boot_seen = False
    for p in ("/boot/config.txt", "/boot/firmware/config.txt", "/boot/cmdline.txt", "/boot/firmware/cmdline.txt", "/etc/fstab"):
        if img.exists(p):
            boot_seen = boot_seen or p.startswith("/boot")
            show_file(p, max_lines=60, scan=False)
    # 树莓派启动分区：没被挂到 /boot 下时（fstab 用 PARTUUID=/LABEL=），直接从那个文件系统读
    if not boot_seen:
        for bi, bfs in img.boot_fs():
            got = []
            md.append(f"\n### 启动分区（镜像里第 {bi} 个文件系统，{getattr(bfs, '__type__', '?')}；系统里挂在 /boot/firmware 或 /boot。"
                      "FAT 的时间不带时区，下面按原值显示：树莓派自己写的文件是 UTC（Linux 内核时区默认为 0），"
                      "在 Windows/Mac 电脑上写的（烧录、插卡时生成的 System Volume Information）是那台电脑的本地时间。"
                      "固件文件 .dtb/.dat/.elf/.bin/.img、overlays 目录和它们的 .bak 备份没列）")
            try:
                for e in sorted(bfs.path("/").iterdir(), key=lambda x: x.name.lower()):
                    low = e.name.lower()
                    low = low[:-4] if low.endswith(".bak") else low
                    if low.endswith((".dtb", ".dat", ".elf", ".bin", ".img", ".dtbo")) or low == "overlays":
                        continue
                    st = _safe(lambda: f"{e.stat().st_size} 字节  修改 {dt.datetime.fromtimestamp(e.stat().st_mtime, dt.timezone.utc):%Y-%m-%d %H:%M:%S}")
                    md.append(f"- {e.name}{'/' if _safe(e.is_dir) == 'True' else ''}  {st}")
            except Exception:  # noqa: BLE001
                pass
            for n in BOOT_NAMES:
                try:
                    data = bfs.path("/" + n).read_bytes()
                except Exception:  # noqa: BLE001
                    continue
                got.append(n)
                show_bytes(f"启动分区:/{n}", data[:MAX_COPY], f"/boot_fs{bi}/{n}")
            summary.append(f"启动分区（第 {bi} 个文件系统）：{', '.join(got) or '没有认识的配置文件'}"
                           + ("；⚠ 有首次开机配置（firstrun.sh / user-data / userconf / wpa_supplicant.conf）：里面有主机名、用户、WiFi"
                              if set(got) & {"firstrun.sh", "user-data", "network-config", "userconf.txt", "userconf", "wpa_supplicant.conf", "custom.toml"} else ""))

    # ---------- 2. 用户 ----------
    H("2. 用户（有登录 shell 的）")
    users = []
    for line in (img.text("/etc/passwd") or "").splitlines():
        f = line.split(":")
        if len(f) >= 7 and not f[6].endswith(("nologin", "false", "sync")):
            users.append((f[0], f[2], f[5], f[6]))
            md.append(f"- {f[0]} uid={f[2]} home={f[5]} shell={f[6]}")
    sudo = [l for l in (img.text("/etc/group") or "").splitlines() if l.startswith(("sudo:", "wheel:", "adm:"))]
    md.extend(f"- 组：{l}" for l in sudo)
    for p in ("/etc/passwd", "/etc/group", "/etc/shadow"):
        copy_bytes(p, img.read(p, limit=MAX_COPY))
    for line in (img.text("/etc/shadow") or "").splitlines():  # 有密码哈希的账号：算法、最后改密码的日期
        f = line.split(":")
        h = f[1].lstrip("!") if len(f) >= 3 else ""
        if len(h) < 4 or h.startswith("*"):
            continue
        am = re.match(r"\$([0-9a-z]+)\$", h)
        chg = f"{dt.date(1970, 1, 1) + dt.timedelta(days=int(f[2]))}（第 {f[2]} 天，UTC 日期）" if f[2].isdigit() else "?"
        md.append(f"- shadow：{f[0]}  算法 {SHADOW_ALG.get(am.group(1), '$' + am.group(1) + '$') if am else 'DES 或其他'}"
                  + ("  已锁定（哈希前有 !）" if f[1].startswith("!") else "") + f"  最后改密码 {chg}  哈希 {h}")
    summary.append("用户：" + ", ".join(f"{u[0]}({u[1]})" for u in users))
    homes = sorted({u[2] for u in users if u[2] and u[2] != "/"} | {"/root"})

    # ---------- 3. 热点 / DHCP / DNS / 网络配置 ----------
    H("3. 热点、DHCP、DNS、网络配置")
    cfg_paths = []
    for d in ("/etc/hostapd", "/etc/dnsmasq.d", "/etc/NetworkManager/system-connections", "/etc/wpa_supplicant",
              "/etc/network/interfaces.d", "/etc/iptables", "/etc/dhcp", "/etc/netplan", "/etc/sysctl.d",
              "/etc/sudoers.d",
              # 现成的热点/钓鱼工具和别的联网方式各自的配置目录
              "/etc/raspap", "/etc/raspap/hostapd", "/etc/raspap/networking", "/etc/hostapd-wpe", "/etc/hostapd-mana",
              "/etc/nodogsplash", "/etc/opennds", "/etc/systemd/network", "/etc/NetworkManager/conf.d",
              "/etc/NetworkManager/dnsmasq.d", "/etc/NetworkManager/dnsmasq-shared.d", "/var/lib/iwd", "/etc/bettercap"):
        cfg_paths += [str(x) for x in img.ls(d) if not str(x).endswith("/") and _safe(x.is_dir) != "True"]
    cfg_paths += ["/etc/NetworkManager/NetworkManager.conf", "/etc/default/dnsmasq", "/etc/default/isc-dhcp-server",
                  "/etc/create_ap.conf", "/etc/udhcpd.conf", "/etc/ettercap/etter.dns", "/etc/proxychains4.conf"]
    cfg_paths += ["/etc/hostapd.conf", "/etc/default/hostapd", "/etc/dnsmasq.conf", "/etc/network/interfaces",
                  "/etc/dhcpcd.conf", "/etc/nftables.conf", "/etc/sysctl.conf", "/etc/resolv.conf", "/etc/hosts",
                  "/etc/rc.local", "/etc/udev/rules.d/70-persistent-net.rules",
                  "/etc/environment", "/etc/ld.so.preload", "/etc/sudoers",
                  "/var/lib/NetworkManager/seen-bssids", "/var/lib/NetworkManager/timestamps"]
    # /etc 下改了名的备份配置（hostapd.conf.bak、dnsmasq.conf.orig、dhcpcd.conf.old、wpa_supplicant.conf~ 等）
    for x in img.ls("/etc"):
        try:
            if x.name.startswith(("hostapd", "dnsmasq", "dhcpcd.conf", "wpa_supplicant")) and not x.is_dir():
                cfg_paths.append(str(x))
        except Exception:  # noqa: BLE001
            continue
    # 家目录 / opt / srv 里自带的热点配置（很多钓鱼工具把配置放在自己的目录）
    hunted = []
    for base in homes + ["/opt", "/srv", "/usr/local", "/tmp", "/var/tmp"]:
        for path, st, isdir in img.walk(base, max_entries=40000, max_depth=7):
            n = path.rsplit("/", 1)[-1].lower()
            if not isdir and (("hostapd" in n or "dnsmasq" in n or "dhcpd" in n or n.endswith(".cap") or "captive" in n)
                              and (n.endswith((".conf", ".cfg", ".txt", ".ini")) or "." not in n)):
                hunted.append(path)
            elif (not isdir and n.endswith(".cap") and st is not None and st.st_size <= 200_000
                  and "/usr/share/" not in path and sniff(img.head(path)) == "text"):
                hunted.append(path)  # bettercap 的 caplet 脚本（.cap 也可能是抓包，按文件头分开）
    seen_cfg = set()
    custom_leases = []  # dnsmasq 配置里 dhcp-leasefile= 指到的自定义租约文件
    ssids, cfg_hits = [], 0
    for p in cfg_paths + hunted:
        if p in seen_cfg or not img.exists(p):
            continue
        seen_cfg.add(p)
        if show_file(p):
            cfg_hits += 1
            txt = img.text(p, limit=2_000_000) or ""
            for m in re.finditer(r"^\s*(wpa_key_mgmt|driver|country_code|ignore_broadcast_ssid|dhcp-leasefile|log-facility|"
                                 r"conf-dir|dhcp-host|psk|key-mgmt|key_mgmt|country|method|band|interface-name|id|type|address1|"
                                 r"Passphrase|PreSharedKey|"
                                 r"ssid|bssid|interface|channel|hw_mode|wpa_passphrase|wpa|auth_algs|"
                                 r"address|dhcp-range|dhcp-option|server|listen-address|mac-address|cloned-mac-address|mode)\s*=\s*(.+)$",
                                 txt, re.M | re.I):
                ssids.append(f"{p}: {m.group(1)}={m.group(2).strip()[:120]}")
            custom_leases += re.findall(r"^\s*dhcp-leasefile\s*=\s*(/\S+)", txt, re.M)
    if ssids:
        md.append("\n### 关键配置项汇总\n" + "\n".join(f"- {s}" for s in ssids))
    summary.append(f"网络/热点配置文件 {cfg_hits} 个" + ("；关键项：" + "；".join(s.split(": ", 1)[1] for s in ssids[:12]) if ssids else "（没找到 hostapd/dnsmasq 配置）"))

    # ---------- 4. DHCP 租约 ----------
    H("4. DHCP 租约（谁连过这台设备开的网络）")
    lease_files = []
    for d in ("/var/lib/misc", "/var/lib/dhcp", "/var/lib/NetworkManager", "/var/lib/dhcpcd", "/var/lib/dnsmasq"):
        lease_files += [str(x) for x in img.ls(d) if "lease" in x.name.lower()]
    for p in custom_leases:  # 读不到的路径在下面的循环里会被跳过（img.text 返回 None）
        if p not in lease_files:
            lease_files.append(p)
    lease_rows = []
    for p in lease_files:
        txt = img.text(p, limit=MAX_COPY)
        if txt is None:
            continue
        copy_bytes(p, txt.encode("utf-8"))
        scan_text(p, txt)
        md.append(f"\n### {p}")
        for line in txt.splitlines():
            f = line.split()
            if len(f) >= 4 and f[0].isdigit() and MAC_RE.fullmatch(f[1] or ""):
                exp = utc(int(f[0])) if int(f[0]) > 0 else None
                lease_rows.append((p, f[1].lower(), f[2], f[3], fmt(exp) if exp else "永久"))
                md.append(f"- MAC {f[1]}  IP {f[2]}  主机名 {f[3]}  到期 {fmt(exp) if exp else '永久'}")
            elif line.strip():
                md.append(f"    {line[:200]}")
    summary.append(f"DHCP 租约：{len(lease_rows)} 条" + ("（" + "；".join(f"{r[1]}→{r[2]} {r[3]}" for r in lease_rows[:6]) + "）" if lease_rows else ""))

    # ---------- 5. 服务、自启动、计划任务 ----------
    H("5. 服务、自启动、计划任务")
    wants = []
    for d in img.ls("/etc/systemd/system"):
        if d.name.endswith(".wants"):
            wants += [f"{d.name}: {x.name}" for x in img.ls(str(d))]
    md.extend(f"- 已启用 {w}" for w in wants)
    custom_units = [str(x) for x in img.ls("/etc/systemd/system") if x.name.endswith((".service", ".timer"))]
    for p in custom_units:
        show_file(p, max_lines=40)
    for p in ["/etc/crontab"] + [str(x) for x in img.ls("/etc/cron.d")] + [str(x) for x in img.ls("/var/spool/cron/crontabs")]:
        if img.exists(p):
            show_file(p, max_lines=40)
    for h in homes:  # 用户自己的自启动：桌面登录后自动运行的程序、用户级 systemd 服务
        for d in (f"{h}/.config/autostart", f"{h}/.config/systemd/user"):
            for x in img.ls(d):
                if x.name.endswith((".desktop", ".service", ".timer")):
                    show_file(str(x), max_lines=30)
    interesting_units = [w for w in wants if re.search(r"hostapd|dnsmasq|dhcp|bettercap|mitm|apache|nginx|lighttpd|ssh|vnc|php|mysql|maria", w, re.I)]
    summary.append("自启动服务（相关）：" + (", ".join(w.split(": ")[1] for w in interesting_units) or "无") + f"；自建 unit {len(custom_units)} 个")

    # ---------- 6. 历史命令 ----------
    H("6. 历史命令（全文在 files/ 下）")
    hist_names = (".bash_history", ".zsh_history", ".python_history", ".mysql_history", ".sqlite_history", ".psql_history",
                  ".node_repl_history", ".viminfo", ".lesshst", ".wget-hsts",
                  ".zhistory", ".histfile", ".local/share/fish/fish_history", "bettercap.history", ".msf4/history",
                  ".local/share/recently-used.xbel")  # 最后一个是图形界面"最近打开的文件"（路径、时间、用哪个程序开的）
    hist_summary = []
    for h in homes:
        for n in hist_names:
            p = f"{h}/{n}"
            raw = img.read(p, limit=MAX_COPY)
            if raw is None:
                continue
            copy_bytes(p, raw)
            txt = raw.decode("utf-8", "replace")
            lines = []
            for line in txt.splitlines():
                m = re.match(r"^: (\d{9,10}):\d+;(.*)$", line)  # zsh 扩展格式 ": 时间戳:耗时;命令"
                if m:
                    lines.append(f"[{fmt(utc(int(m.group(1))))}] {m.group(2)}")
                elif line.startswith("#") and line[1:].strip().isdigit() and n == ".bash_history":
                    lines.append(f"[{fmt(utc(int(line[1:].strip())))}]")
                else:
                    lines.append(line)
            scan_text(p, txt)
            md.append(f"\n### {p}（{len(lines)} 行）\n```")
            md.extend(l[:400] for l in lines[:400])
            if len(lines) > 400:
                md.append(f"...（其余 {len(lines) - 400} 行见 files{p}）")
            md.append("```")
            hist_summary.append(f"{p} {len(lines)} 行")
    summary.append("历史命令：" + ("；".join(hist_summary) if hist_summary else "无"))
    # 图形界面的回收站：删了什么、原来在哪、什么时候删的（文件本身在 Trash/files/ 下，第 9 节会拷）
    trash_n = 0
    for h in homes:
        infos = [x for x in img.ls(f"{h}/.local/share/Trash/info") if x.name.endswith(".trashinfo")]
        if not infos:
            continue
        md.append(f"\n### {h}/.local/share/Trash（回收站 {len(infos)} 项；DeletionDate 是设备本地时间）")
        for x in infos[:300]:
            txt = img.text(str(x), limit=8000) or ""
            copy_bytes(str(x), txt.encode("utf-8"))
            pm = re.search(r"^Path=(.*)$", txt, re.M)
            dm = re.search(r"^DeletionDate=(.*)$", txt, re.M)
            md.append(f"- {x.name[:-10]}  原路径 {unquote(pm.group(1).strip()) if pm else '?'}  删除时间 {dm.group(1).strip() if dm else '?'}")
            trash_n += 1
    if trash_n:
        summary.append(f"回收站：{trash_n} 项（第 6 节末尾有原路径和删除时间）")

    # ---------- 7. 软件包与安装记录 ----------
    H("7. 软件包与安装记录")
    status = img.text("/var/lib/dpkg/status", limit=80_000_000) or ""
    pk_inst = {}
    for block in status.split("\n\n"):
        pm = re.search(r"^Package: (.+)$", block, re.M)
        sm = re.search(r"^Status: (.+)$", block, re.M)
        vm = re.search(r"^Version: (.+)$", block, re.M)
        if pm and sm and "installed" in sm.group(1) and "not-installed" not in sm.group(1):
            pk_inst[pm.group(1).strip()] = vm.group(1).strip() if vm else "?"
    notable = sorted(p for p in pk_inst if p in NOTABLE_PKGS or p.startswith(("php", "python3-scapy")))
    md.append(f"- dpkg 已安装 {len(pk_inst)} 个包")
    md.append("- 值得注意的包：" + (", ".join(f"{p} {pk_inst[p]}" for p in notable) or "无"))
    apt_lines = []
    for p in ["/var/log/apt/history.log"] + [str(x) for x in img.ls("/var/log/apt") if x.name.startswith("history.log.") and x.name.endswith(".gz")]:
        raw = img.read(p, limit=MAX_COPY)
        if raw is None:
            continue
        if p.endswith(".gz"):
            try:
                raw = gzip.decompress(raw)
            except Exception:  # noqa: BLE001
                continue
        copy_bytes(p[:-3] if p.endswith(".gz") else p, raw)
        for line in raw.decode("utf-8", "replace").splitlines():
            if line.startswith(("Start-Date", "Commandline", "Requested-By")):
                apt_lines.append(line)
    md.append("\n### apt 安装记录（Start-Date 是设备本地时间）\n```")
    md.extend(apt_lines[-300:])
    md.append("```")
    summary.append(f"软件包：{len(pk_inst)} 个；值得注意：{', '.join(notable[:25]) or '无'}；apt 记录 {sum(1 for l in apt_lines if l.startswith('Commandline'))} 条命令")

    # ---------- 8. 网站与 SSH ----------
    H("8. 网站目录、Web 配置、SSH")
    web_files = []
    for base in ("/var/www", "/srv/www", "/usr/share/nginx/html"):
        for path, st, isdir in img.walk(base, max_entries=5000, max_depth=8):
            if isdir or st is None:
                continue
            web_files.append((path, st.st_size, fmt(utc(st.st_mtime))))
            ext = Path(path).suffix.lower()
            if (ext in TEXT_EXT or ext in DATA_EXT) and st.st_size <= MAX_COPY:
                data = img.read(path)
                copy_bytes(path, data)
                if ext in MAC_EXT and data:
                    scan_text(path, data.decode("utf-8", "replace"))
    md.extend(f"- {p}  {s} 字节  修改 {m}" for p, s, m in web_files[:400])
    for d in ("/etc/apache2/sites-enabled", "/etc/nginx/sites-enabled", "/etc/lighttpd"):
        for x in img.ls(d):
            show_file(str(x), max_lines=60)
    for p in ("/etc/ssh/sshd_config",):
        if img.exists(p):
            show_file(p, max_lines=40)
    for h in homes:
        for n in ("authorized_keys", "known_hosts", "config"):
            p = f"{h}/.ssh/{n}"
            if img.exists(p):
                show_file(p, max_lines=40)
    summary.append(f"网站文件 {len(web_files)} 个" + (f"（如 {', '.join(p for p, _, _ in web_files[:5])}）" if web_files else ""))

    # ---------- 9. 用户文件清单 ----------
    H("9. 用户文件清单（家目录、/opt、/srv、/tmp；按修改时间倒序，最多 600 条；完整清单 user_files.tsv）")
    ufiles = []
    for base in homes + ["/opt", "/srv", "/tmp", "/var/tmp", "/media", "/mnt"]:
        for path, st, isdir in img.walk(base, max_entries=40000, max_depth=8):
            if isdir or st is None:
                continue
            ufiles.append((path, st.st_size, st.st_mtime))
    ufiles.sort(key=lambda r: r[2], reverse=True)
    with open(out / "user_files.tsv", "w", encoding="utf-8", errors="replace") as fh:
        fh.write("path\tsize\tmtime_utc\n")
        for p, s, m in ufiles:
            fh.write(f"{p}\t{s}\t{fmt(utc(m))}\n")
    md.extend(f"- {fmt(utc(m))}  {s:>10}  {p}" for p, s, m in ufiles[:600])
    # 没有扩展名或扩展名不认识的文件按文件头认：抓包、数据库、mitmproxy 流量、压缩包照数据类拷，2 MB 以内的文本（脚本、笔记、.zshrc）也拷
    sniffed = {}
    n_sniff = 0
    for p, s, m in ufiles:  # 已按修改时间倒序，名额先给新文件
        ext = Path(p).suffix.lower()
        if ext in TEXT_EXT or ext in DATA_EXT or not (0 < s <= MAX_COPY) or n_sniff >= SNIFF_MAX:
            continue
        n_sniff += 1
        k = sniff(img.head(p))
        if k in ("pcap", "pcapng", "sqlite", "mitmproxy", "archive") or (k == "text" and s <= 2 * 1024 * 1024):
            sniffed[p] = k

    def is_data(p):
        return Path(p).suffix.lower() in DATA_EXT or sniffed.get(p, "text") != "text"

    # 拷贝优先级：数据类（库、抓包、表格、压缩包…）在前，其余文本按修改时间倒序；最多 USER_COPY_MAX 个
    cand = [(p, s, m) for p, s, m in ufiles
            if (Path(p).suffix.lower() in TEXT_EXT or Path(p).suffix.lower() in DATA_EXT or p in sniffed) and s <= MAX_COPY]
    cand.sort(key=lambda r: (not is_data(r[0]), -r[2]))
    n_copy = 0
    for p, s, m in cand[:USER_COPY_MAX]:
        ext = Path(p).suffix.lower()
        data = img.read(p)
        if copy_bytes(p, data):
            n_copy += 1
            if ext in MAC_EXT and data and s <= 2 * 1024 * 1024:
                scan_text(p, data.decode("utf-8", "replace"))
    if len(cand) > USER_COPY_MAX:
        md.append(f"- 候选文件 {len(cand)} 个，只拷了前 {USER_COPY_MAX} 个（数据类优先，其余按修改时间倒序）；其余用 target-fs 按需取")
    caps = [p for p, _, _ in ufiles if Path(p).suffix.lower() in (".pcap", ".pcapng", ".cap", ".hccapx", ".22000", ".csv", ".db", ".sqlite", ".sqlite3", ".flow", ".mitm", ".har")]
    odd = [f"{p}〔文件头是 {k}〕" for p, k in sniffed.items() if k != "text"]
    if odd:
        md.append("\n### 没有扩展名（或扩展名不认识）但文件头是抓包/数据库/流量/压缩包的文件\n" + "\n".join(f"- {x}" for x in odd[:200]))
    summary.append(f"用户文件 {len(ufiles)} 个（已拷出 {n_copy} 个文本/数据文件）；抓包/表格/数据库类：{', '.join((odd + caps)[:12]) or '无'}")

    # 浏览器：.mozilla 在上面的清单里被当缓存目录跳过，这里单独把历史库拷出来并列出最近的访问
    hist_rows = []  # (时间, 浏览器, 配置目录, 网址, 标题)
    for h in homes:
        profs = []
        for base in (f"{h}/.mozilla/firefox", f"{h}/.mozilla/firefox-esr", f"{h}/snap/firefox/common/.mozilla/firefox"):
            profs += [("firefox", str(x)) for x in img.ls(base) if img.exists(f"{x}/places.sqlite")]
        for base in (f"{h}/.config/chromium", f"{h}/.config/google-chrome", f"{h}/snap/chromium/common/chromium",
                     f"{h}/.config/BraveSoftware/Brave-Browser", f"{h}/.config/microsoft-edge"):
            profs += [("chromium", str(x)) for x in img.ls(base) if img.exists(f"{x}/History")]
        for kind, prof in profs:
            names = (("places.sqlite", "formhistory.sqlite", "cookies.sqlite", "logins.json", "key4.db", "prefs.js")
                     if kind == "firefox" else ("History", "Bookmarks", "Login Data", "Web Data", "Preferences"))
            got = {}
            for n in names:
                for suf in ("", "-wal"):
                    data = img.read(f"{prof}/{n}{suf}")
                    if data is not None and len(data) <= 4 * MAX_COPY:
                        got[n + suf] = data
                        copy_bytes(f"{prof}/{n}{suf}", data)
            main = names[0]
            if main not in got:
                continue
            files = {k: v for k, v in got.items() if k in (main, main + "-wal")}
            if kind == "firefox":
                rows = sqlite_query(files, main, "SELECT v.visit_date, p.url, COALESCE(p.title,'') FROM moz_historyvisits v "
                                    "JOIN moz_places p ON p.id = v.place_id ORDER BY v.visit_date DESC", 20000)
                hist_rows += [(utc(r[0] / 1e6) if r[0] else None, kind, prof, r[1], r[2]) for r in rows]
            else:
                rows = sqlite_query(files, main, "SELECT v.visit_time, u.url, COALESCE(u.title,'') FROM visits v "
                                    "JOIN urls u ON u.id = v.url ORDER BY v.visit_time DESC", 20000)
                hist_rows += [(utc(r[0] / 1e6 - 11644473600) if r[0] else None, kind, prof, r[1], r[2]) for r in rows]
            md.append(f"\n### 浏览器 {kind}：{prof}（已拷到 files/ 下：{', '.join(got)}；历史 {len(rows)} 条，全量见 browser_history.tsv）")
            if kind == "chromium":
                for r in sqlite_query(files, main, "SELECT start_time, target_path, tab_url, total_bytes FROM downloads "
                                      "ORDER BY start_time DESC", 300):
                    md.append(f"- 下载：{fmt(utc(r[0] / 1e6 - 11644473600)) if r[0] else '?'}  {r[1]}  来自 {r[2]}  {r[3]} 字节")
    if hist_rows:
        hist_rows.sort(key=lambda r: r[0] or utc(0), reverse=True)
        with open(out / "browser_history.tsv", "w", encoding="utf-8", errors="replace") as fh:
            fh.write("time\tbrowser\tprofile\turl\ttitle\n")
            for r in hist_rows:
                fh.write(f"{fmt(r[0])}\t{r[1]}\t{r[2]}\t{r[3]}\t{' '.join(str(r[4]).split())}\n")
        md.append("\n### 浏览器最近访问（最多 150 条）")
        md.extend(f"- {fmt(r[0])}  {r[3][:200]}  {str(r[4])[:80]}" for r in hist_rows[:150])
        summary.append(f"浏览器历史 {len(hist_rows)} 条（browser_history.tsv；最近：{'；'.join(r[3][:60] for r in hist_rows[:3])}）")

    # ---------- 10. 日志 ----------
    H("10. 日志（/var/log 文本日志已拷出，.gz 已解压；journal 导出为 files/journal.tsv）")
    log_rows = []
    login_files = []  # wtmp/btmp（含轮转的 .1、-日期、.gz）：拷出原文件，本节末尾用 tools/wtmp.py 自动判断结构再解
    for path, st, isdir in img.walk("/var/log", max_entries=5000, max_depth=4):
        if isdir or st is None or st.st_size > MAX_COPY or path.endswith(("/lastlog", "/faillog")):
            continue
        is_login = bool(re.search(r"/(?:wtmp|btmp|utmp)(?:[.-]\d+)?(?:\.gz)?$", path))
        is_bin = is_login or "/journal/" in path
        raw = img.read(path)
        if raw is None:
            continue
        name = path
        if path.endswith(".gz"):
            try:
                raw = gzip.decompress(raw)
                name = path[:-3]
            except Exception:  # noqa: BLE001
                pass
        if is_bin:
            if is_login:
                copy_bytes(name, raw)
                login_files.append((name, raw))
            log_rows.append((path, st.st_size, fmt(utc(st.st_mtime)),
                             "二进制登录记录（本节末尾有 tools/wtmp.py 的结果）" if is_login else "二进制（用 dissect 插件解析）"))
            continue
        copy_bytes(name, raw)
        txt = raw.decode("utf-8", "replace")
        scan_text(name, txt, ev=True)
        lines = txt.splitlines()
        first = lines[0][:80] if lines else ""
        last = lines[-1][:80] if lines else ""
        log_rows.append((path, st.st_size, fmt(utc(st.st_mtime)), f"{len(lines)} 行；首行 {first!r}；末行 {last!r}"))
    md.extend(f"- {p}  {s} 字节  修改 {m}  {d}" for p, s, m, d in log_rows)
    # journal
    jn = 0
    boots = OrderedDict()  # boot_id -> [最早一条, 最晚一条, 条数, 内核版本行, 硬件型号行, 时钟记录, 第一条联网校时记录的时间或 None]
    prevs = {}  # (boot_id, journal 文件) -> 这个文件里这次开机的上一条时间：算时钟记录前后跳了多少，也用来认文件最后一条属于哪次开机
    try:
        jdst = out / "files" / "journal.tsv"
        jdst.parent.mkdir(parents=True, exist_ok=True)
        with open(jdst, "w", encoding="utf-8", errors="replace") as fh:
            fh.write("ts_utc\tidentifier\tpid\tmessage\n")
            for r in t.journal():
                msg = str(getattr(r, "message", "") or "")
                ident = str(getattr(r, "syslog_identifier", "") or getattr(r, "comm", "") or "")
                ts = getattr(r, "ts", None)
                fh.write(f"{ts}\t{ident}\t{getattr(r, 'pid', '')}\t{msg[:1000]}\n")
                jn += 1
                bid = str(getattr(r, "kernel_boot_id", "") or "")
                if bid and isinstance(ts, dt.datetime):
                    b = boots.get(bid)
                    if b is None:
                        b = boots[bid] = [ts, ts, 0, "", "", [], None]
                    b[0], b[1], b[2] = min(b[0], ts), max(b[1], ts), b[2] + 1
                    if not b[3] and msg.startswith("Linux version "):
                        b[3] = msg[:110]
                    if not b[4] and "Machine model:" in msg:
                        b[4] = msg.split("Machine model:", 1)[1].strip()[:80]
                    pk = (bid, str(getattr(r, "source", "") or ""))
                    if CLOCK_RE.search(msg):
                        if len(b[5]) < 12:
                            b[5].append((prevs.get(pk), ts, ident, msg[:160], pk[1]))
                        if SYNC_RE.search(msg) and (b[6] is None or ts < b[6]):
                            b[6] = ts  # 这次开机第一条联网校时记录的时间
                    prevs[pk] = ts
                line = f"{ts} {ident}: {msg}"
                if EVENT_RE.search(line):
                    events.append(("journal", jn, line[:400]))
                for m in find_macs(msg):
                    k = m.lower()
                    if k not in macs:
                        macs[k] = [0, f"journal:{jn}", line[:200]]
                    macs[k][0] += 1
                if jn >= 2_000_000:
                    break
    except Exception as e:  # noqa: BLE001
        md.append(f"- journal 解析失败或没有：{type(e).__name__}: {str(e)[:120]}")
    md.append(f"- journal 记录 {jn} 条（时间为 UTC）")
    # journal 文件头记着最后一条的时间和那一刻「开机后过了多久」（单调时钟），相减就是那次开机的时刻
    boot_real = {}  # boot_id -> (推算的开机时刻, 文件最后一条的时间, 已运行秒数)
    try:
        from dissect.target.plugins.os.unix.log.journal import c_journal
        for jf in t.fs.path("/var/log/journal").glob("*/*.journal*"):
            try:
                hdr = c_journal.Header(jf.open())
            except Exception:  # noqa: BLE001
                continue
            rt, mono = int(hdr.tail_entry_realtime), int(hdr.tail_entry_monotonic)
            if hdr.signature != c_journal.HEADER_SIGNATURE or rt <= 0 or mono <= 0:
                continue
            last = dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc) + dt.timedelta(microseconds=rt)
            for (bid, src), pv in prevs.items():  # 这个文件里哪次开机的最后一条就是文件的最后一条
                if (src == str(jf) and isinstance(pv, dt.datetime) and abs((pv - last).total_seconds()) < 0.001
                        and (bid not in boot_real or boot_real[bid][1] < last)):
                    boot_real[bid] = (last - dt.timedelta(microseconds=mono), last, mono / 1e6)
    except Exception:  # noqa: BLE001
        pass
    # wtmp / btmp / lastlog
    arm64_utmp = False  # 64 位 ARM 的记录是 400 字节一条，dissect 插件按 384 字节解出来全是错的，这时不要把它写进报告
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import wtmp as _wt
        arm64_utmp = any(_wt.parse_utmp(raw)[1].startswith("400") for _n, raw in login_files if raw)
    except Exception:  # noqa: BLE001
        pass
    for plug in ("wtmp", "btmp", "lastlog"):
        if arm64_utmp and plug in ("wtmp", "btmp"):
            md.append(f"\n### {plug}：这台是 64 位 ARM（400 字节一条），dissect 插件只认 384 字节的结构、解出来是乱的，已略去；看下面 tools/wtmp.py 的结果")
            continue
        try:
            rows = list(getattr(t, plug)())
            md.append(f"\n### {plug}（{len(rows)} 条，时间 UTC）")
            for r in rows[:200]:
                md.append(f"- {getattr(r, 'ts', '')} {getattr(r, 'ut_type', '')} user={getattr(r, 'ut_user', getattr(r, 'uid', ''))} "
                          f"tty={getattr(r, 'ut_line', getattr(r, 'tty', ''))} host={getattr(r, 'ut_host', getattr(r, 'remote', ''))}")
        except Exception as e:  # noqa: BLE001
            md.append(f"- {plug}：没有或解析失败（{type(e).__name__}）")
    # dissect 的 wtmp/btmp/lastlog 插件只认 x86 结构（384 字节/条）；64 位 ARM（树莓派 64 位系统）是 400 字节/条，
    # 会解出乱码或漏记录。tools/wtmp.py 自动判断结构再解一遍，两边对不上以它为准。
    if login_files:
        try:
            sys.path.insert(0, str(Path(__file__).resolve().parent))
            import wtmp as wt
            for name, raw in login_files:
                rows, desc, sc = wt.parse_utmp(raw)
                md.append(f"\n### {name}（tools/wtmp.py：{desc}，合理度 {sc:.0%}，{len(rows)} 条，时间 UTC；"
                          f"北京时间和统计：python tools/wtmp.py files{name} [--stats]）")
                md.extend("- " + wt.line(r, 0) for r in rows[:300])
                if len(rows) > 300:
                    md.append(f"- ……其余 {len(rows) - 300} 条：python tools/wtmp.py files{name}")
                for r in rows:
                    if r["type"] in (2, 6, 7):
                        events.append((name, r["i"] + 1, wt.line(r, 0)))
        except Exception as e:  # noqa: BLE001
            md.append(f"- tools/wtmp.py 解析失败：{type(e).__name__}: {str(e)[:120]}")
    # 新版 Debian/Kali 可选的 SQLite 登录库（装了 wtmpdb、lastlog2 时 last/lastlog 读的是它们，/var/log/wtmp 里可能只剩开关机）
    login_db_n = 0
    for p in [str(x) for d in ("/var/lib/wtmpdb", "/var/lib/lastlog") for x in img.ls(d) if x.name.endswith(".db")]:
        data = img.read(p, limit=MAX_COPY)
        if not data or data[:16] != b"SQLite format 3\x00":
            continue
        copy_bytes(p, data)
        wal = img.read(p + "-wal", limit=MAX_COPY)
        files = {"main.db": data, **({"main.db-wal": wal} if wal else {})}
        for tb, cols, rows in sqlite_query(files, "main.db"):
            md.append(f"\n### {p} 表 {tb}（{len(rows)} 行；整数时间已换算，wtmpdb 的 Login/Logout 是微秒）")
            md.append("- 列：" + " | ".join(cols))
            for row in rows:
                cells = [f"{v}〔{fmt(epoch_guess(v))}〕" if epoch_guess(v) else str(v) for v in row]
                md.append("- " + " | ".join(cells))
                events.append((p, login_db_n + 1, f"{tb}: " + " ".join(f"{c}={x}" for c, x in zip(cols, cells))[:380]))
                login_db_n += 1
    summary.append(f"日志文件 {len(log_rows)} 个；journal {jn} 条" + (f"；SQLite 登录库（wtmpdb/lastlog2）{login_db_n} 行" if login_db_n else ""))

    # ---------- 11. 事件与 MAC ----------
    H("11. 日志里的关键事件（全量见 events.tsv）与 MAC 地址（见 macs.tsv）")
    with open(out / "events.tsv", "w", encoding="utf-8", errors="replace") as fh:
        fh.write("source\tline\ttext\n")
        for s, i, x in events:
            fh.write(f"{s}\t{i}\t{x}\n")
    with open(out / "macs.tsv", "w", encoding="utf-8", errors="replace") as fh:
        fh.write("mac\tcount\tfirst_source\tfirst_text\n")
        for k, (c, src, x) in sorted(macs.items(), key=lambda kv: -kv[1][0]):
            fh.write(f"{k}\t{c}\t{src}\t{x}\n")
    kinds = OrderedDict()
    for s, i, x in events:
        for kw in EVENT_KINDS:
            if kw.lower() in x.lower():
                kinds[kw] = kinds.get(kw, 0) + 1
    md.append("- 事件计数：" + ", ".join(f"{k}={v}" for k, v in kinds.items()))
    md.append("- MAC（出现次数前 40）：")
    for k, (c, src, x) in list(sorted(macs.items(), key=lambda kv: -kv[1][0]))[:40]:
        md.append(f"  - {k}  ×{c}  首见 {src}  {x[:120]}")
    pi_macs = [k for k in macs if k.startswith(PI_OUI)]
    if pi_macs:
        md.append("- 厂商前缀属于树莓派的 MAC（多半是这台设备板载的有线/无线网卡，按前缀推测；和手机里记的 BSSID 对一下。"
                  "外接 USB 网卡开的热点是别的前缀）：" + "、".join(pi_macs[:20]))
        summary.append("树莓派厂商前缀的 MAC：" + "、".join(pi_macs[:8]))
    summary.append(f"关键事件 {len(events)} 行（" + ", ".join(f"{k}={v}" for k, v in kinds.items()) + f"）；不同 MAC {len(macs)} 个")

    # ---------- 12. 时间提示 ----------
    H("12. 时间提示")
    md.append(f"- 生效时区 {eff_tz}（/etc/timezone={tz or '?'}，/etc/localtime→{lt_target}）。syslog/auth.log/dpkg.log 行首时间是生效时区的本地时间，"
              "syslog 还没有年份；journal、wtmp 和本报告换算的时间是 UTC。")
    if tz_note:
        md.append(f"- {tz_note}")
    skipped = list(dict.fromkeys(SKIPPED))
    if skipped:
        md.append(f"- 没展开的缓存/开发工具目录 {len(skipped)} 个（需要时用 target-fs 单独看）：" + "，".join(skipped[:30]))
    if fhc:
        md.append(f"- fake-hwclock 最后保存 {fhc}（UTC）。树莓派没有硬件时钟：开机后到 NTP 校时（看 'Time has been changed' / timesyncd 事件）之前的日志时间可能是错的，做时间线要先找校时点。")
    md.append("- 和受害人手机对时间时，先把两边都换成北京时间（UTC+8）再比。")
    if boots:
        # 按最晚一条排：没有硬件时钟时每次开机都从同一个旧时间起步，「最早一条」分不出先后
        order = sorted(boots.items(), key=lambda kv: (kv[1][1], kv[1][0]))
        no_rtc = bool(fhc) or any("Raspberry" in b[4] or re.search(r"rpi|raspi|Re4son", b[3]) for _k, b in order)
        md.append(f"\n### 开机记录（journal 里每个 boot_id 一次开机，共 {len(order)} 次，按最晚一条排序；全量见 boots.tsv）")
        if no_rtc:
            md.append("这台是树莓派，没接时钟模块就没有硬件时钟：每次开机时钟先从一个旧时间起步，校时服务把它拨到上次存下的时间"
                      "（restored from recorded timestamp），联网校时成功（Initial clock synchronization / Synchronized to time server）才跳到真实时间。"
                      "所以校时之前的每一条（包括「最早」那条）都是假时间；整次开机都没校时的，这次开机的时间整体偏慢，"
                      "慢了「上次存时间到这次开机」那一段（几十秒到几天都可能），要拿别的设备上的同一件事（比如手机连上热点的时间）来对。")
        md.append("「推算开机时刻」= journal 文件最后一条的时间 − 那一刻开机后已经过了多久（文件头里的单调时钟）；"
                  "最后一条写在校时之后，它就是真实的开机时刻（连续运行很多天会差几秒到十几秒）。"
                  "不是每次开机都有（要这次开机正好是某个 journal 文件的最后一段）。"
                  "题目问开机时间：「最早」是 journalctl --list-boots 和取证软件显示的原始记录，「推算开机时刻」是换算出来的，两个都写进口径。")
        with open(out / "boots.tsv", "w", encoding="utf-8", errors="replace") as fh:
            fh.write("n\tfirst\tlast\tentries\tboot_id\tkernel\tmodel\tntp_synced\tboot_time_est\tuptime_at_last\tclock_events\n")
            for i, (bid, b) in enumerate(order, 1):
                est = boot_real.get(bid)
                clock = "；".join(f"{fmt(c[1])} {c[2]}: {c[3]}" for c in b[5]).replace("\t", " ")
                fh.write(f"{i}\t{fmt(b[0])}\t{fmt(b[1])}\t{b[2]}\t{bid}\t{b[3]}\t{b[4]}\t{'有' if b[6] else '无'}\t"
                         f"{fmt(est[0]) if est else ''}\t{_span(est[2])[1:] if est else ''}\t{clock}\n")
                if i <= 5 or i > len(order) - 60:
                    warn = "  ⚠ 没有联网校时记录，这次开机的时间整体偏慢" if no_rtc and not b[6] else ""
                    md.append(f"- 第 {i} 次：最早 {fmt(b[0])}  最晚 {fmt(b[1])}  {b[2]} 条  boot_id {bid[:8]}  {b[4]}  {b[3]}{warn}")
                    if est:
                        if no_rtc and not b[6]:
                            note = "（没校过时，这个时刻同样偏慢）"
                        elif b[6] and est[1] < b[6]:
                            note = "（⚠ 用来推算的最后一条写在校时之前，是假时间；真实开机时刻 = 第一条校时记录的时间 − 当时已运行的时长）"
                        else:
                            note = ""
                        md.append(f"  - 推算开机时刻：{fmt(est[0])}（最后一条 {fmt(est[1])} − 已运行 {_span(est[2])[1:]}）{note}")
                    for pv, cts, cid, cmsg, csrc in b[5][:6]:
                        jump, where = "", "前一条"
                        if pv is None:
                            # 时钟一跳 journald 常常换一个文件接着写：前一条在这次开机的上一个日志文件末尾
                            older = [v for (b2, s2), v in prevs.items() if b2 == bid and s2 != csrc and v < cts]
                            pv, where = (max(older), "上一个日志文件的最后一条") if older else (None, where)
                        if isinstance(pv, dt.datetime) and abs((cts - pv).total_seconds()) >= 60:
                            jump = f"  〔{where}是 {pv:%Y-%m-%d %H:%M:%S} UTC，时钟跳了约 {_span((cts - pv).total_seconds())}〕"
                        md.append(f"  - 时钟记录：{fmt(cts)}  {cid}: {cmsg}{jump}")
                elif i == 6:
                    md.append(f"- ……中间 {len(order) - 65} 次见 boots.tsv")
        lb_id, lb = order[-1]
        est = boot_real.get(lb_id)
        if est and lb[6] and est[1] < lb[6]:
            est = None  # 用来推算的那条写在校时之前，是假时间，摘要里不报
        if no_rtc:
            # 最要紧的话放最前：案件地图每行只留 170 个字符
            line = ("⚠ 树莓派没有硬件时钟，校时前的日志时间是假的，时间题先看第 12 节。"
                    + (f"fake-hwclock 最后保存 {fhc}（UTC）。" if fhc else "")
                    + f"开机 {len(order)} 次；最后一次"
                    + (f"推算开机时刻 {fmt(est[0])}" + ("" if lb[6] else "（没校过时，偏慢）") if est
                       else f"最早一条 {fmt(lb[0])}（校时前，假时间）")
                    + f"，最晚一条 {fmt(lb[1])}")
            if fhc:
                summary[clock_at - 1] = line  # 换掉上面那条只有 fake-hwclock 的
            else:
                summary.insert(clock_at, line)
        else:
            summary.append(f"开机 {len(order)} 次（journal）：最后一次 {fmt(lb[0])} 到 {fmt(lb[1])}"
                           + (f"，推算开机时刻 {fmt(est[0])}" if est else ""))

    report = out / "facts.md"
    head = [f"# Linux 镜像事实提取：{image}", f"生成：{fmt(dt.datetime.now(dt.timezone.utc))}；耗时 {time.time() - t0:.0f} 秒；拷出文件 {copied['n']} 个（{copied['bytes'] // 1024} KB）", "", "## 摘要", *[f"- {s}" for s in summary]]
    # errors="replace"：文件名里有非法 UTF-8 字节时 dissect 给出代理字符（\udcXX），照常写会整个报告写不出来
    report.write_text("\n".join(head + md) + "\n", encoding="utf-8", errors="replace")

    print(f"完成，用时 {time.time() - t0:.0f} 秒。报告：{report.as_posix()}")
    print(f"事件：{(out / 'events.tsv').as_posix()}   MAC：{(out / 'macs.tsv').as_posix()}   拷出的文件：{files_dir.as_posix()}/")
    for s in summary:
        print("- " + s[:600])
    print("下一步：grep -n 关键词 facts.md / events.tsv；需要原始文件就去 files/ 下找（路径与镜像内一致）。")
    return 0


def _safe(fn):
    try:
        return str(fn())
    except Exception as e:  # noqa: BLE001
        return f"<不可用：{type(e).__name__}>"


def _salvage():
    """main() 中途出错时，把已经收集到的章节照样写进 facts.md（末尾附出错信息），不让整份报告丢掉。"""
    import traceback
    et, ev, tb = sys.exc_info()
    text = "".join(traceback.format_exception(et, ev, tb))
    sys.stderr.write(text)
    loc = None
    while tb is not None:
        if tb.tb_frame.f_code.co_name == "main":
            loc = tb.tb_frame.f_locals
        tb = tb.tb_next
    if not loc or "md" not in loc or "out" not in loc:
        return
    md, summary, out = loc["md"], loc.get("summary", []), loc["out"]
    last = next((x.strip().lstrip("# ") for x in reversed(md) if x.startswith("\n## ")), "还没到第 1 节")
    warn = (f"⚠ 提取中途出错，停在「{last}」这一节：这一节可能不全，后面的章节没有做，events.tsv、macs.tsv 可能没生成；"
            "前面各节和 files/ 下已拷出的文件照常可用。出错信息在本报告末尾，缺的内容用 target-fs / target-query 按需取")
    head = [f"# Linux 镜像事实提取：{loc.get('image', '')}", f"生成：{fmt(dt.datetime.now(dt.timezone.utc))}（没跑完）", "",
            "## 摘要", f"- {warn}", *[f"- {s}" for s in summary]]
    try:
        (out / "facts.md").write_text("\n".join(head + md + ["\n## 出错信息\n```", text.rstrip(), "```"]) + "\n",
                                      encoding="utf-8", errors="replace")
        print(f"{warn}\n已收集到的部分：{(out / 'facts.md').as_posix()}")
    except Exception:  # noqa: BLE001
        pass


if __name__ == "__main__":
    try:
        rc = main()
    except Exception:  # noqa: BLE001
        _salvage()
        rc = 2
    sys.exit(rc)
