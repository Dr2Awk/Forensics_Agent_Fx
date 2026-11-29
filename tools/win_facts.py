#!/usr/bin/env python3
r"""Windows 镜像一键提取事实（dissect，不挂载，只读）。为美亚杯 COM-01（公司公用电脑）这类检材准备。

用法（在工作区根目录）：
  dx tools/win_facts.py <镜像> [--name COM-01] [--out <输出目录>] [--quick]
镜像：.E01（分段只给第一个）、dd/raw、VMDK、VHD(X) 等。

产出（默认 case/<名字>/win/）：
  facts.md          摘要 + 各部分要点（屏幕只打印摘要）
  wifi.tsv          网络：WLAN 配置文件 + 注册表 NetworkList（SSID/网络名、首次/最后连接、网关 MAC）
  software.tsv      已安装软件（各 Uninstall 键）
  extensions.tsv    浏览器扩展（Chrome/Edge/Brave/360/QQ/Opera/Firefox…；名字取自扩展自带 manifest）
  wallet_addrs.tsv  钱包类扩展数据里出现的地址（候选：ETH 0x…、TRON T…（已过 Base58 校验））
  user_docs.tsv     用户目录里的文档/表格/压缩包/图片/数据库清单（路径、大小、修改时间 UTC）
  <插件>.tsv        dissect 插件完整结果：usb、prefetch（每个 .pf 一行）、amcache、bam、userassist、shimcache、
                    runkeys、tasks、services、mru.*、lnk（Recent/桌面）、jumplist、shellbags、recyclebin、
                    browser.history/downloads、powershell_history、winrar、activitiescache、notifications…
  --quick 跳过慢插件（shimcache、lnk、jumplist、shellbags、activitiescache）
时间：插件结果是 UTC；NetworkList 的首次/最后连接是注册表里的本地时间（原样给出，注明）。
不提取浏览器保存的密码、SAM 等凭据类数据；钱包扩展只找公开地址，不碰助记词/私钥/加密的 vault。
"""
import datetime as dt
import hashlib
import json
import re
import struct
import sys
import time
from collections import Counter
from pathlib import Path
from urllib.parse import urlparse

try:
    import dissect_cjk_fix  # noqa: F401  中文 REG_SZ 解码修正（正常由 .pth 自动加载，这里兜底）
except ImportError:
    pass
from dissect.target import Target

ROOT = Path(__file__).resolve().parent.parent
# (插件, 说明, 慢, 参数)
PLUGINS = [
    ("usb", "USB 存储设备", False, {}),
    ("prefetch", "程序执行（Prefetch，每个 .pf 一行）", False, {"compact": True}),
    ("amcache.applications", "安装/运行过的程序（Amcache）", False, {}),
    ("bam", "程序最后运行（BAM）", False, {}),
    ("userassist", "用户运行过的程序（UserAssist）", False, {}),
    ("runkeys", "开机自启动", False, {}),
    ("tasks", "计划任务", False, {}),
    ("services", "服务", False, {}),
    ("mru.recentdocs", "最近文档（RecentDocs）", False, {}),
    ("mru.opensave", "打开/保存对话框历史", False, {}),
    ("mru.run", "运行框历史", False, {}),
    ("mru.msoffice", "Office 最近文件", False, {}),
    ("mru.mstsc", "远程桌面连接历史", False, {}),
    ("recyclebin", "回收站", False, {}),
    ("browser.history", "浏览器历史", False, {}),
    ("browser.downloads", "浏览器下载", False, {}),
    ("powershell_history", "PowerShell 历史", False, {}),
    ("winrar", "WinRAR 历史", False, {}),
    ("notifications.wpndatabase", "系统通知", False, {}),
    ("shimcache", "ShimCache", True, {}),
    ("lnk", "快捷方式（Recent/桌面的 .lnk）", True, {}),
    ("jumplist.automatic_destination", "跳转列表", True, {}),
    ("jumplist.custom_destination", "跳转列表（程序自定义）", True, {}),
    ("shellbags", "访问过的文件夹（ShellBags）", True, {}),
    ("activitiescache", "活动历史（ActivitiesCache）", True, {}),
    ("mru.networkdrive", "映射过的网络驱动器", False, {}),
    ("amcache.application_files", "Amcache 文件条目（含 SHA1，能找到已删除的程序）", True, {}),
    ("sru.network_connectivity", "SRUM 网络连接（哪个网络、什么时候连上、连了多久）", True, {}),
    ("sru.network_data", "SRUM 各程序的流量（收发字节数）", True, {}),
]
DOC_EXT = {".xlsx", ".xls", ".xlsm", ".csv", ".doc", ".docx", ".pdf", ".ppt", ".pptx", ".txt", ".rtf", ".wps", ".et",
           ".zip", ".rar", ".7z", ".jpg", ".jpeg", ".png", ".bmp", ".gif", ".heic", ".mp4", ".mov",
           ".db", ".sqlite", ".sqlite3", ".json", ".xml", ".eml", ".pst", ".ost", ".msg", ".kdbx", ".key", ".pem",
           ".pcap", ".pcapng", ".apk", ".exe", ".msi", ".bat", ".ps1", ".py", ".lnk", ".hc", ".tc", ".vhd", ".vhdx"}
DOC_SKIP = {"AppData", "node_modules", ".git", "__pycache__", "$Recycle.Bin"}
NOTABLE_SW = re.compile(r"wallet|metamask|imtoken|tokenpocket|trust|bitpie|ledger|trezor|electrum|exodus|okx|binance|"
                        r"huobi|htx|telegram|whatsapp|wechat|微信|qq|dingtalk|钉钉|line|signal|skype|zoom|"
                        r"anydesk|teamviewer|todesk|向日葵|sunlogin|radmin|vnc|rustdesk|"
                        r"vpn|clash|v2ray|shadowsocks|tor |putty|xshell|winscp|filezilla|navicat|"
                        r"veracrypt|truecrypt|bitlocker|cryptomator|axcrypt|加密|"
                        r"wireshark|nmap|burp|kali|python|excel|wps|office|quickbooks|用友|金蝶|sql",
                        re.I)
CHROMIUM = [("Chrome", "AppData/Local/Google/Chrome/User Data"), ("Edge", "AppData/Local/Microsoft/Edge/User Data"),
            ("Brave", "AppData/Local/BraveSoftware/Brave-Browser/User Data"), ("Chromium", "AppData/Local/Chromium/User Data"),
            ("360极速", "AppData/Local/360Chrome/Chrome/User Data"), ("360极速X", "AppData/Local/360ChromeX/Chrome/User Data"),
            ("360安全", "AppData/Roaming/360se6/User Data"), ("QQ浏览器", "AppData/Local/Tencent/QQBrowser/User Data"),
            ("Vivaldi", "AppData/Local/Vivaldi/User Data"), ("CentBrowser", "AppData/Local/CentBrowser/User Data"),
            ("Opera", "AppData/Roaming/Opera Software")]
WALLET_RE = re.compile(r"wallet|metamask|tronlink|okx|phantom|coinbase|trust|binance|tokenpocket|bitget|rabby|imtoken|"
                       r"keplr|ronin|safepal|exodus|钱包", re.I)
# 只在扩展本体（manifest）已删、只剩数据时用来猜名字；以 manifest 为准
KNOWN_WALLET_IDS = {
    "nkbihfbeogaeaoehlefnkodbefgpgknn": "MetaMask", "ejbalbakoplchlghecdalmeeeajnimhm": "MetaMask(Edge)",
    "ibnejdfjmmkpcnlpebklmnkoeoihofec": "TronLink", "mcohilncbfahbmgdjkbpemcciiolgcge": "OKX Wallet",
    "egjidjbpglichdcondbcbdnbeeppgdph": "Trust Wallet", "bfnaelmomeimhlpmgjnjophhpkkoljpa": "Phantom",
    "hnfanknocfeofbddgcijnmhnfnkdnaad": "Coinbase Wallet", "fhbohimaelbohpjbbldcngcnapndodjp": "Binance Wallet",
    "mfgccjchihfkkindfppnaooecgfneiii": "TokenPocket", "jiidiaalihmmhddjgbnbgdfflelocpak": "Bitget Wallet",
    "acmacodkjbdgmoleebolmdjonilkdbch": "Rabby",
}
ETH_B = re.compile(rb"(?<![0-9a-fA-Fx])0x[0-9a-fA-F]{40}(?![0-9a-fA-F])")
TRON_B = re.compile(rb"(?<![1-9A-HJ-NP-Za-km-z])T[1-9A-HJ-NP-Za-km-z]{33}(?![1-9A-HJ-NP-Za-km-z])")
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def cell(v, n=2000):
    if v is None:
        return ""
    if isinstance(v, (bytes, bytearray)):
        s = bytes(v[:256]).hex()
    elif isinstance(v, (list, tuple)):
        s = "; ".join(str(x) for x in v)
    else:
        s = str(v)
    return s.replace("\t", " ").replace("\r", " ").replace("\n", "\\n")[:n]


def systemtime(b):
    """注册表 NetworkList 的 16 字节 SYSTEMTIME（本地时间）。"""
    try:
        y, mo, _dow, d, h, mi, s, _ms = struct.unpack("<8H", bytes(b)[:16])
        return f"{y:04d}-{mo:02d}-{d:02d} {h:02d}:{mi:02d}:{s:02d}"
    except Exception:  # noqa: BLE001
        return ""


def tron_ok(s: str) -> bool:
    n = 0
    for ch in s:
        i = B58.find(ch)
        if i < 0:
            return False
        n = n * 58 + i
    if n.bit_length() > 200:
        return False
    raw = n.to_bytes(25, "big")
    return raw[0] == 0x41 and hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()[:4] == raw[21:]


def call(t, name, kwargs):
    obj = t
    for part in name.split("."):
        obj = getattr(obj, part)
    return obj(**kwargs)


def collect(gen, limit=300000):
    """逐条取插件结果；插件中途出错时保留已取到的部分。"""
    rows, err = [], None
    it = iter(gen)
    while len(rows) < limit:
        try:
            r = next(it)
        except StopIteration:
            break
        except Exception as e:  # noqa: BLE001
            err = f"{type(e).__name__}: {str(e)[:120]}"
            break
        rows.append(r)
    return rows, err


def write_records(path: Path, recs):
    rows, cols, seen = [], [], set()
    for r in recs:
        try:
            d = r._asdict()
        except Exception:  # noqa: BLE001
            d = {"value": r}
        d = {k: v for k, v in d.items() if not k.startswith("_") and k not in ("hostname", "domain")}
        for k in d:
            if k not in seen:
                seen.add(k)
                cols.append(k)
        rows.append(d)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\t".join(cols) + "\n")
        for d in rows:
            fh.write("\t".join(cell(d.get(c)) for c in cols) + "\n")
    return rows


def safe_iterdir(p):
    try:
        return list(p.iterdir())
    except Exception:  # noqa: BLE001
        return []


def reg_values(t, key) -> dict:
    """注册表某个键下的 值名 → 值（几个 hive 里都有时取先出现的）。读不到返回空字典。"""
    out = {}
    try:
        for k in t.registry.keys(key):
            for v in k.values():
                out.setdefault(v.name, v.value)
    except Exception:  # noqa: BLE001
        pass
    return out


def filetime_utc(b) -> str:
    try:
        n = b if isinstance(b, int) else int.from_bytes(bytes(b)[:8], "little")
        return (dt.datetime(1601, 1, 1) + dt.timedelta(microseconds=n // 10)).strftime("%Y-%m-%d %H:%M:%S") if n else ""
    except Exception:  # noqa: BLE001
        return ""


def to_bj(utc_text: str) -> str:
    try:
        return (dt.datetime.strptime(utc_text[:19], "%Y-%m-%d %H:%M:%S") + dt.timedelta(hours=8)).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:  # noqa: BLE001
        return ""


USB_TIME_COLS = ("first_insert", "first_install", "last_insert", "last_removal")


def usb_serial(serial) -> tuple:
    """USBSTOR 实例 ID → (去掉 &LUN 后缀的序列号, 十六进制编码的 ASCII 序列号解码后的值)。
    例：3132333435363738&0 → ("3132333435363738", "12345678")。
    只有解出来全是可打印字符才算（真正的十六进制序列号解出来是乱码，不填）。
    第二个字符是 & 的（如 7&2a3b4c5d&0）是 Windows 自己生成的：设备没有序列号。"""
    base = re.sub(r"&\d+$", "", str(serial or "").strip())
    if len(base) > 1 and base[1] == "&":
        return base, ""
    if re.fullmatch(r"(?:[0-9A-Fa-f]{2}){4,}", base):
        try:
            txt = bytes.fromhex(base).decode("ascii")
        except ValueError:
            txt = ""
        if txt and all(0x21 <= ord(c) <= 0x7E for c in txt):
            return base, txt
    return base, ""


def iso_bj(v) -> str:
    """dissect 的带时区时间 → 北京时间，保留毫秒。不四舍五入到秒：01:02:03.996 UTC 写成 09:02:03.996，题目可能写 09:02:04。"""
    s = cell(v)
    try:
        t = dt.datetime.fromisoformat(s) if s else None
    except ValueError:
        return ""
    if t is None or t.tzinfo is None:
        return ""
    return t.astimezone(dt.timezone(dt.timedelta(hours=8))).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def enrich_usb(path: Path, rows: list) -> list:
    """usb.tsv 加列，省得模型自己解码、换算时区：serial_clean（去掉 &0）、serial_ascii（十六进制 ASCII 解码）、
    各时间列的北京时间 *_bj。第 4h 轮 pi 没把握自己解的序列号，又去解析注册表核对，绕了约 2 分钟。"""
    if not rows:
        return rows
    for d in rows:
        d["serial_clean"], d["serial_ascii"] = usb_serial(d.get("serial"))
        for c in USB_TIME_COLS:
            if c in d:
                d[c + "_bj"] = iso_bj(d.get(c))
    base = []
    for d in rows:
        base.extend(k for k in d if k not in base and k not in ("serial_clean", "serial_ascii") and not k.endswith("_bj"))
    cols = []
    for k in base:
        cols.append(k)
        if k == "serial":
            cols += ["serial_clean", "serial_ascii"]
        elif k in USB_TIME_COLS:
            cols.append(k + "_bj")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\t".join(cols) + "\n")
        for d in rows:
            fh.write("\t".join(cell(d.get(c)) for c in cols) + "\n")
    return rows


def fix_prefetch(t, path: Path, rows: list) -> str:
    """dissect 对新版 Win10/11 的 .pf 会读错运行次数（字段偏移差 8 字节）。
    这里用 windows-artifacts 技能里的解析器按 .pf 文件内的值更正，并把超长的 linkedfiles 挪到最后一列。"""
    if not rows:
        return ""
    try:
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "winart", ROOT / ".pi" / "skills" / "windows-artifacts" / "scripts" / "winart.py")
        winart = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(winart)
    except Exception as e:  # noqa: BLE001
        return f"Prefetch 运行次数没能核对（{type(e).__name__}），runcount 列是 dissect 的原值，新版 Win10/11 上可能偏小"
    real = {}
    for f in safe_iterdir(t.fs.path("sysvol/Windows/Prefetch")):
        if f.name.lower().endswith(".pf"):
            try:
                real[f.name.upper()] = winart.parse_pf_bytes(f.read_bytes())["count"]
            except Exception:  # noqa: BLE001
                continue
    fixed = 0
    for d in rows:
        old = d.get("runcount")
        d["runcount_dissect"] = old
        name = str(d.get("prefetch") or "").upper()
        if name in real:
            if str(real[name]) != str(old):
                fixed += 1
            d["runcount"] = real[name]
    cols = ["ts", "filename", "prefetch", "runcount", "runcount_dissect", "previousruns"]
    cols += [c for c in rows[0] if c not in cols and c != "linkedfiles"] + ["linkedfiles"]
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\t".join(cols) + "\n")
        for d in rows:
            fh.write("\t".join(cell(d.get(c)) for c in cols) + "\n")
    return (f"Prefetch 运行次数已按 .pf 文件内的值核对：{len(real)} 个文件里有 {fixed} 个和 dissect 的值不同，"
            "以 runcount 列为准（dissect 原值在 runcount_dissect 列）；ts 是最后一次运行，previousruns 是更早的最多 7 次")


def safe_walk(base, exts=None, limit=50000, skip=()):
    """不跟符号链接、单个目录出错就跳过（坏 MFT 不会让整个遍历失败）。"""
    out, stack = [], [base]
    while stack and len(out) < limit:
        cur = stack.pop()
        for k in safe_iterdir(cur):
            try:
                if k.is_symlink():
                    continue
                if k.is_dir():
                    if k.name not in skip:
                        stack.append(k)
                elif exts is None or k.suffix.lower() in exts:
                    out.append(k)
            except Exception:  # noqa: BLE001
                continue
    return out


def lnk_records(t):
    recs = []
    for u in safe_iterdir(t.fs.path("sysvol/Users")):
        for rel in ("AppData/Roaming/Microsoft/Windows/Recent", "AppData/Roaming/Microsoft/Office/Recent", "Desktop"):
            for f in safe_walk(u / rel, {".lnk"}, limit=5000):
                try:
                    recs.extend(t.lnk(path=str(f)))
                except Exception:  # noqa: BLE001
                    continue
    return recs


def read_json(p):
    try:
        return json.loads(p.read_bytes().decode("utf-8-sig", "replace"))
    except Exception:  # noqa: BLE001
        return None


def ext_name(verdir, man):
    name = str(man.get("name", ""))
    m = re.fullmatch(r"__MSG_(\w+)__", name)
    if m:
        key = m.group(1).lower()
        for loc in ("zh_CN", man.get("default_locale") or "en", "en", "en_US"):
            msgs = read_json(verdir / "_locales" / loc / "messages.json")
            if isinstance(msgs, dict):
                for k, v in msgs.items():
                    if k.lower() == key and isinstance(v, dict) and v.get("message"):
                        return str(v["message"])
    return name


def scan_addrs(dirs):
    found = {}
    for d in dirs:
        for f in safe_walk(d, None, limit=2000):
            try:
                if f.stat().st_size > 64 * 1024 * 1024:
                    continue
                data = f.read_bytes()
            except Exception:  # noqa: BLE001
                continue
            for m in ETH_B.findall(data):
                a = m.decode().lower()
                if a[2:12] == "0" * 10:  # 零地址、ENS 注册表这类系统/合约地址
                    continue
                e = found.setdefault(("ETH/EVM", a), [0, set()])
                e[0] += 1
                e[1].add(f.name)
            for m in TRON_B.findall(data):
                a = m.decode()
                if tron_ok(a):
                    e = found.setdefault(("TRON", a), [0, set()])
                    e[0] += 1
                    e[1].add(f.name)
    return found


def browser_extensions(t):
    exts, addrs = [], []
    for u in safe_iterdir(t.fs.path("sysvol/Users")):
        # Chromium 系
        for browser, rel in CHROMIUM:
            base = u / rel
            try:
                if not base.exists():
                    continue
            except Exception:  # noqa: BLE001
                continue
            profiles = [d for d in safe_iterdir(base) if d.name in ("Opera Stable", "Opera GX Stable")] if browser == "Opera" else \
                [d for d in safe_iterdir(base) if (d / "Extensions").exists() or (d / "Local Extension Settings").exists()]
            for prof in profiles:
                ids = {d.name for d in safe_iterdir(prof / "Extensions")}
                ids |= {d.name for d in safe_iterdir(prof / "Local Extension Settings")}
                ids |= {m.group(1) for d in safe_iterdir(prof / "IndexedDB")
                        if (m := re.match(r"chrome-extension_([a-p]{32})_", d.name))}
                for eid in sorted(i for i in ids if re.fullmatch(r"[a-p]{32}", i)):
                    name, ver, installed = "", "", False
                    vers = sorted(safe_iterdir(prof / "Extensions" / eid), key=lambda x: x.name)
                    if vers:
                        installed = True
                        man = read_json(vers[-1] / "manifest.json") or {}
                        name, ver = ext_name(vers[-1], man), str(man.get("version", vers[-1].name))
                    data_dirs = [prof / "Local Extension Settings" / eid, prof / "Sync Extension Settings" / eid,
                                 prof / "IndexedDB" / f"chrome-extension_{eid}_0.indexeddb.leveldb"]
                    data_dirs = [d for d in data_dirs if d.exists()]
                    guess = ""
                    if not name and eid in KNOWN_WALLET_IDS:
                        guess = f"疑似 {KNOWN_WALLET_IDS[eid]}（按扩展 ID，本体已不在）"
                    row = {"用户": u.name, "浏览器": browser, "配置": prof.name, "扩展ID": eid, "名称": name or guess,
                           "版本": ver, "本体": "在" if installed else "不在（卸载或组件扩展）",
                           "有数据": "是" if data_dirs else "", "路径": str(prof / "Extensions" / eid)}
                    exts.append(row)
                    if WALLET_RE.search(row["名称"]) or eid in KNOWN_WALLET_IDS:
                        hits = sorted(scan_addrs(data_dirs).items(), key=lambda kv: -kv[1][0])
                        for (chain, a), (n, files) in hits:
                            addrs.append({"用户": u.name, "浏览器": browser, "配置": prof.name, "扩展": row["名称"] or eid,
                                          "链": chain, "地址": a, "次数": n, "出现的文件": ",".join(sorted(files)[:8])})
        # Firefox
        for prof in safe_iterdir(u / "AppData/Roaming/Mozilla/Firefox/Profiles"):
            js = read_json(prof / "extensions.json")
            for a in (js or {}).get("addons", []) if isinstance(js, dict) else []:
                if a.get("location") in ("app-builtin", "app-system-defaults"):
                    continue
                nm = (a.get("defaultLocale") or {}).get("name") or a.get("id", "")
                exts.append({"用户": u.name, "浏览器": "Firefox", "配置": prof.name, "扩展ID": a.get("id", ""), "名称": nm,
                             "版本": a.get("version", ""), "本体": "启用" if a.get("active") else "停用", "有数据": "",
                             "路径": str(prof / "extensions.json")})
    return exts, addrs


def write_tsv(path, rows, cols):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\t".join(cols) + "\n")
        for r in rows:
            fh.write("\t".join(cell(r.get(c)) for c in cols) + "\n")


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
    quick = "--quick" in args
    args = [a for a in args if a != "--quick"]
    image = args[0]
    name = name or re.sub(r"[^\w\-.]+", "_", Path(image).stem)[:40]
    out = Path(out_dir) if out_dir else ROOT / "case" / name / "win"
    out.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    t = Target.open(image)
    md, summary = [], []

    def safe(fn, default="?"):
        try:
            return fn()
        except Exception as e:  # noqa: BLE001
            return f"{default}（{type(e).__name__}）" if default == "?" else default

    # ---------- 系统与用户 ----------
    md.append("\n## 1. 系统与用户\n")
    sysinfo = [("系统", safe(lambda: t.os)), ("版本", safe(lambda: t.version)), ("主机名", safe(lambda: t.hostname)),
               ("安装时间(UTC)", safe(lambda: t.install_date)), ("时区", safe(lambda: t.timezone)),
               ("IP", safe(lambda: t.ips)), ("域", safe(lambda: t.domain)),
               ("分区", safe(lambda: ", ".join(f"{v.name}:{v.size}" for v in t.volumes)))]
    md.extend(f"- {k}：{v}" for k, v in sysinfo)
    # 注册表里的常考项：最后关机、最后登录用户、版本细节、时区
    cv = reg_values(t, r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion")
    ctl = reg_values(t, r"HKLM\SYSTEM\CurrentControlSet\Control\Windows")
    tzi = reg_values(t, r"HKLM\SYSTEM\CurrentControlSet\Control\TimeZoneInformation")
    lui = reg_values(t, r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI")
    shut = filetime_utc(ctl.get("ShutdownTime")) if ctl.get("ShutdownTime") is not None else ""
    if shut:
        md.append(f"- 最后关机时间：{shut} UTC（北京时间 {to_bj(shut)}）；来源 SYSTEM\\CurrentControlSet\\Control\\Windows\\ShutdownTime")
        summary.append(f"最后关机 {to_bj(shut)}（北京时间，注册表 ShutdownTime）")
    extra = [("产品名", cv.get("ProductName")), ("版本号 DisplayVersion", cv.get("DisplayVersion") or cv.get("ReleaseId")),
             ("内部版本 CurrentBuild.UBR", f"{cv.get('CurrentBuild', '')}.{cv.get('UBR', '')}".strip(".")),
             ("EditionID", cv.get("EditionID")), ("ProductId", cv.get("ProductId")),
             ("注册用户 RegisteredOwner", cv.get("RegisteredOwner")), ("注册组织 RegisteredOrganization", cv.get("RegisteredOrganization")),
             ("系统目录 SystemRoot", cv.get("SystemRoot")),
             ("时区键名 TimeZoneKeyName", tzi.get("TimeZoneKeyName")),
             ("ActiveTimeBias（分钟，UTC = 本地时间 + Bias）", tzi.get("ActiveTimeBias")),
             ("最后登录用户 LastLoggedOnUser", lui.get("LastLoggedOnUser")),
             ("最后登录用户 SAM 名", lui.get("LastLoggedOnSAMUser")), ("最后登录显示名", lui.get("LastLoggedOnDisplayName"))]
    for k, v in extra:
        if v not in (None, "", "."):
            if k.startswith("ActiveTimeBias") and isinstance(v, int) and v > 0x7FFFFFFF:
                v -= 1 << 32  # REG_DWORD 存的是有符号数
            md.append(f"- {k}：{cell(v, 120)}")
    users = safe(lambda: [(u.name, str(getattr(u, "sid", "") or ""), str(getattr(u, "home", "") or "")) for u in t.users()], [])
    md.extend(f"- 用户 {n}  SID={s}  {h}" for n, s, h in users)
    summary.append(f"系统：{sysinfo[1][1]}；主机名 {sysinfo[2][1]}；时区 {sysinfo[4][1]}；安装 {sysinfo[3][1]} UTC")
    summary.append("用户：" + ", ".join(n for n, _, _ in users))
    try:
        for r in t.network.interfaces():
            d = r._asdict()
            md.append("- 网卡 " + "；".join(f"{k}={cell(v, 120)}" for k, v in d.items()
                                            if not k.startswith("_") and v not in (None, "", []) and k not in ("hostname", "domain")))
    except Exception as e:  # noqa: BLE001
        md.append(f"- 网卡：不可用（{type(e).__name__}）")

    # ---------- 网络 ----------
    md.append("\n## 2. 网络（WLAN 配置文件 + NetworkList）\n")
    wifi = []
    for base in ("sysvol/ProgramData/Microsoft/Wlansvc/Profiles/Interfaces", "C:/ProgramData/Microsoft/Wlansvc/Profiles/Interfaces"):
        try:
            p = t.fs.path(base)
            if not p.exists():
                continue
            for iface in safe_iterdir(p):
                for x in safe_iterdir(iface):
                    if not x.name.lower().endswith(".xml"):
                        continue
                    xml = x.read_text("utf-8", errors="replace")
                    g = lambda tag: (re.search(rf"<{tag}>([^<]*)</{tag}>", xml) or [None, ""])[1]  # noqa: E731
                    ssid = re.search(r"<SSID>.*?<name>([^<]*)</name>", xml, re.S)
                    wifi.append({"来源": "WLAN配置文件", "SSID": ssid.group(1) if ssid else g("name"), "配置名": g("name"),
                                 "类型": "无线", "认证": g("authentication"), "加密": g("encryption"), "连接方式": g("connectionMode"),
                                 "首次连接(本地)": "", "最后连接(本地)": "", "网关MAC": "", "DNS后缀": "", "文件": str(x)})
            break
        except Exception as e:  # noqa: BLE001
            md.append(f"- WLAN 配置文件读取失败：{type(e).__name__}")
    profiles = {}
    try:
        for k in t.registry.keys(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles"):
            for sk in k.subkeys():
                v = {x.name: x.value for x in sk.values()}
                profiles[sk.name.lower()] = {"name": v.get("ProfileName", ""), "desc": v.get("Description", ""),
                                             "type": {71: "无线", 6: "有线", 23: "VPN", 243: "移动宽带"}.get(v.get("NameType"), v.get("NameType", "")),
                                             "created": systemtime(v.get("DateCreated", b"")),
                                             "last": systemtime(v.get("DateLastConnected", b""))}
        for kind in ("Unmanaged", "Managed"):
            for k in t.registry.keys(rf"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures\{kind}"):
                for sk in k.subkeys():
                    v = {x.name: x.value for x in sk.values()}
                    guid = str(v.get("ProfileGuid", "")).lower()
                    pr = profiles.pop(guid, {"name": v.get("FirstNetwork", ""), "desc": v.get("Description", ""), "type": "",
                                             "created": "", "last": ""})
                    mac = v.get("DefaultGatewayMac", b"")
                    mac = ":".join(f"{c:02x}" for c in bytes(mac)) if isinstance(mac, (bytes, bytearray)) else str(mac)
                    wifi.append({"来源": f"NetworkList/{kind}", "SSID": v.get("FirstNetwork", "") or pr["name"], "配置名": pr["name"],
                                 "类型": pr["type"], "认证": "", "加密": "", "连接方式": pr["desc"], "首次连接(本地)": pr["created"],
                                 "最后连接(本地)": pr["last"], "网关MAC": mac, "DNS后缀": v.get("DnsSuffix", ""), "文件": guid})
        for guid, pr in profiles.items():
            wifi.append({"来源": "NetworkList/Profiles", "SSID": pr["name"], "配置名": pr["name"], "类型": pr["type"], "认证": "",
                         "加密": "", "连接方式": pr["desc"], "首次连接(本地)": pr["created"], "最后连接(本地)": pr["last"],
                         "网关MAC": "", "DNS后缀": "", "文件": guid})
    except Exception as e:  # noqa: BLE001
        md.append(f"- NetworkList 读取失败：{type(e).__name__}: {str(e)[:100]}")
    cols = ["来源", "SSID", "配置名", "类型", "认证", "加密", "连接方式", "首次连接(本地)", "最后连接(本地)", "网关MAC", "DNS后缀", "文件"]
    write_tsv(out / "wifi.tsv", wifi, cols)
    for w in wifi:
        md.append("- " + "；".join(f"{c}={w[c]}" for c in cols[:-1] if w.get(c)))
    summary.append(f"网络 {len(wifi)} 条：" + ("；".join(
        f"{w['SSID']}" + (f"[{w['类型']}]" if w.get("类型") else "") + (f"(网关 {w['网关MAC']})" if w.get("网关MAC") else "")
        + (f" 最后 {w['最后连接(本地)']}" if w.get("最后连接(本地)") else "") for w in wifi[:12]) or "无"))

    # ---------- 已安装软件 ----------
    md.append("\n## 3. 已安装软件（Uninstall 键）\n")
    sw = []
    for path in (r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                 r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
                 r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall"):
        try:
            for k in t.registry.keys(path):
                for sk in k.subkeys():
                    v = {x.name: x.value for x in sk.values()}
                    if v.get("DisplayName"):
                        sw.append((str(v.get("DisplayName")), str(v.get("DisplayVersion", "")), str(v.get("Publisher", "")),
                                   str(v.get("InstallDate", "")), str(v.get("InstallLocation", "")), str(sk.ts)))
        except Exception:  # noqa: BLE001
            continue
    sw = sorted(set(sw), key=lambda r: r[0].lower())
    with open(out / "software.tsv", "w", encoding="utf-8") as fh:
        fh.write("name\tversion\tpublisher\tinstall_date\tlocation\tkey_last_write_utc\n")
        for r in sw:
            fh.write("\t".join(cell(x) for x in r) + "\n")
    notable = [r for r in sw if NOTABLE_SW.search(r[0])]
    md.append(f"- 共 {len(sw)} 个（完整见 software.tsv）；值得注意：")
    md.extend(f"  - {r[0]} {r[1]}（{r[2]}；安装日期 {r[3] or '?'}；键最后写入 {r[5]} UTC）" for r in notable[:80])
    summary.append(f"软件 {len(sw)} 个；值得注意：" + (", ".join(r[0] for r in notable[:25]) or "无"))

    # ---------- 浏览器扩展 ----------
    md.append("\n## 4. 浏览器扩展（extensions.tsv）与钱包地址候选（wallet_addrs.tsv）\n")
    try:
        exts, addrs = browser_extensions(t)
    except Exception as e:  # noqa: BLE001
        exts, addrs = [], []
        md.append(f"- 读取失败：{type(e).__name__}: {str(e)[:100]}")
    ecols = ["用户", "浏览器", "配置", "扩展ID", "名称", "版本", "本体", "有数据", "路径"]
    write_tsv(out / "extensions.tsv", exts, ecols)
    acols = ["用户", "浏览器", "配置", "扩展", "链", "地址", "次数", "出现的文件"]
    write_tsv(out / "wallet_addrs.tsv", addrs, acols)
    ext_by_id = {e["扩展ID"]: e["名称"] for e in exts if e["名称"]}
    named = [e for e in exts if e["名称"] and e["本体"] != "不在（卸载或组件扩展）" or WALLET_RE.search(e["名称"])]
    md.extend(f"- {e['用户']} / {e['浏览器']} / {e['配置']}：{e['名称'] or '?'} {e['版本']}（{e['扩展ID']}；本体{e['本体']}"
              + ("；有数据" if e["有数据"] else "") + "）" for e in named[:60])
    wallets = [e for e in exts if WALLET_RE.search(e["名称"])]
    if addrs:
        md.append("\n地址候选（扩展数据里出现过，按出现次数排；自己的账户地址通常次数最多，转账对象也会出现。"
                  "是谁的地址、是否用过，要和交易记录/截图/聊天互证）：")
        md.extend(f"- {a['扩展']}（{a['用户']}/{a['浏览器']}）{a['链']} {a['地址']} ×{a['次数']}  文件 {a['出现的文件']}" for a in addrs[:40])
    summary.append(f"浏览器扩展 {len(exts)} 个；钱包类：" + ("；".join(
        f"{e['名称']}({e['浏览器']},{e['用户']}" + (",有数据" if e["有数据"] else "") + ")" for e in wallets[:8]) or "无")
        + (f"；地址候选 {len(addrs)} 个（wallet_addrs.tsv）" if addrs else ""))

    # ---------- dissect 插件 ----------
    md.append("\n## 5. dissect 插件结果（完整结果在同目录 <插件>.tsv）\n")
    counts, results = [], {}
    pf_note = ""
    for plug, label, slow, kwargs in PLUGINS:
        if quick and slow:
            counts.append((plug, label, None, "跳过(--quick)", 0))
            continue
        t1 = time.time()
        try:
            recs, err = (lnk_records(t), None) if plug == "lnk" else collect(call(t, plug, kwargs))
            rows = write_records(out / f"{plug}.tsv", recs)
            if plug == "usb":
                rows = enrich_usb(out / f"{plug}.tsv", rows)
            results[plug] = rows
            if plug == "prefetch":
                pf_note = fix_prefetch(t, out / f"{plug}.tsv", rows)
            counts.append((plug, label, len(rows), f"中途出错（{err}），只拿到前面部分" if err else "", time.time() - t1))
        except Exception as e:  # noqa: BLE001
            counts.append((plug, label, None, f"不可用（{type(e).__name__}）", time.time() - t1))
    for plug, label, n, note, secs in counts:
        md.append(f"- {label} `{plug}`：" + (f"{n} 条" if n is not None else "") + (f" {note}" if note else "") + f"（{secs:.0f} 秒）")
    summary.append("插件：" + "，".join(f"{label} {n}" + ("(部分)" if note else "") for _, label, n, note, _ in counts if n))
    bad = [f"{p}:{note}" for p, _, n, note, _ in counts if note and note != "跳过(--quick)"]
    if bad:
        summary.append("插件问题：" + "；".join(bad))
    if pf_note:
        md.append(f"- ⚠ {pf_note}")
        summary.append(pf_note)

    usb = results.get("usb", [])
    if usb:
        md.append("\n### USB 存储设备")
        for d in usb[:60]:
            md.append("- " + "；".join(f"{k}={cell(v, 80)}" for k, v in d.items() if v not in (None, "", [])))
        items, seen_sn = [], set()
        # 有设备名的行排前面；同一序列号的 SES_Device 之类附属行不再重复列（MAP.md 每条摘要只留 170 字）
        for d in sorted(usb, key=lambda d: not (d.get("friendly_name") or d.get("friendlyname"))):
            n = cell(d.get("friendly_name") or d.get("friendlyname") or d.get("product") or "", 60)
            sn = d.get("serial_ascii") or d.get("serial_clean") or ""
            first = d.get("first_insert_bj") or ""  # 带毫秒：11:32:29.996 一眼看出就是题目里的 11:32:30
            if not n or (sn and sn in seen_sn):
                continue
            seen_sn.add(sn)
            items.append(n + (f"（序列号 {sn}" + (f"，首次接入 {first} 北京时间" if first else "") + "）" if sn else ""))
        # 紧跟在"网络"那条后面：案件地图只带摘要的前 9 条，排在最后容易被挤掉
        at = next((i + 1 for i, s in enumerate(summary) if s.startswith("网络")), len(summary))
        summary.insert(at, "USB：" + "；".join(dict.fromkeys(items)))
    hist = results.get("browser.history", [])
    if hist:
        def host(u):
            h = urlparse(str(u or "")).hostname or ""
            return f"{ext_by_id[h]}(扩展页)" if h in ext_by_id else h
        hosts = Counter(host(d.get("url")) for d in hist)
        md.append("\n### 浏览器访问最多的域名")
        md.extend(f"- {h}  ×{c}" for h, c in hosts.most_common(40) if h)
        summary.append("浏览器常去：" + ", ".join(f"{h}×{c}" for h, c in hosts.most_common(12) if h))

    # ---------- 用户文档 ----------
    md.append("\n## 6. 用户目录文档清单（user_docs.tsv；跳过 AppData）\n")
    docs = []
    for k in safe_walk(t.fs.path("sysvol/Users"), DOC_EXT, limit=50000, skip=DOC_SKIP):
        try:
            st = k.stat()
            docs.append((str(k), st.st_size, st.st_mtime))
        except Exception:  # noqa: BLE001
            continue
    fmt = lambda ts: dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")  # noqa: E731
    docs.sort(key=lambda r: -r[2])
    with open(out / "user_docs.tsv", "w", encoding="utf-8") as fh:
        fh.write("path\tsize\tmtime_utc\n")
        for p, s, m in docs:
            fh.write(f"{cell(p)}\t{s}\t{fmt(m)}\n")
    by_ext = Counter(Path(p).suffix.lower() for p, _, _ in docs)
    md.append("- 按扩展名：" + ", ".join(f"{e}={c}" for e, c in by_ext.most_common(25)))
    future = [r for r in docs if r[2] > time.time() + 86400]
    if future:
        msg = (f"⚠ {len(future)} 个文件的修改时间在未来（最晚 {fmt(future[0][2])} UTC，例 {Path(future[0][0]).name}）："
               "系统时钟被改过或时间戳被改过，这类时间单独记录、不直接当真实时间用")
        md.append("- " + msg)
        summary.append(msg)
    office = [r for r in docs if Path(r[0]).suffix.lower() in (".xlsx", ".xls", ".xlsm", ".csv", ".docx", ".doc", ".pdf", ".et", ".wps")]
    md.append("- 最近修改的文档/表格（前 60）：" + ("" if office else "无"))
    md.extend(f"  - {fmt(m)} UTC  {s:>10}  {p}" for p, s, m in office[:60])
    summary.append(f"用户文档 {len(docs)} 个（" + ", ".join(f"{e}={c}" for e, c in by_ext.most_common(8)) + "）；最近的表格/文档："
                   + ("；".join(Path(p).name for p, _, _ in office[:6]) or "无"))

    report = out / "facts.md"
    head = [f"# Windows 镜像事实提取：{image}", f"耗时 {time.time() - t0:.0f} 秒；插件结果时间为 UTC，NetworkList 连接时间为本地时间",
            "", "## 摘要", *[f"- {s}" for s in summary]]
    report.write_text("\n".join(head + md) + "\n", encoding="utf-8")
    print(f"完成，用时 {time.time() - t0:.0f} 秒。报告：{report.as_posix()}（各部分完整结果在同目录 *.tsv）")
    for s in summary:
        print("- " + s[:700])
    print("下一步：grep -n 关键词 facts.md 或 *.tsv；文档原件用 target-fs \"<镜像>\" cp <路径> -o tmp/ 取出。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
