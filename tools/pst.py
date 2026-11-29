#!/usr/bin/env python3
r"""Outlook 邮箱文件（.pst / .ost）一次看全：文件夹、每封邮件（时间、发件人、收件人、主题、附件）、正文、信头里的 IP。
只读。用 libpff（pypff，装在 dx 里；用 python 运行会自动换 dx）。

用法：
  dx tools/pst.py <x.pst|x.ost>                     文件夹（各几封）+ 全部邮件一行一封（--max 默认 300 行）
  dx tools/pst.py <镜像> "fsN:/路径/x.ost"            镜像里的邮箱文件（路径照抄 files.tsv），不用先拷出来
  --name <编号>     另存 case/<编号>/mail_<文件名>.tsv（每封一行）和 mail_<文件名>.txt（全部正文，cs 能搜）
  --find 词         只列主题/发件人/收件人/正文/附件名/信头里有这个词的（不分大小写；可写多个 --find，任一命中）
                    简体、繁体、港式写法默认一起认（银行 也命中 銀行，并补 邮件→電郵 这类港式说法）；只搜原字加 --exact
  --folder 词       只看文件夹路径里有这个词的（如 --folder 已发送、--folder Deleted）
  --sort time       按发送时间排（默认按文件夹顺序）
  --show N          看第 N 封（列表里的 #N）：全部收件人、各个时间、信头、正文、附件、全部属性
  --export [目录]   和 --show 一起：把那封的正文、信头、附件存到目录（默认 tmp/mail/<N>/）
  --codepage cp936  老格式（ANSI，Outlook 2002 及以前）PST 的字符串编码，默认 cp936（GBK）
怎么读：
  时间    发送 = client_submit_time，送达 = delivery_time。文件里是 UTC，这里显示北京时间（TSV 里 UTC 也有）
  已删除  "已删除邮件 / Deleted Items"文件夹里的照常列出；"孤立项"是文件里还在、但已不属于任何文件夹的项目（删除残留）
  类别    IPM.Note 邮件、IPM.Contact 联系人、IPM.Appointment 日历、IPM.Task 任务、IPM.StickyNote 便笺、REPORT.* 回执/退信
  OST     和 PST 同一种格式（Exchange/IMAP 账户的本地缓存），直接读，不需要原账户
  发件 IP 信头 Received 里最早一跳的 [IP] 和 X-Originating-IP；只有收到的外部邮件才有信头
  标志    已读 / 未读 / 草稿（没发出去）/ 有附件，取自 PR_MESSAGE_FLAGS；已标旗（待跟进）/ 旗标已完成，取自 PR_FLAG_STATUS
  要点    约会的开始结束、地点、重复、参与人，联系人的邮箱和电话，任务截止日期，分类标签。这些是"命名属性"（0x8000 以上，
          每个文件编号不同），已按文件里的映射表解出名字；--show 的属性表里也带名字
读不了（libpff 不支持的新版压缩 OST、文件损坏）：看火眼/美亚的邮件解析结果，或 strings / cs 直接搜文件内容。
单封 .eml 是纯文本，直接 cat / python 的 email 模块读；.msg 是 OLE 复合文档，不归这个工具。
"""
import argparse
import datetime as dt
import html as htmlmod
import os
import re
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DX = ROOT / "tools" / "dissect-env" / "Scripts" / "python.exe"
try:  # 简繁体一起搜；这个模块出任何问题都退回按字面搜
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import zhvar
except Exception:  # noqa: BLE001
    zhvar = None
UTC = dt.timezone.utc
BJ = dt.timezone(dt.timedelta(hours=8))
MAX_BODY = 200_000  # .txt 里每封正文最多写多少字

# MAPI 属性号（PR_*）
P_SUBJECT, P_CLASS, P_FLAGS, P_SIZE, P_MSGID, P_INREPLY = 0x0037, 0x001A, 0x0E07, 0x0E08, 0x1035, 0x1042
P_TO, P_CC, P_BCC = 0x0E04, 0x0E03, 0x0E02
P_SNAME, P_SADDR, P_SSMTP, P_RNAME, P_RADDR, P_RSMTP = 0x0C1A, 0x0C1F, 0x5D01, 0x0042, 0x0065, 0x5D02
R_NAME, R_SMTP, R_ADDR, R_TYPE = 0x3001, 0x39FE, 0x3003, 0x0C15
A_LONG, A_SHORT, A_DISP, A_METHOD = 0x3707, 0x3704, 0x3001, 0x3705
BODY_PROPS = {0x1000, 0x1013, 0x1009, 0x007D, 0x1014, 0x0FFF}  # 正文、HTML、RTF、信头等，单独显示，属性表里略过
PROP_NAMES = {
    0x0037: "主题", 0x0E1D: "规范主题", 0x0070: "会话主题", 0x001A: "类别", 0x0E07: "标志", 0x0E08: "大小",
    0x1035: "Message-ID", 0x1042: "In-Reply-To", 0x0E04: "显示收件人", 0x0E03: "显示抄送", 0x0E02: "显示密送",
    0x0C1A: "发件人名", 0x0C1F: "发件人地址", 0x5D01: "发件人SMTP", 0x0042: "代表发件人名", 0x0065: "代表发件人地址",
    0x5D02: "代表发件人SMTP", 0x0039: "发送时间", 0x0E06: "送达时间", 0x3007: "创建时间", 0x3008: "修改时间",
    0x0017: "重要性", 0x0036: "敏感度", 0x3001: "显示名", 0x3A06: "名", 0x3A11: "姓", 0x3A16: "公司", 0x3A17: "职务",
    0x3A18: "部门", 0x3A08: "办公电话", 0x3A09: "住宅电话", 0x3A1C: "手机", 0x3A1A: "主要电话", 0x3A23: "主要传真",
    0x3A24: "办公传真", 0x3A44: "中间名", 0x3A4F: "昵称", 0x3A42: "生日", 0x3A15: "通信地址", 0x3A27: "城市",
    0x3A26: "国家/地区", 0x3A29: "街道", 0x3A2A: "邮编", 0x3A28: "省/州", 0x3A51: "个人主页", 0x3A50: "个人主页2",
    0x3003: "邮件地址", 0x3002: "地址类型", 0x39FE: "SMTP 地址", 0x0C15: "收件类型",
    0x0040: "接收者名", 0x0076: "接收者地址", 0x0044: "代收者名", 0x0078: "代收者地址", 0x0064: "代表发件人地址类型",
    0x0C1E: "发件人地址类型", 0x0075: "接收者地址类型", 0x0077: "代收者地址类型", 0x1039: "References",
    0x1090: "旗标（2=已标记跟进，1=已完成）", 0x1095: "旗标颜色", 0x3FDE: "正文编码页", 0x3FF1: "区域 ID",
}
# 命名属性（属性号 0x8000 以上，每个文件自己编号）：约会的开始结束和地点、联系人邮箱、任务截止日期、分类标签都在这里
NAMED_SETS = {
    "00062002-0000-0000-c000-000000000046": "约会", "00062008-0000-0000-c000-000000000046": "通用",
    "00062004-0000-0000-c000-000000000046": "联系人", "00062003-0000-0000-c000-000000000046": "任务",
    "0006200e-0000-0000-c000-000000000046": "便笺", "00020329-0000-0000-c000-000000000046": "公共字符串",
    "00020386-0000-0000-c000-000000000046": "信头", "6ed8da90-450b-101b-98da-00aa003f1305": "会议",
}
NAMED_LABELS = {
    ("约会", 0x8205): "忙闲（0 空闲 1 暂定 2 忙 3 外出）", ("约会", 0x8208): "地点", ("约会", 0x820D): "开始时间",
    ("约会", 0x820E): "结束时间", ("约会", 0x8213): "时长（分钟）", ("约会", 0x8215): "全天事件",
    ("约会", 0x8217): "会议状态标志", ("约会", 0x8218): "答复状态", ("约会", 0x8223): "是否重复",
    ("约会", 0x8231): "重复类型（1 每天 2 每周 3 每月 4 每年）", ("约会", 0x8232): "重复说明", ("约会", 0x8234): "时区",
    ("约会", 0x8235): "重复范围开始", ("约会", 0x8236): "重复范围结束", ("约会", 0x8238): "全部参与人",
    ("约会", 0x823B): "必选参与人", ("约会", 0x823C): "可选参与人",
    ("通用", 0x8501): "提前提醒（分钟）", ("通用", 0x8502): "提醒时间", ("通用", 0x8503): "设了提醒",
    ("通用", 0x8506): "私密", ("通用", 0x8516): "开始时间（通用）", ("通用", 0x8517): "结束时间（通用）",
    ("通用", 0x8530): "旗标说明", ("通用", 0x8539): "公司", ("通用", 0x853A): "联系人",
    ("通用", 0x8552): "Outlook 内部版本", ("通用", 0x8554): "Outlook 版本", ("通用", 0x8560): "提醒触发时间",
    ("通用", 0x8580): "收发账户",
    ("联系人", 0x8005): "归档为", ("联系人", 0x8080): "邮箱1显示名", ("联系人", 0x8082): "邮箱1类型",
    ("联系人", 0x8083): "邮箱1", ("联系人", 0x8084): "邮箱1原始显示名", ("联系人", 0x8090): "邮箱2显示名",
    ("联系人", 0x8093): "邮箱2", ("联系人", 0x80A0): "邮箱3显示名", ("联系人", 0x80A3): "邮箱3",
    ("联系人", 0x801A): "住宅地址", ("联系人", 0x801B): "工作地址", ("联系人", 0x801C): "其他地址",
    ("联系人", 0x802B): "网页", ("联系人", 0x8062): "即时通讯地址", ("联系人", 0x8053): "通讯组名",
    ("联系人", 0x8054): "通讯组成员（一次性地址）", ("联系人", 0x8055): "通讯组成员（条目 ID）",
    ("任务", 0x8101): "任务状态", ("任务", 0x8102): "完成比例", ("任务", 0x8104): "开始日期", ("任务", 0x8105): "截止日期",
    ("任务", 0x810F): "完成日期", ("任务", 0x811C): "已完成", ("任务", 0x811F): "负责人", ("任务", 0x8121): "分配人",
    ("便笺", 0x8B00): "便笺颜色",
}
NAMED, NAMED_ID = {}, {}  # {属性号: 名字}、{(属性集, LID 或字符串名): 属性号}，打开文件时填
PRIVATE_NETS = [(n, tag) for tag, nets in (
    ("内网", ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")),
    ("链路本地", ("169.254.0.0/16", "fe80::/10")),
    ("运营商 NAT", ("100.64.0.0/10",)),
    ("文档示例段", ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")),  # 出题人常拿它当公网地址用
) for n in nets]


def ensure_dx(mod: str):
    """bash 里的 python 是 Miniconda，没有 pypff：换 dx 把同一条命令原样重跑。"""
    try:
        __import__(mod)
        return
    except ImportError:
        pass
    if DX.is_file() and Path(sys.executable).resolve() != DX.resolve() and not os.environ.get("DX_REEXEC"):
        print(f"（这个 Python 没有 {mod}，换 dx 重跑同一条命令）", file=sys.stderr, flush=True)
        sys.exit(subprocess.call([str(DX), *sys.argv], env=dict(os.environ, DX_REEXEC="1", PYTHONUTF8="1")))
    raise SystemExit(f"没有 {mod}：请用 dx 运行（dx tools/{Path(sys.argv[0]).name} …）")


def safe(fn, default=None):
    try:
        v = fn()
    except Exception:  # noqa: BLE001  libpff 对缺的属性、坏的项目直接抛 IOError/OSError
        return default
    return default if v is None else v


# ---------- 属性 ----------
def props(item) -> dict:
    """{属性号: record_entry}，所有 record set 合在一起（同号取第一个）。"""
    out = {}
    for i in range(safe(lambda: item.number_of_record_sets, 0)):
        rs = safe(lambda: item.get_record_set(i))
        if rs is None:
            continue
        for j in range(safe(lambda: rs.number_of_entries, 0)):
            e = safe(lambda: rs.get_entry(j))
            et = safe(lambda: e.entry_type) if e is not None else None
            if et is not None:
                out.setdefault(et, e)
    return out


def pstr(P: dict, *ids) -> str:
    for i in ids:
        e = P.get(i)
        s = safe(lambda: e.data_as_string) if e is not None else None
        if isinstance(s, str) and s.strip("\x00 "):
            return s.strip("\x00 ").strip()
    return ""


def pint(P: dict, i, default=None):
    e = P.get(i)
    v = safe(lambda: e.data_as_integer) if e is not None else None
    return default if v is None else v


def tm(d):
    """libpff 给的 datetime 是 UTC（不带时区）；1601/1970 之类的空值当没有。"""
    if not isinstance(d, dt.datetime) or d.year < 1980:
        return None
    return d if d.tzinfo else d.replace(tzinfo=UTC)


def fmt_bj(d) -> str:
    return d.astimezone(BJ).strftime("%Y-%m-%d %H:%M:%S") if d else ""


def fmt_utc(d) -> str:
    return d.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S") if d else ""


def prop_value(e) -> str:
    vt = safe(lambda: e.value_type, 0)
    if vt in (0x001F, 0x001E):
        return (safe(lambda: e.data_as_string, "") or "").strip("\x00")
    if vt in (0x0002, 0x0003, 0x0014):
        return str(safe(lambda: e.data_as_integer, ""))
    if vt == 0x000B:
        return str(safe(lambda: e.data_as_boolean, ""))
    if vt == 0x0040:
        d = tm(safe(lambda: e.data_as_datetime))
        return f"{fmt_bj(d)} 北京" if d else "（空）"
    data = safe(lambda: e.data, b"") or b""
    if vt == 0x101F and isinstance(data, bytes) and len(data) >= 4:  # 多个字符串：个数、各自偏移、UTF-16LE 正文
        try:
            n = struct.unpack_from("<I", data, 0)[0]
            offs = list(struct.unpack_from(f"<{n}I", data, 4)) + [len(data)]
            return "；".join(data[offs[k]:offs[k + 1]].decode("utf-16-le", "replace").rstrip("\x00") for k in range(n))
        except (struct.error, ValueError, IndexError):
            pass
    if isinstance(data, bytes):
        return f"[{len(data)} 字节] {data[:32].hex(' ')}{' …' if len(data) > 32 else ''}"
    return str(data)[:200]


# ---------- 文本 ----------
def dec(b) -> str:
    if b is None:
        return ""
    if isinstance(b, str):
        return b.strip("\x00")
    b = b.rstrip(b"\x00")
    for enc in ("utf-8", "gb18030"):
        try:
            return b.decode(enc)
        except UnicodeDecodeError:
            continue
    return b.decode("utf-8", "replace")


def dec_html(b) -> str:
    if isinstance(b, str):
        return b
    b = b.rstrip(b"\x00")
    m = re.search(rb"charset\s*=\s*[\"']?([A-Za-z0-9_\-]+)", b[:4096])
    encs = [m.group(1).decode("ascii", "ignore").lower()] if m else []
    for enc in encs + ["utf-8", "gb18030"]:
        enc = {"gb2312": "gb18030", "gbk": "gb18030"}.get(enc, enc)
        try:
            return b.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return b.decode("utf-8", "replace")


def html_text(s: str) -> str:
    s = re.sub(r"(?is)<(script|style|head|title)\b.*?</\1\s*>", " ", s)
    s = re.sub(r"(?is)<!--.*?-->", " ", s)
    s = re.sub(r"(?i)<br\s*/?>|</(p|div|tr|li|h\d|table|blockquote)\s*>", "\n", s)
    s = re.sub(r"(?s)<[^>]+>", "", s)
    s = htmlmod.unescape(s).replace("\xa0", " ")
    s = re.sub(r"[ \t]+", " ", s)
    return re.sub(r"\n\s*\n+", "\n\n", s).strip()


RTF_SKIP = {"fonttbl", "colortbl", "stylesheet", "info", "pict", "object", "header", "footer", "headerl", "headerr",
            "footerl", "footerr", "headerf", "footerf", "xmlnstbl", "listtable", "listoverridetable", "rsidtbl",
            "generator", "themedata", "colorschememapping", "datastore", "latentstyles", "filetbl", "revtbl"}
RTF_TOKEN = re.compile(r"\\([a-zA-Z]{1,32})(-?\d{1,10})? ?|\\'([0-9a-fA-F]{2})|\\([^a-zA-Z])|([{}])|[\r\n]+|([^\\{}\r\n]+)")


def rtf_text(b) -> str:
    """RTF（含 Outlook 的 \\fromhtml 封装）粗转纯文本，够搜索和阅读用。"""
    s = b.decode("latin-1") if isinstance(b, bytes) else b
    m = re.search(r"\\ansicpg(\d+)", s)
    cp = f"cp{m.group(1)}" if m else "cp936"
    try:
        "".encode(cp)
    except LookupError:
        cp = "cp936"
    out, pend, stack = [], bytearray(), []
    ign, htmlrtf, uc, skip = False, False, 1, 0

    def flush():
        if pend:
            out.append(pend.decode("gb18030" if cp == "cp936" else cp, "replace"))
            pend.clear()

    for mt in RTF_TOKEN.finditer(s):
        word, arg, hexc, ctl, brace, text = mt.groups()
        if brace == "{":
            flush()
            stack.append((uc, ign, htmlrtf))
            continue
        if brace == "}":
            flush()
            uc, ign, htmlrtf = stack.pop() if stack else (1, False, False)
            continue
        if ctl:
            if ctl == "*":
                ign = True
            elif not (ign or htmlrtf) and ctl in "\\{}":
                flush()
                out.append(ctl)
            elif not (ign or htmlrtf) and ctl == "~":
                flush()
                out.append(" ")
            continue
        if word:
            if word in RTF_SKIP:
                ign = True
            elif word == "htmlrtf":
                htmlrtf = arg != "0"
            elif ign or htmlrtf:
                pass
            elif word == "uc":
                uc = int(arg or 1)
            elif word in ("par", "line", "sect", "page", "row"):
                flush()
                out.append("\n")
            elif word in ("tab", "cell"):
                flush()
                out.append("\t")
            elif word == "u" and arg:
                flush()
                c = int(arg)
                out.append(chr(c + 65536 if c < 0 else c))
                skip = uc
            continue
        if hexc:
            if ign or htmlrtf:
                continue
            if skip:
                skip -= 1
                continue
            pend.append(int(hexc, 16))
            continue
        if text:
            if ign or htmlrtf:
                continue
            if skip:
                n = min(skip, len(text))
                text, skip = text[n:], skip - n
            if text:
                flush()
                out.append(text)
    flush()
    return re.sub(r"\n\s*\n+", "\n\n", "".join(out)).strip()


def body_of(m):
    """(正文文本, 来源)：纯文本优先，其次 HTML，再次 RTF。"""
    b = safe(lambda: m.plain_text_body)
    if b:
        t = dec(b).strip()
        if t:
            return t, "纯文本"
    h = safe(lambda: m.html_body)
    if h:
        return html_text(dec_html(h)), "HTML"
    r = safe(lambda: m.rtf_body)
    if r:
        return rtf_text(r), "RTF"
    return "", ""


def clean_subject(s: str) -> str:
    return re.sub(r"^[\x01-\x1f]{1,2}", "", s or "").strip()


def header_ips(hdr: str) -> list:
    """Received 从下往上是邮件走过的路（最下面一条离发件人最近），X-Originating-IP 是网页邮箱记下的发件人 IP。"""
    if not hdr:
        return []
    out = []
    m = re.search(r"^X-Originating-IP:\s*\[?([0-9A-Fa-f:.]{7,45})\]?", hdr, re.M | re.I)
    if m:
        out.append(m.group(1))
    recs = re.findall(r"^Received:(.*?)(?=^\S|\Z)", hdr, re.M | re.S)
    for r in reversed(recs):
        for ip in re.findall(r"[\[(]((?:\d{1,3}\.){3}\d{1,3})[\])]", r):
            if not ip.startswith("127.") and ip not in out:
                out.append(ip)
    return out


def ip_tag(ip: str) -> str:
    import ipaddress

    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "?"
    for net, tag in PRIVATE_NETS:
        if a in ipaddress.ip_network(net):
            return tag
    return "公网"


def ips_str(ips) -> str:
    return ", ".join(f"{ip}（{ip_tag(ip)}）" for ip in ips)


def first_public(ips) -> str:
    """离发件人最近的公网地址：X-Originating-IP 排第一，其次是 Received 从下往上第一个不是内网/链路本地的。"""
    return next((ip for ip in ips if ip_tag(ip) in ("公网", "文档示例段")), "")


# ---------- 打开 / 遍历 ----------
def open_pst(targets, codepage):
    import pypff

    if len(targets) == 2 and re.match(r"fs\d+:", targets[1]) and Path(targets[0]).exists():
        sys.path.insert(0, str(ROOT / "tools"))
        from fslist import need_dissect, resolve  # noqa: E402

        need_dissect()
        import logging

        logging.disable(logging.WARNING)
        try:
            ent, local = resolve(targets[0], targets[1])  # 路径写错时 resolve 自己给出提示并退出
        except SystemExit as e:
            raise SystemExit(f"{e}\n找邮箱文件：grep -iE '\\.(pst|ost)\\b' case/<编号>/files.tsv") from None
        if (local.is_dir() if local else bool(safe(lambda: ent.is_dir(), False))):
            raise SystemExit(f"{targets[1]} 是目录。先找邮箱文件：grep -iE '\\.(pst|ost)\\b' case/<编号>/files.tsv")
        fobj = open(local, "rb") if local else ent.open()
        label = f"{targets[0]} → {targets[1]}"
        stem = targets[1].rstrip("/").rsplit("/", 1)[-1]
    elif len(targets) == 1:
        p = Path(targets[0])
        if p.is_dir():
            hits = sorted(x for x in p.rglob("*") if x.suffix.lower() in (".pst", ".ost"))
            raise SystemExit(f"{p} 是目录。里面的邮箱文件：{'；'.join(map(str, hits[:20])) or '没有 .pst/.ost'}")
        if not p.is_file():
            raise SystemExit(f"找不到 {p}")
        fobj, label, stem = open(p, "rb"), str(p), p.name
    else:
        raise SystemExit("用法：dx tools/pst.py <x.pst>  或  dx tools/pst.py <镜像> \"fsN:/路径/x.pst\"")
    head = fobj.read(16)
    fobj.seek(0)
    if head[:4] != b"!BDN":
        raise SystemExit(f"{label} 不是 PST/OST（文件头 {head[:8].hex(' ')}；PST/OST 以 21 42 44 4e「!BDN」开头）")
    ver = int.from_bytes(head[10:12], "little")
    kind = {b"SM": "PST", b"SO": "OST", b"AB": "PAB 通讯簿"}.get(head[8:10], head[8:10].decode("latin-1"))
    fmt = {14: "ANSI 老格式（Outlook 97-2002）", 15: "ANSI 老格式（Outlook 97-2002）", 23: "Unicode",
           36: "Unicode 4K 页（Outlook 2013 起的 OST）"}.get(ver, f"格式版本 {ver}")
    f = pypff.file()
    if ver in (14, 15):
        safe(lambda: f.set_ascii_codepage(codepage))
    try:
        f.open_file_object(fobj)
    except (OSError, IOError) as e:
        first = str(e).replace("\n", " ")[:300]
        raise SystemExit(f"libpff 打不开 {label}（{kind}，{fmt}）：{first}\n"
                         f"→ 看火眼/美亚的邮件解析结果，或用 strings / cs 直接搜这个文件的内容") from None
    load_names(f)
    return f, fobj, label, stem, f"{kind}，{fmt}"


def load_names(f):
    """读文件的 Name-to-ID 映射（[MS-PST] 2.4.7）：0x0002 是 GUID 流，0x0003 是条目流（每条 8 字节），0x0004 是字符串流。"""
    import uuid

    m = safe(lambda: f.get_name_to_id_map())
    if m is None:
        return
    P = props(m)
    raw = {k: (safe(lambda e=P.get(k): e.data, b"") or b"") for k in (2, 3, 4)}
    guids = [str(uuid.UUID(bytes_le=bytes(raw[2][i:i + 16]))) for i in range(0, len(raw[2]) - 15, 16)]
    ent, sstream = raw[3], raw[4]
    for i in range(0, len(ent) - 7, 8):
        pid, gf, idx = struct.unpack_from("<IHH", ent, i)
        g = gf >> 1
        gname = {1: "MAPI", 2: "公共字符串"}.get(g) or (NAMED_SETS.get(guids[g - 3], guids[g - 3])
                                                       if 0 <= g - 3 < len(guids) else f"GUID#{g}")
        if gf & 1:  # 字符串名：pid 是字符串流里的偏移，开头 4 字节是长度
            if pid + 4 > len(sstream):
                continue
            n = struct.unpack_from("<I", sstream, pid)[0]
            key = bytes(sstream[pid + 4: pid + 4 + n]).decode("utf-16-le", "replace")
            label = "分类标签" if key == "Keywords" else (key if gname == "公共字符串" else f"{gname}:{key}")
        else:
            key = pid
            label = NAMED_LABELS.get((gname, pid), f"{gname} 0x{pid:04X}")
        NAMED[0x8000 + idx] = label
        NAMED_ID[(gname, key)] = 0x8000 + idx


def nval(P: dict, gname: str, key) -> str:
    pid = NAMED_ID.get((gname, key))
    e = P.get(pid) if pid is not None else None
    v = prop_value(e) if e is not None else ""
    return "" if v in ("（空）", "0", "False") else v


def extra_of(P: dict, cls: str) -> str:
    """不是普通邮件的项目，把要紧的命名属性拼成一句：约会的时间地点、联系人邮箱电话、任务截止日期、分类标签。"""
    c = cls.upper()
    parts = []
    if c.startswith(("IPM.APPOINTMENT", "IPM.SCHEDULE.MEETING")):
        st_ = nval(P, "约会", 0x820D) or nval(P, "通用", 0x8516)
        en_ = nval(P, "约会", 0x820E) or nval(P, "通用", 0x8517)
        if st_:
            parts.append(f"{st_} → {en_}")
        for lab, v in (("地点", nval(P, "约会", 0x8208)), ("重复", nval(P, "约会", 0x8232)),
                       ("参与人", nval(P, "约会", 0x8238))):
            if v:
                parts.append(f"{lab} {v}")
    elif c.startswith("IPM.CONTACT"):
        mails = [v for v in (nval(P, "联系人", k) for k in (0x8083, 0x8093, 0x80A3)) if v]
        if mails:
            parts.append("邮箱 " + ", ".join(mails))
        parts += [f"{lab} {pstr(P, pid)}" for pid, lab in ((0x3A1C, "手机"), (0x3A08, "办公电话"), (0x3A09, "住宅电话"),
                                                           (0x3A1A, "主要电话"), (0x3A16, "公司")) if pstr(P, pid)]
    elif c.startswith("IPM.TASK"):
        for lab, v in (("截止", nval(P, "任务", 0x8105)), ("完成于", nval(P, "任务", 0x810F))):
            if v:
                parts.append(f"{lab} {v}")
    elif c.startswith("IPM.DISTLIST"):
        v = nval(P, "联系人", 0x8053)
        if v:
            parts.append(f"通讯组 {v}")
    kw = nval(P, "公共字符串", "Keywords")
    if kw:
        parts.append(f"分类 {kw}")
    return "；".join(parts)


def walk(folder, path, folders, msgs, errs):
    name = safe(lambda: folder.name, "") or ""
    here = f"{path}/{name}" if name else (path or "")
    n = safe(lambda: folder.number_of_sub_messages, 0)
    folders.append((here or "/", n))
    for i in range(n):
        m = safe(lambda: folder.get_sub_message(i))
        if m is None:
            errs.append(f"{here or '/'} 第 {i + 1} 封读不出")
            continue
        msgs.append((here or "/", m))
    for j in range(safe(lambda: folder.number_of_sub_folders, 0)):
        sub = safe(lambda: folder.get_sub_folder(j))
        if sub is None:
            errs.append(f"{here or '/'} 第 {j + 1} 个子文件夹读不出")
            continue
        walk(sub, here, folders, msgs, errs)


def collect(f):
    folders, msgs, errs = [], [], []
    root = safe(lambda: f.root_folder)
    if root is None:
        errs.append("根文件夹读不出")
    else:
        walk(root, "", folders, msgs, errs)
    orphans = 0
    for i in range(safe(lambda: f.number_of_orphan_items, 0)):
        it = safe(lambda: f.get_orphan_item(i))
        if it is not None and hasattr(it, "subject"):
            msgs.append(("（孤立项：已不在任何文件夹里，可能是删除残留）", it))
            orphans += 1
    return folders, msgs, errs, orphans


def recipients(m, P):
    """[(类型, 名字, 地址)]，类型 收件/抄送/密送。"""
    out = []
    r = safe(lambda: m.recipients)
    if r is not None:
        sets = []
        for i in range(safe(lambda: r.number_of_recipients, 0)):
            x = safe(lambda: r.get_recipient(i))
            if x is not None:
                sets.append(x)
        if not sets:
            sets = [x for x in (safe(lambda: r.get_record_set(i)) for i in range(safe(lambda: r.number_of_record_sets, 0)))
                    if x is not None]
        for rs in sets:
            RP = props(rs) if hasattr(rs, "number_of_record_sets") else {
                safe(lambda: e.entry_type): e for e in (safe(lambda: rs.entries, []) or [])}
            typ = {1: "收件", 2: "抄送", 3: "密送"}.get((pint(RP, R_TYPE, 1) or 1) & 0xF, "收件")
            out.append((typ, pstr(RP, R_NAME), pstr(RP, R_SMTP, R_ADDR)))
    if not out:  # 没有收件人表时用显示用的 To/Cc/Bcc 字符串
        for typ, pid in (("收件", P_TO), ("抄送", P_CC), ("密送", P_BCC)):
            for name in filter(None, (x.strip() for x in pstr(P, pid).split(";"))):
                out.append((typ, name, ""))
    return out


def attachments(m):
    out = []
    for i in range(safe(lambda: m.number_of_attachments, 0)):
        a = safe(lambda: m.get_attachment(i))
        if a is None:
            out.append({"name": f"附件{i + 1}（读不出）", "size": None, "obj": None, "method": None})
            continue
        P = props(a)
        name = safe(lambda: a.long_filename, "") or pstr(P, A_LONG, A_SHORT, A_DISP) or f"附件{i + 1}"
        out.append({"name": name, "size": safe(lambda: a.size), "obj": a, "method": pint(P, A_METHOD)})
    return out


def addr(name: str, mail: str) -> str:
    if mail and mail.lower() != (name or "").lower():
        return f"{name} <{mail}>" if name else mail
    return name or mail


def summarize(idx, folder, m) -> dict:
    P = props(m)
    s_smtp, s_addr = pstr(P, P_SSMTP, P_RSMTP), pstr(P, P_SADDR, P_RADDR)
    mail = s_smtp or s_addr  # Exchange 内部发件人的 PR_SENDER_EMAIL_ADDRESS 是 /O=…/CN=… 形式，有 SMTP 就用 SMTP
    rc = recipients(m, P)
    flags = pint(P, P_FLAGS, 0) or 0
    hdr = safe(lambda: m.transport_headers, "") or ""
    if isinstance(hdr, bytes):
        hdr = dec(hdr)
    atts = attachments(m)
    st = []
    if flags & 0x8:
        st.append("草稿")
    st.append("已读" if flags & 0x1 else "未读")
    if atts:
        st.append(f"附件{len(atts)}")
    st += {2: ["已标旗（待跟进）"], 1: ["旗标已完成"]}.get(pint(P, 0x1090, 0), [])
    return {
        "idx": idx, "folder": folder, "obj": m, "P": P,
        "cls": pstr(P, P_CLASS) or "?",
        "subject": clean_subject(safe(lambda: m.subject, "") or pstr(P, P_SUBJECT)),
        "sender": addr(safe(lambda: m.sender_name, "") or pstr(P, P_SNAME, P_RNAME), mail),
        "sender_x500": s_addr if s_addr and s_addr != mail else "",
        "sent": tm(safe(lambda: m.client_submit_time)), "recv": tm(safe(lambda: m.delivery_time)),
        "created": tm(safe(lambda: m.creation_time)), "modified": tm(safe(lambda: m.modification_time)),
        "to": [addr(n, a) for t, n, a in rc if t == "收件"], "cc": [addr(n, a) for t, n, a in rc if t == "抄送"],
        "bcc": [addr(n, a) for t, n, a in rc if t == "密送"],
        "atts": atts, "flags": "、".join(st), "hdr": hdr, "ips": header_ips(hdr),
        "msgid": pstr(P, P_MSGID), "size": pint(P, P_SIZE), "extra": extra_of(P, pstr(P, P_CLASS)),
    }


def att_str(atts) -> str:
    return "；".join(f"{a['name']}（{a['size']} 字节）" if a["size"] is not None else a["name"] for a in atts)


def when(r) -> str:
    return fmt_bj(r["sent"] or r["recv"] or r["created"])


def line(r) -> str:
    to = "; ".join(r["to"][:3]) + (f" 等 {len(r['to'])} 人" if len(r["to"]) > 3 else "")
    cc = f" 抄送 {len(r['cc'])}" if r["cc"] else ""
    cls = "" if r["cls"].upper().startswith("IPM.NOTE") else f"〔{r['cls']}〕"
    att = f"  [附件：{', '.join(a['name'] for a in r['atts'][:4])}{' …' if len(r['atts']) > 4 else ''}]" if r["atts"] else ""
    ext = f"  （{r['extra'][:160]}）" if r.get("extra") else ""
    return f"#{r['idx']:<5} {when(r) or '（无时间）':<19}  {r['sender'][:60]} → {to[:100]}{cc}  {cls}{r['subject'][:100]}{att}{ext}"


# ---------- 输出 ----------
def show(r, export_dir):
    m = r["obj"]
    print(f"== #{r['idx']}  {r['folder']}")
    print(f"类别：{r['cls']}    状态：{r['flags']}    大小：{r['size']}")
    print(f"主题：{r['subject']}")
    print(f"发件人：{r['sender']}" + (f"（Exchange 地址 {r['sender_x500']}）" if r["sender_x500"] else ""))
    for k, lab in (("to", "收件人"), ("cc", "抄送"), ("bcc", "密送")):
        if r[k]:
            print(f"{lab}（{len(r[k])}）：{'; '.join(r[k])}")
    for k, lab in (("sent", "发送"), ("recv", "送达"), ("created", "创建"), ("modified", "修改")):
        if r[k]:
            print(f"{lab}时间：{fmt_bj(r[k])} 北京（{fmt_utc(r[k])} UTC）")
    if r["extra"]:
        print(f"要点（约会/联系人/任务的命名属性）：{r['extra']}")
    if r["msgid"]:
        print(f"Message-ID：{r['msgid']}")
    if r["ips"]:
        print(f"信头里的 IP（最早一跳在前；有 X-Originating-IP 时它排第一）：{ips_str(r['ips'])}")
        fp = first_public(r["ips"])
        if fp:
            print(f"  离发件人最近的公网 IP：{fp}（内网、链路本地的是发件方服务器内部的跳，不是发件人）")
    body, src = body_of(m)
    print(f"\n---- 正文（{src or '没有正文'}，{len(body)} 字）----")
    print(body[:20000] + ("\n…（正文太长，--export 存全文）" if len(body) > 20000 else ""))
    if r["atts"]:
        print(f"\n---- 附件（{len(r['atts'])}）----")
        for a in r["atts"]:
            meth = {5: "（嵌入的邮件）", 6: "（OLE 对象）"}.get(a["method"], "")
            print(f"  {a['name']}  {a['size'] if a['size'] is not None else '?'} 字节{meth}")
    if r["hdr"]:
        hl = r["hdr"].splitlines()
        print(f"\n---- 信头（{len(hl)} 行）----")
        print("\n".join(hl[:80]) + ("\n…" if len(hl) > 80 else ""))
    print("\n---- 全部属性（正文、信头另见上面）----")
    for et, e in sorted(r["P"].items()):
        if et in BODY_PROPS:
            continue
        v = re.sub(r"(?:[ \t]*\r?\n[ \t]*)+", " ⏎ ", prop_value(e)).strip()
        print(f"  0x{et:04X} {PROP_NAMES.get(et) or NAMED.get(et, '')}：{v[:300]}{' …' if len(v) > 300 else ''}")
    if export_dir is None:
        return
    d = Path(export_dir)
    d.mkdir(parents=True, exist_ok=True)
    (d / "正文.txt").write_text(body, encoding="utf-8")
    h = safe(lambda: m.html_body)
    if h:
        (d / "正文.html").write_bytes(h if isinstance(h, bytes) else h.encode("utf-8"))
    if r["hdr"]:
        (d / "信头.txt").write_text(r["hdr"], encoding="utf-8")
    for i, a in enumerate(r["atts"], 1):
        if a["obj"] is None or not a["size"]:
            continue
        safe_name = re.sub(r'[\\/:*?"<>|\x00-\x1f]', "_", a["name"]) or f"附件{i}"
        dst = d / f"{i:02d}_{safe_name}"
        try:
            a["obj"].seek_offset(0)
            with open(dst, "wb") as fh:
                left = a["size"]
                while left > 0:
                    chunk = a["obj"].read_buffer(min(left, 8 << 20))
                    if not chunk:
                        break
                    fh.write(chunk)
                    left -= len(chunk)
            print(f"已存附件：{dst.as_posix()}（{dst.stat().st_size} 字节）")
        except Exception as e:  # noqa: BLE001
            print(f"附件 {a['name']} 存不出：{type(e).__name__}: {str(e)[:120]}")
    print(f"正文/信头已存到 {d.as_posix()}/")


def cell(s) -> str:
    return str(s or "").replace("\t", " ").replace("\r", " ").replace("\n", " | ")


def write_case(rows, eid, stem, label, fmt):
    out = ROOT / "case" / eid
    out.mkdir(parents=True, exist_ok=True)
    base = re.sub(r"[^\w.\-]+", "_", Path(stem).stem)[:60] or "mail"
    tsv, txt = out / f"mail_{base}.tsv", out / f"mail_{base}.txt"
    cols = ["序号", "文件夹", "类别", "发送(北京)", "送达(北京)", "发送(UTC)", "发件人", "收件人", "抄送", "密送", "主题",
            "附件", "状态", "信头IP", "最近公网IP", "Message-ID", "要点", "正文前200字"]
    with open(tsv, "w", encoding="utf-8", newline="\n") as ft, open(txt, "w", encoding="utf-8", newline="\n") as fx:
        ft.write("\t".join(cols) + "\n")
        fx.write(f"# 邮箱全文（pst.py）来源：{label}（{fmt}）；每封以 ==== #序号 开头，时间为北京时间\n")
        for r in rows:
            body, src = body_of(r["obj"])
            ft.write("\t".join(cell(x) for x in (
                r["idx"], r["folder"], r["cls"], fmt_bj(r["sent"]), fmt_bj(r["recv"]), fmt_utc(r["sent"]), r["sender"],
                "; ".join(r["to"]), "; ".join(r["cc"]), "; ".join(r["bcc"]), r["subject"], att_str(r["atts"]), r["flags"],
                ips_str(r["ips"]), first_public(r["ips"]), r["msgid"], r["extra"], body[:200])) + "\n")
            fx.write(f"\n==== #{r['idx']}  {r['folder']}  〔{r['cls']}〕\n主题：{r['subject']}\n发件人：{r['sender']}\n")
            for k, lab in (("to", "收件人"), ("cc", "抄送"), ("bcc", "密送")):
                if r[k]:
                    fx.write(f"{lab}：{'; '.join(r[k])}\n")
            fx.write(f"发送：{fmt_bj(r['sent'])}  送达：{fmt_bj(r['recv'])}  状态：{r['flags']}\n")
            if r["atts"]:
                fx.write(f"附件：{att_str(r['atts'])}\n")
            if r["extra"]:
                fx.write(f"要点：{r['extra']}\n")
            if r["ips"]:
                fx.write(f"信头 IP：{ips_str(r['ips'])}；离发件人最近的公网 IP：{first_public(r['ips']) or '无'}\n")
            fx.write(f"---- 正文（{src or '没有'}）\n{body[:MAX_BODY]}\n")
    return tsv, txt


def mk_search(words, exact=False, vocab=True):
    """返回 (search, 说明)。search(文字) → (起点, 长度) 或 None，几个词任一命中，不分大小写。
    默认简体、繁体、港式写法一起认，vocab 时再补常见的港式说法（表在 tools/zhvar.py）；
    exact 或 zhvar 用不了时按字面搜（和以前一样）。说明是给人看的一句话，没做折叠时是空串。"""
    words = [w for w in words if w]
    if zhvar is not None and not exact:
        try:
            return zhvar.searcher(words, vocab)
        except Exception:  # noqa: BLE001
            pass
    low = [w.lower() for w in words]

    def lit(text):
        t = text.lower()
        for w in low:
            k = t.find(w)
            if k >= 0:
                return k, len(w)
        return None

    return lit, ""


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ensure_dx("pypff")
    ap = argparse.ArgumentParser(description="Outlook PST/OST：文件夹、邮件列表、正文、附件（只读）")
    ap.add_argument("targets", nargs="+", help="x.pst  或  <镜像> \"fsN:/路径/x.pst\"")
    ap.add_argument("--name", help="另存 case/<编号>/mail_<文件名>.tsv 和 .txt")
    ap.add_argument("--find", action="append", default=[], help="主题/人/正文/附件名/信头里的词（可多个）")
    ap.add_argument("--exact", action="store_true", help="--find 只按原字搜（默认简体、繁体、港式写法一起认）")
    ap.add_argument("--folder", help="文件夹路径里有这个词")
    ap.add_argument("--sort", choices=["folder", "time"], default="folder")
    ap.add_argument("--show", type=int, help="看第 N 封的全部内容")
    ap.add_argument("--export", nargs="?", const="", default=None, help="和 --show 一起：存正文、信头、附件（默认 tmp/mail/<N>/）")
    ap.add_argument("--max", type=int, default=300, help="屏幕上最多列多少封（默认 300；--name 的文件不受限）")
    ap.add_argument("--codepage", default="cp936", help="ANSI 老格式 PST 的字符串编码（默认 cp936）")
    a = ap.parse_args()

    f, fobj, label, stem, fmt = open_pst(a.targets, a.codepage)
    folders, msgs, errs, orphans = collect(f)
    rows = []
    for i, (folder, m) in enumerate(msgs, 1):
        try:
            rows.append(summarize(i, folder, m))
        except Exception as e:  # noqa: BLE001
            errs.append(f"#{i} 解析出错：{type(e).__name__}: {str(e)[:80]}")
    size = safe(lambda: f.size, 0) or 0
    print(f"== {label}：{fmt}，{size / 2**20:.1f} MB；文件夹 {len(folders)} 个，项目 {len(rows)} 个"
          + (f"（其中孤立项 {orphans} 个）" if orphans else ""))
    if errs:
        print(f"⚠ {len(errs)} 处读不出：{'；'.join(errs[:5])}{' …' if len(errs) > 5 else ''}")

    if a.show is not None:
        r = next((x for x in rows if x["idx"] == a.show), None)
        if r is None:
            raise SystemExit(f"没有 #{a.show}（共 {len(rows)} 个，序号从 1 开始）")
        exp = None if a.export is None else (a.export or str(ROOT / "tmp" / "mail" / str(a.show)))
        show(r, exp)
        return 0

    sel = rows
    if a.folder:
        sel = [r for r in sel if a.folder.lower() in r["folder"].lower()]
    if a.find:
        search, note = mk_search(a.find, a.exact)
        hit = []
        for r in sel:
            meta = " ".join([r["subject"], r["sender"], r["sender_x500"], *r["to"], *r["cc"], *r["bcc"],
                             *(x["name"] for x in r["atts"]), r["hdr"], r["extra"]])
            if search(meta):
                hit.append((r, ""))
                continue
            body = body_of(r["obj"])[0]
            pos = search(body)
            if pos:
                k, n = pos
                snip = body[max(0, k - 40): k + n + 60].replace("\n", " ")
                hit.append((r, f"正文：…{snip}…"))
        print(f"--find {' / '.join(a.find)}：{len(hit)} 个命中" + (f"（{note}）" if note else ""))
        sel = [r for r, _ in hit]
        snips = {r["idx"]: s for r, s in hit}
    else:
        snips = {}
    if a.sort == "time":
        sel = sorted(sel, key=lambda r: (when(r) or "9999", r["idx"]))

    if not a.find and not a.folder:
        print("\n文件夹（封数；路径里的空名是根）：")
        for path, n in folders:
            print(f"  {path}  {n}")
    print(f"\n项目（{'按发送时间' if a.sort == 'time' else '按文件夹顺序'}，时间是北京时间；--show 序号 看全文和附件）：")
    cur = None
    for r in sel[: a.max]:
        if a.sort == "folder" and r["folder"] != cur:
            cur = r["folder"]
            print(f"[{cur}]")
        print("  " + line(r))
        if snips.get(r["idx"]):
            print(f"         {snips[r['idx']][:200]}")
    if len(sel) > a.max:
        print(f"…还有 {len(sel) - a.max} 个没列（--max 调大，或 --find / --folder 缩小，或 --name 存成表）")
    if a.name:
        tsv, txt = write_case(rows, a.name, stem, label, fmt)
        print(f"\n已存：{tsv.relative_to(ROOT).as_posix()}（每封一行，{len(rows)} 行）；{txt.relative_to(ROOT).as_posix()}（全部正文，cs 能搜）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
