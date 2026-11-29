#!/usr/bin/env python3
"""lookup = 离线查询：IP 归属地、手机号段和座机区号、身份证号、银行卡号、IMEI。只用标准库，不联网。

用法（pi 的 bash 里直接敲 lookup，包装脚本是 tools/bin/lookup）：
  lookup 13800138000 114.114.114.114 11010519491231002X   自动判断类型，一次可以查多个
  lookup ip 1.2.3.4 …            IPv4 归属地（ip2region 离线库）；IPv6 只认内网、回环、IPv4 映射这几类
  lookup phone 1380013 …         手机号（看前 7 位）→ 省、市、运营商、区号；也认座机（010-12345678、0755）
  lookup id 11010519491231002X   身份证：校验位、地区（含已撤销的老代码）、出生日期、性别；15 位会转成 18 位
  lookup card 6222…              银行卡：卡组织（按号段）和 Luhn 校验；不带发卡行表，银行名看检材
  lookup imei 490154203237518    IMEI：Luhn 校验位、TAC（前 8 位）；14 位补校验位，16 位按 IMEISV 算
  lookup --extract 文件 … [--top 50]   从文本里抠出 IPv4、手机号、身份证号，去重计数后逐个查；文件写 - 读标准输入
  lookup --selftest              核对数据文件的 SHA-256，再跑一组已知答案
  要查的值写成 - 时，从标准输入读，一行一个。

输出一行一条，制表符分隔：输入、类型、结果、备注；最后一行写用到的离线库版本。
口径：离线库是某个时间点的快照。检材里已经显示了归属地的，以检材为准；用了本工具的结论，写明“离线库 + 版本”。
手机号段查到的是开户地和原运营商，携号转网以后现运营商可能不同。IP 归属一般只准到城市，移动网络和云主机常常不准。
数据来源和许可证见 tools/lookup-data/SOURCES.md。phone.dat 的上游没有给许可证，只供自己比赛用，不要外发。
"""
import datetime
import hashlib
import ipaddress
import json
import re
import struct
import sys
from collections import Counter, defaultdict
from pathlib import Path

DATA = Path(__file__).resolve().parent / "lookup-data"
# 文件名、字节数、SHA-256、版本说明（和 lookup-data/SOURCES.md 一致）
FILES = {
    "ip": ("ip2region_v4.xdb", 11122036,
           "8e31bbdccb5bf21028af10592d4312ec975da0bffa108c0c5d862a12190f9ad3", "ip2region@c1a1fc7（库内时间 2026-08-28）"),
    "phone": ("phone.dat", 4665431,
              "5858836c6a472a706a690a55419d589ccbcd9e72721852642280d9e10e379bc2",
              "pangongzi/phone@a0076a7（号段 2025-02）"),
    "id": ("areas.json", 2829905,
           "d5334729dc1750b168a2bbec64ec86d889e7f1af306fe05e140e0c3e39002b34",
           "GB2260 行政区划代码@aa9f31b（1981–2025）"),
}
KINDS = ("ip", "phone", "id", "card", "imei")
USED = set()
_raw = {}


class DataError(Exception):
    pass


def raw(kind):
    if kind not in _raw:
        name, size, _sha, _ver = FILES[kind]
        p = DATA / name
        try:
            b = p.read_bytes()
        except OSError as e:
            raise DataError(f"缺数据文件 {p}（{e.strerror}）")
        if len(b) != size:
            raise DataError(f"{p} 有 {len(b)} 字节，应为 {size}：文件不完整，重新拷一份再跑 lookup --selftest")
        _raw[kind] = b
    USED.add(kind)
    return _raw[kind]


# ---------------------------------------------------------------- IP
SPECIAL_V4 = sorted(((ipaddress.ip_network(n), t) for n, t in (
    ("0.0.0.0/8", "本网络/未指定地址"),
    ("10.0.0.0/8", "内网地址（RFC 1918）"),
    ("100.64.0.0/10", "运营商级 NAT 地址（CGNAT），公网上查不到归属"),
    ("127.0.0.0/8", "本机回环"),
    ("169.254.0.0/16", "链路本地地址（没拿到 DHCP 时系统自配）"),
    ("172.16.0.0/12", "内网地址（RFC 1918）"),
    ("192.0.0.0/24", "IETF 协议分配地址"),
    ("192.0.2.0/24", "文档示例地址（TEST-NET-1）"),
    ("192.168.0.0/16", "内网地址（RFC 1918）"),
    ("198.18.0.0/15", "网络测试地址；Clash/mihomo 等代理的 fake-ip 默认用这一段，见到它多半开着代理"),
    ("198.51.100.0/24", "文档示例地址（TEST-NET-2）"),
    ("203.0.113.0/24", "文档示例地址（TEST-NET-3）"),
    ("224.0.0.0/4", "组播地址"),
    ("240.0.0.0/4", "保留地址"),
    ("255.255.255.255/32", "广播地址"),
)), key=lambda x: -x[0].prefixlen)
SPECIAL_V6 = [(ipaddress.ip_network(n), t) for n, t in (
    ("fc00::/7", "唯一本地地址（ULA），相当于内网"),
    ("fe80::/10", "链路本地地址，只在本网段有效"),
    ("2001:db8::/32", "文档示例地址"),
    ("ff00::/8", "组播地址"),
)]
_ip_checked = False


def ip_db():
    global _ip_checked
    b = raw("ip")
    if not _ip_checked:
        ver = struct.unpack_from("<H", b, 0)[0]
        if ver not in (2, 3):
            raise DataError(f"IP 库头部版本号是 {ver}，不认识")
        if ver == 3 and struct.unpack_from("<H", b, 16)[0] != 4:
            raise DataError("这个 xdb 不是 IPv4 库")
        _ip_checked = True
    return b


def xdb_find(n):
    """ip2region xdb：256 字节头 + 256×256 向量索引（每格 8 字节）+ 14 字节一条的段索引，全是小端。"""
    b = ip_db()
    try:
        sptr, eptr = struct.unpack_from("<II", b, 256 + ((n >> 24) * 256 + (n >> 16 & 0xFF)) * 8)
        if not sptr or eptr < sptr:
            return None
        lo, hi = 0, (eptr - sptr) // 14
        while lo <= hi:
            m = (lo + hi) // 2
            sip, eip, dlen, dptr = struct.unpack_from("<IIHI", b, sptr + m * 14)
            if n < sip:
                hi = m - 1
            elif n > eip:
                lo = m + 1
            else:
                if dptr + dlen > len(b):
                    raise DataError("IP 库指针越界：文件坏了，跑 lookup --selftest")
                return b[dptr:dptr + dlen].decode("utf-8", "replace")
    except struct.error:
        raise DataError("IP 库读越界：文件坏了，跑 lookup --selftest")
    return None


def fmt_region(r):
    """xdb 3 的记录是“国家|省份|城市|ISP|国家代码”，没有的字段写 0；国外地址是英文。"""
    f = r.split("|")
    if f[0] == "Reserved":
        return "保留/专用地址（离线库标为 Reserved）"
    isp = f[3] if len(f) == 5 and f[3] != "0" else ""
    words = []
    for x in (f[:3] if len(f) == 5 else f):
        if x and x != "0" and x not in words:
            words.append(x)
    if not words and not isp:
        return "离线库里只有空记录"
    return " ".join(words) + (f" · {isp}" if isp else "")


def look_v4(a):
    for net, txt in SPECIAL_V4:
        if a in net:
            return txt, "专用/保留地址，不查归属库"
    r = xdb_find(int(a))
    if not r:
        return "离线库里没有这个地址", ""
    return fmt_region(r), f"原始记录 {r}"


def look_ip(s):
    t = s.strip().strip("\"'(),;，；")
    m = re.fullmatch(r"(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}", t) or re.fullmatch(r"\[([0-9A-Fa-f:.%\w]+)\](?::\d{1,5})?", t)
    if m:
        t = m.group(1)
    try:
        a = ipaddress.ip_address(t.split("%")[0])
    except ValueError:
        return [(s, "IP", "不是合法的 IP 地址", "IPv4 每段 0–255，不能有前导零")]
    if a.version == 4:
        res, note = look_v4(a)
        return [(s, "IPv4", res, note)]
    inner = a.ipv4_mapped or a.sixtofour
    if inner:
        res, note = look_v4(inner)
        how = "IPv4 映射地址" if a.ipv4_mapped else "6to4 地址"
        return [(s, "IPv6", res, f"{how}，内嵌 {inner}" + (f"；{note}" if note else ""))]
    if a.is_loopback:
        return [(s, "IPv6", "本机回环（::1）", "")]
    if a.is_unspecified:
        return [(s, "IPv6", "未指定地址（::）", "")]
    for net, txt in SPECIAL_V6:
        if a in net:
            return [(s, "IPv6", txt, "")]
    return [(s, "IPv6", "公网 IPv6：离线库只有 IPv4，查不了", "检材里有归属地就用检材的")]


# ---------------------------------------------------------------- 手机号 / 座机
CARRIER = {0: "运营商未知", 1: "中国移动", 2: "中国联通", 3: "中国电信", 4: "中国电信（虚拟运营商）",
           5: "中国联通（虚拟运营商）", 6: "中国移动（虚拟运营商）", 7: "中国广电", 8: "中国广电（虚拟运营商）"}
_phone = None


def phone_db():
    """phone.dat：4 字节版本 + 4 字节索引起点；记录区是“省|市|邮编|区号\\0”；索引 9 字节一条（7 位号段、记录偏移、运营商）。"""
    global _phone
    if _phone is None:
        b = raw("phone")
        first = struct.unpack_from("<I", b, 4)[0]
        if not 8 <= first < len(b) or (len(b) - first) % 9:
            raise DataError("phone.dat 格式不对")
        zones = defaultdict(list)
        for rec in b[8:first].split(b"\0"):
            f = rec.decode("utf-8", "replace").split("|")
            if len(f) == 4 and f[3].startswith("0") and f"{f[0]} {f[1]}" not in zones[f[3]]:
                zones[f[3]].append(f"{f[0]} {f[1]}")
        _phone = (b, first, (len(b) - first) // 9, zones)
    return _phone


def phone_prefix(p7):
    b, first, n, _ = phone_db()
    lo, hi = 0, n - 1
    while lo <= hi:
        m = (lo + hi) // 2
        p, off, typ = struct.unpack_from("<IIB", b, first + 9 * m)
        if p < p7:
            lo = m + 1
        elif p > p7:
            hi = m - 1
        else:
            end = b.find(b"\0", off)
            if not 8 <= off < first or end < 0:
                raise DataError("phone.dat 记录偏移越界：文件坏了")
            return b[off:end].decode("utf-8", "replace").split("|"), typ
    return None


def look_phone(s):
    t = re.sub(r"[\s\-()（）]", "", s)
    t = re.sub(r"^(?:\+86|0086|86)(?=1[3-9]\d{9}$)", "", t)
    if t.startswith("106") and re.fullmatch(r"\d{8,20}", t):
        return [(s, "短信端口", "106 开头的短信端口号（企业和平台群发用），不是个人手机号", "")]
    if re.fullmatch(r"(?:400|800)\d{7}", t):
        return [(s, "服务号", "400/800 企业服务号，不分地区", "")]
    if re.fullmatch(r"1[3-9]\d{5,9}", t):
        kind = "手机号" if len(t) == 11 else "手机号段"
        odd = "" if len(t) in (7, 11) else "位数不对，只按前 7 位查"
        hit = phone_prefix(int(t[:7]))
        if not hit:
            return [(s, kind, "号段库里没有（新号段、物联网号，或者号码是编的）", odd)]
        f, typ = hit
        f += [""] * (4 - len(f))
        note = "；".join(x for x in (f"区号 {f[3]}" if f[3] else "", f"邮编 {f[2]}" if f[2] else "", odd) if x)
        return [(s, kind, f"{f[0]} {f[1]} · {CARRIER.get(typ, '运营商未知')}", note)]
    if re.fullmatch(r"0\d{2,3}", t) or re.fullmatch(r"0\d{9,11}", t):
        zones = phone_db()[3]
        for code in ((t[:3], t[:4]) if t[1] in "12" else (t[:4], t[:3])):
            if code in zones:
                return [(s, "区号" if len(t) <= 4 else "座机", " / ".join(zones[code]),
                         f"区号 {code}（区号表取自号段库，只到地级市）")]
        return [(s, "座机", "区号不在表里", "")]
    return [(s, "电话", "认不出号码格式", "手机号是 1 开头 11 位；座机是 0 开头带区号")]


# ---------------------------------------------------------------- 身份证
W = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
_areas = None


def id_check(s17):
    return "10X98765432"[sum(int(c) * w for c, w in zip(s17, W)) % 11]


def areas():
    global _areas
    if _areas is None:
        try:
            _areas = json.loads(raw("id").decode("utf-8"))["areas"]
        except (ValueError, KeyError, TypeError) as e:
            raise DataError(f"areas.json 读不了：{e}")
    return _areas


def current_path(code, hops=0):
    ents = areas().get(code) or []
    act = [e for e in ents if e.get("status") == "active"]
    if act:
        return f"{code} {act[-1].get('path')}"
    for e in sorted(ents, key=lambda e: e.get("start_year") or "", reverse=True):
        new = re.findall(r"\d{6}", e.get("new_code") or "")
        if new and new[0] != code and hops < 5:
            return current_path(new[0], hops + 1)
    return code + (f" {ents[-1].get('path')}" if ents else "")


def fmt_entries(code, ents):
    ents = sorted(ents, key=lambda e: e.get("start_year") or "")
    if len(ents) == 1 and ents[0].get("status") == "active":
        return ents[0].get("path") or ents[0].get("name") or code
    parts = []
    for e in ents:
        span = f"{e.get('start_year') or '?'}–{e.get('end_year') or '今'}"
        new = re.findall(r"\d{6}", e.get("new_code") or "")
        extra = ""
        if e.get("status") == "retired":
            extra = "，已撤销" + (f"，现为 {'、'.join(current_path(c) for c in new[:3])}" if new else "")
        elif e.get("status") == "变更" and new and new[0] != code:
            extra = f"，后改用代码 {new[0]}"
        parts.append(f"{e.get('path') or e.get('name')}（{span}{extra}）")
    return " → ".join(parts)


def area_desc(code):
    """返回（地区说明, 是否认到地市以下）。身份证前 6 位是首次登记时的代码，老代码撤销了也照样有效。"""
    a = areas()
    if a.get(code):
        return fmt_entries(code, a[code]), True
    if code == "830000":
        return "台湾居民居住证（830000）", True
    for c, lvl in ((code[:4] + "00", "地市"), (code[:2] + "0000", "省")):
        if c != code and a.get(c):
            return f"{fmt_entries(c, a[c])}（县级代码 {code} 表里没有，只认到{lvl}）", lvl == "地市"
    return f"地区码 {code} 不在 1981 年以来的行政区划表里", False


def id_fields(t):
    notes = []
    if t[0] == "9":
        prov = (areas().get(t[1:3] + "0000") or [{}])[-1].get("path")
        region = f"外国人永久居留身份证（2023 版）：{prov or '省级代码 ' + t[1:3]}受理，国籍代码 {t[3:6]}"
        found = bool(prov)
        notes.append("国籍代码是 ISO 3166-1 数字码，如 840 美国、410 韩国、392 日本")
    else:
        region, found = area_desc(t[:6])
        if t[:2] in ("81", "82", "83"):
            notes.append("81/82/83 开头是港澳台居民居住证")
    y, m, d = int(t[6:10]), int(t[10:12]), int(t[12:14])
    today = datetime.date.today()
    try:
        bd = datetime.date(y, m, d)
    except ValueError:
        bd = None
    if bd is None or bd > today or y < 1880:
        born, ok = f"出生日期 {t[6:14]} 不合法", False
    else:
        born, ok = bd.isoformat(), True
        notes.append(f"按今天算 {today.year - y - ((today.month, today.day) < (m, d))} 岁")
    sex = "男" if int(t[16]) % 2 else "女"
    return f"{region} · {born} · {sex}", notes, found and ok


def _id(s):
    t = re.sub(r"\s", "", s).upper()
    if re.fullmatch(r"\d{15}", t):
        t18 = t[:6] + "19" + t[6:]
        t18 += id_check(t18)
        res, notes, plausible = id_fields(t18)
        notes.insert(0, f"一代 15 位证，没有校验位；转成 18 位是 {t18}")
        return [(s, "身份证", res, "；".join(notes))], plausible
    if re.fullmatch(r"\d{17}[\dX]", t):
        res, notes, plausible = id_fields(t)
        want = id_check(t[:17])
        if want == t[17]:
            notes.insert(0, "校验位正确")
        else:
            notes.insert(0, f"校验位不对（第 18 位应为 {want}）：抄错了一位，或者号是编的")
            if luhn_ok(t):
                notes.append("这串数满足 Luhn，也可能是 18 位银行卡号")
        return [(s, "身份证", res, "；".join(notes))], plausible and want == t[17]
    return [(s, "身份证", "不是 15 位或 18 位身份证号", "")], False


def look_id(s):
    return _id(s)[0]


# ---------------------------------------------------------------- 银行卡 / IMEI
def luhn_ok(d):
    total = 0
    for i, ch in enumerate(reversed(d)):
        x = int(ch)
        if i % 2:
            x = x * 2 - 9 if x > 4 else x * 2
        total += x
    return total % 10 == 0


def luhn_digit(payload):
    return next(c for c in "0123456789" if luhn_ok(payload + c))


def card_network(d):
    n2, n3, n4 = int(d[:2]), int(d[:3]), int(d[:4])
    if d.startswith("62"):
        return "银联"
    if d.startswith("4"):
        return "Visa"
    if 51 <= n2 <= 55 or 2221 <= n4 <= 2720:
        return "Mastercard"
    if n2 in (34, 37):
        return "American Express"
    if 3528 <= n4 <= 3589:
        return "JCB"
    if d.startswith("6011") or d.startswith("65") or 644 <= n3 <= 649:
        return "Discover"
    if n2 in (36, 38, 39) or 300 <= n3 <= 305:
        return "Diners Club"
    return "卡组织认不出"


def look_card(s):
    t = re.sub(r"[\s\-]", "", s)
    if not re.fullmatch(r"\d{12,19}", t):
        return [(s, "银行卡", "不是 12–19 位数字", "")]
    if luhn_ok(t):
        return [(s, "银行卡", f"{card_network(t)} · {len(t)} 位 · Luhn 通过",
                 "发卡行看检材（App、短信、流水里的银行名）；离线表不带 BIN")]
    return [(s, "银行卡", f"{card_network(t)} · {len(t)} 位 · Luhn 不通过",
             f"按 Luhn 末位应为 {luhn_digit(t[:-1])}：多半抄错或是编的；个别老卡号不走 Luhn，下结论前对照检材")]


def look_imei(s):
    t = re.sub(r"[\s\-/]", "", s)
    if re.fullmatch(r"\d{15}", t):
        if luhn_ok(t):
            return [(s, "IMEI", f"校验位正确 · TAC {t[:8]}", "TAC 是型号核准号，对应厂商和型号要另查")]
        return [(s, "IMEI", f"校验位不对 · TAC {t[:8]}", f"按 Luhn 末位应为 {luhn_digit(t[:14])}")]
    if re.fullmatch(r"\d{14}", t):
        return [(s, "IMEI", f"14 位没带校验位，补全是 {t}{luhn_digit(t)} · TAC {t[:8]}", "")]
    if re.fullmatch(r"\d{16}", t):
        return [(s, "IMEISV", f"末 2 位 {t[14:]} 是软件版本；对应 IMEI {t[:14]}{luhn_digit(t[:14])} · TAC {t[:8]}", "")]
    if re.fullmatch(r"[0-9A-Fa-f]{14}", t):
        return [(s, "MEID", "MEID（CDMA 设备号，十六进制 14 位，没有校验位）", "")]
    return [(s, "IMEI", "不是 14–16 位数字", "")]


# ---------------------------------------------------------------- 自动判断 / 抠号
def look_auto(s):
    t = s.strip().strip("\"'(),;，；。")
    c = re.sub(r"[\s\-()（）]", "", t)
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?", t) or (t.count(":") >= 2 and re.fullmatch(r"[\[\]0-9A-Fa-f:.%\w]+", t)):
        return look_ip(t)
    if c.startswith("106") or re.fullmatch(r"(?:\+?86|0086)?1[3-9]\d{9}|1[3-9]\d{5}|0\d{9,11}|(?:400|800)\d{7}", c):
        return look_phone(t)
    if re.fullmatch(r"\d{17}[\dXx]", c):
        return look_id(c)
    if re.fullmatch(r"\d{15}", c):
        rows, plausible = _id(c)
        if luhn_ok(c) and not plausible:
            return look_imei(c)
        return rows if plausible and not luhn_ok(c) else rows + look_imei(c)
    if re.fullmatch(r"\d{16,19}", c):
        return look_card(c)
    if re.fullmatch(r"\d{14}|[0-9A-Fa-f]{14}", c):
        return look_imei(c)
    return [(s, "?", "认不出是什么号", "用子命令指定类型：ip / phone / id / card / imei")]


LOOK = {"ip": look_ip, "phone": look_phone, "id": look_id, "card": look_card, "imei": look_imei}
RE_IP = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\.?\d)")
RE_PHONE = re.compile(r"(?<!\d)(?:\+?86[- ]?)?(1[3-9]\d{9})(?!\d)")
RE_ID = re.compile(r"(?<![\dA-Za-z])(\d{17}[\dXx])(?![\dA-Za-z])")


def safe(fn, v, kind="?"):
    try:
        return fn(v)
    except DataError as e:
        return [(v, kind, f"数据文件有问题：{e}", "")]


def read_text(path):
    b = sys.stdin.buffer.read() if path == "-" else Path(path).read_bytes()
    if b[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return b.decode("utf-16", "replace")
    odd = b[1:8192:2]
    if len(b) > 64 and odd.count(0) > len(odd) * 0.3:
        return b.decode("utf-16-le", "replace")
    try:
        return b.decode("utf-8")
    except UnicodeDecodeError:
        return b.decode("gb18030", "replace")


def scan(texts):
    cnt = {"ip": Counter(), "phone": Counter(), "id": Counter()}
    bad = 0
    for txt in texts:
        cnt["ip"].update(RE_IP.findall(txt))
        cnt["phone"].update(RE_PHONE.findall(txt))
        for m in RE_ID.findall(txt):
            m = m.upper()
            if id_check(m[:17]) == m[17]:
                cnt["id"][m] += 1
            else:
                bad += 1
    return cnt, bad


def extract_rows(cnt, bad, top):
    rows, notes = [], []
    for kind, label in (("ip", "IPv4"), ("phone", "手机号"), ("id", "身份证号")):
        items = cnt[kind].most_common()
        for v, n in items[:top]:
            for r in safe(LOOK[kind], v, kind):
                rows.append((r[0], r[1], r[2], "；".join(x for x in (r[3], f"出现 {n} 次") if x)))
        if len(items) > top:
            notes.append(f"{label}共 {len(items)} 个，只列了出现最多的 {top} 个（--top 调大）")
    if bad:
        notes.append(f"另有 {bad} 处 18 位数字校验位不对，没当身份证号列出")
    return rows, notes


def emit(rows):
    for r in rows:
        print("\t".join(str(x).replace("\t", " ").replace("\n", " ") for x in r))


def footer(notes=()):
    for n in notes:
        print(f"# {n}")
    if USED:
        vers = " / ".join(FILES[k][3] for k in ("ip", "phone", "id") if k in USED)
        tip = "号段归属≠携号转网后的现运营商。" if "phone" in USED else ""
        print(f"# 离线库：{vers}。检材里已经显示归属地的，以检材为准；答题写明“离线库 + 版本”。{tip}")


# ---------------------------------------------------------------- 自检
def selftest():
    fails, total = [], 0

    def check(name, ok, got=""):
        nonlocal total
        total += 1
        if not ok:
            fails.append(name)
        print(("通过\t" if ok else "失败\t") + name + ("" if ok else f"\t得到：{got}"))

    for kind, (name, size, sha, ver) in FILES.items():
        try:
            b = (DATA / name).read_bytes()
            h = hashlib.sha256(b).hexdigest()
            check(f"数据文件 {name}（{ver}）大小和 SHA-256", len(b) == size and h == sha, f"{len(b)} 字节 {h}")
        except OSError as e:
            check(f"数据文件 {name}", False, e.strerror)

    retired = "11010319800101001"
    retired += id_check(retired)
    cases = [
        ("身份证 18 位", lambda: look_id("11010519491231002X"), ["北京市/朝阳区", "1949-12-31", "女", "校验位正确"]),
        ("身份证校验位错", lambda: look_id("110105194912310021"), ["校验位不对", "应为 X"]),
        ("身份证 15 位转 18 位", lambda: look_id("110105491231002"), ["11010519491231002X", "1949-12-31", "女"]),
        ("身份证已撤销的老代码", lambda: look_id(retired), ["北京市/崇文区", "已撤销", "110101 北京市/东城区", "男"]),
        ("身份证代码改名", lambda: look_id("120110199001010011"), ["东郊区", "东丽区"]),
        ("银行卡 Luhn 通过", lambda: look_card("4111 1111 1111 1111"), ["Visa", "Luhn 通过"]),
        ("银行卡 Luhn 不通过", lambda: look_card("4111111111111112"), ["Luhn 不通过", "末位应为 1"]),
        ("IMEI 15 位", lambda: look_imei("490154203237518"), ["校验位正确", "TAC 49015420"]),
        ("IMEI 14 位补校验位", lambda: look_imei("49015420323751"), ["490154203237518"]),
        ("手机号", lambda: look_phone("+86 138-0013-8000"), ["北京 北京", "中国移动", "区号 010"]),
        ("手机号段", lambda: look_phone("1340000"), ["江苏 无锡", "中国移动"]),
        ("广电号段", lambda: look_phone("19250001234"), ["中国广电"]),
        ("座机", lambda: look_phone("0755-12345678"), ["广东 深圳", "区号 0755"]),
        ("短信端口", lambda: look_phone("1069012345678"), ["短信端口"]),
        ("IP 回环", lambda: look_ip("127.0.0.1"), ["本机回环"]),
        ("IP 内网", lambda: look_ip("192.168.1.1"), ["内网地址"]),
        ("IP fake-ip 段", lambda: look_ip("198.18.0.1"), ["fake-ip"]),
        ("IP 国内", lambda: look_ip("114.114.114.114:53"), ["中国 江苏省 南京市"]),
        ("IP 国内带运营商", lambda: look_ip("223.5.5.5"), ["中国 浙江省 杭州市 · 阿里"]),
        ("IP 国外", lambda: look_ip("8.8.8.8"), ["United States California · Google LLC"]),
        ("IPv4 映射的 IPv6", lambda: look_ip("::ffff:114.114.114.114"), ["江苏", "IPv4 映射"]),
        ("IPv6 公网", lambda: look_ip("2400:3200::1"), ["只有 IPv4"]),
        ("自动判断：手机号", lambda: look_auto("13800138000"), ["\t手机号\t"]),
        ("自动判断：身份证", lambda: look_auto("11010519491231002x"), ["\t身份证\t"]),
        ("自动判断：银行卡", lambda: look_auto("6222020200112233445"), ["\t银行卡\t", "银联"]),
        ("自动判断：IMEI", lambda: look_auto("490154203237518"), ["\tIMEI\t", "校验位正确"]),
    ]
    for name, fn, keys in cases:
        try:
            text = "\n".join("\t".join(map(str, r)) for r in fn())
            check(name, all(k in text for k in keys), text)
        except Exception as e:  # noqa: BLE001 - 自检要把任何异常都记成失败
            check(name, False, repr(e))
    try:
        cnt, bad = scan(["联系电话 13800138000，身份证 11010519491231002X，登录 IP 114.114.114.114:443；"
                         "版本 10.0.19041.1；卡号 6222020200112233445；错号 110105194912310021"])
        got = [r[0] for r in extract_rows(cnt, bad, 50)[0]]
        check("--extract 抠号", got == ["114.114.114.114", "13800138000", "11010519491231002X"] and bad == 1, f"{got} bad={bad}")
    except Exception as e:  # noqa: BLE001
        check("--extract 抠号", False, repr(e))
    print(f"结果：{total - len(fails)} 通过，{len(fails)} 失败" + (f"（{'、'.join(fails)}）" if fails else ""))
    return 1 if fails else 0


# ---------------------------------------------------------------- 入口
def main(argv):
    args = list(argv)
    if not args or args[0] in ("-h", "--help", "help"):
        print(__doc__.strip())
        return 0 if args else 2
    if args[0] == "--selftest":
        return selftest()
    top = 50
    if "--top" in args:
        i = args.index("--top")
        try:
            top = max(1, int(args[i + 1]))
        except (IndexError, ValueError):
            print("--top 后面跟一个数字")
            return 2
        del args[i:i + 2]
    if args and args[0] == "--extract":
        if len(args) < 2:
            print("用法：lookup --extract 文件 …（- 表示标准输入）")
            return 2
        texts = []
        for p in args[1:]:
            try:
                texts.append(read_text(p))
            except OSError as e:
                print(f"# 读不了 {p}：{e.strerror}")
        cnt, bad = scan(texts)
        rows, notes = extract_rows(cnt, bad, top)
        print("# 输入\t类型\t结果\t备注")
        emit(rows)
        if not rows:
            notes.insert(0, "没抠到 IPv4、手机号或身份证号")
        footer(notes)
        return 0
    kind = args[0] if args and args[0] in KINDS else None
    vals = args[1:] if kind else args
    if vals == ["-"]:
        vals = [x.strip() for x in sys.stdin.read().splitlines() if x.strip()]
    if not vals:
        print("没给要查的值；lookup --help 看用法")
        return 2
    print("# 输入\t类型\t结果\t备注")
    for v in vals:
        emit(safe(LOOK.get(kind, look_auto), v, kind or "?"))
    footer()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
