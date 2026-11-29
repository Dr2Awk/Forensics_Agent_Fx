"""找文件里的加密 / 哈希 / 编码算法常量（思路同 IDA 的 FindCrypt 插件）。纯标准库，只读。

用法：python tools/cryptoscan.py <文件或目录>… [--max 5] [--limit 1024]
  二进制（exe/dll/so/dex/class/pyc/固件/内存转储）：按字节找 S 盒、初值、轮常量；4/8 字节常量小端、大端都找
  apk/jar/ipa/zip：逐个成员解压到内存里扫（classes.dex、lib/*.so、Payload/*.app/ 主程序）
  文本（.java/.smali/.cs/.c/.go/.py/.js 等源码或反编译结果）：同一常量的十六进制、十进制、有符号负数写法都认
    （Java/smali 里 0x9E3779B9 会写成 -1640531527 或 -0x61c88647），整数数组里的 S 盒也认（{99, 124, 119, 123, -14, …}）
  Base64 / Base58 码表：标准表、URL 安全表，以及**换了顺序的自定义表**（逆向题常考"换表 Base64"），会把码表原样打出来
  PEM 密钥、DER 私钥、Windows RSA 密钥 blob（RSA1/RSA2）
找到常量只说明文件里有它。要知道是哪个函数在用：python tools/ida.py <文件> crypto，再 decomp 那个函数。
--max：每种常量最多报几处（默认 5）；--limit：跳过大于这么多 MB 的文件（默认 1024）。
"""
import mmap
import os
import re
import struct
import sys
import zipfile

SM2_P = "FFFFFFFE" + "F" * 32 + "00000000" + "F" * 16  # SM2 推荐曲线的 p
K1_P = "F" * 55 + "E" + "FFFFFC2F"  # secp256k1 的 p = 2^256 - 2^32 - 977
B64 = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
B64URL = B64[:62] + b"-_"
B58 = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

# 小整数表：二进制里按 byte 数组、int 数组两种存法找；源码里按整数字面量序列找（取表头 8～16 项）
INT_TABLES = [
    ("AES", "S 盒", bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")),
    ("AES", "逆 S 盒（有它说明程序里有解密）", bytes.fromhex("52096ad53036a538bf40a39e81f3d7fb")),
    ("SM4（国密）", "S 盒", bytes.fromhex("d690e9fecce13db716b614c228fb2c05")),
    ("DES / 3DES", "S1 盒", bytes([14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7])),
    ("DES / 3DES", "初始置换 IP 表", bytes([58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4])),
    ("DES / 3DES", "密钥置换 PC-1 表", bytes([57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2])),
    ("DES / 3DES", "密钥置换 PC-1 表（从 0 数）", bytes([56, 48, 40, 32, 24, 16, 8, 0, 57, 49, 41, 33, 25, 17, 9, 1])),
]
# 文本常量：二进制和源码里都原样找
STR_TABLES = [
    ("ChaCha20 / Salsa20", "常量串 expand 32-byte k", b"expand 32-byte k"),
    ("ChaCha20 / Salsa20", "常量串 expand 16-byte k", b"expand 16-byte k"),
    ("SM2（国密）", "曲线参数 p（十六进制文本）", SM2_P.encode()),
    ("SM2（国密）", "曲线参数 p（十六进制文本）", SM2_P.lower().encode()),
    ("secp256k1（比特币/以太坊密钥）", "曲线参数 p（十六进制文本）", K1_P.encode()),
    ("secp256k1（比特币/以太坊密钥）", "曲线参数 p（十六进制文本）", K1_P.lower().encode()),
    ("Base58（比特币地址、WIF 私钥）", "码表", B58),
]
# 只在二进制里找的字节串
BIN_TABLES = [
    ("SM2（国密）", "曲线参数 p", bytes.fromhex(SM2_P)),
    ("secp256k1（比特币/以太坊密钥）", "曲线参数 p", bytes.fromhex(K1_P)),
    # DES 的快速实现把 S 盒和 P 置换合成 SP 表（32 位字），S 盒原表就不出现了
    ("DES / 3DES", "SP 表（d3des/libtomcrypt 写法）", struct.pack("<4I", 0x01010400, 0, 0x00010000, 0x01010404)),
    ("DES / 3DES", "SP 表（d3des/libtomcrypt 写法，大端）", struct.pack(">4I", 0x01010400, 0, 0x00010000, 0x01010404)),
    ("DES / 3DES", "SP 表（OpenSSL DES_SPtrans）", struct.pack("<4I", 0x02080800, 0x00080000, 0x02000002, 0x02080802)),
    ("DES / 3DES", "SP 表（OpenSSL DES_SPtrans，大端）", struct.pack(">4I", 0x02080800, 0x00080000, 0x02000002, 0x02080802)),
]
# 4 字节常量（小端、大端都找；源码里认各种写法）
WORDS = [
    ("MD5 / SHA-1", "初值 0x67452301", 0x67452301),
    ("MD5 / SHA-1", "初值 0xEFCDAB89", 0xEFCDAB89),
    ("MD5 / SHA-1", "初值 0x98BADCFE", 0x98BADCFE),
    ("MD5", "T[1] 0xD76AA478", 0xD76AA478),
    ("MD5", "T[2] 0xE8C7B756", 0xE8C7B756),
    ("SHA-1", "初值 0xC3D2E1F0", 0xC3D2E1F0),
    ("SHA-1", "轮常量 0x5A827999", 0x5A827999),
    ("SHA-1", "轮常量 0x6ED9EBA1", 0x6ED9EBA1),
    ("SHA-1", "轮常量 0x8F1BBCDC", 0x8F1BBCDC),
    ("SHA-1", "轮常量 0xCA62C1D6", 0xCA62C1D6),
    ("SHA-256", "初值 0x6A09E667", 0x6A09E667),
    ("SHA-256", "初值 0xBB67AE85", 0xBB67AE85),
    ("SHA-224 / SHA-256", "K[0] 0x428A2F98", 0x428A2F98),
    ("SHA-224 / SHA-256", "K[1] 0x71374491", 0x71374491),
    ("SHA-224", "初值 0xC1059ED8", 0xC1059ED8),
    ("SHA-224", "初值 0x367CD507", 0x367CD507),
    ("SM3（国密）", "初值 0x7380166F", 0x7380166F),
    ("SM3（国密）", "初值 0x4914B2B9", 0x4914B2B9),
    ("SM3（国密）", "常量 T 0x79CC4519", 0x79CC4519),
    ("SM3（国密）", "常量 T 0x7A879D8A", 0x7A879D8A),
    ("SM4（国密）", "系统参数 FK0 0xA3B1BAC6", 0xA3B1BAC6),
    ("SM4（国密）", "固定参数 CK0 0x00070E15", 0x00070E15),
    ("TEA / XTEA / XXTEA", "delta 0x9E3779B9", 0x9E3779B9),
    ("TEA / XTEA / XXTEA", "delta 的相反数 0x61C88647（sum -= 0x61C88647 等于 sum += delta）", 0x61C88647),
    ("TEA / XTEA / XXTEA", "32 轮解密的 sum 初值 0xC6EF3720", 0xC6EF3720),
    ("ChaCha20 / Salsa20", "常量字 0x61707865（expa）", 0x61707865),
    ("ChaCha20 / Salsa20", "常量字 0x3320646E（nd 3）", 0x3320646E),
    ("ChaCha20 / Salsa20", "常量字 0x79622D32（2-by）", 0x79622D32),
    ("Blowfish", "P 盒 0x243F6A88（π 的小数）", 0x243F6A88),
    ("Blowfish", "P 盒 0x85A308D3", 0x85A308D3),
    ("CRC32", "多项式 0xEDB88320", 0xEDB88320),
    ("CRC32", "查表 T[1] 0x77073096", 0x77073096),
    ("AES", "加密 T 表 Te0 首项 0xC66363A5", 0xC66363A5),
    ("AES", "解密 T 表 Td0 首项 0x51F4A750（有它说明有解密）", 0x51F4A750),
]
# 8 字节常量。SHA-512 常量的高 4 字节就是 SHA-256 的常量、SHA-384 初值的低 4 字节就是 SHA-224 的初值，
# 所以先找 8 字节的，落在它们里面的 4 字节命中不再单独报
WORDS64 = [
    ("SHA-512", "初值 0x6A09E667F3BCC908", 0x6A09E667F3BCC908),
    ("SHA-512", "初值 0xBB67AE8584CAA73B", 0xBB67AE8584CAA73B),
    ("SHA-384 / SHA-512", "K[0] 0x428A2F98D728AE22", 0x428A2F98D728AE22),
    ("SHA-384 / SHA-512", "K[1] 0x7137449123EF65CD", 0x7137449123EF65CD),
    ("SHA-384", "初值 0xCBBB9D5DC1059ED8", 0xCBBB9D5DC1059ED8),
    ("SHA-384", "初值 0x629A292A367CD507", 0x629A292A367CD507),
]
RSA_BLOB = {b"1": "RSA1 公钥", b"2": "RSA2 私钥", b"3": "RSA3 完整私钥"}
# (算法, 说明, 正则, 弱, 文本里也找)
REGEXES = [
    ("PEM 密钥/证书", lambda m: m.group(0).decode(),
     re.compile(rb"-----BEGIN (?:(?:RSA |EC |DSA |ENCRYPTED |OPENSSH )?(?:PRIVATE|PUBLIC) KEY|CERTIFICATE)-----"), False, True),
    ("RSA（Windows CryptoAPI/CNG 密钥 blob）", lambda m: f"{RSA_BLOB[m.group(1)]} {struct.unpack('<H', m.group(2))[0]} 位",
     re.compile(rb"RSA([123])(\x00[\x02\x04\x08\x0c\x10])\x00\x00"), False, False),
    ("RSA", lambda m: "PKCS#8 DER 私钥", re.compile(rb"\x30\x82..\x02\x01\x00\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00\x04\x82", re.S), False, False),
    ("RSA / DSA", lambda m: "PKCS#1 DER 私钥", re.compile(rb"\x30\x82..\x02\x01\x00\x02\x82..\x00", re.S), False, False),
    ("RSA", lambda m: "DER 公钥 SubjectPublicKeyInfo（数字签名证书里也有这一段，单独出现不说明程序用 RSA）",
     re.compile(rb"\x30\x82..\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00\x03\x82", re.S), True, False),
]
B64C = rb"A-Za-z0-9+/=_\-"
B64_RE = re.compile(rb"(?<![" + B64C + rb"])[" + B64C + rb"]{64,}")
B64_RE16 = re.compile(rb"(?<![" + B64C + rb"]\x00)(?:[" + B64C + rb"]\x00){64,}")
LIT_RE = re.compile(rb"(?<![\w.$])(-?)(0[xX][0-9a-fA-F]+|\d+)(?:[uUlLtTsS]{0,3})(?![\w.])")
WORD_MAP = {w: (a, l) for a, l, w in WORDS}
WORD64_MAP = {w: (a, l) for a, l, w in WORDS64}
TEXT_EXT = {".java", ".smali", ".kt", ".cs", ".vb", ".il", ".c", ".h", ".cc", ".cpp", ".hpp", ".go", ".rs", ".py", ".js",
            ".mjs", ".ts", ".php", ".rb", ".lua", ".swift", ".m", ".mm", ".txt", ".json", ".xml", ".html", ".htm", ".ps1",
            ".psm1", ".bat", ".cmd", ".vbs", ".sh", ".asm", ".s", ".md", ".log", ".cfg", ".conf", ".ini", ".yaml", ".yml"}
ZIP_EXT = {".apk", ".apks", ".xapk", ".jar", ".aar", ".war", ".ipa", ".zip"}


def b64_kind(s):
    if len(s) == 65:
        if s[64:] != b"=":
            return None
        s = s[:64]
    if len(s) != 64 or len(set(s)) != 64:
        return None
    if s == B64:
        return "标准 Base64 码表"
    if s == B64URL:
        return "URL 安全 Base64 码表"
    if set(s) == set(B64):
        return "自定义 Base64 码表（标准 64 个字符换了顺序）"
    if set(s) == set(B64URL):
        return "自定义 Base64 码表（URL 安全字符换了顺序）"
    if sum(chr(c).isalnum() for c in s) >= 60:
        return "疑似自定义 Base64 码表（字符集也改了）"
    return None


def _finds(buf, pat, maxper, skip=None):
    out = []
    i = buf.find(pat)
    while i >= 0 and len(out) < maxper:
        if not (skip and skip(i)):
            out.append(i)
        i = buf.find(pat, i + 1)
    return out


def _in_text(buf, off):
    """常量的 4 字节落在一串可打印字符中间：多半是普通字符串（比如 "expand" 里的 expa），不算"""
    seg = buf[max(0, off - 2): off + 6]
    return len(seg) >= 6 and all(0x20 <= c < 0x7F for c in seg)


def _hit(hits, algo, label, off, size, kind, weak=False, note=""):
    hits.append({"algo": algo, "label": label, "off": off, "end": off + size, "kind": kind, "weak": weak, "note": note})


def _common(buf, maxper, text):
    hits = []
    tables = STR_TABLES if text else STR_TABLES + BIN_TABLES
    for algo, label, t in tables:
        for off in _finds(buf, t, maxper):
            _hit(hits, algo, label, off, len(t), "table")
    for algo, fmt, rx, weak, in_text in REGEXES:
        if text and not in_text:
            continue
        for k, m in enumerate(rx.finditer(buf)):
            if k >= maxper:
                break
            _hit(hits, algo, fmt(m), m.start(), m.end() - m.start(), "regex", weak)
    for rx, step in ((B64_RE, 1),) if text else ((B64_RE, 1), (B64_RE16, 2)):
        k = 0
        for m in rx.finditer(buf):
            if m.end() - m.start() not in (64 * step, 65 * step):
                continue
            s = m.group(0)[::step]
            kind = b64_kind(s)
            if kind:
                std = s[:64] in (B64, B64URL)
                algo = "Base64" if std else "Base64（换表）"
                _hit(hits, algo, f"{kind}{'（UTF-16）' if step == 2 else ''} {s.decode()!r}", m.start(), m.end() - m.start(), "b64", std)
                k += 1
                if k >= maxper:
                    break
    return hits


def scan_bytes(buf, maxper=5):
    """二进制。返回命中列表，off 是 buf 里的偏移。ida.py 的 crypto 命令也用它（按段扫）。"""
    hits = _common(buf, maxper, False)
    for algo, label, t in INT_TABLES:
        for off in _finds(buf, t, maxper):
            _hit(hits, algo, label, off, len(t), "table")
        p32 = struct.pack(f"<{len(t)}I", *t)
        for off in _finds(buf, p32, maxper):
            _hit(hits, algo, label + "（int 数组）", off, len(p32), "table")
    spans = [(h["off"], h["end"]) for h in hits]

    def skip(o):
        return _in_text(buf, o) or any(a <= o < b for a, b in spans)

    for words, fmts, size in ((WORDS64, (("<Q", "小端"), (">Q", "大端")), 8), (WORDS, (("<I", "小端"), (">I", "大端")), 4)):
        for algo, label, w in words:
            for fmt, note in fmts:
                for off in _finds(buf, struct.pack(fmt, w), maxper, skip):
                    _hit(hits, algo, label, off, size, "word", note=note)
                    spans.append((off, off + size))
    return hits


def scan_text(buf, maxper=5):
    """源码 / 反编译结果。off 是字节偏移（报告时换成行号）。"""
    hits = _common(buf, maxper, True)
    seen = {}
    vals = []
    for m in LIT_RE.finditer(buf):
        num = m.group(2)
        if len(num) > 40:
            vals.append((m.start(), -1))
            continue
        v = int(num, 16) if num[:2] in (b"0x", b"0X") else int(num)
        if m.group(1):
            v = -v
        key = None
        if -(1 << 31) <= v < (1 << 32):
            key = WORD_MAP.get(v & 0xFFFFFFFF)
        if key is None and -(1 << 63) <= v < (1 << 64):
            key = WORD64_MAP.get(v & 0xFFFFFFFFFFFFFFFF)
        if key and seen.get(key, 0) < maxper:
            seen[key] = seen.get(key, 0) + 1
            _hit(hits, key[0], key[1], m.start(), m.end() - m.start(), "lit", note=f"写作 {m.group(0).decode()}")
        vals.append((m.start(), (v & 0xFF) if -128 <= v <= 255 else -1))
    for algo, label, t in INT_TABLES:  # 整张表头（16 项）都要对上：DES 的 PC-1 和从 0 数的 IP 表前 8 项一样
        tl = list(t)
        n = len(tl)
        k = 0
        for i in range(len(vals) - n + 1):
            if vals[i][1] == tl[0] and [x[1] for x in vals[i: i + n]] == tl:
                _hit(hits, algo, label + "（整数数组）", vals[i][0], 0, "seq")
                k += 1
                if k >= maxper:
                    break
    return hits


def hints(hits):
    algos = {h["algo"] for h in hits}
    out = []
    if "MD5 / SHA-1" in algos and not ({"MD5", "SHA-1"} & algos):
        out.append("只有 MD5 和 SHA-1 共用的初值：函数里还有 0xC3D2E1F0、80 步循环的是 SHA-1；有 64 个 T 常量（0xD76AA478…）的是 MD5。")
    if "AES" in algos and not any(h["algo"] == "AES" and "解密" in h["label"] for h in hits):
        out.append("AES 只看到加密方向的表：可能只加密，也可能是 CTR/GCM/CFB/OFB 模式（这些模式解密也只用加密方向），或者用 AES-NI 指令解密。")
    if "TEA / XTEA / XXTEA" in algos:
        out.append("TEA 系列分辨：看用 delta 的函数。TEA 每轮 ((v<<4)+k0)^(v+sum)^((v>>5)+k1)；XTEA 用 sum&3、(sum>>11)&3 选密钥；"
                   "XXTEA 一次处理 n 个字、轮数 6+52/n。0x9E3779B9 也用在哈希里（boost hash_combine、Java ThreadLocal），只有它一个常量时要看函数结构。")
    if "Base64（换表）" in algos:
        out.append("换表 Base64 解码：python -c \"import base64;T=b'<上面的码表>';S=b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';"
                   "print(base64.b64decode(b'<密文>'.translate(bytes.maketrans(T,S))))\"（码表不止一个时逐个试，结果是可读文本的那个对）")
    if any(h["algo"].startswith(("SM2", "SM3", "SM4")) for h in hits):
        out.append("国密：SM4 是 128 位分组密码（ECB/CBC，32 轮），SM3 是哈希（输出 32 字节），SM2 是椭圆曲线公钥算法。复现 SM4/SM3 可用 pyx 的 cryptography（algorithms.SM4、hashes.SM3）。")
    return out


def strength(hs):
    if any(h["kind"] != "word" and h["kind"] != "lit" and not h["weak"] for h in hs):
        return "强"
    if len({h["label"] for h in hs if h["kind"] in ("word", "lit")}) >= 2:
        return "强"
    return "弱"


def format_hits(hits, where, maxper=5):
    """where(h) → 位置文字。返回若干行。"""
    groups = {}
    for h in hits:
        groups.setdefault(h["algo"], []).append(h)
    order = sorted(groups, key=lambda a: (strength(groups[a]) != "强", a))
    lines = []
    for algo in order:
        hs = groups[algo]
        st = strength(hs)
        parts = {}
        for h in hs:
            parts.setdefault((h["label"], h["note"] if h["kind"] == "word" else ""), []).append(h)
        segs = []
        for (label, note), lst in parts.items():
            pos = "，".join(where(h) for h in lst[:maxper])
            segs.append(f"{label}{'（' + note + '）' if note else ''} @{pos}")
        tail = ""
        if st == "弱" and all(h["kind"] in ("word", "lit") for h in hs):
            tail = "（只有一个 4/8 字节常量，可能是巧合，要看用它的函数）"
        lines.append(f"  [{st}] {algo}：" + "；".join(segs) + tail)
    for x in hints(hits):
        lines.append("  提示：" + x)
    return lines


def _line_of(buf, off):
    return buf.count(b"\n", 0, off) + 1


def is_text(name, head):
    if os.path.splitext(name)[1].lower() in TEXT_EXT:
        return True
    if not head or b"\x00" in head:
        return False
    try:
        head.decode("utf-8")
        return True
    except UnicodeDecodeError as e:
        return e.start >= len(head) - 3


def report(name, buf, text, maxper):
    hits = scan_text(buf, maxper) if text else scan_bytes(buf, maxper)
    if not hits:
        return False
    if text:
        def where(h):
            return f"第 {_line_of(buf, h['off'])} 行" + (f"（{h['note']}）" if h["kind"] == "lit" else "")
    else:
        def where(h):
            return f"0x{h['off']:x}"
    print(f"== {name}（{'文本，位置是行号' if text else '二进制，位置是文件偏移'}）")
    for x in format_hits(hits, where, maxper):
        print(x)
    return True


def scan_zip(path, maxper, limit):
    n = 0
    try:
        z = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as e:
        print(f"[跳过] {path}：打不开 zip（{e}）")
        return 0
    with z:
        for info in z.infolist():
            if info.is_dir() or info.file_size == 0:
                continue
            if info.flag_bits & 1:
                print(f"[跳过] {path}!{info.filename}：成员加密")
                continue
            if info.file_size > limit:
                print(f"[跳过] {path}!{info.filename}：解压后 {info.file_size >> 20} MB，超过 --limit")
                continue
            try:
                data = z.read(info)
            except Exception as e:  # noqa: BLE001
                print(f"[跳过] {path}!{info.filename}：{type(e).__name__}")
                continue
            if report(f"{path}!{info.filename}", data, is_text(info.filename, data[:4096]), maxper):
                n += 1
    return n


def scan_file(path, maxper, limit):
    try:
        size = os.path.getsize(path)
    except OSError:
        return 0
    if size == 0:
        return 0
    if size > limit:
        print(f"[跳过] {path}：{size >> 20} MB，超过 --limit")
        return 0
    with open(path, "rb") as f:
        head = f.read(4096)
        if head[:4] == b"PK\x03\x04" and os.path.splitext(path)[1].lower() in ZIP_EXT:
            return scan_zip(path, maxper, limit)
        if is_text(path, head):
            f.seek(0)
            return int(report(path, f.read(), True, maxper))
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        try:
            return int(report(path, mm, False, maxper))
        finally:
            mm.close()


def main(argv):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        pass
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    maxper, limit, paths = 5, 1024 << 20, []
    i = 0
    while i < len(argv):
        if argv[i] == "--max" and i + 1 < len(argv):
            maxper = int(argv[i + 1])
            i += 2
        elif argv[i] == "--limit" and i + 1 < len(argv):
            limit = int(argv[i + 1]) << 20
            i += 2
        else:
            paths.append(argv[i])
            i += 1
    files = hit = 0
    for p in paths:
        if os.path.isdir(p):
            for root, dirs, names in os.walk(p):
                dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", "node_modules")]
                for nm in names:
                    files += 1
                    hit += scan_file(os.path.join(root, nm), maxper, limit)
        elif os.path.isfile(p):
            files += 1
            hit += scan_file(p, maxper, limit)
        else:
            print(f"[跳过] 找不到 {p}")
    print(f"-- 扫了 {files} 个文件，{hit} 个有命中。" + (
        "下一步：python tools/ida.py <文件> crypto 看是哪个函数在用这些常量，decomp 那个函数后按伪代码复现，再拿一个真实样本解出来验证。" if hit else
        "没找到已知常量：可能是自己写的算法（XOR、RC4 没有固定常量）、常量被拆开计算、或加了壳。看 /skill:reverse-general 的 references/crypto-and-parsing.md「没有常量时」。"))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
