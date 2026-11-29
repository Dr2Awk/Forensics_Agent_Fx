"""在提取结果里找虚拟币地址（只找公开地址，不碰助记词、私钥）：EVM 链（ETH/BSC/Polygon…）的 0x 地址、TRON 的 T 地址、
BTC 的 1/3 开头和 bc1 地址。每个地址都做校验，去重，按“过没过校验、出现几次”排序，给出处、检材和上下文。UTF-8 和 UTF-16 的文本都认。
base64 编码过的也认：解出来是文本就在里面找地址、再往下解，最多 6 层（出题人常把地址 base64 一层或几层再存，
这种地址 cs 搜地址本身搜不到，结果里标“只以 base64 编码出现”，上下文给原文那段编码串和解出来的样子）。
用法：
  python tools/addrscan.py [目录或文件…]     默认 case/（也可以 case/<编号>、tmp/ 里拷出来的库）
  python tools/addrscan.py <内存镜像>         直接点名的文件不限大小（mmap 读，5 GB 约一两分钟），出处带偏移 @0x…；
                                             mem.py 跑内存镜像时已自动扫过：case/<编号>/mem/mem_addrs.txt
  自己存的结果表（--tsv 写的、mem.py 的 mem_addrs.tsv）再扫到时照原样并进来（编码、特征库的标记不丢），屏幕输出存成的文件跳过。
  --chain eth|tron|btc   只要某条链（可写多次）
  --grep 词              只列上下文或出处里含这个词的（不分大小写，可写多次）
  默认列两类：过了校验的；没过校验但写在正文里的（两边是空白、引号、标点或中文；BTC/TRON 还要旁边有币、钱包、地址、转账这类字样，
  全十六进制的哈希不算）——题目里的地址有时是出题人编的，过不了校验。
  --all                  连二进制里碰巧像地址的随机串也列（没过校验、又夹在一长串 Base64/十六进制里的）
  --max N                屏幕最多列几个地址（默认 60）
  --tsv 路径             全部结果另存 TSV
  --no-b64               不解 base64（快一点）
口径提醒：
  - 题目点名了检材（“根据计算机检材和内存检材”）就用“检材”那一栏对上的地址；别的检材里的地址（手机钱包 App 的）只做旁证。
  - EVM 各链（ETH、BSC、Polygon、Arbitrum…）地址长得一样，是哪条链要看上下文（App、浏览器、代币名、链 ID）；0x 全小写或全大写的没有大小写校验，照列，标“无大小写校验”。
  - 0x 开头 40 位也可能是合约地址（USDT 合约这类常见合约会标出来）；只在 .js/.css/.html/.map 里出现的标“程序文件”，多半是 App 自带的合约地址，不是用户的。
  - 案中自称“X coin”之类的代币名和 T 开头的 TRON 地址不是一回事；TRON 地址必须过 Base58Check。
  - 上下文里 64 位十六进制串（可能是私钥）一律打码，不显示。
  - 内存镜像里大部分“过了校验”的地址是杀毒软件特征库里的（Defender 把病毒样本里的钱包地址当特征，载入内存后成片出现）：
    旁边 2 KB 内有病毒名（Trojan:HTML/…、Ransom:Win32/…、SCPT:Addr/…）的标“只在杀毒软件特征库附近”，排在最后，多半不是用户的。
    这类上下文不显示原文（特征库原文写进文件会被 Defender 当成病毒隔离，连带把结果文件删掉）。"""
import argparse
import binascii
import hashlib
import mmap
import os
import re
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
B58C = rb"1-9A-HJ-NP-Za-km-z"
ALNUM = frozenset(b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
B58S = frozenset(B58.encode())
PAT = {  # 正则以字面量开头才快；前一个字符在循环里单独查（不能是字母数字/Base58，否则是长串中间的一截）
    "eth": (re.compile(rb"0x[0-9a-fA-F]{40}(?![0-9A-Za-z])"), ALNUM),
    "tron": (re.compile(rb"T[" + B58C + rb"]{33}(?![" + B58C + rb"])"), B58S),
    "btc": (re.compile(rb"[13][" + B58C + rb"]{25,34}(?![" + B58C + rb"])"), B58S),
    "bc1": (re.compile(rb"bc1[ac-hj-np-z02-9]{11,71}(?![0-9A-Za-z])"), ALNUM),
}
# 没过校验的串要算“写在正文里的地址”，BTC/TRON 还得旁边有这些字样（不然全是库里的 ID、哈希）
COIN_KW = re.compile(r"(?<![a-z])(?:btc|bitcoin|eth|ether|ethereum|erc-?20|trc-?20|trx|tron|usdt|usdc|okx|binance|wallets?|"
                     r"address(?:es)?|addr|crypto|imtoken|tokenpocket|metamask)(?![a-z])"
                     r"|比特币|以太坊|波场|泰达币|钱包|地址|收款|付款|转账|转帐|充值|提币|提现|币", re.I)
TEXT_EXT = {".txt", ".tsv", ".csv", ".json", ".md", ".html", ".htm", ".xml", ".log", ".plist", ".eml"}
PAT16 = {  # UTF-16LE 存的（Windows 注册表、部分 App 的库、内存里 Windows 程序的字符串）；第二项同 PAT：前一个字符不能是它
    "eth": (re.compile(rb"0\x00x\x00(?:[0-9a-fA-F]\x00){40}(?![0-9A-Za-z]\x00)"), ALNUM),
    "tron": (re.compile(rb"T\x00(?:[" + B58C + rb"]\x00){33}(?![" + B58C + rb"]\x00)"), B58S),
    "btc": (re.compile(rb"[13]\x00(?:[" + B58C + rb"]\x00){25,34}(?![" + B58C + rb"]\x00)"), B58S),
    "bc1": (re.compile(rb"b\x00c\x001\x00(?:[ac-hj-np-z02-9]\x00){11,71}(?![0-9A-Za-z]\x00)"), ALNUM),
}
# base64 编码过的地址：一段 36 字符以上的 base64 解出来是文本，就在里面找地址、再解里面的 base64，最多 B64_DEPTH 层
B64TOK = re.compile(rb"[A-Za-z0-9+/]{36,}={0,2}")
B64TOK16 = re.compile(rb"(?:[A-Za-z0-9+/]\x00){36,}(?:=\x00){0,2}")
ESC_U = re.compile(rb"u[0-9a-fA-F]{4}")
# 杀毒软件特征库：Defender 的病毒名 Type:Platform/Family（特征库载入内存后，病毒样本里的钱包地址就挨着病毒名成片出现）
AVNAME = re.compile(rb"(?<![A-Za-z])(?:Trojan[A-Za-z]*|Ransom|Backdoor|HackTool|PWS|Worm|Virus|VirTool|Exploit|Behavior|Spyware|"
                    rb"Adware|PUA[A-Za-z]*|SCPT|SoftwareBundler|Program|Misleading|Rogue|MonitoringTool|BrowserModifier|DDoS|"
                    rb"RemoteAccess|Spammer|Constructor|SettingsModifier|ALF|Lowfi|Tool):[A-Za-z0-9]{2,12}/[A-Za-z0-9._!#-]{2,}")
AV_WIN = 2048
AV_TAG = "只在杀毒软件特征库附近"
# 自己的输出：--tsv 存的表并进来（编码、特征库这些标记照原样），屏幕输出（重定向成的 .txt）跳过，mem.py 摘要里的地址一节去掉——都不当正文再扫
TSV_HEAD = "链\t地址\t校验\t次数\t文件数\t检材\t出处\t上下文"
TXT_HEAD = "扫了 ".encode()
SUMMARY_ADDRS = re.compile("^## 虚拟币地址.*?(?=^## |\\Z)".encode(), re.M | re.S)
B64_MAX = 1 << 16  # 64 KB 以上的 base64 串多半是图片、字体，不解
B64_DEPTH = 6
BIG = 64 << 20  # 大于它的文件用 mmap 读（内存镜像），出处后面带第一次出现的偏移
SKIP_EXT = {".jpg", ".jpeg", ".png", ".gif", ".heic", ".webp", ".bmp", ".mov", ".mp4", ".m4v", ".avi", ".mkv", ".mp3", ".m4a",
            ".aac", ".wav", ".amr", ".opus", ".ogg", ".ttf", ".otf", ".woff", ".woff2", ".dll", ".exe", ".so", ".dylib", ".e01",
            ".ex01", ".dd", ".img", ".vmdk", ".vhd", ".vhdx", ".iso", ".wim", ".esd"}
CODE_EXT = {".js", ".mjs", ".css", ".html", ".htm", ".map", ".svg", ".ts", ".jsx", ".tsx", ".json5"}
KNOWN = {  # 常见合约，出现了说明是合约不是个人地址
    "0xdac17f958d2ee523a2206206994597c13d831ec7": "USDT 合约（以太坊）",
    "0x55d398326f99059ff775485246999027b3197955": "USDT 合约（BSC）",
    "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48": "USDC 合约（以太坊）",
    "0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d": "USDC 合约（BSC）",
    "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2": "WETH 合约",
    "0xbb4cdb9cbd36b01bd1cbaebf2de08d9173bc095c": "WBNB 合约",
    "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t": "USDT 合约（TRON）",
}


# ---- 校验 ----
def b58check(s: str, versions: tuple) -> bool:
    n = 0
    for ch in s:
        i = B58.find(ch)
        if i < 0:
            return False
        n = n * 58 + i
    try:
        raw = n.to_bytes(25, "big")
    except OverflowError:
        return False
    return raw[0] in versions and hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()[:4] == raw[21:]


def bech32_kind(s: str) -> str:
    cs = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    hrp, _, data = s.lower().rpartition("1")
    d = [cs.find(c) for c in data]
    if hrp != "bc" or len(d) < 7 or -1 in d:
        return ""
    chk = 1
    for v in [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + d:
        b, chk = chk >> 25, (chk & 0x1FFFFFF) << 5 ^ v
        for i, g in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
            chk ^= g if (b >> i) & 1 else 0
    return "bech32" if chk == 1 else "bech32m" if chk == 0x2BC830A3 else ""


_RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
       0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
       0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
       0x000000000000800A, 0x800000008000000A, 0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
_ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
_M = (1 << 64) - 1


def keccak256(data: bytes) -> bytes:
    """以太坊用的 Keccak-256（不是 SHA3-256）。有 pycryptodome 就用它，没有就用这段纯 Python 实现"""
    try:
        from Crypto.Hash import keccak
        return keccak.new(digest_bits=256, data=data).digest()
    except ImportError:
        pass
    rol = lambda x, n: ((x << n) | (x >> (64 - n))) & _M if n else x  # noqa: E731
    msg = bytearray(data) + b"\x01"
    while len(msg) % 136:
        msg += b"\x00"
    msg[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(msg), 136):
        for i in range(17):
            a[i % 5][i // 5] ^= int.from_bytes(msg[off + 8 * i: off + 8 * i + 8], "little")
        for rc in _RC:
            c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
            d = [c[(x - 1) % 5] ^ rol(c[(x + 1) % 5], 1) for x in range(5)]
            a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
            b = [[0] * 5 for _ in range(5)]
            for x in range(5):
                for y in range(5):
                    b[y][(2 * x + 3 * y) % 5] = rol(a[x][y], _ROT[x][y])
            a = [[b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
            a[0][0] ^= rc
    return b"".join(a[i % 5][i // 5].to_bytes(8, "little") for i in range(4))


def check(chain: str, s: str) -> tuple[str, bool]:
    """返回 (校验说明, 算不算有效地址)"""
    if chain == "eth":
        h = s[2:]
        if int(h, 16) == 0 or h.lower().count("0") >= 32:
            return "零地址/系统地址", False
        if h == h.lower() or h == h.upper():
            return "无大小写校验", True
        hx = keccak256(h.lower().encode()).hex()
        ok = all((int(hx[i], 16) >= 8) == c.isupper() for i, c in enumerate(h) if c.isalpha())
        return ("EIP-55 校验通过", True) if ok else ("EIP-55 校验不通过", False)
    if chain == "tron":
        return ("Base58Check 通过", True) if b58check(s, (0x41,)) else ("Base58Check 不通过", False)
    if s.lower().startswith("bc1"):
        k = bech32_kind(s)
        return (f"{k} 校验通过", True) if k else ("bech32 不通过", False)
    return ("Base58Check 通过", True) if b58check(s, (0x00, 0x05)) else ("Base58Check 不通过", False)


# ---- 扫描 ----
def files_under(paths):
    for p in paths:
        p = Path(p)
        if p.is_file():
            yield p
            continue
        for dp, dns, fns in os.walk(p):
            dns[:] = [d for d in dns if d not in (".git", "__pycache__", "node_modules")]
            for fn in fns:
                if fn not in ("addrs.txt", "addrs.tsv", "MAP.md"):  # 自己上次的结果和案件地图不算出处
                    yield Path(dp) / fn


PRE_OK = set(b" \t\r\n\"'`:;,=>(<[{/#|")
POST_OK = set(b" \t\r\n\"'`:;,.)>]}<&?#|")


def texty(data: bytes, a: int, b: int, wide: bool) -> bool:
    """地址两边是不是正文里的分隔（空白、引号、标点、中文），而不是夹在一长串 Base64/十六进制里。
    题目里的钱包地址有时是出题人编的、过不了校验，靠这个把“写在正文里的”和二进制里的随机串分开"""
    step = 2 if wide else 1
    pre = data[a - step] if a - step >= 0 else 32
    post = data[b] if b < len(data) else 32
    return (pre in PRE_OK or pre >= 0x80) and (post in POST_OK or post >= 0x80)


def _u16_ok(ch: str) -> bool:
    o = ord(ch)
    return (0x20 <= o < 0x7F or 0x2010 <= o <= 0x206F or 0x3000 <= o <= 0x30FF or 0x3400 <= o <= 0x4DBF or 0x4E00 <= o <= 0x9FFF
            or 0xF900 <= o <= 0xFAFF or 0xFF00 <= o <= 0xFFEF)


def around16(data, a: int, b: int, w: int = 60) -> tuple:
    """UTF-16LE 存的串 data[a:b] 两边的正文：按 UTF-16 解码（中文标签照常显示），从串往外取连着的正文字符（英文、中文、标点），
    单个 NUL 当字符串分隔、显示成 ｜，碰到别的就停——二进制按 UTF-16 解出来是一堆像汉字的乱码，不能往上带"""
    lo = max(0, a - 8 * w)
    lo += (a - lo) % 2
    hi = min(len(data), b + 8 * w)
    hi -= (hi - b) % 2
    t = data[lo:hi].decode("utf-16-le", "replace")

    def grow(k, step):
        out, sep = [], False
        while 0 <= k < len(t) and len(out) < 3 * w:  # 多取一截：调用方先给长十六进制串打码再截到 w，免得边上露出半截私钥
            ch = t[k]
            if _u16_ok(ch):
                if sep:
                    out.append("｜")
                out.append(ch)
                sep = False
            elif ch == "\x00" and not sep:
                sep = True
            else:
                break
            k += step
        return out

    left = grow((a - lo) // 2 - 1, -1)
    return "".join(reversed(left)), "".join(grow((b - lo) // 2, 1))


def ctx(data: bytes, a: int, b: int, wide: bool) -> str:
    """地址前后各 60 个字符。先多取一截、把 48 位以上的十六进制串（私钥、交易哈希这类）打码，再截，免得窗口边上露出半截"""
    w = 60
    if wide:
        pre, post = around16(data, a, b, w)
        pre, post = _clean(pre.encode()), _clean(post.encode())
        return (pre[-w:] + data[a:b].decode("utf-16-le", "replace") + post[:w]).strip()
    seg, addr = data[max(0, a - 160): b + 160], data[a:b]
    t = seg.decode("utf-8", "replace")
    t = re.sub(r"(?:0x)?[0-9a-fA-F]{48,}", "〈长十六进制串，已打码〉", t)
    t = re.sub(r"[\x00-\x1f\x7f�]+", " ", t)
    s = addr.decode("ascii", "replace")
    i = t.find(s)
    return (t[max(0, i - w): i + len(s) + w] if i >= 0 else t[:200]).strip()


def av_near(data, a: int, b: int) -> str:
    """地址前后 AV_WIN 字节里有没有杀毒软件的病毒名（ASCII 或 UTF-16）；有就返回第一个"""
    win = data[max(0, a - AV_WIN): b + AV_WIN]
    m = AVNAME.search(win) or AVNAME.search(win.replace(b"\x00", b""))
    return m.group().decode("ascii", "replace")[:60] if m else ""


def own_kind(f: Path) -> str:
    try:
        with open(f, "rb") as fh:
            head = fh.read(400)
    except OSError:
        return ""
    if head.startswith(TSV_HEAD.encode() + b"\n") or head.startswith(TSV_HEAD.encode() + b"\r\n"):
        return "tsv"
    if head.startswith(TXT_HEAD) and "个文件（".encode() in head.split(b"\n", 1)[0]:
        return "txt"
    return ""


def import_tsv(f: Path, chains: set, hits, big: set) -> bool:
    """之前扫过的结果表（mem.py 扫内存镜像存的 mem_addrs.tsv 这类）：每行照原样并进来"""
    try:
        lines = f.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return False
    for ln in lines[1:]:
        c = ln.split("\t")
        chain = {"EVM(0x)": "eth", "TRON": "tron", "BTC": "btc"}.get(c[0]) if len(c) >= 8 else None
        if chain not in chains:
            continue
        n, tag = int(c[3]) if c[3].isdigit() else 1, c[2]
        m = re.match(r"(.+?)(?: @0x([0-9a-f]+))?(?: ×\d+)?$", c[6].split("; ")[0])
        key = m.group(1) if m else c[6]
        h = hits[(chain, c[1])]
        h["n"] += n
        h["files"][key] = h["files"].get(key, 0) + n
        if m and m.group(2):
            h["off"].setdefault(key, int(m.group(2), 16))
            big.add(bare(key))
        k = re.search(r"解 (\d+) 层|（(\d+) 层）", tag)
        if k:
            depth = int(k.group(1) or k.group(2))
            h["enc"] = min(h["enc"] or depth, depth)
            h["n_enc"] += n if "只以 base64" in tag else 1
        if AV_TAG in tag:
            h["n_av"] += n
            av = re.search(r"附近病毒名 (.+?)）", c[7])
            h["av"] = h["av"] or (av.group(1) if av else "?")
        else:
            k = re.search(r"另有 (\d+) 处在杀毒软件特征库附近", tag)
            h["n_av"] += int(k.group(1)) if k else 0
        tx = "写在正文里" in tag
        rank = (0 if AV_TAG in tag else 2) + tx
        if not h["ctx"] or rank > h["rank"]:
            h["ctx"], h["rank"] = c[7], rank
        h["texty"] |= tx
    return True


def b64_text(tok: bytes):
    """base64 串解出来是 UTF-8 文本（可打印字符占九成以上）就返回解出的字节；解出来是二进制（图片、密文、随机串）返回 None"""
    t = tok.rstrip(b"=")
    if len(t) % 4 == 1:
        t = t[:-1]
    try:
        d = binascii.a2b_base64(t + b"=" * (-len(t) % 4))
        txt = d.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        return None
    if not txt:
        return None
    good = sum(ch.isprintable() or ch in "\t\r\n" for ch in txt)
    return d if good >= 0.9 * len(txt) else None


def b64_layers(d: bytes, depth: int, out: list):
    """在解出来的文本 d（第 depth 层）里找地址，再解它里面的 base64，最多 B64_DEPTH 层。out 收 (链, 地址, 层数, 文本, 起, 止)"""
    for chain, (rx, bad) in PAT.items():
        for m in rx.finditer(d):
            if m.start() and d[m.start() - 1] in bad:
                continue
            out.append(("btc" if chain == "bc1" else chain, m.group().decode("ascii"), depth, d, m.start(), m.end()))
    if depth < B64_DEPTH:
        for m in B64TOK.finditer(d):
            tok = m.group()
            if m.start() and d[m.start() - 1] == 0x5C:
                tok = tok[5:] if ESC_U.match(tok) else tok[1:]
            dd = b64_text(tok)
            if dd:
                b64_layers(dd, depth + 1, out)


def _clean(b: bytes) -> str:
    t = b.decode("utf-8", "replace")
    t = re.sub(r"(?:0x)?[0-9a-fA-F]{48,}", "〈长十六进制串，已打码〉", t)
    return re.sub(r"[\x00-\x1f\x7f�]+", " ", t)


def tok_ctx(data, a: int, b: int, wide: bool, d: bytes, da: int, db: int) -> str:
    """编码过的地址：原文里那段 base64 前后各 60 字（编码串太长就缩写），再加解出来的文本里地址前后各 40 字"""
    if wide:
        pre, post = around16(data, a, b)
        pre, post, tok = _clean(pre.encode()), _clean(post.encode()), data[a:b].replace(b"\x00", b"")
    else:
        pre, post, tok = _clean(data[max(0, a - 160): a]), _clean(data[b: b + 160]), data[a:b]
    t = tok.decode("ascii", "replace")
    short = t if len(t) <= 60 else f"{t[:28]}…{t[-10:]}（{len(t)} 字符）"
    inner = _clean(d[max(0, da - 40): db + 40]).strip()
    return f"{pre[-60:].lstrip()}【{short}】{post[:60].rstrip()} ⇒ 解出：{inner}"


def add_hit(hits, chain, s, fkey, off, mkctx, tx, enc=0, av=""):
    h = hits[(chain, s)]
    h["n"] += 1
    h["files"][fkey] = h["files"].get(fkey, 0) + 1
    h["off"].setdefault(fkey, off)
    if enc:
        h["enc"] = min(h["enc"] or enc, enc)
        h["n_enc"] += 1
    if av:
        h["n_av"] += 1
        h["av"] = h["av"] or av
    rank = (0 if av else 2) + (1 if tx else 0)  # 上下文先挑不在特征库里的，再挑写在正文里的
    if not h["ctx"] or rank > h["rank"]:
        h["ctx"] = f"（杀毒软件特征库里的内容，原文不显示：写进文件会被 Defender 当成病毒隔离。附近病毒名 {av}）" if av else mkctx()
        h["rank"] = rank
    h["texty"] |= tx


def scan(data, fname: str, chains: set, hits, b64: bool = True):
    """一个文件（bytes 或 mmap）：明文地址、UTF-16 地址、base64 编码过的地址"""
    for chain, (rx, bad) in PAT.items():
        name = "btc" if chain == "bc1" else chain
        if name not in chains:
            continue
        for m in rx.finditer(data):
            if m.start() and data[m.start() - 1] in bad:
                continue
            a, b = m.start(), m.end()
            add_hit(hits, name, m.group().decode("ascii"), fname, a, lambda: ctx(data, a, b, False), texty(data, a, b, False),
                    av=av_near(data, a, b))
    wide = data.find(b"\x00", 0, 4096) != -1 or data.find(b"\x00x\x00") != -1
    if wide:
        for chain, (rx, bad) in PAT16.items():
            name = "btc" if chain == "bc1" else chain
            if name not in chains:
                continue
            for m in rx.finditer(data):
                a, b = m.start(), m.end()
                if a >= 2 and data[a - 1] == 0 and data[a - 2] in bad:
                    continue
                add_hit(hits, name, m.group().replace(b"\x00", b"").decode("ascii"), fname + "（UTF-16）", a,
                        lambda: ctx(data, a, b, True), texty(data, a, b, True), av=av_near(data, a, b))
    if not b64:
        return
    for rx, w in ((B64TOK, False), (B64TOK16, True)) if wide else ((B64TOK, False),):
        k = 2 if w else 1
        for m in rx.finditer(data):
            a, b = m.start(), m.end()
            tok = m.group().replace(b"\x00", b"") if w else m.group()
            if a >= k and data[a - k] == 0x5C:  # 前面是反斜杠：开头是 JSON 转义（反斜杠 n、反斜杠 u 加四位）的尾巴，不算 base64
                tok = tok[5:] if ESC_U.match(tok) else tok[1:]
            if len(tok) > B64_MAX:
                continue
            d = b64_text(tok)
            if d is None:
                continue
            found = []
            b64_layers(d, 1, found)
            av = av_near(data, a, b) if found else ""
            for chain, addr, depth, dd, da, db in found:
                if chain in chains:
                    add_hit(hits, chain, addr, fname + ("（UTF-16）" if w else "") + f"（base64×{depth}）", a,
                            lambda: tok_ctx(data, a, b, w, dd, da, db), texty(dd, da, db, False), enc=depth, av=av)


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="*")
    ap.add_argument("--chain", action="append", default=[])
    ap.add_argument("--grep", action="append", default=[])
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--max", type=int, default=60)
    ap.add_argument("--max-mb", type=int, default=200, help="单个文件最多读多大（MB）")
    ap.add_argument("--tsv")
    ap.add_argument("--no-b64", action="store_true", help="不解 base64")
    a = ap.parse_args()
    paths = a.paths or [str(ROOT / "case")]
    chains = {c.lower() for c in a.chain} or {"eth", "tron", "btc"}
    hits = defaultdict(lambda: {"n": 0, "files": {}, "off": {}, "ctx": "", "rank": 0, "texty": False, "enc": 0, "n_enc": 0,
                                "av": "", "n_av": 0})
    nfiles, big = 0, set()
    named = {str(Path(p).resolve()) for p in paths if Path(p).is_file()}  # 点名的文件（内存镜像）不限大小、不按扩展名跳过
    for f in files_under(paths):
        asked = str(f.resolve()) in named
        if f.suffix.lower() in SKIP_EXT and not asked:
            continue
        kind = own_kind(f)
        if kind == "txt":
            continue
        if kind == "tsv":
            nfiles += import_tsv(f, chains, hits, big)
            continue
        fh = None
        try:
            size = f.stat().st_size
            if size > a.max_mb << 20 and not asked:
                continue
            if size > BIG:
                fh = open(f, "rb")
                data = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
                big.add(str(f))
            else:
                data = f.read_bytes()
                if f.name == "summary.md":
                    data = SUMMARY_ADDRS.sub(b"", data)
        except (OSError, ValueError):
            if fh:
                fh.close()
            continue
        nfiles += 1
        try:
            scan(data, str(f), chains, hits, not a.no_b64)
        finally:
            if fh:
                data.close()
                fh.close()
    rows = []
    for (chain, s), h in hits.items():
        note, ok = check(chain, s)
        known = KNOWN.get(s.lower() if chain == "eth" else s, "")
        code_only = all(Path(bare(p)).suffix.lower() in CODE_EXT for p in h["files"])
        files = sorted(h["files"].items(), key=lambda kv: -kv[1])
        where = "; ".join(rel(p) + (f" @0x{h['off'][p]:x}" if bare(p) in big else "") + (f" ×{n}" if n > 1 else "")
                          for p, n in files[:3]) + (f" …共 {len(files)} 处" if len(files) > 3 else "")
        nfile = len({bare(p) for p in h["files"]})  # 同一个文件里明文、UTF-16、编码过的各算一处，文件只算一个
        evs = sorted({e for e in (evidence(p) for p in h["files"]) if e})
        fake = not ok and h["texty"] and note != "零地址/系统地址"
        if fake and chain != "eth":  # BTC/TRON 的字符集太宽：哈希（全十六进制）不算；还要旁边有币、钱包、地址这类字样
            hexy = re.fullmatch(r"[0-9a-fA-F]+", s[1:]) is not None
            kw = COIN_KW.search(h["ctx"]) is not None
            textfile = any(Path(bare(p)).suffix.lower() in TEXT_EXT for p in h["files"])
            fake = not hexy and (kw or (chain == "tron" and textfile))
            if chain == "btc" and s[0] in "13" and len(s) < 33:  # 编的 1/3 开头地址都照常见长度（33~34 位）写，短的多半是单号、ID
                fake = False
        enc = ""
        if h["enc"]:
            enc = (f"只以 base64 编码出现（解 {h['enc']} 层才看到；cs 搜地址本身搜不到原文）" if h["n_enc"] == h["n"]
                   else f"另有 base64 编码的（{h['enc']} 层）")
        av = ""
        if h["n_av"]:
            av = (f"{AV_TAG}（旁边 2 KB 内有病毒名，多半是特征库里病毒样本的地址，不是用户的）" if h["n_av"] == h["n"]
                  else f"另有 {h['n_av']} 处在杀毒软件特征库附近")
        tags = "；".join(x for x in (note, known, "写在正文里，可能是编的或抄错的地址" if fake else "",
                                     "只在程序文件里" if code_only else "", enc, av) if x)
        rows.append({"链": {"eth": "EVM(0x)", "tron": "TRON", "btc": "BTC"}[chain], "地址": s, "校验": tags, "ok": ok and not known,
                     "检材": "、".join(evs),
                     "maybe": fake or bool(known), "fake": fake, "known": bool(known),  # 常见合约也列在后面：说明用的是哪种币
                     "次数": h["n"], "文件数": nfile, "出处": where, "上下文": h["ctx"], "code": code_only,
                     "av": h["n_av"] == h["n"]})
    want = [w.lower() for w in a.grep]
    if want:
        rows = [r for r in rows if any(w in (r["上下文"] + r["出处"]).lower() for w in want)]
    good = [r for r in rows if r["ok"]]
    maybe = [r for r in rows if r["maybe"]]
    shown = rows if a.all else good + maybe
    shown.sort(key=lambda r: (not r["ok"], not r["maybe"], r["av"], r["code"], -r["文件数"], -r["次数"]))  # 再一样就按先出现的在前
    print(f"扫了 {nfiles} 个文件（{'、'.join(paths)}；跳过图片音视频和大于 {a.max_mb} MB 的{'，点名的文件照扫' if named else ''}）。"
          f"候选 {len(rows)} 个：过了校验的 {len(good)} 个，常见合约 {sum(r['known'] for r in rows)} 个，"
          f"没过校验但写在正文里的 {sum(r['fake'] for r in rows)} 个"
          + (f"；其中 {sum(r['av'] for r in good + maybe)} 个{AV_TAG}（排在最后）" if any(r["av"] for r in good + maybe) else "")
          + ("" if a.all else "，其余是库里的 ID、哈希、二进制里碰巧像地址的串，不列（--all 全列）"))
    for r in shown[: a.max]:
        print(f"\n{r['链']}  {r['地址']}  [{r['校验']}]  出现 {r['次数']} 次 / {r['文件数']} 个文件"
              + (f"\n  检材：{r['检材']}" if r["检材"] else "") + f"\n  出处：{r['出处']}\n  上下文：{r['上下文']}")
    if len(shown) > a.max:
        print(f"\n…还有 {len(shown) - a.max} 个（--grep 词 筛，或 --max 调大）")
    if a.tsv:
        with open(a.tsv, "w", encoding="utf-8", newline="\n") as o:
            o.write("链\t地址\t校验\t次数\t文件数\t检材\t出处\t上下文\n")
            for r in sorted((rows if a.all else good + maybe), key=lambda r: (not r["ok"], not r["maybe"], r["av"], -r["文件数"], -r["次数"])):
                o.write("\t".join(str(r[k]).replace("\t", " ") for k in ("链", "地址", "校验", "次数", "文件数", "检材", "出处", "上下文"))
                        + "\n")
        print(f"\n已写 {a.tsv}（{len(rows) if a.all else len(good) + len(maybe)} 行）")
    return 0


SUFFIX = re.compile(r"(?:（(?:UTF-16|base64×\d+)）)+$")


def bare(p: str) -> str:
    """出处键去掉（UTF-16）（base64×k）后缀，剩文件路径"""
    return SUFFIX.sub("", p)


def rel(p: str) -> str:
    m = SUFFIX.search(p)
    suf = m.group() if m else ""
    try:
        return Path(bare(p)).resolve().relative_to(ROOT).as_posix() + suf
    except ValueError:
        return p


def evidence(p: str) -> str:
    """出处在哪块检材：case/<编号>/…、case/火眼/<序号>_<编号>/…、case/美亚/<编号>/…；点名扫的镜像文件用文件名"""
    r = rel(p)
    m = re.match(r"case/(?:火眼|美亚)/(?:(?:\d+_)?([^/]+)/)?", r)
    if m:
        return m.group(1) or ""
    m = re.match(r"case/([^/]+)/", r)
    if m:
        return m.group(1)
    return "" if r.startswith(("case/", "tmp/")) else Path(bare(p)).stem


if __name__ == "__main__":
    sys.exit(main())
