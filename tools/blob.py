"""blob.py：把"看不懂的二进制块"一层层自动展开——plist / 二进制 plist（含 NSKeyedArchiver 归档）、protobuf、
gzip / zlib、JSON，套娃也能拆；数字像时间戳的自动标北京时间。只用标准库。

用法：
  python tools/blob.py <文件>                                   整个文件当一个块（.plist、.pb、无后缀的缓存……）
  python tools/blob.py <库.sqlite> <表> <列> [--where "条件"] [--show 列1,列2] [--limit 20]
                                                                逐行展开库里的 BLOB 列（带 rowid 和你指定的列）
  python tools/blob.py hex:0a03616263   或   b64:CgNhYmM=        直接给数据
选项：
  --grep 词     只打印含这个词的行（不分大小写），带行号
  --depth N     最多展开几层（默认 12）
  --max N       最多输出多少行（默认 400）
  --no-ts       不标时间戳

时间戳判断（只是提示，最后以表结构和上下文为准）：
  1e8–1e9 → Cocoa 秒（2001 起）；1e9–2.2e9 → Unix 秒（也可能是 Cocoa）；1e12 级 → Unix 毫秒；
  1e15 级 → Unix 微秒；1.2e16–1.4e16 → WebKit/Chrome 微秒（1601 起）。
"""
import base64
import datetime as dt
import gzip
import hashlib
import json
import math
import os
import plistlib
import shutil
import sqlite3
import struct
import sys
import zlib
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

BJ = dt.timezone(dt.timedelta(hours=8))
MAGIC = ((b"\x89PNG", "PNG 图片"), (b"\xff\xd8\xff", "JPEG 图片"), (b"GIF8", "GIF 图片"), (b"SQLite format 3", "SQLite 库"),
         (b"PK\x03\x04", "ZIP/APK/Office"), (b"%PDF", "PDF"), (b"RIFF", "RIFF(WAV/WEBP/AVI)"), (b"OggS", "OGG 音频"),
         (b"#!AMR", "AMR 语音"), (b"#!SILK", "SILK 语音（微信）"), (b"\x02#!SILK", "SILK 语音（微信）"), (b"ID3", "MP3"),
         (b"BZh", "bzip2"), (b"\xfd7zXZ", "xz"), (b"7z\xbc\xaf", "7z"), (b"Rar!", "RAR"), (b"SEGB", "Biome SEGB"))


class Out:
    def __init__(self, maxn, grep):
        self.lines, self.maxn, self.grep, self.cut = [], maxn, grep.lower() if grep else None, False
        self.hdr = None  # --grep 时，命中行前面补上它属于哪一行（rowid）

    def __call__(self, ind, text):
        if self.cut:
            return
        line = "  " * ind + text
        if self.grep and text.startswith("== rowid"):
            self.hdr = line
        if self.grep and self.grep not in line.lower():
            return
        if self.grep and self.hdr and self.hdr != line:
            self.lines.append(self.hdr)
            self.hdr = None
        self.lines.append(line)
        if len(self.lines) >= self.maxn:
            self.cut = True

    def flush(self):
        for k, l in enumerate(self.lines, 1):
            print(f"{k}: {l}" if self.grep else l)
        if self.cut:
            print(f"……已到 {self.maxn} 行上限，用 --grep 词 缩小范围，或 --max 加大")


def ts_note(v):
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v):
        return ""
    x = float(v)
    c = []
    try:
        if 1e8 <= x < 1.2e9:
            c.append("Cocoa " + dt.datetime.fromtimestamp(978307200 + x, BJ).strftime("%Y-%m-%d %H:%M:%S"))
        if 1e9 <= x <= 2.2e9:
            c.append("Unix " + dt.datetime.fromtimestamp(x, BJ).strftime("%Y-%m-%d %H:%M:%S"))
        elif 1e12 <= x <= 2.2e12:
            c.append("Unix毫秒 " + dt.datetime.fromtimestamp(x / 1e3, BJ).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3])
        elif 1e15 <= x <= 2.2e15:
            c.append("Unix微秒 " + dt.datetime.fromtimestamp(x / 1e6, BJ).strftime("%Y-%m-%d %H:%M:%S"))
        elif 1.2e16 <= x <= 1.4e16:
            c.append("WebKit " + dt.datetime.fromtimestamp(x / 1e6 - 11644473600, BJ).strftime("%Y-%m-%d %H:%M:%S"))
    except (OverflowError, OSError, ValueError):
        return ""
    return f"  ≈ {' / '.join(c)}（北京时间）" if c else ""


def printable(s):
    if not s:
        return False
    bad = sum(1 for ch in s if (ord(ch) < 32 and ch not in "\r\n\t") or 0x7f <= ord(ch) < 0xa0 or ch == "�")
    return bad == 0


def as_text(b):
    if len(b) == 0:
        return ""
    try:
        s = b.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return s if printable(s) else None


def varint(b, i):
    r = s = 0
    while True:
        if i >= len(b) or s > 63:
            raise ValueError
        c = b[i]
        i += 1
        r |= (c & 0x7F) << s
        s += 7
        if not c & 0x80:
            return r, i


def pb_parse(b):
    i, n, out = 0, len(b), []
    while i < n:
        key, i = varint(b, i)
        fn, wt = key >> 3, key & 7
        if fn == 0 or fn > 100000:
            raise ValueError
        if wt == 0:
            v, i = varint(b, i)
        elif wt == 1:
            if i + 8 > n:
                raise ValueError
            v, i = b[i:i + 8], i + 8
        elif wt == 2:
            L, i = varint(b, i)
            if i + L > n:
                raise ValueError
            v, i = b[i:i + L], i + L
        elif wt == 5:
            if i + 4 > n:
                raise ValueError
            v, i = b[i:i + 4], i + 4
        else:
            raise ValueError
        out.append((fn, wt, v))
    if not out:
        raise ValueError
    return out


def try_pb(b):
    if len(b) < 2:
        return None
    try:
        f = pb_parse(b)
    except (ValueError, IndexError):
        return None
    return f


def unarchive(top):
    objs = top["$objects"]

    def res(x, seen):
        if isinstance(x, plistlib.UID):
            i = x.data
            if i in seen or i >= len(objs):
                return f"<引用 #{i}>"
            o = objs[i]
            if o == "$null":
                return None
            return obj(o, seen | {i})
        return obj(x, seen) if isinstance(x, (dict, list)) else x

    def obj(o, seen):
        if isinstance(o, list):
            return [res(v, seen) for v in o]
        if not isinstance(o, dict):
            return o
        cls = None
        if isinstance(o.get("$class"), plistlib.UID) and o["$class"].data < len(objs):
            c = objs[o["$class"].data]
            cls = c.get("$classname") if isinstance(c, dict) else None
        if "NS.keys" in o and "NS.objects" in o:
            return {str(res(k, seen)): res(v, seen) for k, v in zip(o["NS.keys"], o["NS.objects"])}
        if "NS.objects" in o:
            return [res(v, seen) for v in o["NS.objects"]]
        if "NS.string" in o:
            return res(o["NS.string"], seen)
        if "NS.bytes" in o:
            return res(o["NS.bytes"], seen)
        if "NS.data" in o:
            return res(o["NS.data"], seen)
        if "NS.time" in o and isinstance(o["NS.time"], (int, float)):
            return dt.datetime.fromtimestamp(978307200 + o["NS.time"], dt.timezone.utc)
        if "NS.relative" in o:
            base = res(o.get("NS.base"), seen)
            rel = res(o["NS.relative"], seen)
            return f"{base or ''}{rel}"
        if "NS.uuidbytes" in o and isinstance(o["NS.uuidbytes"], bytes) and len(o["NS.uuidbytes"]) == 16:
            import uuid
            return str(uuid.UUID(bytes=o["NS.uuidbytes"])).upper()
        out = {"$类": cls} if cls else {}
        for k, v in o.items():
            if k != "$class":
                out[k] = res(v, seen)
        return out

    return {k: res(v, set()) for k, v in top.get("$top", {}).items()}


def show_obj(o, ind, depth, out, opt, key=""):
    pre = f"{key}: " if key != "" else ""
    if depth > opt["depth"]:
        out(ind, pre + "……（层数到上限）")
        return
    if isinstance(o, dict):
        cls = o.get("$类")
        out(ind, f"{pre}{{{cls or ''}}}" if cls else f"{pre}{{}} {len(o)} 项")
        for k, v in o.items():
            if k != "$类":
                show_obj(v, ind + 1, depth + 1, out, opt, k)
    elif isinstance(o, list):
        out(ind, f"{pre}[{len(o)}]")
        for k, v in enumerate(o[:500]):
            show_obj(v, ind + 1, depth + 1, out, opt, f"[{k}]")
        if len(o) > 500:
            out(ind + 1, f"……还有 {len(o) - 500} 项")
    elif isinstance(o, (bytes, bytearray)):
        show_bytes(bytes(o), ind, depth + 1, out, opt, pre)
    elif isinstance(o, dt.datetime):
        u = o if o.tzinfo else o.replace(tzinfo=dt.timezone.utc)
        out(ind, f"{pre}{u.astimezone(BJ).strftime('%Y-%m-%d %H:%M:%S')}（北京时间，日期类型）")
    elif isinstance(o, str):
        s = o if len(o) <= 600 else o[:600] + f"……（共 {len(o)} 字）"
        out(ind, f"{pre}{json.dumps(s, ensure_ascii=False)}")
    elif isinstance(o, plistlib.UID):
        out(ind, f"{pre}UID({o.data})")
    else:
        out(ind, f"{pre}{o}{ts_note(o) if opt['ts'] else ''}")


def show_pb(fields, ind, depth, out, opt):
    for fn, wt, v in fields:
        if wt == 0:
            out(ind, f"#{fn} = {v}{ts_note(v) if opt['ts'] else ''}")
        elif wt == 1:
            iv = struct.unpack("<q", v)[0]
            dv = struct.unpack("<d", v)[0]
            dtxt = f" / double {dv!r}{ts_note(dv) if opt['ts'] else ''}" if math.isfinite(dv) and 1e-6 < abs(dv) < 1e18 else ""
            out(ind, f"#{fn} (fixed64) = {iv}{dtxt}")
        elif wt == 5:
            iv = struct.unpack("<i", v)[0]
            fv = struct.unpack("<f", v)[0]
            ftxt = f" / float {fv:.6g}" if math.isfinite(fv) and 1e-6 < abs(fv) < 1e12 else ""
            out(ind, f"#{fn} (fixed32) = {iv}{ftxt}{ts_note(iv) if opt['ts'] else ''}")
        else:
            show_bytes(v, ind, depth + 1, out, opt, f"#{fn}: ", in_pb=True)


def show_bytes(b, ind, depth, out, opt, pre="", in_pb=False):
    if depth > opt["depth"]:
        out(ind, f"{pre}<{len(b)} 字节，层数到上限> {b[:32].hex()}")
        return
    if not b:
        out(ind, f"{pre}\"\"")
        return
    head = b[:16]
    # 1) plist
    if b.startswith(b"bplist00") or (b.lstrip()[:5] in (b"<?xml", b"<plis") and b"<plist" in b[:400]):
        try:
            o = plistlib.loads(b)
            if isinstance(o, dict) and o.get("$archiver") == "NSKeyedArchiver" and "$objects" in o:
                out(ind, f"{pre}[NSKeyedArchiver 归档，{len(b)} 字节，已还原]")
                show_obj(unarchive(o), ind + 1, depth, out, opt)
            else:
                out(ind, f"{pre}[plist，{len(b)} 字节]")
                show_obj(o, ind + 1, depth, out, opt)
            return
        except Exception as e:
            out(ind, f"{pre}[像 plist 但解析失败：{e}]")
    # 2) 压缩
    if head[:2] == b"\x1f\x8b":
        try:
            d = gzip.decompress(b)
            out(ind, f"{pre}[gzip {len(b)} → {len(d)} 字节]")
            show_bytes(d, ind + 1, depth + 1, out, opt)
            return
        except Exception:
            pass
    if len(b) > 2 and b[0] == 0x78 and (b[0] * 256 + b[1]) % 31 == 0:
        try:
            d = zlib.decompressobj().decompress(b)
            out(ind, f"{pre}[zlib {len(b)} → {len(d)} 字节]")
            show_bytes(d, ind + 1, depth + 1, out, opt)
            return
        except Exception:
            pass
    # 3) 文本 / JSON
    t = as_text(b)
    if t is not None:
        st = t.strip()
        if st[:1] in "{[" and st[-1:] in "}]":
            try:
                o = json.loads(st)
                out(ind, f"{pre}[JSON，{len(b)} 字节]")
                show_obj(o, ind + 1, depth, out, opt)
                return
            except ValueError:
                pass
        # 字段 1 的 protobuf 以 0x0a（换行）开头，整段可能恰好"可打印"：含换行/制表符又能完整解成 protobuf 的按 protobuf
        if any(ch in t for ch in "\r\n\t"):
            f = try_pb(b)
            if f is not None and any(wt == 2 for _, wt, _ in f):
                out(ind, f"{pre}[protobuf，{len(f)} 个字段，{len(b)} 字节]")
                show_pb(f, ind + 1, depth, out, opt)
                return
        s = t if len(t) <= 600 else t[:600] + f"……（共 {len(t)} 字）"
        out(ind, f"{pre}{json.dumps(s, ensure_ascii=False)}")
        return
    # 4) 已知文件头
    for m, name in MAGIC:
        if b.startswith(m) or (m == b"SEGB" and b[52:56] == b"SEGB"):
            out(ind, f"{pre}[{name}，{len(b)} 字节，MD5 {hashlib.md5(b).hexdigest()}]  要细看就把它存成文件再用对应工具")
            return
    if len(b) > 12 and b[4:8] == b"ftyp":
        out(ind, f"{pre}[MP4/MOV/HEIC（ftyp {b[8:12].decode('latin1')}），{len(b)} 字节，MD5 {hashlib.md5(b).hexdigest()}]")
        return
    # 5) protobuf
    f = try_pb(b)
    if f is not None:
        out(ind, f"{pre}[protobuf，{len(f)} 个字段，{len(b)} 字节]")
        show_pb(f, ind + 1, depth, out, opt)
        return
    # 6) 认不出：16/32 字节常是 UUID/哈希/密钥，其余给十六进制预览 + 里面的可读串
    if len(b) == 16:
        import uuid
        out(ind, f"{pre}<16 字节> {b.hex()}（若是 UUID：{str(uuid.UUID(bytes=b)).upper()}）")
        return
    strs = []
    cur = bytearray()
    for c in b:
        if 32 <= c < 127:
            cur.append(c)
        else:
            if len(cur) >= 5:
                strs.append(cur.decode())
            cur = bytearray()
    if len(cur) >= 5:
        strs.append(cur.decode())
    hx = b[:48].hex(" ")
    out(ind, f"{pre}<{len(b)} 字节，认不出格式> {hx}{' …' if len(b) > 48 else ''}")
    if strs:
        out(ind + 1, "可读串：" + " | ".join(strs[:20]) + (" …" if len(strs) > 20 else ""))


def open_db(path):
    """复制库（连 -wal/-shm）到 tmp 再只读打开，不碰原件"""
    src = Path(path)
    tmpd = Path(__file__).resolve().parent.parent / "tmp" / "blob"
    tmpd.mkdir(parents=True, exist_ok=True)
    dst = tmpd / (hashlib.md5(str(src.resolve()).encode()).hexdigest()[:10] + "_" + src.name)
    for suf in ("", "-wal", "-shm"):
        s = Path(str(src) + suf)
        d = Path(str(dst) + suf)
        if s.exists():
            shutil.copyfile(s, d)
        elif d.exists():
            d.unlink()
    return sqlite3.connect(str(dst))


def main():
    a = sys.argv[1:]
    if not a or a[0] in ("-h", "--help"):
        print(__doc__)
        return

    def opt(name, default=None, cast=str):
        if name in a:
            i = a.index(name)
            v = a[i + 1]
            del a[i:i + 2]
            return cast(v)
        return default

    def flag(name):
        if name in a:
            a.remove(name)
            return True
        return False

    o = {"depth": opt("--depth", 12, int), "ts": not flag("--no-ts")}
    maxn = opt("--max", 400, int)
    grep = opt("--grep")
    where = opt("--where")
    show = opt("--show")
    limit = opt("--limit", 20, int)
    out = Out(maxn, grep)
    src = a[0]
    if src.startswith("hex:"):
        show_bytes(bytes.fromhex(src[4:].replace(" ", "")), 0, 0, out, o)
    elif src.startswith("b64:"):
        show_bytes(base64.b64decode(src[4:] + "=" * (-len(src[4:]) % 4)), 0, 0, out, o)
    elif len(a) >= 3:
        con = open_db(src)
        table, col = a[1], a[2]
        extra = [c.strip() for c in show.split(",")] if show else []
        cols = ", ".join([f'"{c}"' for c in extra] + [f'"{col}"'])
        sql = f'SELECT rowid, {cols} FROM "{table}"' + (f" WHERE {where}" if where else "") + f" LIMIT {limit}"
        try:
            rows = con.execute(sql).fetchall()
        except sqlite3.OperationalError:
            sql = sql.replace("SELECT rowid, ", "SELECT NULL, ", 1)
            rows = con.execute(sql).fetchall()
        print(f"-- {sql}  （{len(rows)} 行）")
        for r in rows:
            ex = "  ".join(f"{c}={r[1 + k]!r}" for k, c in enumerate(extra))
            out(0, f"== rowid {r[0]}  {ex}".rstrip())
            v = r[-1]
            if v is None:
                out(1, "NULL")
            elif isinstance(v, (bytes, bytearray)):
                show_bytes(bytes(v), 1, 0, out, o)
            elif isinstance(v, str):
                show_bytes(v.encode("utf-8"), 1, 0, out, o)
            else:
                out(1, f"{v}{ts_note(v) if o['ts'] else ''}")
    else:
        p = Path(src)
        if not p.exists():
            print(f"找不到 {src}（库要写成：blob.py <库> <表> <列>）")
            sys.exit(2)
        b = p.read_bytes()
        out(0, f"{p.name}  {len(b)} 字节  MD5 {hashlib.md5(b).hexdigest()}")
        show_bytes(b, 0, 0, out, o)
    out.flush()


if __name__ == "__main__":
    main()
