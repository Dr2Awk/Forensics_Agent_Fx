#!/usr/bin/env python3
r"""安全读取 SQLite：先把 .db 和同名 -wal / -shm / -journal 一起拷到 tmp\sqlq\ 再查，绝不直连原库。

不知道库里有什么时先用这几个（比一张张 --schema 快得多）：
  python tools\sqlq.py <库文件> --dump [表名正则]     整库一览：每张表的行数 + 每列一个样例值；数字自动猜时间戳
  python tools\sqlq.py <库文件> --find <值>           全库找值：所有表所有列（文字、数字、二进制）里搜，给出 表.列、命中行数、上下文、现成 SQL
                                                    简体、繁体、港式写法默认一起找（银行卡 也命中 銀行咭，短信 也找 短訊）；只找原字加 --exact
  python tools\sqlq.py <库文件> --cols [列名正则]     按列名找列，给最小/最大值和时间换算；不写正则 = 所有像时间的列
  python tools\sqlq.py --scan <目录>                   按文件头找出目录下所有 SQLite 库（不看扩展名，伪装成图片的库也能找到）
  python tools\sqlq.py --scan <目录> --find <值>       在目录下所有库里找值（"这个号码/账号在哪个 App 的库里"）

常规查询：
  python tools\sqlq.py <库文件> --tables                 列出所有表和行数
  python tools\sqlq.py <库文件> --schema <表名>          表结构（列名、类型）
  python tools\sqlq.py <库文件> "SELECT ..."             执行查询（默认最多显示 200 行）
  python tools\sqlq.py <库文件> "SELECT ..." --max 0     不限行数
  python tools\sqlq.py <库文件> "SELECT ..." --csv out.csv   同时导出 CSV（UTF-8 BOM，Excel 可直接打开）

时间一律按北京时间（UTC+8）显示；〔〕里是按数字大小猜的，几种可能都列出，结合列名挑。拿不准用 python tools\ts.py <值>。
--scan 默认最多跑 90 秒（--secs 改）；目录太大就缩小范围，比如只扫 data/data 或某个 App 的目录。
.mfs 是美亚私有加密格式，本脚本打不开，请用 MCP 的 sqlite_query。
"""
import argparse
import csv
import datetime as dt
import hashlib
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import time
from pathlib import Path

try:  # 简繁体一起搜；这个模块出任何问题都退回按字面搜
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import zhvar
except Exception:  # noqa: BLE001
    zhvar = None

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# miniconda 自带的 SQLite 没编译 FTS3/FTS4（安卓通讯录、短信等库的全文索引表读不了），dissect-env 的有
DX_PY = os.path.join(ROOT, "tools", "dissect-env", "Scripts", "python.exe")
MAGIC = b"SQLite format 3\x00"
DB_EXTS = {".db", ".sqlite", ".sqlite3", ".db3", ".sqlitedb", ".storedata", ".sdb"}
ODD_EXTS = {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".heic", ".ico", ".mp3", ".mp4", ".amr", ".silk", ".aac",
            ".m4a", ".wav", ".mov", ".avi", ".3gp", ".txt", ".log", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
            ".pdf", ".zip", ".rar", ".7z", ".apk", ".dll", ".exe", ".so", ".ini", ".json", ".xml", ".html", ".js", ".ttf"}
TIME_COLS = r"time|date|stamp|_at$|^ts$|created|modified|updated|expire|last_?(seen|login|active)|日期|时间"
SHADOW = ("_content", "_segments", "_segdir", "_docsize", "_stat", "_config", "_data", "_idx", "_node", "_rowid", "_parent")
EPOCH = dt.datetime(1970, 1, 1)
# 按数值大小猜时间戳：(下限, 上限, 名称, 换成 Unix 秒)。每种的范围大致对应 2000~2035 年。
KINDS = (
    (9.4e8, 2.2e9, "Unix秒", lambda v: v),
    (3.0e8, 9.4e8, "苹果秒(2001起)", lambda v: v + 978307200),
    (9.4e11, 2.2e12, "Unix毫秒", lambda v: v / 1e3),
    (9.4e14, 2.2e15, "Unix微秒", lambda v: v / 1e6),
    (1.26e16, 1.37e16, "WebKit微秒(1601起)", lambda v: v / 1e6 - 11644473600),
    (1.26e17, 1.37e17, "FILETIME(1601起)", lambda v: v / 1e7 - 11644473600),
    (3.0e17, 9.4e17, "苹果纳秒(2001起)", lambda v: v / 1e9 + 978307200),
    (6.30e17, 6.42e17, ".NET刻度", lambda v: v / 1e7 - 62135596800),
    (9.4e17, 2.2e18, "Unix纳秒", lambda v: v / 1e9),
)
NUM_RE = re.compile(r"\d{9,19}(?:\.\d+)?")
SIDE_RE = re.compile(r"-(wal|shm|journal)(\$\d+)?$")
BLOB_MAGIC = ((b"bplist00", "苹果plist"), (b"\x89PNG", "PNG图片"), (b"\xff\xd8\xff", "JPEG图片"), (b"GIF8", "GIF图片"),
              (b"RIFF", "RIFF(webp/wav)"), (b"PK\x03\x04", "ZIP"), (b"\x1f\x8b", "gzip"), (b"\x78\x9c", "zlib"),
              (b"\x78\xda", "zlib"), (b"\x78\x01", "zlib"), (b"SQLite format 3", "SQLite库"), (b"#!AMR", "AMR语音"),
              (b"\x02#!SILK", "SILK语音"), (b"#!SILK", "SILK语音"))
SQL_WORDS = set("""abort action add after all alter always analyze and as asc attach autoincrement before begin between
by cascade case cast check collate column commit conflict constraint create cross current current_date current_time
current_timestamp database default deferrable deferred delete desc detach distinct do drop each else end escape except
exclude exclusive exists explain fail filter first following for foreign from full generated glob group groups having if
ignore immediate in index indexed initially inner insert instead intersect into is isnull join key last left like limit
match materialized natural no not nothing notnull null nulls of offset on or order others outer over partition plan
pragma preceding primary query raise range recursive references regexp reindex release rename replace restrict returning
right rollback row rows savepoint select set table temp temporary then ties to transaction trigger unbounded union unique
update using vacuum values view virtual when where window with without""".split())


# ---------- 拷副本、打开 ----------

def _remove(p):
    """删掉上次留下的副本。火眼挂载里的文件是只读的，副本也可能是只读，先去掉只读再删。"""
    try:
        os.chmod(p, stat.S_IREAD | stat.S_IWRITE)
    except OSError:
        pass
    if os.path.isdir(p) and not os.path.islink(p):
        shutil.rmtree(p, onerror=lambda f, q, _e: (os.chmod(q, stat.S_IWRITE), f(q)))
    else:
        os.remove(p)


def copy_set(src):
    """把库和 -wal/-shm/-journal 拷到 tmp/sqlq/<标签>/。返回 (副本路径, 拷了的, 跳过的, 副本目录)。"""
    tag = hashlib.md5(src.lower().encode("utf-8")).hexdigest()[:10]
    dst_dir = os.path.join(ROOT, "tmp", "sqlq", tag)
    os.makedirs(dst_dir, exist_ok=True)
    base = os.path.basename(src)
    copied, odd = [], []
    for suffix in ("", "-wal", "-shm", "-journal"):
        s = src + suffix
        d = os.path.join(dst_dir, base + suffix)
        if os.path.lexists(d):
            _remove(d)
        if os.path.isfile(s):
            # 只拷内容，不带只读属性：副本要可写，SQLite 才能打开 WAL 模式的库
            shutil.copyfile(s, d)
            copied.append(base + suffix)
        elif os.path.exists(s):
            odd.append(base + suffix)
    return os.path.join(dst_dir, base), copied, odd, dst_dir


def safe_copy(src):
    src = os.path.abspath(src)
    if os.path.isdir(src):
        sys.exit(f"这是目录：{src}\n要找里面的 SQLite 库：python tools/sqlq.py --scan \"{src}\"")
    if not os.path.isfile(src):
        sys.exit(f"找不到文件：{src}")
    if src.lower().endswith(".mfs"):
        sys.exit(".mfs 是美亚私有加密库，本地打不开 → 请用 MCP 工具 sqlite_query。")
    path, copied, odd, dst_dir = copy_set(src)
    print(f"[副本] {dst_dir}  ← 拷贝了：{', '.join(copied)}")
    if odd:
        rel = os.path.relpath(dst_dir, ROOT).replace("\\", "/")
        print(f"[提示] {', '.join(odd)} 不是普通文件（火眼挂载常把它们显示成目录），已跳过；主库照常查，但最新的记录可能缺。\n"
              f"       要补：`cs {odd[0]}` 查 files.tsv 里的 fs 编号和路径 → "
              f"`dx tools/fslist.py cp <镜像> \"fsN:/<路径>\" -o {rel}/` → 再查 {rel}/{os.path.basename(path)}"
              "（别再查原路径：重新拷贝会把补进来的文件删掉）。")
    elif not os.path.isfile(src + "-wal"):
        print("[提示] 原目录没有 -wal 文件（如果题目材料本来就有，确认是否漏拷）。")
    return path


def is_tab2db(p):
    """tools/tab2db.py 转出来的库：文件头第 68 字节起的 application_id 是 'tab2'。"""
    try:
        with open(p, "rb") as f:
            h = f.read(72)
    except OSError:
        return False
    return len(h) == 72 and h[:16] == b"SQLite format 3\x00" and h[68:72] == b"tab2"


def connect(path):
    con = sqlite3.connect(path)
    con.text_factory = lambda b: b.decode("utf-8", "replace")
    return con


def connect_ro(path):
    """直接只读打开原文件（immutable：不加锁、不建 -shm、不读 -wal）。只在 --scan 时用。"""
    con = sqlite3.connect(Path(os.path.abspath(path)).as_uri() + "?mode=ro&immutable=1", uri=True)
    con.text_factory = lambda b: b.decode("utf-8", "replace")
    return con


# ---------- 显示 ----------

def q(name):
    """内部查询里引用表名/列名。"""
    return '"' + str(name).replace('"', '""') + '"'


def qd(name):
    """给模型照抄的 SQL：简单名字原样，其余用 [ ]（放在 bash 双引号里也不用转义）。"""
    s = str(name)
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", s) and s.lower() not in SQL_WORDS:
        return s
    return f"[{s}]" if "]" not in s else q(s)


def human(n):
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024 or u == "GB":
            return f"{n:.0f}{u}" if u == "B" else f"{n:.1f}{u}"
        n /= 1024


def clean(s):
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f\ufffd]", "·", s).replace("\r", "\\r").replace("\n", "\\n").replace("\t", " ")


def as_num(v):
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return v
    if isinstance(v, str) and NUM_RE.fullmatch(v.strip()):
        try:
            return float(v) if "." in v else int(v)
        except ValueError:
            return None
    return None


def guess_time(v):
    """数字像哪种时间戳 → '〔Unix毫秒→2023-11-15 06:13:20〕'（北京时间）；不像就返回空串。"""
    n = as_num(v)
    if n is None or n <= 0:
        return ""
    out = []
    for lo, hi, name, f in KINDS:
        if lo <= n < hi:
            try:
                out.append(f"{name}→{EPOCH + dt.timedelta(seconds=f(n) + 8 * 3600):%Y-%m-%d %H:%M:%S}")
            except (OverflowError, ValueError):
                pass
    return "〔" + " / ".join(out) + "〕" if out else ""


def show_val(v, width=40):
    if v is None:
        return "NULL"
    if isinstance(v, bytes):
        kind = next((k for m, k in BLOB_MAGIC if v.startswith(m)), "")
        if not kind and v:
            try:
                s = v.decode("utf-8")
            except UnicodeDecodeError:
                s = ""
            if s and sum(ch.isprintable() for ch in s) >= 0.9 * len(s):
                return "(二进制存的文字)" + show_val(s, width)
        return f"<二进制{len(v)}字节{' ' + kind if kind else ''} {v[:8].hex()}>"
    s = str(v)
    if s == "":
        return "''"
    s = clean(s)
    return s if len(s) <= width else s[:width] + f"…({len(s)}字)"


def table_names(con):
    return [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]


def col_names(con, t):
    return [d[0] for d in con.execute(f"SELECT * FROM {q(t)} LIMIT 0").description]


def print_grouped(paths, line_fn, limit=0, deadline=0.0):
    """按所在目录分组打印：目录一行，下面每个文件一行。line_fn 返回 None 的不打印。
    返回 (打印了几个, 跳过几个, 看过几个)。过了 deadline 就不再调用 line_fn，只打文件名。"""
    last, n, skipped, seen = None, 0, 0, 0
    for p in paths:
        if limit and n >= limit:
            break
        seen += 1
        line = line_fn(p) if not deadline or time.time() < deadline else "（没来得及看表）"
        if line is None:
            skipped += 1
            continue
        d, f = os.path.split(p)
        if d != last:
            print(d.replace("\\", "/") + "/")
            last = d
        print(f"  {f}  {line}")
        n += 1
    return n, skipped, seen


# ---------- --dump ----------

def del_hint(con, t, n, seq):
    if not isinstance(seq.get(t), int):
        return ""
    try:
        mx = con.execute(f"SELECT MAX(rowid) FROM {q(t)}").fetchone()[0] or 0
    except sqlite3.Error:
        return ""
    bits = []
    if seq[t] > mx:
        bits.append(f"自增编号已用到 {seq[t]}，现存最大 {mx}")
    if mx > n:
        bits.append(f"编号到 {mx} 却只有 {n} 行")
    return "；" + "，".join(bits) + " → 可能删过记录" if bits else ""


def sample_row(con, t, n):
    cur = con.execute(f"SELECT * FROM {q(t)} LIMIT 1")
    cols = [d[0] for d in cur.description]
    row = list(cur.fetchone() or [None] * len(cols))
    if n <= 200000:  # 第一行是空值的列，找一个有值的样例
        for i, c in enumerate(cols):
            if row[i] is None or row[i] == "":
                try:
                    r = con.execute(f"SELECT {q(c)} FROM {q(t)} WHERE {q(c)} IS NOT NULL AND {q(c)} != '' LIMIT 1").fetchone()
                except sqlite3.Error:
                    r = None
                if r:
                    row[i] = r[0]
    return cols, row


def cmd_dump(con, pat, src):
    try:
        rx = re.compile(pat, re.I) if pat else None
    except re.error as e:
        sys.exit(f"表名正则写错了：{e}")
    allt = table_names(con)
    meta = []
    try:
        uv = con.execute("PRAGMA user_version").fetchone()[0]
        fl = con.execute("PRAGMA freelist_count").fetchone()[0]
        if uv:
            meta.append(f"user_version={uv}（库结构版本）")
        if fl:
            meta.append(f"空闲页 {fl} 页（删过数据的痕迹，可能恢复出已删记录）")
    except sqlite3.Error:
        pass
    if "android_metadata" in allt:
        try:
            meta.append("locale=" + str(con.execute("SELECT locale FROM android_metadata").fetchone()[0]))
        except (sqlite3.Error, TypeError):
            pass
    seq = {}
    if "sqlite_sequence" in allt:
        try:
            seq = {r[0]: r[1] for r in con.execute("SELECT name, seq FROM sqlite_sequence")}
        except sqlite3.Error:
            pass
    virt = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table' AND sql LIKE 'CREATE VIRTUAL%'")]
    shadow = {v + s for v in virt for s in SHADOW if s != "_content"}
    names = [t for t in allt if not t.startswith("sqlite_") and t != "android_metadata" and (not rx or rx.search(t))]
    counts = {}
    for t in names:
        try:
            counts[t] = con.execute(f"SELECT COUNT(*) FROM {q(t)}").fetchone()[0]
        except sqlite3.Error as e:
            counts[t] = f"读不了：{e}"
    full = [t for t in names if counts[t] != 0]
    empty = [t for t in names if counts[t] == 0]
    print(f"库 {src}：{len(allt)} 张表" + ("；" + "；".join(meta) if meta else ""))
    if rx:
        print(f"只看表名匹配 /{pat}/ 的 {len(names)} 张")
    brief = len(full) > 80 and not rx
    if brief:
        print(f"非空表有 {len(full)} 张，太多：下面只列行数和列名；要看样例值加 --dump <表名正则>")
    print("每张表：列=样例值（第一行，空的换成第一个有值的）；〔〕= 按数字大小猜的时间（北京时间），结合列名挑")
    for t in full:
        n = counts[t]
        if isinstance(n, str):
            hint = f"（内容一般在 {t}_content 表里）" if t in virt else ""
            print(f"## {t}：{n}{hint}")
            continue
        if t in shadow:
            print(f"## {t}（{n} 行，全文索引附属表）")
            continue
        note = del_hint(con, t, n, seq)
        try:
            cols, row = sample_row(con, t, n)
        except sqlite3.Error as e:
            print(f"## {t}（{n} 行{note}）读不了：{e}")
            continue
        if brief:
            print(f"## {t}（{n} 行{note}）：{', '.join(cols)}")
            continue
        print(f"## {t}（{n} 行{note}）")
        print("  " + " | ".join(f"{c}={show_val(v)}{guess_time(v)}" for c, v in zip(cols, row)))
    if empty:
        print(f"空表 {len(empty)} 张：{', '.join(empty)}")


# ---------- --find ----------

class Finder:
    """--find 要找的值。默认连简体、繁体、港式写法一起找，并补常见的港式说法（表在 tools/zhvar.py）。
    --exact、值里没有可换写法的字（号码、英文）、或 zhvar 用不了时，按字面找，和以前一样（LIKE + instr）。"""

    def __init__(self, value, exact=False):
        self.value, self.rx, self.note = value, None, ""
        esc = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        self.params = {"p": f"%{esc}%", "b8": value.encode("utf-8"), "b16": value.encode("utf-16-le")}
        if exact or zhvar is None:
            return
        try:
            words, added, folded = zhvar.expand([value])
            if not (folded or added):
                return
            rx = re.compile(zhvar.search_regex(words))
            brx = {enc: re.compile(zhvar.bytes_regex(words, encs=(enc,))) for enc in ("utf-8", "utf-16-le")}
            ball = re.compile(zhvar.bytes_regex(words))
            globs = [zhvar.glob_pattern(w) for w in words]
            note = zhvar.note_of(added, folded)
            han = all(any(zhvar.is_han(ch) for ch in w) for w in words)
        except Exception:  # noqa: BLE001
            return
        self.rx, self.brx, self.ball, self.globs, self.note, self.han = rx, brx, ball, globs, note, han
        self.params = {f"g{i}": g for i, g in enumerate(globs)}

    def attach(self, con):
        """折叠时二进制列交给 Python 函数比（一个字有几种写法，instr 没法一条条列）。"""
        if self.rx is None:
            return
        ball = self.ball

        def zhblob(b):
            try:
                return 1 if ball.search(b) else 0
            except Exception:  # noqa: BLE001
                return 0

        con.create_function("zhblob", 1, zhblob)

    def cond(self, c):
        qc = q(c)
        if self.rx is None:
            return (f"(CASE WHEN typeof({qc})='blob' THEN (instr({qc}, :b8) > 0 OR instr({qc}, :b16) > 0) "
                    f"ELSE CAST({qc} AS TEXT) LIKE :p ESCAPE '\\' END)")
        n = range(len(self.globs))
        txt = " OR ".join(f"{qc} GLOB :g{i}" for i in n)
        # 每个要找的词里都有汉字时，数字格不可能命中，直接跳过（不用逐格转成文字再比，实测快一倍多）
        num = "0" if self.han else "(" + " OR ".join(f"CAST({qc} AS TEXT) GLOB :g{i}" for i in n) + ")"
        return f"(CASE typeof({qc}) WHEN 'text' THEN ({txt}) WHEN 'blob' THEN zhblob({qc}) ELSE {num} END)"

    def tfind(self, s):
        """文字里第一处命中：(起点, 长度)，没有就 None。"""
        if self.rx is None:
            k = s.lower().find(self.value.lower())
            return (k, len(self.value)) if k >= 0 else None
        m = self.rx.search(s)
        return (m.start(), m.end() - m.start()) if m else None

    def bfind(self, v):
        """二进制里第一处命中：(起点, 字节数, 编码)，没有就 None。"""
        for enc in ("utf-8", "utf-16-le"):
            if self.rx is None:
                needle = self.value.encode(enc)
                k, n = v.find(needle), len(needle)
            else:
                m = self.brx[enc].search(v)
                k, n = (m.start(), m.end() - m.start()) if m else (-1, 0)
            if k >= 0:
                return k, n, enc
        return None

    def sql(self, t, c, v, rowid):
        """现成 SQL 和一句备注。v 是这一列命中的例子。折叠时文字列用 GLOB（SQLite 自带，哪里都能跑）；
        二进制列按例子里实际的写法给 instr。"""
        head = f"SELECT {'rowid,*' if rowid else '*'} FROM {qd(t)} WHERE "
        col = qd(c)
        blob = isinstance(v, bytes)
        if self.rx is None:
            lit = self.value.replace("'", "''")
            if blob:
                return head + f"instr({col}, CAST('{lit}' AS BLOB)) > 0", ""
            if any(ch in self.value for ch in "%_\\"):
                esc = lit.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                return head + f"CAST({col} AS TEXT) LIKE '%{esc}%' ESCAPE '\\'", ""
            return head + f"CAST({col} AS TEXT) LIKE '%{lit}%'", ""
        if blob:
            hit = self.bfind(v)
            if hit:
                k, n, enc = hit
                raw = v[k:k + n]
                if enc == "utf-8":
                    lit = raw.decode("utf-8", "replace").replace("'", "''")
                    return head + f"instr({col}, CAST('{lit}' AS BLOB)) > 0", "（二进制列：下面的 SQL 只按这个例子里的写法找）"
                return head + f"instr({col}, X'{raw.hex().upper()}') > 0", "（二进制列、UTF-16：下面的 SQL 只按这个例子里的写法找）"
        conds = [f"{col} GLOB '" + g.replace("'", "''") + "'" for g in self.globs]
        return head + (conds[0] if len(conds) == 1 else "(" + " OR ".join(conds) + ")"), ""


def snippet(v, fd, span=30):
    if isinstance(v, bytes):
        hit = fd.bfind(v)
        if hit:
            k, n, enc = hit
            w = span * (2 if enc == "utf-16-le" else 1)
            a = k - w if k >= w else (k % 2 if enc == "utf-16-le" else 0)
            piece = v[a:k + n + w].decode(enc, "replace")
            return f"<二进制{len(v)}字节，第{k}字节处是 {enc}>…{clean(piece)}…"
        return f"<二进制{len(v)}字节>"
    s = str(v)
    hit = fd.tfind(s)
    if not hit:
        return show_val(s, 60)
    k, n = hit
    a, b = max(0, k - span), min(len(s), k + n + span)
    return ("…" if a else "") + clean(s[a:b]) + ("…" if b < len(s) else "") + guess_time(v)


def find_in(con, fd):
    """全库找值。返回 (命中列表, 读不了的表)；命中 = (表, 列, 行数, 例子rowid或None, 片段, 现成SQL)。"""
    fd.attach(con)
    params = fd.params
    hits, errs, ok = [], [], set()
    virt = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table' AND sql LIKE 'CREATE VIRTUAL%'")]
    for t in table_names(con):
        # 全文索引附属表和主表内容重复：主表能读就跳过（读不了时 _content 表才是唯一来源）
        if any(t.startswith(v + "_") and t[len(v):] in SHADOW and (t[len(v):] != "_content" or v in ok) for v in virt):
            continue
        try:
            cols = col_names(con, t)
            sums = con.execute(f"SELECT {', '.join('SUM(' + fd.cond(c) + ')' for c in cols)} FROM {q(t)}",
                               params).fetchone() if cols else ()
        except sqlite3.Error as e:
            errs.append(f"{t}（{e}）")
            continue
        ok.add(t)
        for c, s in zip(cols, sums):
            if not s:
                continue
            rid, v = None, None
            try:
                rid, v = con.execute(f"SELECT rowid, {q(c)} FROM {q(t)} WHERE {fd.cond(c)} LIMIT 1", params).fetchone()
                has_rowid = True
            except sqlite3.Error:  # WITHOUT ROWID 表
                has_rowid = False
                try:
                    v = con.execute(f"SELECT {q(c)} FROM {q(t)} WHERE {fd.cond(c)} LIMIT 1", params).fetchone()[0]
                except (sqlite3.Error, TypeError):
                    pass
            sql, remark = fd.sql(t, c, v, has_rowid)
            hits.append((t, c, s, rid if has_rowid else None, snippet(v, fd) + remark, sql))
    return hits, errs


def print_hits(hits, indent="  "):
    for t, c, n, rid, snip, sql in hits:
        where = f"(rowid={rid})" if rid is not None else ""
        print(f"{indent}{t}.{c}  命中 {n} 行  例{where}：{snip}")
        print(f"{indent}  → {sql}")


def cmd_find(con, value, exact=False):
    fd = Finder(value, exact)
    print(f'找 "{value}"：文字按"包含"匹配（英文不分大小写），数字列按数字的文字形式匹配，二进制列按 UTF-8/UTF-16 字节找'
          + (f"；{fd.note}" if fd.note else ""))
    hits, errs = find_in(con, fd)
    if hits:
        print_hits(hits)
        print(f"共 {len(hits)} 个列命中（{len({h[0] for h in hits})} 张表）。→ 后面的 SQL 可以直接当第二个参数用")
    else:
        print("全库没找到。可能：写法不同（+86、空格、横杠、全角、大小写），在加密/压缩字段里，或在别的库（--scan <目录> --find 值）。")
    if errs:
        print("读不了的表：" + "；".join(errs[:10]))


# ---------- --cols ----------

def cmd_cols(con, pat):
    try:
        rx = re.compile(pat, re.I)
    except re.error as e:
        sys.exit(f"列名正则写错了：{e}")
    print(f"列名匹配 /{pat}/ 的列（最小值不算 0；〔〕= 按数字大小猜的时间，北京时间）：")
    found, blank = 0, []
    for t in table_names(con):
        if t.startswith("sqlite_"):
            continue
        try:
            cols = col_names(con, t)
        except sqlite3.Error:
            continue
        for c in cols:
            if not rx.search(c):
                continue
            qc = q(c)
            try:
                n, nlo, nhi, slo, shi = con.execute(
                    f"SELECT COUNT({qc}), MIN(CASE WHEN typeof({qc}) IN ('integer','real') AND {qc} > 0 THEN {qc} END), "
                    f"MAX(CASE WHEN typeof({qc}) IN ('integer','real') THEN {qc} END), "
                    f"MIN(CASE WHEN typeof({qc})='text' AND {qc} != '' THEN {qc} END), "
                    f"MAX(CASE WHEN typeof({qc})='text' THEN {qc} END) FROM {q(t)}").fetchone()
            except sqlite3.Error as e:
                print(f"  {t}.{c}：读不了（{e}）")
                continue
            if not n:
                blank.append(f"{t}.{c}")
                continue
            found += 1
            lo, hi = (nlo, nhi) if nhi is not None else (slo, shi)
            print(f"  {t}.{c}  {n} 行有值  最小 {show_val(lo)}{guess_time(lo)}  最大 {show_val(hi)}{guess_time(hi)}")
    if blank:
        print(f"  （另有 {len(blank)} 列没有值：{', '.join(blank[:15])}{' …' if len(blank) > 15 else ''}）")
    if not found and not blank:
        print("  没有匹配的列。换个正则，或用 --dump 看全部列。")


# ---------- --scan ----------

def fsize(p):
    try:
        return human(os.path.getsize(p))
    except OSError:
        return "?"


def peek_line(p, skip_empty=False):
    size = fsize(p)
    wal = p + "-wal"
    try:
        ws = os.path.getsize(wal) if os.path.isfile(wal) else 0
    except OSError:
        ws = 0
    names, err = list_tables(p)
    if names == [] and ws:  # 表结构还在 WAL 里没合并：拷副本连 WAL 一起读
        try:
            names, err = list_tables(copy_set(os.path.abspath(p))[0], copy=True)
        except OSError as e:
            err = str(e)
    if names is None:
        tbl = f"打不开（{err}）"
    else:
        names = [n for n in names if not n.startswith("sqlite_") and n != "android_metadata"]
        if not names and skip_empty:
            return None
        tbl = f"{len(names)} 张表：{', '.join(names[:12])}{' …' if len(names) > 12 else ''}"
    w = f"  +WAL {human(ws)}" if ws else ("  （-wal 显示成目录，读不到）" if os.path.isdir(wal) else "")
    return f"{size}  {tbl}{w}"


def list_tables(p, copy=False):
    """返回 (表名列表, 错误)；copy=False 时直接只读打开原文件。"""
    try:
        con = connect(p) if copy else connect_ro(p)
        try:
            return [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")], None
        finally:
            con.close()
    except sqlite3.Error as e:
        return None, str(e)


def cmd_scan(root, value, max_lines, secs, exact=False):
    root = os.path.abspath(root)
    t0 = time.time()
    dbs, enc, nfile, stopped = [], [], 0, False
    for dp, dns, fns in os.walk(root):
        dns.sort()
        for fn in sorted(fns):
            if time.time() - t0 > secs:
                stopped = True
                break
            low = fn.lower()
            if SIDE_RE.search(low):  # -wal/-shm/-journal（火眼挂载里有时带 $0 之类后缀）
                continue
            nfile += 1
            p = os.path.join(dp, fn)
            try:
                with open(p, "rb") as f:
                    head = f.read(16)
                size = os.path.getsize(p)
            except OSError:
                continue
            ext = os.path.splitext(low)[1]
            if head == MAGIC:
                dbs.append(p)
            elif size >= 512 and size % 512 == 0 and (
                    ext in DB_EXTS or (not ext and os.path.basename(dp).lower() == "databases")):
                enc.append(p)  # 加密库也是整页存的，大小是 512 的倍数
        if stopped:
            break
    odd = [p for p in dbs if os.path.splitext(p.lower())[1] in ODD_EXTS]
    print(f"扫描 {root.replace(chr(92), '/')}：按文件头认 SQLite 库（不看扩展名）")
    if odd:
        print(f"⚠ 扩展名不像数据库、其实是 SQLite 库（可能故意伪装）{len(odd)} 个：")
        print_grouped(odd, peek_line)
    if enc:
        print(f"扩展名像库、文件头却不是 SQLite（可能加密，如 SQLCipher/WCDB；也可能损坏）{len(enc)} 个：")
        print_grouped(enc[:50], fsize)
    if not value:
        rest = [p for p in dbs if p not in odd]
        print(f"SQLite 库 {len(rest)} 个（不列没有表的空库）：")
        _n, empty, seen = print_grouped(rest, lambda p: peek_line(p, skip_empty=True), max_lines, time.time() + 40)
        if empty:
            print(f"  （{empty} 个空库没列）")
        if seen < len(rest):
            print(f"  …还有 {len(rest) - seen} 个没列（--max 0 列全部，或缩小目录）")
    print(f"查了 {nfile} 个文件，用时 {time.time() - t0:.0f} 秒；SQLite 库 {len(dbs)} 个（伪装 {len(odd)} 个），疑似加密 {len(enc)} 个")
    if stopped:
        print(f"⚠ 超过 {secs} 秒停了，只扫了一部分：缩小目录再扫（比如只扫 data/data/<包名>）")
    if not value:
        return
    fd = Finder(value, exact)
    print(f'在这 {len(dbs)} 个库里找 "{value}"（有 -wal 的库先拷副本再搜，没有的直接只读打开'
          + (f"；{fd.note}" if fd.note else "") + "）：")
    hit_dbs, printed, brief = 0, 0, []
    for i, p in enumerate(dbs):
        if time.time() - t0 > secs:
            print(f"⚠ 超过 {secs} 秒，后面 {len(dbs) - i} 个库没搜：缩小目录，或 --secs 加时间")
            break
        try:
            wal = p + "-wal"
            con = connect(copy_set(p)[0]) if os.path.isfile(wal) and os.path.getsize(wal) > 0 else connect_ro(p)
            try:
                hits, _errs = find_in(con, fd)
            finally:
                con.close()
        except (sqlite3.Error, OSError) as e:
            print(f"  [打不开] {p}：{e}")
            continue
        if hits:
            hit_dbs += 1
            if max_lines and printed >= max_lines:  # 输出够长了：剩下的只记路径
                brief.append(f"{p.replace(chr(92), '/')}（{len(hits)} 列）")
                continue
            print(f"[库] {p.replace(chr(92), '/')}")
            print_hits(hits[:10])
            printed += 1 + 2 * min(10, len(hits))
            if len(hits) > 10:
                print(f"  …这个库还有 {len(hits) - 10} 个列命中，单独 --find 看全部")
    if brief:
        print(f"另外 {len(brief)} 个库也命中（输出太长只列路径；值太常见就换个更具体的词）：")
        for b in brief[:60]:
            print("  " + b)
        if len(brief) > 60:
            print(f"  …还有 {len(brief) - 60} 个")
    print(f"共 {hit_dbs} 个库命中，没命中的不列出。单库细看：python tools/sqlq.py \"<库>\" --find \"{value}\"")


def has_fts4():
    try:
        sqlite3.connect(":memory:").execute("CREATE VIRTUAL TABLE t USING fts4(a)")
        return True
    except sqlite3.Error:
        return False


def main():
    if not os.environ.get("SQLQ_CHILD") and not has_fts4() and os.path.isfile(DX_PY):
        # 换成带 FTS4 的 Python 重跑同一条命令，输出直接接到当前窗口
        env = dict(os.environ, SQLQ_CHILD="1", PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
        sys.exit(subprocess.call([DX_PY, os.path.abspath(__file__), *sys.argv[1:]], env=env))
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass
    ap = argparse.ArgumentParser(description="安全读取 SQLite（先拷副本再查）；用法见本文件开头的说明")
    ap.add_argument("db", nargs="?", help="库文件（--scan 时可以是目录）")
    ap.add_argument("sql", nargs="?", help="SELECT 语句")
    ap.add_argument("--tables", action="store_true", help="所有表和行数")
    ap.add_argument("--schema", metavar="表名", help="表结构")
    ap.add_argument("--dump", nargs="?", const="", metavar="表名正则", help="整库一览：行数 + 每列样例值 + 时间猜测")
    ap.add_argument("--find", metavar="值", help="全库找值（和 --scan 一起用时在目录下所有库里找）")
    ap.add_argument("--exact", action="store_true", help="--find 只按原字找（默认简体、繁体、港式写法一起找）")
    ap.add_argument("--cols", nargs="?", const=TIME_COLS, metavar="列名正则", help="按列名找列（默认：像时间的列），给最小/最大值")
    ap.add_argument("--scan", nargs="?", const="", metavar="目录", help="按文件头找目录下所有 SQLite 库")
    ap.add_argument("--secs", type=int, default=90, help="--scan 最多跑几秒（默认 90）")
    ap.add_argument("--max", type=int, default=200, help="最多显示几行（0 = 不限）")
    ap.add_argument("--csv", help="查询结果另存 CSV")
    a = ap.parse_args()
    if a.scan is not None:
        root = a.scan or a.db
        if not root or not os.path.isdir(root):
            sys.exit("--scan 后面要给一个目录：python tools/sqlq.py --scan <目录> [--find 值]")
        cmd_scan(root, a.find, a.max, a.secs, a.exact)
        return
    if not a.db:
        ap.error("要给库文件路径")
    if is_tab2db(a.db):  # tab2db.py 转出来的库本来就是副本、没人再写：直接只读打开，几路并行查也不互相删副本
        path, opener = os.path.abspath(a.db), connect_ro
    else:
        path, opener = safe_copy(a.db), connect
    try:
        con = opener(path)
        cur = con.cursor()
        if a.tables:
            names = table_names(con)
            for t in names:
                try:
                    c = cur.execute(f"SELECT COUNT(*) FROM {q(t)}").fetchone()[0]
                except sqlite3.Error as e:
                    c = f"错误：{e}"
                print(f"{t}\t{c}")
            print(f"（共 {len(names)} 张表；想同时看每张表的列和样例值用 --dump）")
            return
        if a.schema:
            for r in cur.execute(f"PRAGMA table_info({q(a.schema)})").fetchall():
                print(f"{r[1]}\t{r[2]}{'  PK' if r[5] else ''}")
            return
        if a.dump is not None:
            cmd_dump(con, a.dump, a.db)
            return
        if a.find:
            cmd_find(con, a.find, a.exact)
            return
        if a.cols is not None:
            cmd_cols(con, a.cols)
            return
        if not a.sql:
            sys.exit("请给出 SQL，或用 --dump / --find / --cols / --tables / --schema")
        cur.execute(a.sql)
        rows = cur.fetchall()
        show(cur, rows, a.max)
        if a.csv:
            with open(a.csv, "w", newline="", encoding="utf-8-sig") as f:
                w = csv.writer(f)
                w.writerow([c[0] for c in cur.description])
                w.writerows(rows)
            print(f"[CSV] {os.path.abspath(a.csv)}")
    except sqlite3.DatabaseError as e:
        msg = str(e)
        if "not a database" in msg or "encrypted" in msg:
            sys.exit(f"打不开：{msg} → 可能是加密库（如微信 EnMicroMsg.db / SQLCipher），先用取证软件解析结果或 MCP。")
        sys.exit(f"SQL 错误：{msg}")


def show(cur, rows, max_rows):
    cols = [c[0] for c in cur.description] if cur.description else []
    print(" | ".join(cols))
    print("-" * min(120, max(10, len(" | ".join(cols)))))
    n = 0
    for r in rows:
        n += 1
        if max_rows and n > max_rows:
            continue
        print(" | ".join("NULL" if v is None else (v.hex()[:64] + "…(blob)" if isinstance(v, bytes) else str(v))
                         for v in r))
    if max_rows and n > max_rows:
        print(f"…… 共 {n} 行，只显示前 {max_rows} 行（--max 0 显示全部，或加 WHERE/LIMIT）")
    else:
        print(f"（共 {n} 行）")


if __name__ == "__main__":
    main()
