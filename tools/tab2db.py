#!/usr/bin/env python3
r"""数据分析检材（Excel 表、CSV、MySQL/Navicat 导出的 .sql）→ 一个 SQLite 库，再用 tools/sqlq.py 写 SQL 统计。

用法（工作区根目录；dx 是带 openpyxl 的 Python）：
  dx tools/tab2db.py <文件…> --name <编号>     → case/<编号>/data.db + case/<编号>/tables.txt（表、列、注释、行数、样例；cs 能搜）
  dx tools/tab2db.py <文件…> -o tmp/x.db        → 库放在指定位置（摘要写在旁边的 x.tables.txt）
  python tools/sqlq.py case/<编号>/data.db "SELECT …"    查。这种库 sqlq 直接只读打开，不拷副本，几路并行查也不打架

怎么转的（tables.txt 开头也写着）：
- .xlsx/.xlsm：每个工作表一张表（表名 = 工作表名，几个文件里重名的加 _2）。第一个非空行是表头；表头上面只有一格字的行
  （合并单元格的大标题）跳过。日期时间存成 'YYYY-MM-DD HH:MM:SS' 文本，数字照原样（整数还是整数）。
- .csv/.tsv/.txt：一张表（表名 = 文件名），第一行当表头；值全是文本（身份证、手机号前面的 0 不会丢），算数时 CAST(列 AS REAL)。
- .sql（MySQL / Navicat / mysqldump 导出）：照 CREATE TABLE 建表，INSERT 的值逐条解析（转义、NULL、_binary、十六进制、一句跨几行、
  一句带多行值都认）。整数列存 INTEGER；DECIMAL/FLOAT/DOUBLE 存 REAL——金额求和写 ROUND(SUM(x), 2)，要分毫不差再用 python decimal
  复核；日期时间和其余类型存文本。列和表的 COMMENT（中文含义）写进 tables.txt。
- 已经转过、库比源文件新的，直接打印摘要（--force 重转）。只读源文件，不改检材。
"""
import argparse
import csv
import datetime as dt
import os
import re
import sqlite3
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP_ID = 0x74616232  # 'tab2'：sqlq.py 认这个标记，直接只读打开，不拷副本
BATCH = 5000


def qi(name):
    return '"' + str(name).replace('"', '""') + '"'


def qd(name):
    """给人照抄的 SQL 名字：简单名字原样，其余用 [ ]。"""
    s = str(name)
    return s if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", s) else f"[{s}]"


def uniq(names):
    out, seen = [], {}
    for i, n in enumerate(names, 1):
        n = re.sub(r"\s+", " ", "" if n is None else str(n)).strip() or f"c{i}"
        k = n.lower()
        if k in seen:
            seen[k] += 1
            n = f"{n}_{seen[k]}"
        else:
            seen[k] = 1
        out.append(n)
    return out


def clip(v, n=40):
    s = "NULL" if v is None else repr(v) if isinstance(v, str) else str(v)
    s = s.replace("\n", "\\n").replace("\r", "\\r")
    return s if len(s) <= n else s[:n - 1] + "…"


class Sink:
    """往 SQLite 里建表、攒批插入，记每张表的来源、列注释、行数。"""

    def __init__(self, con):
        self.con, self.tabs, self.buf = con, {}, {}

    def table(self, name, cols, types, src, comments=None, tcomment=""):
        base = str(name).strip() or "t"
        name, k = base, 2
        low = {x.lower() for x in self.tabs}
        while name.lower() in low:
            name, k = f"{base}_{k}", k + 1
        defs = ", ".join(f"{qi(c)} {t}".rstrip() for c, t in zip(cols, types))
        self.con.execute(f"CREATE TABLE {qi(name)} ({defs})")
        self.tabs[name] = {"cols": list(cols), "types": list(types), "src": src, "n": 0, "long": 0,
                           "comments": list(comments or [""] * len(cols)), "tcomment": tcomment}
        self.buf[name] = []
        return name

    def row(self, t, vals):
        info = self.tabs[t]
        n = len(info["cols"])
        if len(vals) != n:
            if len(vals) > n and any(v not in (None, "") for v in vals[n:]):
                info["long"] += 1  # 值比列多：多出来的丢掉，摘要里报个数
            vals = (list(vals) + [None] * n)[:n]
        b = self.buf[t]
        b.append(vals)
        if len(b) >= BATCH:
            self.flush(t)

    def flush(self, t=None):
        for name in ([t] if t else list(self.buf)):
            b = self.buf[name]
            if b:
                ph = ",".join("?" * len(self.tabs[name]["cols"]))
                self.con.executemany(f"INSERT INTO {qi(name)} VALUES ({ph})", b)
                self.tabs[name]["n"] += len(b)
                b.clear()


# ---------------------------------------------------------------- Excel
def cellv(v):
    if isinstance(v, dt.datetime):
        return v.strftime("%Y-%m-%d %H:%M:%S") if not v.microsecond else v.isoformat(sep=" ")
    if isinstance(v, (dt.date, dt.time)):
        return v.isoformat()
    if isinstance(v, dt.timedelta):
        return str(v)
    if isinstance(v, bool):
        return int(v)
    return v


def filled(r):
    return sum(1 for v in r if v is not None and (not isinstance(v, str) or v.strip()))


def load_xlsx(path, sink, notes):
    import openpyxl
    wb = openpyxl.load_workbook(path, read_only=True, data_only=True)
    try:
        for ws in wb.worksheets:
            rows = ws.iter_rows(values_only=True)
            head, titles = None, []
            for r in rows:
                k = filled(r)
                if not k:
                    continue
                if k == 1 and len(r) >= 3 and len(titles) < 3:  # 合并单元格的大标题
                    titles.append(next(str(v).strip() for v in r if v is not None and str(v).strip()))
                    continue
                head = r
                break
            if head is None:
                notes.append(f"{path.name} 工作表 {ws.title}：空表，没建" + (f"（只有标题 {' / '.join(titles)}）" if titles else ""))
                continue
            ncol = max(len(head), ws.max_column or 0)
            is_head = all(v is None or isinstance(v, str) for v in head)
            cols = uniq(list(head) + [None] * (ncol - len(head))) if is_head else [f"c{i}" for i in range(1, ncol + 1)]
            src = f"{path.name} 工作表 {ws.title}" + (f"（标题行：{' / '.join(titles)}）" if titles else "") \
                + ("" if is_head else "（第一行不像表头，列名用 c1、c2…）")
            t = sink.table(ws.title, cols, [""] * ncol, src)
            if not is_head:
                sink.row(t, [cellv(v) for v in head])
            for r in rows:
                if filled(r):
                    sink.row(t, [cellv(v) for v in r])
    finally:
        wb.close()


# ---------------------------------------------------------------- CSV
def sniff_enc(path):
    with open(path, "rb") as f:
        raw = f.read(1 << 22)
    for enc in ("utf-8-sig", "gb18030"):
        try:
            raw.decode(enc)
            return enc
        except UnicodeDecodeError as e:
            if enc == "utf-8-sig" and e.start >= len(raw) - 3:  # 只是截在一个汉字中间
                return enc
    return "utf-8-sig"


def load_csv(path, sink, notes):
    enc = sniff_enc(path)
    with open(path, encoding=enc, errors="replace", newline="") as f:
        sample = f.read(65536)
        f.seek(0)
        delim = "\t" if path.suffix.lower() == ".tsv" else None
        if not delim:
            try:
                delim = csv.Sniffer().sniff(sample, delimiters=",\t;|").delimiter
            except csv.Error:
                delim = ","
        rd = csv.reader(f, delimiter=delim)
        head = next(rd, None)
        if not head:
            notes.append(f"{path.name}：空文件，没建")
            return
        cols = uniq(head)
        t = sink.table(path.stem, cols, ["TEXT"] * len(cols), f"{path.name}（编码 {enc}，分隔符 {delim!r}，第一行当表头，值都是文本）")
        for r in rd:
            if any(x.strip() for x in r):
                sink.row(t, r)


# ---------------------------------------------------------------- MySQL / Navicat 导出的 .sql
NAME = r"(?:`[^`]+`|\"[^\"]+\"|[^\s(`\";,]+)"
CREATE_RE = re.compile(rf"^\s*CREATE\s+(?:TEMPORARY\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?({NAME}(?:\.{NAME})?)", re.I)
COL_RE = re.compile(r"^\s*(?:`([^`]+)`|\"([^\"]+)\"|(?!(?:PRIMARY|KEY|INDEX|UNIQUE|CONSTRAINT|FULLTEXT|SPATIAL|CHECK|FOREIGN)\b)"
                    r"([A-Za-z_][\w$]*))\s+([A-Za-z]+)(.*)$", re.S | re.I)
COMMENT_RE = re.compile(r"\bCOMMENT\s*=?\s*'((?:[^'\\]|\\.|'')*)'", re.I | re.S)
INS_RE = re.compile(rf"^\s*(?:INSERT|REPLACE)\s+(?:LOW_PRIORITY\s+|DELAYED\s+|HIGH_PRIORITY\s+)?(?:IGNORE\s+)?INTO\s+"
                    rf"({NAME}(?:\.{NAME})?)\s*(?:\(([^)]*)\))?\s*VALUES?\s*", re.I | re.S)
VAL_RE = re.compile(r"""\s*(?:'((?:[^'\\]|\\.|'')*)'|"((?:[^"\\]|\\.|"")*)"|_[A-Za-z0-9]+\s*'((?:[^'\\]|\\.|'')*)'"""
                    r"""|([^,()'"\s][^,()]*?))\s*([,)])""", re.S)
STR_AT = re.compile(r"""\s*(?:_[A-Za-z0-9]+\s*)?(['"])""")
CLOSED = {"'": re.compile(r"'(?:[^'\\]|\\.|'')*'", re.S), '"': re.compile(r'"(?:[^"\\]|\\.|"")*"', re.S)}
NUM_RE = re.compile(r"[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?")
ESC = {"0": "\0", "b": "\b", "n": "\n", "r": "\r", "t": "\t", "Z": "\x1a", "%": "\\%", "_": "\\_"}
ESC_RE = {"'": re.compile(r"\\(.)|''", re.S), '"': re.compile(r'\\(.)|""', re.S)}
INT_T = {"int", "integer", "tinyint", "smallint", "mediumint", "bigint", "bit", "year", "bool", "boolean", "serial"}
REAL_T = {"decimal", "numeric", "dec", "fixed", "float", "double", "real"}


class Incomplete(Exception):
    """这句 INSERT 还没写完（字符串没闭合、或者到了结尾还在值里），要接着读下一行。"""


def tname(raw):
    parts = [a or b or c for a, b, c in re.findall(r'`([^`]+)`|"([^"]+)"|([^.`"]+)', raw)]
    return parts[-1].strip() if parts else raw.strip()


def unesc(s, qc):
    if "\\" not in s and qc * 2 not in s:
        return s
    return ESC_RE[qc].sub(lambda m: ESC.get(m.group(1), m.group(1)) if m.group(1) is not None else qc, s)


def bare(tok):
    u = tok.upper()
    if u == "NULL":
        return None
    if u in ("TRUE", "FALSE"):
        return int(u == "TRUE")
    if NUM_RE.fullmatch(tok):
        try:
            return int(tok) if re.fullmatch(r"[-+]?\d+", tok) else float(tok)
        except ValueError:
            return tok
    return tok  # 0x… 十六进制、b'…' 之类照原样存文本


def parse_insert(text):
    """一整句 INSERT → (表名, 列名或 None, [行…])。句子没写完抛 Incomplete，格式不认识抛 ValueError。"""
    m = INS_RE.match(text)
    if not m:
        raise ValueError("认不出 INSERT 语句")
    cols = [tname(c) for c in m.group(2).split(",")] if m.group(2) else None
    s, pos, n, rows = text, m.end(), len(text), []
    while True:
        while pos < n and s[pos] in " \t\r\n":
            pos += 1
        if pos >= n:
            raise Incomplete
        if s[pos] != "(":
            raise ValueError(f"第 {pos} 个字符应该是 (：{s[pos:pos + 30]!r}")
        pos += 1
        row = []
        if s.startswith(")", pos):
            pos += 1
        else:
            while True:
                vm = VAL_RE.match(s, pos)
                if not vm:
                    sm = STR_AT.match(s, pos)
                    if sm and not CLOSED[sm.group(1)].match(s, sm.start(1)):
                        raise Incomplete  # 字符串到结尾还没闭合（值里带了换行和分号）
                    raise ValueError(f"第 {pos} 个字符起的值认不出：{s[pos:pos + 30]!r}")
                if vm.group(1) is not None:
                    row.append(unesc(vm.group(1), "'"))
                elif vm.group(2) is not None:
                    row.append(unesc(vm.group(2), '"'))
                elif vm.group(3) is not None:
                    row.append(unesc(vm.group(3), "'"))
                else:
                    row.append(bare(vm.group(4).strip()))
                pos = vm.end()
                if vm.group(5) == ")":
                    break
        rows.append(row)
        while pos < n and s[pos] in " \t\r\n":
            pos += 1
        if pos >= n:
            raise Incomplete
        if s[pos] == ",":
            pos += 1
            continue
        if s[pos] == ";":
            return tname(m.group(1)), cols, rows
        raise ValueError(f"第 {pos} 个字符应该是 , 或 ;：{s[pos:pos + 30]!r}")


def split_body(text, start):
    """建表语句里第一个 ( 到配对的 ) 之间按顶层逗号切开 → (各段, 右括号后面的表选项)。引号里的逗号、括号不算。"""
    i = text.find("(", start)
    if i < 0:
        return [], ""
    j, n, depth, q, beg, parts = i + 1, len(text), 1, "", i + 1, []
    while j < n:
        ch = text[j]
        if q:
            if ch == "\\" and q != "`":
                j += 2
                continue
            if ch == q:
                if j + 1 < n and text[j + 1] == q:
                    j += 2
                    continue
                q = ""
        elif ch in "'\"`":
            q = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                parts.append(text[beg:j])
                return parts, text[j + 1:]
        elif ch == "," and depth == 1:
            parts.append(text[beg:j])
            beg = j + 1
        j += 1
    parts.append(text[beg:])
    return parts, ""


def parse_create(text):
    m = CREATE_RE.match(text)
    name = tname(m.group(1))
    parts, tail = split_body(text, m.end())
    cols, types, comments = [], [], []
    for p in parts:
        cm = COL_RE.match(p)
        if not cm:
            continue  # PRIMARY KEY、INDEX、CONSTRAINT…
        cols.append(cm.group(1) or cm.group(2) or cm.group(3))
        t = cm.group(4).lower()
        types.append("INTEGER" if t in INT_T else "REAL" if t in REAL_T else "TEXT")
        c = COMMENT_RE.search(cm.group(5))
        comments.append(unesc(c.group(1), "'") if c else "")
    c = COMMENT_RE.search(tail)
    return name, cols, types, comments, unesc(c.group(1), "'") if c else ""


def load_sql(path, sink, notes):
    enc = sniff_enc(path)
    enc = "utf-8" if enc == "utf-8-sig" else enc
    names, defs, bad_at = {}, {}, []
    nbad = [0]

    def badline(lineno, why):
        nbad[0] += 1
        if len(bad_at) < 5:
            bad_at.append(f"第 {lineno} 行：{why}")

    def ensure(dump_name, width, cols=None):
        if dump_name not in names:
            if dump_name in defs:
                c, t, cm, tc = defs[dump_name]
                names[dump_name] = sink.table(dump_name, c, t, path.name, cm, tc)
            else:
                c = uniq(cols) if cols else [f"c{i}" for i in range(1, width + 1)]
                names[dump_name] = sink.table(dump_name, c, [""] * len(c), f"{path.name}（没有建表语句，列名按 INSERT 推断）")
        return names[dump_name]

    def put(parsed):
        t, cols, rows = parsed
        st = ensure(t, len(rows[0]) if rows else 0, cols)
        if not cols:
            for r in rows:
                sink.row(st, r)
            return
        idx = {c.lower(): i for i, c in enumerate(sink.tabs[st]["cols"])}
        pos = [idx.get(c.lower()) for c in cols]
        width = len(sink.tabs[st]["cols"])
        for r in rows:
            full = [None] * width
            for p, v in zip(pos, r):
                if p is not None:
                    full[p] = v
            sink.row(st, full)

    def define(text):
        n, c, t, cm, tc = parse_create(text)
        if c:
            defs[n] = (c, t, cm, tc)
            names.pop(n, None)  # 同一个表名又建了一次：后面的 INSERT 进新表

    stmt, stmt_at, size, create = None, 0, 0, None
    with open(path, encoding=enc, errors="replace", newline="") as f:
        for lineno, line in enumerate(f, 1):
            if stmt is not None:  # 一句 INSERT 跨了几行
                stmt.append(line)
                size += len(line)
                if not line.rstrip().endswith(";"):
                    if size > 256 << 20:
                        badline(stmt_at, "一句超过 256 MB 还没结束，丢弃")
                        stmt = None
                    continue
                try:
                    parsed = parse_insert("".join(stmt))
                except Incomplete:
                    continue
                except ValueError as e:
                    badline(stmt_at, e)
                    stmt = None
                    continue
                stmt = None
                put(parsed)
                continue
            if create is not None:  # 建表语句
                create.append(line)
                if (line.rstrip().endswith(";") and line.lstrip().startswith(")")) or len(create) > 5000:
                    define("".join(create))
                    create = None
                continue
            head = line.lstrip()[:7].upper()
            if head.startswith(("INSERT", "REPLACE")):
                if line.rstrip().endswith(";"):
                    try:
                        parsed = parse_insert(line)
                    except Incomplete:
                        parsed = None
                    except ValueError as e:
                        badline(lineno, e)
                        continue
                    if parsed:
                        put(parsed)
                        continue
                stmt, stmt_at, size = [line], lineno, len(line)
                continue
            if CREATE_RE.match(line):
                if line.rstrip().endswith(";"):  # 一行写完的建表语句
                    define(line)
                else:
                    create = [line]
    if stmt is not None:
        badline(stmt_at, "这一句到文件末尾也没结束")
    for n, (c, t, cm, tc) in defs.items():
        if n not in names:  # 建了表、没有数据
            names[n] = sink.table(n, c, t, f"{path.name}（只有建表语句，没有数据）", cm, tc)
    if nbad[0]:
        notes.append(f"{path.name}：{nbad[0]} 句 INSERT 没认出来，没进库（{'；'.join(bad_at)}）")


# ---------------------------------------------------------------- 摘要
def rel(p):
    try:
        return Path(p).resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return str(p)


def summary(con, out, srcs, notes, secs, sink=None):
    lines = [f"# {rel(out)}（tools/tab2db.py 转的 SQLite 库，{time.strftime('%Y-%m-%d %H:%M')}）",
             "来源：" + "；".join(f"{p}（{p.stat().st_size / 1048576:.1f} MB）" for p in srcs) + (f"；转库用时 {secs:.0f} 秒" if secs else ""),
             f"查：python tools/sqlq.py {rel(out)} \"SELECT …\"（表名、列名有中文或特殊字符时用 [ ] 括起来）；"
             f"--dump 看每列样例，--find 值 找在哪张表",
             "规则：xlsx 每个工作表一张表、第一行表头、日期存 'YYYY-MM-DD HH:MM:SS' 文本；csv 的值都是文本；"
             ".sql 整数列 INTEGER、DECIMAL/FLOAT/DOUBLE 列 REAL（金额求和 ROUND(SUM(x),2)，要分毫不差用 python decimal 复核）、日期等其余列是文本"]
    lines += [f"⚠ {x}" for x in notes]
    tabs = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY rowid")]
    cnt = {t: con.execute(f"SELECT COUNT(*) FROM {qi(t)}").fetchone()[0] for t in tabs}
    lines.append(f"共 {len(tabs)} 张表：" + "、".join(f"{qd(t)}（{cnt[t]} 行）" for t in tabs))
    for t in tabs:
        info = (sink.tabs.get(t) if sink else None) or {}
        cols = [(r[1], r[2]) for r in con.execute(f"PRAGMA table_info({qi(t)})")]
        cms = info.get("comments") or [""] * len(cols)
        lines += ["", f"## {qd(t)}（{cnt[t]} 行" + (f"；来自 {info['src']}" if info.get("src") else "")
                  + (f"；表注释：{info['tcomment']}" if info.get("tcomment") else "") + "）"]
        if info.get("long"):
            lines.append(f"⚠ {info['long']} 行的值比列多，多出来的丢了")
        lines.append("列：" + "、".join(f"{c}{(' ' + ty) if ty else ''}{f'（{cm}）' if cm else ''}" for (c, ty), cm in zip(cols, cms)))
        for r in con.execute(f"SELECT * FROM {qi(t)} LIMIT 3"):
            lines.append("  " + " | ".join(clip(v) for v in r))
    return "\n".join(lines) + "\n"


def main():
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            pass
    ap = argparse.ArgumentParser(description="Excel / CSV / MySQL 导出的 .sql → SQLite（说明见文件开头）")
    ap.add_argument("files", nargs="+")
    ap.add_argument("--name", default="", help="案件编号：库写到 case/<编号>/data.db，摘要 case/<编号>/tables.txt")
    ap.add_argument("-o", "--out", default="", help="库的位置（不用 --name 时）")
    ap.add_argument("--force", action="store_true", help="库已经是新的也重转")
    a = ap.parse_args()
    srcs = [Path(x) for x in a.files]
    for p in srcs:
        if not p.is_file():
            sys.exit(f"找不到文件：{p}")
        if p.suffix.lower() not in (".xlsx", ".xlsm", ".csv", ".tsv", ".txt", ".sql"):
            sys.exit(f"不认识的格式：{p.name}（只认 .xlsx/.xlsm/.csv/.tsv/.txt/.sql；老的 .xls 先用 WPS/Excel 另存为 .xlsx）")
    if a.name:
        out = ROOT / "case" / a.name / "data.db"
        txt = out.with_name("tables.txt")
    else:
        out = Path(a.out) if a.out else ROOT / "tmp" / "tab2db" / (srcs[0].stem + ".db")
        txt = out.with_name(out.stem + ".tables.txt")
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.is_file() and not a.force and out.stat().st_mtime >= max(p.stat().st_mtime for p in srcs):
        if txt.is_file():
            print(txt.read_text(encoding="utf-8", errors="replace"), end="")
        else:
            con = sqlite3.connect(out.resolve().as_uri() + "?mode=ro", uri=True)
            print(summary(con, out, srcs, [], 0), end="")
            con.close()
        print(f"（库已经是新的，没重转：{rel(out)}；要重转加 --force）")
        return 0
    part = out.with_name(out.name + ".part")
    if part.exists():
        part.unlink()
    t0 = time.time()
    con = sqlite3.connect(part)
    con.execute(f"PRAGMA application_id = {APP_ID}")
    con.execute("PRAGMA journal_mode = OFF")
    con.execute("PRAGMA synchronous = OFF")
    sink, notes = Sink(con), []
    for p in srcs:
        ext = p.suffix.lower()
        try:
            if ext in (".xlsx", ".xlsm"):
                load_xlsx(p, sink, notes)
            elif ext == ".sql":
                load_sql(p, sink, notes)
            else:
                load_csv(p, sink, notes)
        except Exception as e:  # noqa: BLE001
            notes.append(f"{p.name}：转的时候出错 {type(e).__name__}: {e}（已经转进去的行留着）")
        sink.flush()
        con.commit()
    text = summary(con, out, srcs, notes, time.time() - t0, sink)
    con.close()
    os.replace(part, out)
    txt.write_text(text, encoding="utf-8")
    print(text, end="")
    print(f"→ {rel(out)}（{out.stat().st_size / 1048576:.1f} MB）；摘要 {rel(txt)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
