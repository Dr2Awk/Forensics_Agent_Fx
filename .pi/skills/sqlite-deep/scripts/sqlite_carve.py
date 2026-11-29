#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""SQLite 深挖：文件头、WAL 帧、删除记录恢复（WAL 逐提交回放 / freelist / 页内空闲块 / 未分配区 / 回滚日志）。
纯标准库；先把 库+-wal+-shm+-journal 拷到 <工作区>/tmp/sqlcarve/ 再读，绝不碰原库。

  python scripts/sqlite_carve.py info   <库>                       文件头、freelist、WAL/journal 概况、各表行数/列数
  python scripts/sqlite_carve.py wal    <库> [--max 100]            逐帧：页号/提交点/是否有效/页类型/所属表
  python scripts/sqlite_carve.py replay <库> --table T             WAL 逐提交点回放，列出“曾经存在、最终没有”的行（删/改前旧值）
  python scripts/sqlite_carve.py replay <库> --sql "SELECT rowid,* FROM T WHERE ..."   自定义查询做回放
  python scripts/sqlite_carve.py carve  <库> [--table T] [--strings] [--csv out.csv]
        从 freelist 页、页内空闲块(freeblock)、未分配区、过期 WAL 帧、-journal 里雕刻记录；给 --table 时按该表列数过滤并标出“现存/仅残留”

结论分级：active(现存) / wal_only(仅在 WAL 旧版本) / freelist / freeblock / unalloc / journal / wal_stale / strings(仅字符串)。
freeblock 里记录开头 4 字节会被覆盖 → rowid/首列可能丢失，标 partial。
"""
import argparse
import csv
import hashlib
import os
import re
import shutil
import sqlite3
import struct
import sys

PAGE_TYPES = {0x0D: "表叶", 0x05: "表内部", 0x0A: "索引叶", 0x02: "索引内部"}


# ------------------------------------------------------------------ 基础
def ws_root():
    d = os.path.dirname(os.path.abspath(__file__))
    for _ in range(6):
        if os.path.isfile(os.path.join(d, "AGENTS.md")) or os.path.isdir(os.path.join(d, "tools")) and os.path.isdir(os.path.join(d, "wp")):
            return d
        d = os.path.dirname(d)
    return os.getcwd()


def safe_copy(src):
    src = os.path.abspath(src)
    if not os.path.isfile(src):
        sys.exit(f"找不到文件：{src}")
    if src.lower().endswith(".mfs"):
        sys.exit(".mfs 是美亚私有加密库 → 用 MCP sqlite_query，不能本地雕刻。")
    tag = hashlib.md5(src.lower().encode("utf-8")).hexdigest()[:10]
    dst = os.path.join(ws_root(), "tmp", "sqlcarve", tag)
    os.makedirs(dst, exist_ok=True)
    base = os.path.basename(src)
    got = []
    for suf in ("", "-wal", "-shm", "-journal"):
        s, d = src + suf, os.path.join(dst, base + suf)
        if os.path.exists(d):
            os.remove(d)
        if os.path.exists(s):
            shutil.copy2(s, d)
            got.append(base + suf)
    print(f"[副本] {dst}  ← {', '.join(got)}")
    return os.path.join(dst, base), dst


def be16(b, o):
    return struct.unpack_from(">H", b, o)[0]


def be32(b, o):
    return struct.unpack_from(">I", b, o)[0]


def varint(b, i):
    v = 0
    for k in range(8):
        c = b[i + k]
        v = (v << 7) | (c & 0x7F)
        if c < 0x80:
            return v, i + k + 1
    return (v << 8) | b[i + 8], i + 9


def serial_len(t):
    if t in (0, 8, 9):
        return 0
    if 1 <= t <= 4:
        return t
    if t == 5:
        return 6
    if t in (6, 7):
        return 8
    if t >= 12:
        return (t - 12) // 2 if t % 2 == 0 else (t - 13) // 2
    raise ValueError("保留类型")


def decode_val(t, b, enc):
    if t == 0:
        return None
    if 1 <= t <= 6:
        return int.from_bytes(b, "big", signed=True)
    if t == 7:
        return struct.unpack(">d", b)[0]
    if t == 8:
        return 0
    if t == 9:
        return 1
    if t % 2 == 0:
        return bytes(b)
    return bytes(b).decode(enc, "replace")


def parse_record(payload, enc, ncols=None, exact=True):
    """解析记录（头长 varint + 类型序列 + 数据）。返回 (values, 用掉的字节数)。"""
    hlen, p = varint(payload, 0)
    if hlen < 2 or hlen > len(payload) or hlen > 1000:
        raise ValueError("头长异常")
    types = []
    while p < hlen:
        t, p = varint(payload, p)
        if t in (10, 11):
            raise ValueError("保留类型")
        types.append(t)
    if p != hlen or not types:
        raise ValueError("头不完整")
    if ncols is not None and (len(types) > ncols or (exact and len(types) < max(1, ncols - 3))):
        raise ValueError("列数不符")
    pos, vals = hlen, []
    for t in types:
        n = serial_len(t)
        if pos + n > len(payload):
            raise ValueError("越界")
        vals.append(decode_val(t, payload[pos:pos + n], enc))
        pos += n
    return vals, pos


# ------------------------------------------------------------------ 库镜像
class Image:
    def __init__(self, data):
        self.data = data
        if data[:16] != b"SQLite format 3\x00":
            raise SystemExit("文件头不是 'SQLite format 3' → 可能是加密库（SQLCipher/WCDB），先解密；本工具不处理。")
        ps = be16(data, 16)
        self.ps = 65536 if ps == 1 else ps
        self.reserved = data[20]
        self.usable = self.ps - self.reserved
        self.enc = {1: "utf-8", 2: "utf-16-le", 3: "utf-16-be"}.get(be32(data, 56), "utf-8")
        self.npages = len(data) // self.ps

    def page(self, n):
        return self.data[(n - 1) * self.ps:n * self.ps]

    def header(self, pg, n):
        h = 100 if n == 1 else 0
        t = pg[h]
        if t not in PAGE_TYPES:
            return None
        nc, cs = be16(pg, h + 3), be16(pg, h + 5) or 65536
        hl = 12 if t in (2, 5) else 8
        if h + hl + 2 * nc > len(pg) or cs > len(pg):
            return None
        ptrs = [be16(pg, h + hl + 2 * k) for k in range(nc)]
        right = be32(pg, h + 8) if t in (2, 5) else None
        return {"type": t, "fb": be16(pg, h + 1), "nc": nc, "cs": cs, "ptrs": ptrs, "end": h + hl + 2 * nc, "right": right}

    def overflow(self, first, need, used):
        out, n, guard = bytearray(), first, 0
        while n and len(out) < need and guard < 100000 and n <= self.npages:
            pg = self.page(n)
            used.add(n)
            out += pg[4:self.usable]
            n = be32(pg, 0)
            guard += 1
        return bytes(out[:need])

    def leaf_cell(self, pg, off, used=None):
        P, i = varint(pg, off)
        rowid, i = varint(pg, i)
        U = self.usable
        X = U - 35
        if P <= X:
            local = P
        else:
            M = ((U - 12) * 32 // 255) - 23
            K = M + ((P - M) % (U - 4))
            local = K if K <= X else M
        payload = pg[i:i + local]
        if local < P:
            payload += self.overflow(be32(pg, i + local), P - local, used if used is not None else set())
        return rowid, payload, i + local

    def btree(self, root, used):
        """遍历一棵 b 树，返回叶子页列表；所有经过的页记入 used。"""
        leaves, stack, seen = [], [root], set()
        while stack:
            n = stack.pop()
            if n in seen or n < 1 or n > self.npages:
                continue
            seen.add(n)
            pg = self.page(n)
            h = self.header(pg, n)
            if not h:
                continue
            used.add(n)
            if h["type"] in (0x0D, 0x0A):
                leaves.append(n)
                if h["type"] == 0x0D:
                    for off in h["ptrs"]:
                        try:
                            self.leaf_cell(pg, off, used)
                        except (IndexError, ValueError):
                            pass
            else:
                for off in h["ptrs"]:
                    if off + 4 <= len(pg):
                        stack.append(be32(pg, off))
                stack.append(h["right"])
        return leaves

    def schema(self):
        """解析 sqlite_master（第 1 页那棵树）。"""
        out, used = [], set()
        for n in self.btree(1, used):
            pg = self.page(n)
            h = self.header(pg, n)
            if not h or h["type"] != 0x0D:
                continue
            for off in h["ptrs"]:
                try:
                    _, payload, _ = self.leaf_cell(pg, off)
                    v, _ = parse_record(payload, self.enc)
                    if len(v) >= 5:
                        out.append({"type": v[0], "name": v[1], "tbl": v[2], "root": v[3] or 0, "sql": v[4] or ""})
                except (IndexError, ValueError):
                    pass
        return out

    def freelist(self):
        trunks, leaves = [], []
        t, guard = be32(self.data, 32), 0
        while t and t <= self.npages and guard < 1000000:
            pg = self.page(t)
            trunks.append(t)
            cnt = be32(pg, 4)
            for k in range(min(cnt, (self.usable - 8) // 4)):
                leaves.append(be32(pg, 8 + 4 * k))
            t = be32(pg, 0)
            guard += 1
        return trunks, leaves


# ------------------------------------------------------------------ WAL
def wal_cksum(data, s1, s2, big):
    n = len(data) // 4
    ints = struct.unpack((">" if big else "<") + "I" * n, data[:n * 4])
    for i in range(0, n - 1, 2):
        s1 = (s1 + ints[i] + s2) & 0xFFFFFFFF
        s2 = (s2 + ints[i + 1] + s1) & 0xFFFFFFFF
    return s1, s2


def parse_wal(wal):
    if len(wal) < 32 or be32(wal, 0) not in (0x377F0682, 0x377F0683):
        return None
    big = be32(wal, 0) & 1
    ps, ckpt, salt1, salt2, hc1, hc2 = be32(wal, 8), be32(wal, 12), be32(wal, 16), be32(wal, 20), be32(wal, 24), be32(wal, 28)
    s = wal_cksum(wal[:24], 0, 0, big)
    chain_ok = s == (hc1, hc2)
    frames, off = [], 32
    while off + 24 + ps <= len(wal):
        pgno, commit, fs1, fs2, c1, c2 = struct.unpack_from(">6I", wal, off)
        salt_ok = (fs1, fs2) == (salt1, salt2)
        ok = False
        if chain_ok and salt_ok:
            s = wal_cksum(wal[off:off + 8], s[0], s[1], big)
            s = wal_cksum(wal[off + 24:off + 24 + ps], s[0], s[1], big)
            ok = s == (c1, c2)
            if not ok:
                chain_ok = False
        frames.append({"i": len(frames), "pgno": pgno, "commit": commit, "salt_ok": salt_ok, "valid": ok,
                       "off": off + 24})
        off += 24 + ps
    last_commit = max((f["i"] for f in frames if f["valid"] and f["commit"]), default=-1)
    for f in frames:
        f["committed"] = f["valid"] and f["i"] <= last_commit
    return {"ps": ps, "ckpt": ckpt, "salt": (salt1, salt2), "frames": frames, "last_commit": last_commit}


def apply_frames(main, wal, info, upto):
    img = bytearray(main)
    ps = info["ps"]
    size_pages = None
    for f in info["frames"][:upto + 1]:
        if not f["committed"]:
            continue
        o = (f["pgno"] - 1) * ps
        if len(img) < o + ps:
            img.extend(b"\x00" * (o + ps - len(img)))
        img[o:o + ps] = wal[f["off"]:f["off"] + ps]
        if f["commit"]:
            size_pages = f["commit"]
    if size_pages:
        del img[size_pages * ps:]
    return img


def legacy(img):
    """把文件头读写版本改成 1（回滚日志模式），让 sqlite3 打开快照时不去找 -wal。"""
    b = bytearray(img)
    if len(b) >= 20:
        b[18] = b[19] = 1
    return b


def load(path):
    copy, d = safe_copy(path)
    main = open(copy, "rb").read()
    wal = open(copy + "-wal", "rb").read() if os.path.exists(copy + "-wal") else b""
    jr = open(copy + "-journal", "rb").read() if os.path.exists(copy + "-journal") else b""
    info = parse_wal(wal) if wal else None
    final = apply_frames(main, wal, info, len(info["frames"]) - 1) if info else bytearray(main)
    return copy, d, main, wal, jr, info, final


def table_meta(final_img, d):
    """用 sqlite3 读最终状态（WAL 已应用）的表结构：列名、是否 INTEGER PRIMARY KEY。"""
    p = os.path.join(d, "_final_snapshot.db")
    with open(p, "wb") as f:
        f.write(legacy(final_img))
    con = sqlite3.connect(f"file:{p}?mode=ro&immutable=1", uri=True)
    meta = {}
    for (name,) in con.execute("SELECT name FROM sqlite_master WHERE type='table'"):
        cols = con.execute(f'PRAGMA table_info("{name}")').fetchall()
        pks = [c for c in cols if c[5]]
        ipk = cols.index(pks[0]) if len(pks) == 1 and (pks[0][2] or "").upper() == "INTEGER" else None
        try:
            cnt = con.execute(f'SELECT COUNT(*) FROM "{name}"').fetchone()[0]
        except sqlite3.Error:
            cnt = "?"
        meta[name] = {"cols": [c[1] for c in cols], "ipk": ipk, "count": cnt}
    return con, meta


# ------------------------------------------------------------------ 命令
def cmd_info(a):
    copy, d, main, wal, jr, info, final = load(a.db)
    img = Image(bytes(main))
    h = img.data
    print(f"页大小={img.ps} 每页保留={img.reserved} 编码={img.enc} 读写版本={h[18]}/{h[19]}（2=WAL模式）")
    print(f"文件 {len(main)} 字节 = {len(main) / img.ps:g} 页；头记录页数={be32(h, 28)}；修改计数={be32(h, 24)}；"
          f"user_version={be32(h, 60)} application_id={be32(h, 68)} auto_vacuum={'是' if be32(h, 52) else '否'}")
    tr, lv = img.freelist()
    print(f"freelist：头记录 {be32(h, 36)} 页（trunk {len(tr)} + leaf {len(lv)}）{'→ 有空闲页，可 carve' if lv or tr else ''}")
    if info:
        fr = info["frames"]
        print(f"WAL：{len(fr)} 帧，校验有效 {sum(f['valid'] for f in fr)}，已提交 {sum(f['committed'] for f in fr)}，"
              f"提交点 {sum(1 for f in fr if f['committed'] and f['commit'])}，盐值不符(旧轮次残留) {sum(not f['salt_ok'] for f in fr)}")
        print("   → 有已提交帧：主库文件不是最新状态，sqlq.py 会自动连 WAL；查删除/修改用 replay")
    elif wal:
        print(f"WAL 文件存在但头无效（{len(wal)} 字节）")
    if jr:
        print(f"-journal 存在（{len(jr)} 字节）：回滚日志里是事务前的旧页 → carve 会一并扫描")
    con, meta = table_meta(final, d)
    print("表（最终状态：主库+已提交 WAL）：")
    for name, m in meta.items():
        print(f"  {name}: {m['count']} 行, {len(m['cols'])} 列{'（含 INTEGER PRIMARY KEY=rowid 别名）' if m['ipk'] is not None else ''}")
    con.close()


def page_owner(img):
    owner, used = {}, set()
    for s in img.schema():
        if s["root"]:
            u = set()
            img.btree(s["root"], u)
            for p in u:
                owner.setdefault(p, s["name"])
            used |= u
    u = set()
    img.btree(1, u)
    for p in u:
        owner.setdefault(p, "sqlite_master")
    return owner


def cmd_wal(a):
    copy, d, main, wal, jr, info, final = load(a.db)
    if not info:
        sys.exit("没有有效的 -wal 文件。")
    img = Image(bytes(final))
    owner = page_owner(img)
    print(f"WAL 页大小={info['ps']} checkpoint序号={info['ckpt']} 盐值={info['salt']} 最后有效提交帧=#{info['last_commit']}")
    print("帧# | 页号 | 提交(库页数) | 状态 | 页类型 | 所属表(按最终状态)")
    for f in info["frames"][:a.max]:
        pg = wal[f["off"]:f["off"] + info["ps"]]
        t = pg[100 if f["pgno"] == 1 else 0]
        st = "已提交" if f["committed"] else ("有效未提交" if f["valid"] else ("旧轮次残留" if not f["salt_ok"] else "校验失败"))
        print(f"{f['i']} | {f['pgno']} | {f['commit'] or ''} | {st} | {PAGE_TYPES.get(t, hex(t))} | {owner.get(f['pgno'], '?')}")
    if len(info["frames"]) > a.max:
        print(f"…共 {len(info['frames'])} 帧")


def run_query(path, sql):
    con = sqlite3.connect(f"file:{path}?mode=ro&immutable=1", uri=True)
    con.text_factory = lambda b: b.decode("utf-8", "replace")
    try:
        cur = con.execute(sql)
        cols = [c[0] for c in cur.description]
        return cols, [tuple(r) for r in cur.fetchall()]
    finally:
        con.close()


def cmd_replay(a):
    copy, d, main, wal, jr, info, final = load(a.db)
    if not info or info["last_commit"] < 0:
        sys.exit("没有已提交的 WAL 帧，无需回放（直接用 sqlq.py 查当前数据；删除残留用 carve）。")
    sql = a.sql or f'SELECT rowid AS _rowid_, * FROM "{a.table}"'
    ps = info["ps"]
    snap = os.path.join(d, "_replay.db")
    with open(snap, "wb") as f:
        f.write(legacy(main))
    commits = [f["i"] for f in info["frames"] if f["committed"] and f["commit"]]
    seen, cols = {}, None
    states = [("主库(未合并WAL)", -1)] + [(f"提交#{k + 1}(帧{c})", c) for k, c in enumerate(commits)]
    if len(states) > a.max_snapshots:
        print(f"⚠ 提交点 {len(commits)} 个，只回放前 {a.max_snapshots - 1} 个和最后 1 个（--max-snapshots 调整）")
        states = states[:a.max_snapshots - 1] + states[-1:]
    prev = -1
    with open(snap, "r+b") as fh:
        for label, upto in states:
            if upto >= 0:
                size = None
                for fr in info["frames"][prev + 1:upto + 1]:
                    if not fr["committed"]:
                        continue
                    data = bytearray(wal[fr["off"]:fr["off"] + ps])
                    if fr["pgno"] == 1:
                        data[18] = data[19] = 1
                    fh.seek((fr["pgno"] - 1) * ps)
                    fh.write(data)
                    size = fr["commit"] or size
                if size:
                    fh.truncate(size * ps)
                fh.flush()
                prev = upto
            try:
                cols, rows = run_query(snap, sql)
            except sqlite3.Error as e:
                print(f"  {label}: 查询失败 {e}")
                continue
            for r in rows:
                seen.setdefault(r, []).append(label)
            print(f"  {label}: {len(rows)} 行")
    final_label = states[-1][0]
    first_label = states[0][0]
    gone = [(r, ls) for r, ls in seen.items() if final_label not in ls]
    new = [(r, ls) for r, ls in seen.items() if first_label not in ls]
    print(f"\n列：{cols}")
    print(f"== 曾经存在、最终状态没有的行（被删除，或被修改前的旧值）：{len(gone)} 条")
    for r, ls in gone[:a.max]:
        print(f"  {r}  ← 出现在 {ls[0]} … {ls[-1]}")
    print(f"== WAL 中新增（主库文件里没有）的行：{len(new)} 条（前 {min(a.max, len(new))} 条）")
    for r, ls in new[:a.max]:
        print(f"  {r}")
    if a.csv:
        with open(a.csv, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f)
            w.writerow(["类别", "首次出现", "最后出现"] + list(cols or []))
            for r, ls in gone:
                w.writerow(["最终没有"] + [ls[0], ls[-1]] + [x.hex() if isinstance(x, bytes) else x for x in r])
            for r, ls in new:
                w.writerow(["WAL新增"] + [ls[0], ls[-1]] + [x.hex() if isinstance(x, bytes) else x for x in r])
        print(f"[CSV] {os.path.abspath(a.csv)}")


def scan_region(img, buf, start, end, ncols, src, pno, out, full_cells=True, header_only=True):
    """在 buf[start:end] 里逐字节尝试解析：完整单元格(payload+rowid+记录) 或 仅记录头（freeblock 前 4 字节被覆盖）。"""
    i = max(start, 0)
    end = min(end, len(buf))
    while i < end - 2:
        hit = None
        if full_cells:
            try:
                P, j = varint(buf, i)
                rowid, j = varint(buf, j)
                if 2 <= P <= end - j and P <= img.usable:
                    vals, used = parse_record(buf[j:j + P], img.enc, ncols)
                    if used == P and any(v not in (None, 0, 1) for v in vals):
                        hit = (rowid, vals, j + P)
            except (IndexError, ValueError):
                pass
        if hit is None and header_only:
            try:
                vals, used = parse_record(buf[i:end], img.enc, ncols)
                texts = [v for v in vals if isinstance(v, str)]
                if (ncols is not None and any(len(v) >= 2 for v in texts)) or \
                        (ncols is None and len(vals) >= 2 and any(len(v) >= 3 and v.isprintable() for v in texts)):
                    hit = (None, vals, i + used)
            except (IndexError, ValueError):
                pass
        if hit:
            out.append({"src": src, "page": pno, "off": i, "rowid": hit[0], "vals": hit[1],
                        "partial": hit[0] is None})
            i = hit[2]
        else:
            i += 1


def types_only(img, buf, start, end, n, first_null):
    """freeblock 头 4 字节覆盖了 payload长/rowid/头长（有时还有首列类型）时：从类型序列开始硬解。"""
    p, types = start, ([0] if first_null else [])
    while len(types) < n:
        t, p = varint(buf, p)
        if t in (10, 11) or p > end:
            raise ValueError("类型非法")
        types.append(t)
    pos, vals = p, []
    for t in types:
        ln = serial_len(t)
        if pos + ln > end:
            raise ValueError("越界")
        vals.append(decode_val(t, buf[pos:pos + ln], img.enc))
        pos += ln
    if not any(isinstance(v, str) and len(v) >= 2 and v.isprintable() for v in vals):
        raise ValueError("无可读文本")
    return vals, pos


def damaged_head(img, pg, start, end, ncols, ipk):
    """freeblock 第一条记录：依次尝试 头长完好 / 头长丢失 / 头长+首列类型丢失（首列是 INTEGER PRIMARY KEY 时）。"""
    tries = []
    try:
        tries.append(parse_record(pg[start:end], img.enc, ncols))
    except (IndexError, ValueError):
        pass
    if ncols:
        for first_null in ((False, True) if ipk == 0 else (False,)):
            try:
                v, used = types_only(img, pg, start, end, ncols, first_null)
                tries.append((v, used - start))
            except (IndexError, ValueError):
                pass
    for vals, used in tries:
        texts = [v for v in vals if isinstance(v, str)]
        if texts and all(t.isprintable() for t in texts if t):
            return vals, start + used
    return None


def carve_page(img, pg, pno, ncols, src, out, parse_cells, ipk=None):
    h = img.header(pg, pno)
    if h and parse_cells and h["type"] == 0x0D:              # 整页仍是表叶页（freelist 叶/旧帧）：按单元格指针读
        for off in h["ptrs"]:
            try:
                rowid, payload, _ = img.leaf_cell(pg, off)
                vals, _ = parse_record(payload, img.enc, ncols, exact=False)
                out.append({"src": src, "page": pno, "off": off, "rowid": rowid, "vals": vals, "partial": False})
            except (IndexError, ValueError):
                pass
    if h and h["type"] == 0x0D:
        scan_region(img, pg, h["end"], h["cs"], ncols, "unalloc" if src == "live" else src, pno, out)
        fb, guard = h["fb"], 0
        while fb and fb + 4 <= len(pg) and guard < 1000:
            nxt, size = be16(pg, fb), be16(pg, fb + 2)
            start, end = fb + 4, min(fb + size, len(pg))
            hit = damaged_head(img, pg, start, end, ncols, ipk)
            if hit:
                out.append({"src": "freeblock" if src == "live" else src, "page": pno, "off": start, "rowid": None,
                            "vals": hit[0], "partial": True})
                start = hit[1]
            scan_region(img, pg, start, end, ncols, "freeblock" if src == "live" else src, pno, out,
                        header_only=False)                    # 合并进来的后续单元格是完整的
            fb, guard = nxt, guard + 1
    elif src != "live" and pg.count(0) < len(pg) - 16:          # 全零页跳过
        scan_region(img, pg, 8, len(pg), ncols, src, pno, out)


def journal_pages(jr, img):
    """回滚日志：头(魔数 d9d505f920a163d7，PERSIST 模式下可能被清零) + 若干 [页号 + 页数据 + 校验]。"""
    ps = img.ps
    if jr[:8] == bytes.fromhex("d9d505f920a163d7"):
        cands = [(be32(jr, 20) or 512, be32(jr, 24) or ps)]
    else:
        cands = [(512, ps), (4096, ps)]
    for sector, jps in cands:
        pos, pages = sector, []
        while pos + 8 + jps <= len(jr):
            pno = be32(jr, pos)
            if not 1 <= pno <= img.npages + 100000:
                break
            pages.append((pno, jr[pos + 4:pos + 4 + jps]))
            pos += 8 + jps
        if pages:
            return pages
    return []


STR_RE = re.compile(r"[\w一-鿿@.:/\-+ ，。！？、（）]{4,}")


def cmd_carve(a):
    copy, d, main, wal, jr, info, final = load(a.db)
    img = Image(bytes(final))
    con, meta = table_meta(final, d)
    target = None
    if a.table:
        if a.table not in meta:
            sys.exit(f"表 {a.table} 不存在；现有：{', '.join(meta)}")
        target = meta[a.table]
    ncols = len(target["cols"]) if target else None
    tipk = target["ipk"] if target else None
    out = []
    trunks, leaves = img.freelist()
    owner = page_owner(img)
    for p in leaves:
        if p <= img.npages:
            carve_page(img, img.page(p), p, ncols, "freelist", out, True, tipk)
    for p in trunks:
        pg = img.page(p)
        scan_region(img, pg, 8 + 4 * be32(pg, 4), len(pg), ncols, "freelist", p, out)
    tgt_pages = None
    if a.table:
        tgt_pages = {p for p, t in owner.items() if t == a.table}
    for p in range(1, img.npages + 1):
        if p in owner and (tgt_pages is None or p in tgt_pages):
            carve_page(img, img.page(p), p, ncols, "live", out, False, tipk)
    known = set(owner) | set(leaves) | set(trunks)
    for p in range(2, img.npages + 1):                        # 既不在树里也不在 freelist 的“孤儿页”
        if p not in known:
            carve_page(img, img.page(p), p, ncols, "orphan", out, True, tipk)
    if info:
        last_of = {}
        for f in info["frames"]:
            if f["committed"]:
                last_of[f["pgno"]] = f["i"]
        for f in info["frames"]:
            pg = wal[f["off"]:f["off"] + info["ps"]]
            if not f["committed"]:
                carve_page(img, pg, f["pgno"], ncols, "wal_stale", out, True, tipk)
            elif last_of.get(f["pgno"]) != f["i"]:             # 被后续帧覆盖的旧版本页
                carve_page(img, pg, f["pgno"], ncols, "wal_old", out, True, tipk)
    if jr:
        for pno, pg in journal_pages(jr, img):
            carve_page(img, pg, pno, ncols, "journal", out, True, tipk)
    live = set()
    ipk = target["ipk"] if target else None
    if target:
        try:
            for r in con.execute(f'SELECT * FROM "{a.table}"'):
                live.add(tuple(v for k, v in enumerate(r) if k != ipk))
        except sqlite3.Error as e:
            print(f"[提示] 读现存行失败：{e}")
    width = (ncols - (1 if ipk is not None else 0)) if target else 0
    res, dedup = [], set()
    for r in out:
        vals = list(r["vals"])
        if ipk is not None and ipk < len(vals) and vals[ipk] is None and r["rowid"] is not None:
            vals[ipk] = r["rowid"]
        key = (tuple(vals), r["rowid"])
        if key in dedup:
            continue
        dedup.add(key)
        cmp = tuple(v for k, v in enumerate(vals) if k != ipk)
        if target and len(cmp) < width:
            cmp += (None,) * (width - len(cmp))
        r["state"] = "现存(重复副本)" if target and cmp in live else "仅残留"
        r["vals"] = vals
        res.append(r)
    if a.only_deleted:
        res = [r for r in res if r["state"] == "仅残留"]
    print(f"雕刻结果 {len(res)} 条（去重后）；freelist 叶 {len(leaves)} 页、trunk {len(trunks)} 页"
          f"{'；按表 ' + a.table + ' 的 ' + str(ncols) + ' 列过滤' if target else '；未指定 --table，误报会多'}")
    if target:
        print(f"列：{target['cols']}")
    for r in res[:a.max]:
        vs = [(v.hex()[:40] + "…") if isinstance(v, bytes) else (v[:120] if isinstance(v, str) else v) for v in r["vals"]]
        print(f"[{r['src']}{'/partial' if r['partial'] else ''} 页{r['page']}@{r['off']} rowid={r['rowid']} {r['state']}] {vs}")
    if len(res) > a.max:
        print(f"…只显示 {a.max} 条（--max / --csv）")
    if a.strings:
        print("== 可读字符串（未能按记录解析的残留也能看到；位置=页号）")
        n = 0
        for p in leaves + trunks:
            if p <= img.npages:
                for m in STR_RE.finditer(img.page(p).decode("utf-8", "ignore")):
                    n += 1
                    if n <= a.max:
                        print(f"  [freelist 页{p}] {m.group()}")
        print(f"  （共 {n} 段）")
    if a.csv:
        with open(a.csv, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f)
            w.writerow(["来源", "部分", "页", "偏移", "rowid", "状态"] + (target["cols"] if target else ["值..."]))
            for r in res:
                w.writerow([r["src"], r["partial"], r["page"], r["off"], r["rowid"], r["state"]] +
                           [v.hex() if isinstance(v, bytes) else v for v in r["vals"]])
        print(f"[CSV] {os.path.abspath(a.csv)}")
    con.close()


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass
    ap = argparse.ArgumentParser(description="SQLite 深挖（WAL 回放 / 删除记录雕刻）")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("info"); p.add_argument("db")
    p = sub.add_parser("wal"); p.add_argument("db"); p.add_argument("--max", type=int, default=100)
    p = sub.add_parser("replay"); p.add_argument("db"); p.add_argument("--table"); p.add_argument("--sql")
    p.add_argument("--max", type=int, default=50); p.add_argument("--max-snapshots", type=int, default=500)
    p.add_argument("--csv")
    p = sub.add_parser("carve"); p.add_argument("db"); p.add_argument("--table"); p.add_argument("--strings", action="store_true")
    p.add_argument("--only-deleted", action="store_true", help="只显示“仅残留”的记录"); p.add_argument("--max", type=int, default=50)
    p.add_argument("--csv")
    a = ap.parse_args()
    if a.cmd == "replay" and not (a.table or a.sql):
        ap.error("replay 需要 --table 或 --sql")
    {"info": cmd_info, "wal": cmd_wal, "replay": cmd_replay, "carve": cmd_carve}[a.cmd](a)


if __name__ == "__main__":
    main()
