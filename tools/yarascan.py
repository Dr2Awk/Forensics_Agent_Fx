r"""用 YARA 规则（或直接给字符串/十六进制/正则）扫文件、目录、镜像里的目录。只读，不执行样本。yara-python 装在 dx 里。

用法（工作区根目录）：
  dx tools/yarascan.py -r 规则.yar <文件或目录…>        -r 给目录 = 编译里面全部 .yar/.yara（编不过的跳过并说明）
  dx tools/yarascan.py --rule 'rule x { strings: $a = "abc" ascii wide condition: $a }' <目标…>
  dx tools/yarascan.py --str 关键词 [--str 另一个] <目标…>  不写规则直接搜：英文按 ascii+wide、不分大小写；
                                                         中文自动搜 UTF-8、UTF-16LE、GBK 三种编码
  dx tools/yarascan.py --hex "4D 5A ?? 00" --re 'pass(word)?=\w+' <目标…>
  dx tools/yarascan.py --str 关键词 <镜像> "fsN:/目录或文件"   镜像里的目录（路径照抄 files.tsv），不用先拷出来
  dx tools/yarascan.py --rule 'rule pe { condition: uint16(0) == 0x5A4D }' <目录>   找出所有 PE（不管扩展名），再用 peinfo.py 看
选项：
  --ext .exe,.dll   只扫这些扩展名           --max-mb 200   目录里单个文件的大小上限（点名的文件不受限）
  --show 3          每个字符串显示几处命中     --ctx 32       命中前后各带多少字节上下文（0 = 不带）
  --tsv 文件        另写一张表（文件、规则、字符串、偏移、命中内容、上下文、大小、修改时间）
  --max-secs 900    总时间上限               --timeout 60   单个文件的扫描时间上限（秒）
说明：
  · 压缩格式里的内容（docx/xlsx/zip/apk/jar、E01）扫不到，先解开（arclist.py 或 fslist.py cp）。
  · YARA 只认字节："abc" 是 ASCII，wide 是 UTF-16LE 的英文；中文请用 --str（自动转三种编码）或在规则里写十六进制。
  · 内存镜像要知道命中在哪个进程：vol -f 内存 windows.vadyarascan --yara-file 规则.yar（或 --yara-string "规则文本"，
    加 --pid 只扫一个进程）；yarascan.YaraScan 扫整个内核+物理内存。本工具直接扫内存文件只给文件偏移。
  · 规则里能用的外部变量：filename、filepath、extension（带点，小写）、filetype、owner。
"""
import datetime as dt
import os
import re
import stat as st
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DX = ROOT / "tools" / "dissect-env" / "Scripts" / "python.exe"
BJ = dt.timezone(dt.timedelta(hours=8))
RULE_EXT = {".yar", ".yara", ".rule", ".rules"}
CHUNK = 64 << 20
OVERLAP = 1 << 20
EXTERNALS = {"filename": "", "filepath": "", "extension": "", "filetype": "", "owner": ""}


def ensure_dx(mod: str):
    """bash 里的 python 是 Miniconda，没有 yara：换 dx 把同一条命令原样重跑。"""
    try:
        __import__(mod)
        return
    except ImportError:
        pass
    if DX.is_file() and Path(sys.executable).resolve() != DX.resolve() and not os.environ.get("DX_REEXEC"):
        print(f"（这个 Python 没有 {mod}，换 dx 重跑同一条命令）", file=sys.stderr, flush=True)
        sys.exit(subprocess.call([str(DX), *sys.argv], env=dict(os.environ, DX_REEXEC="1", PYTHONUTF8="1")))
    raise SystemExit(f"没有 {mod}：请用 dx 运行（dx tools/{Path(sys.argv[0]).name} …）")


def bj(ts) -> str:
    try:
        return dt.datetime.fromtimestamp(float(ts), BJ).strftime("%Y-%m-%d %H:%M:%S") if ts else ""
    except (OverflowError, OSError, ValueError):
        return ""


# ---------- 规则 ----------
def build_source(strs, hexes, regexes):
    """--str/--hex/--re 拼成一条规则；返回 (规则文本, [(标识符, 说明)])。"""
    lines, legend = [], []
    for i, t in enumerate(strs):
        if t.isascii():
            e = t.replace("\\", "\\\\").replace('"', '\\"')
            lines.append(f'$s{i} = "{e}" ascii wide nocase')
            legend.append((f"$s{i}", f"{t!r}（ASCII 或 UTF-16LE，不分大小写）"))
            continue
        seen = set()
        for enc, tag in (("utf-8", "u8"), ("utf-16le", "u16"), ("gbk", "gbk")):
            try:
                b = t.encode(enc)
            except UnicodeEncodeError:
                continue
            if b in seen:
                continue
            seen.add(b)
            lines.append(f"$s{i}_{tag} = {{ {b.hex(' ')} }}")
            legend.append((f"$s{i}_{tag}", f"{t!r} 的 {enc.upper()} 编码"))
    for i, h in enumerate(hexes):
        lines.append(f"$h{i} = {{ {h} }}")
        legend.append((f"$h{i}", f"十六进制 {{ {h} }}"))
    for i, r in enumerate(regexes):
        body = re.sub(r"(?<!\\)/", r"\\/", r)  # 正则里的 / 要转义
        lines.append(f"$r{i} = /{body}/ ascii wide")
        legend.append((f"$r{i}", f"正则 /{r}/（ASCII 或 UTF-16LE）"))
    src = "rule search\n{\n  strings:\n    " + "\n    ".join(lines) + "\n  condition:\n    any of them\n}\n"
    return src, legend


def compile_rules(rule_paths, inline):
    import yara

    notes, good = [], []
    for rp in rule_paths:
        p = Path(rp)
        if not p.exists():
            raise SystemExit(f"找不到规则：{p}")
        files = sorted(x for x in p.rglob("*") if x.is_file() and x.suffix.lower() in RULE_EXT) if p.is_dir() else [p]
        if p.is_dir() and not files:
            notes.append(f"{p} 里没有 .yar/.yara 文件")
        for f in files:
            try:
                if str(f).isascii():
                    yara.compile(filepath=str(f), externals=EXTERNALS)
                else:
                    yara.compile(source=f.read_text(encoding="utf-8", errors="replace"), externals=EXTERNALS)
                good.append(f)
            except (yara.SyntaxError, yara.Error) as e:
                notes.append(f"跳过编不过的规则文件 {f.name}：{str(e)[:160]}")
    ns = {}
    for f in good:
        k = re.sub(r"\W", "_", f.stem) or "rules"
        while k in ns:
            k += "_"
        ns[k] = f
    srcs = {}
    if inline:
        srcs["inline"] = inline
    if not ns and not srcs:
        raise SystemExit("没有能用的规则。" + ("；".join(notes) if notes else "用 -r 规则文件、--rule 文本或 --str/--hex/--re 给出要搜的内容"))
    try:
        if ns and not srcs and all(str(f).isascii() for f in ns.values()):
            rules = yara.compile(filepaths={k: str(f) for k, f in ns.items()}, externals=EXTERNALS)
        else:
            for k, f in ns.items():
                srcs[k] = f.read_text(encoding="utf-8", errors="replace")
            rules = yara.compile(sources=srcs, externals=EXTERNALS)
    except (yara.SyntaxError, yara.Error) as e:
        raise SystemExit(f"规则编译失败：{e}")
    n = sum(1 for _ in rules)
    desc = f"{n} 条规则（{len(ns)} 个规则文件{' + 命令行规则' if inline else ''}）"
    return rules, desc, notes


# ---------- 命中整理 ----------
def conv(matches, base=0, into=None):
    """yara 的 Match 转成 {(命名空间, 规则): {...}}；分块扫描时按绝对偏移合并去重。"""
    out = {} if into is None else into
    for m in matches:
        k = (m.namespace, m.rule)
        h = out.setdefault(k, {"rule": m.rule, "ns": m.namespace, "tags": list(m.tags), "meta": dict(m.meta), "strings": {}})
        for s in m.strings:
            lst = h["strings"].setdefault(s.identifier, {})
            for ins in s.instances:
                lst.setdefault(base + ins.offset, bytes(ins.matched_data))
    return out


def decode_hint(ident: str, b: bytes) -> str:
    if ident.endswith("_u16"):
        return "utf-16le"
    if ident.endswith("_gbk"):
        return "gbk"
    if ident.endswith("_u8"):
        return "utf-8"
    if len(b) >= 4 and b[1::2].count(0) >= max(1, len(b) // 2 - 1):
        return "utf-16le"
    try:
        b.decode("utf-8")
        return "utf-8"
    except UnicodeDecodeError:
        pass
    try:
        b.decode("gbk")
        return "gbk"
    except UnicodeDecodeError:
        return "latin-1"


def clean(t: str) -> str:
    return "".join(c if (c.isprintable() and c != "�") else "." for c in t)


def show_bytes(b: bytes, enc: str) -> str:
    try:
        t = b.decode(enc)
        if t and all(c.isprintable() for c in t):
            return t
    except UnicodeDecodeError:
        pass
    return "hex:" + b[:48].hex(" ") + (" …" if len(b) > 48 else "")


def context(read, off: int, n: int, ctx: int, enc: str) -> str:
    if ctx <= 0:
        return ""
    start = max(0, off - ctx)
    if enc == "utf-16le" and (off - start) % 2:
        start += 1
    try:
        before = read(start, off - start)
        after = read(off + n, ctx)
    except Exception:  # noqa: BLE001
        return ""
    if enc == "utf-16le" and len(after) % 2:
        after = after[:-1]
    return f"…{clean(before.decode(enc, 'replace'))}【{clean(read(off, n).decode(enc, 'replace'))}】{clean(after.decode(enc, 'replace'))}…"


# ---------- 扫描 ----------
class Scanner:
    def __init__(self, rules, args):
        self.rules, self.a = rules, args
        self.deadline = time.time() + args.max_secs
        self.n_files = self.n_bytes = self.n_big = self.n_err = self.n_timeout = 0
        self.hit_files = 0
        self.hit_rules = set()
        self.truncated = False
        self.rows = []
        self.err_examples = []

    def _ext(self, name):
        return os.path.splitext(name)[1].lower()

    def wanted(self, name):
        return not self.a.ext or self._ext(name) in self.a.ext

    def _match(self, ex, **kw):
        import yara

        try:
            return self.rules.match(externals=ex, timeout=self.a.timeout, **kw)
        except yara.TimeoutError:
            self.n_timeout += 1
            return []

    def scan_local(self, f: Path, size: int, mtime, explicit: bool):
        import yara

        if not explicit and self.a.max_mb and size > self.a.max_mb << 20:
            self.n_big += 1
            return
        ex = {"filename": f.name, "filepath": str(f), "extension": self._ext(f.name)}
        hits = None

        def read(o, n, _f=f):
            with open(_f, "rb") as fh:
                fh.seek(o)
                return fh.read(n)

        try:
            if str(f).isascii():  # yara 自己打开文件（内存映射）只认 ASCII 路径
                try:
                    hits = conv(self._match(ex, filepath=str(f)))
                except yara.Error:
                    hits = None
            if hits is None and size <= max(self.a.max_mb, 256) << 20:
                hits = conv(self._match(ex, data=f.read_bytes()))
            elif hits is None:  # 大文件、中文路径：分块扫，块之间重叠 1 MB
                hits = {}
                with open(f, "rb") as fh:
                    pos = 0
                    while pos < size:
                        fh.seek(pos)
                        buf = fh.read(CHUNK + OVERLAP)
                        if not buf:
                            break
                        conv(self._match(ex, data=buf), base=pos, into=hits)
                        pos += CHUNK
                        if time.time() > self.deadline:
                            self.truncated = True
                            break
        except (OSError, yara.Error) as e:
            self.n_err += 1
            if len(self.err_examples) < 5:
                self.err_examples.append(f"{f}：{e}")
            return
        self.n_files += 1
        self.n_bytes += size
        self.report(str(f), size, mtime, hits, read)

    def scan_data(self, label: str, name: str, data: bytes, size: int, mtime):
        hits = conv(self._match({"filename": name, "filepath": label, "extension": self._ext(name)}, data=data))
        self.n_files += 1
        self.n_bytes += len(data)
        self.report(label, size, mtime, hits, lambda o, n: data[o:o + n])

    def report(self, label, size, mtime, hits, read):
        if not hits:
            return
        self.hit_files += 1
        print(f"\n{label}  （{size} 字节{'，修改 ' + bj(mtime) if mtime else ''}）")
        for h in hits.values():
            self.hit_rules.add((h["ns"], h["rule"]))
            name = h["rule"] if h["ns"] in ("default", "inline", "search") else f"{h['ns']}:{h['rule']}"
            extra = []
            if h["tags"]:
                extra.append("标签 " + ",".join(h["tags"]))
            for k in ("description", "author", "reference", "date", "family", "malware_family", "score"):
                if k in h["meta"]:
                    extra.append(f"{k}={h['meta'][k]}")
            print(f"  [命中] {name}" + (f"  （{'；'.join(str(x) for x in extra)[:200]}）" if extra else ""))
            if not h["strings"]:
                print("    （条件命中，没有具体字符串，例如只看文件头/大小/导入表）")
                self.rows.append([label, name, "", "", "", "", str(size), bj(mtime)])
            for ident, inst in list(h["strings"].items())[:20]:
                offs = sorted(inst)
                for off in offs[: self.a.show]:
                    b = inst[off]
                    enc = decode_hint(ident, b)
                    shown = show_bytes(b, enc)
                    ctx = context(read, off, len(b), self.a.ctx, enc)
                    print(f"    {ident} @0x{off:X}（{off}） {shown}" + (f"    {ctx}" if ctx else ""))
                    self.rows.append([label, name, ident, str(off), shown, ctx, str(size), bj(mtime)])
                if len(offs) > self.a.show:
                    print(f"    {ident} 共 {len(offs)} 处，只显示前 {self.a.show} 处（--show N 看更多）")
            if len(h["strings"]) > 20:
                print(f"    …另有 {len(h['strings']) - 20} 个字符串命中")

    def walk_local(self, top: Path):
        for dp, dns, fns in os.walk(top):
            dns.sort()
            for fn in sorted(fns):
                if time.time() > self.deadline:
                    self.truncated = True
                    return
                if not self.wanted(fn):
                    continue
                f = Path(dp) / fn
                try:
                    s = f.stat()
                except OSError:
                    self.n_err += 1
                    continue
                if f.is_symlink() or not f.is_file():
                    continue
                self.scan_local(f, s.st_size, s.st_mtime, explicit=False)

    def walk_image(self, img: str, spec: str):
        sys.path.insert(0, str(ROOT / "tools"))
        from fslist import _lstat, _safe, open_filesystems  # noqa: E402

        fsid, path = spec.split(":", 1)
        pairs = open_filesystems(img)
        idx = int(fsid[2:])
        if idx >= len(pairs):
            raise SystemExit(f"{img} 里只有 {len(pairs)} 个文件系统（fs0…fs{len(pairs) - 1}），没有 {fsid}")
        fs = pairs[idx][0]
        try:
            top = fs.get(path or "/")
        except Exception as e:  # noqa: BLE001
            raise SystemExit(f"镜像里找不到 {spec}：{e}")
        cap = self.a.max_mb << 20 if self.a.max_mb else None

        def one(p, ent, s, explicit):
            size = getattr(s, "st_size", 0) or 0
            if not explicit and cap and size > cap:
                self.n_big += 1
                return
            try:
                with ent.open() as fh:
                    data = fh.read(size if explicit or not cap else min(size, cap))
            except Exception as e:  # noqa: BLE001
                self.n_err += 1
                if len(self.err_examples) < 5:
                    self.err_examples.append(f"{fsid}:{p}：{e}")
                return
            self.scan_data(f"{fsid}:{p}", p.rsplit("/", 1)[-1], data, size, getattr(s, "st_mtime", 0))

        if not _safe(top.is_dir):
            one(path, top, _safe(top.lstat) or None, True)
            return
        stack = [path.rstrip("/") or "/"]
        while stack:
            d = stack.pop()
            try:
                entries = list(fs.get(d).scandir())
            except Exception:  # noqa: BLE001
                self.n_err += 1
                continue
            subdirs = []
            for e in sorted(entries, key=lambda x: x.name):
                if time.time() > self.deadline:
                    self.truncated = True
                    return
                if e.name in (".", ".."):
                    continue
                p = (d.rstrip("/") + "/" + e.name) if d != "/" else "/" + e.name
                s = _lstat(e)
                mode = getattr(s, "st_mode", 0) or 0
                if st.S_ISLNK(mode) or _safe(e.is_symlink):
                    continue
                if st.S_ISDIR(mode) if mode else _safe(lambda: e.is_dir(follow_symlinks=False)):
                    subdirs.append(p)
                    continue
                if self.wanted(e.name):
                    g = getattr(e, "get", None)
                    ent = g() if callable(g) else e
                    one(p, ent, s, False)
            stack.extend(sorted(subdirs, reverse=True))


def parse(argv):
    import argparse

    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument("-h", "--help", action="store_true")
    ap.add_argument("-r", "--rules", action="append", default=[])
    ap.add_argument("--rule", action="append", default=[])
    ap.add_argument("--str", dest="strs", action="append", default=[])
    ap.add_argument("--hex", dest="hexes", action="append", default=[])
    ap.add_argument("--re", dest="regexes", action="append", default=[])
    ap.add_argument("--ext", default="")
    ap.add_argument("--max-mb", type=int, default=200)
    ap.add_argument("--show", type=int, default=3)
    ap.add_argument("--ctx", type=int, default=32)
    ap.add_argument("--tsv")
    ap.add_argument("--max-secs", type=int, default=900)
    ap.add_argument("--timeout", type=int, default=60)
    ap.add_argument("targets", nargs="*")
    a = ap.parse_args(argv)
    a.ext = {("." + x.strip().lstrip(".")).lower() for x in a.ext.split(",") if x.strip()}
    # 照 yara 命令行的习惯写成 “规则.yar 目标…” 也认
    if not (a.rules or a.rule or a.strs or a.hexes or a.regexes) and a.targets and Path(a.targets[0]).suffix.lower() in RULE_EXT:
        a.rules.append(a.targets.pop(0))
    return a


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    a = parse(sys.argv[1:])
    if a.help or not a.targets:
        print(__doc__)
        return 0 if a.help else 1
    ensure_dx("yara")
    inline = "\n".join(a.rule)
    legend = []
    if a.strs or a.hexes or a.regexes:
        src, legend = build_source(a.strs, a.hexes, a.regexes)
        inline = (inline + "\n" + src) if inline else src
    rules, desc, notes = compile_rules(a.rules, inline)
    t0 = time.time()
    img_mode = (len(a.targets) >= 2 and Path(a.targets[0]).is_file()
                and all(re.match(r"fs\d+:", x) for x in a.targets[1:]))
    print(f"== 规则：{desc}；目标：{' '.join(a.targets)}"
          + (f"；只扫 {','.join(sorted(a.ext))}" if a.ext else "")
          + (f"；目录里单个文件上限 {a.max_mb} MB" if a.max_mb else ""))
    for ident, what in legend:
        print(f"   {ident} = {what}")
    for n in notes:
        print(f"   ⚠ {n}")
    sc = Scanner(rules, a)
    if img_mode:
        sys.path.insert(0, str(ROOT / "tools"))
        from fslist import need_dissect  # noqa: E402

        need_dissect()
        import logging

        logging.disable(logging.WARNING)
        for spec in a.targets[1:]:
            sc.walk_image(a.targets[0], spec)
    else:
        for t in a.targets:
            p = Path(t)
            if p.is_dir():
                sc.walk_local(p)
            elif p.is_file():
                s = p.stat()
                sc.scan_local(p, s.st_size, s.st_mtime, explicit=True)
            elif re.match(r"fs\d+:", t):
                print(f"⚠ {t}：镜像里的路径要跟在镜像文件后面写：dx tools/yarascan.py … <镜像> \"{t}\"")
            else:
                print(f"⚠ 找不到：{t}")
    if a.tsv:
        with open(a.tsv, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("文件\t规则\t字符串\t偏移\t命中内容\t上下文\t大小\t修改(北京)\n")
            fh.writelines("\t".join(str(x).replace("\t", " ").replace("\n", " ") for x in r) + "\n" for r in sc.rows)
    secs = time.time() - t0
    print(f"\n== 扫了 {sc.n_files} 个文件（{sc.n_bytes / 2**20:.1f} MB），命中 {sc.hit_files} 个文件、{len(sc.hit_rules)} 条规则"
          + (f"；跳过 {sc.n_big} 个超过 {a.max_mb} MB 的（--max-mb 0 不限）" if sc.n_big else "")
          + (f"；{sc.n_timeout} 个文件扫描超时" if sc.n_timeout else "")
          + (f"；读失败 {sc.n_err} 个" if sc.n_err else "")
          + (f"；⚠ 超过 {a.max_secs} 秒上限，没扫完" if sc.truncated else "")
          + f"；用时 {secs:.1f} 秒")
    for e in sc.err_examples:
        print(f"   读失败：{e}")
    if a.tsv:
        print(f"表已写到 {a.tsv}（{len(sc.rows)} 行）")
    if not sc.hit_files:
        print("没有命中。要搜的内容在压缩包/Office 文档/E01 里的话先解开；中文用 --str，别在规则里直接写中文字符串。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
