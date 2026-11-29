#!/usr/bin/env python3
r"""cs = case search：一条命令搜遍 case/ 里所有已提取的结果，按来源分组、只回最相关的几行。

用法（bash 里直接 cs …；PowerShell 里 python tools/cs.py …）：
  cs 关键词 [关键词2 …]        几个词是"或"的关系；默认不分大小写、按字面匹配。几个词时先列各词的命中数；
                               一个常见词（exe、txt）的命中是别的词的 10 倍以上、会把它们挤出每组前 n 条时，只列别的词的命中
                               （--all 照全列）
     -e 编号     只搜某块检材（编号的一部分即可，如 -e 手机、-e PC；火眼的结果算在 火眼）
     -n 8        每组最多显示几条（默认 8）；--all 全显示
     -r          把关键词当正则；-s 区分大小写
     --exact     只按你写的字搜。默认简体、繁体、港式异体一起搜（银行 也命中 銀行，帐户/賬戶/帳戶 互通），
                 并补上常见的港式说法（短信→短訊、登录→登入、文件→檔案、账户→戶口，表在 tools/zhvar.py）；-r 时不做
     --raw       另外在火眼挂载出来的原始分区里找"内容里含这个词的文件"（rg，限时 90 秒）
搜的范围：
  解析结果  win/facts.md 和 *.tsv、linux/、usb/、ALEAPP 的 _TSV Exports、火眼解析 CSV（case/火眼/）、美亚导出（case/美亚/）
  文件名    case/<编号>/files.tsv（全盘文件清单：路径、大小、时间）
  小文本    case/<编号>/smalltext.txt（配置、shared_prefs、txt/json/xml 等小文件的全文）
命中表格行时会先给出列名，方便直接读出答案。
"""
import argparse
import csv
import io
import os
import re
import subprocess
import sys
import time
from pathlib import Path

try:  # 简繁体互搜；这个模块出任何问题都退回按字面搜
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import zhvar
except Exception:  # noqa: BLE001
    zhvar = None

ROOT = Path(__file__).resolve().parent.parent
CASE = ROOT / "case"
RG = ROOT / "tools" / "bin" / "rg.exe"
TEXT_EXT = {".md", ".tsv", ".txt", ".csv", ".json", ".xml", ".conf", ".cfg", ".ini", ".log", ".yml", ".yaml", ".sh", ".py",
            ".php", ".js", ".sql", ".properties", ".env", ".service", ".rules", ".list", ".history", ""}
SKIP_FILES = {"prep.log", "hash.log", "files.tsv", "smalltext.txt", "使用说明.md", "index.html"}
SKIP_DIRS = {"data", "media", "_HTML", "_Timeline", "__pycache__", "script_logs", "Lava"}
LINE_W = 170


def snip(line: str, rx, width=LINE_W) -> str:
    line = " ".join(line.replace("\t", " | ").split())
    if len(line) <= width:
        return line
    m = rx.search(line)
    c = m.start() if m else 0
    a = max(0, c - width // 3)
    b = min(len(line), a + width)
    return ("…" if a else "") + line[a:b] + ("…" if b < len(line) else "")


def newest_leapp(dirpath: Path):
    """同一块检材跑过几次 ALEAPP/iLEAPP 时只搜最新的一次。"""
    runs = sorted([d for d in dirpath.iterdir() if d.is_dir() and re.match(r"[ai]leapp-\d", d.name)], key=lambda d: d.name)
    return set(d.name for d in runs[:-1])


def text_files(base: Path):
    old = newest_leapp(base) if base.is_dir() else set()
    for dp, dns, fns in os.walk(base):
        rel_depth = len(Path(dp).relative_to(base).parts)
        if rel_depth == 0:
            dns[:] = [d for d in dns if d not in old]
        dns[:] = [d for d in dns if d not in SKIP_DIRS and not d.endswith(".lava")]
        for fn in fns:
            if fn in SKIP_FILES or re.match(r"[ai]leapp-.*\.log$", fn):
                continue
            p = Path(dp) / fn
            if p.suffix.lower() not in TEXT_EXT:
                continue
            try:
                if p.stat().st_size > 200 * 2**20:
                    continue
            except OSError:
                continue
            yield p


def read_text(p: Path) -> str:
    raw = p.read_bytes()
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16", "replace")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("gbk", "replace")


def header_of(p: Path, first_lines):
    if p.suffix.lower() not in (".tsv", ".csv"):
        return ""
    for ln in first_lines:
        if ln.startswith("#") or not ln.strip():
            continue
        if p.suffix.lower() == ".csv":
            try:
                cols = next(csv.reader(io.StringIO(ln)))
            except (csv.Error, StopIteration):
                return ""
            return " | ".join(c.strip() for c in cols)
        return ln.replace("\t", " | ")
    return ""


def search_tables(base: Path, rx, cap, label_root: Path, tally=None):
    groups = []  # (file label, header, [(lineno, snippet)])
    total = 0
    for p in text_files(base):
        try:
            text = read_text(p)
        except OSError:
            continue
        if not rx.search(text):
            continue
        lines = text.splitlines()
        hits = []
        for i, ln in enumerate(lines):
            if rx.search(ln):
                hits.append((i + 1, snip(ln, rx)))
                if tally:
                    tally(ln)
        if not hits:
            continue
        total += len(hits)
        groups.append((p.relative_to(label_root).as_posix(), header_of(p, lines[:5]), hits))
    groups.sort(key=lambda g: (-len(g[2]) if len(g[2]) < 50 else 0, g[0]))
    return total, groups


def search_files_tsv(p: Path, rx, tally=None):
    hits = []
    with open(p, encoding="utf-8", errors="replace") as fh:
        for ln in fh:
            if ln.startswith("#"):
                continue
            parts = ln.rstrip("\n").split("\t")
            if len(parts) < 5 or not rx.search(parts[1]):
                continue
            if tally:
                tally(parts[1])
            kind = {"d": "目录", "l": "链接"}.get(parts[2], "")
            size = "" if parts[2] != "f" else f"{int(parts[3]):,} B" if parts[3].isdigit() else parts[3]
            hits.append(f"{parts[0]}:{parts[1]}  {kind}{size}  修改 {parts[4] or '-'}  创建 {parts[7] if len(parts) > 7 and parts[7] else '-'}")
    return hits


def search_smalltext(p: Path, rx, tally=None):
    hits = []
    cur, n = "?", 0
    with open(p, encoding="utf-8", errors="replace") as fh:
        for ln in fh:
            if ln.startswith("==== "):
                cur = ln[5:].split(" | ", 1)[0]
                n = 0
                if rx.search(cur):
                    hits.append((cur, 0, "（文件名命中）"))
                    if tally:
                        tally(cur)
                continue
            n += 1
            if rx.search(ln):
                hits.append((cur, n, snip(ln, rx)))
                if tally:
                    tally(ln)
    return hits


def raw_search(words, regex, icase, cap):
    mt = CASE / "火眼" / "mounts.tsv"
    if not mt.exists():
        return ["没有火眼挂载记录（case/火眼/mounts.tsv）。镜像原始内容请用 dx tools/fslist.py cat/cp，或 WSL 的 TSK。"]
    roots = []
    for ln in mt.read_text(encoding="utf-8").splitlines()[1:]:
        parts = ln.split("\t")
        if len(parts) >= 3 and Path(parts[2]).exists():
            roots.append(parts[2])
    if not roots:
        return ["火眼挂载目录不存在了（火眼关了或案件换了）：先打开火眼里的案件。"]
    cmd = [str(RG), "-l", "-a", "--max-filesize", "200M", "--no-messages"]
    cmd += ([] if regex else ["-F"]) + (["-i"] if icase else [])
    for w in words:
        cmd += ["-e", w]
    out = []
    t0 = time.time()
    for r in roots:
        try:
            res = subprocess.run(cmd + [r], capture_output=True, timeout=max(5, 90 - (time.time() - t0)))
            out += [x for x in res.stdout.decode("utf-8", "replace").splitlines() if x.strip()]
        except subprocess.TimeoutExpired as e:
            got = (e.stdout or b"").decode("utf-8", "replace").splitlines()
            out += got + [f"[{r} 超过时限，结果不全]"]
            break
    return out


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description="搜遍 case/ 里所有已提取的结果")
    ap.add_argument("words", nargs="+")
    ap.add_argument("-e", dest="ev", default="")
    ap.add_argument("-n", type=int, default=8)
    ap.add_argument("--all", action="store_true")
    ap.add_argument("-r", dest="regex", action="store_true")
    ap.add_argument("-s", dest="case_sens", action="store_true")
    ap.add_argument("--raw", action="store_true")
    ap.add_argument("--exact", action="store_true")
    a = ap.parse_args()
    cap = 10**6 if a.all else a.n
    try:
        rx, pats, zh_note = build_rx(a.words, a)
    except re.error as e:
        print(f"正则写错了：{e}")
        return 2
    if not CASE.is_dir():
        print("case/ 不存在：还没有跑 prep。")
        return 1
    t0 = time.time()
    bases = sorted([d for d in CASE.iterdir() if d.is_dir() and not d.name.startswith(".")],
                   key=lambda d: (d.name in ("火眼", "美亚"), d.name))
    if a.ev:
        bases = [d for d in bases if a.ev.lower() in d.name.lower()]
    budget_lines = 10**6 if a.all else 60
    # 几个词是"或"：一个常见词（exe、txt、微信）的命中能有几万处，把稀有词的几条挤出每组前 n 条。
    # 数证杯 2025 第 57 题 pi 搜 DecryptionTool 时带了 exe，结果全是别的 exe，以为检材里没有。每个词各数一遍命中，
    # 一个词把别的词淹没了，就先只列别的词的命中。
    counts, wrx = {}, []
    for w in dict.fromkeys(a.words):
        try:
            wrx.append((w, build_rx([w], a)[0]))
        except re.error:  # -r 时单个词可能不成正则（"(a" "b)" 合起来才对），这个词不单独数
            pass
    tally = None
    if len(wrx) > 1:
        counts = {w: 0 for w, _ in wrx}

        def tally(s):
            for w, r in wrx:
                if r.search(s):
                    counts[w] += 1

    summary, out = collect(bases, rx, cap, tally)
    head = f"cs {' '.join(a.words)}：{'；'.join(summary) or '没有可搜的检材目录'}（{time.time() - t0:.1f} 秒{zh_note}）"
    print(head)
    if counts:
        print("各词命中：" + "｜".join(f"{w} {n:,}" for w, n in counts.items()) + "（一行里有几个词的各算一次）")
        top = max(counts, key=counts.get)
        rare = [w for w in counts if w != top and counts[w]]
        if (not a.all and rare and counts[top] >= max(DOM_MIN, 5 * cap)
                and all(counts[w] * DOM_RATIO <= counts[top] for w in counts if w != top)):
            print(f"⚠ 「{top}」一个词就有 {counts[top]:,} 处命中，会把别的词挤出每组的前 {cap} 条。下面只列 {'、'.join(rare)} 的命中；"
                  f"「{top}」的单独 cs {top}（加 -e 编号 缩小范围）")
            _, out = collect(bases, build_rx(rare, a)[0], cap)
    if len(out) > budget_lines:
        print("\n".join(out[:budget_lines]))
        print(f"…输出已截到 {budget_lines} 行：加 -e 编号 缩小范围，或换更具体的词")
    elif out:
        print("\n".join(out))
    else:
        print("case/ 里没有命中。下一步：换同义词/英文/拼音再 cs 一次；或 cs 关键词 --raw 搜火眼挂载的原始文件；"
              "或查火眼 ges grep / 美亚 MCP。")
    if a.raw:
        r = raw_search(pats or a.words, a.regex or bool(pats), not a.case_sens, cap)
        print(f"■ 原始文件（火眼挂载，rg）{len(r)} 个文件含此内容")
        print("\n".join(f"    {x}" for x in r[: max(cap * 3, 20)]))
        if len(r) > max(cap * 3, 20):
            print(f"    …还有 {len(r) - max(cap * 3, 20)} 个")
    return 0


DOM_MIN = 50   # 一个词至少这么多处命中（而且不少于每组条数的 5 倍）、又是别的每个词的 DOM_RATIO 倍以上，才算把别的词淹没了
DOM_RATIO = 10


def build_rx(words, a):
    """几个词合成一个"或"的正则 → (rx, 给 --raw 的 rg 用的写法, 简繁体说明)。正则写错抛 re.error。"""
    if zhvar and not a.regex and not a.exact:
        try:  # 默认：简繁体、港式异体一起搜，再补常见的港式说法
            zwords, added, folded = zhvar.expand(words)
            rx = re.compile(zhvar.search_regex(zwords, not a.case_sens))
            if folded or added:
                note = "；简繁体一起搜" + (f"，另加港式说法 {'、'.join(added)}" if added else "") + "，只搜原字加 --exact"
                return rx, [zhvar.fold_pattern(w) for w in zwords], note
            return rx, None, ""
        except Exception:  # noqa: BLE001
            pass
    return re.compile("|".join(w if a.regex else re.escape(w) for w in words), 0 if a.case_sens else re.I), None, ""


def collect(bases, rx, cap, tally=None):
    """在各检材目录里搜 rx → (每块检材一句的汇总, 输出行)。tally(行) 给每个命中的行各调一次（数各词的命中用）。"""
    out = []
    summary = []
    for b in bases:
        sec = []
        n_tab, groups = search_tables(b, rx, cap, CASE, tally)
        ft = b / "files.tsv"
        fhits = search_files_tsv(ft, rx, tally) if ft.exists() else []
        stp = b / "smalltext.txt"
        shits = search_smalltext(stp, rx, tally) if stp.exists() else []
        if not (n_tab or fhits or shits):
            summary.append(f"{b.name} 0")
            continue
        parts = []
        if n_tab:
            parts.append(f"解析 {n_tab}")
            sec.append(f"  [解析结果] {n_tab} 处，{len(groups)} 个文件")
            shown = 0
            for label, head, hits in groups:
                if shown >= cap:
                    sec.append(f"    …还有 {len(groups) - groups.index((label, head, hits))} 个文件有命中（--all 看全）")
                    break
                sec.append(f"    {label}（{len(hits)} 行）" + (f"  列：{snip(head, rx, 150)}" if head else ""))
                for ln, s in hits[: max(1, cap - shown)]:
                    sec.append(f"      {ln}: {s}")
                    shown += 1
                    if shown >= cap:
                        break
                if len(hits) > cap:
                    sec.append(f"      …本文件还有 {len(hits) - min(len(hits), cap)} 行（grep -n 看全）")
        if fhits:
            parts.append(f"文件名 {len(fhits)}")
            sec.append(f"  [文件名] {len(fhits)} 个（case/{b.name}/files.tsv）")
            sec += [f"    {h}" for h in fhits[:cap]]
            if len(fhits) > cap:
                sec.append(f"    …还有 {len(fhits) - cap} 个：grep -i 关键词 case/{b.name}/files.tsv")
        if shits:
            files = {}
            for f, n, s in shits:
                files.setdefault(f, []).append((n, s))
            parts.append(f"小文本 {len(shits)}")
            sec.append(f"  [小文本] {len(shits)} 处，{len(files)} 个文件（case/{b.name}/smalltext.txt）")
            for i, (f, hs) in enumerate(files.items()):
                if i >= cap:
                    sec.append(f"    …还有 {len(files) - cap} 个文件")
                    break
                sec.append(f"    {f}")
                for n, s in hs[:3]:
                    sec.append(f"      {n}: {s}" if n else f"      {s}")
                if len(hs) > 3:
                    sec.append(f"      …本文件还有 {len(hs) - 3} 处")
        summary.append(f"{b.name} {'、'.join(parts)}")
        out.append(f"■ {b.name}")
        out += sec
    return summary, out


if __name__ == "__main__":
    sys.exit(main())
