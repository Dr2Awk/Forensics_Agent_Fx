#!/usr/bin/env python3
r"""知识库检索：一条命令同时搜 kb/wiki（DigiForensics-Wiki 取证知识，已去掉法律标准）、kb/notes（自己记的方法笔记）
和 .pi/skills/（本工作区的技能和参考）。遇到不熟的痕迹、App、格式、时间戳、面板、日志，先搜这里，再动手。

  python tools/kb.py 关键词 [词2 …]          最相关的几段（默认 6 段），每段给出处和命中的行
  python tools/kb.py 关键词 -n 10             多给几段
  python tools/kb.py 关键词 --src skills      只搜一处（wiki / notes / skills / all）
  python tools/kb.py --show <段编号>           打印一整段（段编号在每条结果的方括号里）

kb/notes/ 下的 *.md 按 #～### 标题分段，放进去就能搜到，不用建索引。wiki 换新版用 tools/kb_wiki_import.py。

例：kb.py 宝塔 面板 日志 ；kb.py BitLocker 恢复密钥 ；kb.py VeraCrypt ；kb.py RustDesk
中文按两字切词，英文按词；整个关键词原样出现的段排前面。段里缺了某个关键词会标〔缺：词〕，全都缺词时多半是知识库里没有这块。
kb/ERRATA.md 里记了 wiki 已知的错，命中相关页面时会附上。
"""
import argparse
import json
import math
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KB = ROOT / "kb"
SKILLS = ROOT / ".pi" / "skills"
NOTES = KB / "notes"
OUT_MAX = 5500  # 守卫把超过 6000 字的工具输出截断，留点余量
WORD_RE = re.compile(r"[a-z0-9][a-z0-9_.\-]*[a-z0-9]|[a-z0-9]")
CJK_RE = re.compile(r"[一-鿿]+")


def load_wiki():
    rows = []
    p = KB / "chunks.jsonl"
    if not p.exists():
        return rows
    with open(p, encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            h = r.get("heading") or ""
            rows.append({"id": f"w{r['chunk_id']}", "src": "wiki", "path": f"kb/wiki/{r['path']}", "rel": r["path"],
                         "title": r.get("title") or "", "heading": "" if h == "None" else h, "text": r.get("text") or ""})
    return rows


def md_rows(files, prefix, src, title_of):
    """按 #～### 标题把 Markdown 切成段（技能和 kb/notes 共用）。"""
    rows = []
    for p in files:
        try:
            text = p.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            continue
        rel = p.relative_to(ROOT).as_posix()
        for part in re.split(r"(?m)^(?=#{1,3} )", text):
            if not part.strip():
                continue
            head = part.splitlines()[0].lstrip("# ").strip() if part.startswith("#") else ""
            rows.append({"id": f"{prefix}{len(rows)}", "src": src, "path": rel, "rel": rel, "title": title_of(p),
                         "heading": head, "text": part})
    return rows


def load_skills():
    if not SKILLS.is_dir():
        return []
    return md_rows(sorted(SKILLS.rglob("*.md")), "s", "skills", lambda p: f"技能 {p.relative_to(SKILLS).parts[0]}")


def load_notes():
    if not NOTES.is_dir():
        return []
    return md_rows(sorted(NOTES.rglob("*.md")), "n", "notes", lambda p: f"笔记 {p.stem}")


def load_errata():
    out = {}
    p = KB / "ERRATA.md"
    if not p.exists():
        return out
    cur = None
    for line in p.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^- `([^`]+)` — (.*)", line)
        if m:
            cur = m.group(1)
            out[cur] = [m.group(2)]
        elif cur and line.startswith("  "):
            out[cur].append(line.strip())
        else:
            cur = None
    return out


def terms_of(q):
    q = q.lower()
    out = WORD_RE.findall(q)
    for run in CJK_RE.findall(q):
        out += [run] if len(run) <= 2 else [run[i:i + 2] for i in range(len(run) - 1)]
    return out


def search(rows, words, n):
    terms = []
    for w in words:
        for t in terms_of(w):
            if t not in terms:
                terms.append(t)
    phrases = [w.lower() for w in words if w.strip()]
    if not terms:
        return []
    low = [r["text"].lower() for r in rows]
    heads = [f"{r['title']} {r['heading']}".lower() for r in rows]
    N = len(rows)
    avg = sum(len(t) for t in low) / max(N, 1)
    tf = {t: [x.count(t) for x in low] for t in terms}
    idf = {t: math.log(1 + (N - sum(1 for c in tf[t] if c) + 0.5) / (sum(1 for c in tf[t] if c) + 0.5)) for t in terms}
    k1, b = 1.2, 0.75
    scored = []
    for i in range(N):
        s = 0.0
        dl = len(low[i]) / avg
        for t in terms:
            c = tf[t][i]
            if c:
                s += idf[t] * c * (k1 + 1) / (c + k1 * (1 - b + b * dl))
        if not s:
            continue
        for ph in phrases:
            if ph in low[i]:
                s += 2.0
            if ph in heads[i]:
                s += 1.5
        scored.append((s, i))
    scored.sort(reverse=True)
    return [(s, rows[i]) for s, i in scored[:n]]


def snippet(text, words, max_lines=10):
    keys = [w.lower() for w in words] + [t for w in words for t in terms_of(w) if len(t) >= 2]
    lines = [x for x in text.splitlines() if x.strip()]
    hit = [x for x in lines if any(k in x.lower() for k in keys)]
    pick = hit[:max_lines] or lines[:4]
    return [x.strip()[:220] for x in pick]


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass
    ap = argparse.ArgumentParser(description="知识库检索（kb/wiki + kb/notes + .pi/skills/）")
    ap.add_argument("words", nargs="*")
    ap.add_argument("-n", type=int, default=6)
    ap.add_argument("--src", choices=("all", "wiki", "notes", "skills"), default="all")
    ap.add_argument("--show", default="")
    a = ap.parse_args()
    rows = ((load_wiki() if a.src in ("all", "wiki") else []) + (load_notes() if a.src in ("all", "notes") else [])
            + (load_skills() if a.src in ("all", "skills") else []))
    if not rows:
        print("知识库是空的：kb/chunks.jsonl、kb/notes/ 和 .pi/skills/ 都没找到。")
        return 1
    errata = load_errata()
    if a.show:
        r = next((x for x in rows if x["id"] == a.show), None)
        if not r:
            print(f"没有段 {a.show}（段编号形如 w123-4、n3 或 s56，见搜索结果方括号）")
            return 1
        print(f"# {r['title']} › {r['heading']}  （{r['path']}）\n")
        print(r["text"][:12000] + ("\n…（太长，后面略；直接读原文件）" if len(r["text"]) > 12000 else ""))
        if r["rel"] in errata:
            print("\n⚠ 本页已知错误（kb/ERRATA.md）：" + " ".join(errata[r["rel"]]))
        return 0
    if not a.words:
        print(__doc__)
        return 1
    res = search(rows, a.words, a.n)
    if not res:
        print(f"没有命中（搜了 {len(rows)} 段）。换同义词再试：中文名 / 英文名 / 包名 / 文件名 / 表名。")
        return 0
    out = []
    words = [w for w in a.words if w.strip()]
    misses = []
    for s, r in res:
        hay = f"{r['title']} {r['heading']} {r['text']}".lower()
        misses.append([w for w in words if w.lower() not in hay])
    if words and all(misses):
        out.append(f"⚠ 没有哪一段同时含有全部关键词（{' '.join(words)}），下面只是部分命中，多半不相关："
                   f"知识库里可能没有这块。换个叫法（英文名、包名、文件名）再搜一次；还没有就按技能里的通用方法直接查检材。")
    for (s, r), miss in zip(res, misses):
        head = f"## [{r['id']}] {r['title']}" + (f" › {r['heading']}" if r["heading"] else "") + f"  （{r['path']}，{s:.1f}）"
        if miss:
            head += f"  〔缺：{'、'.join(miss)}〕"
        block = [head] + [f"  {x}" for x in snippet(r["text"], a.words)]
        if r["rel"] in errata:
            block.append("  ⚠ 本页已知错误（kb/ERRATA.md）：" + " ".join(errata[r["rel"]])[:400])
        out.append("\n".join(block))
    text = "\n\n".join(out)
    if len(text) > OUT_MAX:
        text = text[:OUT_MAX] + "\n…（结果太长截断了；少给几个词或 -n 调小）"
    print(text)
    print(f"\n看整段：python tools/kb.py --show <方括号里的编号>；原文件路径在每条末尾。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
