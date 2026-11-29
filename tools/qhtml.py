#!/usr/bin/env python3
r"""把答题平台保存下来的网页（浏览器 Ctrl+S 存成 .html）转成题目文件（#### 题号（题型 分值）+ 题干 + 选项）。
只在 2025 美亚杯团体赛的答题页上实测过（264 题、342 分全部对上）。别的平台页面结构不同：
认出的题数不对、题号不连续、选择题没选项时不要用它，改成在网页上全选复制后 python tools/ask.py --load clip，或每批用 ask.py --paste。

用法（工作区根目录）：
  python tools/qhtml.py <保存的网页.html> [-o 题目.md]     只转换，不写 -o 就存到 tmp/ask/题目-网页.md
  python tools/ask.py --load <保存的网页.html>             转换 + 登记（等于再跑一次 wp.py q --load）
"""
import os
import re
import sys
from html.parser import HTMLParser

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HEAD = re.compile(r"^(\d{1,3})\s*[.．、]\s*[\[【]\s*([^\]】]{2,8})\s*[\]】]\s*$")
INPUT = re.compile(r"^\[input type=(\w+) value=([^\]]*)\](.*)$")
PTS = re.compile(r"[（(]\s*(\d+(?:\.\d+)?)\s*分\s*[）)]\s*$")
END_MARKS = ("标记本题",)
SKIP_LINES = {"保存"}


class _Text(HTMLParser):
    BLOCK = {"p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "section", "article", "table", "ul", "ol",
             "pre", "blockquote", "hr", "label", "option", "dt", "dd", "textarea"}
    SKIP = {"script", "style", "noscript", "template", "svg", "head"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out = []
        self.skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in self.SKIP:
            self.skip += 1
            return
        if self.skip:
            return
        d = dict(attrs)
        if tag in self.BLOCK:
            self.out.append("\n")
        if tag in ("td", "th"):
            self.out.append("\t")
        if tag == "img":
            self.out.append(f"[img alt={d.get('alt') or ''} src={str(d.get('src') or '')[:90]}]")
        if tag == "input":
            self.out.append(f"[input type={d.get('type')} value={str(d.get('value') or '')[:200]}]")

    def handle_endtag(self, tag):
        if tag in self.SKIP:
            if self.skip:
                self.skip -= 1
            return
        if not self.skip and tag in self.BLOCK:
            self.out.append("\n")

    def handle_data(self, data):
        if not self.skip:
            self.out.append(data)


def html_to_text(raw):
    enc = "utf-8"
    m = re.search(rb'charset=["\']?([\w-]+)', raw[:4000], re.I)
    if m:
        enc = m.group(1).decode("ascii", "replace")
    try:
        text = raw.decode(enc, "replace")
    except LookupError:
        text = raw.decode("utf-8", "replace")
    p = _Text()
    p.feed(text)
    out = "".join(p.out).replace("\xa0", " ").replace("\r", "")
    out = re.sub(r"[ \t]+\n", "\n", out)
    return re.sub(r"\n{3,}", "\n\n", out)


def parse_questions(text):
    lines = text.split("\n")
    title = next((ln.strip() for ln in lines if "取证" in ln and ("大赛" in ln or "比赛" in ln or "杯" in ln)), "")
    idx = [i for i, ln in enumerate(lines) if HEAD.match(ln.strip())]
    qs = []
    for n, i in enumerate(idx):
        m = HEAD.match(lines[i].strip())
        body = lines[i + 1: idx[n + 1] if n + 1 < len(idx) else len(lines)]
        stem, opts, cur, imgs, seen_input = [], [], None, [], False
        for ln in body:
            s = ln.strip()
            if not s:
                continue
            if s.endswith(END_MARKS):
                break
            if s in SKIP_LINES:
                cur = None
                continue
            mi = INPUT.match(s)
            if mi:
                seen_input = True
                kind, val, rest = mi.group(1), mi.group(2), mi.group(3).strip()
                if kind in ("radio", "checkbox"):
                    letter = rest.rstrip(".． ") or (val if len(val) == 1 else "?")
                    cur = {"letter": letter[:1] if letter else "?", "text": letter[2:].strip() if len(letter) > 2 else ""}
                    opts.append(cur)
                else:
                    cur = None
                continue
            if s.startswith("[img "):
                imgs.append(s[:120])
                continue
            if cur is not None:
                cur["text"] = (cur["text"] + " " + s).strip()
            elif not seen_input:
                stem.append(s)
        text_ = "\n".join(stem)
        pm = PTS.search(text_)
        pts = pm.group(1) if pm else ""
        if pm:
            text_ = text_[:pm.start()].rstrip()
        qs.append({"id": int(m.group(1)), "type": m.group(2).strip(), "points": pts, "stem": text_, "options": opts, "imgs": imgs})
    return qs, title


def text_to_md(text):
    """网页上全选复制（Ctrl+A、Ctrl+C）下来的纯文本 → 题目文件。
    只认单独占一行的“12. [单选题]”这种题头；认不出 3 个以上就返回 ("", 0)，由调用方换别的办法。"""
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    idx = [i for i, ln in enumerate(lines) if HEAD.match(ln.strip())]
    if len(idx) < 3:
        return "", 0
    out = []
    for n, i in enumerate(idx):
        m = HEAD.match(lines[i].strip())
        keep = []
        for ln in lines[i + 1: idx[n + 1] if n + 1 < len(idx) else len(lines)]:
            s = ln.strip()
            if not s or s in SKIP_LINES:
                continue
            if s.endswith(END_MARKS):
                break
            keep.append(("　" + s) if s.startswith("#") else s)
        out.append(f"#### {m.group(1)}（{m.group(2).strip()}）\n" + "\n".join(keep))
    return "\n\n".join(out) + "\n", len(idx)


def q_md(q):
    head = f"#### {q['id']}（{q['type']}" + (f" {q['points']} 分" if q["points"] else "") + "）"
    out = [head]
    out += [("　" + ln) if ln.lstrip().startswith("#") else ln for ln in q["stem"].split("\n")]
    out += [f"{o['letter']}. {o['text']}" for o in q["options"]]
    if q["imgs"]:
        out.append(f"（这题网页上带 {len(q['imgs'])} 张图，图的内容没法转成文字，要看原网页）")
    return "\n".join(out)


def to_md(qs, title=""):
    total = sum(float(q["points"]) for q in qs if q["points"])
    head = f"# {title or '题目'}（{len(qs)} 题" + (f"，{total:g} 分" if total else "") + "）"
    return head + "\n\n" + "\n\n".join(q_md(q) for q in qs) + "\n"


def diagnose(qs):
    """转换结果靠不靠得住：返回 (能用吗, 说明行)。"""
    if not qs:
        return False, ["没认出题目：这个网页的结构和实测过的平台不一样。"]
    ids = [q["id"] for q in qs]
    notes = [f"认出 {len(qs)} 题，题号 {min(ids)}–{max(ids)}"
             + (f"，共 {sum(float(q['points']) for q in qs if q['points']):g} 分" if any(q["points"] for q in qs) else "，没认出分值")]
    ok = True
    miss = sorted(set(range(min(ids), max(ids) + 1)) - set(ids))
    dup = sorted({i for i in ids if ids.count(i) > 1})
    if miss:
        ok = False
        notes.append("题号不连续，缺：" + "、".join(map(str, miss[:30])))
    if dup:
        ok = False
        notes.append("题号重复：" + "、".join(map(str, dup[:30])))
    kinds = {}
    for q in qs:
        kinds[q["type"]] = kinds.get(q["type"], 0) + 1
    notes.append("题型：" + "，".join(f"{k} {v}" for k, v in kinds.items()))
    noopt = [q["id"] for q in qs if ("选" in q["type"] or "判断" in q["type"]) and len(q["options"]) < 2]
    if noopt:
        ok = False
        notes.append("这些选择/判断题没认出选项：" + "、".join(map(str, noopt[:30])))
    empty = [q["id"] for q in qs if len(q["stem"]) < 4]
    if empty:
        ok = False
        notes.append("这些题的题干是空的：" + "、".join(map(str, empty[:30])))
    imgs = [q["id"] for q in qs if q["imgs"]]
    if imgs:
        notes.append("带图的题（图要看原网页）：" + "、".join(map(str, imgs[:40])))
    return ok, notes


def convert(path):
    with open(path, "rb") as f:
        raw = f.read()
    qs, title = parse_questions(html_to_text(raw))
    ok, notes = diagnose(qs)
    return qs, title, ok, notes


def main():
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    args = [x for x in sys.argv[1:]]
    if not args or args[0] in ("-h", "--help"):
        raise SystemExit(__doc__)
    src = args[0]
    out = args[args.index("-o") + 1] if "-o" in args and args.index("-o") + 1 < len(args) else os.path.join(ROOT, "tmp", "ask", "题目-网页.md")
    if not os.path.exists(src):
        raise SystemExit(f"找不到 {src}")
    qs, title, ok, notes = convert(src)
    print("\n".join(notes))
    if not qs:
        raise SystemExit(1)
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write(to_md(qs, title))
    print(f"已写 {out}" + ("" if ok else "　⚠ 上面有对不上的地方，先打开这个文件核对，别直接用"))
    print(f"登记：python tools/wp.py q --load \"{out}\"")


if __name__ == "__main__":
    main()
