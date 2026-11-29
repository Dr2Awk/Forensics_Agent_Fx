#!/usr/bin/env python3
r"""把几道题拼成发给 pi 的一条消息，放进剪贴板；到 pi 窗口里粘贴、回车。题目原文一个字不改。
写法和为什么这样写见工作区根目录的《比赛发题手册.md》。

用法（工作区根目录；也可以用根目录的 ask.cmd，例如 ask 12-19 --ev COM-01）：
  python tools/ask.py 12-19 --ev COM-01                    题号照 case/题目.md（先 python tools/wp.py q --load <题目.md> 登记）
  python tools/ask.py 3.28-3.33,3.35 --ev COM-01 --aka "张三的办公电脑，题干里叫 Computer01.e01"
  python tools/ask.py --paste --ev FC-01                   题目从剪贴板来：在答题网页上选中这几道题、Ctrl+C，再跑这条
  python tools/ask.py 178-189 --ev VTM-1,VTM-2,FC-01       几块检材一起（题干写“所有手机”“所有参赛材料”）
  python tools/ask.py 44 --ev WKH-02 --full                详答（写 WP），只给一两道难题用
  python tools/ask.py --list                               列出案件地图里的检材编号
  python tools/ask.py --load <题目.md|.txt|保存的网页.html|clip>   登记整张卷子（clip = 在答题网页上 Ctrl+A、Ctrl+C 之后从剪贴板取）
选项：
  --ev 编号[,编号…]   检材编号，照抄 case/MAP.md 里 “### 编号：” 的写法（必填）。
                     prep 不处理的检材（抓包文件等）没有编号，直接写文件路径：--ev "E:\检材\traffic.pcapng"
  --aka "说明"        补一句这块检材是谁的什么设备、题干里叫什么名字（题干的文件名和盘上不一样时一定要写）
  --limit N           限时分钟；不写就按题数给：1-4 题 6，5-6 题 8，7-9 题 10，10 题以上 12（逆向、隐写这类难题自己写 12-15）
  --full              详答（[限时N]，会写 WP）；默认快答（[快答][限时N]，每题三行）
  --note "一句话"      额外交代（例如“材料这次没有，选择题选最可能的一项”）
  --paste             不用题号，题目原文从剪贴板取
  --no-map            不贴案件地图里的条目
  --no-clip           不放剪贴板
  --show              把整条消息打印出来（默认只打印摘要）
消息同时存到 tmp/ask/<题号>.txt。
"""
import argparse
import os
import re
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
MAP = os.path.join(ROOT, "case", "MAP.md")
SEC_MAX, LINE_MAX, TOOL_LINE_MAX = 3400, 430, 1100
CF_UNICODETEXT, GMEM_MOVEABLE = 13, 0x0002


def _clip_api():
    import ctypes
    from ctypes import wintypes
    u32 = ctypes.WinDLL("user32", use_last_error=True)
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    u32.OpenClipboard.argtypes = [wintypes.HWND]
    u32.OpenClipboard.restype = wintypes.BOOL
    u32.GetClipboardData.argtypes = [wintypes.UINT]
    u32.GetClipboardData.restype = wintypes.HANDLE
    u32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
    u32.SetClipboardData.restype = wintypes.HANDLE
    k32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
    k32.GlobalAlloc.restype = wintypes.HGLOBAL
    k32.GlobalLock.argtypes = [wintypes.HGLOBAL]
    k32.GlobalLock.restype = wintypes.LPVOID
    k32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
    for _ in range(20):  # 别的程序正占着剪贴板时等一下
        if u32.OpenClipboard(None):
            return ctypes, u32, k32
        time.sleep(0.05)
    return None


def clip_get():
    """剪贴板里的文字；没有文字或读不了就返回空串。"""
    try:
        api = _clip_api()
        if not api:
            return ""
        ctypes, u32, k32 = api
        try:
            h = u32.GetClipboardData(CF_UNICODETEXT)
            if not h:
                return ""
            p = k32.GlobalLock(h)
            if not p:
                return ""
            try:
                return ctypes.wstring_at(p)
            finally:
                k32.GlobalUnlock(h)
        finally:
            u32.CloseClipboard()
    except Exception:
        return ""


def clip_set(text):
    try:
        api = _clip_api()
        if not api:
            return False
        ctypes, u32, k32 = api
        try:
            data = text.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-16-le") + b"\x00\x00"
            u32.EmptyClipboard()
            h = k32.GlobalAlloc(GMEM_MOVEABLE, len(data))
            if not h:
                return False
            p = k32.GlobalLock(h)
            if not p:
                return False
            ctypes.memmove(p, data, len(data))
            k32.GlobalUnlock(h)
            return bool(u32.SetClipboardData(CF_UNICODETEXT, h))
        finally:
            u32.CloseClipboard()
    except Exception:
        return False


def parse_ids(specs, known):
    """'131-138'、'3.28-3.33,3.35'、'44' → 题号列表（区间照数字展开，题目文件里没有的题号报出来）。"""
    out = []
    for spec in specs:
        for part in re.split(r"[,，\s]+", spec.strip()):
            if not part:
                continue
            m = re.fullmatch(r"(\d+(?:\.\d+)?)\s*[-~—–]\s*(\d+(?:\.\d+)?)", part)
            if not m:
                out.append(part.rstrip("."))
                continue
            a, b = m.group(1), m.group(2)
            if "." in a or "." in b:
                pa, _, na = a.rpartition(".")
                pb, _, nb = b.rpartition(".")
                pb = pb or pa  # 3.28-33 这种写法
                if pa != pb:
                    raise SystemExit(f"区间 {part} 跨了大题，分开写（如 3.28-3.40,4.1-4.5）")
                out += [f"{pa}.{i}" for i in range(int(na), int(nb) + 1)]
            else:
                out += [str(i) for i in range(int(a), int(b) + 1)]
    miss = [q for q in out if q not in known]
    if miss:
        raise SystemExit("题目文件里没有这些题号：" + "、".join(miss) + "（python tools/wp.py q --list 看全部）")
    seen, uniq = set(), []
    for q in out:
        if q not in seen:
            seen.add(q)
            uniq.append(q)
    return uniq


def map_parts():
    try:
        with open(MAP, encoding="utf-8", errors="replace") as f:
            txt = f.read()
    except OSError:
        return []
    return re.split(r"(?m)^(?=### )", txt)


def map_ids():
    out = []
    for part in map_parts():
        m = re.match(r"### ([^：:\n]+)[：:]([^\n]*)", part)
        if m and not part.startswith(("### 火眼证据分析", "### 超级取证大师", "### 虚拟币地址")):
            out.append((m.group(1).strip(), m.group(2).strip()))
    return out


def map_sections(want):
    """这几块检材在地图里的条目 + 火眼/美亚两段里提到它们的行。
    守卫只给 pi 附地图开头的一截，排在后面的检材 pi 看不到，所以贴进消息。"""
    secs, tool_lines = [], []
    for part in map_parts():
        if part.startswith(("### 火眼证据分析", "### 超级取证大师")):
            for ln in part.split("\n"):
                if ln.startswith("- ") and any(w in ln[:70] for w in want):
                    tool_lines.append(ln[:TOOL_LINE_MAX])
            continue
        m = re.match(r"### ([^：:\n]+)[：:]", part)
        if not m or m.group(1).strip() not in want:
            continue
        lines = [ln[:LINE_MAX] for ln in part.rstrip().split("\n") if not ln.strip().startswith("处理：")]
        secs.append("\n".join(lines)[:SEC_MAX])
    if tool_lines:
        secs.append("取证软件（火眼 / 超级取证大师）对这块检材的解析结果：\n" + "\n".join(tool_lines))
    return secs


PASTE_HEAD = re.compile(r"^\s*(?:第\s*)?(\d{1,3}(?:\.\d{1,3})?)\s*(?:题|[.、．:：)）]\s*(?:[\[【（(]|\S)|\s*[\[【])")
PASTE_JUNK = {"保存", "标记本题", "取消标记", "上一题", "下一题", "收藏", "提交"}


def clean_pasted(text):
    """从网页上复制下来的题目：只去掉按钮文字和多余空行，题干一个字不动。返回 (文本, 看着像题头的行数)。"""
    lines, blank = [], 0
    for ln in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        s = ln.rstrip()
        if s.strip() in PASTE_JUNK:
            continue
        if not s.strip():
            blank += 1
            if blank > 1:
                continue
        else:
            blank = 0
        lines.append(s)
    body = "\n".join(lines).strip("\n")
    return body, sum(1 for ln in lines if PASTE_HEAD.match(ln))


def load_file(src):
    """登记整张卷子：.md/.txt 直接交给 wp.py q --load；.html 先用 qhtml.py 转；clip = 剪贴板里全选复制下来的卷子。"""
    import subprocess
    tmpd = os.path.join(ROOT, "tmp", "ask")
    os.makedirs(tmpd, exist_ok=True)
    loose = False
    if src.lower() == "clip":
        import qhtml
        raw = clip_get()
        if len(raw.strip()) < 50:
            raise SystemExit("剪贴板里没有题目：在答题网页上 Ctrl+A、Ctrl+C 之后再跑")
        md, n = qhtml.text_to_md(raw)
        if n:
            print(f"按“12. [单选题]”这种单独一行的题头，认出 {n} 题")
            src = os.path.join(tmpd, "题目-剪贴板.md")
        else:
            loose = True
            md = clean_pasted(raw)[0] + "\n"
            src = os.path.join(tmpd, "题目-剪贴板.txt")
        with open(src, "w", encoding="utf-8", newline="\n") as f:
            f.write(md)
    elif not os.path.exists(src):
        raise SystemExit(f"找不到 {src}")
    elif os.path.splitext(src)[1].lower() in (".html", ".htm"):
        import qhtml
        qs, title, ok, notes = qhtml.convert(src)
        print("\n".join(notes))
        if not qs:
            raise SystemExit("改用：在网页上 Ctrl+A、Ctrl+C，然后 ask --load clip；或者每批用 ask --paste --ev 编号")
        src = os.path.join(tmpd, "题目-网页.md")
        with open(src, "w", encoding="utf-8", newline="\n") as f:
            f.write(qhtml.to_md(qs, title))
        if not ok:
            print(f"⚠ 上面有对不上的地方：照样登记，先打开 {src} 核对。")
    sys.stdout.flush()
    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "wp.py"), "q", "--load", src])
    if r.returncode:
        raise SystemExit(r.returncode)
    import wp
    qs = wp.load_questions()
    ids = list(qs)
    if not ids:
        raise SystemExit("没认出题号：题号要单独起行（如 “12. …”、“第12题”、“#### 12（单选题 1 分）”）。改用每批 ask --paste --ev 编号")
    ints = sorted(int(q) for q in ids if q.isdigit())
    miss = sorted(set(range(ints[0], ints[-1] + 1)) - set(ints)) if ints else []
    if ints:
        print(f"题号 {ints[0]}–{ints[-1]}" + ("，连续" if not miss else "，缺：" + "、".join(map(str, miss[:20])) + ("…" if len(miss) > 20 else "")))
    for label, q in (("第一题", ids[0]), ("最后一题", ids[-1])):
        print(f"{label}：{qs[q]['head'][:30]}　" + qs[q]["text"][:70].replace("\n", " "))
    if loose or miss or (ints and ints[0] != 1):
        print("⚠ 这份题目是按“数字开头的行就是题号”拆的，或者题号对不上，容易拆错。发题前用 --show 看一眼整条消息；"
              "不放心就不按题号发，每批在网页上选中题目 Ctrl+C 后用 ask --paste --ev 编号。")
    print(f"抽查一道：ask {ids[len(ids) // 2]} --ev 任一编号 --no-clip --show")


def main():
    ap = argparse.ArgumentParser(description="把几道题拼成发给 pi 的一条消息", add_help=True)
    ap.add_argument("ids", nargs="*")
    ap.add_argument("--ev", default="")
    ap.add_argument("--aka", default="")
    ap.add_argument("--limit", type=float, default=0)
    ap.add_argument("--full", action="store_true")
    ap.add_argument("--note", default="")
    ap.add_argument("--paste", action="store_true")
    ap.add_argument("--no-map", action="store_true")
    ap.add_argument("--no-clip", action="store_true")
    ap.add_argument("--show", action="store_true")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--load", default="")
    a = ap.parse_args()
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    if a.load:
        return load_file(a.load)

    known_ev = map_ids()
    if a.list:
        if not known_ev:
            raise SystemExit("没有 case/MAP.md：先跑 prep.cmd（或 map.cmd）")
        for k, src in known_ev:
            print(f"{k}\t{src[:110]}")
        return
    if not a.ids and not a.paste:
        raise SystemExit(__doc__)
    if not a.ev:
        raise SystemExit("要写 --ev 检材编号（python tools/ask.py --list 看有哪些）")

    evs = [x.strip().strip('"') for x in re.split(r"[,，]", a.ev) if x.strip()]
    src = dict(known_ev)

    def is_path(e):  # --ev 直接给文件路径：prep 不处理的检材（抓包文件等）没有编号
        return bool(re.match(r"^[A-Za-z]:[\\/]|^[\\/]{2}", e)) or "\\" in e or "/" in e

    unknown = [e for e in evs if e not in src and not is_path(e)]
    if unknown and known_ev:
        print("提醒：案件地图里没有这些编号（照写进消息，但贴不了地图条目）：" + "、".join(unknown)
              + "\n      地图里有的：" + "、".join(k for k, _ in known_ev), file=sys.stderr)

    def ev_text(e):
        if is_path(e):
            return e + "（不在案件地图里，直接读这个文件）"
        s = src.get(e, "")
        path = s.split("→")[0].strip() if s else ""
        return f"编号 {e} = {path}" if path else f"编号 {e}"

    if a.ids:
        import wp  # 题目的读法和 wp.py q 保持一致
        qs = wp.load_questions()
        if not qs:
            raise SystemExit("没有 case/题目.md（或认不出题号）。先 python tools/wp.py q --load <题目文件.md>；"
                             "或者在答题网页上选中题目 Ctrl+C 后用 --paste")
        ids = parse_ids(a.ids, qs)
        n = len(ids)

        def q_block(q):
            v = qs[q]
            h = v["head"] if re.match(r"^\s*(?:第\s*)?" + re.escape(q), v["head"]) else q
            first = v["text"].split("\n")[0].strip()
            if first and first in h:  # 题号和题干写在同一行：标题只留题号，免得题干出现两遍
                h = q
            return f"#### {h}\n{v['text']}"

        body = "\n\n".join(q_block(q) for q in ids)
        brief = [f"  {qs[q]['head'][:28]}　{qs[q]['text'].splitlines()[0][:44]}" for q in ids]
        n_txt = f"下面 {n} 道题"
        name = f"{ids[0]}-{ids[-1]}" if n > 1 else ids[0]
    else:
        raw = clip_get()
        if not raw.strip():
            raise SystemExit("剪贴板里没有文字：先在答题网页上选中这几道题，Ctrl+C，再跑这条命令")
        body, n = clean_pasted(raw)
        if len(body) < 8:
            raise SystemExit("剪贴板里的内容太短，不像题目：" + body[:60])
        if body.lstrip().startswith(("[快答]", "[限时", "[不限时]")):
            raise SystemExit("剪贴板里已经是拼好的消息了（上一次的结果）：重新到网页上选中题目 Ctrl+C")
        brief = ["  " + ln.strip()[:74] for ln in body.split("\n") if PASTE_HEAD.match(ln)][:14] or ["  " + body.split("\n")[0][:74]]
        n_txt = "下面这几道题"
        name = "paste-" + time.strftime("%H%M%S")

    limit = a.limit or (6 if n <= 4 else 8 if n <= 6 else 10 if n <= 9 else 12)
    tag = f"[限时{limit:g}]" if a.full else f"[快答][限时{limit:g}]"
    ev_line = "检材：" + "；".join(ev_text(e) for e in evs) + (f"（{a.aka}）" if a.aka else "")
    if len(evs) > 1:
        scope = n_txt + "要看上面列的这几块检材：题干写“所有手机”“所有参赛材料”的逐块查，题干点名某一块的只看那一块。"
    else:
        scope = n_txt + "都答这块检材。"
    head = [tag, ev_line,
            scope + "题干里的检材文件名和盘上的不完全一样时，以上面这行为准。先把几道题要查的东西一起查，再逐题作答。"]
    # 后半句是 2025 团体赛实测加的：不带它的两轮里各有 2 道题依据判的是一项、字母写成了另一项，带它的一轮没有
    choice = "选择题的答案行只写选项字母（多选把字母连着写，如 ABD）；写字母之前回题干把选项原文再读一遍，依据里认定的是哪一项就写哪一项的字母。"
    if a.full:
        head.append("每题先写一行“### 题号”，再按答题格式写：答案：/ 依据：/ 口径：。" + choice)
    else:
        head.append("每题先写一行“### 题号”，再写三行：答案：/ 依据：/ 口径：。" + choice
                    + "查不到的题也照这个格式写：选择题选最可能的一项，填空题写“未查到”，口径里写查过哪里。")
    if re.search(r"[细細大][阶階楷]|小楷", body):
        # 2025 团体赛实测：题干写“请以细阶英文作答”、材料原文又带大写的题，pi 都照大写答了，它不知道细阶 = 小写
        head.append("题干里的“细阶”（细楷、小楷）指英文小写，“大阶”（大楷）指英文大写，是港式说法：答案行的大小写按它写，材料里的原样写法放进口径。")
    if a.note:
        head.append(a.note)
    secs = [] if a.no_map else map_sections(set(evs))
    if secs:
        head.append("这块检材在案件地图里的条目（提取结果就在这些位置，先用它们）：\n" + "\n".join(secs))

    text = "\n".join(head) + "\n\n" + body + "\n"
    out_dir = os.path.join(ROOT, "tmp", "ask")
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, re.sub(r"[^\w.\-]+", "_", name) + ".txt")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    try:
        shown = os.path.relpath(path, ROOT)
    except ValueError:
        shown = path

    if a.show:
        print(text)
    else:
        print(tag + "　" + ev_line)
        print("\n".join(brief))
        print("地图条目：" + (f"贴了 {len(secs)} 段" if secs else "没贴（地图里没有这个编号，或用了 --no-map）"))
    clip = (not a.no_clip) and clip_set(text)
    lines = text.count("\n")
    print(f"—— {'约 ' if a.paste and not a.ids else ''}{n} 题，{len(text)} 字，已存 {shown}"
          + (f"；已放进剪贴板：到 pi 窗口 Ctrl+V（会显示成 [paste #1 +{lines} lines]，正常），回车"
             if clip else "；没放进剪贴板，打开上面这个文件全选复制"))
    cnt = f"应有 {n} 道" if a.ids else "和你发的对一遍"
    print(f"—— 一般 {limit:g} 分钟前后答完，偶尔拖到 {limit + 5:g} 分钟。答完先数题号（{cnt}；少了就在同一个窗口追问“第 N 题上一条没有作答，补答，格式同上”），"
          "再看口径（有“若按…则为…”的自己读题干再定），然后 /new 再发下一批；追问这一批里的题不要 /new。")
    if len(evs) >= 3 and n > 6:
        # 2025 团体赛实测：7 块检材 12 道题放一条消息，做到一半上下文压缩，最先查的 3 道题从回答里整个消失
        print(f"提醒：这一条要查 {len(evs)} 块检材、{n} 道题，偏多：上下文容易中途压缩，压缩后 pi 会漏答前面查过的题。"
              "建议拆成每条不超过 6 道再发。")


if __name__ == "__main__":
    main()
