"""题目、检材、路由、分批、消息拼装。

题目的读法和 tools/wp.py 一致（wp.load_questions），检材编号取自 case/MAP.md（tools/ask.py 的 map_ids），
发给 pi 的消息照 tools/ask.py 的写法拼（每一行为什么这样写见《比赛发题手册》第三节；ask.py 改了措辞这里也要跟着改）。
"""
import math
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TOOLS = os.path.join(ROOT, "tools")
if TOOLS not in sys.path:
    sys.path.insert(0, TOOLS)
import ask  # noqa: E402  检材编号、地图条目
import wp  # noqa: E402   题目文件的读法、答案比对

SCORE_RE = re.compile(r"(\d+(?:\.\d+)?)\s*分")
KIND_RE = re.compile(r"单选|多选|判断|填空|简答|选择")
OPT_RE = re.compile(r"(?m)^\s*[A-H]\s*[.、．:：)）]")
DEP_RE = re.compile(r"上一题|上题|前一题|承上|接上题|同上题")
ALL_RE = re.compile(r"所有(?:的)?(?:手机|检材|镜像|电脑|计算机|设备|参赛材料|材料)")
MSG_MAX = 28000  # Windows 一条命令行最多 32767 字符，消息当参数传给 pi，留出余量


def qkey(q):
    return tuple(int(x) for x in str(q).split("."))


def load_paper(path=None):
    """题目文件 → {题号: {head, text, part, score, kind}}，按题号排好。path 不给就读登记过的 case/题目.md。"""
    qs = wp.load_questions(path or wp.QFILE)
    out = {}
    for qid in sorted(qs, key=qkey):
        v = qs[qid]
        head, text = v.get("head", ""), v.get("text", "")
        m = SCORE_RE.search(head) or SCORE_RE.search(text.split("\n")[0])
        km = KIND_RE.search(head) or KIND_RE.search(text.split("\n")[0][:20])
        kind = km.group(0) if km else ("选择" if len(OPT_RE.findall(text)) >= 2 else "填空")
        out[qid] = {"head": head, "text": text, "part": v.get("part", ""),
                    "score": float(m.group(1)) if m else 1.0, "kind": kind}
    return out


def evidence():
    """案件地图里的检材 → {编号: 来源说明}。"""
    return dict(ask.map_ids())


def parse_ids(spec, known):
    """'12-19,44' → 题号列表（写法同 ask.py）。"""
    return ask.parse_ids([spec], known)


def route(qs, ev_ids, aliases=None, assign=None):
    """每道题问的是哪块检材 → {题号: {"ev": [编号…], "why": 认定依据}}。

    只认题干、题头、小节标题里明写的检材编号（或 aliases 里登记的别名）；认不出的 ev 为空，要人用 --assign 定。
    不默认"接着上一块检材"：2025 团体赛实测，这样发错一段 9 道题，12 分只拿到 2 分，而且从回答里看不出发错了。
    """
    names = {e.lower(): e for e in ev_ids}
    for k, v in (aliases or {}).items():
        names[k.lower()] = v
    keys = sorted(names, key=len, reverse=True)

    def find(s):
        s, hits = s.lower(), []
        for k in keys:
            pat = re.compile(r"(?<![0-9a-z])" + re.escape(k) + r"(?![0-9a-z])")
            ms = list(pat.finditer(s))
            for m in ms:
                hits.append((m.start(), names[k]))
            if ms:  # 长的编号先认，认过的位置盖掉，免得 COM-01-ram 又被当成 COM-01
                s = pat.sub(lambda m: "\x00" * len(m.group(0)), s)
        out = []
        for _, e in sorted(hits):
            if e not in out:
                out.append(e)
        return out

    routes = {}
    for qid, v in qs.items():
        if assign and qid in assign:
            routes[qid] = {"ev": list(assign[qid]), "why": "人工指定"}
            continue
        ev = find(v["head"] + "\n" + v["text"])
        why = "题干点名"
        if not ev and v["part"]:
            ev, why = find(v["part"]), "小节标题"
        if not ev:
            why = "题干写“所有…”，要人定查哪几块" if ALL_RE.search(v["text"]) else "题干没点名检材"
        routes[qid] = {"ev": ev, "why": why}
    return routes


def limit_for(n):
    """一批限时几分钟（ask.py 的默认值，发题手册第四节实测）。"""
    return 6 if n <= 4 else 8 if n <= 6 else 10 if n <= 9 else 12


def make_batches(qs, routes, size=8, size_multi=6):
    """按检材分批：同一块检材的题连着发，一批 size 道上下，"根据上一题"的题和它的上一题不拆开。

    顺序：每块检材先各发一批，再发第二批；同一轮里每题分值高的在前（发题手册第四节）。
    """
    groups = {}
    for qid in qs:
        ev = tuple(sorted(set(routes[qid]["ev"])))
        if ev:
            groups.setdefault(ev, []).append(qid)
    batches = []
    for ev, ids in groups.items():
        cap = size_multi if len(ev) >= 2 else size + 1  # 单块检材一批最多比目标多 1 道：9 道发一批，不拆成 6 + 3
        k = max(1, math.ceil(len(ids) / cap))
        per = math.ceil(len(ids) / k)  # 均着分，免得最后剩一两道单独一批（少于 4 道的批不划算）
        chunks, cur = [], []
        for q in ids:
            if len(cur) >= per and not DEP_RE.search(qs[q]["text"]):
                chunks.append(cur)
                cur = []
            cur.append(q)
        if cur:
            chunks.append(cur)
        for i, ch in enumerate(chunks):
            batches.append({"ev": list(ev), "qids": ch, "round": i,
                            "score": sum(qs[q]["score"] for q in ch), "limit": limit_for(len(ch))})
    batches.sort(key=lambda b: (b["round"], -b["score"] / len(b["qids"]), qkey(b["qids"][0])))
    for i, b in enumerate(batches, 1):
        b["id"] = f"B{i:02d}"
    return batches


def _is_path(e):
    return bool(re.match(r"^[A-Za-z]:[\\/]|^[\\/]{2}", e)) or "\\" in e or "/" in e


def build_message(batch, qs, ev_src, aliases=None, full=False, note=""):
    """一批题 → 发给 pi 的一条消息。题目原文一个字不改。"""
    ids, evs, limit = batch["qids"], batch["ev"], batch["limit"]
    n = len(ids)
    aka = {}
    for alias, e in (aliases or {}).items():
        aka.setdefault(e, []).append(alias)

    def ev_text(e):
        if _is_path(e):
            return e + "（不在案件地图里，直接读这个文件）"
        s = ev_src.get(e, "")
        path = s.split("→")[0].strip() if s else ""
        t = f"编号 {e} = {path}" if path else f"编号 {e}"
        return t + (f"（题干里叫 {'、'.join(aka[e])}）" if e in aka else "")

    def q_block(q):
        v = qs[q]
        h = v["head"] if re.match(r"^\s*(?:第\s*)?" + re.escape(q), v["head"]) else q
        first = v["text"].split("\n")[0].strip()
        if first and first in h:
            h = q
        return f"#### {h}\n{v['text']}"

    body = "\n\n".join(q_block(q) for q in ids)
    tag = f"[限时{limit:g}]" if full else f"[快答][限时{limit:g}]"
    n_txt = f"下面 {n} 道题"
    if len(evs) > 1:
        scope = n_txt + "要看上面列的这几块检材：题干写“所有手机”“所有参赛材料”的逐块查，题干点名某一块的只看那一块。"
    else:
        scope = n_txt + "都答这块检材。"
    head = [tag, "检材：" + "；".join(ev_text(e) for e in evs),
            scope + "题干里的检材文件名和盘上的不完全一样时，以上面这行为准。先把几道题要查的东西一起查，再逐题作答。"]
    choice = "选择题的答案行只写选项字母（多选把字母连着写，如 ABD）；写字母之前回题干把选项原文再读一遍，依据里认定的是哪一项就写哪一项的字母。"
    if full:
        head.append("每题先写一行“### 题号”，再按答题格式写：答案：/ 依据：/ 口径：。" + choice)
    else:
        head.append("每题先写一行“### 题号”，再写三行：答案：/ 依据：/ 口径：。" + choice
                    + "查不到的题也照这个格式写：选择题选最可能的一项，填空题写“未查到”，口径里写查过哪里。")
    if re.search(r"[细細大][阶階楷]|小楷", body):
        head.append("题干里的“细阶”（细楷、小楷）指英文小写，“大阶”（大楷）指英文大写，是港式说法：答案行的大小写按它写，材料里的原样写法放进口径。")
    if note:
        head.append(note)
    secs = ask.map_sections(set(evs))
    with_map = head + ["这块检材在案件地图里的条目（提取结果就在这些位置，先用它们）：\n" + "\n".join(secs)] if secs else head
    text = "\n".join(with_map) + "\n\n" + body + "\n"
    if len(text) > MSG_MAX:  # 太长就不贴地图条目（pi 开局自己还会看到地图的前一截）
        text = "\n".join(head) + "\n\n" + body + "\n"
    return text


def _head_line(q, qs):
    """题头行（和 build_message 一样的取法）。"""
    v = qs[q]
    h = v["head"] if re.match(r"^\s*(?:第\s*)?" + re.escape(q), v["head"]) else q
    first = v["text"].split("\n")[0].strip()
    return q if first and first in h else h


def judge_message(batch, qs, ev_src, pairs, aliases=None, note=""):
    """两次独立作答结果不同的题 → 让第三个会话按出处核对后裁定。
    pairs[题号] = (甲, 乙)，各是 {answer, basis, caliber}；甲乙哪个是原答案由调用方打乱，消息里不说。"""
    ids, evs = batch["qids"], batch["ev"]
    limit = batch["limit"]
    aka = {}
    for alias, e in (aliases or {}).items():
        aka.setdefault(e, []).append(alias)

    def ev_text(e):
        if _is_path(e):
            return e + "（不在案件地图里，直接读这个文件）"
        s = ev_src.get(e, "")
        path = s.split("→")[0].strip() if s else ""
        t = f"编号 {e} = {path}" if path else f"编号 {e}"
        return t + (f"（题干里叫 {'、'.join(aka[e])}）" if e in aka else "")

    def side(name, r):
        return (f"{name}：答案 {r['answer']}\n{name}的依据：{r.get('basis') or '（没写）'}\n"
                f"{name}的口径：{r.get('caliber') or '（没写）'}")

    blocks = []
    for q in ids:
        a, b = pairs[q]
        blocks.append(f"#### {_head_line(q, qs)}\n{qs[q]['text']}\n\n{side('甲', a)}\n\n{side('乙', b)}")
    head = [f"[快答][限时{limit:g}]", "检材：" + "；".join(ev_text(e) for e in evs),
            f"下面 {len(ids)} 道题各有两次独立作答，答案不同（甲、乙的顺序是打乱的，不代表先后，也不代表谁更可信）。逐题这样做："
            "先回题干读清楚字面问的是什么；再按两边“依据”里写的出处实际去核对（打开那个文件、那张表、那一行），"
            "看哪个答案有直接证据支持。两个都对不上，就写你自己核对到的答案。",
            "每题先写一行“### 题号”，再写三行：答案：<最终答案，写法照题干的格式要求> / 依据：<你这次实际核对到的出处> / "
            "口径：<开头写“选甲”“选乙”或“都不对”，再写理由>。选择题的答案行只写选项字母。"]
    if re.search(r"[细細大][阶階楷]|小楷", "\n".join(qs[q]["text"] for q in ids)):
        head.append("题干里的“细阶”（细楷、小楷）指英文小写，“大阶”（大楷）指英文大写，是港式说法。")
    if note:
        head.append(note)
    return "\n".join(head) + "\n\n" + "\n\n".join(blocks) + "\n"


def reread_messages(ids, qs, answers):
    """口径里写了另一种读法的题 → 不查资料，只按题干字面判断该填哪个值（发题手册第六节第 1 条：
    对的值常常就写在口径里）。返回直接发给模型的 messages，不经过 pi。"""
    blocks = []
    for q in ids:
        e = answers[q]
        blocks.append(f"#### {q}\n题干：{qs[q]['text']}\n现在的答案行：{e['answer']}\n口径：{e.get('caliber') or '（没写）'}")
    sys_msg = ("你在复核取证比赛的答卷。下面每道题的口径里提到了题干的另一种读法和按那种读法得到的值。"
               "不要查任何资料，也不要质疑口径里的数值，只判断一件事：按题干的字面，答案行该填哪一种读法的值。"
               "判断时只看题干原话的限定词（“共”“其中”“含不含已删除”“哪一台”“最后一次”这类）。")
    user = ("逐题回答。每题先写一行井号加题号数字（例如“### 12”），再写三行：\n答案：<该填的值，照抄答案行或口径里出现的写法>\n"
            "依据：<题干里决定读法的那半句原话>\n口径：<开头写“保持”或“改用另一种读法”，再写一句理由>\n\n" + "\n\n".join(blocks))
    return [{"role": "system", "content": sys_msg}, {"role": "user", "content": user}]


def followup_message(missing, limit=6):
    """漏答的题在同一个会话里追问（发题手册第八节的写法，题目不用再贴）。"""
    return (f"[快答][限时{limit:g}]\n接着上一条，还是这几块检材。第 {'、'.join(missing)} 题上一条里没有找到按格式写的答案"
            "（每题先写一行“### 题号”，再写三行：答案：/ 依据：/ 口径：）。已经查到的直接按这个格式重写，还没查的补查后作答；别的题不动。")
