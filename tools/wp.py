#!/usr/bin/env python3
r"""WP（解题报告）管理：每题必交，答题前先查旧报告。

  python tools\wp.py find <关键词...>        查旧报告（题目/答案/关键词/证据里任一命中）
  python tools\wp.py add --q "<题目>" --a "<答案>" --caliber "<口径>" \
      --evidence "<路径→表/文件>" --cmd "<SQL/命令>" --keywords "<关键词>" \
      --check "<核对方式>" --steps "1. ... 2. ..." --notes "<坑/判断>" [--reuse WP-0003]
  改答案（一题只留一份）：同样的 add 命令加 --replace WP-0002，覆盖那一份，不新建编号
  python tools\wp.py list                    列出全部
  python tools\wp.py show <WP-0001>          显示一份
  python tools\wp.py board                   每题一行的答案总表：现答案、直接/推断、⚠ 前后矛盾、还没做的题
  python tools\wp.py q 3.28 3.29             打印原题（题干原文 + 所属小节）；派分片、开新会话一律贴这个，不要自己转述
  python tools\wp.py q --load <题目.md>       比赛开始时登记题目文件（复制到 case\题目.md）；q --list 列全部题号
  python tools\wp.py hold --q 3.37,3.38 --obj "<检材:路径>" --kind "<加密类型>" --clue "<找到的线索和出处>" [--need "<要人做什么>"]
                                             要口令/密钥、材料里又找不到的对象：登记"等人工"，接着做别的题；
                                             board 会把它列给人（用火眼/美亚的解密功能打开，或给出口令）
  python tools\wp.py hold --done H-01 --note "<怎么解开的、解出的内容在哪>"     解开后销项；不带参数的 hold 列出全部

题号：--q 只写题号（如 --q 3.28，wp 自动填原题）或以题号开头。登记了题目文件后：
  - --q 的文字和该题原文对不上（题号写错、题干被转述走样）→ 拒绝写入；
  - 同一题已有**不同**答案、或想用“未解”盖掉已有答案 → 拒绝写入，并列出旧答案和它的证据。
  先看旧证据：新证据确实更直接才加 --replace 旧编号（覆盖）或 --force（并存），
  免得后面的会话用推断把前面有直接证据的答案覆盖掉。

报告写在工作区 wp\WP-xxxx.md（六段式，UTF-8 带 BOM），索引在 wp\index.jsonl；等人工的登记在 wp\hold.jsonl。
"""
import argparse
import datetime as dt
import json
import os
import re
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WP_DIR = os.path.join(ROOT, "wp")
INDEX = os.path.join(WP_DIR, "index.jsonl")
HOLD = os.path.join(WP_DIR, "hold.jsonl")
LOCKED_RE = re.compile(r"口令|密码|密钥|加密|解密|password|passphrase|BitLocker|VeraCrypt", re.I)


def load_index():
    rows = []
    if os.path.exists(INDEX):
        with open(INDEX, encoding="utf-8-sig") as f:
            for line in f:
                line = line.strip()
                if line:
                    rows.append(json.loads(line))
    return rows


def next_id(rows):
    n = max([int(r["id"].split("-")[1]) for r in rows] or [0]) + 1
    return f"WP-{n:04d}"


QID_RE = re.compile(r"^\s*(?:\[[^\]]*\]\s*)*(?:第\s*)?(\d{1,3}(?:\.\d{1,3})?)\s*(?:题|\.(?!\d)|[、．:：)）\s]|$)")
WEAK = ("推断", "猜", "不可复现", "未复核", "待复核", "需复核", "存疑", "候选")
UNSOLVED_RE = re.compile(r"^\s*(?:需要口令\s*[，,]?\s*)?(?:未解|未提取|未找到|未定位|未查到|待确认|待解|无法)")
QFILE = os.path.join(ROOT, "case", "题目.md")
QHEAD_RE = re.compile(r"^\s*(?:#+\s*|[>\-*]\s*)*(?:第\s*)?(\d{1,3}(?:\.\d{1,3})?)\s*(?:题|\.(?!\d)|[、．:：)）\s]|(?=[（(])|$)")


def qid_of(r):
    q = r.get("qid") or ""
    if q:
        return q
    m = QID_RE.match(str(r.get("q", "")))
    return m.group(1) if m else ""


def norm_ans(s):
    s = re.sub(r"[（(][^（）()]*[）)]", " ", str(s or ""))
    s = re.sub(r"[`*\"'“”「」]", "", s)
    return " ".join(s.split()).strip(" 。.，,；;").lower()


def same_ans(x, y):
    """答案相同：规范化后相等，或短的那个整段出现在长的里（前后不能紧挨字母数字汉字）。"""
    x, y = norm_ans(x), norm_ans(y)
    if x == y:
        return True
    if not x or not y:
        return False
    short, long_ = (x, y) if len(x) <= len(y) else (y, x)
    return re.search(r"(?<![0-9a-z一-鿿])" + re.escape(short) + r"(?![0-9a-z一-鿿])", long_) is not None


def is_unsolved(r):
    return bool(UNSOLVED_RE.match(str(r.get("a", ""))))


def is_weak(r):
    blob = f"{r.get('a', '')} {r.get('caliber', '')} {r.get('evidence', '')}"
    return is_unsolved(r) or any(w in blob for w in WEAK)


def load_questions(path=QFILE):
    """题目文件（case/题目.md）→ {题号: {"text": 题干原文, "head": 题头行, "part": 所属小节提示}}。"""
    out = {}
    if not os.path.exists(path):
        return out
    with open(path, encoding="utf-8-sig", errors="replace") as f:
        lines = f.read().splitlines()
    part, cur = "", None
    # Markdown 题目文件里题号写在标题行（#### 3.28（填空题 1 分））时，只认标题行，正文里 "1. …" 这类小点不当新题
    md_heads = any(QHEAD_RE.match(x) and x.lstrip().startswith("#") for x in lines)
    for line in lines:
        m = QHEAD_RE.match(line)
        if m and (line.lstrip().startswith("#") if md_heads else re.match(r"^\s*\d", line)):
            q = m.group(1)
            if "." in q or q not in out:
                rest = line[m.end():].strip(" #　")
                cur = out.setdefault(q, {"text": "", "head": line.strip(" #"), "part": part})
                if rest and not re.match(r"^[（(][^）)]*(?:题|分)[^）)]*[）)]\s*$", rest):
                    cur["text"] = rest  # 题号和题干写在同一行；只有“（填空题 1 分）”这类题头的不算题干
                continue
        if line.lstrip().startswith("#"):
            cur = None
            if "提示" in line or "部分" in line:
                part = line.strip(" #")
            continue
        if cur is not None and line.strip():
            cur["text"] = (cur["text"] + "\n" + line.strip()).strip()
    return {k: v for k, v in out.items() if v["text"]}


def bigrams(s):
    s = re.sub(r"[（(][^（）()]*[）)]", "", str(s or "")).lower()
    s = re.sub(r"[^0-9a-z一-鿿]", "", s)
    return {s[i:i + 2] for i in range(len(s) - 1)}


def strip_qid(q):
    m = QID_RE.match(q)
    return q[m.end():].strip() if m else q.strip()


class Lock:
    """几个会话同时 add 时排队写，防止编号重复、报告互相覆盖。"""

    def __enter__(self):
        os.makedirs(WP_DIR, exist_ok=True)
        self.path = os.path.join(WP_DIR, ".lock")
        for _ in range(300):
            try:
                self.fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                return self
            except FileExistsError:
                try:
                    if time.time() - os.path.getmtime(self.path) > 60:
                        os.remove(self.path)
                        continue
                except OSError:
                    pass
                time.sleep(0.1)
        raise SystemExit("wp 正被另一个进程写入（wp/.lock 超过 30 秒未释放）。确认没有别的 wp.py 在跑后删掉 wp/.lock 再试。")

    def __exit__(self, *_):
        os.close(self.fd)
        try:
            os.remove(self.path)
        except OSError:
            pass


def cmd_add(a):
    with Lock():
        add_locked(a)
    hint_hold(a)


VOL_RE = re.compile(r"BitLocker|\bBDE\b|\bFVE\b|LUKS|恢复密钥|recovery\s*key|加密(?:的)?(?:分区|卷|磁盘)", re.I)


def vol_hint(text):
    """BitLocker/LUKS 加密卷不用等人：材料里有恢复密钥、口令、.BEK 文件，pi 自己用 tools/volkey.py 解（VeraCrypt 不归它管）。"""
    if not VOL_RE.search(text or "") or re.search(r"VeraCrypt|TrueCrypt", text or "", re.I):
        return ""
    return ("提示：BitLocker/LUKS 加密卷不用等人。材料里找到恢复密钥、口令或 .BEK 文件后自己解：dx tools/volkey.py add \"<值>\" "
            "--where \"<出处>\" --image <编号>（只读；卷里的文件并进 case/<编号>/files.tsv，cs 能搜；关联的等人工自动销项）。"
            "还没找到值：cs 搜 恢复密钥 recovery BitLocker 48 位数字，看文档、截图、.txt、.BEK、套着的 .vhd。")


def hint_hold(a):
    """交的是“需要口令，未解”这类答案、这题又没登记等人工：提示一句 hold 怎么写。"""
    if not (is_unsolved({"a": a.a}) or "需要口令" in (a.caliber or "")):
        return
    if not LOCKED_RE.search(f"{a.a} {a.caliber} {a.notes} {a.evidence}"):
        return
    vh = vol_hint(f"{a.a} {a.caliber} {a.notes} {a.evidence}")
    if vh:
        print(vh)
    qid = (a.qid or "").strip() or qid_of({"q": a.q})
    if any(qid in h.get("qids", []) for h in load_holds() if h.get("status") != "done"):
        return
    print(f"提示：卡在口令或加密上，就登记“等人工”再转下一题：python tools/wp.py hold --q {qid or '题号'} "
          "--obj \"<检材:路径>\" --kind \"<加密类型>\" --clue \"<找到的线索和出处>\"。交卷前 board 会把它列给人处理。")


def load_holds():
    rows = []
    if os.path.exists(HOLD):
        with open(HOLD, encoding="utf-8-sig") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        rows.append(json.loads(line))
                    except ValueError:
                        pass
    return rows


def save_holds(rows):
    tmp = HOLD + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    os.replace(tmp, HOLD)


def hold_line(h):
    s = f"{h['id']}［{h.get('kind') or '加密'}］{h.get('obj')}\n    关联题：{'、'.join(h.get('qids', []))}\n    线索：{h.get('clue') or '（没找到）'}"
    if h.get("status") == "done":
        return s + f"\n    已解开（{h.get('done_time', '')}）：{h.get('note') or '（没写内容在哪）'}"
    return s + f"\n    要做：{h.get('need') or '用火眼/美亚的解密功能打开，或给出口令；解开后告诉 pi 内容在哪'}"


def cmd_hold(a):
    if not (a.done or a.q or a.obj):
        hs = load_holds()
        if not hs:
            print("没有登记等人工的对象。")
            return
        for h in sorted(hs, key=lambda h: h.get("status") == "done"):
            print(("✓ " if h.get("status") == "done" else "等人工 ") + hold_line(h))
        return
    with Lock():
        hold_locked(a)


def hold_locked(a):
    hs = load_holds()
    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    if a.done:
        hid = a.done.strip().upper()
        h = next((x for x in hs if x["id"] == hid), None)
        if not h:
            print(f"没有 {hid}。现有：{', '.join(x['id'] for x in hs) or '无'}")
            sys.exit(2)
        h.update(status="done", done_time=now, note=a.note or h.get("note", ""))
        save_holds(hs)
        print(f"{hid} 已销项。关联题 {'、'.join(h.get('qids', []))} 现在可以接着做了：内容在哪写进 --note，"
              f"做题时 python tools/wp.py q 题号 会带上这条。")
        return
    qids = [q.rstrip(".") for q in re.split(r"[\s,，、;；]+", a.q or "") if q.strip()]
    if not qids or not (a.obj or "").strip() or not (a.kind or "").strip():
        print("hold 要写全：--q 题号[,题号…] --obj \"<检材:路径>\" --kind \"<加密类型>\"（--clue、--need 可选）")
        sys.exit(2)
    qs = load_questions()
    bad = [q for q in qids if qs and q not in qs]
    if bad and not a.force:
        print(f"⚠ 没有写入：题目文件里没有第 {'、'.join(bad)} 题（python tools/wp.py q --list 看全部题号）。")
        sys.exit(4)
    key = re.sub(r"[\\/\s]+", "/", a.obj.strip()).lower()
    h = next((x for x in hs if x.get("status") != "done" and re.sub(r"[\\/\s]+", "/", x.get("obj", "")).lower() == key), None)
    if h:
        h["qids"] = sorted(set(h.get("qids", [])) | set(qids), key=qkey)
        if a.clue and a.clue not in (h.get("clue") or ""):
            h["clue"] = "；".join(x for x in (h.get("clue"), a.clue) if x)
        h["kind"] = a.kind or h.get("kind")
        h["need"] = a.need or h.get("need", "")
        print(f"这个对象已经登记过，并入 {h['id']}：")
    else:
        n = max([int(x["id"].split("-")[1]) for x in hs] or [0]) + 1
        h = {"id": f"H-{n:02d}", "time": now, "qids": sorted(set(qids), key=qkey), "obj": a.obj.strip(),
             "kind": a.kind.strip(), "clue": a.clue or "", "need": a.need or "", "status": "open"}
        hs.append(h)
        print(f"已登记等人工 {h['id']}：")
    save_holds(hs)
    print(hold_line(h))
    print("接着做别的题。交卷前 python tools/wp.py board 会把它列给人处理；解开后 "
          f"python tools/wp.py hold --done {h['id']} --note \"<解出的内容在哪>\"。")
    vh = vol_hint(f"{h.get('kind')} {h.get('obj')} {h.get('clue')}")
    if vh:
        print(vh)


def add_locked(a):
    rows = load_index()
    qid = (a.qid or "").strip() or qid_of({"q": a.q})
    qs = load_questions()
    if qid and qid in qs:
        orig = qs[qid]["text"]
        mine = strip_qid(a.q)
        mb = bigrams(mine)
        if not mb:
            a.q = f"{qid} {orig}"  # --q 只写了题号：自动填原题
        else:
            hit = len(mb & bigrams(orig)) / len(mb)
            if hit < 0.5 and not a.force:
                print(f"⚠ 没有写入：--q 和题目文件里第 {qid} 题对不上（重合 {hit:.0%}）。\n"
                      f"  第 {qid} 题原文：{one_line(orig, 300)}\n  你写的：{one_line(mine, 200)}\n"
                      f"先核对题号（python tools/wp.py q {qid}）。--q 只写题号即可，wp 会自动填原题；确属这题再加 --force。")
                sys.exit(4)
    elif qs and not a.force:
        if qid:
            print(f"⚠ 没有写入：题目文件里没有第 {qid} 题（python tools/wp.py q --list 看全部题号）。不是比赛题就加 --force。")
        else:
            print("⚠ 没有写入：--q 没有题号。用 --q \"3.28\"（只写题号，wp 自动填原题）或 --q \"3.28 原题…\"。")
        sys.exit(4)
    if a.replace:
        wid = a.replace.strip().upper()
        if not any(r["id"] == wid for r in rows):
            print(f"没有 {wid}，不能 --replace。现有：{', '.join(r['id'] for r in rows) or '无'}")
            sys.exit(2)
    else:
        same = [r for r in rows if r.get("q", "").strip() == a.q.strip() or (qid and qid_of(r) == qid)]
        new = {"a": a.a, "caliber": a.caliber, "evidence": a.evidence}
        if is_unsolved(new):
            diff = [r for r in same if not is_unsolved(r)]
        else:
            diff = [r for r in same if not is_unsolved(r) and not same_ans(r.get("a"), a.a)]
        if diff and not a.force:
            what = "已经有答案，不要用“未解”盖掉" if is_unsolved(new) else "已有不同答案"
            print(f"⚠ 第 {qid or '?'} 题{what}，这次没有写入：")
            for r in diff:
                print(f"  - {r['id']}（{r.get('time', '')}{'，推断' if is_weak(r) else '，直接证据'}）答案：{r.get('a')}\n"
                      f"    证据：{one_line(r.get('evidence'), 300)}\n    口径：{one_line(r.get('caliber'), 200)}")
            print("先读旧证据（python tools/wp.py show WP-xxxx）。新证据确实更直接、更可靠才改："
                  f"加 --replace {diff[-1]['id']}（覆盖旧的）或 --force（并存，board 以最新为准）。"
                  "新答案只是推断、旧答案有直接证据时，保留旧答案，把新线索写进旧 WP 的备注。")
            sys.exit(3)
        if same and not diff:
            print(f"提示：同一题已有 {', '.join(r['id'] for r in same)}。要改写请用 --replace {same[-1]['id']}。")
        wid = next_id(rows)
    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    md = f"""# {wid}　{a.q}

> 生成时间：{now}{'　｜　沿用 ' + a.reuse if a.reuse else ''}

## 一、题目
{a.q}

## 二、答案
**{a.a}**

- 口径：{a.caliber or '（未写）'}

## 三、证据链
- 证据位置：{a.evidence or '（未写）'}
- 命令 / SQL：
```
{a.cmd or '（未写）'}
```

## 四、复现步骤
{a.steps or '（未写）'}

- 核对方式：{a.check or '（未写）'}

## 五、判断与备注
{a.notes or '（无）'}

## 六、复用
- 关键词：{a.keywords or '（无）'}
- 同源题目可直接沿用本报告，答案注明「沿用 {wid}」。
"""
    path = os.path.join(WP_DIR, f"{wid}.md")
    with open(path, "w", encoding="utf-8-sig") as f:
        f.write(md)
    rec = {"id": wid, "time": now, "qid": qid, "q": a.q, "a": a.a, "caliber": a.caliber, "evidence": a.evidence,
           "keywords": a.keywords, "path": path}
    if a.replace:
        rows = [rec if r["id"] == wid else r for r in rows]
        with open(INDEX, "w", encoding="utf-8") as f:
            for r in rows:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
        print(f"已覆盖 {wid}: {path}")
        return
    with open(INDEX, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    print(f"已生成 {wid}: {path}")


def load_answers():
    """自动答题记录（守护扩展每题写一条）：wp/answers.jsonl。"""
    rows = []
    path = os.path.join(WP_DIR, "answers.jsonl")
    if os.path.exists(path):
        with open(path, encoding="utf-8-sig") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    rows.append(json.loads(line))
                except ValueError:
                    pass
    return rows


def one_line(s, n):
    s = " ".join(str(s or "").split())
    return s if len(s) <= n else s[:n] + "…"


def cmd_find(a):
    rows = load_index()
    answers = load_answers()
    kws = [k.lower() for k in a.keywords]
    hits = []
    for r in rows:
        blob = " ".join(str(r.get(k) or "") for k in ("q", "a", "keywords", "evidence", "caliber")).lower()
        if all(k in blob for k in kws):
            hits.append(r)
    ahits = [r for r in answers if all(k in f"{r.get('q', '')} {r.get('a', '')}".lower() for k in kws)]
    hhits = [h for h in load_holds()
             if all(k in " ".join(str(h.get(x) or "") for x in ("obj", "kind", "clue", "need", "note", "qids")).lower() for k in kws)]
    for h in hhits:
        print(("已解开 " if h.get("status") == "done" else "等人工 ") + hold_line(h))
    if not hits and not ahits:
        if not hhits:
            print(f"没有命中旧报告（WP 共 {len(rows)} 份，答题记录 {len(answers)} 条）。按正常流程做。")
        return
    if hits:
        print(f"命中 {len(hits)} 份（同源才可沿用，并注明「沿用 WP-xxxx」）：")
        for r in hits:
            print(f"- {r['id']}  题目：{r['q']}\n    答案：{r['a']}  口径：{r.get('caliber') or ''}\n    证据：{r.get('evidence') or ''}\n    文件：{r['path']}")
    if ahits:
        print(f"答题记录命中 {len(ahits)} 条（wp/answers.md，只列最近 5 条；同源才可沿用）：")
        for r in ahits[-5:]:
            who = f" {r['model']}" if r.get("model") else ""   # 哪个窗口的模型答的（本地 / 云端），守卫 2026-11-13 起记
            print(f"- [{r.get('time', '')} {r.get('mode', '')}{who}] 题目：{one_line(r.get('q'), 100)}\n    回答：{one_line(r.get('a'), 400)}")


def cmd_list(_a):
    rows = load_index()
    for r in rows:
        print(f"{r['id']}  {r['time']}  {r['q'][:40]}  =>  {r['a'][:30]}")
    print(f"共 {len(rows)} 份")


def cmd_show(a):
    path = os.path.join(WP_DIR, f"{a.id}.md")
    with open(path, encoding="utf-8-sig") as f:
        print(f.read())


def qkey(q):
    try:
        return tuple(int(x) for x in q.split("."))
    except ValueError:
        return (9999,)


def cmd_board(a):
    rows = load_index()
    qs = load_questions()
    by = {}
    for r in rows:
        q = qid_of(r)
        if q:
            by.setdefault(q, []).append(r)
    if not by and not qs:
        print(f"WP 里没有带题号的报告（共 {len(rows)} 份），也没有 case/题目.md。")
        return
    holds = load_holds()
    hold_of = {}
    for h in holds:
        for q in h.get("qids", []):
            hold_of.setdefault(q, []).append(h)

    def hold_note(q, answered=False):
        hs = hold_of.get(q, [])
        op = [h["id"] for h in hs if h.get("status") != "done"]
        dn = [h["id"] for h in hs if h.get("status") == "done"]
        if op:
            return f"等人工 {','.join(op)}" + ("，解开后核对" if answered else "")
        if dn:
            return f"{','.join(dn)} 已解开，" + ("可以核实了" if answered else "回头做")
        return ""

    keys = sorted(set(by) | (set(qs) if not a.only_wp else set()) | set(hold_of), key=qkey)
    print("题号\t现答案\t证据\tWP\t备注")
    n_ok = n_warn = n_open = n_hold = 0
    for q in keys:
        rs = by.get(q, [])
        solved = [r for r in rs if not is_unsolved(r)]
        hn = hold_note(q)
        if not solved:
            n_open += 1
            n_hold += hn.startswith("等人工")
            if not rs:
                print(f"{q}\t—\t\t\t" + "；".join(x for x in (hn, f"没有 WP：{one_line(qs.get(q, {}).get('text'), 40)}") if x))
            else:
                print(f"{q}\t{one_line(rs[-1].get('a'), 60)}\t未解\t{','.join(r['id'] for r in rs)}\t{hn}")
            continue
        groups = []
        for r in solved:
            for g in groups:
                if same_ans(g[0].get("a"), r.get("a")):
                    g.append(r)
                    break
            else:
                groups.append([r])
        cur = solved[-1]
        note = ""
        if len(groups) > 1:
            n_warn += 1
            note = "⚠ 前后答案不同：" + " / ".join(f"{one_line(g[-1].get('a'), 40)}（{','.join(x['id'] for x in g)}{'，推断' if all(is_weak(x) for x in g) else ''}）" for g in groups)
            if is_weak(cur) and any(not is_weak(r) for r in solved):
                note += "；⚠ 最新一份是推断，旧的有直接证据——核对后再定"
        else:
            n_ok += 1
        if is_weak(cur) and hold_of.get(q):
            note = "；".join(x for x in (note, hold_note(q, answered=True)) if x)
        print(f"{q}\t{one_line(cur.get('a'), 60)}\t{'推断' if is_weak(cur) else '直接'}\t{','.join(r['id'] for r in rs)}\t{note}")
    print(f"有答案 {n_ok + n_warn} 题（⚠ 前后矛盾 {n_warn} 题），未解/没 WP {n_open} 题（其中等人工 {n_hold} 题）。"
          "⚠ 的题交卷前逐个读证据定稿。")
    op = [h for h in holds if h.get("status") != "done"]
    if op:
        print(f"\n等人工（{len(op)} 项）：材料里找不到口令，要人用火眼/美亚的解密功能打开或给出口令。"
              "解开后 python tools/wp.py hold --done H-xx --note \"<内容在哪>\"，再接着做关联题。")
        for h in op:
            print("- " + hold_line(h))
    left = [h for h in holds if h.get("status") == "done"
            and any(q not in by or all(is_unsolved(r) for r in by[q]) for q in h.get("qids", []))]
    if left:
        print("\n已解开、关联题还没做完：")
        for h in left:
            print("- " + hold_line(h))


def cmd_q(a):
    if a.load:
        src = a.load
        if not os.path.exists(src):
            raise SystemExit(f"找不到 {src}")
        if os.path.splitext(src)[1].lower() not in (".md", ".txt"):
            raise SystemExit("只收 .md / .txt。docx/pdf 先转成文本（题号单独起行，如 “#### 3.28（填空题 1 分）”）再 --load。")
        os.makedirs(os.path.dirname(QFILE), exist_ok=True)
        raw = open(src, "rb").read()
        for enc in ("utf-8-sig", "gb18030"):
            try:
                text = raw.decode(enc)
                break
            except UnicodeDecodeError:
                continue
        with open(QFILE, "w", encoding="utf-8") as f:
            f.write(text)
        print(f"已复制到 {QFILE}，识别到 {len(load_questions())} 道题。")
        return
    qs = load_questions()
    if not qs:
        raise SystemExit("没有 case/题目.md（或认不出题号）。先 python tools/wp.py q --load <题目文件.md>")
    if a.list or not a.ids:
        for q in sorted(qs, key=qkey):
            print(f"{q}\t{one_line(qs[q]['text'], 70)}")
        print(f"共 {len(qs)} 题")
        return
    for q in a.ids:
        q = q.strip().rstrip(".")
        if q not in qs:
            print(f"### {q}：题目文件里没有这个题号")
            continue
        v = qs[q]
        print(f"### {v['head']}" + (f"　〔{v['part']}〕" if v["part"] else "") + f"\n{v['text']}\n")
        for h in (h for h in load_holds() if q in h.get("qids", [])):
            print(("〔已解开〕 " if h.get("status") == "done" else "〔等人工，先做别的题〕 ") + hold_line(h) + "\n")


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass
    ap = argparse.ArgumentParser(description="WP 报告管理")
    sp = ap.add_subparsers(dest="sub", required=True)
    p = sp.add_parser("add")
    p.add_argument("--q", required=True)
    p.add_argument("--a", required=True)
    for k in ("caliber", "evidence", "cmd", "keywords", "check", "steps", "notes", "reuse", "replace", "qid"):
        p.add_argument(f"--{k}", default="")
    p.add_argument("--force", action="store_true", help="同题已有不同答案 / 题干对不上时仍写入")
    p.set_defaults(fn=cmd_add)
    p = sp.add_parser("board")
    p.add_argument("--only-wp", action="store_true", help="只列有 WP 的题")
    p.set_defaults(fn=cmd_board)
    p = sp.add_parser("q")
    p.add_argument("ids", nargs="*")
    p.add_argument("--load", default="")
    p.add_argument("--list", action="store_true")
    p.set_defaults(fn=cmd_q)
    p = sp.add_parser("hold", help="登记要口令、材料里又找不到口令的对象（等人工）；不带参数列出全部")
    for k in ("q", "obj", "kind", "clue", "need", "done", "note"):
        p.add_argument(f"--{k}", default="")
    p.add_argument("--force", action="store_true", help="题号不在题目文件里时仍登记")
    p.set_defaults(fn=cmd_hold)
    p = sp.add_parser("find")
    p.add_argument("keywords", nargs="+")
    p.set_defaults(fn=cmd_find)
    sp.add_parser("list").set_defaults(fn=cmd_list)
    p = sp.add_parser("show")
    p.add_argument("id")
    p.set_defaults(fn=cmd_show)
    a = ap.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
