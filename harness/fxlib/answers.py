"""回答解析、风险标记、格式检查、回放判分。

风险标记的依据是《比赛发题手册》第六节的实测（2025 美亚杯团体赛，第一遍写了答案的 135 道）：
  口径里没有"推断"也没有另一种读法 → 答案行对 81%
  写了"推断""没有直接证据"       → 63%
  写了"若按…则为…""另一候选是…"  → 33%（对的值常常就在口径里）
"""
import json
import re
import unicodedata

from . import paper

wp = paper.wp

# 题号行的三种写法（2026 美亚杯团体赛当天的真实回答里都出现过）：
#   "### 59"、"#### 第 59 题"            → hash
#   "**59.**"、"**69. 答案：C**"          → bold（题号后面可以直接跟答案）
#   "59."、"59、"、"第 59 题"             → bare（正文里的"1. 先查…"也长这样，所以这种写法要求这一段里有"答案："）
#   题号前面可以带"第""题号""题目""问题""Q"（GLM 直连时把"### 题号"照字面写成了"### 题号 7"）
_QN = r"(?:第|题号|题目|问题|[Qq])?[ \t]*[:：]?[ \t]*(\d{1,3}(?:\.\d{1,3})?)(?!\d)[ \t]*"
_PUNCT = r"[.．、:：)）]"
HEAD_RE = re.compile(
    r"(?m)^[ \t]{0,3}(?:"
    r"(?P<hash>#{1,6}[ \t]*(?:\*\*)?[ \t]*" + _QN + r"(?:题)?[ \t]*" + _PUNCT + r"?[ \t]*(?:\*\*)?)"
    r"|(?P<bold>\*\*[ \t]*" + _QN + r"(?:题)?[ \t]*" + _PUNCT + r"?[ \t]*(?:\*\*)?)"
    r"|(?P<bare>" + _QN + r"(?:题[ \t]*" + _PUNCT + r"?|" + _PUNCT + r"))"
    r")[ \t]*(?P<rest>[^\n]*)$")
LABEL_RE = re.compile(r"(?m)^[ \t]*(?:[-*>][ \t]*)?(?:\*\*)?[ \t]*"
                      r"(?:【(答案|依据|口径)】[ \t]*[：:]?|(答案|依据|口径)[ \t]*(?:\*\*)?[ \t]*[：:])[ \t]*(?:\*\*)?[ \t]*")
ALT_RE = re.compile(r"若按|如果按|则为|另一(?:个)?候选|另一种(?:读法|理解|口径|算法)|也可能是|也可以是|两种(?:读法|理解|口径)")
# "无法直接读 getVer()，返回值按 manifest 的版本号作答"：拿旁的值顶替，没写"推断"二字也算（数证杯 2025 回放的 Q33）
INFER_RE = re.compile(r"推断|推测|推定|没有直接证据|无直接证据|未找到直接|估计|猜测|可能是|应该是|不确定|(?:无法|不能|未能|没能|没法)直接")
NONE_RE = re.compile(r"^\s*$|未查到|未解|未找到|无法(?:确定|判断|作答)|查不到|不详|需要(?:口令|密码|密钥)")
LOCK_RE = re.compile(r"需要(?:口令|密码|密钥)|加密|BitLocker|VeraCrypt", re.I)
LIMIT_RE = re.compile(r"已到限时|限时已到|时间已到")
PRIOR = {"高": 0.33, "中": 0.63, "低": 0.81}  # 各档答案行对的比例（发题手册实测，样本 15 / 19 / 101 题）


def _clean(s):
    s = s.strip()
    s = re.sub(r"^[*`\s]+|[*`\s]+$", "", s)
    return s.strip()


def _ans_line(s):
    """答案行里的 Markdown 强调符号去掉（"C**（说明）"、"`C`（说明）" 这类）。"""
    return _clean(re.sub(r"\*\*|`", "", s))


def tidy_choice(q, ans):
    """选择题的答案行只留选项字母："C（仅 II、III）"→ ("C", "（仅 II、III）")，"A、C"→ ("AC", "")。认不出字母就原样返回。"""
    if not (q["kind"] in ("单选", "多选", "选择") or len(paper.OPT_RE.findall(q["text"])) >= 2):
        return ans, ""
    m = re.match(r"^\s*([A-H](?:[\s,，、]*[A-H]){0,7})\s*(?:$|(?=[（(：:.．。；;，,\s]))(.*)$", ans, re.S)
    if not m:
        return ans, ""
    return re.sub(r"[\s,，、]", "", m.group(1)), m.group(2).strip()


def _head(m):
    kind = m.lastgroup if m.lastgroup in ("hash", "bold", "bare") else next(k for k in ("hash", "bold", "bare") if m.group(k))
    qid = next(g for g in m.groups()[1:6] if g and re.fullmatch(r"\d{1,3}(?:\.\d{1,3})?", g))
    return kind, qid


def _labels(block):
    got = {}
    labels = list(LABEL_RE.finditer(block))
    for j, lm in enumerate(labels):
        val = block[lm.end():labels[j + 1].start() if j + 1 < len(labels) else len(block)]
        got.setdefault(lm.group(1) or lm.group(2), _clean(val))
    return got


def parse_reply(text, expect):
    """pi 的回答 → {题号: {answer, basis, caliber, nolabel}}。只认 expect 里的题号。

    同一题写了几遍：取最后一遍有"答案："的；都没有"答案："时，题号行后面直接跟着的短内容算答案（nolabel=True）。"""
    text = text or ""
    want = set(expect)
    cands = []
    for m in HEAD_RE.finditer(text):
        kind, qid = _head(m)
        if qid in want:
            cands.append((m, kind, qid))

    def blocks(hs):
        for i, (m, kind, qid) in enumerate(hs):
            end = hs[i + 1][0].start() if i + 1 < len(hs) else len(text)
            yield m, kind, qid, m.group("rest") + "\n" + text[m.end():end]

    # "1. 先查…" 这种正文里的编号不是题号：没带"答案："的 bare 行去掉，免得把上一题的口径截断
    heads = [(m, kind, qid) for m, kind, qid, blk in blocks(cands) if kind != "bare" or "答案" in _labels(blk)]
    out = {}
    for m, kind, qid, blk in blocks(heads):
        got = _labels(blk)
        if "答案" in got:
            lines = [x for x in got["答案"].split("\n") if x.strip()]
            out[qid] = {"answer": _ans_line(lines[0]) if lines else "", "basis": got.get("依据", ""),
                        "caliber": got.get("口径", ""), "nolabel": False}
            continue
        if qid in out and not out[qid]["nolabel"]:
            continue
        rest = _ans_line(m.group("rest"))
        if re.fullmatch(r"[（(\[【].*[）)\]】]", rest):  # 只是抄了一遍题头，如"（单选题 1 分）"
            rest = ""
        if not rest and kind == "hash":
            body = [x for x in blk.split("\n")[1:] if x.strip() and not LABEL_RE.match(x)]
            rest = _ans_line(body[0]) if body else ""
        if rest and len(rest) <= 200:
            out[qid] = {"answer": rest, "basis": got.get("依据", ""), "caliber": got.get("口径", ""), "nolabel": True}
    return out


def flags_for(q, a, reply_text=""):
    """一道题的风险标记和档位（高 / 中 / 低）。q 是题目记录，a 是 parse_reply 的一项。"""
    ans, cal = a.get("answer", ""), a.get("caliber", "")
    fl = []
    if NONE_RE.search(ans):
        fl.append("加密待解" if LOCK_RE.search(ans + cal) else "未解")
    if ALT_RE.search(cal):
        fl.append("另读法")
    if INFER_RE.search(cal) or INFER_RE.search(ans):
        fl.append("推断")
    if LIMIT_RE.search(reply_text[:400]):
        fl.append("限时")
    if a.get("nolabel"):
        fl.append("没写答案行")
    if "未解" not in fl and "加密待解" not in fl:
        fl += format_flags(q, ans)
    high = any(f in ("未解", "加密待解", "另读法") or f.startswith("格式") for f in fl)
    risk = "高" if high else "中" if fl else "低"
    return fl, risk


def fmt_example(text):
    """题干里的答案格式示例："…（答案格式：AAAAAA）（ ）"→ "AAAAAA"，"…（/root/root/）（ ）"→ "/root/root/"。
    "请按实际值填写"这类不是示例，返回空串。"""
    t = text.strip()
    m = (re.search(r"答案格式\s*为?\s*[:：]\s*([^（）()\n]+?)\s*[)）]?\s*(?:[（(]\s*[)）])?\s*$", t)
         or re.search(r"[（(]\s*([^（）()\n]+?)\s*[)）]\s*(?:[（(]\s*[)）])\s*$", t))
    ex = m.group(1).strip() if m else ""
    if not ex or re.search(r"按(?:照)?实际|如实|实际值|实际情况", ex):
        return ""
    if not m.group(0).lstrip("（(").startswith("答案格式") and re.search(r"[一-鿿]", ex):
        return ""  # 末尾括号里是一句说明，不是示例
    return ex


HEXISH = r"[0-9A-Fa-f]+(?:[-:][0-9A-Fa-f]+)*"


def format_flags(q, ans):
    """答案行的写法和题干要求、格式示例对不上的地方 → ["格式:…"]。只认能照规则直接改的（fix_format 会改），
    外加选择题没写字母、答案行过长两种（只标记）。"""
    body = q["text"]
    fl = []
    letters = re.sub(r"[\s,，、]", "", ans)
    if q["kind"] in ("单选", "多选", "选择") or len(paper.OPT_RE.findall(body)) >= 2:
        if not re.fullmatch(r"[A-H]{1,8}", letters):
            fl.append("格式:应写选项字母")
        elif q["kind"] == "单选" and len(letters) > 1:
            fl.append("格式:单选写了多个字母")
        return fl
    if NONE_RE.search(ans):
        return fl
    ex = fmt_example(body)
    cb = re.sub(r"[区區][分別别]大小[写寫]|大小[写寫]|大小[阶階楷]", "", body)  # "不区分大小写"不是要求小写
    if re.search(r"[细細]?[阶階楷].{0,4}英文|小楷|[细細][阶階楷]|全部小写|小写", cb) and re.search(r"[A-Z]", ans):
        if not re.search(r"大[阶階楷]|大写", cb):
            fl.append("格式:题干要小写")
    upper = re.search(r"大[阶階楷]|全部大写", cb) and not re.search(r"[细細][阶階楷]|小写", cb)
    # 示例是大写的十六进制：MAC（AA-AA-AA-AA-AA-AA）、哈希值这类，答案的字母也写大写。
    # 口令、密钥区分大小写，示例的 AAAAAA 多半只表示位数，不改
    hexex = re.fullmatch(r"[0-9A-F]+(?:[-:][0-9A-F]+)*", ex) and re.search(r"[A-F]", ex)
    if hexex and re.fullmatch(HEXISH, ans) and not re.search(r"密码|口令|密钥|秘钥|password|passwd|key", body, re.I):
        upper = upper or bool(re.search(r"[-:]", ex)) or bool(re.search(r"哈希|散列|hash|MD5|SHA|SM3|MAC|校验", body, re.I))
    if upper and re.search(r"[a-z]", ans):
        fl.append("格式:题干要大写")
    if re.search(r"%[0-9A-Fa-f]{2}", ans):
        fl.append("格式:百分号编码没还原")
    if ex:
        if ex.startswith("/") and ans.startswith("/") and len(ans) > 1 and not re.search(r"\s", ans):
            last = ans.rstrip("/").rsplit("/", 1)[-1]
            if ex.endswith("/") and not ans.endswith("/") and not re.fullmatch(r"[^.].*\.[A-Za-z0-9]{1,5}", last):
                fl.append("格式:示例末尾有斜杠")  # 最后一段像文件名（a.sh）的不补
            elif not ex.endswith("/") and ans.endswith("/"):
                fl.append("格式:示例末尾没有斜杠")
        if re.fullmatch(r"0[xX][0-9A-Fa-f]+", ex) and re.fullmatch(r"[0-9A-Fa-f]+", ans) and re.search(r"[0-9]", ans):
            fl.append("格式:示例带0x")
        if re.fullmatch(r"\d{2}月\d{2}日", ex) and re.fullmatch(r"\d{1,2}月\d{1,2}日", ans) and not re.fullmatch(r"\d{2}月\d{2}日", ans):
            fl.append("格式:示例是两位数")
        if re.fullmatch(r"\d{2}:\d{2}(?::\d{2})?", ex) and re.fullmatch(r"\d{1,2}:\d{1,2}(?::\d{1,2})?", ans) \
                and ans.count(":") == ex.count(":") and not re.fullmatch(r"\d{2}:\d{2}(?::\d{2})?", ans):
            fl.append("格式:示例是两位数")
        # 只补百分号，不换算：小数位数和示例一样（11.11% ← 33.33）才补，0.3333 这种是比值，不动
        if re.fullmatch(r"-?\d+(?:\.\d+)?%", ex) and re.fullmatch(r"-?\d+(?:\.\d+)?", ans) \
                and len(ans.partition(".")[2]) == len(ex[:-1].partition(".")[2]):
            fl.append("格式:示例带百分号")
        if re.fullmatch(r"\d+(?:\.\d+)+", ex) and "版本" in body and re.fullmatch(r"[vV]?\d+(?:\.\d+)+", ans):
            if ans[:1] in "vV" or ans.count(".") > ex.count("."):
                fl.append("格式:版本号照示例的段数")
    if len(ans) > 160:
        fl.append("格式:答案行过长")
    return fl


def load_key(path):
    """标准答案 → {题号: 答案}。认 JSON（{"12": "…"}），或每行"题号 + 分隔符 + 答案"（制表符、逗号、冒号、点、空格）。"""
    with open(path, encoding="utf-8-sig", errors="replace") as f:
        txt = f.read()
    if path.lower().endswith(".json"):
        return {str(k): str(v) for k, v in json.loads(txt).items()}
    key = {}
    for line in txt.splitlines():
        m = re.match(r"^\s*(?:#+\s*)?(?:第\s*)?(\d{1,3}(?:\.\d{1,3})?)\s*(?:题)?\s*(?:[\t,，:：、)）]|\.(?!\d)|\s)\s*(.+?)\s*$", line)
        if m and m.group(2):
            key[m.group(1)] = m.group(2)
    return key


def fix_format(q, ans, flags):
    """能照规则直接改对的写法问题：题干要小写 / 大写、百分号编码没还原，以及照格式示例改的
    （路径末尾斜杠、0x、日期时间补成两位数、百分号、版本号段数）。别的不动。"""
    import urllib.parse
    new = ans
    if "格式:百分号编码没还原" in flags:
        try:
            new = urllib.parse.unquote(new, errors="strict")
        except (UnicodeDecodeError, ValueError):
            pass
    if "格式:题干要小写" in flags:
        new = new.lower()
    if "格式:题干要大写" in flags:
        new = new.upper()
    if "格式:示例末尾有斜杠" in flags:
        new += "/"
    if "格式:示例末尾没有斜杠" in flags:
        new = new.rstrip("/") or "/"
    if "格式:示例带0x" in flags:
        new = "0x" + new
    if "格式:示例是两位数" in flags:
        new = re.sub(r"\d+", lambda m: m.group(0).zfill(2), new)
    if "格式:示例带百分号" in flags:
        new += "%"
    if "格式:版本号照示例的段数" in flags:
        n = fmt_example(q["text"]).count(".") + 1
        new = ".".join(new.lstrip("vV").split(".")[:n])
    return new


def same(a, b):
    """两个答案是不是同一个值（验证时判"两遍一致"用）：选择题比字母集合；其余比 canon 规范形，
    只差大小写、全半角、括号里的补充、引号空白、计数单位、路径末尾斜杠的算同一个。
    一个是另一个的一部分（nginx 和 webdevops/php-nginx:7.4）不算——那是两个答案，该裁定。"""
    return correct(a, b) != "错" or correct(b, a) != "错"


def near(a, b):
    """宽松的"差不多"：same，或者短的那个整段出现在长的里（wp.same_ans）。只在把裁定的回答对到甲乙两边时兜底用。"""
    return same(a, b) or wp.same_ans(a, b)


def canon(s):
    """比较用的规范形：全角转半角，去掉括号里的补充、引号、多余空白、末尾标点、数字后的计数单位、路径末尾的斜杠，小写。"""
    s = unicodedata.normalize("NFKC", str(s or ""))
    s = re.sub(r"\([^()]*\)", " ", s)
    s = re.sub(r"[`*\"'“”‘’「」]", "", s)
    s = " ".join(s.split()).strip(" 。.,;").lower()
    s = re.sub(r"(?<=\d)\s*(?:个|条|次|台|人|项|笔|张|位|元)$", "", s)
    return s.rstrip("/") if len(s) > 1 and s.rstrip("/") else s


def is_none(ans):
    return bool(NONE_RE.search(ans or ""))


def _strict(s):
    s = re.sub(r"[`*\"'“”「」]", "", str(s or ""))
    return " ".join(s.split()).strip(" 。.，,；;")


def correct(ans, key):
    """→ "对" / "写法不同" / "错"。
    标准答案是纯选项字母时比字母集合。其余：去掉引号空白后一字不差算"对"；只差大小写、全半角、括号里的补充、
    计数单位、路径末尾斜杠（canon 相同）算"写法不同"——值对了，但平台按字面判多半是错（发题手册第六节第 3 条）。
    只答了标准答案的一部分（nginx ↔ webdevops/php-nginx:7.4）算"错"。
    标准答案里用全角竖线“｜”隔开的是几种都算对的写法（官方给了多种写法、或平台两种都收），取最好的那个结论。"""
    if "｜" in key:
        rank = {"对": 0, "写法不同": 1, "错": 2}
        return min((correct(ans, k) for k in key.split("｜") if k.strip()), key=rank.get, default="错")
    k = re.sub(r"[\s,，、]", "", key)
    if re.fullmatch(r"[A-Ha-h]{1,8}", k):
        a = re.sub(r"[\s,，、]", "", ans)
        return "对" if re.fullmatch(r"[A-Ha-h]{1,8}", a) and set(a.upper()) == set(k.upper()) else "错"
    if _strict(ans) == _strict(key):
        return "对"
    return "写法不同" if canon(ans) == canon(key) else "错"
