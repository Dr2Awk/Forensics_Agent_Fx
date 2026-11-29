"""线索板：把"卡住的题"（需要）和"已经到手的口令、密钥、解开的内容"（已有）对起来，对上了就把卡住的题重发。

需要，两处来：
  wp/hold.jsonl      pi 卡在加密对象、缺符号、没打开的虚拟机上时，自己用 wp.py hold 登记的"等人工"（AGENTS.md 第四节）；
                     人解开后 `wp.py hold --done H-xx --note "<内容在哪 / 口令是什么>"` 销项。
  这次运行的答案      答案行是"未查到""需要口令"，或者口径里写了"需要口令"的题（没登记 hold 的也算）。
已有，四处来：
  case/keys.tsv      pi 用 tools/volkey.py add 登记的 BitLocker/LUKS 钥匙（恢复密钥、口令、BEK 文件），带解开了哪个卷。
  口令类题目的答案    题干在问密码、口令、密钥、PIN、助记词，而且答出来了。
  回答末尾的"线索："行  后端配了 clue_line = true 时，消息里会请 pi 把顺路碰到的口令、密钥写一行。
  人加的              fx clue add。

"线索："行写的是卡住的对象（"RAR 分卷压缩包口令（未解）｜<路径>"）时不算已有，见 is_need_clue。

补登等人工（check_holds，每批答完时）：卡在加密上、等人工里又没有这题的，先在同一会话里追问一句让 pi 用 wp.py hold
登记；pi 还是没登、回答里又写出了具体的加密文件，fx 代登一条（by = fx）；说不出是哪个对象的不硬登，fx board 单列。

冠军方案里跨检材的线索靠 Manager 发"OA 申请"、Leader 审批后转给别的 Manager。这里不让模型当中转：各检材的提取
结果本来就在同一个 case/ 里（cs 一搜全搜），缺的只是"别的会话已经查到了什么"和"人已经解开了什么"——这两样由
调度器按上面的规则对，对上了才花一次会话去重答（fx wake），同一条线索对同一道题只给一次。
"""
import hashlib
import os
import re
import time

from . import answers as A
from . import paper as P

wp = P.wp

CRED_Q_RE = re.compile(r"密码|口令|密钥|秘钥|私钥|助记词|恢复密钥|解锁图案|手势密码|PIN\s*码|\bPIN\b|passcode|password|"
                       r"passphrase|recovery\s*key|api[ _-]?key|secret|token", re.I)
NEED_RE = re.compile(r"需要(?:口令|密码|密钥)|等人工|未解(?:$|[，,。；;（(\s])|未解密|未解锁|打不开|无法(?:解密|打开)")
LOCK_RE = re.compile(r"口令|密码|密钥|加密|解密|password|passphrase|BitLocker|VeraCrypt|crypt|\bPIN\b", re.I)
CRED_RE = re.compile(r"口令|密码|密钥|秘钥|password|passphrase|\bPIN\b|BitLocker|VeraCrypt", re.I)
SURE_LOCK_RE = re.compile(r"需要(?:口令|密码|密钥)|未解密|未解锁|无法解密")
# 卡在这些上的题，口令线索帮不上：要人批准脱壳、运行样本、仿真（AGENTS.md 第五节，pi 不会自己做）
APPROVE_RE = re.compile(r"(?P<pack>脱壳|加固|加壳|jiagu)|(?P<run>(?:运行|执行|安装|动态(?:分析|调试)?)[^，,。；;]{0,8}(?:样本|程序|软件|APK|应用|exe)"
                        r"|动态(?:分析|调试|运行)|运行时(?:生成|解密|才)|沙箱)|(?P<emu>仿真|模拟器|虚拟机里运行)", re.I)
APPROVE_NAMES = {"pack": "脱壳", "run": "运行样本", "emu": "仿真"}
# 题干直接说答案是运行起来才有的值（运行后的返回值 / 请求、安装后生成的文件、“在安全的环境下安装”）。照代码静态推算常错
# （native 层写的值、运行时生成的哈希 / 时间戳；数证杯 2025 的 33、34 题就是这么丢的）：这类题没做过动态操作的，答了也列出来让人定。
RUNTIME_Q_RE = re.compile(r"运行后|运行时|运行(?:该|此|这个)?(?:程序|软件|样本|应用|APP|apk|exe)后|安装(?:该|此|这个)?(?:程序|软件|样本|应用|APP|apk)?后"
                          r"|在安全的(?:环境|虚拟机|沙箱)[下中里]?(?:安装|运行)|动态(?:运行|调试)", re.I)
RUNTIME_KIND = "运行时取值"
CLUE_LINE_RE = re.compile(r"(?m)^[ \t]*(?:[-*>][ \t]*)?(?:\*\*)?[ \t]*线索[ \t]*(?:\*\*)?[ \t]*[:：][ \t]*(?:\*\*)?[ \t]*(.*?)[ \t]*$")
# "线索：无（本次未碰到可用于解密其他对象的口令…）"也是没有（数证杯重跑里被当成一条口令记上了）；"无敌123"这种值照收
NO_CLUE_RE = re.compile(r"^(?:(?:本次)?(?:无|没有|没碰到|未碰到|未发现|none|n/a)\s*(?:[（(，,][^｜|]*)?|-|—)?[。.]?$", re.I)
CLUE_NOTE = ("查的过程中碰到口令、密钥、助记词、PIN、解锁图案这类能打开别的东西的值（这几道题用不上的也算），"
             "在全部题目答完之后另起一行写“线索：<是什么的口令或密钥>｜<值，照原样>｜<出处>”，一条一行；没碰到就不写。")
MAX_OFFER = 20  # 一次重发最多带几条线索


def clue_id(value):
    return "c" + hashlib.sha1(" ".join(value.split()).encode("utf-8")).hexdigest()[:6]


def split_clues(text):
    """回答里的"线索："行 → (去掉这些行以后的回答, [{what, value, where}])。
    先摘掉再解析题号，免得它们被算进最后一题的口径。"""
    found = []

    def take(m):
        body = re.sub(r"\*\*|`", "", m.group(1)).strip()
        if NO_CLUE_RE.match(body):
            return ""
        parts = [p.strip() for p in re.split(r"\s*[｜|]\s*", body)]
        if len(parts) >= 3:
            what, value, where = parts[0], parts[1], "｜".join(parts[2:])
        elif len(parts) == 2:
            what, value, where = parts[0], parts[1], ""
        else:
            what, value, where = "", parts[0], ""
        if 3 <= len(value) <= 300:
            found.append({"what": what[:120], "value": value, "where": where[:200]})
        return ""

    return CLUE_LINE_RE.sub(take, text or ""), found


def _stem(q):
    """题干（不含选项行）。"""
    return "\n".join(x for x in q["text"].split("\n") if not P.OPT_RE.match(x))


def brief(q, n=60):
    """题干里真正在问的那半句（去掉题型分值行、"请根据…回答以下问题："、答案格式说明）。"""
    lines = [x.strip() for x in _stem(q).split("\n") if x.strip()]
    lines = [x for x in lines if not re.fullmatch(r"[\[【（(].{0,30}?\d+(?:\.\d+)?\s*分[)）]?.{0,3}", x)] or lines
    s = re.sub(r"^[\[【][^\]】]{1,12}[\]】]\s*\S{0,16}?[（(]\d+(?:\.\d+)?\s*分[)）]\s*", "", " ".join(lines))
    s = re.sub(r"^.{0,40}?回答(?:以下|下列)问题\s*[:：]\s*", "", s)
    s = re.sub(r"[（(【]\s*(?:答案)?格式.*$", "", s).strip()
    return s[:n] + ("…" if len(s) > n else "")


def is_choice(q):
    return q["kind"] in ("单选", "多选", "选择", "判断") or len(P.OPT_RE.findall(q["text"])) >= 2


KEY_TYPE_CN = {"recovery_key": "恢复密钥", "passphrase": "口令", "file": "BEK 启动密钥文件", "raw": "十六进制原始密钥"}


def key_rows():
    """tools/volkey.py 登记的 BitLocker/LUKS 钥匙（case/keys.tsv）：pi 在材料里找到、登记过的恢复密钥、口令、BEK 文件，
    结果列写着解开了哪个卷（→ files.tsv 的 fsN）或没解开。"""
    try:
        import volkey
    except ImportError:
        return []
    return [r for r in volkey.read_tsv(volkey.KEYS, volkey.KEY_COLS) if r.get("值")]


VOL_KIND = {"bitlocker": "BitLocker 卷", "luks": "LUKS 卷"}


def vol_unlocks():
    """已经解开的 BitLocker/LUKS 卷（case/locks.tsv 状态“已解开”）→ {检材编号: [{id, kind, obj, note, t, status, src}]}。
    t 是解开的时间：取解开它的钥匙的登记时间（volkey add 当场就试着解开），查不到取 locks.tsv 的检查时间。
    数证杯 2025 第 47 题（BitLocker 分区里最后修改的文件）：答的时候卷还锁着，口径只写了“需解密后统计”，没写“要口令”，
    不算卡在口令上；后来 K-01 把卷解开了，fx wake 却不重发它。现在答的时候卷还锁着、没答出来的题照发，带上卷在哪。"""
    try:
        import volkey
    except ImportError:
        return {}
    kt = {r.get("编号"): r.get("登记时间") or "" for r in key_rows()}
    out = {}
    for r in volkey.read_tsv(volkey.LOCKS, volkey.LOCK_COLS):
        if r.get("状态") != "已解开" or not r.get("编号"):
            continue
        ks = [k for k in re.split(r"[\s,，;；、]+", r.get("解开用") or "") if k]
        t = max((kt.get(k, "") for k in ks), default="") or r.get("检查时间") or ""
        eid, no, fs = r["编号"], r.get("卷号") or "?", r.get("文件系统") or "fsN"
        try:
            size = f"{int(r.get('大小') or 0) / 2**20:,.0f} MB"
        except ValueError:
            size = r.get("大小") or "大小不明"
        kind = VOL_KIND.get((r.get("类型") or "").lower(), "加密卷")
        out.setdefault(eid, []).append({
            "id": f"{'+'.join(ks) or '卷'}@{eid}#{no}", "kind": kind, "status": "done", "src": "vol", "t": t,
            "obj": f"{eid} 第 {no} 个卷「{r.get('卷名') or '没有卷名'}」（{size}，{kind}" + (f"，{r['说明']}" if r.get("说明") else "") + "）",
            "note": f"用 {'、'.join(ks) or '登记的钥匙'} 解开（{t[:16] or '时间不明'}）。卷里的文件已并进 case/{eid}/files.tsv 和 smalltext.txt"
                    f"（{fs} 开头的行，cs 能搜到）；dissect 的工具（fslist、target-query、win_facts、mft_carve…）打开这块镜像时自动解锁，"
                    f"路径照抄 files.tsv 的 `{fs}:/…`。上次答的时候这个卷还锁着、卷里的文件不在清单里，题目要的东西多半就在卷里，先在 {fs} 里找",
        })
    return out


def haves(board, qs, answers):
    """到手的口令、密钥 → [{id, value, what, where, src}]，同一个值只留最早的一条。"""
    out, seen, gone = [], set(), set()
    evs = board.events()
    for e in evs:
        if e.get("kind") == "clue_rm":
            gone.add(e.get("id"))

    def add(value, what, where, src):
        cid = clue_id(value)
        if cid in seen or cid in gone:
            return
        seen.add(cid)
        out.append({"id": cid, "value": value, "what": what, "where": where, "src": src})

    for e in evs:
        if e.get("kind") == "clue" and not is_need_clue(e):
            add(e["value"], e.get("what", ""), e.get("where", ""), e.get("src", "人工"))
    for r in key_rows():
        tn = KEY_TYPE_CN.get(r.get("类型"), r.get("类型") or "钥匙")
        add(r["值"], f"加密卷钥匙 {r['编号']}（{tn}）" + (f"，{r['结果']}" if r.get("结果") else ""), r.get("出处", ""), "密钥表")
    for q in sorted(answers, key=P.qkey):
        e, v = answers[q], qs.get(q)
        if not v or is_choice(v) or A.is_none(e["answer"]) or not CRED_Q_RE.search(_stem(v)):
            continue
        add(e["answer"], brief(v), f"第 {q} 题的答案（{'+'.join(e['ev'])}）", "答案")
    return out


def blocked(q, answers, sent, held):
    """这道题是不是卡住了（没有实在的答案）。"""
    e = answers.get(q)
    if not e:
        return bool(sent.get(q) or q in held)
    fl = e.get("flags", [])
    return (A.is_none(e["answer"]) or "加密待解" in fl or "未解" in fl
            or bool(NEED_RE.search(e.get("answer", "") + " " + e.get("caliber", ""))))


def needs(board, plan, qs, answers):
    """卡住的题 → {题号: {"holds": [等人工登记…], "lock": 卡在口令或加密上}}，以及 hold 列表。"""
    routes = plan["routes"]
    holds = [h for h in wp.load_holds() if any(q in routes for q in h.get("qids", []))]
    held = {}
    for h in holds:
        for q in h.get("qids", []):
            held.setdefault(q, []).append(h)
    sent = board.sent_counts()
    out = {}
    for q in routes:
        if not routes[q]["ev"] or not blocked(q, answers, sent, held):
            continue
        hs = held.get(q, [])
        e = answers.get(q) or {}
        txt = " ".join([e.get("answer", ""), e.get("caliber", "")] + [f"{h.get('kind', '')} {h.get('obj', '')}" for h in hs])
        lock = is_lock(e, hs, txt) or (A.is_none(e.get("answer", "")) and (lock_fail(e) or bool(text_locks(e))))
        if hs or lock:
            out[q] = {"holds": hs, "lock": lock}
    return out, holds


def is_lock(e, hs, txt):
    """卡在口令、加密上（给口令线索有用）。只说"未解""打不开""等人工"的，要有口令或加密的字眼才算；
    卡在加固脱壳上的（360 加固的 DEX 也叫"加密"）不算，除非同时提到口令、密钥。"""
    if "加密待解" in e.get("flags", []) or SURE_LOCK_RE.search(txt):
        return True
    if not (NEED_RE.search(txt) or hs):
        return False
    if not LOCK_RE.search(txt):
        return False
    return bool(CRED_RE.search(txt)) or not APPROVE_RE.search(txt)


def approved_before(board):
    """已经跟着 fx approve 做过动态操作的题号"""
    return {q for e in board.events() if e.get("kind") == "approve" for q in e.get("qids", [])}


# 检材本身是程序的（APK / exe 安装包…）：只有这类题的“运行后”要真跑；流量包、镜像里问“木马运行后的进程 ID”，答案就在检材里
PROG_EXT = (".apk", ".apks", ".xapk", ".ipa", ".hap", ".exe", ".msi", ".dll", ".sys", ".so", ".elf", ".jar", ".dex")


def prog_questions(routes, ev_src):
    """检材本身是程序文件的题号（按检材原路径的扩展名认；ev_src 的值是“原路径 → 说明”，只看箭头前面）"""
    progs = {e for e, s in (ev_src or {}).items()
             if str(s).split(" → ", 1)[0].strip().lower().rstrip("\\/").endswith(PROG_EXT)}
    return {q for q, r in routes.items() if any(e in progs for e in r.get("ev", []))}


def approvals(answers, qs=None, done=(), prog=None):
    """要人批准动态操作的题 → {题号: "脱壳"…}。这类操作 pi 要人批准才做，总表单独列出来，让人早点决定做不做，而不是等到最后才发现。
    - 没答出来、口径里写着要脱壳 / 运行样本 / 仿真的；
    - 题干说答案是运行起来才有的值（RUNTIME_Q_RE）：没答出来的照列；答了但还没做过动态操作（不在 done 里）的也列——
      多半是照代码推算的，native 层、运行时生成的值常错。只算检材本身是程序的题（prog；不给就不筛）。
    qs 不给就只看口径（旧行为）。"""
    out = {}
    for q, e in answers.items():
        none = A.is_none(e.get("answer", ""))
        kinds = []
        if none:
            for m in APPROVE_RE.finditer(e.get("caliber", "")):
                k = APPROVE_NAMES[m.lastgroup]
                if k not in kinds:
                    kinds.append(k)
        if qs and (prog is None or q in prog) and (none or q not in done) and RUNTIME_Q_RE.search((qs.get(q) or {}).get("text", "")):
            kinds.append(RUNTIME_KIND)
        if kinds:
            out[q] = "、".join(kinds)
    return out


def runtime_kind(text):
    """fx approve --only 点名、但自动清单里没有的题：按题干猜操作类型"""
    return RUNTIME_KIND if RUNTIME_Q_RE.search(text or "") else "动态操作"


def approve_note(qids, ap, routes):
    """fx approve 重发时附的说明：用户已同意对这些题做动态操作（脱壳 / 运行样本 / 仿真）。
    文案里带“同意用火眼仿真”和“--user-approved”，守卫的 emuApproved 认得（放行一条 emu.py）；雷电 run 由 pi 带 user_approved:true（MCP 把关）。"""
    kinds = []
    for q in qids:
        for k in (ap.get(q, "") or "").split("、"):
            if k and k not in kinds:
                kinds.append(k)
    kd = "、".join(kinds) or "脱壳 / 运行样本 / 仿真"
    lines = [
        f"用户已同意用火眼仿真、雷电APP智能分析对下面这些题做动态操作（{kd}）。你可以带 user_approved:true（雷电 run：脱壳 / 动态 / 抓包 / Frida）"
        "或 --user-approved（emu.py：建虚拟机 / 开机 / 回快照）去做，做完按动态结果作答。",
        "规矩还在：原始检材只读；样本和虚拟机操作只在副本 / 沙箱里（emu.py 只认 tmp/nested/ 下的副本，开机前自动断外网、拍快照）；"
        "一次只做这一批批准的操作，别顺手做别的；做完按脱壳产物 / 运行后生成的文件 / 仿真里看到的内容作答，答不出就照常写“未查到”和已查路径。",
        "按题要做的：",
    ]
    for q in qids:
        k = ap.get(q, "") or "动态操作"
        how = {
            "脱壳": "雷电 `apk_report(..., decompile:true)` 或 run 脱壳任务，读 unpack_files 里脱出来的 dex，再 jadx/apkpack 分析",
            "运行样本": "可执行程序在火眼仿真 / VMware 里跑（emu.py create/start，只认 tmp/nested/ 副本），或 APK 用雷电动态；看运行后生成的文件、注册表、流量",
            "仿真": "emu.py create/start 把磁盘副本建成虚拟机启动，看运行状态",
            RUNTIME_KIND: "题干问的是运行起来才有的值，以真跑拿到的为准，别只照代码推算（native 层写的值、运行时算出的哈希 / 时间戳 / 版本号静态推算常错）："
                          "APK 先脱壳看清是哪个方法 / 哪个字符串，再用雷电 Frida hook 它拿实际返回值或参数（`frida catalog` 找现成能力；"
                          "自己写的脚本先 `frida add` 再 `frida start`，`frida results` 读输出），网络请求可 `capture start` 抓包；"
                          "exe 在仿真 / 虚拟机里装好跑起来再看。真跑拿不到时才按代码推算，口径写明“推算，未实际运行”",
        }
        tips = "；".join(how[x] for x in k.split("、") if x in how)
        lines.append(f"- 第 {q} 题（{k}）：{tips}")
    return "\n".join(lines)


def offered(board):
    """每道题已经给过哪些线索、哪些解开说明 → {题号: {线索号或 H-xx…}}。"""
    got = {}
    for e in board.events():
        if e.get("kind") == "wake":
            for q, ids in (e.get("offered") or {}).items():
                got.setdefault(q, set()).update(ids)
    return got


def last_try(board):
    """每道题最近一次发出去（解题、验证、重发、审批）或记下回答的时间 → {题号: "YYYY-MM-DD HH:MM:SS"}"""
    out = {}
    for e in board.events():
        if e.get("kind") not in ("batch_start", "answer"):
            continue
        t = e.get("t") or ""
        for q in e.get("qids") or ([e["qid"]] if e.get("qid") else []):
            if t > out.get(q, ""):
                out[q] = t
    return out


def wake_plan(board, plan, qs, answers, only=()):
    """该重发哪些题、各带什么 → {题号: {"done": [解开的 hold、新解开的加密卷…], "clues": [线索…], "holds": [还开着的 hold…],
    "named": 是不是点名的}}。三种题会发：
    - 卡在口令、等人工上的（needs）：它的 hold 有人解开了，或者有还没给过它的口令线索；
    - 没答出来、答的时候检材上的加密卷还锁着、现在解开了的（vol_unlocks；按答案时间和解开时间比）；
    - only：fx wake --only 点名的题，没答出来就照发（有实在答案的不发），给过的线索、卷再给一次。"""
    nd, _ = needs(board, plan, qs, answers)
    hv = haves(board, qs, answers)
    off = offered(board)
    vu = vol_unlocks()
    tried = last_try(board) if vu else {}
    only = set(only or ())
    out = {}
    for q, r in plan["routes"].items():
        n, e, named = nd.get(q), answers.get(q), q in only
        none = bool(e) and blocked(q, answers, {}, {})  # 答过、但没有实在的答案
        if not (n or none or (named and not e)):
            continue
        seen = set() if named else off.get(q, set())
        holds = n["holds"] if n else []
        done = [h for h in holds if h.get("status") == "done" and h["id"] not in seen]
        # 卷解开以后这道题又发过（wake 过、还是没答出来，回答不记）就不再因为这个卷发
        done += [v for ev in r.get("ev", []) for v in vu.get(ev, [])
                 if v["id"] not in seen and (named or tried.get(q, "") < v["t"])]
        cl = [c for c in hv if c["id"] not in seen][:MAX_OFFER] if n and n["lock"] else []
        if done or cl or named:
            out[q] = {"done": done, "clues": cl, "holds": [h for h in holds if h.get("status") != "done"], "named": named}
    return out


def wake_note(qids, wk, answers):
    """重发卡住的题时附在消息里的说明。"""
    lines = ["这几道题上次卡住了（要口令，或者内容没打开）。现在有新情况，接着做："]
    dn = {}
    for q in qids:
        for h in wk[q]["done"]:
            dn.setdefault(h["id"], (h, []))[1].append(q)
    for hid, (h, hq) in dn.items():
        if h.get("src") == "vol":
            lines.append(f"- {h['obj']} 已经解开，关联第 {'、'.join(hq)} 题：{h['note']}")
            continue
        lines.append(f"- {hid}（{h.get('kind') or '加密'}：{h.get('obj')}）已经由人解开，关联第 {'、'.join(hq)} 题："
                     f"{h.get('note') or '（没写内容在哪，先找找解开后的文件）'}")
    nm = [q for q in qids if wk[q].get("named")]
    if nm:
        lines.append(f"- 第 {'、'.join(nm)} 题是人点名重发的：上次没答出来。检材的提取结果可能有更新（新解开的卷、新跑的提取、人补的材料），"
                     "按查找顺序从 cs 重新查一遍，别照抄上次的结论；还是查不到，照常写“未查到”和查过的路径。")
    cl = {}
    for q in qids:
        for c in wk[q]["clues"]:
            cl.setdefault(c["id"], c)
    if cl:
        lines.append("- 别的题、别的检材里已经查到的口令和密钥（都是材料里现成的，拿来试不算猜）：")
        for c in cl.values():
            lines.append(f"    · {c['what'] or '用途没写'}：{c['value']}" + (f"（出处：{c['where']}）" if c["where"] else ""))
        lines.append("  逐个试能不能打开卡住的对象。打开了就接着答；都打不开照旧写“需要口令，未解”，口径里写试过哪几个。")
        if any(c.get("src") == "密钥表" for c in cl.values()):
            lines.append("  “加密卷钥匙”写着“解开 … → fsN”的：那个 BitLocker/LUKS 卷已经解开，卷里的文件在 case/<编号>/files.tsv 的 fsN 行"
                         "（cs 能搜），dissect 的工具打开镜像时自动解锁，不用再试它。卡住的还是 BitLocker/LUKS 卷的，拿上面的值 "
                         "`dx tools/volkey.py add \"<值>\" --where \"<出处>\" --image <编号>` 试。")
    for q in qids:
        e = answers.get(q)
        still = "；".join(f"{h['id']} {h.get('obj')}" for h in wk[q]["holds"])
        if e:
            cal = " ".join((e.get("caliber") or "").split())
            lines.append(f"- 第 {q} 题上次的回答：{e['answer']}｜{cal[:200]}" + (f"｜还在等人工：{still}" if still else ""))
        elif still:
            lines.append(f"- 第 {q} 题还在等人工：{still}")
    return "\n".join(lines)


# ---------------------------------------------------------------- 补登等人工
# AGENTS.md 第四节要 pi 卡在加密对象上时 wp.py hold 登记，人交卷前用 wp.py board 的"等人工"一节去解。2026-11-20 数证杯
# 56/57 重跑：pi 卡在 VeraCrypt 容器和带口令的分卷 RAR 上，一条都没登，看板写"等人工 0 项"，人就看不到该去解哪个。
NEED_CLUE_RE = re.compile(r"未解|待解|未知|没找到|未找到|找不到|没解开|未解开|打不开|缺(?:口令|密码|密钥)|需要(?:口令|密码|密钥)")
# 加密对象的路径：fsN:/…、盘符路径、套着的镜像里的路径（123.vhd:/…）；反引号里的整段照收（路径里可能有空格）
OBJ_PFX = r"(?:fs\d+:/|(?<![A-Za-z])[A-Za-z]:[\\/]|[\w.\-一-鿿]+\.(?:vhdx?|vmdk|e01|img|iso|wim|vdi|qcow2):/)"
_PCH = r"[^\s，,。；;：:（）()、｜|`'\"<>“”‘’]"  # 路径里能出现的字（中文标点、括号、竖线算断开）
OBJ_PATH_RE = re.compile(OBJ_PFX + _PCH + "*", re.I)
# 没加反引号、带空格的路径："fs1:/…/公司资料/windows login .txt" 只认到 windows 为止。后面三段以内有扩展名的，接上
PATH_TAIL_RE = re.compile(r"(?:[ \t]+" + _PCH + r"+){0,2}?[ \t]+" + _PCH + r"*\.[A-Za-z0-9]{1,5}(?![A-Za-z0-9])")
EXT_END_RE = re.compile(r"\.[A-Za-z0-9]{1,5}$")
ELLIPSIS_RE = re.compile(r"\.\.\.|…")  # 回答里中间省略了的路径（Temp-.../Attach/x.rar）
OBJ_TICK_RE = re.compile(r"`([^`\n]{3,300})`")
OBJ_NAME_RE = re.compile(r"[\w.+\-一-鿿]+\.(?:rar|zip|7z|hc|tc|kdbx|bek|gpg|pgp|aes|enc|axx)(?![A-Za-z0-9])", re.I)
NOT_OBJ_RE = re.compile(r"\.(?:exe|dll|sys|lnk|pf|tsv|csv|txt|log|md|py|json|xml|html?|ini|reg|evtx|png|jpe?g|gif|bmp)$", re.I)
LOCK_CTX_RE = re.compile(r"口令|密码|密钥|加密|password|passphrase|encrypt|VeraCrypt|TrueCrypt|BitLocker|LUKS", re.I)
OPENED_RE = re.compile(r"已解开|已经解开|解开了|能解出|已解密|打开了|已打开")
# 老判法不认、卡在加密上常见的说法（2026-11-20 数证杯 57 实测：“报‘口令无效或文件损坏’”“均无法通过该成员的校验”
# “位于未解开的 BitLocker 卷上”，答案行只写“未查到”）
LOCK_FAIL_RE = re.compile(r"(?:口令|密码|密钥)(?:无效|错误|不对)|未解锁|没解锁|无法解锁|未解密|无法解密|带(?:口令|密码)|(?<![重主])要(?:口令|密码)|"
                          r"(?:口令|密码|密钥)[^，,。；;]{0,6}(?:没找到|未找到|找不到)|(?:没有|缺少?)(?:口令|密码|密钥)(?!保护)")
# 只说“没解开 / 校验不过”的，同一句里还得有口令、加密一类的字：“安装包的数据块未能解开”是格式问题，不是口令
OPEN_FAIL_RE = re.compile(r"解不开|无法解开|未能解开|没能解开|未解开|没解开|校验失败|无法通过[^，,。；;]{0,10}校验")
# 说 BitLocker/LUKS 卷没解开的句子 → 登记 case/locks.tsv 里还锁着的那个卷（volkey 解开它时这条自动销项）
VOL_CTX_RE = re.compile(r"BitLocker|LUKS|加密(?:的)?(?:分区|卷)", re.I)
VOL_SHUT_RE = re.compile(r"未解开|没解开|未能解开|未解锁|没解锁|无法解锁|锁着|没找到[^，,。；;]{0,8}(?:恢复密钥|密钥|口令)|"
                         r"(?:恢复密钥|密钥)[^，,。；;]{0,6}(?:没找到|未找到|找不到)")
NO_OBJ_RE = re.compile(r"第\s*([0-9]+(?:\.[0-9]+)*)\s*题\s*\**\s*[:：]\s*\**\s*(?:没有|无|不是|未卡|并非)([^\n]*)")
EXT_KIND = {"rar": "加密 RAR 压缩包", "zip": "加密 ZIP 压缩包", "7z": "加密 7z 压缩包", "hc": "VeraCrypt 容器", "tc": "TrueCrypt 容器",
            "kdbx": "KeePass 密码库", "bek": "BitLocker 启动密钥文件", "gpg": "PGP/GPG 加密文件", "pgp": "PGP/GPG 加密文件",
            "doc": "加密 Office 文档", "docx": "加密 Office 文档", "xls": "加密 Office 文档", "xlsx": "加密 Office 文档",
            "ppt": "加密 Office 文档", "pptx": "加密 Office 文档", "pdf": "加密 PDF", "db": "加密数据库", "sqlite": "加密数据库"}
CTX_KIND = [(r"VeraCrypt", "VeraCrypt 容器"), (r"TrueCrypt", "TrueCrypt 容器"), (r"BitLocker", "BitLocker 加密卷"),
            (r"LUKS", "LUKS 加密卷"), (r"压缩包|分卷|\bRAR\b|\bZIP\b|\b7z\b", "加密压缩包"), (r"数据库|sqlite|\.db\b", "加密数据库"),
            (r"文档|docx?|xlsx?|pdf", "加密文档")]


def is_need_clue(c):
    """“线索：”行写的是卡住的对象（“RAR 分卷压缩包口令（未解）｜<路径>”），不是到手的口令：不发给别的题去试。"""
    return bool(NEED_CLUE_RE.search(c.get("what") or "") or NEED_CLUE_RE.match(c.get("value") or ""))


def norm_obj(s):
    """和 wp.py hold 一样认"同一个对象"：斜杠、反斜杠、空白都算一个分隔，不分大小写。"""
    return re.sub(r"[\\/\s]+", "/", (s or "").strip()).lower()


def stuck_on_lock(qv, r, text=""):
    """一道刚答完的题（parse_reply 的一项）是不是卡在口令、加密上：和 needs() 对已记答案的判法一样。"""
    ans, cal = r.get("answer", ""), r.get("caliber", "")
    fl = A.flags_for(qv, r, text)[0]
    if not (A.is_none(ans) or "加密待解" in fl or "未解" in fl or NEED_RE.search(ans + " " + cal)):
        return False
    return is_lock({"answer": ans, "caliber": cal, "flags": fl}, [], ans + " " + cal) or lock_fail(r) or bool(text_locks(r))


def fail_said(s):
    """这段话说了被口令挡住、没打开：口令无效、要口令、没解密一类直接认；只说“没解开 / 校验不过”的要同一句里有口令、加密字样。"""
    return bool(LOCK_FAIL_RE.search(s or "")) or any(
        OPEN_FAIL_RE.search(x) and LOCK_CTX_RE.search(x) for x in re.split(r"[。；;\n]", s or ""))


def lock_fail(e):
    return fail_said("。".join(e.get(k) or "" for k in ("answer", "basis", "caliber")))


def text_locks(e):
    """依据、口径里写出的被口令挡住的具体文件。口径没写“需要口令”的也认：数证杯 57 写的是
    “…`fs1:/…/软件.part1.rar`…带口令…均解不开”和“需先解开该分卷 RAR 的口令，未爆破”，按老判法不算卡在加密上。"""
    return lock_objects("；".join(x for x in (e.get("basis"), e.get("caliber")) if x))


def obj_kind(obj, ctx):
    name = re.split(r"[\\/]", obj)[-1]
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if ext in EXT_KIND:
        return EXT_KIND[ext]
    for rx, k in CTX_KIND:
        if re.search(rx, ctx, re.I):
            return k
    return "加密（类型没写明）"


def base_name(p):
    return re.split(r"[\\/]", (p or "").strip())[-1].lower()


def obj_paths(s):
    """一段话里的路径（fsN:/…、盘符、套着的镜像）和加密文件名 → [(值, 起, 止)]。只有卷根的（fs2:/、C:\\）不算具体对象。"""
    cands = []
    for m in OBJ_TICK_RE.finditer(s):  # 反引号里的整段照收（路径里可能有空格）
        v = m.group(1).strip()
        pm = re.match(OBJ_PFX, v, re.I)
        if (pm and v[pm.end():].strip("./\\")) or (not pm and OBJ_NAME_RE.fullmatch(v)):
            cands.append((v, m.start(), m.end()))
    rest = OBJ_TICK_RE.sub(lambda m: " " * len(m.group(0)), s)
    for m in OBJ_PATH_RE.finditer(rest):
        v, end = m.group(0), m.end()
        if not EXT_END_RE.search(v):
            t = PATH_TAIL_RE.match(rest, end)
            if t:
                v, end = v + t.group(0), t.end()
        pm = re.match(OBJ_PFX, v, re.I)
        if v[pm.end():].strip("./\\"):
            cands.append((v.rstrip("./"), m.start(), end))
    cands += [(m.group(0), m.start(), m.end()) for m in OBJ_NAME_RE.finditer(rest)]
    return cands


def full_path(obj, clues=()):
    """回答里中间省略成 ... 的路径：同一批“线索：”行里有同名的完整路径就换成它，人照着就能找到。"""
    if not ELLIPSIS_RE.search(obj):
        return obj
    b = base_name(obj)
    for c in clues:
        for s in (c.get("value") or "", c.get("where") or ""):
            for v, _, _ in obj_paths(s):
                if base_name(v) == b and not ELLIPSIS_RE.search(v):
                    return v
    return obj


def lock_objects(text):
    """回答里写出来的、被口令挡住的具体文件 → [{obj, kind, ctx}]。只认和"口令 / 加密"写在同一句里的路径或加密文件名，
    句里说这个对象已经解开的不算；.exe、.txt、.tsv 这类不是加密容器的路径不算。说不出路径的返回空（不硬登）。"""
    out, seen = [], set()
    sents = re.split(r"[。；;\n]", text or "")
    for i, sent in enumerate(sents):
        here = bool(LOCK_CTX_RE.search(sent))
        nxt_s = sents[i + 1] if i + 1 < len(sents) else ""
        # 口令写在下一句的也认（“程序本体在 `…/软件.part1.rar`（Rar5…）。用口令 … 报‘口令无效’”），只限加密压缩包、容器这类扩展名，
        # 而且下一句得说没打开（口令无效、解不开、要口令…）：只提到“口令”（“口令另外查”“用口令 … 已解开”）的不算
        ahead = fail_said(nxt_s)
        if not (here or ahead):
            continue
        ctx = sent if here else f"{sent}。{nxt_s}"
        cands = obj_paths(sent)
        for v, start, end in cands:
            if len(v) < 4 or NOT_OBJ_RE.search(v) or not (here or OBJ_NAME_RE.fullmatch(base_name(v))):
                continue
            # 说"已解开"的只看紧挨着它的字：前面同一小句里的十几个字、后面到下一个对象为止的 25 个字
            prv = max([e for _, _, e in cands if e <= start] or [0])
            nxt = min([s for _, s, _ in cands if s >= end] or [len(sent)])
            before = re.split(r"[，,、]", sent[max(prv, start - 15):start])[-1]
            if OPENED_RE.search(before) or OPENED_RE.search(sent[end:min(end + 25, nxt)]):
                continue
            k = norm_obj(v)
            if k in seen or any(s.endswith("/" + k) or s == k for s in seen):
                continue
            seen.add(k)
            out.append({"obj": v, "kind": obj_kind(v, ctx), "ctx": " ".join(ctx.split())[:200]})
    # 只写了文件名的、中间省略成 ... 的，和别处写了完整路径的是同一个时去掉
    full = [norm_obj(o["obj"]) for o in out]
    keep = [o for o, k in zip(out, full) if not any(f != k and f.endswith("/" + k) for f in full)]
    return [o for o in keep if not (ELLIPSIS_RE.search(o["obj"]) and any(
        x is not o and not ELLIPSIS_RE.search(x["obj"]) and base_name(x["obj"]) == base_name(o["obj"]) for x in keep))]


CASE_DIR = os.path.join(P.ROOT, "case")


def which_ev(path, ev):
    """几块检材一批时，“fsN:/路径”是哪块检材的：看各自 case/<编号>/files.tsv 里有没有这一行（不分大小写，31 MB 几十毫秒）。
    只有一块对得上才给编号，否则空。"""
    m = re.match(r"(fs\d+):(/.+)$", path or "", re.I)
    if not m or len(ev) < 2:
        return ""
    key = f"\n{m.group(1)}\t{m.group(2)}\t".lower().encode("utf-8")
    hit = []
    for e in ev:
        try:
            with open(os.path.join(CASE_DIR, e, "files.tsv"), "rb") as f:
                if key in f.read().lower():
                    hit.append(e)
        except OSError:
            continue
    return hit[0] if len(hit) == 1 else ""


def locked_vols(text, evs):
    """回答里说 BitLocker/LUKS 卷没解开的 → case/locks.tsv 里这几块检材还锁着的卷 [{obj, kind, ctx, eid, note}]。
    句里写了 fsN / 第 N 个卷的只取那一个（files.tsv 头部叫“第 N 个卷”，pi 常写成 fsN）。"""
    sents = [s for s in re.split(r"[。；;\n]", text or "") if VOL_CTX_RE.search(s) and VOL_SHUT_RE.search(s)]
    if not sents:
        return []
    try:
        import volkey
        rows = volkey.read_tsv(volkey.LOCKS, volkey.LOCK_COLS)
        kind_cn = volkey.KIND_CN
    except Exception:  # noqa: BLE001  没有 volkey 或还没 scan 过：不登卷
        return []
    rows = [r for r in rows if r.get("编号") in evs and r.get("类型") in kind_cn and r.get("状态") != "已解开"]
    out = []
    for s in sents:
        nums = set(re.findall(r"fs(\d+)", s, re.I)) | set(re.findall(r"第\s*(\d+)\s*个?卷", s))
        for r in [r for r in rows if r.get("卷号") in nums] or rows:
            obj = f"{r['编号']}:第{r['卷号']}个卷"
            if any(o["obj"] == obj for o in out):
                continue
            size = f"{int(r['大小']) / 2 ** 20:.0f} MB" if (r.get("大小") or "").isdigit() else ""
            note = "，".join(x for x in (f"「{r['卷名']}」" if r.get("卷名") else "", size, r.get("说明"), r.get("保护方式") and f"保护方式：{r['保护方式']}") if x)
            out.append({"obj": obj, "kind": f"{kind_cn[r['类型']]} 加密卷", "ctx": " ".join(s.split())[:200], "eid": r["编号"], "note": note})
    return out


def parse_no_obj(text):
    """追问的回复里“第 N 题：没有加密对象（原因）” → {题号: 原因}。"""
    out = {}
    for m in NO_OBJ_RE.finditer(text or ""):
        tail = re.sub(r"^\s*(?:卡在)?(?:加密)?对象", "", m.group(2)).strip()
        p = re.search(r"[（(]([^）)]+)[）)]", tail)
        out[m.group(1)] = (p.group(1) if p else tail).strip(" ：:，,。.*") or "没写原因"
    return out


def held(q, hs):
    return any(q in h.get("qids", []) for h in hs)


def no_obj_now(board, answers):
    """追问时 pi 说“没有加密对象”、而且这题现在的答案就是那一批答的 → {题号: 原因}：看板上不再算“没登记等人工”。"""
    last = {}
    for e in board.events():
        if e.get("kind") == "hold_check":
            for q in e.get("loose") or []:
                last[q] = (e.get("batch"), (e.get("no_obj") or {}).get(q))
    return {q: why for q, (b, why) in last.items() if why and (answers.get(q) or {}).get("batch") == b}


def hold_nudge(qids, got):
    """同一会话里追问的消息：只登记等人工，不再查、不改答案。"""
    ls = ["[快答][限时2]",
          f"接着上一条，先不查新东西、不改答案。第 {'、'.join(qids)} 题你答的是“未查到 / 需要口令”一类，"
          "等人工登记（wp.py hold）里还没有这几题。",
          "真卡在要口令才能打开的加密对象上（加密压缩包、VeraCrypt/TrueCrypt 容器、加密文档或数据库、没找到钥匙的 BitLocker/LUKS 卷），"
          "材料里又没找到能打开它的口令的：每个对象跑一条 `python tools/wp.py hold --q <卡在它上面的题号，逗号隔开> "
          "--obj \"<检材:路径>\" --kind \"<加密类型>\" --clue \"<找到的线索、试过的口令和出处>\"`"
          "（同一个对象只登记一次，题号都写上），人会在交卷前用取证软件解开。只是没查到、不是被加密挡住的题不用登记。",
          "最后每题回一行：“第 N 题：已登记 H-xx”，或者“第 N 题：没有加密对象（一句话原因）”。"]
    for q in qids:
        r = got.get(q) or {}
        ls.append(f"- 第 {q} 题上一条：{r.get('answer', '')}｜{' '.join((r.get('caliber') or '').split())[:120]}")
    return "\n".join(ls)


def add_hold(qids, obj, kind, clue="", need="", **extra):
    """fx 代登一条等人工（格式和 wp.py hold 一样，多 by = fx）。同一个对象还开着的就并进去 → (hold, 是不是新登的)。"""
    key = norm_obj(obj)
    with wp.Lock():
        hs = wp.load_holds()
        h = next((x for x in hs if x.get("status") != "done" and norm_obj(x.get("obj", "")) == key), None)
        if h:
            h["qids"] = sorted(set(h.get("qids", [])) | set(qids), key=wp.qkey)
            new = False
        else:
            n = max([int(x["id"].split("-")[1]) for x in hs if re.fullmatch(r"H-\d+", x.get("id", ""))] or [0]) + 1
            h = {"id": f"H-{n:02d}", "time": time.strftime("%Y-%m-%d %H:%M:%S"), "qids": sorted(set(qids), key=wp.qkey),
                 "obj": obj, "kind": kind, "clue": clue, "need": need, "status": "open", "by": "fx", **extra}
            hs.append(h)
            new = True
        wp.save_holds(hs)
    return h, new


def check_holds(got, qs, text, send, ev=(), run_id="", batch="", clues=()):
    """一批答完：卡在加密上、等人工里没有这题的 → 同一会话追问一句让 pi 登记（send(消息, 题号) → 回复，会话不能用了给 None）；
    还没登记、回答里写出了具体加密文件的 → fx 代登（clues = 这批的“线索：”行，用来补全省略了的路径）。
    每批各问各的：上一批说“没有加密对象”的，这批重答时可能找到了加密包。
    → {loose: 卡住没登记的, nudged: 追问了的, by_pi: {题号: [H-xx]}, no_obj: {题号: 原因}, fx: [代登的 H-xx], left: [还是没登记的]}"""
    hs = wp.load_holds()
    loose = [q for q in sorted(got, key=P.qkey) if q in qs and not held(q, hs) and stuck_on_lock(qs[q], got[q], text)]
    out = {"loose": loose, "nudged": [], "by_pi": {}, "no_obj": {}, "fx": [], "left": []}
    if not loose:
        return out
    reply = send(hold_nudge(loose, got), loose)
    if reply is not None:
        out["nudged"] = loose
        out["no_obj"] = {q: why for q, why in parse_no_obj(reply).items() if q in loose}
    hs = wp.load_holds()
    for q in loose:
        ids = [h["id"] for h in hs if q in h.get("qids", [])]
        if ids:
            out["by_pi"][q] = ids
    rest = [q for q in loose if q not in out["by_pi"] and q not in out["no_obj"]]
    objs = {}
    for q in rest:
        r = got[q]
        txt = "；".join(x for x in (r.get("basis"), r.get("caliber"), r.get("answer")) if x)
        for o in lock_objects(txt) + locked_vols(txt, ev):
            objs.setdefault(norm_obj(o["obj"]), {**o, "qids": []})["qids"].append(q)
    for o in objs.values():
        look = f"先看第 {'、'.join(o['qids'])} 题的回答（harness/runs/{run_id}/replies/ 里 {batch} 开头的）确认卡在它上面；"
        if o.get("eid"):  # case/locks.tsv 里还锁着的 BitLocker/LUKS 卷：路径里已经带了检材编号
            obj, where = o["obj"], f"（{o['note']}）" if o.get("note") else ""
            need = (look + f"材料里找到恢复密钥、口令或 .BEK 文件就 dx tools/volkey.py add \"<值>\" --where \"<出处>\" --image {o['eid']}"
                    "（只读解开，这条自动销项）；找不到再用火眼/美亚的 BitLocker 解密，解开后 wp.py hold --done <编号> --note \"<内容在哪>\"，再 fx wake")
        else:
            path = full_path(o["obj"], clues)
            eid = ev[0] if len(ev) == 1 else which_ev(path, ev)
            obj = f"{eid}:{path}" if eid else path
            where = f"（检材 {'+'.join(ev)}）" if not eid and len(ev) > 1 else ""
            need = look + "用火眼/美亚的解密功能打开或给出口令，解开后 wp.py hold --done <编号> --note \"<内容在哪>\"，再 fx wake"
        h, _ = add_hold(o["qids"], obj, o["kind"], run=run_id, batch=batch,
                        clue=f"fx 代登（pi 回答里写了，没登记）{where}：{o['ctx']}", need=need)
        if h["id"] not in out["fx"]:
            out["fx"].append(h["id"])
    out["left"] = [q for q in rest if not any(q in o["qids"] for o in objs.values())]
    return out
