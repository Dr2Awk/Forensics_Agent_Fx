"""补登等人工的测试（clues.check_holds、fx.Runner.check_holds）：卡在加密上、没登记的题，同一会话追问一句让 pi 登记；
pi 不登、回答里又写了具体加密文件的，fx 代登；pi 说没有加密对象的，看板上不再算没登记。
等人工写到临时目录，不碰 wp/。用法：python harness/tests/t_holds.py [回答目录或 .md …]
给了某次运行的 replies/ 时，最后把里面没答出来的题按现在的判法过一遍：算不算卡在加密上、认出了哪个加密对象。"""
import glob
import importlib.util
import json
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from fxlib import answers as A  # noqa: E402
from fxlib import clues as C  # noqa: E402
from fxlib import paper as P  # noqa: E402

spec = importlib.util.spec_from_file_location("fxmain", ROOT / "fx.py")
fx = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fx)

bad = 0


def eq(name, got, want):
    global bad
    ok = got == want
    bad += not ok
    print(f"{'✓' if ok else '✗'} {name:<30} {got!r}"[:220] + ("" if ok else f"\n      ← 期望 {want!r}"))


# 2026-11-20 数证杯初赛 56/57 重跑的原话（材料里的口令换成了 口令A / 口令B）
W57 = {"answer": "未查到",
       "basis": "BAM `case/计算机检材/win/bam.tsv` → `\\Device\\HarddiskVolume4\\DecryptionTool.exe`（2025-07-09 14:02），ShimCache → "
                "`D:\\DecryptionTool.exe`、`M:\\DecryptionTool.exe`；该 exe 本身已不在 fs2（BitLocker 卷，已用恢复密钥解开）文件清单中；"
                "在 `fs1:/Users/Administrator/AppData/Roaming/Foxmail7/Temp-.../Attach/软件.part1.rar` 中找到成员 `DecryptionTool.exe`"
                "（13,609,849 B，RAR5，带口令），5 个分卷（part1–3 在 Foxmail 附件、part4–5 在 VMwareDnD）已拷到 `tmp/soft/` 试解："
                "`联系人.docx` 能解出，`DecryptionTool.exe` 提示要口令，用材料里的 口令A / 口令B 均解不开",
       "caliber": "程序名以 D 开头成立（DecryptionTool.exe），但 MD5 需先解开该分卷 RAR 的口令，未爆破；要登记人工解密"}
B56 = {"answer": "未查到",
       "basis": "cs 全量搜“门禁/门/access/door”无命中（计算机检材 smalltext、内存检材原始串均无“门禁”）；桌面 `公司资料/windows login .txt` "
                "只有 `User1：口令A`、`User2：口令B`（系统登录口令，非门禁）；BitLocker 卷内 `资料1.txt` 为无意义数字串",
       "caliber": "查过计算机检材 smalltext、files.tsv、win/*.tsv、BitLocker fs2、123.vhd、内存镜像原始字符串；未见门禁密码记录，未猜"}
B57 = {"answer": "未查到",
       "basis": "Prefetch 里以 D 开头的只有系统程序（DEFRAG/DLLHOST/DWM）；用户目录和 BitLocker 卷内以 D 开头的可执行文件只有 Sysprep 的 "
                "`DcDownLoad.exe`、`DcUpdate.exe`（非解密程序）；全盘 exe 名无 decrypt/解密类 D 程序",
       "caliber": "查过 win/prefetch.tsv、userassist、files.tsv（含 fs2 与 123.vhd 清单）、软件列表（VeraCrypt/TrueCrypt 均非 D 开头）；"
                  "未找到该解密程序，无法给出 MD5"}
VC = {"answer": "需要口令，未解",
      "basis": "123.vhd 已解开，但里面的 `123.vhd:/secretNew` 是 VeraCrypt 容器，材料里没找到口令",
      "caliber": "需要口令，未解；未爆破"}
OK58 = {"answer": "3", "basis": "case/计算机检材/files.tsv", "caliber": "按文件清单计数"}
# 2026-11-20 早上 DeepSeek 实测（运行 szb2025-hold）的原话：路径和“口令”不在同一句，口径只写“无法通过该成员的校验”
L57 = {"answer": "未查到",
       "basis": "`win/shimcache.tsv` 第139/131行有 `D:\\DecryptionTool.exe`、`M:\\DecryptionTool.exe`（2025-07-08 15:25），`win/bam.tsv` 有 "
                "`\\Device\\HarddiskVolume4\\DecryptionTool.exe`；程序本体在 "
                "`fs1:/Users/Administrator/AppData/Roaming/Foxmail7/Temp-9572-20251007222609/Attach/软件.part1.rar`（Rar5，成员 "
                "`DecryptionTool.exe` 13609849 字节）。用口令 `口令C`（邮件正文）可解出同包 `联系人.docx`，但 `DecryptionTool.exe` 报 "
                "0xa0000060“口令无效或文件损坏”，配套 part4/part5 只有 2025-10-15 的版本（`vmware-Administrator/VMwareDnD/a693fe3e/`），"
                "与 10-07 的 part1–3 不配套，未能拼出完整文件；`D:\\DecryptionTool.exe` 位于未解开的 BitLocker 卷（fs4）上，"
                "内存镜像 filescan/cmdline 等插件输出为空，无法取到哈希。",
       "caliber": "因此 MD5 后六位无法计算；已试 口令C、口令D 两个找到的口令，均无法通过该成员的校验。"}
QS = {"56": {"text": "嫌疑人办公室门禁密码是多少？", "kind": "填空", "score": 2},
      "57": {"text": "嫌疑人使用的以 D 开头的解密程序的 MD5 是多少？", "kind": "填空", "score": 2},
      "58": {"text": "嫌疑人电脑里有几个加密容器？", "kind": "填空", "score": 1},
      "59": {"text": "VeraCrypt 容器里的文件名是什么？", "kind": "填空", "score": 2}}
RAR = "fs1:/Users/Administrator/AppData/Roaming/Foxmail7/Temp-.../Attach/软件.part1.rar"


def objs(text):
    return [(o["obj"], o["kind"]) for o in C.lock_objects(text)]


def j(e):
    return "；".join(e[k] for k in ("basis", "caliber"))


print("== 从回答里认加密对象")
eq("57 分卷 RAR（W01 原话）", objs(j(W57)), [(RAR, "加密 RAR 压缩包")])
eq("56 门禁（B01，没有对象）", objs(j(B56)), [])
eq("57 没找到程序（B01，没有对象）", objs(j(B57)), [])
eq("套着的镜像里的容器", objs(j(VC)), [("123.vhd:/secretNew", "VeraCrypt 容器")])
eq("已解开的不算", objs("`fs2:/资料/a.rar` 已解开，口令是材料里的，里面是 b.txt"), [])
eq("前面说解开了的不算", objs("用口令A 解开了 `fs1:/x/b.zip`，里面没有要找的"), [])
eq("小句之后的解开不算数", objs("打开了 BitLocker 卷，但 `fs2:/x/软件.part1.rar` 需要口令"), [("fs2:/x/软件.part1.rar", "加密 RAR 压缩包")])
eq("两个对象一个解开", objs("`fs1:/a.rar` 需要口令，`fs1:/b.zip` 已解开"), [("fs1:/a.rar", "加密 RAR 压缩包")])
eq(".exe 不算加密对象", objs("`fs1:/x/DecryptionTool.exe` 需要口令才能运行"), [])
eq("卷根不算具体对象", objs("fs2:/ 是 BitLocker 卷，没找到恢复密钥"), [])
eq("没有口令字眼的句子不认", objs("`fs1:/a.rar` 里有 3 个文件；口令另外查"), [])
eq("文件名和完整路径算一个", objs("`fs1:/d/data.7z` 带密码；data.7z 的口令没找到"), [("fs1:/d/data.7z", "加密 7z 压缩包")])
eq("盘符路径带空格（反引号）", objs("容器 `E:\\备份 2025\\vault.hc` 要 VeraCrypt 口令"), [("E:\\备份 2025\\vault.hc", "VeraCrypt 容器")])
eq("没反引号、带空格的 .txt", objs("登录口令在 fs1:/Users/Administrator/Desktop/公司资料/windows login .txt 里"), [])
eq("没反引号、带空格的恢复密钥文件", objs("BitLocker 恢复密钥在 fs0:/Backup/BitLocker 恢复密钥 1A2B3C4D.TXT"), [])
eq("没反引号、带空格的容器", objs("fs1:/Users/a/my vault.hc 要 VeraCrypt 口令"), [("fs1:/Users/a/my vault.hc", "VeraCrypt 容器")])
FULL = "fs1:/Users/Administrator/AppData/Roaming/Foxmail7/Temp-9572-20251007222609/Attach/软件.part1.rar"
eq("57 实测：口令写在下一句", objs(j(L57)), [(FULL, "加密 RAR 压缩包")])
eq("下一句说已经解开的不算", objs("`fs1:/a/b.rar`（3 个成员）。用口令C 已解开，里面是 x.docx"), [])
eq("下一句才有口令的只认加密扩展名", objs("`fs1:/x/report.pdf` 在桌面。口令没找到"), [])
eq("下一句说没有口令", objs("`fs1:/x/备份.7z` 共 2 个成员。材料里没有口令"), [("fs1:/x/备份.7z", "加密 7z 压缩包")])
eq("省略的路径和完整路径算一个", objs(f"`{RAR}` 带口令；{FULL} 的口令没找到"), [(FULL, "加密 RAR 压缩包")])
eq("省略的路径从线索行补全", C.full_path(RAR, [{"what": "RAR 分卷压缩包口令（未解）", "value": FULL, "where": "57 题"}]), FULL)
eq("线索行里没有就照旧", C.full_path(RAR, [{"what": "Windows 登录口令", "value": "口令A", "where": "x"}]), RAR)

print("\n== 线索行、追问回复")
eq("卡住的对象不是线索", C.is_need_clue({"what": "RAR 分卷压缩包口令（未解）", "value": RAR}), True)
eq("值写着未找到", C.is_need_clue({"what": "门禁密码", "value": "未找到"}), True)
eq("到手的口令是线索", C.is_need_clue({"what": "Windows 登录口令", "value": "口令A"}), False)
REPLY = ("好的，已登记：\n第 57 题：已登记 H-03\n**第 56 题**：没有加密对象（门禁密码是题目要找的值，不是挡住的对象）\n"
         "- 第 3.2 题：无加密对象。\n第 58 题：不是卡在加密上，只是没查到")
eq("没有加密对象的回复", C.parse_no_obj(REPLY), {"56": "门禁密码是题目要找的值，不是挡住的对象", "3.2": "没写原因",
                                         "58": "卡在加密上，只是没查到"})


class FakeBoard:
    def __init__(self, evs=()):
        self.evs = list(evs)

    def events(self):
        return self.evs

    def add(self, kind, **kw):
        self.evs.append({"kind": kind, **kw})


for body, want in [("无（本次未碰到可用于解密其他对象的口令、密钥或助记词）", []), ("没有，本次没碰到", []), ("无。", []),
                   ("无敌123", ["无敌123"]), ("Windows 登录口令｜口令A｜windows login .txt", ["口令A"])]:
    eq(f"线索行：{body[:14]}", [c["value"] for c in C.split_clues(f"### 1\n答案：x\n线索：{body}")[1]], want)
hv = C.haves(FakeBoard([{"kind": "clue", "what": "RAR 分卷压缩包口令（未解）", "value": RAR, "where": "57 题"},
                        {"kind": "clue", "what": "Windows 登录口令", "value": "口令A", "where": "windows login .txt"}]), {}, {})
eq("线索板只收到手的口令", [h["value"] for h in hv if h["src"] != "密钥表"], ["口令A"])

print("\n== 算不算卡在加密上（决定追不追问）")
eq("57 W01：口径没写需要口令，靠路径认出", C.stuck_on_lock(QS["57"], W57), True)
eq("57 B01：没找到程序", C.stuck_on_lock(QS["57"], B57), True)  # 口径提到 VeraCrypt → 加密待解（噪声），追问时 pi 说没有对象就过
eq("56 B01：门禁", C.stuck_on_lock(QS["56"], B56), True)  # 口径提到 BitLocker fs2（同上）
eq("答出来了的不算", C.stuck_on_lock(QS["58"], OK58), False)
eq("只是没查到", C.stuck_on_lock(QS["58"], {"answer": "未查到", "basis": "全盘搜过", "caliber": "没有这个文件"}), False)
eq("57 实测：口令无效、校验不过", C.stuck_on_lock(QS["57"], L57), True)
eq("文件名里的“重要密码”不算", C.stuck_on_lock(QS["58"], {"answer": "未查到", "basis": "`fs1:/x/重要密码.txt` 内容为空", "caliber": "全盘搜过"}),
   False)
eq("未解开的 BitLocker 卷", C.stuck_on_lock(QS["58"], {"answer": "未查到", "basis": "文件在未解开的 BitLocker 卷上", "caliber": ""}), True)
eq("口令校验不过", C.stuck_on_lock(QS["58"], {"answer": "未查到", "basis": "", "caliber": "已试两个口令，均无法通过该成员的校验"}), True)
eq("安装包数据块没解开（不是口令）", C.stuck_on_lock(QS["58"], {"answer": "未查到", "basis": "Inno 安装包第 2–4 数据块未解开，48 MB 的数据块内未命中",
                                                         "caliber": "密文在 Inno 压缩数据中"}), False)

TMP = tempfile.mkdtemp(prefix="t_holds-")
C.wp.WP_DIR = TMP
C.wp.HOLD = os.path.join(TMP, "hold.jsonl")
import volkey  # noqa: E402  （tools/ 已经在 sys.path 里）

REAL_LOCKS = volkey.LOCKS
volkey.LOCKS = Path(TMP) / "locks.tsv"
LOCK_ROW = {"编号": "计算机检材", "来源": "D:/x/计算机检材.E01", "卷号": "4", "卷名": "Basic data partition", "偏移": "20688404480",
            "大小": "785382912", "类型": "bitlocker", "保护方式": "口令、恢复密钥（48 位数字）", "标识": "x", "说明": "XTZJ 新加卷",
            "状态": "未解开", "解开用": "", "文件系统": "", "检查时间": "2026-11-20"}
with open(volkey.LOCKS, "w", encoding="utf-8", newline="\n") as f:
    f.write("\t".join(volkey.LOCK_COLS) + "\n" + "\t".join(LOCK_ROW.get(c, "") for c in volkey.LOCK_COLS) + "\n")
# 几块检材一批时按 files.tsv 认路径是哪块检材的
C.CASE_DIR = os.path.join(TMP, "case")
for e, rows in (("计算机检材", [FULL]), ("内存检材", [])):
    os.makedirs(os.path.join(C.CASE_DIR, e))
    with open(os.path.join(C.CASE_DIR, e, "files.tsv"), "w", encoding="utf-8", newline="\n") as f:
        f.write("# 文件清单\n# fs\t路径\t类型\t大小\t修改\t访问\t变更\t创建\n")
        f.writelines("\t".join(r.split(":", 1)) + "\tf\t3145728\t2025-10-07 22:27:19\t\t\t\n" for r in rows)


def reset(rows=()):
    C.wp.save_holds(list(rows))


def pi_hold(qids, obj, kind):
    """模拟 pi 跑了 wp.py hold（没有 by 字段）。"""
    hs = C.wp.load_holds()
    hid = f"H-{len(hs) + 1:02d}"
    hs.append({"id": hid, "time": "2026-11-20 12:00:00", "qids": qids, "obj": obj, "kind": kind, "clue": "", "need": "", "status": "open"})
    C.wp.save_holds(hs)
    return hid


def run_check(got, mode, ev=("计算机检材",), clues=()):
    sent = []

    def send(msg, qids):
        sent.append((msg, qids))
        if mode == "dead":
            return None
        if mode == "register":
            return "\n".join(f"第 {q} 题：已登记 {pi_hold([q], '计算机检材:' + RAR, '加密 RAR 压缩包')}" for q in qids)
        if mode == "noobj":
            return "\n".join(f"第 {q} 题：没有加密对象（只是没查到）" for q in qids)
        return "收到。"  # 不理会

    hc = C.check_holds(got, QS, "", send, ev=ev, run_id="t-run", batch="W01", clues=clues)
    return hc, sent, C.wp.load_holds()


print("\n== check_holds")
try:
    reset()
    hc, sent, hs = run_check({"57": W57, "58": OK58}, "register")
    eq("pi 自己补登：问了哪几题", [q for _, q in sent], [["57"]])
    eq("pi 自己补登：结果", (hc["loose"], hc["by_pi"], hc["fx"], hc["left"]), (["57"], {"57": ["H-01"]}, [], []))
    eq("追问消息带上一条的答案", "第 57 题上一条：未查到｜程序名以 D 开头成立" in sent[0][0] and sent[0][0].startswith("[快答]"), True)

    reset()
    hc, sent, hs = run_check({"57": W57}, "ignore")
    eq("pi 不理会 → fx 代登", (hc["nudged"], hc["fx"], hc["left"]), (["57"], ["H-01"], []))
    h = hs[0] if hs else {}
    eq("代登的内容", (h.get("obj"), h.get("kind"), h.get("qids"), h.get("by"), h.get("run"), h.get("batch")),
       ("计算机检材:" + RAR, "加密 RAR 压缩包", ["57"], "fx", "t-run", "W01"))
    eq("代登的线索和要人做的", ("fx 代登" in h.get("clue", "") and "带口令" in h.get("clue", ""), "fx wake" in h.get("need", "")), (True, True))

    reset()
    hc, sent, hs = run_check({"57": W57}, "dead", clues=[{"what": "RAR 分卷压缩包口令（未解）", "value": FULL, "where": "57 题"}])
    eq("会话不能用了 → 不追问，直接代登", (hc["nudged"], hc["fx"], len(hs)), ([], ["H-01"], 1))
    eq("代登时省略的路径补全了", hs[0]["obj"] if hs else "", "计算机检材:" + FULL)

    reset()
    hc, sent, hs = run_check({"56": B56, "57": B57}, "noobj")
    eq("pi 说没有加密对象 → 不代登", (hc["loose"], sorted(hc["no_obj"]), hc["fx"], hc["left"], hs), (["56", "57"], ["56", "57"], [], [], []))

    reset()
    hc, sent, hs = run_check({"56": B56}, "ignore")
    eq("认不出对象的不硬登", (hc["fx"], hc["left"], hs), ([], ["56"], []))

    print("\n== 没解开的 BitLocker 卷（看 case/locks.tsv）")
    eq("写了 fs4 → 第 4 个卷", [(o["obj"], o["kind"]) for o in C.locked_vols(j(L57), ["内存检材", "计算机检材"])],
       [("计算机检材:第4个卷", "BitLocker 加密卷")])
    eq("别的检材的卷不登", C.locked_vols(j(L57), ["手机检材"]), [])
    eq("说已经解开的不登", C.locked_vols("BitLocker 卷 fs2 已用恢复密钥解开", ["计算机检材"]), [])
    reset()
    hc, sent, hs = run_check({"57": L57}, "ignore", ev=("内存检材", "计算机检材"))
    eq("57 实测 → 代登 RAR 和卷（RAR 按 files.tsv 认出是计算机检材的）", sorted((h["obj"], h["kind"]) for h in hs),
       [("计算机检材:" + FULL, "加密 RAR 压缩包"), ("计算机检材:第4个卷", "BitLocker 加密卷")])
    eq("哪块检材：不分大小写", C.which_ev(FULL.upper().replace("FS1", "fs1"), ["内存检材", "计算机检材"]), "计算机检材")
    eq("哪块检材：都没有 / 只有一块", (C.which_ev("fs1:/x/y.rar", ["内存检材", "计算机检材"]), C.which_ev(FULL, ["计算机检材"])), ("", ""))
    vol = next((h for h in hs if h["obj"].endswith("第4个卷")), {})
    eq("卷的说明和 volkey 解法", ("749 MB" in vol.get("clue", ""), "volkey.py add" in vol.get("need", ""), "--image 计算机检材" in vol.get("need", "")),
       (True, True, True))
    # volkey 解开这个卷时会自动销项：resolve_holds 认 kind/obj 里的 BitLocker 和检材编号
    eq("volkey 认得这条", bool(volkey.VOL_HOLD["bitlocker"].search(f"{vol.get('kind')} {vol.get('obj')}")) and "计算机检材" in vol.get("obj", ""),
       True)

    reset([{"id": "H-01", "qids": ["57"], "obj": "计算机检材:" + RAR, "kind": "加密 RAR 压缩包", "status": "open"}])
    hc, sent, hs = run_check({"57": W57}, "ignore")
    eq("已经登记过这题 → 不问", (hc["loose"], sent), ([], []))

    reset([{"id": "H-01", "qids": ["56"], "obj": "计算机检材:" + RAR.upper(), "kind": "加密 RAR 压缩包", "status": "open"}])
    hc, sent, hs = run_check({"57": W57}, "ignore")
    eq("同一个对象已登记别的题 → 并进去", (hc["fx"], [h["qids"] for h in hs]), (["H-01"], [["56", "57"]]))

    reset([{"id": "H-01", "qids": ["50"], "obj": "x", "kind": "y", "status": "done"}])
    VC2 = dict(VC, basis=VC["basis"] + "；`fs1:/Users/a/新建 文件夹/data.zip` 也带口令")
    hc, sent, hs = run_check({"59": VC, "58": dict(VC2, answer="未查到")}, "ignore", ev=("计算机检材", "内存检材"))
    got_objs = sorted((h["obj"], tuple(h["qids"])) for h in hs if h.get("by") == "fx")
    eq("多块检材：路径不加前缀、同对象并题", got_objs,
       [("123.vhd:/secretNew", ("58", "59")), ("fs1:/Users/a/新建 文件夹/data.zip", ("58",))])
    eq("新编号接着已有的", sorted(h["id"] for h in hs), ["H-01", "H-02", "H-03"])

    print("\n== 看板：pi 说没有对象的，只认那一批的答案")
    bd = FakeBoard([{"kind": "hold_check", "batch": "B01", "loose": ["56", "57"], "no_obj": {"56": "只是没查到", "57": "没找到程序"}},
                    {"kind": "hold_check", "batch": "W01", "loose": ["57"], "no_obj": {}}])
    ans = {"56": {"batch": "B01"}, "57": {"batch": "W01"}}
    eq("57 重答后不再算“没有对象”", C.no_obj_now(bd, ans), {"56": "只是没查到"})

    print("\n== fx.Runner.check_holds（同一会话追问、记黑板、累计用量）")

    class FakeWorker:
        def __init__(self, mode):
            self.mode, self.calls = mode, []

        def run(self, sid, prompt, timeout_s, tag, expect=None, blind=False):
            self.calls.append((sid, tag, list(expect or []), blind))
            if self.mode == "register":
                text = "\n".join(f"第 {q} 题：已登记 {pi_hold([q], '计算机检材:' + RAR, '加密 RAR 压缩包')}" for q in expect)
            else:
                text = "\n".join(f"第 {q} 题：没有加密对象（只是没查到）" for q in expect)
            text += "\n线索：RAR 分卷压缩包口令（未解）｜" + RAR + "｜57 题"
            return {"text": text, "ok": True, "error": "", "tools": 2, "tool_errors": 0, "tok_in": 1000, "tok_hit": 800,
                    "tok_out": 50, "compactions": 0, "timeout": False}

    for mode in ("register", "noobj"):
        reset()
        R = object.__new__(fx.Runner)
        R.qs, R.run_id, R.board, R._worker = QS, "t-run", FakeBoard(), FakeWorker(mode)
        res = {"ok": True, "timeout": False, "tools": 5, "tool_errors": 0, "tok_in": 5000, "tok_hit": 0, "tok_out": 300, "compactions": 0}
        found = []
        job = {"id": "B01", "ev": ["计算机检材"]}
        out = R.check_holds(job, "solve", "fx-t-b01-t1", "B01-t1", {"57": W57, "58": OK58}, "", found, res, False)
        hcs = [e for e in R.board.evs if e["kind"] == "hold_check"]
        eq(f"{mode}：同一会话、标签 -h", R._worker.calls, [("fx-t-b01-t1", "B01-t1-h", ["57"], False)])
        eq(f"{mode}：黑板记了 hold_check", [(e["batch"], e["loose"], e["nudged"]) for e in hcs], [("B01", ["57"], ["57"])])
        eq(f"{mode}：用量累加", (res["tok_in"], res["tok_hit"], res["tools"]), (6000, 800, 7))
        eq(f"{mode}：回复里的线索行摘出来", (len(found), "线索：" not in out), (1, True))
        want = ({"57": ["H-01"]}, {}) if mode == "register" else ({}, {"57": "只是没查到"})
        eq(f"{mode}：结果", (hcs[0]["by_pi"], hcs[0]["no_obj"]), want)
finally:
    volkey.LOCKS = REAL_LOCKS
    shutil.rmtree(TMP, ignore_errors=True)

print(f"\n{'全部通过' if not bad else f'{bad} 条不对'}")

# ---------------------------------------------------------------- 回放某次运行的回答
MASK = [(re.compile(r"[0-9]{6}([- ][0-9]{6}){7}"), "<48位恢复密钥>"), (re.compile(r"[0-9]{48}"), "<48位>")]
if len(sys.argv) > 1:
    try:
        paper = P.load_paper(None)
    except Exception:  # noqa: BLE001
        paper = {}
    files = []
    for a in sys.argv[1:]:
        files += sorted(glob.glob(os.path.join(a, "*.md"))) if os.path.isdir(a) else [a]
    for f in files:
        text, found = C.split_clues(Path(f).read_text(encoding="utf-8"))  # 和 fx 一样，先把“线索：”行摘出去
        ids = re.findall(r"(?m)^#+\s*([0-9]+(?:\.[0-9]+)*)\s*$", text)
        got = A.parse_reply(text, ids)
        print(f"\n== 回放 {os.path.basename(f)}（{len(got)} 题，线索行 {len(found)} 条）")
        for q, r in got.items():
            if not A.is_none(r["answer"]):
                continue
            qv = paper.get(q) or {"text": "", "kind": "填空", "score": 1}
            ob = [C.full_path(o["obj"], found) for o in C.text_locks(r)]
            evs = {x["编号"] for x in volkey.read_tsv(volkey.LOCKS, volkey.LOCK_COLS)}  # 回放不知道这批是哪几块检材：全算上
            ob += [o["obj"] for o in C.locked_vols("；".join(r.get(k) or "" for k in ("basis", "caliber")), evs)]
            line = f"  {q:>5}  卡在加密上={C.stuck_on_lock(qv, r, text)}  认出的对象={ob or '无'}"
            for rx, rep in MASK:
                line = rx.sub(rep, line)
            print(line)

sys.exit(1 if bad else 0)
