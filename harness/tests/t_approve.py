"""动态操作审批通道（fx 侧）单测：approvals 认定、approve_note 文案。跑：
/c/ProgramData/miniconda3/python.exe -X utf8 -B harness/tests/t_approve.py
守卫侧（FX_DYNOP_APPROVED 放行 emu）在 t_approve.js。只用标准库。
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "harness"))
from fxlib import clues as C  # noqa: E402

N = 0


def ok(cond, msg):
    global N
    N += 1
    if not cond:
        print(f"FAIL: {msg}")
        raise SystemExit(1)


def ans(answer, caliber):
    return {"answer": answer, "caliber": caliber}


# ---- approvals：认出脱壳 / 运行样本 / 仿真，不把加密等人工算进来 ----
def test_approvals():
    a = {
        "35": ans("未查到", "需 360 加固脱壳才能拿到第二界面校验逻辑"),
        "37": ans("未查到", "运行样本先经同意，快答内不执行；key 运行时生成"),
        "50": ans("未查到", "仿真跑起来才能看进程"),
        "28": ans("需要口令，未解", "VeraCrypt 容器，材料里没有口令"),   # 加密等人工，不是动态操作
        "33": ans("3.0.12", "manifest 版本号"),                       # 已答出，不算
    }
    ap = C.approvals(a)
    ok(ap.get("35") == "脱壳", "360 加固 → 脱壳")
    ok(ap.get("37") == "运行样本", "运行样本 wording → 运行样本")
    ok(ap.get("50") == "仿真", "仿真 → 仿真")
    ok("28" not in ap, "加密等人工不该算成动态操作审批")
    ok("33" not in ap, "已答出的题不算")


# ---- approve_note：带用户同意的标志 + 每题的做法 ----
def test_approve_note():
    note = C.approve_note(["35", "34"], {"35": "脱壳", "34": "脱壳"},
                          {"35": {"ev": ["APK"]}, "34": {"ev": ["APK"]}})
    ok("user_approved" in note, "note 要提示雷电带 user_approved")
    ok("--user-approved" in note, "note 要提示 emu.py 带 --user-approved")
    ok("同意" in note and "火眼仿真" in note, "note 要写明用户已同意（火眼仿真，守卫认）")
    ok("第 35 题" in note and "第 34 题" in note, "每题一行")
    ok("脱壳" in note and "unpack" in note.lower(), "脱壳题给脱壳做法")
    # 运行样本 / 仿真的做法
    note2 = C.approve_note(["37"], {"37": "运行样本"}, {"37": {"ev": ["二进制程序"]}})
    ok("emu.py" in note2 or "仿真" in note2, "运行样本题给 VM / 仿真做法")


# ---- 守卫 EMU_NO_RE 会被题干“？”误触：note 本身不含“？”，靠 FX_DYNOP_APPROVED 放行（见 t_approve.js） ----
def test_note_no_question_mark():
    note = C.approve_note(["35"], {"35": "脱壳"}, {"35": {"ev": ["APK"]}})
    ok("?" not in note and "？" not in note, "approve_note 自己不该带问号（题干里的问号另由环境变量兜底）")


# ---- 题干说答案是运行起来才有的值：没做过动态操作的，答了也列（数证杯 2025 的 33、34 题是照代码推算答错的） ----
def test_runtime_questions():
    qs = {
        "33": {"text": "APK程序分析：\napk运行后getVer()的返回值是多少？（答案格式：1.0.0）"},
        "34": {"text": "apk运行后需要通过一个http get请求才能打开第二个界面，给出该请求URL？"},
        "36": {"text": "安装该程序后，该恶意程序的可执行文件所在的直接父目录名称是什么为？"},
        "38": {"text": "二进制程序分析：请在安全的环境下安装该程序，并回答以下问题：\n入口点地址是？"},
        "31": {"text": "apk 的版本名称为？（答案格式：1.1.1）"},
        "32": {"text": "在该APP中，调用了哪个System的方法用于获取本地系统的时间戳？"},
    }
    a = {
        "33": ans("3.0.12", "manifest 的 versionName"),          # 答了、没做过动态 → 列
        "34": ans("http://localhost:60723/x", "按代码推算"),      # 答了、做过动态（done）→ 不再列
        "36": ans("未查到", "没装程序"),                          # 没答出来 → 照列（做没做过都列）
        "38": ans("未查到", "入口点要解出来才看得到"),
        "31": ans("3.0.12", "manifest"),                         # 题干没说运行 → 不列
        "32": ans("currentTimeMillis", "jadx"),
    }
    ap = C.approvals(a, qs, done={"34", "36"})
    ok(ap.get("33") == C.RUNTIME_KIND, "运行后的返回值、答了但没做过动态 → 列成运行时取值")
    ok("34" not in ap, "已经做过一次动态操作、答了的 → 不再自动列（要再做就 --only 点名）")
    ok(ap.get("36") == C.RUNTIME_KIND, "安装后的值、没答出来 → 照列，做过也列")
    ok(ap.get("38") == C.RUNTIME_KIND, "“在安全的环境下安装” → 列")
    ok("31" not in ap and "32" not in ap, "题干没说运行的静态题不列")
    ok(C.approvals(a) == {}, "不给 qs 时还是旧行为（只看没答出来的口径）")
    both = C.approvals({"35": ans("未查到", "需 360 加固脱壳")}, {"35": {"text": "apk运行后第二界面的授权码？"}})
    ok(both.get("35") == "脱壳、" + C.RUNTIME_KIND, "口径要脱壳 + 题干说运行后 → 两样都写")
    ok(C.runtime_kind(qs["34"]["text"]) == C.RUNTIME_KIND and C.runtime_kind("网站的后台路径？") == "动态操作",
       "点名题号的操作类型按题干猜")
    note = C.approve_note(["33"], {"33": C.RUNTIME_KIND}, {"33": {"ev": ["APK"]}})
    ok("Frida" in note and "frida add" in note and "别只照代码推算" in note, "运行时取值的做法：Frida hook 拿实际值，别照代码推算")
    ok("?" not in note and "？" not in note, "运行时取值的 note 也不带问号")


class FakeBoard:
    def __init__(self, evs):
        self.evs = evs

    def events(self):
        return self.evs


def test_prog_only():
    """“运行后”只对检材本身是程序的题算：流量包里问“木马运行后的进程 ID”（数证杯 2025 第 69 题）答案就在流量里，不用真跑"""
    routes = {"33": {"ev": ["APK"]}, "36": {"ev": ["二进制程序"]}, "69": {"ev": ["物联网检材"]}}
    ev_src = {"APK": r"D:\赛题\06-APK取证\APK.apk → 安卓安装包（8.2 MB；prep 没提取，直接读原文件）",  # P.evidence() 的真实样子
              "二进制程序": r"D:\赛题\07-EXE取证\二进制程序.exe → 程序（44.8 MB）",
              "物联网检材": r"D:\赛题\04-物联网取证\物联网检材.E01 → Linux 镜像 → linux_facts.py"}
    prog = C.prog_questions(routes, ev_src)
    ok(prog == {"33", "36"}, f"程序类检材认 .apk / .exe，镜像不算：{prog}")
    qs = {"33": {"text": "apk运行后getVer()的返回值是多少？"}, "69": {"text": "分析物联网检材，木马运行后，自身产生的进程ID是多少？"},
          "36": {"text": "安装该程序后，可执行文件所在的直接父目录名称？"}}
    a = {"33": ans("3.0.12", "manifest"), "69": ans("2177", "流量包里看到"), "36": ans("未查到", "没装")}
    ap = C.approvals(a, qs, done=set(), prog=prog)
    ok("69" not in ap, "流量包 / 镜像里的“木马运行后”不列")
    ok(ap.get("33") == C.RUNTIME_KIND and ap.get("36") == C.RUNTIME_KIND, "APK、exe 的照列")


def test_approved_before():
    b = FakeBoard([{"kind": "approve", "qids": ["35", "34"]}, {"kind": "wake", "qids": ["49"]}, {"kind": "approve", "qids": ["37"]}])
    ok(C.approved_before(b) == {"34", "35", "37"}, "approved_before 只收 approve 事件的题号")


for fn in (test_approvals, test_approve_note, test_note_no_question_mark, test_runtime_questions, test_prog_only, test_approved_before):
    fn()
print(f"ok  approve（fx 侧）：{N} 项全过")
