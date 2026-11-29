"""fx verify 第 3 步选题（fx.redo_list）：哪些题要独立重做。跑：
/c/ProgramData/miniconda3/python.exe -X utf8 -B harness/tests/t_redo.py
2026-11-21 数证杯 46 题：两遍都答错、复核一致，做了新工具以后 `fx verify --only 46 --all` 点名重做却被跳过。只用标准库。"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "harness"))
import fx  # noqa: E402

bad = 0


def ck(label, ok, detail=""):
    global bad
    bad += not ok
    print(("✓ " if ok else "✗ ") + label + ("" if ok else f"  ← {detail}"))


def e(answer, *flags):
    return {"answer": answer, "flags": list(flags)}


ans = {
    "1": e("204800"),                       # 没标记，复核过（agree）
    "2": e("未查到", "未解"),                 # 有标记，没复核过
    "3": e("ABC", "推断"),                    # 有标记，复核过
    "4": e("需要口令，未解", "加密待解"),       # 加密待解：重做也没用
    "5": e("42"),                           # 没标记，没复核过
}
vd = {"1": [{"verdict": "agree", "cur": "204800"}], "3": [{"verdict": "agree", "cur": "ABC"}]}
t = sorted(ans)

ck("默认：只重做有标记、没复核过的", fx.redo_list(t, ans, vd) == ["2"], fx.redo_list(t, ans, vd))
ck("--all（fx go / 不点名）：不看标记，但复核过的不再做", fx.redo_list(t, ans, vd, all_=True) == ["2", "5"],
   fx.redo_list(t, ans, vd, all_=True))
ck("--all --only 点名：复核过的也再做，加密待解的仍不做", fx.redo_list(["1", "3", "4"], ans, vd, True, True) == ["1", "3"],
   fx.redo_list(["1", "3", "4"], ans, vd, True, True))
vd2 = {"1": [{"verdict": "agree", "cur": "旧答案"}]}
ck("复核结论对应的是旧答案：现在的答案算没复核过", fx.redo_list(["1"], ans, vd2, all_=True) == ["1"], fx.redo_list(["1"], ans, vd2, all_=True))

print("全部通过" if not bad else f"{bad} 项不对")
sys.exit(1 if bad else 0)
