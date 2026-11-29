"""tools/cs.py 的多词搜索：各词各数一遍命中；一个常见词（exe）把稀有词淹没时，先只列稀有词的命中。
数证杯 2025 第 57 题 pi 搜 DecryptionTool 时带了 exe，shimcache 里的 D:\\DecryptionTool.exe 被几千条别的 exe 挤掉了。
case/ 换成临时目录，不碰真文件。用法：python harness/tests/t_cs.py"""
import contextlib
import importlib.util
import io
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("cs", ROOT / "tools" / "cs.py")
cs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cs)

bad = 0


def ck(label, ok, detail=""):
    global bad
    bad += not ok
    print(("✓ " if ok else "✗ ") + label + ("" if ok else f"  ← {detail[:600]}"))


def run(*argv):
    buf = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
    old = sys.argv
    sys.argv = ["cs", *argv]
    try:
        with contextlib.redirect_stdout(buf):
            rc = cs.main()
        buf.flush()
        buf.seek(0)
        return rc, buf.read()
    finally:
        sys.argv = old


TMP = Path(tempfile.mkdtemp(prefix="t_cs_"))
try:
    cs.CASE = TMP / "case"
    ev = cs.CASE / "PC"
    (ev / "win").mkdir(parents=True)
    rows = ["# 文件清单（fslist.py）来源：D:/fake/pc.E01"]
    rows += [f"fs1\t/Windows/System32/prog{i}.exe\tf\t{i}\t2025-07-0{i % 9 + 1} 10:00:00\t\t\t" for i in range(400)]
    rows += ["fs1\t/Users/a/Desktop/readme.txt\tf\t5\t2025-07-08 10:00:00\t\t\t"]
    (ev / "files.tsv").write_text("\n".join(rows) + "\n", encoding="utf-8")
    (ev / "win" / "shimcache.tsv").write_text(
        "last_modified\tname\tindex\tpath\n"
        "2025-07-08 15:25:23+00:00\tAppCompatCache\t139\tD:\\DecryptionTool.exe\n"
        "2025-07-08 15:25:24+00:00\tAppCompatCache\t131\tM:\\DecryptionTool.exe\n", encoding="utf-8")

    rc, out = run("DecryptionTool", "exe")
    ck("多词：列出各词的命中数", rc == 0 and "各词命中：DecryptionTool 2｜exe 402" in out, out)
    ck("常见词淹没稀有词：给出提示", "⚠ 「exe」一个词就有 402 处命中" in out, out)
    ck("先只列稀有词的命中（shimcache 两行都在，没有 prog*.exe）",
       "D:\\DecryptionTool.exe" in out and "M:\\DecryptionTool.exe" in out and "prog1.exe" not in out, out)

    rc, out = run("DecryptionTool", "exe", "--all")
    ck("--all：照全列，不换成只列稀有词", "⚠" not in out and "prog1.exe" in out and "各词命中" in out, out[:400])

    rc, out = run("DecryptionTool", "readme")
    ck("几个词都不多：不提示，照常一起列", "⚠" not in out and "各词命中：DecryptionTool 2｜readme 1" in out
       and "readme.txt" in out and "DecryptionTool.exe" in out, out)

    rc, out = run("exe", "没有这个词")
    ck("别的词 0 处：不换列法，只在各词命中里写 0", "⚠" not in out and "没有这个词 0" in out and "prog1.exe" in out, out[:400])

    rc, out = run("DecryptionTool")
    ck("单个词：不列各词命中", "各词命中" not in out and "DecryptionTool.exe" in out, out[:300])

    rc, out = run("-r", "(Decryption", "Tool)")
    ck("-r 时单个词不成正则（合起来才对）：不报错，照常搜", rc == 0 and "DecryptionTool.exe" in out and "各词命中" not in out, out[:300])

    rc, out = run("-r", "(坏正则")
    ck("正则写错：报错退出 2", rc == 2 and "正则写错了" in out, out)
finally:
    shutil.rmtree(TMP, ignore_errors=True)

print("全部通过" if not bad else f"{bad} 项不对")
sys.exit(1 if bad else 0)
