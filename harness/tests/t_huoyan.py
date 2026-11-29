"""tools/huoyan.py（手机检材导火眼）和 prep.py 里导火眼那一步的测试。
用一个假的 ges（临时目录里的 Python 脚本，案件库是一个 JSON 文件）模拟火眼命令行：case ls / case open / evidence create /
evidence ls。假 ges 也照真的那样“已连上某个案件时新建命令会把检材导进那个案件”，用来验证 huoyan.py 不会导错案件。
不碰真的火眼、case/、检材。用法：python harness/tests/t_huoyan.py"""
import argparse
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import huoyan as H  # noqa: E402
import prep  # noqa: E402

bad = 0


def eq(name, got, want):
    global bad
    ok = got == want
    bad += not ok
    print(f"{'✓' if ok else '✗'} {name:<36} {got!r}"[:230] + ("" if ok else f"\n      ← 期望 {want!r}"))


FAKE_GES = r'''
import json, os, sys
sp = os.environ["FAKE_GES_STATE"]
st = json.load(open(sp, encoding="utf-8"))
argv = sys.argv[1:]
st["calls"].append({"argv": argv, "stale": [k for k in ("GES_MASTER_URL", "GES_URL", "GES_CID", "GES_MASTER_TOKEN") if k in os.environ]})
url = None
while argv and argv[0].startswith("--"):          # 全局选项：--ges-url U --cid 1
    if argv[0] == "--ges-url":
        url = argv[1]
    argv = argv[2:]
opt = lambda k, d=None: argv[argv.index(k) + 1] if k in argv else d
case = lambda n: next((c for c in st["cases"] if c["case_number"] == n), None)
cur = case(st.get("current"))
cur = cur if cur and cur["ges_url"] != "未打开" else None   # 已连上的案件（默认上下文指向它、它也开着）
rc = 0
if argv[:2] == ["case", "ls"]:
    print("本机案件：")
    print(json.dumps({"cases": st["cases"]}, ensure_ascii=False))
elif argv[:2] == ["case", "open"]:
    c = case(argv[2])
    if c is None:
        print("找不到案件", file=sys.stderr); rc = 2
    else:
        if c["ges_url"] == "未打开":
            c["ges_url"] = "http://127.0.0.1:%d" % (9100 + len(st["calls"]))
        st["current"] = c["case_number"]
elif argv[:2] == ["evidence", "create"]:
    if st.get("fail_create"):
        print("导入失败（模拟）", file=sys.stderr); rc = 1
    else:
        tgt = cur
        if tgt is None and "--no-bootstrap" in argv:
            print("未连接案件", file=sys.stderr); rc = 3
        elif tgt is None:
            num = "N%d" % len(st["cases"])
            tgt = {"case_number": num, "name": opt("--case-name", "新案件"),
                   "location": opt("--case-location", "C:\\Docs\\GoldenEyes") + "\\" + opt("--case-name", "新案件") + "_" + num,
                   "ges_url": "http://127.0.0.1:9555", "evidences": []}
            st["cases"].append(tgt); st["current"] = tgt["case_number"]
        if tgt is not None:
            tgt["evidences"].append({"name": opt("--name"), "image_path": opt("--evidences-path"), "person_name": "", "person_id": ""})
            print(json.dumps({"eid": len(tgt["evidences"])}))
elif argv[:2] == ["evidence", "ls"]:
    c = next((c for c in st["cases"] if c["ges_url"] == url), {"evidences": []})
    rows = [{"eid": i + 1, "name": e["name"], "path": e["image_path"], "evidence_number": "20261120143519TM1UBL",
             "status": "解析中 322/483 66% running=8 queued=150 current=图片Exif信息提取 25%", "task_done": 322,
             "task_total": 483, "task_percent": 66, "task_queued": 150, "task_running": 8,
             "task_failed": 2 if e["name"].endswith("B") else 0, "current_task": "图片Exif信息提取", "current_progress": 25}
            for i, e in enumerate(c["evidences"])]
    print(json.dumps({"evidences": rows, "offset": 0, "limit": 0, "returned": len(rows), "total": len(rows),
                      "next_offset": None, "source_complete": True, "truncation_reason": None}, ensure_ascii=False))
else:
    print("不认识", argv, file=sys.stderr); rc = 9
json.dump(st, open(sp, "w", encoding="utf-8"), ensure_ascii=False)
sys.exit(rc)
'''


class World:
    """一套假火眼：案件库 JSON + 临时 case/ 目录 + 几块假检材。"""

    def __init__(self, tmp: Path):
        self.tmp = tmp
        self.sp = tmp / "ges_state.json"
        (tmp / "fake_ges.py").write_text(FAKE_GES, encoding="utf-8")
        self.ev = tmp / "检材"
        for d in ("手机A", "手机C", "手机D", "手机E"):
            (self.ev / d / "data").mkdir(parents=True, exist_ok=True)
        (self.ev / "手机B.zip").write_bytes(b"PK\x05\x06" + b"\0" * 18)
        self.reset([])

    def reset(self, cases, current=None, **kw):
        shutil.rmtree(self.tmp / "case", ignore_errors=True)
        (self.tmp / "case" / "美亚").mkdir(parents=True)
        (self.tmp / "case" / "美亚" / ".case").write_text("美亚杯2026_1120_1000\n", encoding="utf-8")
        self.sp.write_text(json.dumps(dict(cases=cases, current=current, calls=[], **kw), ensure_ascii=False), encoding="utf-8")

    def st(self):
        return json.loads(self.sp.read_text(encoding="utf-8"))

    def calls(self):
        return [" ".join(c["argv"][:2]) for c in self.st()["calls"]]

    def p(self, name):
        return str(self.ev / name)


@contextlib.contextmanager
def patched(obj, **kw):
    old = {k: getattr(obj, k) for k in kw}
    for k, v in kw.items():
        setattr(obj, k, v)
    try:
        yield
    finally:
        for k, v in old.items():
            setattr(obj, k, v)


def run(fn, *args):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        try:
            rc = fn(*args)
        except H.GesError as e:
            print(e)
            rc = "GesError"
    return rc, buf.getvalue()


def add(*paths, as_name=None, case_number=None):
    return run(H.cmd_add, argparse.Namespace(paths=list(paths), as_name=as_name, case_number=case_number))


def state():
    return H.load_state() or {}


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    tmp = Path(tempfile.mkdtemp(prefix="t_huoyan-", dir=ROOT / "tmp"))
    try:
        w = World(tmp)
        case = tmp / "case"
        with patched(H, ges_argv=lambda: [sys.executable, str(tmp / "fake_ges.py")], CASE=case,
                     STATE=case / ".huoyan.json", LOCK=case / ".huoyan.lock", MYOS_CASE_FILE=case / "美亚" / ".case",
                     POLL_GAP=0, ENV=dict(H.ENV, FAKE_GES_STATE=str(w.sp), GES_URL="http://127.0.0.1:1/旧案件")):
            # -------------------------------------------------- 1 新建这一轮的案件
            rc, out = add(w.p("手机A"), as_name="手机A")
            st = w.st()
            eq("新建：退出码", rc, 0)
            eq("新建：调用顺序", w.calls(), ["case ls", "evidence create", "case ls"])
            cr = st["calls"][1]
            eq("新建：案件名跟美亚这一轮", cr["argv"][cr["argv"].index("--case-name") + 1], "美亚杯2026_1120_1000")
            eq("新建：检材名用编号", cr["argv"][cr["argv"].index("--name") + 1], "手机A")
            eq("新建：不等解析、允许启动火眼", ("--no-wait" in cr["argv"], "--no-bootstrap" in cr["argv"]), (True, False))
            eq("新建：去掉指向旧案件的 GES_URL", cr["stale"], [])
            eq("新建：火眼里没有案件时不指定目录", "--case-location" in cr["argv"], False)
            eq("别的调用照常带环境变量", st["calls"][0]["stale"], ["GES_URL"])
            eq("新建：记下这一轮的案件", (state().get("case_number"), state().get("name")), ("N0", "美亚杯2026_1120_1000"))
            eq("新建：屏幕上说导进了哪", "已导入新建的火眼案件「美亚杯2026_1120_1000」" in out, True)

            # -------------------------------------------------- 2 第二块进同一个案件
            rc, out = add(w.p("手机B.zip"), as_name="手机B")
            st = w.st()
            eq("加第二块：退出码", rc, 0)
            eq("加第二块：先 case open 再 --no-bootstrap", w.calls()[3:], ["case ls", "case open", "evidence create", "case ls"])
            eq("加第二块：开的是这一轮的案件", st["calls"][4]["argv"], ["case", "open", "N0"])
            eq("加第二块：--no-bootstrap", "--no-bootstrap" in st["calls"][5]["argv"], True)
            eq("两块都在这一轮的案件里", [e["name"] for e in st["cases"][0]["evidences"]], ["手机A", "手机B"])

            # -------------------------------------------------- 3 已经在火眼里的不再导
            n = len(w.calls())
            rc, out = add(w.p("手机A"), as_name="手机A")
            eq("同一路径：不导，只查了一次", (rc, w.calls()[n:]), (0, ["case ls"]))
            eq("同一路径：说在哪个案件", "已在火眼案件「美亚杯2026_1120_1000」" in out, True)

            # -------------------------------------------------- 4 目录里面的文件已在别的案件里（没打开）
            old = {"case_number": "7", "name": "旧案", "location": "D:\\o", "ges_url": "未打开",
                   "evidences": [{"name": "C机", "image_path": str(Path(w.p("手机C")) / "extract.zip")}]}
            w.reset([old])
            rc, out = add(w.p("手机C"), as_name="手机C")
            eq("目录里的文件已导过：不导", (rc, w.calls()), (0, ["case ls"]))
            eq("…并提示案件没打开", "案件没打开" in out and "ges case open 7" in out, True)

            # -------------------------------------------------- 5 火眼里开着别的案件：不新建（免得导进那个案件）
            busy = {"case_number": "8", "name": "别的比赛", "location": "D:\\b", "ges_url": "http://127.0.0.1:8861",
                    "evidences": [{"name": "X", "image_path": "D:\\别处\\X.E01"}]}
            w.reset([busy], current="8")
            rc, out = add(w.p("手机D"), as_name="手机D")
            eq("开着别的案件：不导", (rc, w.calls()), (1, ["case ls"]))
            eq("…别的案件里没多东西", [e["name"] for e in w.st()["cases"][0]["evidences"]], ["X"])
            eq("…说清楚怎么办", "开着别的案件" in out and "--case-number" in out, True)
            eq("…没记成这一轮的案件", H.load_state(), None)

            # -------------------------------------------------- 6 --case-number 点名导进已有案件
            rc, out = add(w.p("手机D"), as_name="手机D", case_number="8")
            eq("点名案件：导进去", (rc, [e["name"] for e in w.st()["cases"][0]["evidences"]]), (0, ["X", "手机D"]))
            eq("点名案件：之后都进它", state().get("case_number"), "8")
            rc, out = add(w.p("手机E"), as_name="手机E", case_number="99")
            eq("点名的案件不存在：不导", (rc, "没有案件号 99" in out), (1, True))

            # -------------------------------------------------- 7 这一轮的案件没打开、别的开着：打开它再导
            mine = {"case_number": "5", "name": "本轮", "location": "D:\\m", "ges_url": "未打开", "evidences": []}
            w.reset([busy, mine], current="8")
            H.save_state(mine)
            rc, out = add(w.p("手机E"), as_name="手机E")
            st = w.st()
            eq("本轮案件没开：打开后导进本轮", (rc, [e["name"] for e in st["cases"][1]["evidences"]]), (0, ["手机E"]))
            eq("…别的案件不受影响", [e["name"] for e in st["cases"][0]["evidences"]], ["X"])

            # -------------------------------------------------- 8 记下的案件被删了：另建
            w.reset([])
            H.save_state({"case_number": "404", "name": "没了"})
            rc, out = add(w.p("手机A"), as_name="手机A")
            eq("记的案件没了：另建", (rc, "找不到了" in out, state().get("case_number")), (0, True, "N0"))

            # -------------------------------------------------- 9 一次给几块：建一次案，后面的加进去
            w.reset([])
            rc, out = add(w.p("手机A"), w.p("手机B.zip"))
            st = w.st()
            eq("几块一起：一个案件", (rc, len(st["cases"])), (0, 1))
            eq("几块一起：名字用目录名 / 去扩展名", [e["name"] for e in st["cases"][0]["evidences"]], ["手机A", "手机B"])
            eq("几块一起：只建一次", sum(1 for c in st["calls"] if "--case-name" in c["argv"]), 1)

            # -------------------------------------------------- 9b 案件目录：跟火眼里已有案件最常用的上级目录
            hw, docs = tmp / "huoyan-work", tmp / "Docs" / "GoldenEyes"
            hw.mkdir()
            docs.mkdir(parents=True)
            olds = [{"case_number": n, "name": n, "location": str(d / f"{n}_x"), "ges_url": "未打开", "evidences": []}
                    for n, d in (("新1", docs), ("旧1", hw), ("旧2", hw))]
            w.reset(olds)
            rc, out = add(w.p("手机A"), as_name="手机A")
            boot = next(c["argv"] for c in w.st()["calls"] if "--case-name" in c["argv"])
            eq("目录：用已有案件最常用的上级目录", boot[boot.index("--case-location") + 1], str(hw))
            eq("目录：屏幕上说放在哪", f"案件目录放在 {hw} 下" in out, True)
            eq("目录：新案件建在那下面", str(Path(state().get("location", "")).parent), str(hw))
            w.reset(olds)
            with patched(H, ENV=dict(H.ENV, HUOYAN_CASE_DIR=str(docs))):
                rc, out = add(w.p("手机A"), as_name="手机A")
            boot = next(c["argv"] for c in w.st()["calls"] if "--case-name" in c["argv"])
            eq("目录：HUOYAN_CASE_DIR 优先", boot[boot.index("--case-location") + 1], str(docs))
            eq("目录：上级目录不存在的不算", H.case_parent([{"location": str(tmp / "没有" / "c_1")}]), "")

            # -------------------------------------------------- 10 导入失败
            w.reset([], fail_create=True)
            rc, out = add(w.p("手机A"), as_name="手机A")
            eq("导入失败：退出码 1、不记案件", (rc, H.load_state()), (1, None))
            eq("导入失败：报 ges 的话", "没导进去" in out and "导入失败（模拟）" in out, True)

            # -------------------------------------------------- 11 进度
            w.reset([busy, {"case_number": "5", "name": "本轮", "location": "D:\\m", "ges_url": "http://127.0.0.1:9300",
                             "evidences": [{"name": "手机A", "image_path": w.p("手机A")},
                                           {"name": "手机B", "image_path": w.p("手机B.zip")}]}], current="5")
            H.save_state({"case_number": "5", "name": "本轮"})
            (case / "火眼").mkdir(exist_ok=True)
            (case / "火眼" / "mounts.tsv").write_text("eid\t检材\t本地目录\n1\t手机A\tD:\\m\\1\n", encoding="utf-8")
            rc, out = run(H.cmd_status, argparse.Namespace())
            eq("status：本轮案件已打开", "火眼案件「本轮」案件号 5，已打开（http://127.0.0.1:9300）" in out, True)
            eq("status：检材和解析进度（火眼的原话）",
               "手机A\t" + w.p("手机A") + "\t解析中 322/483 66% running=8 queued=150 current=图片Exif信息提取 25%\n" in out, True)
            eq("status：有失败的任务要说", "手机B\t" + w.p("手机B.zip") + "\t解析中 322/483 66% running=8 queued=150 "
               "current=图片Exif信息提取 25%（失败 2 个任务）" in out, True)
            eq("status：直接连本轮案件的地址查", w.st()["calls"][-1]["argv"][:4], ["--ges-url", "http://127.0.0.1:9300", "--cid", "1"])
            eq("status：别的开着的案件也提一句", "火眼里还开着别的案件：「别的比赛」" in out, True)
            eq("status：已收的", "已收进 case/火眼/：手机A" in out, True)
            (case / ".huoyan.json").unlink()
            rc, out = run(H.cmd_status, argparse.Namespace())
            eq("status：这一轮还没建案", out.startswith("这一轮还没在火眼建案"), True)

            # -------------------------------------------------- 12 锁、找不到 ges、路径不存在
            w.reset([])
            H.LOCK.write_text("", encoding="utf-8")
            t0 = time.time()
            try:
                H.Lock(secs=1)
                eq("别人拿着锁：等不到就报错", "没报错", "GesError")
            except H.GesError as e:
                eq("别人拿着锁：等不到就报错", "等锁超时" in str(e) and time.time() - t0 < 5, True)
            old_t = time.time() - 3600
            os.utime(H.LOCK, (old_t, old_t))
            with H.Lock(secs=2):
                eq("锁放了一个小时：当没人拿", H.LOCK.exists(), True)
            eq("用完放锁", H.LOCK.exists(), False)
            rc, out = add(str(tmp / "不存在"), as_name="x")
            eq("路径不存在：跳过", (rc, "跳过（不存在）" in out), (1, True))
            with patched(H, ges_argv=lambda: [str(tmp / "没有这个" / "ges.exe")]):
                rc, out = add(w.p("手机A"), as_name="手机A")
            eq("没有 ges：不导", (rc, "本机没有火眼命令行" in out), (1, True))

        # ------------------------------------------------------ 13 prep：手机检材后台导火眼
        jobs, logs = [], []

        class FakePopen:
            def __init__(self, argv, **kw):
                jobs.append((argv, kw.get("cwd")))

        out_dir = tmp / "prep_out"
        out_dir.mkdir()
        with patched(prep.subprocess, Popen=FakePopen), patched(prep, HUOYAN_JOBS=[]):
            prep.huoyan_add(Path("D:/x/手机A"), "手机A", out_dir, logs.append)
            eq("prep：调 huoyan.py add … --as 编号", jobs[0][0][1:], ["tools/huoyan.py", "add", str(Path("D:/x/手机A")), "--as", "手机A"])
            eq("prep：记进等待列表", [j[0] for j in prep.HUOYAN_JOBS], ["手机A"])
            eq("prep：日志写清楚", logs[-1], "火眼：已在后台导入（日志 case/手机A/huoyan.log）")
            for _, _, fh in prep.HUOYAN_JOBS:
                fh.close()

        # 分流：手机提取包、安卓镜像都导；--no-huoyan 不导；电脑镜像不导
        calls = []
        fake_root = tmp / "prep_root"
        (fake_root / "case").mkdir(parents=True)
        done = subprocess.CompletedProcess([], 0)
        with patched(prep, ROOT=fake_root, huoyan_add=lambda src, eid, out, log: calls.append((eid, str(src))),
                     myos_add=lambda *a: None), patched(prep.subprocess, run=lambda *a, **k: done):
            ph = tmp / "检材" / "手机A"
            r = prep.process((ph, "phone", "手机A"), argparse.Namespace(no_huoyan=False, no_myos=True, fslist_secs=60))
            eq("分流：手机提取包导火眼", calls, [("手机A", str(ph))])
            eq("分流：INDEX 里写结果在哪", any("case/火眼/" in x for x in r["outputs"]), True)
            calls.clear()
            prep.process((ph, "phone", "手机A"), argparse.Namespace(no_huoyan=True, no_myos=True, fslist_secs=60))
            eq("分流：--no-huoyan 不导", calls, [])
            eq("分流：导火眼的镜像路线", prep.HUOYAN_ROUTES, ("android", "android-dump"))
            eq("分流：电脑类不在里面", set(prep.HUOYAN_ROUTES) & set(prep.MYOS_ROUTES), set())
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("\n全部通过" if not bad else f"\n{bad} 项不对")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
