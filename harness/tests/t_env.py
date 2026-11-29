"""环境检查的测试（fxlib/env.py、fx check、fx run 开头的检查、fx board 的汇总行）。
超级取证大师、火眼、tasklist、模型都用假的探测结果，不连取证软件；加密卷用假的 locks 行；黑板和题目写到临时目录，
不碰 harness/runs/ 和 case/。用法：python harness/tests/t_env.py"""
import argparse
import contextlib
import importlib.util
import io
import json
import os
import shutil
import sys
import tempfile
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from fxlib import board as B  # noqa: E402
from fxlib import env as E  # noqa: E402
from fxlib import llm  # noqa: E402

spec = importlib.util.spec_from_file_location("fxmain", ROOT / "fx.py")
fx = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fx)

bad = 0


def eq(name, got, want):
    global bad
    ok = got == want
    bad += not ok
    print(f"{'✓' if ok else '✗'} {name:<34} {got!r}"[:220] + ("" if ok else f"\n      ← 期望 {want!r}"))


def lv(items):
    return [(it["level"], it["short"]) for it in items]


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


def run_quiet(fn, *a):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        r = fn(*a)
    return r, buf.getvalue()


os.makedirs(ROOT.parent / "tmp", exist_ok=True)
TMP = tempfile.mkdtemp(prefix="t_env-", dir=ROOT.parent / "tmp")  # 和工作区同一个盘：fx board 打印相对路径，跨盘会报错
try:
    # ---------------------------------------------------------- 1 读 case/INDEX.md 的检材表、认检材大类
    idx = os.path.join(TMP, "INDEX.md")
    with open(idx, "w", encoding="utf-8") as f:
        f.write("# 检材预处理结果（prep.py 生成）\n\n生成时间：…\n\n"
                "| 编号 | 来源 | 路线 | 状态 | 用时(秒) | 结果 |\n|---|---|---|---|---|---|\n"
                "| 手机检材 | D:\\x\\02\\手机检材 | 手机提取包 → leapp.py | 退出码 0 | 3 |  |\n"
                "| 计算机检材 | D:\\x\\01\\计算机检材.E01 | Windows 镜像 → win_facts.py；Windows（fat, ntfs） | 退出码 0 | 9 |  |\n"
                "| 服务器 | D:\\x\\03\\服务器.E01 | Linux 镜像 → linux_facts.py；linux（xfs, xfs） | 退出码 0 | 9 |  |\n"
                "| U盘 | D:\\x\\04\\U.E01 | U 盘/SD 卡 → TSK + mft_carve.py；fat | 退出码 0 | 1 |  |\n"
                "| 数据盘 | D:\\x\\04\\D.E01 | 数据分区 → 列目录；ntfs | 退出码 0 | 1 |  |\n"
                "| 安卓分区 | D:\\x\\05\\userdata.E01 | 安卓数据分区 → leapp.py --android；ext4 | 退出码 0 | 1 |  |\n"
                "| 安卓整机 | D:\\x\\05\\phone.bin | 安卓物理镜像 → 数据分区打包 + leapp.py --android；… | 退出码 0 | 1 |  |\n"
                "| 套娃 | D:\\x\\06\\p.zip | zip 里套着提取包：先解到 tmp/prep/，再交给 leapp.py | 退出码 0 | 1 |  |\n"
                "| 内存 | D:\\x\\01\\mem.raw | 内存镜像 → mem.py（Volatility 3） | 退出码 0 | 30 |  |\n"
                "| 01-lott | D:\\x\\08\\01-lott.sql | 数据表 → tab2db.py（转成 SQLite） | 退出码 0 | 52 |  |\n"
                "| 流量包 | D:\\x\\05\\a.pcap | 未处理 | 不是镜像或提取包 | 0 |  |\n"
                "\n## 手机检材\n\n```\n| 屏幕输出里的表格行 | 不是检材 | 手机 |\n```\n")
    rows = E.evidence_rows(idx)
    eq("检材表行数（不读后面的屏幕输出）", len(rows), 11)
    eq("检材大类", [r["kind"] for r in rows],
       ["手机", "电脑", "电脑", "电脑", "电脑", "手机", "手机", "手机", "内存", "数据表", "其他"])
    eq("来源列", rows[1]["src"], "D:\\x\\01\\计算机检材.E01")
    eq("没有 INDEX.md → None", E.evidence_rows(os.path.join(TMP, "没有.md")), None)

    # ---------------------------------------------------------- 2 路径比对
    eq("路径写法不同也算同一个", E.norm('"d:/X/02/手机检材/"') == E.norm("D:\\x\\02\\手机检材"), True)
    eq("目录里的文件算", E.inside(E.norm("D:\\x\\02\\手机检材\\a.zip"), E.norm("D:\\x\\02\\手机检材")), True)
    eq("名字是前缀的另一个目录不算", E.inside(E.norm("D:\\x\\02\\手机检材2\\a.zip"), E.norm("D:\\x\\02\\手机检材")), False)

    # ---------------------------------------------------------- 3 超级取证大师
    pc = [r for r in rows if r["kind"] == "电脑"]
    eq("没有电脑类镜像", lv(E.myos_items([])), [("info", "用不上美亚")])
    eq("没装美亚 MCP", lv(E.myos_items(pc, {"ready": False, "error": "本机没有美亚 MCP 服务器（D:/x）"})), [("info", "没装美亚")])
    it = E.myos_items(pc, {"ready": False, "error": "超级取证大师没有就绪（先打开超级取证大师主界面）"})
    eq("没开 → 要处理", lv(it), [("warn", "超级取证大师没开")])
    eq("没开 → 受影响的检材", it[0]["ev"], ["计算机检材", "服务器", "U盘", "数据盘"])
    eq("没开 → 补交命令逐块写出", 'python tools/myos.py add "D:\\x\\01\\计算机检材.E01" --as 计算机检材' in it[0]["fix"]
       and it[0]["fix"].count("myos.py add") == 4 and "myos.py harvest" in it[0]["fix"], True)
    it = E.myos_items(pc, {"ready": True, "case": None})
    eq("开着、这一轮没建案", lv(it), [("warn", "美亚这一轮没建案")])
    eq("没建案的说明", "prep 时它没开" in it[0]["msg"], True)
    eq("案件找不到", lv(E.myos_items(pc, {"ready": True, "case": "R1", "case_state": "没有"})), [("warn", "美亚案件找不到")])
    eq("案件重名", lv(E.myos_items(pc, {"ready": True, "case": "R1", "case_state": "多个"})), [("warn", "美亚案件重名")])
    eq("查案件出错", lv(E.myos_items(pc, {"ready": True, "case": "R1", "case_state": "有", "error": "超时"})), [("warn", "查美亚出错")])
    mats = [{"name": "计算机检材", "terminal": True, "success": True, "harvested": True, "status": "取证完成"},
            {"name": "服务器", "terminal": False, "success": False, "harvested": False, "status": "取证中"},
            {"name": "U盘", "terminal": True, "success": False, "harvested": False, "status": "取证失败"}]
    it = E.myos_items(pc, {"ready": True, "case": "R1", "case_state": "有", "materials": mats})
    eq("各块检材分组", lv(it), [("warn", "有镜像没交美亚"), ("info", "美亚还在跑"), ("warn", "美亚取证失败"), ("ok", "美亚结果已导出")])
    eq("没交的是哪块", it[0]["ev"], ["数据盘"])
    eq("在跑的带状态", it[1]["msg"], "美亚还在跑：服务器（取证中）")
    mats.append({"name": "数据盘", "terminal": True, "success": True, "harvested": False, "status": "取证完成"})
    it = E.myos_items(pc, {"ready": True, "case": "R1", "case_state": "有", "materials": mats})
    eq("跑完没导出", [x for x in lv(it) if x[1] == "美亚结果没导出"], [("warn", "美亚结果没导出")])
    eq("导出命令", [x["fix"] for x in it if x["short"] == "美亚结果没导出"], ["python tools/myos.py harvest（只导出结果，不改美亚）"])

    # ---------------------------------------------------------- 4 火眼
    rows2 = [{"eid": "手机A", "src": "D:\\x\\02\\手机A", "kind": "手机"},
             {"eid": "手机B", "src": "D:\\x\\02\\手机B.zip", "kind": "手机"},
             {"eid": "手机C", "src": "D:\\x\\02\\手机C.tar", "kind": "手机"},
             {"eid": "手机D", "src": "D:\\x\\02\\手机D", "kind": "手机"},
             {"eid": "电脑", "src": "D:\\x\\01\\电脑.E01", "kind": "电脑"}]
    cases = [{"case_number": "7", "name": "旧案", "ges_url": "未打开",
              "evidences": [{"name": "A机", "image_path": "d:/X/02/手机A/extract.zip"},
                            {"name": "B旧", "image_path": "D:\\x\\02\\手机B.zip"}]},
             {"case_number": "8", "name": "本轮", "ges_url": "http://127.0.0.1:9001",
              "evidences": [{"name": "B机", "image_path": "D:\\x\\02\\手机B.zip"},
                            {"name": "C机", "image_path": "D:\\x\\02\\手机C.tar"},
                            {"name": "D2", "image_path": "D:\\x\\02\\手机D2\\a.zip"}]}]
    it = E.ges_items(rows2, probe={"ok": True, "cases": cases}, running=True, harvested={"B机"})
    eq("火眼各检材", lv(it), [("warn", "手机A 的火眼案件没打开"), ("ok", "手机B 火眼已收"), ("warn", "手机C 的火眼结果没收"),
                         ("warn", "手机D 不在火眼里"), ("info", "电脑镜像不在火眼")])
    eq("没打开 → 打开哪个案件", "ges case open 7" in it[0]["fix"] and "旧案" in it[0]["fix"], True)
    eq("不在 → 导入命令", it[3]["fix"].startswith('python tools/huoyan.py add "D:\\x\\02\\手机D" --as 手机D（'), True)
    eq("没打开 → 火眼开着就不提打开火眼", it[0]["fix"].startswith("在火眼里打开案件"), True)
    eq("编号里有“手机”就不再加“手机检材”", it[3]["msg"].startswith("手机D 不在火眼里"), True)
    one = E.ges_items([{"eid": "VTM-1", "src": "D:\\x\\VTM-1.zip", "kind": "手机"}], probe={"ok": True, "cases": []},
                      running=True, harvested=set())
    eq("别的编号前面加“手机检材”", one[0]["msg"].startswith("手机检材 VTM-1 不在火眼里"), True)
    it = E.ges_items(rows2, probe={"ok": True, "cases": cases}, running=False, harvested=set())
    eq("火眼没开 → 先打开火眼再开案件", it[0]["fix"].startswith("打开火眼，在火眼里打开案件"), True)
    eq("火眼没开也直接给导入命令（huoyan.py 会自己启动火眼）", it[3]["fix"].startswith("python tools/huoyan.py add"), True)
    eq("同一检材开着的案件优先", lv(it)[1], ("warn", "手机B 的火眼结果没收"))
    eq("查不了火眼、有手机", lv(E.ges_items(rows2, probe={"ok": False, "error": "x"}, running=True, harvested=set())),
       [("warn", "查不了火眼")])
    eq("查不了火眼、没手机", lv(E.ges_items(rows2[4:], probe={"ok": False, "error": "x"}, running=True, harvested=set())),
       [("info", "查不了火眼")])
    eq("没手机、火眼没开", lv(E.ges_items(rows2[4:], probe={"ok": True, "cases": cases}, running=False, harvested=set())),
       [("info", "电脑镜像不在火眼"), ("info", "火眼没开")])
    cases[1]["evidences"].append({"name": "电脑", "image_path": "D:\\x\\01\\电脑.E01"})
    it = E.ges_items(rows2[4:], probe={"ok": True, "cases": cases}, running=True, harvested=set())
    eq("电脑镜像在火眼里", it[0]["msg"], "电脑类镜像在火眼里的：电脑（结果没收进 case/火眼/）（可选：dissect 和美亚已覆盖）")

    # ---------------------------------------------------------- 5 加密卷
    locks = [{"编号": "计算机检材", "卷号": "4", "大小": "785382912", "类型": "bitlocker", "说明": "", "状态": "未解开", "文件系统": ""},
             {"编号": "计算机检材", "卷号": "2", "大小": "1073741824", "类型": "luks", "说明": "数据", "状态": "已解开", "文件系统": "ext4"},
             {"编号": "别的检材", "卷号": "1", "大小": "1", "类型": "bitlocker", "说明": "", "状态": "未解开", "文件系统": ""},
             {"编号": "计算机检材", "卷号": "5", "大小": "1", "类型": "veracrypt", "说明": "", "状态": "未解开", "文件系统": ""}]
    it = E.lock_items({"计算机检材"}, rows=locks)
    eq("加密卷", lv(it), [("warn", "计算机检材 第4个卷没解开"), ("ok", "计算机检材 第2个卷已解开")])
    eq("没解开的说明", it[0]["msg"].startswith("计算机检材 第4个卷（BitLocker，749 MB）没解开"), True)
    eq("解开的说明", it[1]["msg"], "计算机检材 第2个卷（LUKS，1.0 GB，数据）已解开，ext4")
    eq("登记命令", "volkey.py add" in it[0]["fix"] and "--image 计算机检材" in it[0]["fix"], True)
    eq("大小写法", (E._size("x"), E._size(1048576 * 3), E._size(1073741824 * 2)), ("大小不明", "3 MB", "2.0 GB"))

    # ---------------------------------------------------------- 5b 图片 OCR 索引（临时 case 目录，假的进度文件）
    import ocr as O  # noqa: E402  tools/ 在 sys.path 里（paper.py 加的）

    oc = Path(tempfile.mkdtemp(prefix="t_env_ocr_"))
    try:
        for n in ("A", "B", "C", "D", "E"):
            (oc / n).mkdir()
            (oc / n / "files.tsv").write_text("# fs0 = 本地目录 x\n", encoding="utf-8")
        (oc / "F").mkdir()  # 没有 files.tsv：不算

        def idx(n, state, tiers, ft=None):
            O.write_json(oc / n / "ocr.idx", {"state": state, "tiers": tiers, "ft": O.ft_stamp(oc / n) if ft is None else ft})

        idx("A", "完成", {"1": [5, 5, 3], "2": [2, 2, 0]})
        idx("B", "已停", {"1": [1, 5, 1]})
        idx("C", "完成", {"1": [5, 5, 3]}, ft="0:0")  # 认完以后文件清单变了
        idx("D", "完成", {})  # 没有要认的图：不提
        it = E.ocr_items(oc)
        eq("OCR：没在认的要处理、认完的 ✓", lv(it), [("warn", "图片OCR没认完"), ("ok", "图片OCR认完")])
        eq("OCR：没认完的列进度", it[0]["msg"].startswith("图片 OCR 索引没认完、后台也没在认：B（已认 1/5）、C（已认 5/5）、E（还没开始）"),
           True)
        eq("OCR：受影响的检材", it[0]["ev"], ["B", "C", "E"])
        eq("OCR：补救命令、提到停过", "ocr.py index --all" in it[0]["fix"] and "--stop" in it[0]["fix"], True)
        eq("OCR：认完的写张数", it[1]["msg"], "图片 OCR 索引认完了：A（7 张，有字的 3 张）")
        with patched(O, worker_info=lambda root: {"pid": 1, "ev": "B", "rate": 6.2}, read_queue=lambda root: ["B", "E"]):
            it = E.ocr_items(oc)
        eq("OCR：后台在认的只提一句", lv(it), [("warn", "图片OCR没认完"), ("info", "图片OCR在认"), ("ok", "图片OCR认完")])
        eq("OCR：在认的带速度", "B（已认 1/5）、E（还没开始），约 6 秒一张" in it[1]["msg"] and it[0]["ev"] == ["C"], True)
    finally:
        shutil.rmtree(oc, ignore_errors=True)

    # ---------------------------------------------------------- 6 汇总（探测都换成假的）
    with patched(E, evidence_rows=lambda path=None: rows, probe_myos=lambda timeout=120: {"ready": True, "case": None},
                 probe_ges=lambda timeout=60: {"ok": True, "cases": []}, proc_running=lambda exe: True,
                 huoyan_harvested=lambda: set(), lock_items=lambda eids, rows=None: [], ocr_items=lambda root=None: []):
        it = E.check()
    eq("汇总：原件、美亚、火眼", [x[1] for x in lv(it)][:2], ["11 块检材原件找不到", "美亚这一轮没建案"])
    eq("汇总：四块手机都不在火眼", sum(1 for x in lv(it) if x[1].endswith("不在火眼里")), 4)
    eq("汇总：原件找不到列前四块", it[0]["msg"].count("（D:\\x\\"), 4)
    with patched(E, evidence_rows=lambda path=None: None):
        eq("没跑 prep", lv(E.check()), [("warn", "没跑 prep")])

    # ---------------------------------------------------------- 7 打印
    items = [E.item("美亚", E.WARN, "m1", "fix1\nfix2", ["a"], "短1"), E.item("火眼", E.OK, "m2", short="短2")]
    eq("逐条打印", E.render(items), ["  ⚠ 美亚：m1", "     → fix1", "       fix2", "  ✓ 火眼：m2"])
    eq("结论：有要处理的", E.verdict(items), "1 项要处理：短1。不处理也能跑，只是相关的题会缺数据。")
    eq("结论：齐了", E.verdict(items[1:]), "环境齐了。")
    mdl = E.item("模型", E.WARN, "m0", short="本机模型没开")
    eq("结论：模型没开会拦住发题", E.verdict([mdl] + items),
       "2 项要处理：本机模型没开；短1。本机模型不开就一道题都不发；其余不处理也能跑，只是相关的题会缺数据。")
    eq("结论：只有模型没开", E.verdict([mdl]), "1 项要处理：本机模型没开。本机模型不开就一道题都不发。")

    # ---------------------------------------------------------- 8 模型
    with patched(llm, local_down=lambda be, timeout=3: "http://127.0.0.1:8080/v1"):
        it = E.model_item({"provider": "strata", "model": "qwen", "start_hint": "双击 start-pi.cmd"}, "local")
    eq("本机模型没开", (it["level"], it["fix"]), ("warn", "双击 start-pi.cmd"))
    eq("解题后端没开 → fx run 停下", "fx run 会停下" in it["msg"], True)
    with patched(llm, local_down=lambda be, timeout=3: "http://127.0.0.1:8080/v1"):
        it = E.model_item({"provider": "strata", "model": "qwen"}, "local", "fx verify")
    eq("验证后端没开 → fx verify 停下", "fx verify 会停下" in it["msg"], True)
    eq("后端关着", E.model_item({"enabled": False, "model": "glm"}, "glm")["level"], "info")
    with patched(llm, local_down=lambda be, timeout=3: None), patched(E, is_local=lambda be: False):
        eq("云端不探", E.model_item({"provider": "deepseek", "model": "ds"}, "cloud")["msg"], "后端 cloud（ds）是云端，不探")

    # ---------------------------------------------------------- 9 受影响的题
    routes = {"1": {"ev": ["手机检材"]}, "2": {"ev": ["计算机检材"]}, "3": {"ev": ["APK"]}, "4": {"ev": ["手机检材"]},
              "5": {"ev": ["APK", "手机检材"]}}
    answers = {"1": {"answer": "未查到"}, "3": {"answer": ""}, "4": {"answer": "张三"}}
    warn = [E.item("火眼", E.WARN, "x", ev=["手机检材"]), E.item("加密卷", E.WARN, "y", ev=["计算机检材"]),
            E.item("美亚", E.OK, "z", ev=["APK"])]
    eq("受影响的题（没答、答了未查到）", E.affected(warn, routes, answers, fx.A.is_none), ["1", "2", "5"])

    # ---------------------------------------------------------- 10 fx run 开头的检查（Runner.env_check）
    class FakeBoard:
        def __init__(self):
            self.ev = []

        def add(self, kind, **kw):
            self.ev.append({"kind": kind, **kw})

    two = [E.item("火眼", E.WARN, "手机检材不在火眼里", ev=["手机检材"], short="不在火眼"), E.item("美亚", E.OK, "好了")]
    with patched(E, check=lambda: two):
        fake = types.SimpleNamespace(backend={"kind": "pi"}, rc={}, board=FakeBoard())
        got, out = run_quiet(fx.Runner.env_check, fake)
        eq("开跑检查：结果", got, two)
        eq("开跑检查：记进黑板", [(e["kind"], len(e["items"])) for e in fake.board.ev], [("env", 2)])
        eq("开跑检查：只打印要处理的", out.splitlines(), ["环境检查：1 项要处理（照样发题，相关的题会缺数据；怎么补：fx check）",
                                               "  ⚠ 火眼：手机检材不在火眼里"])
        fake = types.SimpleNamespace(backend={"kind": "mock"}, rc={}, board=FakeBoard())
        eq("mock 后端不查", (run_quiet(fx.Runner.env_check, fake)[0], fake.board.ev), ([], []))
        fake = types.SimpleNamespace(backend={"kind": "pi"}, rc={"env_check": False}, board=FakeBoard())
        eq("env_check = false 不查", (run_quiet(fx.Runner.env_check, fake)[0], fake.board.ev), ([], []))

    # ---------------------------------------------------------- 11 fx board 的汇总行（运行放在临时目录）
    paper = os.path.join(TMP, "题目.md")
    with open(paper, "w", encoding="utf-8") as f:
        f.write("## 第一部分\n\n#### 1（填空题 2 分）\n手机里微信的账号是什么？\n\n#### 2（填空题 1 分）\n计算机的主机名是什么？\n\n"
                "#### 3（填空题 1 分）\nAPK 的包名是什么？\n\n#### 4（填空题 1 分）\n手机型号是什么？\n")
    runs = os.path.join(TMP, "runs")

    def make_run(rid, envs):
        d = os.path.join(runs, rid)
        os.makedirs(d)
        with open(os.path.join(d, "plan.json"), "w", encoding="utf-8") as f:
            json.dump({"paper": paper, "batches": [], "routes": {q: {"ev": v["ev"], "why": "t"} for q, v in routes.items() if q != "5"}},
                      f, ensure_ascii=False)
        ans = lambda q, a, ev: {"kind": "answer", "qid": q, "batch": "B01", "ev": ev, "answer": a, "basis": "", "caliber": "",  # noqa: E731
                                "flags": [], "risk": "低"}
        evs = [{"kind": "env", "t": "2026-11-20 09:00:00", "items": [E.item("美亚", E.WARN, "a", ev=["APK"], short="甲")] * 3}]
        evs += [ans("1", "未查到", ["手机检材"]), ans("4", "Mi 10", ["手机检材"]), ans("3", "com.x", ["APK"])] + envs
        with open(os.path.join(d, "events.jsonl"), "w", encoding="utf-8") as f:
            f.write("".join(json.dumps(e, ensure_ascii=False) + "\n" for e in evs))

    make_run("t-env", [{"kind": "env", "t": "2026-11-20 10:30:00", "items": [
        E.item("火眼", E.WARN, "x", ev=["手机检材"], short="手机检材不在火眼"),
        E.item("加密卷", E.WARN, "y", ev=["计算机检材"], short="计算机检材 第4个卷没解开"), E.item("美亚", E.OK, "z")]}])
    make_run("t-env2", [])
    with patched(B, RUNS=runs):
        _, out = run_quiet(fx.cmd_board, argparse.Namespace(run="t-env", all=False))
        line = [ln for ln in out.splitlines() if ln.startswith("开跑时")]
        eq("总表：用最后一次检查", line, ["开跑时（11-20 10:30）环境缺 2 项：手机检材不在火眼；计算机检材 第4个卷没解开。"
                                  "这些检材上没答出来的 2 题可能受影响：1、2（fx check 看现在的情况和怎么补）"])
        _, out = run_quiet(fx.cmd_board, argparse.Namespace(run="t-env2", all=False))
        eq("总表：只有一次、没有受影响的题", [ln for ln in out.splitlines() if ln.startswith("开跑时")],
           ["开跑时（11-20 09:00）环境缺 3 项：甲；甲；甲（fx check 看现在的情况和怎么补）"])

    # ---------------------------------------------------------- 12 fx check
    with patched(E, check=lambda: two, model_item=lambda be, n, step="fx run": E.item("模型", E.OK, f"后端 {n}（{step}）")):
        _, out = run_quiet(fx.cmd_check, argparse.Namespace(profile="", backend=""))
    lines = out.splitlines()
    eq("fx check：开头", lines[0].startswith("环境检查（只读"), True)
    eq("fx check：模型 + 两项", lines[1:4], ["  ✓ 模型：后端 local（fx run）", "  ⚠ 火眼：手机检材不在火眼里", "  ✓ 美亚：好了"])
    eq("fx check：结论", lines[-1].startswith("1 项要处理：不在火眼。不处理也能跑"), True)
    try:
        run_quiet(fx.cmd_check, argparse.Namespace(profile="", backend="没有这个"))
        eq("fx check：没有的后端", "没报错", "SystemExit")
    except SystemExit as e:
        eq("fx check：没有的后端", str(e).startswith("配置里没有后端 没有这个"), True)
    prof = os.path.join(TMP, "p.toml")
    with open(prof, "w", encoding="utf-8") as f:
        f.write('[run]\nsolver = "a"\nverifier = "b"\n[backend.a]\nprovider = "x"\n[backend.b]\nprovider = "y"\n'
                '[backend.m]\nkind = "mock"\n')
    with patched(E, check=lambda: [], model_item=lambda be, n, step="fx run": E.item("模型", E.OK, f"后端 {n}（{step}）")):
        _, out = run_quiet(fx.cmd_check, argparse.Namespace(profile=prof, backend=""))
        eq("fx check：解题、验证后端都查", [ln for ln in out.splitlines() if "模型" in ln],
           ["  ✓ 模型：后端 a（fx run）", "  ✓ 模型：后端 b（fx verify）"])
        _, out = run_quiet(fx.cmd_check, argparse.Namespace(profile=prof, backend="m"))
        eq("fx check：mock 后端不查模型", [ln for ln in out.splitlines() if "模型" in ln], [])
finally:
    shutil.rmtree(TMP, ignore_errors=True)

print(f"\n{'全部通过' if not bad else f'{bad} 项不对'}")
sys.exit(1 if bad else 0)
