"""tools/volkey.py（BitLocker/LUKS 钥匙通道）和它接进 fslist / prep / casemap / wp / fx 线索板的几处的测试。
只用编造的密钥；case/、wp/ 换成临时目录，不碰真文件；不需要 dissect（解锁本身在真镜像上另测）。
用法：python harness/tests/t_volkey.py（exit 0 = 全部通过）"""
import enum
import logging
import os
import shutil
import sys
import tempfile
import types
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(ROOT / "tools"))
import volkey as V  # noqa: E402
import wp  # noqa: E402

bad = 0


def check(name, ok, detail=""):
    global bad
    bad += not ok
    print(f"{'✓' if ok else '✗'} {name}" + ("" if ok else f"   ← {detail}"))


RK = "111111-222222-333333-444444-555555-666666-000000-121121"  # 编造的：每组是 11 的倍数、小于 720896
TMP = Path(tempfile.mkdtemp(prefix="t_volkey_"))
V.CASE = TMP / "case"
V.KEYS, V.LOCKS, V.KEYDIR = V.CASE / "keys.tsv", V.CASE / "locks.tsv", V.CASE / "keys"
wp.WP_DIR = str(TMP / "wp")
wp.HOLD = os.path.join(wp.WP_DIR, "hold.jsonl")

try:
    # ---------------------------------------------------------------- 认值、校验、打码
    check("全角数字、空格分隔的恢复密钥规范化", V.norm_recovery("１１１１１１ ２２２２２２ 333333 444444 555555 666666 000000 121121") == RK)
    check("不带横线的 48 位", V.norm_recovery(RK.replace("-", "")) == RK)
    check("位数不对不是恢复密钥", V.norm_recovery("123456-123456") is None)
    check("带字母不是恢复密钥", V.norm_recovery("abc" + RK) is None)
    check("校验通过", V.recovery_problem(RK) is None, V.recovery_problem(RK))
    check("一组校验不对", "校验" in (V.recovery_problem(RK.replace("121121", "121122")) or ""))
    check("一组超过 720895", "超过" in (V.recovery_problem("720907" + RK[6:]) or ""))
    check("自动认恢复密钥", V.classify(RK.replace("-", " ")) == ("recovery_key", RK, None), V.classify(RK.replace("-", " ")))
    check("自动认十六进制原始密钥", V.classify("0x" + "AB" * 16) == ("raw", "ab" * 16, None), V.classify("0x" + "AB" * 16))
    check("其余当口令", V.classify("hunter2!") == ("passphrase", "hunter2!", None))
    check("口令里有制表符拒收", V.classify("a\tb")[2] is not None)
    check("--type 写错拒收", V.classify("x", "foo")[0] is None)
    m = V.mask({"类型": "recovery_key", "值": RK})
    check("恢复密钥打码不露数字", "111111" not in m and "121121" not in m, m)
    check("口令打码只给长度", V.mask({"类型": "passphrase", "值": "hunter2!"}) == "<8 个字符的口令>")
    txt = TMP / "note.txt"
    txt.write_bytes(("备份的恢复密钥：\r\n" + RK + "\r\n").encode("utf-16"))
    check("UTF-16 文本文件里抠出恢复密钥", V.from_file(txt) == [("recovery_key", RK, None)], V.from_file(txt))
    bek = TMP / "ABCD.BEK"
    bek.write_bytes(b"\x01\x02fake-bek")
    check(".BEK 当启动密钥文件", V.from_file(bek)[0][0] == "file")

    # ---------------------------------------------------------------- 登记、去重、绑定
    r1, n1 = V.register("recovery_key", RK, "测试出处 1")
    r2, n2 = V.register("recovery_key", RK, "测试出处 2")
    rows = V.read_tsv(V.KEYS, V.KEY_COLS)
    check("同一个值只登记一次，出处合并", n1 and not n2 and r1["编号"] == r2["编号"] == "K-01" and len(rows) == 1
          and "测试出处 2" in rows[0]["出处"], rows)
    r3, _ = V.register("passphrase", "pa ss", "测试口令")
    rb, _ = V.register("file", str(bek), "测试 BEK")
    bek2 = TMP / "copy.bek"
    shutil.copyfile(bek, bek2)
    rb2, nb2 = V.register("file", str(bek2), "同一个 BEK 换了路径")
    check("编号顺延", r3["编号"] == "K-02" and rb["编号"] == "K-03", (r3["编号"], rb["编号"]))
    check("BEK 拷进 case/keys/，内容相同的按哈希去重", Path(rb["值"]).parent == V.KEYDIR and Path(rb["值"]).is_file()
          and not nb2 and rb2["编号"] == "K-03")
    V.update_key("K-01", tried="E1#100", bind="bitlocker:abc")
    V.update_key("K-01", tried="E1#100", bind="luks:0")
    k1 = next(r for r in V.read_tsv(V.KEYS, V.KEY_COLS) if r["编号"] == "K-01")
    check("试过不重复记、绑定可以有几个", k1["试过"] == "E1#100" and k1["绑定"] == "bitlocker:abc;luks:0", k1)
    check("按卷标识认出是哪个值解开的", V.kid_for({"kind": "bitlocker", "ids": ["zzz", "abc"]}, [k1]) == "K-01"
          and V.kid_for({"kind": "luks", "ids": ["abc"]}, [k1]) == "")
    check("路径写法不同算同一个镜像", V.norm_src("D:/a/b.E01") == V.norm_src("D:\\a\\b.E01")
          and V.norm_src("tmp/x.vhd") == V.norm_src(str(ROOT / "tmp" / "x.vhd")))

    # ---------------------------------------------------------------- dissect-env 钩子
    class KT(enum.Enum):
        RAW = "raw"
        PASSPHRASE = "passphrase"
        RECOVERY_KEY = "recovery_key"
        FILE = "file"

    calls = []
    lg = logging.getLogger("dissect.target.helpers.keychain")

    def fake_register_key(kt, value, identifier=None, provider=None, is_wildcard=False):
        calls.append((kt.value, value, identifier, provider, is_wildcard, lg.disabled))

    kc = types.SimpleNamespace(KeyType=KT, register_key=fake_register_key)
    ns, before = {}, list(sys.meta_path)
    exec(compile(V.HOOK_SRC.replace("@KEYS_FILE@", repr(str(V.KEYS))), "fx_volkey_hook", "exec"), ns)
    added = [f for f in sys.meta_path if getattr(f, "fx_volkey", False)]
    sys.meta_path[:] = before  # 别让测试进程后面的导入经过它
    n = ns["register"](kc)
    check("钩子只登记绑定过的值，每个绑定一次", n == 2 and sorted(c[:5] for c in calls) == sorted([
        ("recovery_key", RK, "abc", "bitlocker", True), ("recovery_key", RK, "0", "luks", True)]), calls)
    check("登记时关掉钥匙链日志（它会打印密钥原文），之后恢复", all(c[5] for c in calls) and not lg.disabled)
    check("钩子挂进 sys.meta_path，只拦钥匙链模块", len(added) == 1 and added[0].find_spec("json") is None)
    calls.clear()
    os.environ["FX_NO_KEYS"] = "1"
    check("FX_NO_KEYS 关掉钩子", ns["register"](kc) == 0 and not calls)
    del os.environ["FX_NO_KEYS"]
    check("密钥表不存在时什么也不做", ns["register"](kc, str(TMP / "nope.tsv")) == 0)

    # ---------------------------------------------------------------- 清单重写（解开 → 并进 files.tsv；再锁上 → 撤掉）
    E1 = V.CASE / "E1"
    E1.mkdir(parents=True)
    ft, stx = E1 / "files.tsv", E1 / "smalltext.txt"
    TITLE = "# 文件清单（fslist.py，2026-11-20 00:00:00 北京时间）来源：D:/fake/e1.E01"
    ft.write_text("\n".join([
        TITLE, "# fs0 = fat，EFI 引导分区", "# fs1 = ntfs，Windows 系统盘（C 盘）；旧标签里的说明",
        "# 🔒 第 4 个卷（749 MB，起始字节 100）是 BitLocker 加密卷，没解开", V.COLS_LINE,
        "fs0\t/EFI\td\t0\t\t\t\t", "fs1\t/Users\td\t0\t\t\t\t", "fs1\t/Users/a.txt\tf\t5\t\t\t\t",
        "# ⚠ 超过 20 秒的上限，清单不完整（Windows 盘已优先列 Users、ProgramData）"]) + "\n", encoding="utf-8")
    stx.write_text("==== fs1:/Users/a.txt | 5 B | 修改 2025-01-01 00:00:00\nhello\n", encoding="utf-8")

    fs0, fs1, fs2 = (types.SimpleNamespace(n=i) for i in range(3))
    vol = {"kind": "bitlocker", "number": 4, "name": "", "offset": 100, "size": 785382912,
           "prot": ["口令", "恢复密钥（48 位数字）"], "ids": ["abc"], "desc": "HOST 新加卷 2025/7/10", "has": {}, "clear": False,
           "fs": 2}
    state = {"fss": [fs0, fs1, fs2], "vols": [vol]}

    class FakeWalker:
        def __init__(self, deadline, text_kb, text_mb, tsv, txt, win=False):
            self.tsv, self.txt = tsv, txt
            self.text_bytes = self.n_files = self.n_dirs = self.n_text = self.errors = 0
            self.truncated = False

        def walk_fs(self, fs, fsid, first=()):
            self.tsv.write(f"{fsid}\t/secret.txt\tf\t3\t\t\t\t\n")
            self.txt.write(f"==== {fsid}:/secret.txt | 3 B | 修改 2025-07-10 00:00:00\nabc\n")
            self.n_files, self.n_text = 1, 1

    import fslist

    saved = {k: getattr(V, k) for k in ("target", "forget", "reload_keychain", "enc_volumes")}
    saved_fs = (fslist.fs_label, fslist.Walker)
    saved_mods = {k: sys.modules.get(k) for k in ("prep", "casemap")}
    spliced, listed = [], []
    V.target = lambda src: types.SimpleNamespace(filesystems=list(state["fss"]))
    V.forget = lambda src: None
    V.reload_keychain = lambda: None
    V.enc_volumes = lambda t: [dict(d) for d in state["vols"]]
    fslist.fs_label = lambda fs, i: {0: "fs0 = fat，EFI 引导分区", 1: "fs1 = ntfs，Windows 系统盘（C 盘）"}.get(i, f"fs{i} = ntfs，根目录：secret.txt")
    fslist.Walker = FakeWalker
    sys.modules["prep"] = types.SimpleNamespace(nested_archives=lambda src, ft, eid, log, only=None: listed.append(only) or [])
    sys.modules["casemap"] = types.SimpleNamespace(splice_evidence=lambda eid: spliced.append(eid))
    try:
        r = V.refresh("E1", "D:/fake/e1.E01", max_secs=5)
        lines = ft.read_text(encoding="utf-8").splitlines()
        heads = [x for x in lines if x.startswith("#")]
        check("解开后重写：标题、普通分区的旧标签原样留着", lines[0] == TITLE and "# fs1 = ntfs，Windows 系统盘（C 盘）；旧标签里的说明" in lines,
              heads)
        check("解开的卷：fs2 标签带 🔓 说明，🔒 行换成 🔓 行", any(x.startswith("# fs2 = ") and "🔓 BitLocker 加密卷解开后的内容" in x
                                                         and "K-01" in x for x in heads)
              and any(x.startswith("# 🔓 第 4 个卷") and "用 K-01 解开 → fs2" in x for x in heads)
              and not any("🔒" in x for x in heads), heads)
        body = [x for x in lines if not x.startswith("#")]
        check("普通分区的行原样留着，卷里的行并在后面", body == ["fs0\t/EFI\td\t0\t\t\t\t", "fs1\t/Users\td\t0\t\t\t\t",
                                                    "fs1\t/Users/a.txt\tf\t5\t\t\t\t", "fs2\t/secret.txt\tf\t3\t\t\t\t"], body)
        lead = next(i for i, x in enumerate(lines) if not x.startswith("#"))
        check("列超时的 ⚠ 行留在末尾，列名行在头部最后", lines[-1].startswith("# ⚠ 超过 20 秒")
              and lines[lead - 1] == V.COLS_LINE and lines.count(V.COLS_LINE) == 1, lines)
        st = stx.read_text(encoding="utf-8")
        check("smalltext：原来的段留着，卷里的段加上", "==== fs1:/Users/a.txt" in st and "==== fs2:/secret.txt" in st)
        lk = [x for x in V.read_tsv(V.LOCKS, V.LOCK_COLS) if x["编号"] == "E1"]
        check("locks.tsv：已解开 → fs2，用 K-01", len(lk) == 1 and lk[0]["状态"] == "已解开" and lk[0]["文件系统"] == "fs2"
              and lk[0]["解开用"] == "K-01", lk)
        check("补列卷里的压缩包（只列 fs2）、改案件地图里这一节", listed == [{"fs2"}] and spliced == ["E1"], (listed, spliced))
        check("刷新结果", not r["skipped"] and r["dec"] == [2] and r["walked"][2]["files"] == 1, r)
        r2 = V.refresh("E1", "D:/fake/e1.E01", max_secs=5)
        check("状态没变时不重写", r2["skipped"] and ft.read_text(encoding="utf-8").splitlines() == lines)

        state["fss"], state["vols"] = [fs0, fs1], [dict(vol, fs=None)]  # 值删掉了，卷又锁上
        V.refresh("E1", "D:/fake/e1.E01", max_secs=5)
        lines = ft.read_text(encoding="utf-8").splitlines()
        check("又锁上：fs2 的行、标签和 smalltext 段撤掉，🔒 行回来", not any(x.startswith(("fs2\t", "# fs2 =")) for x in lines)
              and any(x.startswith("# 🔒 第 4 个卷") for x in lines) and "fs2:" not in stx.read_text(encoding="utf-8")
              and "fs1\t/Users/a.txt\tf\t5\t\t\t\t" in lines, lines)
    finally:
        for k, v in saved.items():
            setattr(V, k, v)
        fslist.fs_label, fslist.Walker = saved_fs
        for k, v in saved_mods.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v

    # ---------------------------------------------------------------- 等人工自动销项
    os.makedirs(wp.WP_DIR)
    wp.save_holds([
        {"id": "H-01", "qids": ["47"], "obj": "计算机检材:第 4 分区", "kind": "BitLocker 加密分区", "clue": "恢复密钥可能在 123.vhd",
         "status": "open"},
        {"id": "H-02", "qids": ["50"], "obj": "计算机检材:/x.hc", "kind": "VeraCrypt 容器", "clue": "", "status": "open"},
        {"id": "H-03", "qids": ["51"], "obj": "计算机检材:/a.zip", "kind": "加密压缩包", "clue": "", "status": "open"},
        {"id": "H-04", "qids": ["52"], "obj": "手机检材:分区", "kind": "BitLocker", "clue": "", "status": "open"},
    ])
    V.write_tsv(V.LOCKS, V.LOCK_COLS, [{"编号": "计算机检材", "来源": "D:/x/计算机检材.E01", "类型": "bitlocker", "状态": "未解开"},
                                       {"编号": "手机检材", "来源": "D:/x/p.E01", "类型": "bitlocker", "状态": "未解开"}])
    g = {"eid": "计算机检材", "src": "D:/x/计算机检材.E01", "fs": 2, "fstype": "ntfs", "offset": 100,
         "d": {"kind": "bitlocker", "number": 4, "name": "", "size": 785382912, "offset": 100},
         "k": {"编号": "K-01", "类型": "recovery_key", "出处": "测试"}}
    done = V.resolve_holds([g])
    hs = {h["id"]: h for h in wp.load_holds()}
    check("只销这块检材的 BitLocker 等人工（VeraCrypt、压缩包、别的检材不动）", [h["id"] for h, _ in done] == ["H-01"]
          and hs["H-01"]["status"] == "done" and all(hs[x]["status"] == "open" for x in ("H-02", "H-03", "H-04")), hs)
    note = hs["H-01"].get("note", "")
    check("销项说明写清内容在哪、没有密钥原文", "fs2" in note and "files.tsv" in note and RK not in note, note)
    V.write_tsv(V.LOCKS, V.LOCK_COLS, [{"编号": "计算机检材", "来源": "D:/x/计算机检材.E01", "类型": "bitlocker", "状态": "未解开"}])
    wp.save_holds([{"id": "H-05", "qids": ["48"], "obj": "D 盘", "kind": "加密分区", "clue": "", "status": "open"}])
    check("只有一块检材有加密卷时，没写检材名的也销", [h["id"] for h, _ in V.resolve_holds([g])] == ["H-05"])
    check("wp 的提示：BitLocker 提 volkey，VeraCrypt、压缩包不提", "volkey.py add" in wp.vol_hint("BitLocker 分区未解锁")
          and wp.vol_hint("VeraCrypt 容器") == "" and wp.vol_hint("加密压缩包要密码") == "")

    # ---------------------------------------------------------------- prep、fslist 的接入
    import prep

    V.write_tsv(V.LOCKS, V.LOCK_COLS, [{"编号": "P1", "来源": "D:/fake/p1.E01", "卷号": "4", "大小": "785382912",
                                        "类型": "bitlocker", "保护方式": "口令", "状态": "未解开"}])
    ran = []
    out = prep.volkey_after("P1", lambda cmd: ran.append([str(c) for c in cmd]) or 0)
    check("prep：有登记的值、卷还锁着 → 跑 volkey scan", len(ran) == 1 and ran[0][1:] == ["tools/volkey.py", "scan", "P1", "--quiet"], ran)
    check("prep：还锁着的在 INDEX 里提示怎么解", len(out) == 1 and out[0].startswith("⚠ BitLocker 加密卷没解开")
          and "--image P1" in out[0], out)
    keys_real = V.KEYS
    V.KEYS = TMP / "empty-keys.tsv"
    ran.clear()
    prep.volkey_after("P1", lambda cmd: ran.append(cmd) or 0)
    check("prep：没有登记的值就不跑 scan", not ran)
    V.KEYS = keys_real
    check("fslist：fsN 找不到时提示还有锁着的卷（路径写法不同也认）",
          "1 个加密卷" in fslist.locked_hint("D:/fake/p1.E01") and fslist.locked_hint("D:\\fake\\p1.E01") == fslist.locked_hint("D:/fake/p1.E01"))
    V.save_locks("P1", "D:\\fake\\p1.E01", [dict(vol, fs=None)])
    lk = [x for x in V.read_tsv(V.LOCKS, V.LOCK_COLS) if x["编号"] == "P1"]
    check("locks.tsv：换个斜杠写法再记，不会多出一行", len(lk) == 1 and lk[0]["来源"] == "D:/fake/p1.E01", lk)

    # ---------------------------------------------------------------- 案件地图只改一节
    import casemap as CM

    CM.CASE = TMP / "case2"
    (CM.CASE / "B").mkdir(parents=True)
    (CM.CASE / "B" / "files.tsv").write_text("\n".join([
        "# 文件清单（fslist.py）来源：D:/fake/b.E01", "# fs0 = ntfs，Windows 系统盘（C 盘）",
        "# fs1 = ntfs，根目录：secret.txt；🔓 BitLocker 加密卷解开后的内容（第 2 个卷，1.00 GB，K-01）",
        "# 🔓 第 2 个卷（1.00 GB，起始字节 1）是 BitLocker 加密卷，用 K-01 解开 → fs1", V.COLS_LINE, "fs0\t/a\tf\t1\t\t\t\t",
        "fs1\t/secret.txt\tf\t3\t\t\t\t"]) + "\n", encoding="utf-8")
    MAP = "# 案件地图\n\n### A：D:/a.E01 → win\n- A 的行\n### B：D:/b.E01 → win\n- 旧的 B 行\n  旧的第二行\n\n### 火眼证据分析\n- 火眼的行\n"
    (CM.CASE / "MAP.md").write_text(MAP, encoding="utf-8")
    ok = CM.splice_evidence("B")
    new = (CM.CASE / "MAP.md").read_text(encoding="utf-8")
    check("只重写 B 那一节：A、火眼原样，节间空行留着", ok and "旧的 B 行" not in new and "🔓 第 2 个卷" in new
          and new.startswith("# 案件地图\n\n### A：D:/a.E01 → win\n- A 的行\n### B：") and new.endswith("\n\n### 火眼证据分析\n- 火眼的行\n"),
          new)
    check("地图里没有这一节就不动", CM.splice_evidence("C") is False)

    # ---------------------------------------------------------------- fx 线索板
    from fxlib import clues as C

    class FakeBoard:
        def events(self):
            return []

    hv = C.haves(FakeBoard(), {}, {})
    mine = [c for c in hv if c["src"] == "密钥表"]
    check("线索板读 case/keys.tsv（登记过的值都算已有）", sorted(c["value"] for c in mine) == sorted([RK, "pa ss", rb["值"]])
          and any("K-01" in c["what"] and "恢复密钥" in c["what"] for c in mine), hv)
    wk = {"47": {"done": [], "clues": mine, "holds": []}}
    note = C.wake_note(["47"], wk, {"47": {"answer": "需要口令，未解", "caliber": "BitLocker 分区未解锁"}})
    check("重发卡题时说明加密卷钥匙怎么用", "加密卷钥匙" in note and "volkey.py add" in note, note)

    # ---------------------------------------------------------------- fx wake：答的时候卷还锁着、现在解开了的题（数证杯 2025 第 47 题）
    keys_bak, locks_bak = V.KEYS, V.LOCKS
    V.KEYS, V.LOCKS = TMP / "wk-keys.tsv", TMP / "wk-locks.tsv"
    V.write_tsv(V.KEYS, V.KEY_COLS, [{"编号": "K-07", "类型": "recovery_key", "值": RK, "出处": "测试", "登记时间": "2026-11-20 22:52:34",
                                      "结果": "解开 W1 第 4 个卷 → fs2", "绑定": "bitlocker:x"}])
    V.write_tsv(V.LOCKS, V.LOCK_COLS, [
        {"编号": "W1", "来源": "D:/fake/w1.E01", "卷号": "4", "卷名": "Basic data partition", "大小": "785382912", "类型": "bitlocker",
         "状态": "已解开", "解开用": "K-07", "文件系统": "fs2", "检查时间": "2026-11-21 08:00:00"},
        {"编号": "W2", "来源": "D:/fake/w2.E01", "卷号": "2", "大小": "1048576", "类型": "bitlocker", "状态": "未解开"},
        {"编号": "W3", "来源": "D:/fake/w3.E01", "卷号": "1", "大小": "1048576", "类型": "luks", "状态": "已解开", "文件系统": "fs1",
         "检查时间": "2026-11-21 08:00:00"}])
    vu = C.vol_unlocks()
    w1 = vu.get("W1", [{}])[0]
    check("vol_unlocks：只收已解开的卷，id 带钥匙和卷号", sorted(vu) == ["W1", "W3"] and w1.get("id") == "K-07@W1#4", vu)
    check("vol_unlocks：解开时间取钥匙的登记时间（不是每次扫描都会变的检查时间）", w1.get("t") == "2026-11-20 22:52:34", w1)
    check("vol_unlocks：没写钥匙的取检查时间", vu["W3"][0]["t"] == "2026-11-21 08:00:00" and vu["W3"][0]["kind"] == "LUKS 卷", vu["W3"])
    check("vol_unlocks：说明里写卷多大、在 files.tsv 的哪个 fsN", "749 MB" in w1.get("obj", "") and "fs2" in w1.get("note", ""), w1)

    class WakeBoard:
        def __init__(self, evs):
            self.evs = evs

        def events(self):
            return self.evs

        def sent_counts(self):
            s = {}
            for e in self.evs:
                if e.get("kind") == "batch_start" and e.get("phase", "solve") == "solve":
                    for q in e.get("qids", []):
                        s[q] = s.get(q, 0) + 1
            return s

    def ans_ev(q, a, cal="查过 files.tsv"):
        return {"kind": "answer", "qid": q, "answer": a, "caliber": cal, "t": "2026-11-19 21:46:37", "ev": ["W1"], "flags": []}

    evs = [{"kind": "batch_start", "phase": "solve", "qids": ["947", "948", "952", "960"], "t": "2026-11-19 21:40:21"},
           ans_ev("947", "未查到", "需解密后统计 $MFT 最后修改时间"), ans_ev("948", "连接阿里云"), ans_ev("952", "未查到"), ans_ev("960", "未查到"),
           {"kind": "batch_start", "phase": "wake", "qids": ["952"], "t": "2026-11-20 23:01:19"}]  # 952 卷解开以后又发过一次，还是没答出来
    wplan = {"routes": {"947": {"ev": ["W1"]}, "948": {"ev": ["W1"]}, "952": {"ev": ["W1"]}, "960": {"ev": ["W2"]}}}
    wqs = {q: {"text": "用户在加密分区最后修改的文件是？", "kind": "填空", "score": 1} for q in wplan["routes"]}
    wans = {e["qid"]: e for e in evs if e["kind"] == "answer"}
    wk = C.wake_plan(WakeBoard(evs), wplan, wqs, wans)
    check("wake：没答出来、答的时候卷还锁着 → 重发，带上解开的卷（口径没写要口令也算）",
          "947" in wk and [v["id"] for v in wk["947"]["done"]] == ["K-07@W1#4"], wk)
    check("wake：有实在答案的、卷解开以后又发过的、检材上的卷还锁着的 → 不因为卷重发", not ({"948", "952", "960"} & set(wk)), sorted(wk))
    note = C.wake_note(["947"], wk, wans)
    check("wake 说明：写卷已经解开、文件在 fs2，不说“由人解开”", "W1 第 4 个卷" in note and "已经解开" in note and "fs2" in note
          and "由人解开" not in note and "点名" not in note, note)
    gone = evs + [{"kind": "wake", "qids": ["947"], "offered": {"947": ["K-07@W1#4"]}, "t": "2026-11-21 09:00:00"}]
    check("wake：同一个卷对同一道题只给一次", "947" not in C.wake_plan(WakeBoard(gone), wplan, wqs, wans))
    wk2 = C.wake_plan(WakeBoard(gone), wplan, wqs, wans, only={"952", "947", "948"})
    check("wake --only 点名：没答出来的照发（给过的卷再给一次），有实在答案的不发",
          sorted(wk2) == ["947", "952"] and wk2["952"]["named"] and [v["id"] for v in wk2["947"]["done"]] == ["K-07@W1#4"], wk2)
    check("wake --only 点名的说明里写是点名重发", "点名重发" in C.wake_note(["952"], wk2, wans))
    V.KEYS, V.LOCKS = keys_bak, locks_bak
finally:
    shutil.rmtree(TMP, ignore_errors=True)

print(f"\n{'全部通过' if not bad else f'{bad} 条不对'}")
sys.exit(1 if bad else 0)
