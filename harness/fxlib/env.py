"""开跑前的环境检查：超级取证大师、火眼、加密卷、检材原件、图片 OCR 索引。fx check 单独看；fx run 发题前也跑一次，结果记进黑板，
fx board 列出缺的几项，并数出受影响的检材上有几道题没答出来。

全部只读：美亚只做 health_check、按名字查案件、列检材（probe_myos.py，单独一个进程，卡住按超时收掉）；
火眼只读它的案件库（ges case ls --json，约 1 秒；ges status 没开案件时也要十几秒，不调）；加密卷读 case/locks.tsv。
缺了什么就写清会丢哪类题、怎么补。建案、加检材、导入、打开案件、解密都会改动取证软件，这里只把命令写出来，
由人自己跑（AGENTS.md 第五节）。

为什么要有：2025 数证杯回放时美亚和火眼都没开，prep 整轮跳过了美亚，无界面的 pi 会话里没人看见守卫的提醒；
问手机 App 加密库、BitLocker 卷里内容的题都卡在这上面，事后才发现。
"""
import json
import os
import re
import subprocess
import sys

from . import paper as P

CASE = os.path.join(P.ROOT, "case")
HERE = os.path.dirname(os.path.abspath(__file__))
OK, WARN, INFO = "ok", "warn", "info"
MARK = {OK: "✓", WARN: "⚠", INFO: "·"}
HUOYAN_EXE = "GoldenEyesV4.exe"
ENV = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8", PYTHONWARNINGS="ignore")

# case/INDEX.md 的“路线”列（prep.py 写的）→ 检材大类。手机在前：“安卓数据分区”“安卓物理镜像 → 数据分区打包”里也有
# “数据分区”；“zip 里套着提取包：…再交给 leapp.py”也是手机。“电脑”就是 prep 交给超级取证大师的那几种
# （prep.py 的 MYOS_ROUTES：win、linux、usb、tree），超级取证大师里的检材名就是编号（prep 调 myos.py add --as 编号）。
KIND_RULES = [
    ("手机", re.compile(r"手机|安卓|iTunes|iOS|leapp")),
    ("内存", re.compile(r"内存镜像")),
    ("电脑", re.compile(r"Windows 镜像|Linux 镜像|U 盘|SD 卡|数据分区 → 列目录")),
    ("数据表", re.compile(r"数据表")),
]
FIX_NAMES = {"没打开": "案件没打开", "没收": "结果没收进 case/火眼/", "已收": "结果已收"}


def item(area, level, msg, fix="", ev=(), short=""):
    """一条检查结果。ev = 受影响的检材编号（fx board 按它数没答出来的题）；short = 总表里的短说法。"""
    return {"area": area, "level": level, "msg": msg, "fix": fix, "ev": list(ev), "short": short or msg[:24]}


def evidence_rows(path=None):
    """case/INDEX.md 开头那张检材表 → [{eid, src, route, kind}]；没有这个文件 → None（还没跑 prep）。"""
    try:
        with open(path or os.path.join(CASE, "INDEX.md"), encoding="utf-8-sig") as f:
            lines = f.read().splitlines()
    except OSError:
        return None
    rows, on = [], False
    for ln in lines:
        if ln.startswith("| 编号"):
            on = True
            continue
        if not on:
            continue
        if not ln.startswith("|"):
            break  # 表到头了；后面各检材的屏幕输出里也可能有 | 开头的行，不读
        if ln.startswith("|---"):
            continue
        cells = [c.strip() for c in ln.strip().strip("|").split("|")]
        if len(cells) < 3 or not cells[0]:
            continue
        kind = next((k for k, rx in KIND_RULES if rx.search(cells[2])), "其他")
        rows.append({"eid": cells[0], "src": cells[1], "route": cells[2], "kind": kind})
    return rows


def norm(p):
    p = str(p or "").strip().strip('"')
    return os.path.normcase(os.path.normpath(p)).rstrip("\\/") if p else ""


def inside(child, parent):
    return bool(child and parent) and (child == parent or child.startswith(parent + os.sep))


def run_cmd(cmd, timeout):
    try:
        r = subprocess.run(cmd, cwd=P.ROOT, capture_output=True, timeout=timeout, env=ENV)
        return r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        return -1, "", f"超过 {timeout} 秒没有回话"
    except OSError as e:
        return -1, "", f"{type(e).__name__}: {e}"


def proc_running(exe):
    _, out, _ = run_cmd(["tasklist", "/FI", f"IMAGENAME eq {exe}", "/NH", "/FO", "CSV"], 20)
    return exe.lower() in out.lower()


# ---------------------------------------------------------------- 模型
def is_local(be):
    """后端地址是不是本机（照 llm.local_down 的认法）。"""
    from . import llm
    try:
        prov = (llm.cloud.load_json(llm.cloud.agent_dir() / "models.json").get("providers") or {}).get(be.get("provider"))
    except Exception:  # noqa: BLE001
        return False
    url = str(prov.get("baseUrl") or "") if isinstance(prov, dict) else ""
    return url.lower().startswith(("http://127.0.0.1", "http://localhost", "http://[::1]"))


def model_item(be, bname, cmd="fx run"):
    """cmd = 用这个后端的那一步（解题 fx run；配置里另配的验证后端是 fx verify）。"""
    name = be.get("model") or be.get("provider") or be.get("kind")
    if be.get("enabled") is False:
        return item("模型", INFO, f"后端 {bname}（{name}）在配置里关着（enabled = false），fx 不会用它", short=f"{bname} 关着")
    from . import llm
    url = llm.local_down(be)
    if url:
        return item("模型", WARN, f"后端 {bname}（{name}）是本机模型，{url} 连不上：{cmd} 会停下，一道题都不发",
                    be.get("start_hint") or "双击 start-pi.cmd（它会先把本机模型启动起来）", short="本机模型没开")
    return item("模型", OK, f"后端 {bname}（{name}）" + ("在运行" if is_local(be) else "是云端，不探"), short="模型")


# ---------------------------------------------------------------- 美亚
def probe_myos(timeout=120):
    """→ probe_myos.py 打印的 dict；进程出错、超时 → {"ready": False, "error": …}。"""
    rc, out, err = run_cmd([sys.executable, "-X", "utf8", os.path.join(HERE, "probe_myos.py")], timeout)
    for ln in reversed(out.strip().splitlines()):
        if ln.startswith("{"):
            try:
                return json.loads(ln)
            except ValueError:
                break
    return {"ready": False, "error": (err or out).strip()[-200:] or f"退出码 {rc}"}


def _names(rows, n=6):
    s = "、".join(r["eid"] for r in rows[:n])
    return s + (f" 等 {len(rows)} 块" if len(rows) > n else "")


def _adds(rows):
    return "\n".join(f'python tools/myos.py add "{r["src"]}" --as {r["eid"]}' for r in rows)


def myos_items(pc, probe=None):
    """电脑类镜像（prep 交美亚的那几种）在超级取证大师里的情况。probe 给了就不真去问（测试用）。"""
    if not pc:
        return [item("美亚", INFO, "这次没有电脑类镜像（Windows / Linux / U 盘），用不上超级取证大师", short="用不上美亚")]
    m = probe if probe is not None else probe_myos()
    ev = [r["eid"] for r in pc]
    after = "美亚跑完后：python tools/myos.py harvest（把结果导进 case/美亚/，cs 能搜）"
    if not m.get("ready"):
        err = m.get("error") or "没回话"
        if "没有美亚 MCP" in err:
            return [item("美亚", INFO, f"本机没装美亚 MCP，跳过（{err}）", short="没装美亚")]
        return [item("美亚", WARN, f"超级取证大师没开或没就绪（{err}）：电脑类镜像 {_names(pc)} 的美亚取证结果用不上",
                     "打开超级取证大师主界面，再补交（会建案、加检材，要你自己跑）：\n" + _adds(pc) + "\n" + after, ev, "超级取证大师没开")]
    case = m.get("case")
    if not case:
        return [item("美亚", WARN, f"超级取证大师开着，但这一轮没建案（prep 时它没开，整轮都没交）：电脑类镜像 {_names(pc)} 没有美亚结果",
                     "补交（会建案、加检材，要你自己跑）：\n" + _adds(pc) + "\n" + after, ev, "美亚这一轮没建案")]
    if m.get("case_state") == "没有":
        return [item("美亚", WARN, f"这一轮记的美亚案件「{case}」在超级取证大师里找不到（界面里删了？）",
                     "重新交（会按这个名字重建案件、加检材，要你自己跑）：\n" + _adds(pc) + "\n" + after, ev, "美亚案件找不到")]
    if m.get("case_state") == "多个":
        return [item("美亚", WARN, f"超级取证大师里有多个叫「{case}」的案件，分不清用哪个",
                     "在超级取证大师界面里删掉多余的同名案件", ev, "美亚案件重名")]
    if m.get("error"):
        return [item("美亚", WARN, f"查美亚案件「{case}」出错：{m['error']}", "python tools/myos.py status 看详情", ev, "查美亚出错")]
    mats = {x.get("name"): x for x in m.get("materials") or []}
    groups = {"没交": [], "在跑": [], "失败": [], "没导": [], "好了": []}
    for r in pc:
        x = mats.get(r["eid"])
        k = ("没交" if not x else "在跑" if not x.get("terminal") else "失败" if not x.get("success")
             else "好了" if x.get("harvested") else "没导")
        groups[k].append((r, x))
    rows = {k: [r for r, _ in v] for k, v in groups.items()}
    with_status = lambda k: "、".join(f"{r['eid']}（{x.get('status') or '?'}）" for r, x in groups[k])  # noqa: E731
    out = []
    if rows["没交"]:
        out.append(item("美亚", WARN, f"美亚案件「{case}」里没有：{_names(rows['没交'])}",
                        "补交（加检材，要你自己跑）：\n" + _adds(rows["没交"]) + "\n" + after,
                        [r["eid"] for r in rows["没交"]], "有镜像没交美亚"))
    if rows["在跑"]:
        out.append(item("美亚", INFO, "美亚还在跑：" + with_status("在跑"), after, short="美亚还在跑"))
    if rows["失败"]:
        out.append(item("美亚", WARN, "美亚取证没成功：" + with_status("失败"), "在超级取证大师界面里看任务报错",
                        [r["eid"] for r in rows["失败"]], "美亚取证失败"))
    if rows["没导"]:
        out.append(item("美亚", WARN, f"美亚跑完了，还没导出到 case/美亚/：{_names(rows['没导'])}",
                        "python tools/myos.py harvest（只导出结果，不改美亚）", [r["eid"] for r in rows["没导"]], "美亚结果没导出"))
    if rows["好了"]:
        out.append(item("美亚", OK, f"美亚结果已导出（case/美亚/）：{_names(rows['好了'])}", short="美亚结果已导出"))
    return out


# ---------------------------------------------------------------- 火眼
def probe_ges(timeout=60):
    """火眼的案件库 → {"ok": True, "cases": [{case_number, name, location, ges_url, evidences: [{name, image_path}]}]}。
    ges case ls 只读 master.db，火眼没开案件也能查；没打开的案件 ges_url 是“未打开”。"""
    import casemap  # noqa: PLC0415  tools/ 已经在 sys.path 里（paper.py 加的）；ges.exe 的位置以它为准
    exe = casemap.GES
    if not exe.exists():
        return {"ok": False, "error": f"本机没有 ges 命令行（{exe}）"}
    rc, out, err = run_cmd([str(exe), "case", "ls", "--json", "--limit", "0"], timeout)
    i = out.find("{")
    try:
        data = json.JSONDecoder().raw_decode(out[i:])[0] if i >= 0 else None
    except ValueError:
        data = None
    if not isinstance(data, dict) or not isinstance(data.get("cases"), list):
        return {"ok": False, "error": (err or out).strip()[-160:] or f"退出码 {rc}"}
    return {"ok": True, "cases": data["cases"]}


def huoyan_harvested():
    """case/火眼/mounts.tsv（casemap.py 收火眼结果时写的）里的检材名。"""
    try:
        with open(os.path.join(CASE, "火眼", "mounts.tsv"), encoding="utf-8") as f:
            return {ln.split("\t")[1].strip() for ln in f.read().splitlines()[1:] if ln.count("\t") >= 2}
    except OSError:
        return set()


def huoyan_state(r, cases, got):
    """一块检材在火眼里的情况 → (不在 | 没打开 | 没收 | 已收, (案件, 检材) 或 None)。
    认检材只认路径：原件本身，或 prep 给的目录里的文件（手机提取包常是目录）；不按名字猜（火眼 skill 也这么要求）。"""
    s = norm(r["src"])
    hits = [(c, e) for c in cases for e in c.get("evidences") or []
            if (lambda p: p and (p == s or inside(p, s)))(norm(e.get("image_path")))]
    if not hits:
        return "不在", None
    opened = [(c, e) for c, e in hits if c.get("ges_url") and c.get("ges_url") != "未打开"]
    if not opened:
        return "没打开", hits[0]
    c, e = opened[0]
    return ("已收" if e.get("name") in got else "没收"), (c, e)


def ges_items(rows, probe=None, running=None, harvested=None):
    """手机检材在不在火眼、案件开没开、结果收没收；电脑类镜像只提一句（可选）。probe/running/harvested 测试时给。"""
    phones = [r for r in rows if r["kind"] == "手机"]
    pc = [r for r in rows if r["kind"] == "电脑"]
    g = probe if probe is not None else probe_ges()
    if not g.get("ok"):
        return [item("火眼", WARN if phones else INFO, f"查不了火眼的案件（{g.get('error')}）"
                     + ("：手机检材在不在火眼里不知道" if phones else ""),
                     "确认火眼装好、ges 命令行能用（ges case ls）", [r["eid"] for r in phones], "查不了火眼")]
    on = proc_running(HUOYAN_EXE) if running is None else running
    got = huoyan_harvested() if harvested is None else harvested
    st = {r["eid"]: huoyan_state(r, g["cases"], got) for r in phones + pc}
    open_hint = "" if on else "打开火眼，"
    out = []
    for r in phones:
        k, hit = st[r["eid"]]
        who = r["eid"] if "手机" in r["eid"] else f"手机检材 {r['eid']}"  # 编号就叫“手机检材”时别写成“手机检材 手机检材”
        if k == "不在":
            out.append(item("火眼", WARN, f"{who} 不在火眼里：微信、QQ 这类 App 的加密库只有火眼能解，"
                            "问聊天记录、加密库内容的题多半答不出",
                            f"python tools/huoyan.py add \"{r['src']}\" --as {r['eid']}（在火眼里建这一轮的案件并导入，"
                            "火眼没开会自己启动；火眼里开着别的案件时它不导，先关掉。prep.cmd 遇到手机检材会自动做这一步），"
                            "解析完跑 python tools/casemap.py 把结果收进 case/火眼/", [r["eid"]], f"{r['eid']} 不在火眼里"))
        elif k == "没打开":
            c = hit[0]
            out.append(item("火眼", WARN, f"{who} 在火眼案件「{c.get('name')}」里，但案件没打开，pi 用不上",
                            f"{open_hint}在火眼里打开案件「{c.get('name')}」（或 ges case open {c.get('case_number')}），"
                            "再跑 python tools/casemap.py 把结果收进 case/火眼/", [r["eid"]], f"{r['eid']} 的火眼案件没打开"))
        elif k == "没收":
            c = hit[0]
            out.append(item("火眼", WARN, f"{who} 在火眼里（案件「{c.get('name')}」已打开），解析结果还没收进 case/火眼/",
                            "解析完跑 python tools/casemap.py", [r["eid"]], f"{r['eid']} 的火眼结果没收"))
        else:
            out.append(item("火眼", OK, f"{who} 在火眼里，结果已收进 case/火眼/", short=f"{r['eid']} 火眼已收"))
    if pc:
        inn = [r for r in pc if st[r["eid"]][0] != "不在"]
        if inn:
            out.append(item("火眼", INFO, "电脑类镜像在火眼里的：" + "、".join(f"{r['eid']}（{FIX_NAMES[st[r['eid']][0]]}）" for r in inn)
                            + "（可选：dissect 和美亚已覆盖）", short="电脑镜像在火眼"))
        else:
            out.append(item("火眼", INFO, "电脑类镜像都不在火眼里（可选：dissect 和美亚已覆盖，火眼能多一份解析和挂载）", short="电脑镜像不在火眼"))
    if not phones and not on:
        out.append(item("火眼", INFO, "火眼没开（这次没有手机检材，影响不大）", short="火眼没开"))
    return out


# ---------------------------------------------------------------- 加密卷
def _size(n):
    try:
        n = int(n)
    except (TypeError, ValueError):
        return "大小不明"
    return f"{n / 1073741824:.1f} GB" if n >= 1073741824 else f"{n / 1048576:.0f} MB"


def lock_items(eids, rows=None):
    """case/locks.tsv（volkey 写的）里这些检材的 BitLocker/LUKS 卷。rows 给了就不读文件（测试用）。"""
    try:
        import volkey  # noqa: PLC0415
        kinds = volkey.KIND_CN
        rows = rows if rows is not None else volkey.read_tsv(volkey.LOCKS, volkey.LOCK_COLS)
    except Exception:  # noqa: BLE001  没有 volkey 或还没 scan 过
        return []
    out = []
    for r in rows:
        if r.get("编号") not in eids or r.get("类型") not in kinds:
            continue
        vol = f"{r['编号']} 第{r.get('卷号')}个卷"
        what = f"{vol}（{kinds[r['类型']]}，{_size(r.get('大小'))}" + (f"，{r['说明']}" if r.get("说明") else "") + "）"
        if r.get("状态") == "已解开":
            out.append(item("加密卷", OK, f"{what}已解开" + (f"，{r['文件系统']}" if r.get("文件系统") else ""), short=f"{vol}已解开"))
        else:
            out.append(item("加密卷", WARN, f"{what}没解开：卷里的文件不在 files.tsv 里，问到这个卷的题会卡住",
                            "材料里有恢复密钥或口令时 pi 会自己用 volkey 解开；你手上有就先登记："
                            f"tools\\dx.cmd tools/volkey.py add \"<恢复密钥或口令>\" --where \"<出处>\" --image {r['编号']}"
                            "（火眼里解密同样要密钥，要你批准）", [r["编号"]], f"{vol}没解开"))
    return out


def ocr_items(root=None):
    """图片 OCR 索引（tools/ocr.py index；prep/casemap 自动在后台认）：没认完的检材上，问“图里写着某字的图”“截图里的文字”
    的题 cs 搜不全。认完 → ✓；后台在认 → 提一句；没认完、后台也没在认（进程没了、按 --stop 停着、文件清单后来变了）→ 要处理。"""
    try:
        import ocr  # noqa: PLC0415  tools/ocr.py：模块层只用标准库，Paddle 认图时才加载
    except Exception:  # noqa: BLE001
        return []
    from pathlib import Path  # noqa: PLC0415

    root = Path(root or CASE)
    try:
        dirs = sorted(d for d in root.iterdir() if (d / "files.tsv").is_file())
    except OSError:
        return []
    w = ocr.worker_info(root)
    queue = set(ocr.read_queue(root))
    done, busy, idle = [], [], []
    for d in dirs:
        idx = ocr.read_json(d / "ocr.idx") or {}
        tiers = idx.get("tiers") or {}
        tot, dn, hit = (sum(v[k] for v in tiers.values()) for k in (1, 0, 2))
        if idx.get("state") == "完成" and idx.get("ft") == ocr.ft_stamp(d):
            if tot:
                done.append(f"{d.name}（{tot} 张，有字的 {hit} 张）")
            continue
        prog = f"{d.name}（已认 {dn}/{tot}）" if idx else f"{d.name}（还没开始）"
        (busy if w and (d.name in queue or w.get("ev") == d.name) else idle).append((d.name, prog, idx.get("state")))
    out = []
    if idle:
        paused = any(st == "已停" for _, _, st in idle)
        out.append(item("图片OCR", WARN, "图片 OCR 索引没认完、后台也没在认：" + "、".join(p for _, p, _ in idle)
                        + "；问“图里写着某字的图”“截图里的文字”的题，cs 搜不全",
                        "tools\\pyx.cmd tools/ocr.py index --all（后台认，优先级低于正常，马上返回；"
                        + ("有的是按 --stop 停下的；" if paused else "") + "进度 tools\\pyx.cmd tools/ocr.py index --status）",
                        [e for e, _, _ in idle], "图片OCR没认完"))
    if busy:
        rate = (w or {}).get("rate")
        out.append(item("图片OCR", INFO, "图片 OCR 索引后台在认：" + "、".join(p for _, p, _ in busy)
                        + (f"，约 {rate:.0f} 秒一张" if rate else "") + "；认完以前问图里文字的题 cs 可能搜不到",
                        short="图片OCR在认"))
    if done:
        out.append(item("图片OCR", OK, "图片 OCR 索引认完了：" + "、".join(done), short="图片OCR认完"))
    return out


# ---------------------------------------------------------------- 汇总
def check(myos=True, ges=True):
    """→ [item…]，只读。没跑过 prep 就只回一条。"""
    rows = evidence_rows()
    if rows is None:
        return [item("检材", WARN, "没有 case/INDEX.md：检材还没用 prep.cmd 处理过", "先跑 prep.cmd <检材目录>", short="没跑 prep")]
    out = []
    gone = [r for r in rows if r["src"] and not os.path.exists(r["src"])]
    if gone:
        out.append(item("检材", WARN, f"找不到 {len(gone)} 块检材的原件：" + "、".join(f"{r['eid']}（{r['src']}）" for r in gone[:4])
                        + ("…" if len(gone) > 4 else "") + "；pi 读原始镜像、拷文件会失败",
                        "插上检材盘（盘符和 prep 时一样），换了位置就重跑 prep.cmd", [r["eid"] for r in gone], f"{len(gone)} 块检材原件找不到"))
    if myos:
        out += myos_items([r for r in rows if r["kind"] == "电脑"])
    if ges:
        out += ges_items(rows)
    out += lock_items({r["eid"] for r in rows})
    out += ocr_items()
    return out


def render(items, indent="  "):
    lines = []
    for it in items:
        lines.append(f"{indent}{MARK.get(it['level'], '?')} {it['area']}：{it['msg']}")
        for k, ln in enumerate((it.get("fix") or "").splitlines()):
            lines.append(f"{indent}   {'→ ' if k == 0 else '  '}{ln}")
    return lines


def verdict(items):
    w = [it for it in items if it["level"] == WARN]
    if not w:
        return "环境齐了。"
    stop = sum(1 for it in w if it["area"] == "模型")  # 本机模型没开是唯一会拦住发题的一项，别说成“不处理也能跑”
    tail = (["本机模型不开就一道题都不发"] if stop else []) + \
           ([("其余" if stop else "") + "不处理也能跑，只是相关的题会缺数据"] if len(w) > stop else [])
    return f"{len(w)} 项要处理：" + "；".join(it["short"] for it in w) + "。" + "；".join(tail) + "。"


def affected(items, routes, answers, is_none):
    """要处理的几项涉及的检材上，还没答出来的题（没答、或答了"未找到"之类）。"""
    bad = {e for it in items if it.get("level") == WARN for e in it.get("ev", [])}
    return [q for q in routes if set(routes[q].get("ev") or []) & bad
            and (q not in answers or is_none(answers[q].get("answer", "")))]
