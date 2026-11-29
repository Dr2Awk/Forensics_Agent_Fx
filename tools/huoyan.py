#!/usr/bin/env python3
r"""火眼证据分析：把手机检材导进火眼（每一轮一个案件），查导入和解析进度。

用法（工作区根目录）：
  python tools/huoyan.py status                        这一轮的火眼案件、检材、解析进度
  python tools/huoyan.py add 检材... [--as 编号]        导入火眼，不等解析完（prep.py 遇到手机检材自动跑）
                         [--case-number 案件号]         导进火眼里已有的这个案件，不新建
案件：每一轮第一次 add 时新建（ges evidence create 启动火眼、用第一块检材建案），案件名和这一轮的美亚案件一样
  （case/美亚/.case；没有就"美亚杯2026_月日_时分"），案件号记在 case/.huoyan.json，reset 清场时跟着 case/ 归档，
  下一轮再建新的。检材名用编号（--as），casemap.py 收进 case/火眼/ 的目录名就和编号对得上。
  案件目录：环境变量 HUOYAN_CASE_DIR 指定的目录；没指定就放在火眼里已有案件最常用的上级目录（用户自己建案选的，
  本机是 D:\huoyan-work），一个案件都没有时由火眼定（记录失效时它退回 文档\GoldenEyes，在 C 盘）。
  解析完跑 python tools/casemap.py（或双击 map.cmd）把结果收进 case/火眼/，cs 就能搜到。

不会导错案件（火眼命令行默认往"当前案件"里导）：
- 只认完整路径：火眼哪个案件里已经有这条路径（或这个目录里面的文件），就不再导，告诉你在哪个案件。
- 新建案件前，火眼里开着别的案件就不建（不然检材会进那个案件），提示你关掉它，或用 --case-number 明说导进哪个。
- 往这一轮的案件里加：先 ges case open <案件号>（已打开只切换上下文，没打开就启动火眼打开它），
  再 ges evidence create --no-bootstrap（连不上就失败，不会另建案件）。
- 导完按路径核对（ges case ls）进了哪个案件；报错或超时不重试，查不到才算没导进去。
只读检材，火眼把解析结果写在它自己的案件目录里；本脚本只写 case/.huoyan.json 和锁文件 case/.huoyan.lock。
建案、导入要用户同意：pi 跑 add 会被守卫拦下、先问人（prep.cmd 是用户自己跑的）。
"""
import argparse
import datetime as dt
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from casemap import GES  # noqa: E402  ges.exe 的位置以 casemap 为准

ROOT = Path(__file__).resolve().parent.parent
CASE = ROOT / "case"
STATE = CASE / ".huoyan.json"  # 这一轮的火眼案件（案件号、名字）
LOCK = CASE / ".huoyan.lock"
MYOS_CASE_FILE = CASE / "美亚" / ".case"  # 这一轮的美亚案件名，火眼案件跟它同名
CASE_PREFIX = "美亚杯2026"  # 和 tools/myos.py 一样
NOT_OPEN = "未打开"  # ges case ls 里没打开的案件，ges_url 写这个
BOOT = 180  # 新建案件时等火眼启动、建好案件的秒数（ges 默认 120）
POLL_GAP = 3  # 导完按路径核对时，两次查询隔几秒
ENV = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
STALE_VARS = ("GES_MASTER_URL", "GES_URL", "GES_CID", "GES_MASTER_TOKEN")  # 新建案件时不能带着旧案件的地址


class GesError(RuntimeError):
    pass


def ges_argv():
    """ges 命令的前缀（测试时换成假的 ges）。"""
    return [str(GES)]


def ges(args, timeout=60, fresh=False):
    """跑一次 ges → (退出码, stdout, stderr)。超时、起不来时退出码是一句话。fresh：去掉指向旧案件的环境变量。"""
    env = dict(ENV)
    if fresh:
        for k in STALE_VARS:
            env.pop(k, None)
    try:
        r = subprocess.run(ges_argv() + [str(x) for x in args], capture_output=True, timeout=timeout, env=env,
                           cwd=str(ROOT))
        return r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        return f"超过 {timeout} 秒没回话", "", ""
    except OSError as e:
        return "起不来", "", f"{type(e).__name__}: {e}"


def first_json(text):
    i = (text or "").find("{")
    try:
        return json.JSONDecoder().raw_decode(text[i:])[0] if i >= 0 else None
    except ValueError:
        return None


def tail(s, n=240):
    s = re.sub(r"\s+", " ", s or "").strip()
    return s if len(s) <= n else "…" + s[-n:]


def case_ls():
    """火眼的案件和检材。ges case ls 只读火眼的案件库，火眼没开也能查，一秒左右。"""
    rc, out, err = ges(["case", "ls", "--json", "--limit", "0"], 60)
    data = first_json(out)
    if not isinstance(data, dict) or not isinstance(data.get("cases"), list):
        raise GesError(f"查不了火眼的案件（ges case ls 退出码 {rc}：{tail(out + ' ' + err, 200)}）")
    return data["cases"]


def norm(p):
    p = str(p or "").strip().strip('"')
    return os.path.normcase(os.path.normpath(p)).rstrip("\\/") if p else ""


def is_open(c):
    u = str(c.get("ges_url") or "").strip()
    return bool(u) and u != NOT_OPEN


def where(cases, path):
    """这条路径已经在火眼哪个案件里 → (案件, 检材) 或 None；有几处时先给打开着的。
    只认完整路径：就是它，或它（目录）里面的文件；不按名字猜（火眼 skill 也这么要求）。"""
    s = norm(path)
    hits = [(c, e) for c in cases for e in c.get("evidences") or []
            if (lambda p: p and (p == s or p.startswith(s + os.sep)))(norm(e.get("image_path")))]
    hits.sort(key=lambda h: not is_open(h[0]))
    return hits[0] if hits else None


def by_number(cases, num):
    return next((c for c in cases if str(c.get("case_number")) == str(num)), None)


def bj_now():
    return dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=8)


def round_name():
    """这一轮的案件名：和美亚这一轮的案件同名（prep 先跑 myos.py init），没有就按时间起一个。"""
    try:
        nm = MYOS_CASE_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        nm = ""
    return nm or f"{CASE_PREFIX}_{bj_now():%m%d_%H%M}"


def case_parent(cases):
    """新案件放在哪个目录下（ges 的 --case-location，火眼在它下面建"案件名_案件号"）。
    不传时 ges 用上次记下的上级目录，记录失效（比如指进了旧案件目录）就退回 文档\\GoldenEyes，
    2026-11-20 实测就是这样落到了 C 盘、还把它记成了以后的默认。"""
    env = (ENV.get("HUOYAN_CASE_DIR") or "").strip().strip('"')
    if env:
        return env
    cnt = {}
    for c in cases:
        loc = str(c.get("location") or "").strip()
        par = os.path.dirname(os.path.normpath(loc)) if loc else ""
        if par and os.path.isdir(par):
            cnt[par] = cnt.get(par, 0) + 1
    return max(cnt, key=cnt.get) if cnt else ""  # 一样多时取 case ls 里排在前面的（新的）


def load_state():
    try:
        d = json.loads(STATE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return d if isinstance(d, dict) and d.get("case_number") else None


def save_state(c):
    CASE.mkdir(parents=True, exist_ok=True)
    STATE.write_text(json.dumps({"case_number": str(c.get("case_number")), "name": c.get("name"),
                                 "location": c.get("location"), "saved": f"{bj_now():%Y-%m-%d %H:%M:%S}（北京时间）"},
                                ensure_ascii=False, indent=1) + "\n", encoding="utf-8")


def harvested():
    """case/火眼/mounts.tsv（casemap.py 收火眼结果时写的）里的检材名。"""
    try:
        rows = (CASE / "火眼" / "mounts.tsv").read_text(encoding="utf-8").splitlines()[1:]
    except OSError:
        return set()
    return {ln.split("\t")[1].strip() for ln in rows if ln.count("\t") >= 2}


class Lock:
    """prep.py 每块手机检材起一个 add，会同时跑：排队，免得同时建出两个案件。"""

    def __init__(self, secs=1800):
        CASE.mkdir(parents=True, exist_ok=True)
        self.p = LOCK
        end = time.time() + secs
        while True:
            try:
                os.close(os.open(self.p, os.O_CREAT | os.O_EXCL | os.O_WRONLY))
                return
            except FileExistsError:
                try:
                    if time.time() - self.p.stat().st_mtime > 1500:  # 一次 add 最长约 20 分钟（建案 5 分钟 + 打开 4 分钟 + 每块 5 分钟）
                        self.p.unlink()
                        continue
                except OSError:
                    pass
                if time.time() > end:
                    raise GesError(f"等锁超时：另一个 huoyan.py 还在跑（确定没在跑就删掉 {self.p}）")
                time.sleep(1)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        try:
            self.p.unlink()
        except OSError:
            pass


# ---------------- 导入 ----------------
def landed(path, tries):
    """导完按路径核对进了哪个案件（--no-wait 时检材记录可能晚几秒才写进案件库）。"""
    for i in range(tries):
        try:
            hit = where(case_ls(), path)
        except GesError:
            hit = None
        if hit or i == tries - 1:
            return hit
        time.sleep(POLL_GAP)
    return None


def create(path, name, extra, timeout, fresh=False):
    rc, out, err = ges(["evidence", "create", "--evidences-path", str(path), "--name", name, "--no-wait", "--json", *extra],
                       timeout, fresh)
    return rc, f"{out}\n{err}".strip()


def add_to(c, todo):
    """往已有的案件里加：先 ges case open（已打开只切换上下文），再 --no-bootstrap 导入（连不上就失败，不会另建案件）。"""
    num, name = str(c.get("case_number")), c.get("name")
    rc, out, err = ges(["case", "open", num], 240)
    if rc != 0:
        print(f"打开火眼案件「{name}」（案件号 {num}）失败（ges 退出码 {rc}）：{tail(out + ' ' + err)}")
        return False
    ok = True
    for path, nm in todo:
        print(f"导入「{nm}」到火眼案件「{name}」：{path}", flush=True)
        rc, out = create(path, nm, ["--no-bootstrap"], 300)
        hit = landed(path, 10 if rc == 0 else 2)
        if hit and str(hit[0].get("case_number")) == num:
            print(f"「{nm}」已导入火眼案件「{name}」，火眼在后台解析")
        elif hit:
            print(f"注意：「{nm}」进了火眼案件「{hit[0].get('name')}」（案件号 {hit[0].get('case_number')}），"
                  f"不是「{name}」；去火眼里看一眼")
            ok = False
        else:
            print(f"「{nm}」没导进去（ges 退出码 {rc}）：{tail(out)}")
            ok = False
    return ok


def new_case(cases, todo):
    """火眼里还没有这一轮的案件：用第一块检材新建（ges 启动火眼、建案、把默认上下文切到新案件），其余的再加进去。"""
    busy = [c for c in cases if is_open(c)]
    if busy:
        print("火眼里开着别的案件：" + "、".join(f"「{c.get('name')}」（案件号 {c.get('case_number')}）" for c in busy)
              + "。火眼命令行会把检材导进当前打开的案件，这一步不做，免得导错。\n"
              "  办法：在火眼里关掉它再跑一次；或者就导进它：加 --case-number <案件号>")
        return False
    name = round_name()
    parent = case_parent(cases)
    path, nm = todo[0]
    print(f"新建火眼案件「{name}」并导入「{nm}」：{path}（会启动火眼，最多等 {BOOT} 秒"
          + (f"；案件目录放在 {parent} 下" if parent else "") + "）", flush=True)
    rc, out = create(path, nm, ["--case-name", name, "--case-remark", "prep 自动建案（tools/huoyan.py）",
                                *(["--case-location", parent] if parent else []),
                                "--bootstrap-timeout", BOOT], BOOT + 120, fresh=True)
    hit = landed(path, 10 if rc == 0 else 3)
    if not hit:
        print(f"「{nm}」没导进去（ges 退出码 {rc}）：{tail(out)}")
        return False
    c, _ = hit
    if c.get("name") != name:
        print(f"注意：「{nm}」进了火眼案件「{c.get('name')}」（案件号 {c.get('case_number')}），不是新建的「{name}」；"
              "没把它记成这一轮的案件，去火眼里看一眼")
        return False
    save_state(c)
    print(f"「{nm}」已导入新建的火眼案件「{name}」（案件号 {c.get('case_number')}，目录 {c.get('location') or '?'}），"
          "火眼在后台解析")
    return add_to(c, todo[1:]) if len(todo) > 1 else True


def cmd_add(a):
    todo = []
    for raw in a.paths:
        p = Path(os.path.abspath(raw))
        if not p.exists():
            print(f"跳过（不存在）：{p}")
            continue
        nm = a.as_name if (a.as_name and len(a.paths) == 1) else \
            (p.name if p.is_dir() else re.split(r"\.(?=[^.]+$)", p.name)[0])
        todo.append((p, nm))
    if not todo:
        return 1
    if not Path(ges_argv()[0]).exists():
        print(f"本机没有火眼命令行（{ges_argv()[0]}），不导")
        return 1
    with Lock():
        cases = case_ls()
        left = []
        for p, nm in todo:
            hit = where(cases, p)
            if hit:
                c, e = hit
                print(f"「{nm}」已在火眼案件「{c.get('name')}」（案件号 {c.get('case_number')}，检材名 {e.get('name')}）里，不重复导"
                      + ("" if is_open(c) else f"；案件没打开：在火眼里打开它，或 ges case open {c.get('case_number')}"))
                continue
            left.append((p, nm))
        if not left:
            return 0
        num = a.case_number or (load_state() or {}).get("case_number")
        if num:
            c = by_number(cases, num)
            if c is not None:
                if a.case_number:
                    save_state(c)  # 用户点名的案件：这一轮之后的 add 都进它
                return 0 if add_to(c, left) else 1
            if a.case_number:
                print(f"火眼里没有案件号 {num}（python tools/huoyan.py status 或 ges case ls 看看）")
                return 1
            print(f"这一轮记的火眼案件（案件号 {num}）在火眼里找不到了（删了？），另建一个")
        return 0 if new_case(cases, left) else 1


# ---------------- 进度 ----------------
def _rows(data):
    """ges evidence ls --json 的检材列表（字段名不固定，宽松地找）。"""
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    if isinstance(data, dict):
        for k in ("evidences", "items", "data", "results"):
            if isinstance(data.get(k), list):
                return [x for x in data[k] if isinstance(x, dict)]
    return []


def progress(c):
    """已打开的案件里每块检材的解析状态 → {规范化路径: 说明}。直接连这个案件的地址查（约 5 秒），不动默认上下文。
    2026-11-20 实测 ges evidence ls --json：{"evidences": [{eid, name, path, evidence_number,
    status: "解析中 322/483 66% running=8 queued=150 current=图片Exif信息提取 25%", task_done, task_total,
    task_percent, task_queued, task_running, task_failed, current_task, current_progress}], total, …}"""
    rc, out, err = ges(["--ges-url", c["ges_url"], "--cid", "1", "evidence", "ls", "--json", "--limit", "0"], 60)
    res = {}
    for x in _rows(first_json(out)):
        path = x.get("path") or next((x[k] for k in x if "path" in k.lower() and isinstance(x[k], str) and x[k]), "")
        st = x.get("status")
        if isinstance(st, str) and st.strip():
            text = st.strip() + (f"（失败 {x['task_failed']} 个任务）" if x.get("task_failed") else "")
        else:  # 字段名对不上时宽松地拼
            text = " ".join(f"{k}={x[k]}" for k in x if re.search(r"status|state|progress|percent|done|total|running|fail", k, re.I)
                            and not isinstance(x[k], (dict, list)))
        if path and text:
            res[norm(path)] = text[:200]
    return res


def cmd_status(a):
    cases = case_ls()
    st = load_state()
    mine = by_number(cases, st["case_number"]) if st else None
    if not st:
        print("这一轮还没在火眼建案（prep.cmd 遇到手机检材会自动导；手动：python tools/huoyan.py add <检材> --as <编号>）")
    elif mine is None:
        print(f"这一轮记的火眼案件「{st.get('name')}」（案件号 {st['case_number']}）在火眼里找不到了（删了？）")
    else:
        num = mine.get("case_number")
        print(f"火眼案件「{mine.get('name')}」案件号 {num}，"
              + (f"已打开（{mine.get('ges_url')}）" if is_open(mine) else f"没打开（在火眼里打开它，或 ges case open {num}）")
              + f"，目录 {mine.get('location') or '?'}")
        prog = progress(mine) if is_open(mine) else {}
        for e in mine.get("evidences") or []:
            k = norm(e.get("image_path"))
            print(f"  {e.get('name')}\t{e.get('image_path')}" + (f"\t{prog[k]}" if k in prog else ""))
        if not mine.get("evidences"):
            print("  （还没有检材）")
    for c in cases:
        if is_open(c) and c is not mine:
            print(f"火眼里还开着别的案件：「{c.get('name')}」（案件号 {c.get('case_number')}）")
    got = harvested()
    print("已收进 case/火眼/：" + ("、".join(sorted(got)) if got else "还没有（火眼解析完跑 python tools/casemap.py）"))
    return 0


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description="火眼：导入手机检材（每轮一个案件）、查解析进度")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="这一轮的火眼案件、检材、解析进度")
    p = sub.add_parser("add", help="导入火眼，不等解析完")
    p.add_argument("paths", nargs="+")
    p.add_argument("--as", dest="as_name", help="检材名（只给一个路径时用；prep 传编号）")
    p.add_argument("--case-number", help="导进火眼里已有的这个案件（不新建）")
    a = ap.parse_args()
    try:
        return {"status": cmd_status, "add": cmd_add}[a.cmd](a)
    except GesError as e:
        print(e)
        return 1


if __name__ == "__main__":
    sys.exit(main())
