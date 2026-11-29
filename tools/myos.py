#!/usr/bin/env python3
r"""超级取证大师（美亚 MYOS）：建案、加检材、提交计算机取证；取证完成后把结果导成 TSV 放进 case/美亚/（cs 能搜）。

用法（工作区根目录）：
  python tools/myos.py status                     这一轮的美亚案件、检材、取证进度
  python tools/myos.py init                       建好（或打开）这一轮的美亚案件（prep.py 开头自动跑）
  python tools/myos.py add 镜像... [--as 编号]    加检材并提交计算机取证，不等跑完（prep.py 自动跑）
  python tools/myos.py harvest [--wait 秒]        导出"取证完成"的检材（casemap.py / map.cmd 自动跑）
案件：每一轮（reset 清场后）第一次 init/add 时新建，名字"美亚杯2026_月日_时分"，记在 case/美亚/.case，之后都用它，
  不会混进上一轮的检材；--case 名称 指定别的案件。同名检材不会重复加；导出过且没再取证的检材不会重复导。

说明
- 只交电脑类镜像：Windows、树莓派/Linux、U 盘（E01/dd/img…）。本机美亚的手机取证模块没有授权，交上去报
  "无效授权"，所以手机检材不交（手机靠火眼和 ALEAPP/iLEAPP）。
- 每张非空结果表导成一个 TSV（case/美亚/<检材>/<插件>__<表名>.tsv）：表头、枚举值换成美亚界面上的中文名，
  全空的列不要。美亚按系统时区显示时间（系统已是 UTC+8），时间列表头标"（北京时间）"；导出时核对一次，
  美亚显示的不是北京时间（改了系统时区但没重启超级取证大师）就在表头、_概览.md 和屏幕上警告。
- 按工作区规则，账号密码、密钥、证书类结果不导出。
- 只读检材。美亚把自己的结果写在 D:\MYOS\Case\<案件名>\，本脚本只写 case/美亚/。
"""
import argparse
import datetime as dt
import json
import os
import re
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from casemap import MYOS, Mcp  # noqa: E402  stdio MCP 客户端

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "case" / "美亚"
CASE_FILE = OUT / ".case"  # 这一轮用的美亚案件名
CASE_PREFIX = "美亚杯2026"
SKIP_PLUGINS = {"Any_FileCategory"}  # 文件分类：和 case/<编号>/files.tsv 重复，又大（几十 MB），不导
SCHEMA_DIRS = [Path("D:/MYOS/MYAppPlugins/Computer"), Path("D:/MYOS/Client/MYAppPlugins/Computer")]
HIDE_COLS = {"ID", "RELATION_TABLE_NAME", "RELATION_ID", "INDEX_ID", "BOOKMARK", "WORDMARK", "FRSCREPORT"}
# 按工作区规则不导出的东西：密码/密钥/证书类插件、表、列
SKIP_PLUGIN_RE = re.compile(r"Password|Passwd|Keychain|RecoveryKey|PersonalCertificate|Credential|Vault", re.I)
SECRET_COL_RE = re.compile(r"(^|_)(PASSWORD|PASSWD|PWD|PASS|SECRET|PRIVATE_?KEY|TOKEN|CREDENTIAL|MNEMONIC)(_|$)", re.I)
SECRET_ZH_RE = re.compile(r"密码|口令|密钥|私钥|令牌|助记词|凭据|证书")
TIME_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})(\.\d+)?$")
PAGE = 5000
MAX_ROWS = 100000
PHONE_TYPES = {"07"}  # 手机检材的 typeCode（无授权，不导）


# ---------------- 时间 ----------------
def is_time(s: str) -> bool:
    m = TIME_RE.match(s)
    return bool(m) and 1971 <= int(m.group(1)) <= 2100


def tz_gap_hours(data: Path, mat) -> float:
    """美亚按它启动时的系统时区显示时间（不换算）。系统时区已改成 UTC+8，但超级取证大师如果是改之前启动的、
    没重启，显示的还是旧时区。核对办法：美亚显示的"取证开始时间"减去结果库文件的创建时间（换成北京时间），
    差不多是 0 就对；差十几个小时就是还在用旧时区。"""
    m = TIME_RE.match(str(mat.get("firstFrscTime") or ""))
    files = [data / "FSData.mfs"] + list((data / "IntegrateForensics").glob("*.mfs"))
    born = []
    for f in files:
        try:
            st = f.stat()
        except OSError:
            continue
        born.append(getattr(st, "st_birthtime", st.st_ctime))
    if not m or not born:
        return 0.0
    real = dt.datetime.fromtimestamp(min(born), dt.timezone.utc).replace(tzinfo=None) + dt.timedelta(hours=8)
    shown = dt.datetime(*(int(x) for x in m.groups()[:6]))
    return (shown - real).total_seconds() / 3600


# ---------------- MCP ----------------
class Myos:
    def __init__(self):
        if not MYOS.exists():
            raise RuntimeError(f"本机没有美亚 MCP 服务器（{MYOS}）")
        self.m = Mcp(MYOS)
        h = self.call("health_check_dbus", {}, 60)
        if not h.get("ready"):
            self.close()
            raise RuntimeError("超级取证大师没有就绪（先打开超级取证大师主界面）")

    def call(self, name, args=None, timeout=120):
        try:
            return self.m.call(name, args or {}, timeout)
        except TimeoutError:
            # 美亚有的工具（如提交取证）等内部信号会卡住；换一个新连接继续，任务本身已经提交
            self.close()
            self.m = Mcp(MYOS)
            raise

    def close(self):
        try:
            self.m.close()
        except Exception:  # noqa: BLE001
            pass

    def find_case(self, name):
        r = self.call("query_cases", {"keyword": name}, 60)
        hits = [c for c in r.get("cases") or []
                if name.strip().lower() in {str(c.get("caseName", "")).strip().lower(),
                                            str(c.get("displayName", "")).strip().lower()}]
        return hits[0] if len(hits) == 1 else (None if not hits else "多个")

    def ensure_case(self, name, create=True):
        c = self.find_case(name)
        if c == "多个":
            raise RuntimeError(f"美亚里有多个叫「{name}」的案件，请在界面里删掉多余的，或用 --case 换个名字")
        if c is None:
            if not create:
                return None
            r = self.call("create_case_and_open", {"caseName": name, "remark": "pi 自动建案（tools/myos.py）"}, 120)
            if not r.get("caseId"):
                raise RuntimeError(f"建案失败：{json.dumps(r, ensure_ascii=False)[:200]}")
            print(f"新建并打开案件「{r.get('caseName')}」：{r.get('caseRootPath')}")
            return {"caseId": r["caseId"], "caseName": r.get("caseName") or name,
                    "caseRootPath": r.get("caseRootPath") or ""}
        opened = json.dumps(self.call("query_open_cases", {}, 60), ensure_ascii=False)
        if c["caseId"] not in opened:
            r = self.call("open_case", {"caseId": c["caseId"]}, 180)
            print(f"打开案件「{c.get('caseName')}」（{json.dumps(r, ensure_ascii=False)[:80]}）")
        root = c.get("caseRootPath") or str(Path(c.get("casePath") or "D:/MYOS/Case") / c.get("caseName", name))
        return {"caseId": c["caseId"], "caseName": c.get("caseName") or name, "caseRootPath": root}

    def materials(self, cid):
        r = self.call("query_materials", {"caseId": cid, "statusOnly": True}, 60)
        return r.get("materials") or []


class Lock:
    """prep.py 会同时起好几个 add；用一个锁文件排队，免得同时建出两个案件。"""

    def __init__(self, secs=180):
        OUT.mkdir(parents=True, exist_ok=True)
        self.p = OUT / ".myos.lock"
        end = time.time() + secs
        while True:
            try:
                os.close(os.open(self.p, os.O_CREAT | os.O_EXCL | os.O_WRONLY))
                return
            except FileExistsError:
                try:
                    if time.time() - self.p.stat().st_mtime > 600:
                        self.p.unlink()
                        continue
                except OSError:
                    pass
                if time.time() > end:
                    raise RuntimeError("等锁超时：另一个 myos.py 还在跑")
                time.sleep(1)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        try:
            self.p.unlink()
        except OSError:
            pass


def round_case(a, create: bool):
    """这一轮用哪个美亚案件：--case 优先，其次 case/美亚/.case；都没有时 create=True 就起个新名字。
    每轮一个新案件，是为了不把上一轮（练习）同名检材的结果当成这一轮的。"""
    if a.case:
        return a.case
    try:
        nm = CASE_FILE.read_text(encoding="utf-8").strip()
        if nm:
            return nm
    except OSError:
        pass
    if not create:
        return None
    bj = dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=8)
    return f"{CASE_PREFIX}_{bj:%m%d_%H%M}"


def remember_case(name: str):
    OUT.mkdir(parents=True, exist_ok=True)
    CASE_FILE.write_text(name + "\n", encoding="utf-8")


NO_CASE = "这一轮还没有在美亚建案（prep.cmd 遇到电脑类镜像会自动建；也可以 python tools/myos.py init）"


# ---------------- 命令 ----------------
def cmd_status(a):
    name = round_case(a, False)
    if name is None:
        print(NO_CASE)
        return 1
    my = Myos()
    try:
        c = my.ensure_case(name, create=False)
        if c is None:
            print(f"美亚里没有案件「{name}」（在界面里删了？）。重新建：python tools/myos.py init")
            return 1
        print(f"案件「{c['caseName']}」caseId={c['caseId']} 目录 {c['caseRootPath']}")
        for x in my.materials(c["caseId"]):
            kind = "手机（无授权）" if x.get("typeCode") in PHONE_TYPES else "镜像"
            print(f"  {x.get('name')}\t{kind}\t{x.get('frscStatusText')}\t开始 {x.get('firstFrscTime') or '-'}"
                  f"\t完成 {x.get('lastFrscTime') or '-'}")
        run = my.call("query_case_running_tasks", {"caseId": c["caseId"]}, 60)
        for t in run.get("tasks") or []:
            print(f"  运行中：{t.get('taskName')} {t.get('taskStateText')} {t.get('progressPercent')}% {t.get('errorMsg') or ''}")
        stamp = [p.parent.name for p in OUT.glob("*/.stamp")]
        print(f"已导出到 case/美亚/：{'、'.join(sorted(stamp)) or '还没有'}")
        return 0
    finally:
        my.close()


def cmd_init(a):
    with Lock():
        my = Myos()
        try:
            c = my.ensure_case(round_case(a, True))
            remember_case(c["caseName"])
            print(f"美亚案件就绪：「{c['caseName']}」caseId={c['caseId']}")
            return 0
        finally:
            my.close()


def cmd_add(a):
    names = []
    for i, raw in enumerate(a.paths):
        p = Path(raw)
        if not p.is_file():
            print(f"跳过（不是文件）：{p}")
            continue
        nm = a.as_name if (a.as_name and len(a.paths) == 1) else re.split(r"\.(?=[^.]+$)", p.name)[0]
        names.append((p, nm))
    if not names:
        return 1
    with Lock(900):
        my = Myos()
        try:
            c = my.ensure_case(round_case(a, True))
            remember_case(c["caseName"])
            have = {x.get("name") for x in my.materials(c["caseId"])}
            for p, nm in names:
                if nm in have:
                    print(f"「{nm}」已经在案件里，不重复加")
                    continue
                r = my.call("add_image_material", {"caseId": c["caseId"], "imagePaths": str(p), "materialName": nm}, 300)
                mid = r.get("materialId") or (r.get("materialIds") or [None])[0]
                if not mid:
                    print(f"「{nm}」加检材失败：{json.dumps(r, ensure_ascii=False)[:200]}")
                    continue
                try:
                    s = my.call("submit_computer_forensic_task", {
                        "caseId": c["caseId"], "caseName": c["caseName"], "materialId": mid, "materialName": nm,
                        "materialKind": "image", "paths": str(p), "subTaskWaitTimeoutMs": 20000}, 60)
                    print(f"「{nm}」已提交计算机取证（taskId={s.get('taskId') or s.get('parentTaskId') or '?'}）")
                except TimeoutError:
                    st = {x.get("name"): x for x in my.materials(c["caseId"])}.get(nm, {})
                    print(f"「{nm}」已提交（美亚没及时回话，当前状态：{st.get('frscStatusText', '?')}）")
            return 0
        finally:
            my.close()


def load_schema(plugin: str):
    """{表: (中文表名, {列: (中文列名, {枚举值: 中文})})}"""
    for d in SCHEMA_DIRS:
        x = d / plugin / f"{plugin}.xml"
        if not x.exists():
            continue
        try:
            root = ET.parse(x).getroot()
        except ET.ParseError:
            return {}
        enums = {}
        for it in root.iter("ITEM"):
            enums.setdefault(it.get("table"), {})[str(it.get("field-val"))] = it.get("zh-cn") or ""
        out = {}
        for t in root.iter("TABLE"):
            cols = {}
            for f in t.iter("FIELD"):
                cols[f.get("name")] = (f.get("zh-cn") or f.get("name"), enums.get(f.get("EnumCode"), {}))
            out[t.get("name")] = (t.get("zh-cn") or "", cols)
        return out
    return {}


def clean(v) -> str:
    if v is None:
        return ""
    s = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False) if isinstance(v, (list, dict)) else str(v)
    return s.replace("\t", " ").replace("\r", " ").replace("\n", " ⏎ ")


def safe_name(s: str) -> str:
    return re.sub(r'[\\/:*?"<>|\s]+', "_", s).strip("_")[:80]


def dump_table(my, db: Path, table: str, schema, dst: Path, tlabel: str):
    zh_table, cols_meta = schema.get(table, ("", {}))
    if SECRET_ZH_RE.search(zh_table or ""):
        return None
    # sqlite_query 只收 SELECT（PRAGMA 不行），列名从一行样本的 columns 拿；空表直接跳过
    first = my.call("sqlite_query", {"dbPath": str(db), "sql": f'SELECT * FROM "{table}" LIMIT 1', "maxRows": 1}, 120)
    if not first.get("rows"):
        return 0
    cols = list(first.get("columns") or [])
    cookie = "cookie" in (zh_table + table).lower()
    keep = [c for c in cols if c.upper() not in HIDE_COLS and not SECRET_COL_RE.search(c)
            and not SECRET_ZH_RE.search(cols_meta.get(c, ("",))[0] or "")
            and not (cookie and (cols_meta.get(c, ("",))[0] in ("键值", "值", "Cookie值") or "VALUE" in c.upper()))]
    if not keep:
        return None
    sel = ", ".join(f'"{c}"' for c in keep)
    rows, off = [], 0
    while off < MAX_ROWS:
        r = my.call("sqlite_query", {"dbPath": str(db), "sql": f'SELECT {sel} FROM "{table}" LIMIT {PAGE} OFFSET {off}',
                                     "maxRows": PAGE}, 300)
        got = r.get("rows") or []
        rows += got
        if len(got) < PAGE:
            break
        off += PAGE
    if not rows:
        return 0
    # 全空的列不要；枚举换中文；时间列在表头标时区
    used = [i for i in range(len(keep)) if any(clean(row[i]).strip() for row in rows)]
    timecol = {i: False for i in used}
    out_rows = []
    for row in rows:
        vals = []
        for i in used:
            c = keep[i]
            s = clean(row[i])
            enum = cols_meta.get(c, (c, {}))[1]
            if enum and s in enum:
                s = enum[s]
            if s and not timecol[i] and is_time(s):
                timecol[i] = True
            vals.append(s)
        out_rows.append(vals)
    head = [(cols_meta.get(keep[i], (keep[i],))[0] or keep[i]) + (tlabel if timecol[i] else "") for i in used]
    name = f"{db.stem}__{safe_name(zh_table or table)}.tsv"
    with open(dst / name, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\t".join(head) + "\n")
        for v in out_rows:
            fh.write("\t".join(v) + "\n")
    return len(out_rows)


def overview_md(data_dir: Path, tlabel: str) -> list:
    """ResultsStatistics.json / DiskPartitions.json 里的系统信息、分区、结果分布（不含账号密码那一块）。"""
    lines = []
    for fn in ("ResultsStatistics.json", "DiskPartitions.json"):
        p = data_dir / fn
        if not p.exists():
            continue
        try:
            j = json.loads(p.read_text(encoding="utf-8", errors="replace"))
        except ValueError:
            continue
        for blk in j.get("datas") or []:
            if blk.get("id") == "passwords":
                continue
            keys = blk.get("keys") or []
            rows = blk.get("datas") or []
            lines.append(f"- {blk.get('name')}：")
            for r in rows[:40]:
                cells = [clean(x) for x in r[:len(keys) or None] if not str(x).startswith("/resources/")]
                if blk.get("id") == "osInfo" and len(cells) >= 3 and is_time(cells[2]):
                    cells[2] += tlabel
                lines.append("  " + "；".join(f"{k} {v}" for k, v in zip(keys, cells) if str(v).strip()))
    return lines


def harvest_material(my, case, mat) -> str:
    nm = mat.get("name")
    data = Path(case["caseRootPath"]) / "dev" / nm / "data"
    dst = OUT / safe_name(nm)
    stamp = dst / ".stamp"
    sig = f"{mat.get('materialId')}|{mat.get('lastFrscTime')}"
    if stamp.exists() and stamp.read_text(encoding="utf-8").strip() == sig:
        return f"{nm}：已导出过（{mat.get('lastFrscTime')}），跳过"
    if dst.exists():
        for f in dst.glob("*.tsv"):
            f.unlink()
    dst.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    gap = tz_gap_hours(data, mat)
    ok = abs(gap) < 1.5
    tlabel = "（北京时间）" if ok else "（美亚显示时间，不是北京时间）"
    warn = "" if ok else (f"⚠ 美亚显示的时间比北京时间{'慢' if gap < 0 else '快'}约 {abs(gap):.0f} 小时（超级取证大师"
                          "还在用改系统时区之前的设置）：重启超级取证大师，对这块检材重新取证，再运行 map.cmd")
    summary, n_tab, n_rows = [], 0, 0
    for db in sorted((data / "IntegrateForensics").glob("*.mfs")):
        plugin = db.stem
        if SKIP_PLUGIN_RE.search(plugin):
            continue
        if plugin in SKIP_PLUGINS:
            summary.append(f"{plugin}：没导（和 case/<编号>/files.tsv 重复；要查用 MCP quick_search_files）")
            continue
        schema = load_schema(plugin)
        try:
            t = my.call("sqlite_query", {"dbPath": str(db), "sql": "SELECT name FROM sqlite_master WHERE type='table' "
                                                                    "AND name NOT LIKE 'sqlite_%' ORDER BY name",
                                         "maxRows": 500}, 120)
        except TimeoutError:
            summary.append(f"{plugin}：读表名超时")
            continue
        for (table,) in t.get("rows") or []:
            try:
                n = dump_table(my, db, table, schema, dst, tlabel)
            except TimeoutError:
                summary.append(f"{plugin}/{table}：超时")
                continue
            if n:
                n_tab += 1
                n_rows += n
                summary.append(f"{plugin}__{safe_name(schema.get(table, ('',))[0] or table)} {n}"
                               + (f"（只导了前 {MAX_ROWS} 行）" if n >= MAX_ROWS else ""))
    head = [f"# 美亚取证结果：{nm}", "",
            f"来源：{data}（超级取证大师，案件「{case['caseName']}」，取证完成 {mat.get('lastFrscTime')}）",
            ("时间：美亚显示的就是北京时间（已核对），表头标了（北京时间）。" if ok else warn + "。表头标了（美亚显示时间，不是北京时间）。"),
            "账号密码、密钥、证书类结果按工作区规则没有导出。", "", "## 概览"]
    head += overview_md(data, tlabel)
    head += ["", f"## 结果表（{n_tab} 张，{n_rows} 行；文件名 = 插件__表名.tsv，行数）"] + [f"- {s}" for s in summary]
    (dst / "_概览.md").write_text("\n".join(head) + "\n", encoding="utf-8")
    stamp.write_text(sig, encoding="utf-8")
    return (f"{nm}：导出 {n_tab} 张表 {n_rows} 行，用时 {time.time() - t0:.0f} 秒 → case/美亚/{dst.name}/"
            + (f"\n  {warn}" if warn else ""))


def cmd_harvest(a):
    name = round_case(a, False)
    if name is None:
        print(NO_CASE)
        return 1
    my = Myos()
    try:
        c = my.ensure_case(name, create=False)
        if c is None:
            print(f"美亚里没有案件「{name}」，没东西可导")
            return 1
        end = time.time() + max(0, a.wait)
        while True:
            mats = [x for x in my.materials(c["caseId"]) if x.get("typeCode") not in PHONE_TYPES]
            pending = [x.get("name") for x in mats if not x.get("isTerminal")]
            if not pending or time.time() >= end:
                break
            print(f"等美亚取证完成：{'、'.join(pending)}", flush=True)
            time.sleep(min(30, max(1, end - time.time())))
        for x in mats:
            if x.get("isSuccess"):
                print(harvest_material(my, c, x), flush=True)
            elif x.get("isTerminal"):
                print(f"{x.get('name')}：{x.get('frscStatusText')}，不导")
            else:
                print(f"{x.get('name')}：{x.get('frscStatusText')}，跑完后再运行 map.cmd（或本命令）")
        return 0
    finally:
        my.close()


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description="超级取证大师：建案、加检材、导出结果")
    ap.add_argument("cmd", choices=["status", "init", "add", "harvest"])
    ap.add_argument("paths", nargs="*")
    ap.add_argument("--case", help="美亚案件名（默认用这一轮的：case/美亚/.case）")
    ap.add_argument("--as", dest="as_name", help="检材名（只加一个镜像时可用，比如 COM-01）")
    ap.add_argument("--wait", type=int, default=0, help="harvest：最多等多少秒让取证跑完")
    a = ap.parse_args()
    try:
        return {"status": cmd_status, "init": cmd_init, "add": cmd_add, "harvest": cmd_harvest}[a.cmd](a)
    except RuntimeError as e:
        print(f"美亚：{e}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
