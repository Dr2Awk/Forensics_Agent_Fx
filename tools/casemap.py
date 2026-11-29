#!/usr/bin/env python3
r"""案件地图：把火眼已解析的结果收进 case/火眼/，查一下美亚里有哪些案件，再写一页 case/MAP.md（每块检材是什么、
关键事实、结果在哪、怎么搜）。守卫扩展会把 MAP.md 塞进每道题的开头，模型不用再花几轮去 ls、cat INDEX.md。

用法（工作区根目录）：python tools/casemap.py [--no-ges] [--no-myos]
  prep.py 跑完会自动调用；火眼/美亚里的解析是后来才做完的，就再手动跑一次（几秒钟）。
只读：火眼只用 ges status / ges copy（复制解析结果）；美亚调 tools/myos.py harvest，把这一轮美亚案件里取证完成的
检材导成 TSV 放进 case/美亚/（只读美亚的结果库）。
"""
import argparse
import csv
import datetime as dt
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CASE = ROOT / "case"
GES = Path("D:/GoldenEyesV4/skills/ges-case-analysis/bin/ges.exe")
MYOS = Path("D:/MYOS/Client/tools/mcp/myos_mcp_server.exe")
BJ = dt.timezone(dt.timedelta(hours=8))
ENV = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8")


def run(cmd, timeout=60):
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout, env=ENV)
        return r.returncode, r.stdout.decode("utf-8", "replace") + r.stderr.decode("utf-8", "replace")
    except (OSError, subprocess.TimeoutExpired) as e:
        return -1, f"{type(e).__name__}: {e}"


def csv_rows(p: Path) -> int:
    try:
        with open(p, encoding="utf-8-sig", errors="replace", newline="") as fh:
            return max(0, sum(1 for _ in csv.reader(fh)) - 1)
    except (OSError, csv.Error):
        return -1


# ---------------- 火眼 ----------------
def ges_reconnect(notes: list) -> bool:
    """ges status 连不上时：这一轮导进火眼的案件（tools/huoyan.py 记在 case/.huoyan.json）在火眼里开着，就让命令行重新连上它。
    ges case open 遇到已打开的案件只更新命令行的上下文、不启动火眼；火眼关了重开过、端口变了时用得上。案件没开就不动。"""
    try:
        num = str(json.loads((CASE / ".huoyan.json").read_text(encoding="utf-8")).get("case_number") or "")
    except (OSError, ValueError, AttributeError):
        return False
    rc, out = run([str(GES), "case", "ls", "--json", "--limit", "0"], 60)
    try:
        cases = json.JSONDecoder().raw_decode(out[out.index("{"):])[0].get("cases") or []
    except (ValueError, AttributeError):
        return False
    c = next((x for x in cases if num and str(x.get("case_number")) == num), None)
    if not c or str(c.get("ges_url") or "未打开") == "未打开":
        return False
    rc, out = run([str(GES), "case", "open", num], 120)
    notes.append(f"火眼：命令行重新连上这一轮的案件「{c.get('name')}」（ges case open {num}，退出码 {rc}）")
    return rc == 0


def harvest_ges(notes: list) -> list:
    """返回 [(eid, 名称, 本地目录)]，并把 /case/检材分析数据/ 复制到 case/火眼/<eid>_<检材名>/。"""
    if not GES.exists():
        notes.append("火眼：本机没有 ges 命令行")
        return []
    rc, out = run([str(GES), "status"], 30)
    if (rc != 0 or "cid" not in out) and ges_reconnect(notes):
        rc, out = run([str(GES), "status"], 30)
    if rc != 0 or "cid" not in out:
        notes.append(f"火眼：没有打开的案件（ges status 失败：{out.strip()[:100]}；这一轮导进火眼的案件：python tools/huoyan.py status）")
        return []
    mounts = []
    for m in re.finditer(r"/evidence_mounts/eid-(\d+)/ -> (.+?) \(eid=\d+, name=(.+?), env=", out):
        mounts.append((m.group(1), m.group(3), m.group(2)))
    tmp = ROOT / "tmp" / "ges-harvest"
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True, exist_ok=True)
    rc, out2 = run([str(GES), "copy", "/case/检材分析数据/", "--recursive", "--dest", str(tmp)], 600)
    dst = CASE / "火眼"
    shutil.rmtree(dst, ignore_errors=True)
    dst.mkdir(parents=True, exist_ok=True)
    names = {eid: name for eid, name, _ in mounts}
    moved = 0
    if tmp.exists():
        for owner in [d for d in tmp.iterdir() if d.is_dir()]:
            for ev in [d for d in owner.iterdir() if d.is_dir()]:
                label = f"{ev.name}_{names.get(ev.name, '检材' + ev.name)}"
                if owner.name != "未指定持有人":
                    label = f"{owner.name}_{label}"
                shutil.move(str(ev), str(dst / label))
                moved += 1
    shutil.rmtree(tmp, ignore_errors=True)
    if rc != 0 and not moved:
        notes.append(f"火眼：复制解析结果失败（{out2.strip()[:120]}）")
    rows = ["eid\t检材\t本地目录（火眼挂载，只读，可直接 rg/grep/ls）"]
    parts = []
    for eid, name, root in mounts:
        base = Path(root) / name
        subs = []
        try:
            subs = [d for d in base.iterdir() if d.is_dir() and not d.name.startswith("(")]
        except OSError:
            pass
        for s in subs or [Path(root)]:
            rows.append(f"{eid}\t{name}\t{s}")
            parts.append((eid, name, str(s)))
    (dst / "mounts.tsv").write_text("\n".join(rows) + "\n", encoding="utf-8")
    return parts


def harvest_appcrypt(mounts, notes):
    """火眼挂载的安卓手机：跑 appcrypt auto 解 App 自带加密（SQLCipher 库、Hawk 配置）。
    结果已经有的跳过（prep 文件夹提取时可能解过）；zip/镜像类手机检材就靠这里（火眼挂载了才有 /data 树）。"""
    if not (ROOT / "tools" / "appcrypt.py").is_file():
        return
    for eid, name, root in mounts:
        rp = Path(root)
        android = (rp / "data" / "app").is_dir() or (rp / "app").is_dir() or (rp / "data" / "data").is_dir()
        if not android:
            continue
        dst = CASE / name / "appcrypt"
        if dst.is_dir() and any(dst.iterdir()):
            notes.append(f"App 自带加密：{name} 已解过（case/{name}/appcrypt/，cs 能搜）")
            continue
        notes.append(f"App 自带加密：{name} 解密中（反编译找密钥 + 解 SQLCipher/Hawk，可能几分钟）…")
        rc, o = run([sys.executable, "-B", "tools/appcrypt.py", "auto", str(rp), "--image", name], timeout=900)
        tail = (o.strip().splitlines() or ["?"])[-1]
        notes.append(f"App 自带加密：{name} {'完成（case/' + name + '/appcrypt/）' if rc == 0 else '出错：' + tail[:120]}")


def harvest_officecrypt(mounts, notes):
    """火眼挂载的手机：用这块检材里现成的口令解加密 Office 文档（docx/xlsx/pptx）。已解过的跳过。"""
    if not (ROOT / "tools" / "officecrypt.py").is_file():
        return
    for eid, name, root in mounts:
        rp = Path(root)
        if not ((rp / "data" / "data").is_dir() or (rp / "data").is_dir()):
            continue
        dst = CASE / name / "doccrypt"
        if dst.is_dir() and any(dst.iterdir()):
            notes.append(f"加密 Office 文档：{name} 已解过（case/{name}/doccrypt/，cs 能搜）")
            continue
        notes.append(f"加密 Office 文档：{name} 扫描 + 解密中（用检材里现成的口令，可能几分钟）…")
        rc, o = run([sys.executable, "-B", "tools/officecrypt.py", "auto", str(rp), "--image", name], timeout=900)
        tail = (o.strip().splitlines() or ["?"])[-1]
        notes.append(f"加密 Office 文档：{name} {'完成（case/' + name + '/doccrypt/）' if rc == 0 else '出错：' + tail[:120]}")


def harvest_doctext(mounts, notes):
    """火眼挂载的手机：抽 Office 文档正文 + 藏起来的字（白字/隐藏/极小字）、批注、作者/时间 → doctext.tsv，cs 能搜。已抽过的跳过。"""
    if not (ROOT / "tools" / "doctext.py").is_file():
        return
    for eid, name, root in mounts:
        if (CASE / name / "doctext.tsv").is_file():
            notes.append(f"Office 文档正文/隐藏字：{name} 已抽过（case/{name}/doctext.tsv，cs 能搜）")
            continue
        rc, o = run([sys.executable, "-B", "tools/doctext.py", str(root), "--image", name], timeout=900)
        tail = (o.strip().splitlines() or ["?"])[-1]
        notes.append(f"Office 文档正文/隐藏字：{name} {tail[:140]}")


def harvest_arccrypt(mounts, notes):
    """火眼挂载的手机：用这块检材里现成的口令解加密压缩包，解出的 Office 文档再过 doctext。已解过的跳过。"""
    if not (ROOT / "tools" / "arccrypt.py").is_file():
        return
    for eid, name, root in mounts:
        dst = CASE / name / "arccrypt"
        if dst.is_dir() and any(dst.iterdir()):
            notes.append(f"加密压缩包：{name} 已解过（case/{name}/arccrypt/，cs 能搜）")
            continue
        rc, o = run([sys.executable, "-B", "tools/arccrypt.py", "auto", str(root), "--image", name], timeout=900)
        tail = (o.strip().splitlines() or ["?"])[-1]
        notes.append(f"加密压缩包：{name} {tail[:140]}")


def harvest_drone(mounts, notes):
    """火眼挂载的手机分区：找无人机痕迹（大疆飞行记录、航拍照片/视频 XMP、SRT 字幕、DAT、tlog/ulg）→ case/<检材>/drone/。
    prep 找过的（case/<检材>/drone.log）和这里找过的（case/火眼/drone_<检材>.log）不再找；只按文件名扫，命中的才读。"""
    if not (ROOT / "tools" / "drone.py").is_file():
        return
    by = {}
    for _eid, name, root in mounts:
        if root not in by.setdefault(name, []):
            by[name].append(root)
    for name, roots in by.items():
        mark = CASE / "火眼" / f"drone_{name}.log"
        if (CASE / name / "drone.log").is_file() or (CASE / name / "drone" / "summary.md").is_file() or mark.is_file():
            continue
        cmd = [sys.executable, "-B", "tools/drone.py", "auto", name, "--quiet", "--secs", "300"]
        for r in roots[:8]:
            cmd += ["--src", str(r)]
        rc, o = run(cmd, timeout=1200)
        tail = (o.strip().splitlines() or ["?"])[-1]
        try:
            mark.write_text(o, encoding="utf-8")
        except OSError:
            pass
        if rc != 1:  # 1 = 这块检材里没有无人机痕迹，不占地图的篇幅
            notes.append(tail[:200] if rc == 0 else f"无人机：{name} 没找成（{tail[:140]}）")


def peek_dir(p: str, n: int = 10) -> str:
    """挂载分区的顶层条目，让 pi 一眼认出哪个分区是 /data（第 5 轮 pi 猜错分区，多走了 3 轮）。"""
    try:
        names = sorted(x.name for x in Path(p).iterdir() if not x.name.startswith(("(", "$", ".")))
    except OSError:
        return ""
    if not names:
        return "（空）"
    key = [x for x in ("data", "app", "media", "0", "system", "Users", "Windows", "home", "etc", "var") if x in names]
    names = key + [x for x in names if x not in key]
    return "（顶层：" + "、".join(names[:n]) + (" …" if len(names) > n else "") + "）"


def ges_summary(dst: Path) -> list:
    lines = []
    for ev in sorted(d for d in dst.iterdir() if d.is_dir()):
        cats = []
        for p in sorted(ev.rglob("data.csv")):
            rel = p.parent.relative_to(ev).as_posix()
            if rel.startswith("实体分类") or rel == "检材信息":
                continue
            n = csv_rows(p)
            if n > 0:
                cats.append(f"{rel} {n}")
        ent = [p.parent.name for p in ev.glob("实体分类/*/data.csv") if csv_rows(p) > 0]
        lines.append(f"- 火眼/{ev.name}/：" + ("、".join(cats) if cats else "（没有记录）")
                     + (f"；实体分类有内容：{'、'.join(ent)}" if ent else ""))
    return lines


# ---------------- 美亚 MCP ----------------
class Mcp:
    def __init__(self, exe: Path):
        self.p = subprocess.Popen([str(exe)], cwd=str(exe.parent), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL)
        self.lines, self.cv, self.nid = [], threading.Condition(), 0
        threading.Thread(target=self._read, daemon=True).start()
        self.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                "clientInfo": {"name": "casemap", "version": "1"}}, 30)
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def _read(self):
        for raw in self.p.stdout:
            with self.cv:
                self.lines.append(raw)
                self.cv.notify_all()

    def _send(self, msg):
        self.p.stdin.write((json.dumps(msg, ensure_ascii=False) + "\n").encode("utf-8"))
        self.p.stdin.flush()

    def rpc(self, method, params=None, timeout=60):
        self.nid += 1
        msg = {"jsonrpc": "2.0", "id": self.nid, "method": method}
        if params is not None:
            msg["params"] = params
        self._send(msg)
        end = time.time() + timeout
        with self.cv:
            while True:
                for i, raw in enumerate(self.lines):
                    try:
                        r = json.loads(raw)
                    except ValueError:
                        continue
                    if r.get("id") == self.nid:
                        self.lines.pop(i)
                        return r
                if time.time() > end:
                    raise TimeoutError(method)
                self.cv.wait(max(0.1, end - time.time()))

    def call(self, name, args=None, timeout=60):
        r = self.rpc("tools/call", {"name": f"myos-forensics.{name}", "arguments": args or {}}, timeout)
        res = r.get("result") or {}
        if res.get("structuredContent") is not None:
            return res["structuredContent"]
        text = "\n".join(c.get("text", "") for c in res.get("content") or [] if isinstance(c, dict))
        try:
            return json.loads(text)
        except ValueError:
            return {"text": text}

    def close(self):
        try:
            self.p.stdin.close()
            self.p.wait(5)
        except Exception:  # noqa: BLE001
            self.p.kill()


def myos_block() -> list:
    """调 tools/myos.py harvest：这一轮美亚案件里取证完成的检材导成 TSV 到 case/美亚/；再列出导出了什么。"""
    lines = []
    if not MYOS.exists():
        lines.append("- 本机没有美亚 MCP 服务器")
    else:
        try:
            r = subprocess.run([sys.executable, str(ROOT / "tools" / "myos.py"), "harvest"], cwd=str(ROOT), env=ENV,
                               capture_output=True, timeout=900)
            for x in r.stdout.decode("utf-8", "replace").splitlines():
                # "已导出过"和导出时的 ⚠ 时区提示不重复列，下面按 _概览.md 统一列
                if x.strip() and "：已导出过（" not in x and not x.lstrip().startswith("⚠"):
                    lines.append(("  " if x.startswith(" ") else "- ") + x.strip())
        except (OSError, subprocess.TimeoutExpired) as e:
            lines.append(f"- 美亚导出没跑完（{type(e).__name__}），稍后再运行 map.cmd")
    mdir = CASE / "美亚"
    for d in sorted(p for p in mdir.iterdir() if p.is_dir()) if mdir.is_dir() else []:
        tsvs = sorted(d.glob("*.tsv"))
        if tsvs:
            names = "、".join(dict.fromkeys(t.stem.split("__", 1)[-1] for t in tsvs))
            lines.append(f"- {d.name}：先看 case/美亚/{d.name}/_概览.md（系统信息、分区、各类结果数量）；{len(tsvs)} 张表"
                         f"（文件名 = 插件__表名.tsv）：{names if len(names) <= 700 else names[:700] + '…'}")
            ov = d / "_概览.md"
            warn = [x for x in ov.read_text(encoding="utf-8", errors="replace").splitlines() if x.startswith("⚠")] \
                if ov.exists() else []
            if warn:
                lines.append("  " + warn[0].split("。")[0])
    return lines


# ---------------- 每块检材 ----------------
def index_rows():
    idx = CASE / "INDEX.md"
    rows = {}
    if not idx.exists():
        return rows
    for ln in idx.read_text(encoding="utf-8", errors="replace").splitlines():
        if ln.startswith("| ") and not ln.startswith("| 编号") and not ln.startswith("|---"):
            cells = [c.strip() for c in ln.strip("|").split("|")]
            if len(cells) >= 6:
                rows[cells[0]] = {"src": cells[1], "route": cells[2], "status": cells[3]}
    return rows


def facts_bullets(md: Path, n=9, section="摘要") -> list:
    if not md.exists():
        return []
    out, on = [], False
    for ln in md.read_text(encoding="utf-8", errors="replace").splitlines():
        if ln.startswith("## "):
            if on:
                break
            on = section in ln
            continue
        if on and ln.startswith("- "):
            out.append("  " + (ln if len(ln) <= 170 else ln[:170] + "…"))
    return out[:n]


def tsv_kv(p: Path, n=6) -> str:
    try:
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()[1: n + 1]
    except OSError:
        return ""
    return "；".join(" ".join(x.split("\t")[:2]) for x in lines if x.strip())


# 镜像里套着的镜像 / 容器（精武杯 2026 的笔记本里有安卓模拟器磁盘、模拟器 .ova、WSL 的 ext4.vhdx、
# VMware 虚拟机和快照内存、加密 .vhd——有几道题的线索在这一层；当时只提出了 WSL，模拟器和快照一直没打开）
NEST_RE = re.compile(r"\.(vhdx?|avhdx?|vmdk|vdi|qcow2?|hdd|hds|ova|ovf|vmx|vbox|vmsn|vmem|vmss|e01|ex01|l01|aff4?|dd|raw|img|"
                     r"iso|dmg|sparseimage|sparsebundle|hc|tc|bek|ab)$", re.I)
NEST_BIG = re.compile(r"\.(img|iso|dd|raw|dmg)$", re.I)       # 这些后缀小文件很多（图标、固件），≥50 MB 才算
NEST_TINY_OK = re.compile(r"\.(vmx|vbox|ovf|bek)$", re.I)      # 描述文件 / 恢复密钥，多小都列
NEST_NOISE = re.compile(r"^/(?:Windows|Program Files(?: \(x86\))?/(?:WSL|WindowsApps|Microsoft Office|VMware/[^/]+/[^/]*\.iso$|"
                        r"Oracle/VirtualBox/[^/]*\.iso$))|"
                        r"/WinSxS/|/DriverStore/|/\$Recycle\.Bin/.*\.(?:img|iso)$|/(?:usr|lib|opt|snap|boot)/", re.I)
NEST_KIND = [
    (re.compile(r"memu|microvirt|nox|bignox|ldplayer|leidian|雷电模拟|mumu|bluestacks|逍遥|夜神|genymotion|\.avd/|userdata-qemu|android", re.I), "安卓模拟器"),
    (re.compile(r"/wsl/|ext4\.vhdx|docker_data|docker-desktop|/lxss/", re.I), "WSL / Docker"),
    (re.compile(r"\.(vmsn|vmem|vmss)$", re.I), "虚拟机快照 / 内存（.vmem 就是那一刻的内存镜像）"),
    (re.compile(r"virtual machines|\.vmx$|\.vbox$|vmware|virtualbox|hyper-v|\.ova$|\.ovf$|\.vmdk$|\.vdi$|\.avhdx?$", re.I), "虚拟机"),
    (re.compile(r"\.(hc|tc|bek)$", re.I), "加密容器 / BitLocker 密钥"),
    (re.compile(r"\.ab$", re.I), "安卓备份"),
]


def nested_block(ft: Path, ev: str) -> list:
    """files.tsv 里找镜像里套着的镜像、虚拟机、模拟器、WSL、加密容器。里面的文件 files.tsv 看不到，得拷出来单独列。"""
    hits = {}
    try:
        with open(ft, encoding="utf-8", errors="replace") as fh:
            for ln in fh:
                if ln.startswith("#"):
                    continue
                c = ln.rstrip("\n").split("\t")
                if len(c) < 4 or c[2] != "f" or not NEST_RE.search(c[1]) or NEST_NOISE.search(c[1]):
                    continue
                try:
                    size = int(c[3])
                except ValueError:
                    size = 0
                if not NEST_TINY_OK.search(c[1]) and size < (50 << 20 if NEST_BIG.search(c[1]) else 1 << 20):
                    continue
                kind = next((k for rx, k in NEST_KIND if rx.search(c[1])), "磁盘镜像 / 光盘 / 容器")
                hits.setdefault(kind, []).append((size, f"{c[0]}:{c[1]}"))
    except OSError:
        return []
    if not hits:
        return []
    out = [f"- ⚠ 镜像里还套着镜像 / 虚拟机 / 模拟器（files.tsv 只列到这些文件本身，里面的数据还没提取；题目问到模拟器里的 App、"
           f"WSL 里的服务、虚拟机快照、加密盘时从这里下手）："]
    n = 0
    for kind, rows in hits.items():
        rows.sort(key=lambda x: -x[0])
        shown = "；".join(f"{p}（{s / 2**20:,.0f} MB）" if s >= 1 << 20 else p for s, p in rows[:4])
        out.append(f"  {kind}：{shown}" + (f"；…共 {len(rows)} 个" if len(rows) > 4 else ""))
        n += 1
        if n >= 8:
            break
    out.append(f"  处理：`python tools/emu.py nested {ev}` 给出每项现成的拷贝命令（虚拟机先 `emu.py vmx` 看快照树，不用拷）；"
               f"或 `dx tools/fslist.py cp <镜像> \"fsN:/路径\" -o tmp/nested/`（虚拟机/快照把同目录的 .vmdk 链、.vmx、.vmsn/.vmem 一起拷）→ "
               f"`dx tools/fslist.py tmp/nested/<文件> --name {ev}-子名` 生成它自己的 files.tsv（dissect 直接认 vmdk/vhd/vhdx/vdi/qcow2/E01；"
               f".ova 是 tar，先 arclist 取出 vmdk）；.vmem 用 `python tools/mem.py tmp/nested/<x>.vmem --name {ev}-mem`；"
               f"BitLocker / LUKS 卷（这块镜像的，或 fslist 列套娃盘时头部标了 🔒 的）：材料里找到恢复密钥、口令或 .BEK 文件后，"
               f"自己 `dx tools/volkey.py add \"<值或 fsN:/路径/x.BEK>\" --where \"<出处>\" --image <编号>` 解开（只读，卷里的文件并进 files.tsv）；"
               f"VeraCrypt / TrueCrypt 容器（.hc/.tc）要口令，找到后请用户在取证软件里解密挂载。"
               f"要看快照里的运行状态、把系统盘跑起来：`/skill:nested-image`（先问用户）。")
    return out


OCR_PY = ROOT / "tools" / "paddleocr-mcp" / ".venv" / "Scripts" / "python.exe"


def ocr_autostart(notes: list):
    """图片 OCR 索引：有 files.tsv、还没认完的检材交给后台进程接着认（tools/ocr.py index --all --auto，马上返回；
    按 --stop 停着的不动）。进程没了、清单变了（volkey 解开加密卷）都在这里续上。"""
    if not OCR_PY.is_file():
        return
    try:
        r = subprocess.run([str(OCR_PY), "-I", "-X", "utf8", "tools/ocr.py", "index", "--all", "--auto"], cwd=str(ROOT),
                           env=ENV, capture_output=True, timeout=120)
        if r.returncode != 0:
            o = r.stdout.decode("utf-8", "replace").strip().splitlines()
            notes.append("图片 OCR 索引没开起来：" + (o[0] if o else f"退出码 {r.returncode}") + "（手动：ocr index --all）")
    except (OSError, subprocess.TimeoutExpired) as e:
        notes.append(f"图片 OCR 索引没开起来：{type(e).__name__}（手动：ocr index --all）")


def ocr_map_line(d: Path) -> list:
    try:
        import ocr  # noqa: PLC0415  tools/ocr.py：模块层只用标准库，Paddle 认图时才加载

        s = ocr.map_line(CASE, d.name)
    except Exception:  # noqa: BLE001
        return []
    return [s] if s else []


def evidence_block(d: Path, idx: dict) -> list:
    info = idx.get(d.name, {})
    route = info.get("route", "").split("；")[0]
    lines = [f"### {d.name}：{info.get('src', '')} → {route or '（不在 INDEX.md 里）'}"]
    for sub in ("win", "linux"):
        if (d / sub / "facts.md").exists():
            lines.append(f"- 一键提取：case/{d.name}/{sub}/facts.md 和 {sub}/*.tsv")
            lines += facts_bullets(d / sub / "facts.md", 12 if sub == "linux" else 9)  # 树莓派多了时钟、启动分区两行
    sm = d / "mem" / "summary.md"
    if sm.exists():
        lines.append(f"- 内存镜像：case/{d.name}/mem/summary.md（系统、进程树、网络、命令行、自启动）+ mem/*.tsv（每个插件一张表，cs 能搜）；"
                     f"再跑别的插件 `python tools/mem.py <镜像> --name {d.name} --run 插件名 参数…`，按进程搜字符串 `--find 词 [--pid N]`")
        try:
            txt = sm.read_text(encoding="utf-8", errors="replace")
        except OSError:
            txt = ""
        bad = re.search(r"^## 没有符号表\n(.+)$|^(认不出系统.+)$", txt, re.M)
        if bad:
            lines.append("  ⚠ 插件没跑成：" + (bad.group(1) or bad.group(2))[:200])
        lines += facts_bullets(sm, 6, "系统")
        ma = d / "mem" / "mem_addrs.tsv"
        if ma.exists():
            try:
                rows = [c for c in (ln.split("\t") for ln in ma.read_text(encoding="utf-8", errors="replace").splitlines()[1:])
                        if len(c) >= 6]
            except OSError:
                rows = []
            av = [c for c in rows if "只在杀毒软件特征库附近" in c[2]]
            rows = [c for c in rows if c not in av]
            only = [c for c in rows if "只以 base64" in c[2]]
            lines.append(f"- 内存里的虚拟币地址（整个镜像按字节扫，明文、UTF-16、base64 编码过的都认）：{len(rows)} 个 → "
                         f"case/{d.name}/mem/mem_addrs.txt"
                         + (f"；其中 {len(only)} 个只以 base64 编码存在内存里（cs 搜地址本身搜不到镜像原文）" if only else "")
                         + (f"；另有 {len(av)} 个只在杀毒软件特征库附近（病毒样本的地址，不是用户的），不算" if av else ""))
            for c in (only + [c for c in rows if c not in only])[:5]:
                lines.append(f"  {c[0]} {c[1]}［{c[2][:80]}］")
    leapps =sorted(d.glob("[ai]leapp-*/*_Output_*"))
    if leapps:
        lp = leapps[-1]
        tsvs = list((lp / "_TSV Exports").glob("*.tsv"))
        lines.append(f"- ALEAPP/iLEAPP：case/{lp.relative_to(CASE).as_posix()}/_TSV Exports/（{len(tsvs)} 张表，cs 能搜；"
                     f"汇总库 _lava_artifacts.db 用 sqlq.py）")
        osv = lp / "_TSV Exports" / "OS Version.tsv"
        if osv.exists():
            lines.append(f"  系统：{tsv_kv(osv)}")
        sim = lp / "_TSV Exports" / "siminfo.tsv"
        if sim.exists():
            kv = tsv_kv(sim, 2)
            if re.search(r"\d{6,}", kv):  # 只有真有 ICCID/IMSI/号码时才列
                lines.append(f"  SIM：{kv[:160]}")
        if tsvs:  # 表名全列太长（MAP 有字数上限），只列常考的，其余 cs 直接能搜
            hot = re.compile(r"whatsapp|wechat|telegram|\bline\b|sms|imessage|call|contact|address book|accounts?\b|wi-?fi|bluetooth|"
                             r"install|package|safari|chrome|browser|location|airdrop|keychain|\bsim|usage", re.I)
            ns = sorted(p.stem for p in tsvs)
            pick = [x for x in ns if hot.search(x)] or ns
            names = "、".join(pick)
            lines.append(f"  常考的表（共 {len(ns)} 张，全部用 ls 看）：{names if len(names) <= 200 else names[:200] + '…'}")
    if (d / "usb").is_dir():
        lines.append(f"- U 盘/SD 卡：case/{d.name}/usb/（mmls、fsstat、fls 全部和已删除）")
    if (d / "data.db").is_file():
        lines.append(f"- 数据表已转成 SQLite：case/{d.name}/data.db；每张表的列、中文注释、行数、样例在 case/{d.name}/tables.txt（cs 能搜）；"
                     f"统计一律写 SQL：`python tools/sqlq.py case/{d.name}/data.db \"SELECT …\"`（不手数、不用 grep 数行）")
        try:
            tt = (d / "tables.txt").read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            tt = []
        lines += ["  " + (x if len(x) <= 300 else x[:300] + "…") for x in tt if x.startswith(("共 ", "⚠ "))]
    ph = d / "ios_photos.txt"
    if ph.exists():
        try:
            summ = [x.strip() for x in ph.read_text(encoding="utf-8-sig", errors="replace").splitlines()
                    if x.startswith(("类型分布", "总数"))]
        except OSError:
            summ = []
        lines.append(f"- iPhone 相册：case/{d.name}/ios_photos.txt（汇总、编号断号）+ ios_photos.tsv（每张一行：类型、原始文件名、来源 App、"
                     f"编辑/隐藏/删除、GPS）")
        lines += ["  " + x[:220] for x in summ]
    wa = d / "whatsapp.txt"
    if wa.exists():
        try:
            tot = next((x.strip() for x in wa.read_text(encoding="utf-8", errors="replace").splitlines() if x.startswith("合计：")), "")
        except OSError:
            tot = ""
        lines.append(f"- WhatsApp：case/{d.name}/whatsapp.txt（账号、会话、群/社群、建群、成员进退、投票、通话、位置、文件）+ whatsapp_messages.tsv / "
                     f"whatsapp_members.tsv；读一个群 `python tools/wa.py case/{d.name} --chat 名称`" + (f"；{tot[:120]}" if tot else ""))
    ap = d / "ios_apps.txt"
    if ap.exists():
        try:
            na = sum(1 for x in ap.read_text(encoding="utf-8", errors="replace").splitlines() if x.startswith("## "))
        except OSError:
            na = 0
        lines.append(f"- App 版本/安装时间：case/{d.name}/ios_apps.txt（{na} 个第三方 App，每个值带出处；`python tools/iosapps.py case/{d.name} --app 名` 看全部）")
    acd = d / "appcrypt"
    if acd.is_dir():
        pkgs = sorted(x.name for x in acd.iterdir() if x.is_dir())
        if pkgs:
            lines.append(f"- App 自带加密已解（火眼/ALEAPP 不解析的第三方 App，密钥取自检材本身，cs 能搜）：case/{d.name}/appcrypt/")
            for pk in pkgs:
                bits = [f"{db.name[:-9]}（SQLCipher 已解明文，{db.name} 里是内容）" for db in sorted((acd / pk).glob("*.dump.tsv"))]
                if (acd / pk / "hawk.tsv").exists():
                    bits.append("Hawk/Conceal 配置已解（hawk.tsv）")
                if bits:
                    lines.append(f"  {pk}：" + "；".join(bits))
    ocd = d / "doccrypt"
    if ocd.is_dir():
        docs = sorted(x.name for x in ocd.rglob("*.txt"))
        if docs:
            lines.append(f"- 加密 Office 文档已解（用检材里现成的口令，cs 能搜内容）：case/{d.name}/doccrypt/")
            for t in docs:
                lines.append(f"  {t[:-4]}（明文在同目录，口令在 {t[:-4]}.key.txt）")
    dtf = d / "doctext.tsv"
    if dtf.is_file():
        rows = [r for r in dtf.read_text("utf-8", errors="replace").splitlines()[1:] if r.strip()]
        hid = [r for r in rows if r.split("\t")[3] not in ("0", "")]
        lines.append(f"- Office 文档正文/隐藏字：case/{d.name}/doctext.tsv（{len(rows)} 个文档，cs 能搜正文、批注、作者/时间）"
                     + (f"；**{len(hid)} 个有藏起来的字（白字/隐藏/极小字）**——出题人常把口令、答案藏这里，cs 搜「密码」「口令」直接命中" if hid else ""))
        for r in hid[:4]:
            c = r.split("\t")
            lines.append(f"  ⚠ {c[0]}：{c[4][:80]}")
    acd = d / "arccrypt"
    if acd.is_dir() and any(acd.iterdir()):
        names = sorted(x.name for x in acd.iterdir() if x.is_dir())
        lines.append(f"- 加密压缩包已解（用检材里现成的口令，解出的 Office 文档已过 doctext，cs 能搜）：case/{d.name}/arccrypt/"
                     + ("（" + "、".join(names[:6]) + "）" if names else ""))
    dsm = d / "drone" / "summary.md"
    if dsm.is_file():
        try:
            one = next((x[3:] for x in dsm.read_text("utf-8", errors="replace").splitlines()[:8] if x.startswith("一共：")), "")
        except OSError:
            one = ""
        lines.append(f"- 无人机：case/{d.name}/drone/summary.md（{one[:160]}）——每次飞行的时间、起飞点/Home 点、最远最高、机型和各个 SN、"
                     f"照片和视频字幕里的坐标都在里面；flights.tsv / track_N.tsv / media.tsv / srt.tsv 用 cs 能搜；"
                     f"某一刻飞机在哪：`python tools/drone.py <飞行记录> --at \"北京时间\"`，见 /skill:drone-exam")
    for w in sorted(d.glob("wim_*.txt")):
        if w.name.endswith("_text.txt"):
            continue
        lines.append(f"- 映像里面：case/{d.name}/{w.name}（{w.stem[4:]} 映像里的文件、小文本、常用命令在不在）+ {w.stem}.tsv；"
                     f"`dx tools/wim.py <镜像> \"fsN:/路径.wim\" --find 名/--cat 路径`")
    arcs = sorted(d.glob("arc_*.txt"))
    if arcs:
        enc = 0
        for x in arcs:
            try:
                enc += "⚠ 有加密成员" in x.read_text(encoding="utf-8", errors="replace")
            except OSError:
                pass
        names = "、".join(x.stem[4:] for x in arcs[:6]) + ("…" if len(arcs) > 6 else "")
        lines.append(f"- 压缩包里面：case/{d.name}/arc_*.txt / .tsv（{len(arcs)} 个包的成员清单，不解压{f'，{enc} 个有加密成员' if enc else ''}：{names}）；"
                     f"读成员 `dx tools/arclist.py <镜像> \"fsN:/路径\" --cat 成员`")
    ft = d / "files.tsv"
    if ft.exists():
        heads, n, trunc, locks = [], 0, False, []
        with open(ft, encoding="utf-8", errors="replace") as fh:
            for ln in fh:
                if ln.startswith("# fs"):
                    if "=" in ln:
                        heads.append(ln[2:].strip())
                elif ln.startswith(("# 🔒", "# 🔓")):  # BitLocker/LUKS 卷（tools/volkey.py）：锁着的给出怎么解
                    locks.append(ln[2:].strip())
                elif ln.startswith("# ⚠"):
                    trunc = True
                elif not ln.startswith("#"):
                    n += 1
        st = d / "smalltext.txt"
        nt = 0
        if st.exists():
            with open(st, encoding="utf-8", errors="replace") as fh:
                nt = sum(1 for ln in fh if ln.startswith("==== "))
        lines.append(f"- 全盘文件清单 case/{d.name}/files.tsv（{n} 条{'，⚠ 没列完' if trunc else ''}）；小文本全文 smalltext.txt（{nt} 个文件）")
        if heads:
            hs = "；".join(h if len(h) <= 120 else h[:120] + "…" for h in heads[:4])
            lines.append("  " + (hs if len(hs) <= 280 else hs[:280] + "…"))
        lines += ["  " + (x if len(x) <= 330 else x[:330] + "…") for x in locks[:4]]
        lines += ocr_map_line(d)
        lines += nested_block(ft, d.name)
    elif (d / "tree.txt").exists():
        lines.append(f"- 只有两层目录 case/{d.name}/tree.txt")
    return lines


# prep 不提取的单个文件（流量包、APK、程序、SQL 转储、表格）也要在地图里有一条：pi 才知道它在哪、先用什么读，
# fx / ask 按题干里的编号分题时也认得出它。{p} = 文件路径（正斜杠，bash 里直接用）。
FILE_HINTS = [
    ((".pcap", ".pcapng", ".cap"), "流量包",
     "`tshark -r \"{p}\" -q -z io,phs`（协议分布）、`-q -z conv,ip`（会话）、"
     "`-Y http.request -T fields -e frame.time -e ip.src -e http.host -e http.request.uri`；"
     "无线（802.11、EAPOL 握手、SSID）、HTTP 表单、DNS、TLS 见 `/skill:pcap-exam`"),
    ((".apk",), "安卓安装包",
     "`python tools/apkpack.py \"{p}\"`（打包平台、加固、版本、服务器地址、开源项目线索，约 3 秒）；"
     "thunder MCP 的 `apk_report`（应用名、包名、签名、权限）；读源码用 jadx MCP（先 `load_apk`），见 `/skill:apk-static`"),
    ((".exe", ".dll", ".sys", ".elf", ".so", ".bin"), "程序",
     "`dx tools/peinfo.py \"{p}\"`（编译时间、PDB、版本信息、壳、可疑导入、签名、overlay）；"
     "`python tools/ida.py \"{p}\" main|strings|imports|decomp 函数名`；`python tools/cryptoscan.py \"{p}\"`；"
     "见 `/skill:reverse-general`、`/skill:malware-triage`。安装、运行样本要先问用户"),
    ((".sql", ".xlsx", ".xlsm", ".csv", ".tsv"), "数据表",
     "先转成 SQLite：`dx tools/tab2db.py \"{p}\" --name {id}` → case/{id}/data.db + tables.txt（表、列、中文注释、行数、样例）；"
     "再 `python tools/sqlq.py case/{id}/data.db \"SELECT …\"` 统计，不手数、不用 grep 数行"),
    ((".xls",), "老格式 Excel 表",
     "openpyxl 读不了 .xls：请用户用 WPS/Excel 另存为 .xlsx，再 `dx tools/tab2db.py <新文件> --name {id}`"),
]


def file_block(eid: str, info: dict) -> list:
    src = info.get("src", "")
    p = Path(src)
    ext = p.suffix.lower()
    kind, how = "单个文件", "`file`、`xxd \"{p}\" | head`、`exiftool -a -G1 -s \"{p}\"` 先看是什么"
    for exts, k, h in FILE_HINTS:
        if ext in exts:
            kind, how = k, h
            break
    try:
        size = f"{p.stat().st_size / 1048576:.1f} MB" if p.is_file() else "目录" if p.is_dir() else "文件不在了"
    except OSError:
        size = "读不到"
    ps = src.replace("\\", "/")
    return [f"### {eid}：{src} → {kind}（{size}；prep 没提取，直接读原文件）", "- 怎么读：" + how.replace("{p}", ps).replace("{id}", eid)]


def addr_block() -> list:
    """case/ 全部结果（含刚收的火眼、美亚导出）里找虚拟币地址：tools/addrscan.py，十来秒。全文写 case/addrs.txt + addrs.tsv，
    地图里只放摘要和前几个地址"""
    tool = ROOT / "tools" / "addrscan.py"
    if not tool.is_file():
        return []
    try:
        r = subprocess.run([sys.executable, str(tool), "case", "--tsv", "case/addrs.tsv", "--max", "200"],
                           cwd=str(ROOT), env=ENV, capture_output=True, timeout=900)
    except (OSError, subprocess.TimeoutExpired) as e:
        return ["", f"### 虚拟币地址\n- tools/addrscan.py 没跑成：{e}"]
    text = r.stdout.decode("utf-8", "replace")
    (CASE / "addrs.txt").write_text(text, encoding="utf-8")
    rows, cur = [], None  # 每个地址：地址行 + 它的“检材”
    for x in text.splitlines():
        if re.match(r"^(EVM\(0x\)|BTC|TRON)  ", x):
            cur = [x, ""]
            rows.append(cur)
        elif cur and x.startswith("  检材："):
            cur[1] = x.strip()
    av = [r for r in rows if "只在杀毒软件特征库附近" in r[0]]  # Defender 特征库里病毒样本的地址：只报个数
    rows = [r for r in rows if r not in av]
    if not rows and not av:
        return ["", "### 虚拟币地址", "- case/ 里没有过了校验、或写在正文里的 ETH/TRON/BTC 地址（tools/addrscan.py 扫的；"
                "从镜像里拷出来的库、钱包文件可以再扫：`dx tools/addrscan.py tmp/目录`）"]
    head = text.splitlines()[0]
    return (["", "### 虚拟币地址（tools/addrscan.py 扫 case/ 的结果；出处和上下文见 case/addrs.txt，全表 case/addrs.tsv）", f"- {head}",
             "- 题干点名了检材（“根据计算机检材和内存检材”）就挑“检材”对得上的；别的检材里的只做旁证"]
            + [f"  {x}" + (f"  ← {k}" if k else "") for x, k in rows[:8]]
            + ([f"  …共 {len(rows)} 个，见 case/addrs.txt"] if len(rows) > 8 else [])
            + ([f"  另有 {len(av)} 个只在杀毒软件特征库附近（Defender 特征库里病毒样本的地址，不是用户的），在 case/addrs.txt 最后"] if av else []))


def splice_evidence(eid: str) -> bool:
    """只重写 MAP.md 里这一块检材的那一节（tools/volkey.py 解开加密卷、文件清单变了以后调），火眼/美亚那几节不动、不重新收割。
    MAP.md 里还没有这一节就不管（等下次整页 casemap.py）。"""
    mp, d = CASE / "MAP.md", CASE / eid
    if not mp.is_file() or not d.is_dir():
        return False
    lines = mp.read_text(encoding="utf-8", errors="replace").split("\n")
    head = f"### {eid}："
    i = next((k for k, x in enumerate(lines) if x.startswith(head)), None)
    if i is None:
        return False
    j = next((k for k in range(i + 1, len(lines)) if lines[k].startswith("### ")), len(lines))
    while j - 1 > i and lines[j - 1] == "":  # 节后的空行留给下一节
        j -= 1
    lines[i:j] = evidence_block(d, index_rows())
    tmp = mp.with_name(f"MAP.md.{os.getpid()}.tmp")
    tmp.write_text("\n".join(lines), encoding="utf-8")
    for _ in range(50):
        try:
            os.replace(tmp, mp)
            return True
        except PermissionError:  # 守卫正在读它
            time.sleep(0.2)
    os.replace(tmp, mp)
    return True


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-ges", action="store_true")
    ap.add_argument("--no-myos", action="store_true")
    ap.add_argument("--no-appcrypt", action="store_true", help="不在火眼挂载上解 App 自带加密")
    ap.add_argument("--no-ocr", action="store_true", help="不自动接着建图片 OCR 索引")
    ap.add_argument("--no-drone", action="store_true", help="不在火眼挂载上找无人机痕迹")
    a = ap.parse_args()
    CASE.mkdir(exist_ok=True)
    notes = []
    t0 = time.time()
    if not a.no_ocr:
        ocr_autostart(notes)
    mounts = [] if a.no_ges else harvest_ges(notes)
    if mounts and not a.no_appcrypt:
        harvest_appcrypt(mounts, notes)
        harvest_officecrypt(mounts, notes)
        harvest_doctext(mounts, notes)
        harvest_arccrypt(mounts, notes)
    if mounts and not a.no_drone:
        harvest_drone(mounts, notes)
    idx = index_rows()
    evs = sorted(d for d in CASE.iterdir() if d.is_dir() and d.name not in ("火眼", "美亚") and not d.name.startswith("."))
    out = [f"# 案件地图（casemap.py，{dt.datetime.now(BJ):%Y-%m-%d %H:%M} 北京时间）", ""]
    out.append("搜索：`cs 关键词 [词2…]` 一次搜遍下面所有结果（解析表、文件清单、小文本、火眼、美亚导出），"
               "`cs 词 -e 编号` 只搜一块检材，`cs 词 --raw` 再搜火眼挂载的原始文件内容。")
    out.append("取文件：`dx tools/fslist.py cat|cp <镜像> \"fs1:/路径\"`（路径照抄 files.tsv）；火眼挂载的分区是普通目录，可直接读。")
    out.append("")
    for d in evs:
        out += evidence_block(d, idx)
    have = {d.name for d in evs}
    for eid in sorted(e for e in idx if e not in have and idx[e].get("src")):
        out += file_block(eid, idx[eid])
    gdir = CASE / "火眼"
    if gdir.is_dir() and any(gdir.iterdir()):
        out += ["", "### 火眼证据分析（已解析，cs 能搜。下面每项是一个目录，表在 `case/火眼/<检材>/<项>/data.csv`；数字是行数）"]
        out += ges_summary(gdir)
        if mounts:
            out.append("- 火眼挂载的原始分区（只读，普通目录；分区号和 files.tsv 的 fsN 不是一回事，按顶层目录认）：")
            out += [f"  eid{e} {n}：{p}{peek_dir(p)}" for e, n, p in mounts]
        out.append("- 火眼里更细的数据（聊天正文等）：`ges ls /case/检材分析数据/`、`ges grep \"词\" --path /case/`；"
                   "别用 ges search（会让火眼把向量模型加载进显卡，和本机大模型抢显存）")
    if not a.no_myos:
        out += ["", "### 超级取证大师（美亚，电脑类检材的取证结果：TSV 在 case/美亚/，cs 能搜；中文表头，时间列标了时区）"]
        out += myos_block()
    out += addr_block()
    if notes:
        out += ["", "### 备注"] + [f"- {x}" for x in notes]
    text = "\n".join(out) + "\n"
    (CASE / "MAP.md").write_text(text, encoding="utf-8")
    print(text)
    print(f"[casemap] 写入 case/MAP.md（{len(text)} 字），用时 {time.time() - t0:.0f} 秒")
    return 0


if __name__ == "__main__":
    sys.exit(main())
