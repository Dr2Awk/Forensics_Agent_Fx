#!/usr/bin/env python3
r"""ALEAPP / iLEAPP 一键解析手机检材，结果落到 case/<名字>/，并给所有表格建索引。

用法（在工作区根目录运行）：
  python tools/leapp.py <检材> [--name VTM-1] [--ios | --android] [--out <输出根目录>]
  python tools/leapp.py --index <已有的 ALEAPP/iLEAPP 报告目录>        # 只重建索引、重看重点表

检材可以是：
  - 文件夹（逻辑提取解压后的目录；含 Manifest.db 的视为 iTunes 备份）
  - .zip / .tar / .tar.gz / .tgz 压缩包（逻辑提取包，直接读；装着 iTunes 备份的 zip 会先解压到 case/<名字>/itunes-extract/）
  - 磁盘镜像：.img .dd .bin .001 .E01 .Ex01 .vmdk .vhd(x) .qcow2 .dmg .L01 .ad1 …（原地只读）

输出：
  case/<名字>/<aleapp|ileapp>-<时间>/<报告>/       HTML、_TSV Exports/*.tsv、_lava_artifacts.db（全部工件一个库）
  case/<名字>/<aleapp|ileapp>-<时间>.log            运行日志
  <报告>/index.tsv                                  每张表一行：工件名、行数、列名、路径
  <报告>/data/                                      工具从检材里拷出的原始文件（mmssms.db 等），可直接 sqlq.py 查
注意：时间以表头/HTML 标注的时区为准：ALEAPP 默认 UTC；本脚本给 iLEAPP 传了 -tz Asia/Shanghai。换算用 python tools/ts.py。
"""
import csv
import re
import subprocess
import sys
import tarfile
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOLS = {
    "aleapp": ROOT / "tools" / "aleapp" / "aleapp.exe",
    "ileapp": ROOT / "tools" / "ileapp" / "ileapp.exe",
}
# 本案（美亚杯 2026 个人赛）重点：WiFi、短信、通知、浏览器、账号、通话、联系人、支付
KEY_RE = re.compile(r"wi-?fi|wlan|hotspot|ssid|sms|mms|imessage|message|notification|chrome|browser|safari|"
                    r"history|cookie|account|call|contact|address ?book|payment|wallet|bank|card|calendar", re.I)
PEEK_RE = re.compile(r"wi-?fi|wlan|hotspot", re.I)
csv.field_size_limit(1 << 30)


def detect_type(p: Path):
    """返回 (-t 参数, 平台猜测 'android'/'ios'/None)。zip-itunes 表示 zip 里装的是 iTunes 备份。"""
    if p.is_dir():
        if (p / "Manifest.db").exists() or (p / "Manifest.plist").exists():
            return ("itunes" if is_hashed_backup(p) else "fs"), "ios"
        names = " ".join(x.name for x in list(p.iterdir())[:200]).lower()
        if "private" in names or "mobile" in names:
            return "fs", "ios"
        return "fs", None
    n = p.name.lower()
    if n.endswith(".zip"):
        kind = "zip"
        try:
            with zipfile.ZipFile(p) as z:
                sample = " ".join(z.namelist()[:5000]).lower()
        except Exception:  # noqa: BLE001
            sample = ""
    elif n.endswith((".tar.gz", ".tgz")):
        kind, sample = "gz", ""
    elif n.endswith(".tar"):
        kind = "tar"
        try:
            with tarfile.open(p) as t:
                sample = " ".join(t.getnames()[:5000]).lower()
        except Exception:  # noqa: BLE001
            sample = ""
    elif n.endswith(".gz"):
        kind, sample = "gz", ""
    else:
        return "raw", None
    if "private/var/mobile" in sample:
        return kind, "ios"
    if "manifest.db" in sample:
        return ("zip-itunes" if kind == "zip" else kind), "ios"
    if "data/data/" in sample or "data/system/" in sample or "/data/media/" in sample:
        return kind, "android"
    return kind, None


def read_tsv(f: Path, max_rows=None):
    with open(f, encoding="utf-8-sig", errors="replace", newline="") as fh:
        r = csv.reader(fh, delimiter="\t")
        header = next(r, [])
        rows = []
        n = 0
        for row in r:
            n += 1
            if max_rows is None or len(rows) < max_rows:
                rows.append(row)
    return header, rows, n


def build_index(report: Path) -> Path:
    rows = []
    for f in sorted(report.rglob("*.tsv")):
        if f.name == "index.tsv" and f.parent == report:
            continue
        try:
            header, _, n = read_tsv(f, max_rows=0)
        except Exception as e:  # noqa: BLE001
            header, n = [f"<读失败 {type(e).__name__}>"], -1
        rows.append((f.stem, n, " | ".join(header)[:300], f.as_posix()))
    idx = report / "index.tsv"
    with open(idx, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, delimiter="\t")
        w.writerow(["artifact", "rows", "columns", "path"])
        w.writerows(rows)
    print(f"索引：{idx.as_posix()}（{len(rows)} 张表，{sum(max(0, r[1]) for r in rows)} 行）")
    for d in [report / "_lava_artifacts.db", report / "_Timeline" / "tl.db"]:
        if d.exists():
            print(f"汇总库：{d.as_posix()}  → python tools/sqlq.py \"{d.as_posix()}\" --tables")
    data = report / "data"
    if data.is_dir():
        files = [p for p in data.rglob("*") if p.is_file()]
        dbs = [p for p in files if p.suffix.lower() in (".db", ".sqlite", ".sqlite3") or p.name.endswith(".db-wal")]
        print(f"原始文件副本：{data.as_posix()}/（{len(files)} 个文件，其中数据库 {len(dbs)} 个；如 "
              + ", ".join(p.name for p in dbs[:6]) + "）")

    print("\n工件（行数 > 0；★ = 本案重点）：")
    shown = 0
    for name, n, cols, _ in rows:
        if n > 0 and shown < 120:
            star = "★" if KEY_RE.search(name) else " "
            print(f" {star}{n:6d}  {name}   [{cols[:90]}]")
            shown += 1
    empty = sum(1 for r in rows if r[1] == 0)
    if empty:
        print(f"  （另有 {empty} 张空表未列出）")

    peek = [(name, path) for name, n, _, path in rows if n > 0 and PEEK_RE.search(name)]
    if peek:
        print("\nWiFi 相关表（前 5 行，空字段省略）：")
        for name, path in peek[:6]:
            header, data_rows, n = read_tsv(Path(path), max_rows=5)
            print(f"  == {name}（{n} 行）")
            for row in data_rows:
                cells = [f"{h}={v.strip()}" for h, v in zip(header, row) if v.strip()]
                print("     " + "；".join(cells)[:300])
    print("\n下一步示例：")
    print(f"  awk -F'\\t' 'NR==1||/关键词/' \"{report.as_posix()}/_TSV Exports/<工件名>.tsv\" | head -50")
    print(f"  grep -ril \"关键词\" \"{report.as_posix()}/_TSV Exports\" | head")
    print("提醒：时间以表头/HTML 标注的时区为准（ALEAPP 默认 UTC；本脚本给 iLEAPP 传了 -tz Asia/Shanghai）；"
          "同一事实用两个工件或原始库互证一次即可。")
    return idx


def extract_itunes_zip(src: Path, base: Path) -> Path | None:
    dest = base / "itunes-extract"
    if not dest.exists():
        print(f"zip 里是 iTunes 备份，解压到 {dest.as_posix()} …", flush=True)
        dest.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(src) as z:
            z.extractall(dest)  # zipfile 会去掉 .. 和绝对路径
    hits = sorted(dest.rglob("Manifest.db")) or sorted(dest.rglob("Manifest.plist"))
    if not hits:
        return None, None
    folder = hits[0].parent
    return (folder, "itunes") if is_hashed_backup(folder) else (dest, "fs")


def is_hashed_backup(folder: Path) -> bool:
    """真正的 iTunes 备份：文件按 SHA1 存在 00..ff 两位十六进制子目录里。按路径展开的备份（var/mobile/…、xxxDomain 文件夹，
    UFADE 等工具的输出，常带 Manifest.db_DEC）不是，要当文件系统交给 iLEAPP（-t fs）。"""
    try:
        return any(d.is_dir() and re.fullmatch(r"[0-9a-f]{2}", d.name.lower()) for d in folder.iterdir())
    except OSError:
        return False


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    a = sys.argv[1:]
    if not a or a[0] in ("-h", "--help"):
        print(__doc__)
        return 1
    if a[0] == "--index":
        build_index(Path(a[1]))
        return 0

    def opt(flag, default=None):
        if flag in a:
            i = a.index(flag)
            v = a[i + 1]
            del a[i:i + 2]
            return v
        return default

    name = opt("--name")
    out_root = opt("--out")
    force_ios = "--ios" in a
    force_android = "--android" in a
    a = [x for x in a if x not in ("--ios", "--android")]
    src = Path(a[0])
    if not src.exists():
        print(f"找不到检材：{src}")
        return 2
    kind, plat = detect_type(src)
    if force_ios:
        plat = "ios"
    elif force_android:
        plat = "android"
    if plat is None:
        plat = "android"
        print("（没认出平台，按安卓处理；iOS 检材请加 --ios）")
    name = name or re.sub(r"[^\w\-.]+", "_", src.stem)[:40]
    base = Path(out_root) if out_root else ROOT / "case" / name
    base.mkdir(parents=True, exist_ok=True)
    if kind == "zip-itunes":
        folder, kind = extract_itunes_zip(src, base)
        if folder is None:
            print("zip 里没找到 Manifest.db / Manifest.plist")
            return 2
        src = folder
        if kind == "fs":
            print("这个备份已按路径展开（var/mobile/…、xxxDomain 文件夹），不是哈希文件名的 iTunes 备份 → 当文件系统交给 iLEAPP（-t fs）")
    if kind == "itunes":
        plist = src / "Manifest.plist"
        if plist.exists() and b"<key>IsEncrypted</key>\n\t<true/>" in plist.read_bytes().replace(b"\r", b""):
            print("注意：Manifest.plist 显示这是加密备份，iLEAPP 需要备份密码才能解析；没有密码就把情况报给人。")
    tool = "ileapp" if plat == "ios" else "aleapp"
    if kind == "itunes" and tool == "aleapp":
        print("iTunes 备份只能用 iLEAPP，已切换。")
        tool = "ileapp"
    exe = TOOLS[tool]
    if not exe.exists():
        print(f"没找到 {exe}")
        return 2
    stamp = time.strftime("%Y%m%d-%H%M%S")
    out = base / f"{tool}-{stamp}"
    out.mkdir(parents=True, exist_ok=True)
    log = base / f"{tool}-{stamp}.log"
    cmd = [str(exe), "-t", kind, "-i", str(src), "-o", str(out)]
    if tool == "ileapp":
        cmd += ["-tz", "Asia/Shanghai"]
    print(f"运行：{' '.join(cmd)}")
    print(f"日志：{log.as_posix()}（小检材一两分钟，大镜像几十分钟）", flush=True)
    t0 = time.time()
    with open(log, "w", encoding="utf-8", errors="replace") as fh:
        # stdin 给空：加密备份时 iLEAPP 会停下来问密码，不给 stdin 就会一直卡住
        p = subprocess.run(cmd, stdout=fh, stderr=subprocess.STDOUT, cwd=str(out), stdin=subprocess.DEVNULL)
    print(f"{tool} 退出码 {p.returncode}，用时 {time.time() - t0:.0f} 秒")
    try:
        tail = log.read_text(encoding="utf-8", errors="replace").splitlines()[-6:]
        print("日志末尾：\n  " + "\n  ".join(t[:200] for t in tail))
    except Exception:  # noqa: BLE001
        pass
    reports = [d for d in out.iterdir() if d.is_dir()]
    report = max(reports, key=lambda d: d.stat().st_mtime) if reports else out
    print(f"报告目录：{report.as_posix()}")
    if (report / "index.html").exists():
        print(f"HTML 报告（给人看）：{(report / 'index.html').as_posix()}")
    build_index(report)
    return 0 if p.returncode == 0 else p.returncode


if __name__ == "__main__":
    sys.exit(main())
