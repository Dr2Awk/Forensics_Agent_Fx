#!/usr/bin/env python3
r"""WIM / ESD 映像（WinPE 的 boot.wim、WEPE64.WIM，系统安装盘的 install.wim / install.esd）里面有什么。
files.tsv 只列到 .wim 文件本身，映像里的文件（PE 带的工具、别人放进去的文本）要用它看。
说“检材里没有某文件”之前，先查映像、压缩包、虚拟磁盘里面；问“PE/系统里能不能执行某命令”，以映像里实际有没有这个程序为准，别凭印象。

只读：WIM 先拷到 tmp/wim/，用 Windows 自带的 DISM 读（/Get-WimInfo 列映像、/List-Image 列文件；不超过 --apply-gb 的映像用
/Apply-Image 展开到 tmp/wim/… 拿到大小、时间和内容）。不挂载、不改系统。DISM 要管理员权限。

用法（工作区根目录，dx = 带 dissect 的 Python）：
  dx tools/wim.py <镜像> "fs1:/路径/x.wim"     汇总：映像信息、Windows 目录以外的文件、小文本内容、常用命令在不在（路径照抄 files.tsv）
  dx tools/wim.py <本地 x.wim / x.esd>
    --find 名称片段      清单里找文件（不区分大小写，可写多次）
    --ls "\Windows\System32"        列一个目录的直接子项
    --cat "\Program Files\a.txt"    打印映像里的一个文件（文本直接显示，二进制显示十六进制开头）
    --index N            只看第 N 个映像（默认全部）
    --name 编号          另存 case/<编号>/wim_<文件名>.tsv（每个文件一行）和 wim_<文件名>_text.txt（小文本全文），cs 能搜到；prep 自动调用
    --apply-gb 3         展开的大小上限（GB，按 DISM 报的映像大小）；更大的只列清单，--cat 时才展开
"""
import argparse
import datetime as dt
import hashlib
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
ROOT = Path(__file__).resolve().parent.parent
TMP = ROOT / "tmp" / "wim"
BJ = dt.timezone(dt.timedelta(hours=8))
TEXT_EXT = {".txt", ".ini", ".log", ".cfg", ".conf", ".bat", ".cmd", ".ps1", ".reg", ".xml", ".json", ".md", ".url", ".vbs",
            ".inf", ".csv", ".htm", ".html", ".js", ".py", ".sh", ".key", ".pem", ".lst", ".wcs", ".tag"}
# WinPE 的 PATH：X:\Windows\System32; X:\Windows; X:\Windows\System32\Wbem; X:\Windows\System32\WindowsPowerShell\v1.0
PATH_DIRS = ("\\windows\\system32\\", "\\windows\\", "\\windows\\system32\\wbem\\", "\\windows\\system32\\windowspowershell\\v1.0\\")
CMDS = ["cmd", "powershell", "pwsh", "eventvwr", "mmc", "hostname", "ipconfig", "ping", "net", "netsh", "nslookup", "arp", "route",
        "diskpart", "diskmgmt", "regedit", "reg", "notepad", "taskmgr", "tasklist", "taskkill", "wmic", "whoami", "systeminfo",
        "wpeutil", "wpeinit", "bcdedit", "bcdboot", "bootsect", "format", "chkdsk", "robocopy", "xcopy", "certutil", "curl",
        "explorer", "manage-bde", "dism", "shutdown", "sfc", "msiexec", "mstsc", "control", "compmgmt", "devmgmt", "services",
        "gpedit", "lusrmgr", "secpol", "cscript", "wscript", "msconfig", "calc", "mspaint"]
RUN_EXT = (".exe", ".com", ".msc", ".bat", ".cmd")


def bj(ts):
    try:
        return dt.datetime.fromtimestamp(float(ts), BJ).strftime("%Y-%m-%d %H:%M:%S") if ts else ""
    except (OverflowError, OSError, ValueError):
        return ""


def dism(args, timeout=1800):
    try:
        r = subprocess.run(["dism", "/English", *args], capture_output=True, timeout=timeout)
    except FileNotFoundError:
        return 9009, "找不到 dism.exe（只能在 Windows 上用）"
    except subprocess.TimeoutExpired:
        return -1, "DISM 超时"
    raw = r.stdout + r.stderr
    for enc in ("utf-8", "oem", "mbcs", "gbk"):
        try:
            out = raw.decode(enc)
            break
        except (UnicodeDecodeError, LookupError):
            continue
    else:
        out = raw.decode("utf-8", "replace")
    if "740" in out and ("elevat" in out.lower() or "提升" in out or "管理员" in out):
        out += ("\n（DISM 要管理员权限：在管理员终端里跑。没有管理员权限时改用 "
                "dx tools/arclist.py <镜像> \"fsN:/路径/x.wim\"：用 Bandizip 列出映像里的文件，--cat 读单个文件，不用管理员）")
    return r.returncode, out


def get_wim(src: str, spec: str | None):
    """返回 (本地 WIM 路径, 缓存目录, 说明)"""
    if spec:
        sys.path.insert(0, str(ROOT / "tools"))
        from fslist import resolve  # noqa: E402

        ent, local = resolve(src, spec)
        h = hashlib.md5(f"{Path(src).resolve()}|{spec}".encode("utf-8")).hexdigest()[:6]
        cache = TMP / f"{Path(src).stem}-{h}"
        cache.mkdir(parents=True, exist_ok=True)
        if local:
            return Path(local), cache, f"{local}"
        name = spec.rstrip("/").rsplit("/", 1)[-1]
        dst = cache / name
        try:
            size = ent.stat().st_size
        except Exception:  # noqa: BLE001
            size = -1
        if not (dst.is_file() and dst.stat().st_size == size):
            with ent.open() as fh, open(dst, "wb") as o:
                while True:
                    b = fh.read(1 << 22)
                    if not b:
                        break
                    o.write(b)
        return dst, cache, f"{src} → {spec}（拷到 {dst}，原件没动）"
    p = Path(src)
    cache = TMP / f"{p.stem}-{hashlib.md5(str(p.resolve()).encode('utf-8')).hexdigest()[:6]}"
    cache.mkdir(parents=True, exist_ok=True)
    return p, cache, str(p)


def wim_info(p: Path):
    rc, out = dism(["/Get-WimInfo", f"/WimFile:{p}"])
    imgs, cur = [], None
    for line in out.splitlines():
        m = re.match(r"\s*(Index|Name|Description|Size)\s*:\s*(.*)$", line)
        if not m:
            continue
        k, v = m.group(1), m.group(2).strip()
        if k == "Index":
            cur = {"Index": int(v)}
            imgs.append(cur)
        elif cur is not None:
            cur[k] = v
            if k == "Size":
                cur["bytes"] = int(re.sub(r"\D", "", v) or 0)
    return rc, out, imgs


def list_image(p: Path, idx: int, cache: Path):
    f = cache / f"{p.stem}-{idx}.list.txt"
    if f.is_file() and f.stat().st_mtime >= p.stat().st_mtime:
        txt = f.read_text("utf-8", errors="replace")
    else:
        rc, txt = dism(["/List-Image", f"/ImageFile:{p}", f"/Index:{idx}"])
        if rc != 0:
            return None, txt
        f.write_text(txt, "utf-8")
    return [x.rstrip() for x in txt.splitlines() if x.startswith("\\")], ""


def apply_image(p: Path, idx: int, cache: Path):
    """展开过的直接用（标记文件里记着目录）。DISM 会把映像里的权限一起还原，System32 下有的文件只有 TrustedInstaller 能删，
    所以旧目录删不干净时换一个新目录名，不往旧目录里覆盖"""
    mark = cache / f"{p.stem}-{idx}.applied"
    if mark.is_file():
        old = Path(mark.read_text("utf-8").strip() or "-")
        if cache.resolve() in old.resolve().parents:  # 只认、只删本缓存目录下的
            # 新旧看标记文件的时间：DISM 会把展开目录本身的修改时间还原成映像里的（常是几年前），拿它比会每次都重新展开、多留一份删不掉的目录
            if old.is_dir() and mark.stat().st_mtime >= p.stat().st_mtime:
                return old, ""
            shutil.rmtree(old, ignore_errors=True)
    d, n = cache / f"{p.stem}-{idx}", 2
    if d.exists():
        shutil.rmtree(d, ignore_errors=True)
    while d.exists():
        d, n = cache / f"{p.stem}-{idx}-{n}", n + 1
    d.mkdir(parents=True, exist_ok=True)
    rc, out = dism(["/Apply-Image", f"/ImageFile:{p}", f"/Index:{idx}", f"/ApplyDir:{d}"], timeout=3600)
    if rc != 0:
        return None, out
    mark.write_text(str(d), "utf-8")
    return d, ""


def walk(d: Path):
    """展开目录 → [(映像内路径 \\a\\b, 类型, 大小, 修改, 创建)]"""
    rows = []
    for dp, dns, fns in os.walk(d):
        rel = "\\" + os.path.relpath(dp, d).replace("/", "\\")
        rel = "\\" if rel == "\\." else rel + "\\"
        for n in sorted(dns):
            try:
                s = os.stat(os.path.join(dp, n), follow_symlinks=False)
                rows.append((rel + n + "\\", "d", 0, s.st_mtime, s.st_ctime))
            except OSError:
                rows.append((rel + n + "\\", "d", 0, 0, 0))
        for n in sorted(fns):
            try:
                s = os.stat(os.path.join(dp, n), follow_symlinks=False)
                rows.append((rel + n, "f", s.st_size, s.st_mtime, s.st_ctime))
            except OSError:
                rows.append((rel + n, "f", 0, 0, 0))
    return rows


def read_text(fp: Path, limit=1 << 20):
    data = fp.read_bytes()[:limit]
    head = data[:4096]
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        try:
            return data.decode("utf-16")
        except UnicodeDecodeError:
            pass
    if head.count(b"\x00") > max(2, len(head) // 50):
        return None
    for enc in ("utf-8-sig", "gbk"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", "replace")


def cmd_table(paths):
    low = {}
    for x in paths:
        if x.endswith("\\"):
            continue
        low.setdefault(x.rsplit("\\", 1)[-1].lower(), []).append(x)
    have, miss, off = [], [], []
    for c in CMDS:
        found = [x for e in RUN_EXT for x in low.get(c + e, [])]
        onpath = [x for x in found if x.lower().rsplit("\\", 1)[0] + "\\" in PATH_DIRS]
        if onpath:
            have.append(", ".join(sorted({x.rsplit("\\", 1)[-1] for x in onpath})))
        elif found:
            off.append(f"{c} → {found[0]}")
        else:
            miss.append(c)
    return have, miss, off


def summary(p, idx, info, rows, applied, out_tsv, out_txt):
    files = [r for r in rows if r[1] == "f"]
    dirs = [r for r in rows if r[1] == "d"]
    print(f"\n## 映像 {idx}：{info.get('Name', '')}（{info.get('Description', '')}，{info.get('Size', '')}）")
    print(f"- 文件 {len(files)} 个、目录 {len(dirs)} 个（{'已展开到 ' + str(applied) if applied else '只有 DISM 清单，没有大小和时间；要内容用 --cat'}）")
    top = sorted({r[0].split("\\")[1] for r in rows if r[0].count("\\") >= 2 or r[1] == "f"})
    print("- 顶层：" + "，".join(top[:40]))
    other = [r for r in files if not r[0].lower().startswith("\\windows\\")]
    print(f"- Windows 目录以外的文件 {len(other)} 个（PE 自带工具和别人放进去的东西都在这里；列前 150 个，按路径）：")
    for r in other[:150]:
        print(f"    {bj(r[3]) or '-':19}  {r[2]:>11}  {r[0]}")
    if len(other) > 150:
        print(f"    …其余 {len(other) - 150} 个用 --find / --ls 看" + ("，或看 TSV" if out_tsv else ""))
    if applied:
        recent = sorted(files, key=lambda r: -r[3])[:15]
        print("- 修改时间最新的 15 个文件（整个映像；后放进去的东西常在这里）：")
        for r in recent:
            print(f"    {bj(r[3])}  {r[2]:>11}  {r[0]}")
        texts = [r for r in other if Path(r[0]).suffix.lower() in TEXT_EXT and r[2] <= 16384]
        if texts:
            print(f"- 小文本内容（Windows 目录以外、≤16KB，{len(texts)} 个，每个最多显示 1500 字）：")
        for r in texts[:40]:
            t = read_text(applied / r[0].lstrip("\\"))
            if t is None:
                continue
            print(f"    ==== {r[0]}（{r[2]} B，修改 {bj(r[3])}）")
            for line in t[:1500].splitlines()[:40]:
                print("    | " + line)
    have, miss, off = cmd_table([r[0] for r in rows])
    print("- 命令在不在（只看映像里有没有这个程序；PE 的 PATH = System32、Windows、System32\\Wbem、System32\\WindowsPowerShell\\v1.0）：")
    print("    有：" + ("；".join(have) or "（无）"))
    print("    没有：" + ("，".join(miss) or "（无）"))
    if off:
        print("    不在 PATH 但映像里有（要写全路径或从菜单启动）：" + "；".join(off[:20]))
    print("    映像里没有这个程序的命令在这个环境里执行不了；有程序也可能缺依赖（例如 .msc 管理工具要 mmc.exe，有的程序要对应的服务或运行库），"
          "题目问“能否执行”时以清单为准，依赖写进口径。"
          "例外：cmd 的内置命令（dir、cd、echo、set、type、copy、del、move、ren、md、rd、cls、ver、vol、path、start 等）没有单独的程序，cmd.exe 在就能用。")
    if out_tsv:
        with open(out_tsv, "a", encoding="utf-8-sig", newline="") as fh:
            for r in rows:
                fh.write(f"{idx}\t{r[0]}\t{r[1]}\t{r[2]}\t{bj(r[3])}\t{bj(r[4])}\n")
    if out_txt and applied:
        total = 0
        with open(out_txt, "a", encoding="utf-8") as fh:
            for r in other:
                if Path(r[0]).suffix.lower() not in TEXT_EXT or r[2] > 65536 or total > (8 << 20):
                    continue
                t = read_text(applied / r[0].lstrip("\\"))
                if t is None:
                    continue
                fh.write(f"==== wim{idx}:{r[0]} | {r[2]} B | 修改 {bj(r[3])}\n{t}\n")
                total += len(t)


def main():
    ap = argparse.ArgumentParser(description="WIM/ESD 映像里有什么（DISM，只读）")
    ap.add_argument("src")
    ap.add_argument("spec", nargs="?")
    ap.add_argument("--find", action="append")
    ap.add_argument("--ls")
    ap.add_argument("--cat")
    ap.add_argument("--index", type=int)
    ap.add_argument("--name")
    ap.add_argument("--apply-gb", type=float, default=3.0)
    a = ap.parse_args()
    if not Path(a.src).exists():
        print(f"路径不存在：{a.src}")
        return 2
    p, cache, desc = get_wim(a.src, a.spec)
    rc, out, imgs = wim_info(p)
    if rc != 0 or not imgs:
        print(f"DISM 读不了 {p}：\n{out.strip()[-800:]}")
        print("别的办法（不用管理员）：dx tools/arclist.py <镜像> \"fsN:/路径/x.wim\"（或本地 .wim 文件）——Bandizip 列映像里的文件，"
              "--find 词 筛，--cat 路径 读单个文件。")
        return 1
    if a.index:
        imgs = [x for x in imgs if x["Index"] == a.index]
    out_tsv = out_txt = None
    if a.name:
        cd = ROOT / "case" / a.name
        cd.mkdir(parents=True, exist_ok=True)
        out_tsv, out_txt = cd / f"wim_{p.stem}.tsv", cd / f"wim_{p.stem}_text.txt"
        with open(out_tsv, "w", encoding="utf-8-sig", newline="") as fh:  # 第一行就是表头（cs 按第一行认列名），来源写在汇总 txt 里
            fh.write("映像\t映像内路径\t类型\t大小\t修改(北京时间)\t创建(北京时间)\n")
        out_txt.write_text(f"# {desc} 里的小文本（Windows 目录以外，≤64KB）\n", "utf-8")
    if not (a.find or a.ls or a.cat):
        print(f"# WIM 映像  {desc}")
        print("映像：" + "；".join(f"{x['Index']}. {x.get('Name', '')}（{x.get('Size', '')}）" for x in imgs))
    for info in imgs:
        idx = info["Index"]
        big = info.get("bytes", 0) > a.apply_gb * (1 << 30)
        applied = None
        if a.cat or not big:
            applied, err = apply_image(p, idx, cache)
            if err:
                print(f"（映像 {idx} 展开失败，只用清单：{err.strip()[-300:]}）")
        if applied:
            rows = walk(applied)
        else:
            items, err = list_image(p, idx, cache)
            if items is None:
                print(f"（映像 {idx} 列不出清单：{err.strip()[-300:]}）")
                continue
            rows = [(x, "d" if x.endswith("\\") else "f", 0, 0, 0) for x in items]
        if a.find:
            ks = [k.lower() for k in a.find]
            hit = [r for r in rows if any(k in r[0].lower() for k in ks)]
            print(f"\n# 映像 {idx}：含 {' / '.join(a.find)} 的 {len(hit)} 项")
            for r in hit[:300]:
                print(f"{r[1]}\t{r[2]}\t{bj(r[3])}\t{r[0]}")
        elif a.ls:
            base = "\\" + a.ls.strip("\\/").replace("/", "\\") + "\\" if a.ls.strip("\\/") else "\\"
            kids = [r for r in rows if r[0].lower().startswith(base.lower()) and r[0][len(base):].rstrip("\\").count("\\") == 0
                    and len(r[0]) > len(base)]
            print(f"\n# 映像 {idx}：{base}  {len(kids)} 项")
            for r in kids:
                print(f"{r[1]}\t{r[2]}\t{bj(r[3])}\t{r[0][len(base):]}")
        elif a.cat:
            if not applied:
                print(f"映像 {idx} 没展开，读不了内容")
                continue
            fp = applied / a.cat.strip("\\/").replace("/", "\\")
            if not fp.is_file():
                print(f"映像 {idx} 里没有 {a.cat}（用 --find 找找）")
                continue
            t = read_text(fp)
            print(f"\n# 映像 {idx}：{a.cat}（{fp.stat().st_size} 字节，修改 {bj(fp.stat().st_mtime)}）  本地副本：{fp}")
            if t is None:
                data = fp.read_bytes()[:256]
                for off in range(0, len(data), 16):
                    ch = data[off: off + 16]
                    print(f"{off:08x}  {ch.hex(' '):<48}  {''.join(chr(c) if 32 <= c < 127 else '.' for c in ch)}")
                print("二进制：要分析就用上面的本地副本（只读，别运行）")
            else:
                print(t)
        else:
            summary(p, idx, info, rows, applied, out_tsv, out_txt)
    if out_tsv:
        print(f"\n文件清单 → {out_tsv}；小文本全文 → {out_txt}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
