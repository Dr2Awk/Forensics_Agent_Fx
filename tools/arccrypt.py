#!/usr/bin/env python3
r"""arccrypt = 用材料里现成的口令打开加密的压缩包（zip/rar/7z），解出来的内容喂给 cs（Office 文档再过一遍 doctext，
把藏起来的字也翻出来）。和 officecrypt 一个路子，只是对象换成压缩包。
口令只用材料里现成找到的——邮件/便签/聊天里明写的（"解压密码是258369"）、密码本、同名记录——**不猜、不爆破**，符合 AGENTS.md。
解压引擎是本机 Bandizip（bz.exe），zip 没有 bz 时退回标准库。分卷包会把同一套卷凑到一起再解；缺卷/另一套加密的卷解不出的成员照常报“要口令”。

  python tools/arccrypt.py scan <检材名 | 目录> [--image 编号]
      找有加密成员的压缩包，提示口令来源。
  python tools/arccrypt.py open <压缩包 | 镜像 "fsN:/路径"> (--password <值> | --keyfile <清单> | --from-case 编号) [--image 编号] [--label 名]
      用候选口令逐个试，解出来放 case/<编号>/arccrypt/<名>/；口令写进 .key.txt（值不回显）。
  python tools/arccrypt.py auto <检材名 | 目录 | 镜像> --image 编号 [--secs N]
      扫 + 逐个用检材里凑的口令解。prep/casemap 调它。

口令值不回显，只落到 case/<编号>/arccrypt/<名>/.key.txt。找不到就 wp.py hold 登记等人工（见 office-password 技能）。
"""
import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CASE = ROOT / "case"
TOOLS = ROOT / "tools"
PY = sys.executable
DX = TOOLS / "dissect-env" / "Scripts" / "python.exe"
sys.path.insert(0, str(TOOLS))
import arclist  # noqa: E402  open_src/sniff/stage/bz_run/rar_meta/list_bz/list_zip
import officecrypt as oc  # noqa: E402  gather_candidates/mounts/resolve_dir

OFFICE_EXT = {".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".pptm"}
ARC_EXT = re.compile(r"(?i)\.(zip|rar|r\d\d|7z|7z\.\d+|001|z\d\d)$|\.part\d+\.(rar|exe)$")


def err(msg):
    print(msg, file=sys.stderr)


# ---------------------------------------------------------------- 加密判定
def archive_encinfo(path: Path):
    """(格式, 有没有加密成员, 文件名是否也加密, 分卷信息)。只读头，不试口令。"""
    with open(path, "rb") as fh:
        kind = arclist.sniff(fh)
    if kind not in ("zip", "7z", "rar", "iso", "cab", "wim") and kind != "压缩流":
        return kind, False, False, None
    enc = hdr_enc = False
    meta = None
    if kind == "zip":
        import zipfile
        try:
            z = zipfile.ZipFile(path)
            enc = any((i.flag_bits & 1) or i.compress_type == 99 for i in z.infolist())
        except (zipfile.BadZipFile, OSError):
            pass
    elif kind == "rar":
        meta = arclist.rar_meta(path)
        if meta:
            enc = any(v["enc"] for v in meta.get("members", {}).values())
            hdr_enc = meta.get("hdr_enc", False)
    elif kind in ("7z", "cab", "iso", "wim") and arclist.BZ:
        rows = []
        fmt, e = arclist.list_bz(path, path.name, rows)
        if e == "要口令":
            hdr_enc = True
        else:
            enc = any(r[7] == "加密" for r in rows)
            # 7z 成员单独加密 bz 列不出标志：试探空口令解一个成员失败也算加密——从简，交给 open 实际试
    return kind, enc, hdr_enc, meta


# ---------------------------------------------------------------- 分卷：把同一套卷凑到一个目录
def split_siblings_from_image(img, spec, stem, limit_mb):
    """镜像里的分卷包：按 files.tsv 找同目录同名的其它卷，一起拷到一个 tmp 目录，返回第 1 卷的本地路径。"""
    m = re.match(r"(?i)(.*\.part)0*\d+(?:\(\d+\))?\.rar$", spec) or re.match(r"(?i)(.*?)\.(?:r\d\d|\d\d\d|z\d\d)$", spec)
    if not m:
        return None
    # 找这块镜像的 files.tsv（按来源匹配）
    base_prefix = m.group(1)
    ddir = spec.rsplit("/", 1)[0]
    vols = []
    for ft in CASE.glob("*/files.tsv"):
        head = ft.read_text("utf-8", errors="replace").splitlines()[:1]
        if not head or f"：{img}" not in head[0] and img not in head[0]:
            continue
        for line in ft.read_text("utf-8", errors="replace").splitlines():
            c = line.split("\t")
            if len(c) > 3 and c[2] == "f" and c[1].rsplit("/", 1)[0] == ddir \
                    and re.match(r"(?i)" + re.escape(base_prefix) + r"0*\d+(?:\(\d+\))?\.rar$", c[1]):
                vols.append((c[0], c[1], int(c[3]) if c[3].isdigit() else 0))
        break
    if not vols:
        return None
    d = ROOT / "tmp" / "arc" / ("split_" + re.sub(r"[^\w.\-]+", "_", stem)[:60])
    d.mkdir(parents=True, exist_ok=True)
    first = None
    for fsid, path, size in sorted(set(vols)):
        name = Path(path).name
        dst = d / name
        if not (dst.is_file() and dst.stat().st_size == size):
            r = subprocess.run([str(DX), str(TOOLS / "fslist.py"), "cp", img, f"{fsid}:{path}", "-o", str(d)],
                               capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)
            # fslist cp 落在 d/name
        if (d / name).is_file():
            if re.search(r"(?i)part0*1(?:\(1\))?\.rar$|\.part1\.rar$|\.rar$", name) and first is None:
                first = d / name
    if first is None:  # 取编号最小的那卷
        cand = sorted(d.glob("*"), key=lambda p: p.name)
        first = cand[0] if cand else None
    return first


# ---------------------------------------------------------------- 解压（bz / 标准库）
def list_members(path: Path):
    """返回 {成员名: 大小}（只要文件，不要目录），用来判断某个口令到底解出来没有。"""
    rows = []
    with open(path, "rb") as fh:
        kind = arclist.sniff(fh)
    try:
        if kind == "zip":
            arclist.list_zip(open(path, "rb"), path.name, rows)
        elif arclist.BZ:
            arclist.list_bz(path, path.name, rows)
    except Exception:
        pass
    return {r[1]: int(r[3] or 0) for r in rows if r[2] == "文件"}, kind


def bz_extract(path: Path, pw: str, out: Path) -> bool:
    out.mkdir(parents=True, exist_ok=True)
    args = ["x", "-y", "-aos", f"-o:{out}", str(path)]  # -aos: 跳过已存在，别卡在覆盖确认
    if pw:
        args.insert(1, f"-p:{pw}")
    arclist.bz_run(args, timeout=600)
    return any(out.rglob("*"))


def py_zip_extract(path: Path, pw: str, out: Path) -> bool:
    import zipfile
    out.mkdir(parents=True, exist_ok=True)
    try:
        z = zipfile.ZipFile(path)
        z.extractall(out, pwd=pw.encode() if pw else None)
        return True
    except (RuntimeError, zipfile.BadZipFile, OSError):
        return False


def extracted_ok(out: Path, expected: dict) -> int:
    """解出来的文件里，有几个大小和清单对得上（判断口令对不对；对分卷缺卷也稳）。"""
    got = {p.name: p.stat().st_size for p in out.rglob("*") if p.is_file()}
    hits = 0
    for name, size in expected.items():
        base = name.rsplit("/", 1)[-1]
        if base in got and (size == 0 or got[base] == size):
            hits += 1
    return hits if expected else len(got)


def try_open(path: Path, cands, kind, expected, secs=300):
    """逐个口令试，返回 (命中口令, 来源, 解出目录) 或 (None,None,None)。解出目录是 tmp，调用方再搬。"""
    t0 = time.time()
    use_bz = arclist.BZ and kind != "zip" or (kind == "zip" and arclist.BZ)
    for i, (pw, src) in enumerate(cands):
        if time.time() - t0 > secs:
            print(f"[时间到] 试了 {i} 个口令")
            break
        tmp = Path(tempfile.mkdtemp(prefix="ac_try_", dir=str(ROOT / "tmp")))
        ok = (bz_extract(path, pw, tmp) if use_bz else py_zip_extract(path, pw, tmp))
        if ok and extracted_ok(tmp, expected) > 0:
            return pw, src, tmp
        shutil.rmtree(tmp, ignore_errors=True)
    return None, None, None


# ---------------------------------------------------------------- doctext 回灌
def run_doctext(outdir: Path, image: str):
    """解出来的 Office 文档过一遍 doctext，隐藏字/批注进 cs。就地在 arccrypt 目录下建 doctext 子目录。"""
    docs = [p for p in outdir.rglob("*") if p.suffix.lower() in OFFICE_EXT and p.is_file()]
    if not docs or not (TOOLS / "doctext.py").is_file():
        return
    import doctext
    index = []
    for p in docs:
        rel = str(p.relative_to(outdir)).replace("\\", "/")
        rep = doctext.report(p)
        import hashlib
        try:
            md5 = hashlib.md5(p.read_bytes()).hexdigest()
        except OSError:
            md5 = ""
        index.append(doctext.tsv_row(rel, rep, md5))
        (outdir / (doctext._safe(rel) + ".doctext.txt")).write_text(doctext.dump_text(rep, rel), encoding="utf-8")
    (outdir / "doctext.tsv").write_text(doctext.TSV_HEAD + "\n" + "\n".join(index) + "\n", encoding="utf-8")
    hidden = sum(1 for r in index if r.split("\t")[3] not in ("0", ""))
    print(f"    解出的 Office 文档过了 doctext：{len(docs)} 个，{hidden} 个有隐藏文字/批注（cs 能搜）")


# ---------------------------------------------------------------- open
def cmd_open(a):
    spec = a.spec
    stem = Path((spec or a.target).replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]).name
    # 1) 定位压缩包本地路径
    if spec:  # 镜像里的包
        fh, label, local = arclist.open_src(a.target, spec)
        meta = None
        if spec.lower().endswith(".rar") or re.search(r"(?i)\.(r\d\d|part\d+\.rar)$", spec):
            # 先拷单卷看是不是分卷
            single = arclist.stage(fh, local, stem, a.stage_max)
            if isinstance(single, str):
                err(single)
                return 1
            meta = arclist.rar_meta(Path(single))
            if meta and meta.get("volume"):
                first = split_siblings_from_image(a.target, spec, stem, a.stage_max)
                path = first or Path(single)
            else:
                path = Path(single)
        else:
            staged = arclist.stage(fh, local, stem, a.stage_max)
            if isinstance(staged, str):
                err(staged)
                return 1
            path = Path(staged)
    else:
        path = Path(a.target)
        if not path.exists():
            err(f"找不到压缩包：{a.target}")
            return 2
    # 2) 确认确实加密
    kind, enc, hdr_enc, _ = archive_encinfo(path)
    expected, _ = list_members(path)
    if not enc and not hdr_enc:
        if expected:
            err(f"{path.name} 没有加密成员（直接 arclist.py --cat 读就行）。")
            return 1
    # 3) 候选口令
    if a.password:
        cands = [(a.password, "--password")]
    elif a.keyfile and Path(a.keyfile).exists():
        cands = [(k.strip(), "--keyfile") for k in Path(a.keyfile).read_text(encoding="utf-8").splitlines() if k.strip()]
    elif a.from_case:
        cands = oc.gather_candidates(a.from_case, stem)
        cands = cands[:150]
        print(f"从检材 {a.from_case} 凑了 {len(cands)} 个候选口令（值不回显，解压/容器类明写口令先试）。")
    else:
        err("没有候选口令：--password <值> / --keyfile <清单> / --from-case 编号。")
        return 1
    if not cands:
        err("没凑到候选口令。找不到就 wp.py hold 登记等人工（见 office-password 技能）。")
        return 1
    image = a.image or a.from_case or ""
    label = a.label or Path(stem).stem
    pw, src, tmp = try_open(path, cands, kind, expected, secs=a.secs)
    if not pw:
        hdr = "（文件名也加密了，整包要口令）" if hdr_enc else ""
        err(f"候选口令都没打开{hdr}（试了 {len(cands)} 个）。口令可能不在这块检材里，或分卷不全。"
            f"\n登记等人工：python tools/wp.py hold --q <题号> --obj \"<检材:{stem}>\" --kind \"加密压缩包\" --clue \"<线索>\"")
        return 1
    outdir = CASE / (image or "_adhoc") / "arccrypt" / arclist_safe(label)
    if outdir.exists():
        shutil.rmtree(outdir, ignore_errors=True)
    outdir.mkdir(parents=True, exist_ok=True)
    # 只搬完整解出来的成员（大小和清单对得上）；分卷缺卷解了一半的残文件不留（免得留下截断的 PE 之类）
    partial = 0
    for p in tmp.rglob("*"):
        if not p.is_file():
            continue
        exp = expected.get(p.name)
        if exp is None:
            exp = next((sz for nm, sz in expected.items() if nm.rsplit("/", 1)[-1] == p.name), None)
        if expected and exp not in (None, 0) and p.stat().st_size != exp:
            partial += 1
            continue
        rel = p.relative_to(tmp)
        (outdir / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(p, outdir / rel)
    shutil.rmtree(tmp, ignore_errors=True)
    nfiles = sum(1 for _ in outdir.rglob("*") if _.is_file())
    (outdir / "_arc.key.txt").write_text(f"压缩包\t{stem}\n口令\t{pw}\n口令来源\t{src}\n", encoding="utf-8")
    got = extracted_ok(outdir, expected)
    print(f"解开了（口令来源：{src}）。解出 {nfiles} 个完整文件 → {outdir.relative_to(ROOT).as_posix()}/"
          + (f"（清单 {len(expected)} 个成员里对上 {got} 个；另 {partial} 个只解出一半没留——分卷缺卷/另一套加密的成员解不出属正常）"
             if partial else ""))
    run_doctext(outdir, image)
    print(f"口令写进 {(outdir / '_arc.key.txt').relative_to(ROOT).as_posix()}（取证结论，不回显）。")
    return 0


def arclist_safe(s):
    return re.sub(r"[^\w.\-]+", "_", s).strip("_")[:120] or "_misc"


def encrypted_from_arc_tsv(image):
    """读 prep 的 nested_archives 写的 case/<编号>/arc_*.txt / .tsv，挑出有加密成员（或整包加密）的，返回它们的 fsN:/路径。
    这样不用把整盘压缩包重列一遍，正好只盯加密的。"""
    base = CASE / image
    out, seen = [], set()
    for txt in sorted(base.glob("arc_*.txt")):
        head = txt.read_text("utf-8", errors="replace").splitlines()[:6]
        if not head:
            continue
        m = re.search(r"→\s*(fs\d+:/.+?)（", head[0]) or re.search(r"(fs\d+:/\S+)", head[0])
        spec = m.group(1).strip() if m else None
        if not spec:
            continue
        blob = "\n".join(head)
        enc = ("成员单独加了密" in blob or "文件名也加密" in blob or "有加密成员" in blob)
        if not enc:
            tsv = txt.with_suffix(".tsv")
            if tsv.is_file():
                for ln in tsv.read_text("utf-8", errors="replace").splitlines()[1:]:
                    c = ln.split("\t")
                    if len(c) > 7 and c[7] == "加密":
                        enc = True
                        break
        # 分卷：只对第 1 卷下手（bz 从第 1 卷打开整套），别对每卷各试一遍
        if re.search(r"(?i)\.part0*[2-9]\.rar$|\.part\d{2,}\.rar$|\.(r\d\d|z\d\d|\d\d[2-9])$", spec):
            continue
        key = re.sub(r"(?i)\.part0*1(\(\d+\))?\.rar$|\.rar$|\.7z$|\.zip$", "", spec.rsplit("/", 1)[-1])
        if enc and (spec, key) and key not in seen:
            seen.add(key)
            out.append(spec)
    return out


# ---------------------------------------------------------------- scan
def cmd_scan(a):
    base = oc.resolve_dir(a.target)
    if not base:
        err(f"找不到目录/检材：{a.target}")
        return 2
    found, t0 = [], time.time()
    for dp, dns, fns in os.walk(base):
        if time.time() - t0 > 120:
            break
        for fn in fns:
            if not ARC_EXT.search(fn):
                continue
            p = Path(dp) / fn
            try:
                if not (64 <= p.stat().st_size <= 8 << 30):
                    continue
            except OSError:
                continue
            kind, enc, hdr_enc, _ = archive_encinfo(p)
            if enc or hdr_enc:
                found.append((p, kind, hdr_enc))
    print(f"扫描根：{base}\n\n== 有加密成员的压缩包 {len(found)} 个：")
    for p, kind, hdr in found:
        try:
            rel = p.relative_to(base)
        except ValueError:
            rel = p
        print(f"  {rel}  [{kind}{'，文件名也加密' if hdr else ''}]")
        print(f"     解：python tools/arccrypt.py open {oc._shq(str(p))} --from-case {a.image or '<编号>'}")
    if not found:
        print("（没发现加密的压缩包。）")
    print("\n口令通常是嫌疑人自己写的：邮件/便签/聊天里的“解压密码是…”、密码本、同名记录。--from-case 会从这块检材凑这些。")
    return 0


# ---------------------------------------------------------------- auto
def cmd_auto(a):
    base = oc.resolve_dir(a.target)
    if base and not base.is_dir():   # resolve_dir 对镜像文件也返回路径；只有真目录才走文件夹扫描
        base = None
    img_mode = not base and Path(a.target).suffix.lower() in (".e01", ".raw", ".dd", ".img", ".vhd", ".vhdx", ".vmdk")
    ev = a.target if (a.target in oc.mounts() or (CASE / a.target).is_dir()) else a.image
    image = a.image or ev
    found, t0 = [], time.time()
    if base:
        for dp, dns, fns in os.walk(base):
            if time.time() - t0 > 120:
                break
            for fn in fns:
                if not ARC_EXT.search(fn):
                    continue
                p = Path(dp) / fn
                try:
                    if not (64 <= p.stat().st_size <= 8 << 30):
                        continue
                except OSError:
                    continue
                kind, enc, hdr_enc, _ = archive_encinfo(p)
                if enc or hdr_enc:
                    found.append(str(p))
        print(f"扫描根：{base}；加密压缩包 {len(found)} 个。")
        targets = [(f, None) for f in found]
    elif img_mode and image:
        # prep 的 nested_archives 已经把各压缩包列过（arc_*.tsv 带“加密”列），直接挑有加密成员的，不用重列整盘
        specs = encrypted_from_arc_tsv(image)
        if specs:
            print(f"镜像 {a.target}：arc_*.tsv 里挑出 {len(specs)} 个有加密成员的压缩包。")
            targets = [(a.target, s) for s in specs]
        else:
            ft = CASE / image / "files.tsv"
            seen = set()
            if ft.is_file():
                for line in ft.read_text("utf-8", errors="replace").splitlines():
                    c = line.split("\t")
                    if len(c) > 3 and c[2] == "f" and ARC_EXT.search(c[1]) and c[3].isdigit() and 64 <= int(c[3]) <= 2 << 30:
                        b = (Path(c[1]).name.lower(), int(c[3]))
                        if b in seen:
                            continue
                        seen.add(b)
                        found.append((c[0], c[1]))
            found = found[:20]
            print(f"镜像 {a.target}：没有 arc_*.tsv，从 files.tsv 挑了 {len(found)} 个压缩包试（封顶 20）。")
            targets = [(a.target, f"{fsid}:{path}") for fsid, path in found]
    else:
        err(f"找不到目录/检材/镜像：{a.target}")
        return 2
    done = 0
    for tgt, spec in targets:
        if time.time() - t0 > a.secs:
            print("[时间到] 停")
            break
        name = (spec or tgt).rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
        print(f"[open] {name}")
        rc = cmd_open(argparse.Namespace(target=tgt, spec=spec, password="", keyfile="", from_case=ev or image,
                                         image=image, label="", stage_max=a.stage_max, secs=min(a.secs, 240)))
        if rc == 0:
            done += 1
    print(f"\n完成 {done}/{len(targets)}。结果在 case/{image or '_adhoc'}/arccrypt/，cs 能搜。")
    return 0


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd")
    p = sub.add_parser("scan", help="找有加密成员的压缩包")
    p.add_argument("target")
    p.add_argument("--image", default="")
    p = sub.add_parser("auto", help="扫 + 逐个用检材里凑的口令解")
    p.add_argument("target", help="检材名 / 目录 / 镜像")
    p.add_argument("--image", default="")
    p.add_argument("--secs", type=int, default=900)
    p.add_argument("--stage-max", type=int, default=2048)
    p = sub.add_parser("open", help="解一个压缩包")
    p.add_argument("target", help="压缩包路径，或镜像路径")
    p.add_argument("spec", nargs="?", help="镜像里的路径 fsN:/...")
    p.add_argument("--password", default="")
    p.add_argument("--keyfile", default="")
    p.add_argument("--from-case", dest="from_case", default="")
    p.add_argument("--image", default="")
    p.add_argument("--label", default="")
    p.add_argument("--secs", type=int, default=300)
    p.add_argument("--stage-max", type=int, default=2048)
    a = ap.parse_args()
    if not a.cmd:
        ap.print_help()
        return 1
    return {"scan": cmd_scan, "auto": cmd_auto, "open": cmd_open}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main() or 0)
