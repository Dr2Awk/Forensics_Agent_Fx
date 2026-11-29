#!/usr/bin/env python3
r"""doctext = 把 Office 文档（doc/docx/xls/xlsx/ppt/pptx）的文字抽出来给 cs 搜，**特别标出藏起来的文字**。
为什么要它：fslist 把 .docx/.xlsx 当二进制（在 BIN_EXT 里），文档正文从来进不了 smalltext，cs 搜不到。出题人常把口令、
坐标、答案用「白色字 / 隐藏字(w:vanish) / 极小字号」藏在文档里，或写在批注、文档属性里——这条 lane 专门把这些翻出来。
不解密、不爆破：只认没加密的文档（加密的走 officecrypt）。纯标准库解 OOXML(zip)；老 OLE 格式best-effort。

  python tools/doctext.py <检材名 | 目录 | 单个文档 | 镜像.E01> [--image 编号] [--secs N]
      检材名      火眼挂载（case/火眼/mounts.tsv 里的名字）
      目录        提取出来的文件夹
      单个文档    直接抽一个文件（不写 case，打印摘要）
      镜像.E01    读 case/<编号>/files.tsv 找 Office 文档，从镜像里拷出来抽（要 --image）
      --image 编号  结果写 case/<编号>/doctext/（每个文档一个 .txt）和 case/<编号>/doctext.tsv（索引，cs 能搜）

隐藏文字、批注、作者/时间都进 doctext.tsv 的列，cs 搜「密码」「口令」这类词时直接命中藏起来的内容。
文档正文是检材内容（和 smalltext、officecrypt 的文本转储一样），按原文写进 case/，不打码。
"""
import argparse
import datetime as dt
import hashlib
import os
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CASE = ROOT / "case"
TOOLS = ROOT / "tools"
KALI = TOOLS / "bin" / "kali"
BASH = TOOLS / "PortableGit" / "bin" / "bash.exe"
DX = TOOLS / "dissect-env" / "Scripts" / "python.exe"
W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
OFFICE_EXT = {".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".pptm"}
OOXML_EXT = {".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm"}
# 从镜像里拷哪些目录的文档（用户常放东西的地方）；程序自带的模板不碰
USER_HINT = re.compile(r"(?i)/(Desktop|Documents|Downloads|桌面|我的文档|下载|OneDrive|Public|Users/[^/]+/(?!AppData))")
SKIP_PATH = re.compile(r"(?i)/(Windows|Program Files|Program Files \(x86\)|ProgramData|WinSxS|AppData/Local/(Temp|Packages|Microsoft)|"
                       r"kingsoft/wps/addons|Microsoft Office/|/Templates/|/python\d)")
CFB_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
ENCINFO_U16 = "EncryptionInfo".encode("utf-16-le")
BJ = dt.timezone(dt.timedelta(hours=8))


def err(msg):
    print(msg, file=sys.stderr)


def _bash():
    return str(BASH) if BASH.exists() else "bash"


def mounts():
    out = {}
    mt = CASE / "火眼" / "mounts.tsv"
    if mt.exists():
        for ln in mt.read_text(encoding="utf-8", errors="replace").splitlines()[1:]:
            c = ln.split("\t")
            if len(c) >= 3 and c[2].strip():
                out[c[1].strip()] = c[2].strip()
    return out


def is_encrypted_office(path: Path) -> bool:
    try:
        with open(path, "rb") as f:
            if f.read(8) != CFB_MAGIC:
                return False
            return ENCINFO_U16 in f.read(min(path.stat().st_size, 8 << 20))
    except OSError:
        return False


# ---------------------------------------------------------------- OOXML 解析
def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _runs_docx(xml: bytes):
    """逐段逐 run 读 word/document.xml，返回 [(段文字, [(run文字, [隐藏原因...]) ...]) ...]"""
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return []
    paras = []
    for p in root.iter(f"{{{W}}}p"):
        runs = []
        for r in p.iter(f"{{{W}}}r"):
            t = "".join(x.text or "" for x in r.iter(f"{{{W}}}t"))
            if not t:
                continue
            why = []
            rpr = r.find(f"{{{W}}}rPr")
            if rpr is not None:
                v = rpr.find(f"{{{W}}}vanish")
                if v is not None and (v.get(f"{{{W}}}val") or "true") not in ("0", "false"):
                    why.append("隐藏")
                c = rpr.find(f"{{{W}}}color")
                if c is not None and (c.get(f"{{{W}}}val") or "").upper() in ("FFFFFF", "FEFEFE", "FDFDFD"):
                    why.append("白字")
                hl = rpr.find(f"{{{W}}}highlight")
                if hl is not None and (hl.get(f"{{{W}}}val") or "") == "white":
                    why.append("白底高亮")
                sz = rpr.find(f"{{{W}}}sz")
                if sz is not None and (sz.get(f"{{{W}}}val") or "99").isdigit() and int(sz.get(f"{{{W}}}val")) <= 4:
                    why.append("极小字")
            runs.append((t, why))
        if runs:
            paras.append(("".join(t for t, _ in runs), runs))
    return paras


def _xml_strings(data: bytes, tags=("t",)):
    out = []
    try:
        root = ET.fromstring(data)
    except ET.ParseError:
        return out
    for el in root.iter():
        if _local(el.tag) in tags and el.text:
            out.append(el.text)
    return out


def _props(z: zipfile.ZipFile):
    """docProps：作者、最后修改人、公司、创建/修改时间、自定义属性里的文字"""
    p = {"creator": "", "lastModifiedBy": "", "company": "", "created": "", "modified": "", "custom": []}
    tagmap = {"creator": "creator", "lastModifiedBy": "lastModifiedBy", "created": "created", "modified": "modified"}
    if "docProps/core.xml" in z.namelist():
        try:
            for el in ET.fromstring(z.read("docProps/core.xml")):
                lc = _local(el.tag)
                if lc in tagmap and el.text:
                    p[tagmap[lc]] = el.text.strip()
        except ET.ParseError:
            pass
    if "docProps/app.xml" in z.namelist():
        try:
            for el in ET.fromstring(z.read("docProps/app.xml")):
                if _local(el.tag) == "Company" and el.text:
                    p["company"] = el.text.strip()
        except ET.ParseError:
            pass
    if "docProps/custom.xml" in z.namelist():
        p["custom"] = [x for x in _xml_strings(z.read("docProps/custom.xml"), ("lpwstr", "i4", "bool", "filetime")) if x.strip()]
    return p


def report_ooxml(path: Path):
    """返回 dict：visible(文本行), hidden([(文字,原因)]), comments([..]), props, kind"""
    rep = {"kind": "", "visible": [], "hidden": [], "comments": [], "props": {}, "note": ""}
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        rep["props"] = _props(z)
        if "word/document.xml" in names:
            rep["kind"] = "docx"
            for n in sorted(x for x in names if re.match(r"word/(document|header\d*|footer\d*|footnotes|endnotes)\.xml$", x)):
                for text, runs in _runs_docx(z.read(n)):
                    if text.strip():
                        rep["visible"].append(text)
                    for t, why in runs:
                        if why and t.strip():
                            rep["hidden"].append((t, "/".join(dict.fromkeys(why))))
            for n in sorted(x for x in names if re.match(r"word/comments\.xml$", x)):
                rep["comments"] += [x for x in _xml_strings(z.read(n)) if x.strip()]
        elif any(n.startswith("xl/") for n in names):
            rep["kind"] = "xlsx"
            shared = _xml_strings(z.read("xl/sharedStrings.xml")) if "xl/sharedStrings.xml" in names else []
            hidden_sheets = set()
            if "xl/workbook.xml" in names:
                try:
                    for el in ET.fromstring(z.read("xl/workbook.xml")).iter():
                        if _local(el.tag) == "sheet" and (el.get("state") or "") in ("hidden", "veryHidden"):
                            hidden_sheets.add(el.get("name") or "?")
                except ET.ParseError:
                    pass
            if hidden_sheets:
                rep["note"] = "隐藏工作表：" + "、".join(sorted(hidden_sheets))
            for n in sorted(x for x in names if re.match(r"xl/worksheets/sheet\d+\.xml$", x)):
                cells = []
                try:
                    root = ET.fromstring(z.read(n))
                except ET.ParseError:
                    continue
                for c in root.iter():
                    if _local(c.tag) != "c":
                        continue
                    t = c.get("t")
                    v = next((ch.text for ch in c if _local(ch.tag) in ("v", "t") and ch.text is not None), None)
                    if v is None:
                        continue
                    if t == "s":
                        try:
                            v = shared[int(v)]
                        except (ValueError, IndexError):
                            pass
                    cells.append(str(v))
                if cells:
                    rep["visible"].append("\t".join(cells))
            for n in sorted(x for x in names if re.match(r"xl/(comments\d+|threadedComments/.*)\.xml$", x)):
                rep["comments"] += [x for x in _xml_strings(z.read(n), ("t", "text")) if x.strip()]
        elif any(n.startswith("ppt/slides/") for n in names):
            rep["kind"] = "pptx"
            for n in sorted(x for x in names if re.match(r"ppt/slides/slide\d+\.xml$", x)):
                rep["visible"] += [x for x in _xml_strings(z.read(n), ("t",)) if x.strip()]
            notes = [x for n in names if re.match(r"ppt/notesSlides/notesSlide\d+\.xml$", n)
                     for x in _xml_strings(z.read(n), ("t",)) if x.strip()]
            if notes:
                rep["comments"] += ["[备注] " + x for x in notes]
        else:
            rep["kind"] = "ooxml?"
            for n in names:
                if n.endswith(".xml"):
                    rep["visible"] += _xml_strings(z.read(n))
    return rep


def report_ole(path: Path):
    """老 OLE 格式（.doc/.xls/.ppt）：有 Kali 的 catdoc/xls2csv/catppt 就用，抽不了就标一下。隐藏字读不出。"""
    ext = path.suffix.lower()
    tool = {".doc": "catdoc", ".xls": "xls2csv", ".ppt": "catppt"}.get(ext)
    rep = {"kind": "ole-" + ext.lstrip("."), "visible": [], "hidden": [], "comments": [], "props": {}, "note": ""}
    if not tool or not BASH.exists():
        rep["note"] = "老 OLE 格式，没抽（装 Kali 的 catdoc 可抽；或看火眼/美亚解析）"
        return rep
    try:
        r = subprocess.run([_bash(), str(KALI), tool, str(path)], capture_output=True, timeout=60)
        txt = r.stdout.decode("utf-8", "replace") if r.returncode == 0 else ""
        rep["visible"] = [x for x in txt.splitlines() if x.strip()]
        if not rep["visible"]:
            rep["note"] = f"{tool} 没抽出文字（可能是加密或损坏）"
    except (OSError, subprocess.TimeoutExpired) as e:
        rep["note"] = f"{tool} 调不起来：{e}"
    return rep


def report(path: Path):
    if is_encrypted_office(path):
        return {"kind": "加密", "visible": [], "hidden": [], "comments": [], "props": {},
                "note": "加密的 Office 文档，走 officecrypt 解；这里不碰"}
    try:
        if zipfile.is_zipfile(path):
            return report_ooxml(path)
        return report_ole(path)
    except (zipfile.BadZipFile, OSError, KeyError) as e:
        return {"kind": "错误", "visible": [], "hidden": [], "comments": [], "props": {}, "note": f"读不了：{e}"}


# ---------------------------------------------------------------- 写 case
def _safe(relpath: str) -> str:
    return re.sub(r"[^\w.\-]+", "_", relpath).strip("_")[:120]


def dump_text(rep: dict, name: str) -> str:
    """一个文档的文本转储（给 cs 搜整篇正文）"""
    out = [f"# {name}  [{rep['kind']}]"]
    pr = rep.get("props") or {}
    meta = [f"{k}={pr[k]}" for k in ("creator", "lastModifiedBy", "company", "created", "modified") if pr.get(k)]
    if pr.get("custom"):
        meta.append("自定义属性=" + " | ".join(pr["custom"]))
    if meta:
        out.append("【属性】 " + "  ".join(meta))
    if rep.get("note"):
        out.append("【注】 " + rep["note"])
    if rep.get("hidden"):
        out.append("\n【隐藏文字】（白字/隐藏/极小字——出题人常把口令、答案藏这里）")
        for t, why in rep["hidden"]:
            out.append(f"  〔{why}〕{t}")
    if rep.get("comments"):
        out.append("\n【批注/备注】")
        out += ["  " + c for c in rep["comments"]]
    out.append("\n【正文】")
    out += rep.get("visible", [])
    return "\n".join(out) + "\n"


def tsv_row(name: str, rep: dict, md5: str) -> str:
    pr = rep.get("props") or {}
    hidden = " ¦ ".join(f"〔{why}〕{t}" for t, why in rep.get("hidden", []))
    vis = sum(len(x) for x in rep.get("visible", []))
    note = rep.get("note", "")
    if note and not hidden:
        hidden = note
    return "\t".join(str(x).replace("\t", " ").replace("\n", " ") for x in (
        name, rep.get("kind", ""), vis, len(rep.get("hidden", [])), hidden,
        len(rep.get("comments", [])), pr.get("creator", ""), pr.get("lastModifiedBy", ""),
        pr.get("created", ""), pr.get("modified", ""), md5))


TSV_HEAD = "文件\t格式\t可见字数\t隐藏条数\t隐藏文字/批注预览\t批注数\t作者\t最后修改人\t创建时间\t修改时间\tMD5"


def process_file(path: Path, rel: str, image: str, index: list, verbose=False) -> bool:
    try:
        md5 = hashlib.md5(path.read_bytes()).hexdigest()
    except OSError:
        return False
    rep = report(path)
    index.append(tsv_row(rel, rep, md5))
    if image:
        dd = CASE / image / "doctext"
        dd.mkdir(parents=True, exist_ok=True)
        (dd / (_safe(rel) + ".txt")).write_text(dump_text(rep, rel), encoding="utf-8")
    if verbose or rep.get("hidden"):
        n = len(rep.get("hidden", []))
        print(f"  {rel}  [{rep['kind']}]  可见 {sum(len(x) for x in rep.get('visible', []))} 字"
              + (f"  ⚠ 隐藏文字 {n} 条" if n else "") + (f"  {rep['note']}" if rep.get("note") else ""))
    return True


# ---------------------------------------------------------------- 输入模式
def from_dir(base: Path, image: str, secs: int):
    index, n, t0 = [], 0, dt.datetime.now()
    for dp, dns, fns in os.walk(base):
        dns[:] = [d for d in dns if d not in ("__pycache__",)]
        if (dt.datetime.now() - t0).total_seconds() > secs:
            print(f"[时间到 {secs}s] 停在 {n} 个")
            break
        for fn in fns:
            if Path(fn).suffix.lower() not in OFFICE_EXT:
                continue
            p = Path(dp) / fn
            try:
                if not (64 <= p.stat().st_size <= 100 << 20):
                    continue
            except OSError:
                continue
            rel = str(p.relative_to(base)).replace("\\", "/")
            if process_file(p, rel, image, index):
                n += 1
    return index, n


def image_source(image: str):
    """从 case/<编号>/files.tsv 第 1 行的“来源：...”读镜像路径"""
    ft = CASE / image / "files.tsv"
    if not ft.is_file():
        return None, None
    first = ft.read_text(encoding="utf-8", errors="replace").splitlines()[:1]
    m = re.search(r"来源：(.+?)\s*$", first[0]) if first else None
    img = m.group(1).strip() if m else None
    return (img if img and Path(img).exists() else None), ft


def from_image(image: str, secs: int):
    """读 files.tsv 找 Office 文档，从镜像里 fslist cp 出来抽。优先用户目录，封顶数量。"""
    img, ft = image_source(image)
    if not img:
        err(f"case/{image}/files.tsv 里读不到镜像来源；给镜像路径或目录吧。")
        return None, 0
    cands = []
    for line in ft.read_text("utf-8", errors="replace").splitlines():
        c = line.split("\t")
        if len(c) > 7 and c[2] == "f" and Path(c[1]).suffix.lower() in OFFICE_EXT and c[3].isdigit():
            size = int(c[3])
            if not (64 <= size <= 100 << 20) or SKIP_PATH.search(c[1]):
                continue
            cands.append((0 if USER_HINT.search(c[1]) else 1, c[0], c[1], size))
    cands.sort(key=lambda x: (x[0], x[2]))
    cands = cands[:200]
    print(f"镜像 {img}：files.tsv 里挑出 {len(cands)} 个 Office 文档（用户目录优先，封顶 200）")
    index, n, t0 = [], 0, dt.datetime.now()
    tmp = Path(tempfile.mkdtemp(prefix="doctext_", dir=str(ROOT / "tmp")))
    try:
        for _, fsid, path, size in cands:
            if (dt.datetime.now() - t0).total_seconds() > secs:
                print(f"[时间到 {secs}s] 停在 {n} 个")
                break
            dest = tmp / _safe(f"{fsid}_{Path(path).name}")
            r = subprocess.run([str(DX), str(TOOLS / "fslist.py"), "cp", str(img), f"{fsid}:{path}", "-o", str(dest.parent)],
                               capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
            got = dest.parent / Path(path).name
            if not got.is_file():
                continue
            if process_file(got, f"{fsid}:{path}", image, index):
                n += 1
            try:
                got.unlink()
            except OSError:
                pass
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)
    return index, n


def write_index(image: str, index: list):
    if not image:
        return
    out = CASE / image / "doctext.tsv"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(TSV_HEAD + "\n" + "\n".join(index) + "\n", encoding="utf-8")
    hidden = sum(1 for r in index if r.split("\t")[3] not in ("0", ""))
    print(f"\n已写 {out.relative_to(ROOT).as_posix()}（{len(index)} 个文档，{hidden} 个有隐藏文字/批注，cs 能搜）"
          + (f" 和 case/{image}/doctext/（每篇正文一个 .txt）" if index else ""))


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", help="检材名 / 目录 / 单个文档 / 镜像.E01")
    ap.add_argument("--image", default="", help="结果写 case/<编号>/doctext/ 和 doctext.tsv")
    ap.add_argument("--secs", type=int, default=600, help="总时限（秒）")
    a = ap.parse_args()
    p = Path(a.target)
    # 单个文档
    if p.is_file() and p.suffix.lower() in OFFICE_EXT:
        rep = report(p)
        if a.image:
            index = []
            process_file(p, p.name, a.image, index, verbose=True)
            write_index(a.image, index)
        else:
            print(dump_text(rep, p.name))
        return 0
    # 镜像
    if p.is_file() and p.suffix.lower() in (".e01", ".raw", ".dd", ".img", ".vhd", ".vhdx", ".vmdk"):
        if not a.image:
            err("镜像要配 --image 编号")
            return 2
        index, n = from_image(a.image, a.secs)
        if index is not None:
            write_index(a.image, index)
        return 0
    # 目录 / 检材名
    base = p if p.is_dir() else (Path(mounts().get(a.target, "")) if mounts().get(a.target) else None)
    ev = a.target if (a.target in mounts() or (CASE / a.target).is_dir()) else ""
    image = a.image or ev
    if base is None or not base.is_dir():
        # 检材名但没有火眼挂载：试从 case/<编号>/files.tsv 走镜像
        if image and (CASE / image / "files.tsv").is_file():
            index, n = from_image(image, a.secs)
            if index is not None:
                write_index(image, index)
            return 0
        err(f"找不到目录/检材/镜像：{a.target}")
        return 2
    index, n = from_dir(base, image, a.secs)
    write_index(image, index)
    return 0


if __name__ == "__main__":
    sys.exit(main() or 0)
