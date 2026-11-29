#!/usr/bin/env python3
r"""officecrypt = 用材料里现成的口令打开加密的 Office 文档，再把内容抽成文本给 cs 搜。
口令只用材料里现成找到的（嫌疑人自己存的密码本、聊天里给的、别处出现过的），**不猜、不爆破**，符合 AGENTS.md。
解密引擎是 WSL Kali 的 msoffcrypto-tool（MS-OFFCRYPTO：加密的 docx/xlsx/pptx 和老版 doc/xls/ppt）。抽文本是纯标准库（解压 OOXML 读 XML）。

  python tools/officecrypt.py scan <检材名 | 目录> [--image 编号]
      发现：列出加密的 Office 文档（CFB 头 + EncryptionInfo），并提示口令可能的来源。

  python tools/officecrypt.py open <加密doc> (--password "<值>" | --keyfile <清单> | --from-case <编号>) [--image 编号] [--label 名]
      解密 + 抽文本。口令来源三选一：
        --password   直接给（值不回显）
        --keyfile    一个候选清单（每行一个），逐个试
        --from-case  从这块检材里凑候选（密码本表、口令列、同名文件那一行、hawk.tsv），逐个试
      解出的明文副本和文本转储放 case/<编号>/doccrypt/，sqlq/cs 能搜；口令值写进一个 .key.txt（取证结论，不回显）。

口令值和解出来的内容只落到 case/ 文件里，不回显到屏幕（回放测试完和 keys.tsv 一样清理）。
找不到口令：照 office-password 技能用 wp.py hold 登记等人工。
"""
import argparse
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CASE = ROOT / "case"
TOOLS = ROOT / "tools"
KALI = TOOLS / "bin" / "kali"
BASH = TOOLS / "PortableGit" / "bin" / "bash.exe"
CFB_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
# EncryptionInfo（UTF-16LE，CFB 目录里的流名）——有它基本就是加密的 Office
ENCINFO_U16 = "EncryptionInfo".encode("utf-16-le")
PW_COL_RE = re.compile(r"pass|pwd|密码|口令|secret|passphrase", re.I)
# 正文里写出来的口令（邮件、便签、聊天）："解压密码是258369"、"密码：abc123"、"password: xxx"。
# 值只收 ASCII（口令一般是 ASCII；限字符集免得把后面的中文也吞进来）。
PW_FREETEXT = re.compile(
    r"(?:解压|解压缩|压缩包?|登[录陆]|开机|启动|账[号户]|容器|钱包|备份|提取码)?\s*(?:的)?"
    r"(?:密码|口令|密钥|password|passwd|pwd|passphrase|pass\s*code|pin)\s*"
    r"(?:是|为|=|:|：)\s*[『「“\"'‘]?([A-Za-z0-9!@#%^&*._\-+]{3,64})", re.I)
OFFICE_EXT = {".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".docm", ".xlsm", ".pptm"}


def err(msg):
    print(msg, file=sys.stderr)


def _bash():
    if BASH.exists():
        return str(BASH)
    return shutil.which("bash") or "bash"


# ---------------------------------------------------------------- 路径解析
def mounts():
    out = {}
    mt = CASE / "火眼" / "mounts.tsv"
    if mt.exists():
        for ln in mt.read_text(encoding="utf-8", errors="replace").splitlines()[1:]:
            c = ln.split("\t")
            if len(c) >= 3 and c[2].strip():
                out[c[1].strip()] = c[2].strip()
    return out


def resolve_dir(arg):
    p = Path(arg)
    if p.exists():
        return p
    m = mounts().get(arg)
    return Path(m) if m and Path(m).exists() else None


def image_dir(image, label):
    d = CASE / (image or "_adhoc") / "doccrypt" / (label or "_misc")
    d.mkdir(parents=True, exist_ok=True)
    return d


# ---------------------------------------------------------------- 加密判定
def is_encrypted_office(path):
    try:
        with open(path, "rb") as f:
            head = f.read(8)
            if head != CFB_MAGIC:
                return False
            f.seek(0)
            blob = f.read(min(path.stat().st_size, 8 << 20))
    except OSError:
        return False
    return ENCINFO_U16 in blob


def cmd_scan(a):
    base = resolve_dir(a.target)
    if not base:
        err(f"找不到目录/检材：{a.target}")
        return 2
    found = []
    t0 = time.time()
    for dp, dns, fns in os.walk(base):
        if time.time() - t0 > 120:
            break
        for fn in fns:
            p = Path(dp) / fn
            ext = p.suffix.lower()
            # OLE 头的（老 Office 或加密的新 Office），或扩展名是 Office 的，都验一下
            if ext in OFFICE_EXT or ext == "":
                try:
                    if p.stat().st_size < 64 or p.stat().st_size > 200 << 20:
                        continue
                except OSError:
                    continue
                if is_encrypted_office(p):
                    found.append(p)
    print(f"扫描根：{base}")
    print(f"\n== 加密的 Office 文档 {len(found)} 个：")
    for p in found:
        try:
            rel = p.relative_to(base)
        except ValueError:
            rel = p
        print(f"  {rel}  ({p.stat().st_size:,} B)")
        print(f"     解：python tools/officecrypt.py open {_shq(str(p))} --from-case {a.image or '<编号>'}")
    if not found:
        print("（没发现加密的 Office 文档。）")
    print("\n口令通常是嫌疑人自己存的：密码本 App、便签、聊天记录、文件名同名的那条记录。--from-case 会从这块检材里凑这些候选。")
    return 0


def _shq(s):
    return '"' + s + '"' if (" " in s or "\\" in s) else s


# ---------------------------------------------------------------- 解密（kali msoffcrypto-tool）
def decrypt_office(enc, pw, out, staged=None):
    """返回 True/False。口令经 argv 原样传（kali 包装脚本 exec "$@" 不再拆词）。
    WSL 读不了火眼 FUSE 挂载（/mnt/c/hlnet 会 I/O error），所以先把源文件拷到真实 NTFS 路径再解。"""
    if out.exists():
        out.unlink()
    inp = staged or enc  # staged = 调用方已经拷到 tmp 的真实路径副本
    cmd = [_bash(), str(KALI), "msoffcrypto-tool", "-p", pw, str(inp), str(out)]
    try:
        subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                       errors="replace", timeout=120)
    except (OSError, subprocess.TimeoutExpired) as e:
        err(f"调 msoffcrypto-tool 出错：{e}")
        return False
    # 成功：输出文件存在且是 OOXML(PK) 或 OLE(老格式) 头
    if out.exists() and out.stat().st_size > 64:
        head = out.read_bytes()[:8]
        if head[:2] == b"PK" or head == CFB_MAGIC:
            return True
        out.unlink()
    return False


# ---------------------------------------------------------------- 抽文本（纯标准库）
def _xml_text(data, tag_localnames):
    """从一段 XML 里按标签本地名取所有文字，顺序保留。"""
    out = []
    try:
        root = ET.fromstring(data)
    except ET.ParseError:
        return out
    for el in root.iter():
        local = el.tag.rsplit("}", 1)[-1]
        if local in tag_localnames and el.text:
            out.append(el.text)
    return out


def extract_text(path, dumpfile):
    """把解出来的 Office 文档抽成文本写进 dumpfile，返回行数。只认 OOXML（zip）；老格式 OLE 返回 -1。"""
    ext = path.suffix.lower()
    if not zipfile.is_zipfile(path):
        return -1  # OLE/老格式，标准库抽不了
    lines = []
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        if ext in (".xlsx", ".xlsm") or any(n.startswith("xl/") for n in names):
            # sharedStrings + 每张表
            shared = []
            if "xl/sharedStrings.xml" in names:
                shared = _xml_text(z.read("xl/sharedStrings.xml"), {"t"})
            for n in sorted(x for x in names if re.match(r"xl/worksheets/sheet\d+\.xml$", x)):
                lines.append(f"## {n}")
                try:
                    root = ET.fromstring(z.read(n))
                except ET.ParseError:
                    continue
                for row in root.iter():
                    if row.tag.rsplit("}", 1)[-1] != "row":
                        continue
                    cells = []
                    for c in row:
                        if c.tag.rsplit("}", 1)[-1] != "c":
                            continue
                        t = c.get("t")
                        v = None
                        for ch in c:
                            lc = ch.tag.rsplit("}", 1)[-1]
                            if lc in ("v", "t") and ch.text is not None:
                                v = ch.text
                        if v is None:
                            cells.append("")
                        elif t == "s":
                            try:
                                cells.append(shared[int(v)])
                            except (ValueError, IndexError):
                                cells.append(v)
                        else:
                            cells.append(v)
                    if any(x.strip() for x in cells):
                        lines.append("\t".join(cells))
        elif ext in (".docx", ".docm") or "word/document.xml" in names:
            for n in sorted(x for x in names if re.match(r"word/(document|header\d*|footer\d*)\.xml$", x)):
                lines += _xml_text(z.read(n), {"t"})
        elif ext in (".pptx", ".pptm") or any(n.startswith("ppt/slides/") for n in names):
            for n in sorted(x for x in names if re.match(r"ppt/slides/slide\d+\.xml$", x)):
                lines.append(f"## {n}")
                lines += _xml_text(z.read(n), {"t"})
        else:
            for n in names:  # 兜底：所有 xml 的文字
                if n.endswith(".xml"):
                    lines += _xml_text(z.read(n), {"t"})
    dumpfile.write_text("\n".join(lines), encoding="utf-8")
    return len([x for x in lines if x and not x.startswith("## ")])


# ---------------------------------------------------------------- 凑候选口令
def _iter_case_text(image):
    base = CASE / image
    if not base.is_dir():
        return
    for dp, dns, fns in os.walk(base):
        dns[:] = [d for d in dns if d not in ("data", "media", "__pycache__")]
        for fn in fns:
            if Path(fn).suffix.lower() in (".tsv", ".csv", ".txt"):
                yield Path(dp) / fn


def android_data_root(base):
    """给扫描根（火眼挂载或提取文件夹），返回安卓 /data/data（底下是 <包名>/databases）。"""
    base = Path(base)
    for cand in (base / "data" / "data", base / "data", base):
        if cand.is_dir():
            try:
                if any((cand / d / "databases").is_dir() for d in os.listdir(cand)[:5000] if (cand / d).is_dir()):
                    return cand
            except OSError:
                pass
    return None


def freetext_passwords(image):
    """正文里明写出来的口令（邮件、便签、聊天）：'解压密码是258369'、'密码：abc'。返回 [(值, 来源)]。
    提到解压/压缩/容器/备份的排强候选，其余中等。"""
    strong, cands = [], []
    for f in _iter_case_text(image):
        try:
            txt = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for ln in txt.splitlines():
            for m in PW_FREETEXT.finditer(ln):
                v = m.group(1)
                ctx = ln[max(0, m.start() - 8):m.start()]
                (strong if re.search(r"解压|压缩|容器|备份|钱包|提取码", ctx + ln[m.start():m.end()]) else cands).append(
                    (v, f"{f.name}:正文"))
    return strong, cands


def gather_candidates(image, docname, data_root=None):
    """从这块检材里凑候选口令：① 同名文件那一行里的短 token；② 口令列的值；③ 正文里明写的口令；
    ④ hawk.tsv 的值；⑤ 密码本 DB 的口令列。data_root 给安卓 /data/data 目录（扫密码本 DB）；不给就按 image 从火眼挂载找。"""
    cands = []           # [(值, 来源)]，同名命中的排前面
    strong = []
    base = docname.lower()
    # ① / ② case 文本
    for f in _iter_case_text(image):
        try:
            txt = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        header = []
        for i, ln in enumerate(txt.splitlines()):
            cells = ln.split("\t")
            if i == 0 or ln.startswith("##"):
                header = cells
                continue
            low = ln.lower()
            name_hit = base in low
            for j, c in enumerate(cells):
                col = header[j] if j < len(header) else ""
                v = c.strip()
                if not v or len(v) > 64 or " " in v:
                    continue
                if PW_COL_RE.search(col):
                    (strong if name_hit else cands).append((v, f"{f.name}:{col}"))
                elif name_hit and 3 <= len(v) <= 32 and re.search(r"[^\w]|[A-Za-z].*\d|\d.*[A-Za-z]", v):
                    strong.append((v, f"{f.name}:同行"))
    # ④ 密码本 DB（data_root 没给就按 image 找火眼挂载）
    if data_root is None:
        mnt = mounts().get(image)
        data_root = android_data_root(mnt) if mnt else None
    if data_root:
        strong2, cands2 = _passwords_from_dbs(data_root, base)
        strong += strong2
        cands += cands2
    # ③ 正文里明写的口令
    fstrong, fcands = freetext_passwords(image)
    # 去重，强候选在前（同名命中 > 解压/容器类明写口令 > 其余）
    seen, out = set(), []
    for v, src in strong + fstrong + cands + fcands:
        if v not in seen:
            seen.add(v)
            out.append((v, src))
    return out


def _passwords_from_dbs(data, base, cap_dbs=400, secs=90):
    """扫 data(/data/data) 底下的 sqlite 库，找口令列（列名像 password/pwd/密码）的值；同名文件那一行的排前面。"""
    strong, cands = [], []
    data = Path(data)
    if not data.is_dir():
        return strong, cands
    t0, n = time.time(), 0
    for dbdir in data.glob("*/databases"):
        if time.time() - t0 > secs or n > cap_dbs:
            break
        for db in dbdir.iterdir():
            if not db.is_file() or db.name.endswith(("-wal", "-shm", "-journal", ".xml")):
                continue
            n += 1
            try:
                with open(db, "rb") as f:
                    if f.read(16) != b"SQLite format 3\x00":
                        continue  # 加密库/非库跳过
            except OSError:
                continue
            tmp = Path(tempfile.mkdtemp(prefix="oc_", dir=str(ROOT / "tmp"))) / db.name
            try:
                shutil.copy2(db, tmp)
                con = sqlite3.connect(f"file:{tmp.as_posix()}?mode=ro", uri=True)
                con.text_factory = lambda b: b.decode("utf-8", "replace")
                # 先把表名取全（别用同一个 cursor 边迭代边 execute，会把外层迭代清掉）
                tbls = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")]
                for tbl in tbls:
                    cols = [c[1] for c in con.execute(f'PRAGMA table_info("{tbl}")')]
                    pw_cols = [c for c in cols if PW_COL_RE.search(c)]
                    if not pw_cols:
                        continue
                    for row in con.execute(f'SELECT * FROM "{tbl}" LIMIT 2000'):
                        d = dict(zip(cols, row))
                        rowtext = " ".join(str(x) for x in row if x is not None).lower()
                        name_hit = base in rowtext
                        for pc in pw_cols:
                            v = d.get(pc)
                            if isinstance(v, str) and 1 <= len(v) <= 64 and " " not in v:
                                (strong if name_hit else cands).append((v, f"{db.name}:{tbl}.{pc}"))
                con.close()
            except (OSError, sqlite3.Error):
                pass
            finally:
                shutil.rmtree(tmp.parent, ignore_errors=True)
    return strong, cands


# ---------------------------------------------------------------- open
def cmd_open(a):
    doc = Path(a.target)
    if not doc.exists():
        err(f"找不到文档：{a.target}")
        return 2
    if not is_encrypted_office(doc):
        err(f"{doc.name} 不是加密的 Office 文档（CFB 头 + EncryptionInfo）。没加密就直接 unzip/openpyxl 读。")
        return 1
    # 口令候选
    cands = []
    if a.password:
        cands = [(a.password, "--password")]
    elif a.keyfile and Path(a.keyfile).exists():
        cands = [(k.strip(), "--keyfile") for k in Path(a.keyfile).read_text(encoding="utf-8").splitlines() if k.strip()]
    elif a.from_case:
        cands = gather_candidates(a.from_case, doc.name, (getattr(a, "data_root", "") or None))
        if len(cands) > 150:          # 同名命中的强候选在前，封顶别试太多
            cands = cands[:150]
        print(f"从检材 {a.from_case} 凑了 {len(cands)} 个候选口令（值不回显，同名命中的先试）。")
    if not cands:
        err("没有候选口令：--password \"<值>\" / --keyfile <清单> / --from-case <编号>。"
            "\n找不到口令就 `python tools/wp.py hold` 登记等人工（见 office-password 技能）。")
        return 1
    image = a.image or a.from_case or ""
    label = a.label or doc.stem
    tmp = Path(tempfile.mkdtemp(prefix="ocdec_", dir=str(ROOT / "tmp")))
    dec = tmp / doc.name
    staged = tmp / ("_enc_" + doc.name)   # WSL 读不了火眼挂载，先拷到真实路径
    shutil.copy2(doc, staged)
    hit = None
    for pw, src in cands:
        if decrypt_office(doc, pw, dec, staged=staged):
            hit = (pw, src)
            break
    if not hit:
        err(f"候选口令都打不开（试了 {len(cands)} 个）。口令可能不在这块检材里，或不是标准 MS-OFFCRYPTO 加密。"
            "\n登记等人工：python tools/wp.py hold --q <题号> --obj \"<检材:路径>\" --kind \"加密Office文档\" --clue \"<线索>\"")
        shutil.rmtree(tmp, ignore_errors=True)
        return 1
    pw, src = hit
    outdir = image_dir(image, label)
    final = outdir / doc.name
    shutil.copy2(dec, final)
    dump = outdir / (doc.name + ".txt")
    nrows = extract_text(final, dump)
    (outdir / (doc.name + ".key.txt")).write_text(
        f"文档\t{doc.name}\n打开口令\t{pw}\n口令来源\t{src}\n", encoding="utf-8")
    print(f"解开了（口令来源：{src}）。明文副本：{final}")
    if nrows >= 0:
        print(f"文本转储（cs 能搜）：{dump}（{nrows} 行）")
    else:
        print(f"老格式（OLE）文档，标准库抽不了文本；明文副本在 {final}，用 dx 的 openpyxl/其它工具读。")
    print(f"口令写进 {outdir / (doc.name + '.key.txt')}（取证结论，不回显）。")
    shutil.rmtree(tmp, ignore_errors=True)
    return 0


# ----------------------------------------------------------------
def cmd_auto(a):
    """一键：扫这块检材里的加密 Office 文档，逐个用 --from-case 凑的口令解。prep/casemap 调它。"""
    base = resolve_dir(a.target)
    if not base:
        err(f"找不到目录/检材：{a.target}")
        return 2
    # ev = 凑口令和搜 case 文本用的检材身份；image = 结果写哪里
    ev = a.target if (a.target in mounts() or (CASE / a.target).is_dir()) else a.image
    image = a.image or ev
    data_root = android_data_root(base)
    found = []
    t0 = time.time()
    for dp, dns, fns in os.walk(base):
        if time.time() - t0 > 120:
            break
        for fn in fns:
            if Path(fn).suffix.lower() in OFFICE_EXT:
                p = Path(dp) / fn
                try:
                    if 64 <= p.stat().st_size <= 200 << 20 and is_encrypted_office(p):
                        found.append(p)
                except OSError:
                    pass
    print(f"扫描根：{base}；加密 Office 文档 {len(found)} 个。")
    done = 0
    for p in found:
        if time.time() - t0 > a.secs:
            print(f"[时间到] 跳过 {p.name}")
            continue
        print(f"[open] {p.name}")
        if cmd_open(argparse.Namespace(target=str(p), password="", keyfile="", from_case=ev,
                                       image=image, label="", data_root=str(data_root) if data_root else "")) == 0:
            done += 1
    print(f"\n完成 {done}/{len(found)}。结果在 case/{image or '_adhoc'}/doccrypt/，cs 能搜。")
    return 0


def main():
    ap = argparse.ArgumentParser(description="用材料里现成的口令打开加密 Office 文档（不爆破）")
    sub = ap.add_subparsers(dest="cmd")
    p = sub.add_parser("scan", help="找加密的 Office 文档")
    p.add_argument("target", help="检材名（火眼挂载）或目录")
    p.add_argument("--image", default="")
    p = sub.add_parser("auto", help="扫 + 逐个用检材里凑的口令解")
    p.add_argument("target", help="检材名（火眼挂载）或目录")
    p.add_argument("--image", default="")
    p.add_argument("--secs", type=int, default=600, help="解密总时限（秒）")
    p = sub.add_parser("open", help="解密 + 抽文本")
    p.add_argument("target", help="加密 Office 文档路径")
    p.add_argument("--password", default="", help="口令（值不回显）")
    p.add_argument("--keyfile", default="", help="候选口令清单，逐个试")
    p.add_argument("--from-case", dest="from_case", default="", help="从这块检材凑候选口令")
    p.add_argument("--data-root", dest="data_root", default="", help="安卓 /data/data 目录（扫密码本 DB；不给按 --from-case 找火眼挂载）")
    p.add_argument("--image", default="", help="结果写 case/<编号>/doccrypt/（默认用 --from-case 的编号）")
    p.add_argument("--label", default="", help="子目录名（默认文档名）")
    a = ap.parse_args()
    if not a.cmd:
        ap.print_help()
        return 1
    return {"scan": cmd_scan, "auto": cmd_auto, "open": cmd_open}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main() or 0)
