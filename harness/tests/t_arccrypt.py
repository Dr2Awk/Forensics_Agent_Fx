"""arccrypt.py 单元测试：加密判定、解出成员大小核对，以及（有 Bandizip 时）用检材里明写的口令真解一个加密 zip + doctext 回灌。
跑：/c/ProgramData/miniconda3/python.exe -X utf8 -B harness/tests/t_arccrypt.py
口令只来自合成的 smalltext（'解压密码是...'），不爆破。没有 bz.exe 时跳过真解部分。"""
import argparse
import importlib.util
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


ac = load("arccrypt")
N = 0


def ok(cond, msg):
    global N
    N += 1
    if not cond:
        raise AssertionError(msg)


W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
CT = "http://schemas.openxmlformats.org/package/2006/content-types"


def make_docx(path, visible, hidden):
    doc = (f"<?xml version='1.0'?><w:document xmlns:w='{W}'><w:body><w:p>"
           f"<w:r><w:rPr></w:rPr><w:t>{visible}</w:t></w:r>"
           f"<w:r><w:rPr><w:color w:val='FFFFFF'/></w:rPr><w:t>{hidden}</w:t></w:r>"
           "</w:p></w:body></w:document>")
    ct = (f"<?xml version='1.0'?><Types xmlns='{CT}'><Default Extension='xml' ContentType='application/xml'/>"
          "<Override PartName='/word/document.xml' ContentType='application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml'/></Types>")
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("[Content_Types].xml", ct)
        z.writestr("word/document.xml", doc)


# ---- 1. archive_encinfo：普通 zip vs 加密 zip -----------------------------
def test_encinfo():
    with tempfile.TemporaryDirectory(dir=str(ROOT / "tmp")) as td:
        td = Path(td)
        plain = td / "plain.zip"
        with zipfile.ZipFile(plain, "w") as z:
            z.writestr("a.txt", "hi")
        kind, enc, hdr, _ = ac.archive_encinfo(plain)
        ok(kind == "zip" and not enc and not hdr, "普通 zip 不该判成加密")
        if ac.arclist.BZ:
            encz = td / "enc.zip"
            (td / "f.txt").write_text("secret members", encoding="utf-8")
            subprocess.run([str(ac.arclist.BZ), "c", "-y", "-p:zoo999", "-fmt:zip", str(encz), str(td / "f.txt")],
                           capture_output=True)
            kind, enc, hdr, _ = ac.archive_encinfo(encz)
            ok(kind == "zip" and enc, "加密 zip 该判成有加密成员")


# ---- 2. extracted_ok：按清单大小判断解出来没有 --------------------------
def test_extracted_ok():
    with tempfile.TemporaryDirectory(dir=str(ROOT / "tmp")) as td:
        td = Path(td)
        (td / "a.txt").write_bytes(b"x" * 10)
        (td / "b.txt").write_bytes(b"y" * 3)
        ok(ac.extracted_ok(td, {"a.txt": 10, "b.txt": 5}) == 1, "只有 a 大小对得上")
        ok(ac.extracted_ok(td, {"dir/a.txt": 10}) == 1, "带路径的成员按 basename 对")
        ok(ac.extracted_ok(td, {}) == 2, "没清单时按解出文件数算")


# ---- 3. 真解一个加密 zip（要 bz）+ doctext 回灌 --------------------------
def test_open_real():
    if not ac.arclist.BZ:
        print("  （没有 bz.exe，跳过真解测试）")
        return
    img = "_t_arccrypt_ut"
    casedir = ac.CASE / img
    shutil.rmtree(casedir, ignore_errors=True)
    with tempfile.TemporaryDirectory(dir=str(ROOT / "tmp")) as td:
        td = Path(td)
        make_docx(td / "secret.docx", "公开正文", "口令藏这里HIDDENZZ")
        arc = td / "box.zip"
        subprocess.run([str(ac.arclist.BZ), "c", "-y", "-p:zoopw888", "-fmt:zip", str(arc), str(td / "secret.docx")],
                       capture_output=True)
        casedir.mkdir(parents=True, exist_ok=True)
        try:
            # 检材里明写口令
            (casedir / "smalltext.txt").write_text("用户邮件：解压密码是zoopw888，请查收。\n", encoding="utf-8")
            a = argparse.Namespace(target=str(arc), spec=None, password="", keyfile="", from_case=img,
                                   image=img, label="box", secs=120, stage_max=2048)
            rc = ac.cmd_open(a)
            ok(rc == 0, "该用检材里凑的口令解开")
            out = casedir / "arccrypt" / "box"
            ok((out / "secret.docx").is_file(), "解出了 docx")
            ok((out / "_arc.key.txt").is_file(), "写了 key.txt")
            dtsv = (out / "doctext.tsv").read_text(encoding="utf-8")
            ok("HIDDENZZ" in dtsv, "doctext 把解出文档的隐藏字翻出来了（cs 能搜）")
            # 口令不对（只给 --password 错的）该失败
            shutil.rmtree(out, ignore_errors=True)
            a2 = argparse.Namespace(target=str(arc), spec=None, password="wrongpw", keyfile="", from_case="",
                                    image=img, label="box", secs=60, stage_max=2048)
            ok(ac.cmd_open(a2) == 1, "错口令该解不开、返回 1")
        finally:
            shutil.rmtree(casedir, ignore_errors=True)


for fn in (test_encinfo, test_extracted_ok, test_open_real):
    fn()
print(f"ok  arccrypt：{N} 项全过")
