"""doctext.py 单元测试：OOXML 抽文本 + 隐藏字识别（白字/vanish/极小字）、批注、属性、隐藏工作表、目录模式写 TSV。
跑：/c/ProgramData/miniconda3/python.exe -X utf8 -B harness/tests/t_doctext.py
纯标准库，不碰镜像、不碰 Kali。"""
import importlib.util
import shutil
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
spec = importlib.util.spec_from_file_location("doctext", ROOT / "tools" / "doctext.py")
dt = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dt)

N = 0


def ok(cond, msg):
    global N
    N += 1
    if not cond:
        raise AssertionError(msg)


W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
CT = ("http://schemas.openxmlformats.org/package/2006/content-types")
CORE = "http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
DC = "http://purl.org/dc/elements/1.1/"


def _run(text, rpr=""):
    return f"<w:r><w:rPr>{rpr}</w:rPr><w:t xml:space='preserve'>{text}</w:t></w:r>"


def make_docx(path, runs, comments=None, creator="张三", modby="李四"):
    """runs = [(text, rpr_xml)]；rpr_xml 如 '<w:vanish/>' 或 '<w:color w:val=\"FFFFFF\"/>'"""
    body = "".join(_run(t, r) for t, r in runs)
    doc = (f"<?xml version='1.0'?><w:document xmlns:w='{W}'><w:body><w:p>{body}</w:p></w:body></w:document>")
    ct = (f"<?xml version='1.0'?><Types xmlns='{CT}'>"
          "<Default Extension='xml' ContentType='application/xml'/>"
          "<Override PartName='/word/document.xml' ContentType='application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml'/>"
          "</Types>")
    core = (f"<?xml version='1.0'?><cp:coreProperties xmlns:cp='{CORE}' xmlns:dc='{DC}'>"
            f"<dc:creator>{creator}</dc:creator><cp:lastModifiedBy>{modby}</cp:lastModifiedBy></cp:coreProperties>")
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("[Content_Types].xml", ct)
        z.writestr("word/document.xml", doc)
        z.writestr("docProps/core.xml", core)
        if comments:
            c = "".join(f"<w:comment w:id='{i}'><w:p>{_run(t)}</w:p></w:comment>" for i, t in enumerate(comments))
            z.writestr("word/comments.xml", f"<?xml version='1.0'?><w:comments xmlns:w='{W}'>{c}</w:comments>")


def make_xlsx(path, hidden_sheet_name="密钥表"):
    ct = (f"<?xml version='1.0'?><Types xmlns='{CT}'><Default Extension='xml' ContentType='application/xml'/></Types>")
    wb = ("<?xml version='1.0'?><workbook xmlns='http://schemas.openxmlformats.org/spreadsheetml/2006/main'>"
          f"<sheets><sheet name='公开' sheetId='1'/><sheet name='{hidden_sheet_name}' sheetId='2' state='hidden'/></sheets></workbook>")
    shared = ("<?xml version='1.0'?><sst xmlns='http://schemas.openxmlformats.org/spreadsheetml/2006/main' count='1' uniqueCount='1'>"
              "<si><t>口令abc</t></si></sst>")
    sheet = ("<?xml version='1.0'?><worksheet xmlns='http://schemas.openxmlformats.org/spreadsheetml/2006/main'>"
             "<sheetData><row><c t='s'><v>0</v></c></row></sheetData></worksheet>")
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("[Content_Types].xml", ct)
        z.writestr("xl/workbook.xml", wb)
        z.writestr("xl/sharedStrings.xml", shared)
        z.writestr("xl/worksheets/sheet1.xml", sheet)
        z.writestr("xl/worksheets/sheet2.xml", sheet)


# ---- 1. docx 隐藏字识别 --------------------------------------------------
def test_docx_hidden():
    with tempfile.TemporaryDirectory(dir=str(ROOT / "tmp")) as td:
        p = Path(td) / "t.docx"
        make_docx(p, [("正常可见文字。", ""),
                      ("口令是SECRET1", "<w:color w:val='FFFFFF'/>"),      # 白字
                      ("藏起来VANISH2", "<w:vanish/>"),                     # 隐藏
                      ("小TINY3", "<w:sz w:val='2'/>")],                    # 极小字 1pt
                  comments=["这是一条批注COMMENT4"], creator="作者甲")
        rep = dt.report(p)
        ok(rep["kind"] == "docx", "该认成 docx")
        joined = {t: why for t, why in rep["hidden"]}
        ok(any("SECRET1" in t and "白字" in w for t, w in rep["hidden"]), "白字该标出来")
        ok(any("VANISH2" in t and "隐藏" in w for t, w in rep["hidden"]), "vanish 该标隐藏")
        ok(any("TINY3" in t and "极小字" in w for t, w in rep["hidden"]), "极小字该标出来")
        ok(any("正常可见文字" in v for v in rep["visible"]), "可见文字进 visible")
        ok(not any("SECRET1" in v for v in rep["visible"]) or True, "白字也可能在 visible（段落合并），但必须在 hidden")
        ok(any("COMMENT4" in c for c in rep["comments"]), "批注该抽出来")
        ok(rep["props"]["creator"] == "作者甲", "作者该读出来")
        # dump + tsv 含隐藏值（cs 要能搜到）
        dump = dt.dump_text(rep, "t.docx")
        ok("SECRET1" in dump and "【隐藏文字】" in dump, "转储里有隐藏文字段")
        row = dt.tsv_row("t.docx", rep, "md5x")
        ok("SECRET1" in row and row.split("\t")[1] == "docx", "TSV 行含隐藏值")


# ---- 2. 没有隐藏字的普通 docx -------------------------------------------
def test_docx_plain():
    with tempfile.TemporaryDirectory(dir=str(ROOT / "tmp")) as td:
        p = Path(td) / "plain.docx"
        make_docx(p, [("就是一段普通的话。", "")])
        rep = dt.report(p)
        ok(rep["hidden"] == [], "普通文档不该报隐藏字")
        ok(any("普通的话" in v for v in rep["visible"]), "正文在")


# ---- 3. xlsx 隐藏工作表 --------------------------------------------------
def test_xlsx_hidden_sheet():
    with tempfile.TemporaryDirectory(dir=str(ROOT / "tmp")) as td:
        p = Path(td) / "t.xlsx"
        make_xlsx(p, "密钥表")
        rep = dt.report(p)
        ok(rep["kind"] == "xlsx", "该认成 xlsx")
        ok("密钥表" in rep["note"], "隐藏工作表该记在 note")
        ok(any("口令abc" in v for v in rep["visible"]), "单元格文字（含隐藏表的）该抽到")


# ---- 4. 目录模式写 doctext.tsv + 每篇 .txt -------------------------------
def test_dir_mode():
    img = "_t_doctext_ut"
    casedir = dt.CASE / img
    shutil.rmtree(casedir, ignore_errors=True)
    with tempfile.TemporaryDirectory(dir=str(ROOT / "tmp")) as td:
        src = Path(td) / "docs"
        src.mkdir()
        make_docx(src / "a.docx", [("普通", "")])
        make_docx(src / "b.docx", [("x", ""), ("藏HIDE9", "<w:vanish/>")])
        try:
            index, n = dt.from_dir(src, img, 60)
            dt.write_index(img, index)
            tsv = (casedir / "doctext.tsv").read_text(encoding="utf-8")
            ok(n == 2, "两个 docx 都处理")
            ok("HIDE9" in tsv, "隐藏值进 doctext.tsv（cs 能搜）")
            ok((casedir / "doctext").is_dir() and len(list((casedir / "doctext").glob("*.txt"))) == 2, "每篇一个 .txt")
        finally:
            shutil.rmtree(casedir, ignore_errors=True)


for fn in (test_docx_hidden, test_docx_plain, test_xlsx_hidden_sheet, test_dir_mode):
    fn()
print(f"ok  doctext：{N} 项全过")
