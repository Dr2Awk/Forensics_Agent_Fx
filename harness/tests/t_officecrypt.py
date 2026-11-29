"""officecrypt.py 单元测试：加密判定、OOXML 抽文本、候选口令凑取（含密码本表不在第一张的回归）。
跑：/c/ProgramData/miniconda3/python.exe -X utf8 -B harness/tests/t_officecrypt.py
解密要 WSL Kali 的 msoffcrypto-tool，这里不测（见工具里的实跑）。只用标准库。
"""
import importlib.util
import sqlite3
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
spec = importlib.util.spec_from_file_location("officecrypt", ROOT / "tools" / "officecrypt.py")
oc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(oc)

N = 0


def ok(cond, msg):
    global N
    N += 1
    if not cond:
        print(f"FAIL: {msg}")
        raise SystemExit(1)


SS_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"


# ---- 1. is_encrypted_office ------------------------------------------------
def test_is_encrypted():
    with tempfile.TemporaryDirectory(dir=str(ROOT / "tmp")) as td:
        tdp = Path(td)
        enc = tdp / "enc.xlsx"
        enc.write_bytes(oc.CFB_MAGIC + b"\x00" * 100 + "EncryptionInfo".encode("utf-16-le") + b"\x00" * 100)
        ok(oc.is_encrypted_office(enc), "CFB + EncryptionInfo 该判成加密 Office")
        plain = tdp / "plain.xlsx"
        with zipfile.ZipFile(plain, "w") as z:
            z.writestr("x.xml", "<a/>")
        ok(not oc.is_encrypted_office(plain), "普通 zip(xlsx) 不该判成加密")
        ole = tdp / "legacy.doc"
        ole.write_bytes(oc.CFB_MAGIC + b"\x00" * 500)  # OLE 但没加密
        ok(not oc.is_encrypted_office(ole), "没有 EncryptionInfo 的 OLE 不该判成加密")


# ---- 2. extract_text (xlsx + docx) -----------------------------------------
def make_xlsx(path, shared, rows):
    ss = f'<sst xmlns="{SS_NS}">' + "".join(f"<si><t>{s}</t></si>" for s in shared) + "</sst>"
    body = ""
    for r in rows:
        cells = ""
        for t, v in r:
            cells += f'<c t="{t}"><v>{v}</v></c>' if t else f"<c><v>{v}</v></c>"
        body += f"<row>{cells}</row>"
    sheet = f'<worksheet xmlns="{SS_NS}"><sheetData>{body}</sheetData></worksheet>'
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("xl/sharedStrings.xml", ss)
        z.writestr("xl/worksheets/sheet1.xml", sheet)
        z.writestr("xl/workbook.xml", f'<workbook xmlns="{SS_NS}"/>')


def test_extract_xlsx():
    with tempfile.TemporaryDirectory(dir=str(ROOT / "tmp")) as td:
        p = Path(td) / "a.xlsx"
        make_xlsx(p, ["金达欣", "姓名"], [[("s", 1), ("", 0)], [("s", 0), ("", 935629)]])
        dump = Path(td) / "a.txt"
        n = oc.extract_text(p, dump)
        txt = dump.read_text(encoding="utf-8")
        ok(n >= 2, "该抽出至少两行")
        ok("金达欣" in txt, "共享字符串该映射出来")
        ok("935629" in txt, "内联数字该抽出来")


def test_extract_docx():
    with tempfile.TemporaryDirectory(dir=str(ROOT / "tmp")) as td:
        p = Path(td) / "a.docx"
        doc = (f'<w:document xmlns:w="{W_NS}"><w:body><w:p><w:r><w:t>银行卡</w:t></w:r>'
               '<w:r><w:t>935629</w:t></w:r></w:p></w:body></w:document>')
        with zipfile.ZipFile(p, "w") as z:
            z.writestr("word/document.xml", doc)
        dump = Path(td) / "a.txt"
        oc.extract_text(p, dump)
        txt = dump.read_text(encoding="utf-8")
        ok("银行卡" in txt and "935629" in txt, "docx 的 <w:t> 文字该抽出来")


# ---- 3. _passwords_from_dbs：密码本表不在第一张（游标回归） ----------------
def test_pwdb_table_not_first():
    with tempfile.TemporaryDirectory(dir=str(ROOT / "tmp")) as td:
        root = Path(td)
        dbdir = root / "com.note.app" / "databases"
        dbdir.mkdir(parents=True)
        db = dbdir / "notes.db"
        con = sqlite3.connect(db)
        # 第一张表没有口令列；密码本表排在后面
        con.execute("CREATE TABLE AAA_first (id INTEGER, memo TEXT)")
        con.execute("INSERT INTO AAA_first VALUES (1, 'hi')")
        con.execute("CREATE TABLE PassWord (id INTEGER, NAME TEXT, PASSWORD TEXT)")
        con.execute("INSERT INTO PassWord VALUES (1, 'important1.xlsx', 'QWERT666')")
        con.execute("INSERT INTO PassWord VALUES (2, 'other', 'zzz111')")
        con.commit()
        con.close()
        strong, cands = oc._passwords_from_dbs(root, "important1.xlsx")
        allv = [v for v, _ in strong + cands]
        ok("QWERT666" in allv, "密码本表即使不在第一张，也该被扫到（游标回归）")
        ok("zzz111" in allv, "同一张表其它行的口令也该收")
        # 同名命中的（important1.xlsx 那一行）该进 strong
        ok("QWERT666" in [v for v, _ in strong], "同名文件那一行的口令该是强候选")
        ok("zzz111" not in [v for v, _ in strong], "没提到文件名的不该进强候选")


# ---- 4. gather_candidates：case 文本 + data_root 合并、去重、强候选在前 -----
def test_gather_merge_and_order():
    with tempfile.TemporaryDirectory(dir=str(ROOT / "tmp")) as td:
        root = Path(td)
        # case 文本：一张带口令列的 tsv
        img = "_t_oc_img"
        casedir = oc.CASE / img
        casedir.mkdir(parents=True, exist_ok=True)
        try:
            (casedir / "store.tsv").write_text("name\tpassword\nimportant1.xlsx\tFROMTSV1\nfoo\tFROMTSV2\n", encoding="utf-8")
            # data_root：密码本 db
            dbdir = root / "com.x" / "databases"
            dbdir.mkdir(parents=True)
            con = sqlite3.connect(dbdir / "p.db")
            con.execute("CREATE TABLE z (NAME TEXT, pwd TEXT)")
            con.execute("INSERT INTO z VALUES ('important1.xlsx','FROMDB1')")
            con.commit()
            con.close()
            cands = oc.gather_candidates(img, "important1.xlsx", data_root=root)
            vals = [v for v, _ in cands]
            ok("FROMTSV1" in vals and "FROMDB1" in vals, "case 文本和 DB 的候选都该收")
            # 强候选（同名命中）应排在非强候选 FROMTSV2 前面
            ok(vals.index("FROMTSV1") < vals.index("FROMTSV2"), "同名命中的强候选该排前面")
            # 去重：重复值只留一个
            ok(len(vals) == len(set(vals)), "候选该去重")
        finally:
            import shutil
            shutil.rmtree(casedir, ignore_errors=True)


for fn in (test_is_encrypted, test_extract_xlsx, test_extract_docx,
           test_pwdb_table_not_first, test_gather_merge_and_order):
    fn()
print(f"ok  officecrypt：{N} 项全过")
