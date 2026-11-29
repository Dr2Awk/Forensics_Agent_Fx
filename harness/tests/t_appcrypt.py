"""appcrypt.py 单元测试：加密判定、发现、Conceal/Hawk 解密、SQLCipher 密钥候选抽取。
跑：/c/ProgramData/miniconda3/python.exe -X utf8 -B harness/tests/t_appcrypt.py
没有 cryptography 时自动换到 tools/pyx（带库）重跑。SQLCipher 库解密、jadx 要 WSL/Kali，这里不测（见工具里的实跑）。
"""
import base64
import importlib.util
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent

# 没 cryptography 就换到 pyx 重跑
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except Exception:
    pyx = ROOT / "tools" / "paddleocr-mcp" / ".venv" / "Scripts" / "python.exe"
    if pyx.exists() and os.environ.get("_AC_REEXEC") != "1":
        os.environ["_AC_REEXEC"] = "1"
        os.execv(str(pyx), [str(pyx), "-B", str(Path(__file__)), *sys.argv[1:]])
    print("跳过：没有 cryptography，也没有 pyx")
    sys.exit(0)

spec = importlib.util.spec_from_file_location("appcrypt", ROOT / "tools" / "appcrypt.py")
ac = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ac)

N = 0


def ok(cond, msg):
    global N
    N += 1
    if not cond:
        print(f"FAIL: {msg}")
        sys.exit(1)


# ---- 1. looks_encrypted_db --------------------------------------------------
def test_enc_detect():
    with tempfile.TemporaryDirectory(dir=str(ROOT / "tmp")) as td:
        tdp = Path(td)
        plain = tdp / "plain.db"
        plain.write_bytes(b"SQLite format 3\x00" + b"\x00" * 2000)
        ok(not ac.looks_encrypted_db(plain), "明文 SQLite 不该判成加密")
        enc = tdp / "enc.db"
        enc.write_bytes(bytes((i * 37 + 11) & 0xFF for i in range(2048)))  # 高熵头
        ok(ac.looks_encrypted_db(enc), "高熵头的库该判成加密")
        small = tdp / "small.xml"
        small.write_bytes(b"<map></map>")
        ok(not ac.looks_encrypted_db(small), "小 xml 不该判成加密库")
        zero = tdp / "zero.db"
        zero.write_bytes(b"\x00" * 1024)
        ok(not ac.looks_encrypted_db(zero), "全零不该判成加密")


# ---- 2. Hawk 格式判定 + detect ----------------------------------------------
def test_hawk_detect_and_scan():
    ok(ac.is_hawk_value("java.lang.String##0V@AQIyvJCPbg6w2hKI+KPvUaPjWTd7F3keK7n+GQ8e+gE="), "标准 Hawk 值该命中")
    ok(not ac.is_hawk_value("plain text value"), "普通文本不该命中")
    ok(not ac.is_hawk_value("just##no-at-sign"), "没有 @base64 不该命中")


# ---- 3. Conceal / Hawk 往返 -------------------------------------------------
def conceal_encrypt(key, entity, plaintext):
    """照 appcrypt 认的布局造一个 Conceal 密文：版本01 算法02 + IV(12) + GCM(密文+tag)，AAD=头+实体名。"""
    import os as _os
    iv = _os.urandom(12)
    hdr = bytes([1, 2])
    ct = AESGCM(key).encrypt(iv, plaintext.encode(), hdr + entity.encode())
    return base64.b64encode(hdr + iv + ct).decode()


def test_conceal_roundtrip():
    key = os.urandom(32)
    with tempfile.TemporaryDirectory(dir=str(ROOT / "tmp")) as td:
        prefs = Path(td) / "shared_prefs"
        prefs.mkdir()
        (prefs / "crypto.KEY_256.xml").write_text(
            f"<?xml version='1.0'?><map><string name=\"cipher_key\">{base64.b64encode(key).decode()}</string></map>",
            encoding="utf-8")
        secrets = {"MXT_PWD": "1596", "LOCK": "abcDEF", "NOTE": "你好世界"}
        rows = "".join(
            f'<string name="{k}">java.lang.String##0V@{conceal_encrypt(key, k, v)}</string>'
            for k, v in secrets.items())
        (prefs / "Hawk2.xml").write_text(f"<?xml version='1.0'?><map>{rows}</map>", encoding="utf-8")
        # detect 该把它当 Hawk 应用
        root = Path(td)
        (root / "com.test.app").mkdir()
        os.replace(prefs, root / "com.test.app" / "shared_prefs")
        enc_db, hawk_app = ac.detect(root)
        ok(len(hawk_app) == 1 and hawk_app[0][0] == "com.test.app", "detect 该找到 1 个 Hawk 应用")
        ok(hawk_app[0][2] == 3, "该数出 3 个加密项")
        # cmd_hawk 解出来写进 case/_t_appcrypt/
        img = "_t_appcrypt"
        import argparse
        ac.cmd_hawk(argparse.Namespace(target=str(root / "com.test.app" / "shared_prefs"),
                                       hawk="", image=img, pkg="com.test.app"))
        tsv = ROOT / "case" / img / "appcrypt" / "com.test.app" / "hawk.tsv"
        try:
            got = dict(ln.split("\t", 1) for ln in tsv.read_text(encoding="utf-8").splitlines()[1:] if "\t" in ln)
            ok(got.get("MXT_PWD") == "1596", "MXT_PWD 该解成 1596")
            ok(got.get("LOCK") == "abcDEF", "LOCK 该解成 abcDEF")
            ok(got.get("NOTE") == "你好世界", "中文该正确解码")
        finally:
            import shutil
            shutil.rmtree(ROOT / "case" / img, ignore_errors=True)


def test_conceal_wrong_key_fails():
    key, wrong = os.urandom(32), os.urandom(32)
    blob = conceal_encrypt(key, "X", "secret")
    ok(ac.conceal_decrypt(key, "X", blob) == b"secret", "对的密钥该解出来")
    ok(ac.conceal_decrypt(wrong, "X", blob) is None, "错的密钥该解不出（GCM tag 不过）")
    ok(ac.conceal_decrypt(key, "WRONG_ENTITY", blob) is None, "错的实体名（AAD）该解不出")


# ---- 4. SQLCipher 密钥候选抽取 ----------------------------------------------
def test_sqlcipher_key_candidates():
    with tempfile.TemporaryDirectory(dir=str(ROOT / "tmp")) as td:
        src = Path(td) / "sources" / "i2"
        src.mkdir(parents=True)
        # 仿 i2/a.java：Helper 子类，字段 a=库名、b=密钥
        (src / "a.java").write_text(
            "package i2;\n"
            "public class a extends net.sqlcipher.database.SQLiteOpenHelper {\n"
            '    public static java.lang.String a = "dingtong.db";\n'
            '    public static java.lang.String b = "@1@#!aajsk1*JKJ";\n'
            "    public static int c = 57;\n"
            "}\n", encoding="utf-8")
        # 无关类：有 net.sqlcipher 但不是 Helper，字段是个 url（不该当强候选）
        (src / "b.java").write_text(
            "package i2;\n"
            "public class b {\n"
            "    void x(android.content.Context c) { net.sqlcipher.database.SQLiteDatabase.loadLibs(c); }\n"
            '    String url = "https://example.com/api";\n'
            "}\n", encoding="utf-8")
        srcdir = Path(td) / "sources"
        hits = ac.find_sqlcipher_sources(srcdir)
        names = {j.name for j, _ in hits}
        ok("a.java" in names, "该把 Helper 子类 a.java 算进来")
        # 复刻 cmd_key 的候选逻辑：Helper（有字段==库名）里的其它字符串字段是强候选
        strong = []
        for j, t in hits:
            fields = ac.FIELD_DECL.findall(t)
            vals = {v for _, v in fields}
            is_helper = "dingtong.db" in vals
            for nm, val in fields:
                if val == "dingtong.db":
                    continue
                if is_helper and not val.startswith(("http", "/", "content://")):
                    strong.append(val)
        ok("@1@#!aajsk1*JKJ" in strong, "密钥该被选为强候选")
        ok("dingtong.db" not in strong, "库名本身不该当密钥")
        ok("https://example.com/api" not in strong, "url 不该当强候选")


for fn in (test_enc_detect, test_hawk_detect_and_scan, test_conceal_roundtrip,
           test_conceal_wrong_key_fails, test_sqlcipher_key_candidates):
    fn()
print(f"ok  appcrypt：{N} 项全过")
