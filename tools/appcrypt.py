#!/usr/bin/env python3
r"""appcrypt = App 自带加密的取数通道：火眼 / ALEAPP 不解析的第三方 App，自己给数据库或配置加了密。
只用检材里现成的密钥（App 里写死的开库密钥、设备上的密钥文件），不猜口令、不爆破，符合 AGENTS.md。

  python tools/appcrypt.py scan <手机提取目录 | 检材名> [--image 编号]
      发现：列出 data/<包名>/databases 里是加密库、或 shared_prefs 里是 Hawk/Conceal 加密的 App。
      取证软件已解密的（微信/QQ/小红书等）会标出来，让你先用 case/火眼 的结果。

  python tools/appcrypt.py key <包名 | base.apk | classes.dex | jadx源码目录> [--db 库名]
      找密钥：反编译用到 SQLCipher 的 dex，列出开库处附近的密钥候选字符串（App 写死的 key）。
      只反编译引用了 net.sqlcipher 的 dex，几十秒。给 --db 库名可缩小范围。

  python tools/appcrypt.py db <加密库> --key "<值>" [--compat 3|4] [--rawkey] [--image 编号] [--pkg 包名]
      解库：用找到的密钥把 SQLCipher 库解成明文副本（compat 4→3 自动试），列出表名和行数。
      明文副本放 case/<编号>/appcrypt/<包名>/，sqlq.py 能直接读，cs 能搜到表里的内容。

  python tools/appcrypt.py hawk <crypto.KEY_256.xml | 包的shared_prefs目录> [Hawk2.xml] [--image 编号] [--pkg 包名]
      解配置：用设备上的 Conceal 密钥文件解 Hawk/Conceal 存的 shared_prefs（AES-GCM，tag 自校验布局）。
      结果写 case/<编号>/appcrypt/<包名>/hawk.tsv（name<TAB>明文），cs 能搜到。

路径：火眼挂载的数据目录在 case/火眼/mounts.tsv（检材名→<mount>\data）。scan 给检材名会自动查它。
密钥/口令值不回显到屏幕；解出来的内容只落到 case/ 文件里（回放测试完和 keys.tsv 一样清理）。
"""
import argparse
import base64
import binascii
import os
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CASE = ROOT / "case"
TOOLS = ROOT / "tools"
PYX = TOOLS / "paddleocr-mcp" / ".venv" / "Scripts" / "python.exe"   # 带 cryptography 的解释器
KALI = TOOLS / "bin" / "kali"                                        # bash 脚本：WSL Kali 里的 jadx/sqlcipher
BASH = TOOLS / "PortableGit" / "bin" / "bash.exe"                    # 从 Windows Python 调 kali 包装脚本


def _bash():
    if BASH.exists():
        return str(BASH)
    import shutil as _sh
    return _sh.which("bash") or "bash"


def wsl_path(p):
    """D:\\x 或 D:/x → /mnt/d/x（给 stdin 里的 SQL 用；kali 包装脚本只转 argv，不转 stdin）。"""
    s = str(Path(p).resolve()).replace("\\", "/")
    m = re.match(r"^([A-Za-z]):/(.*)$", s)
    return f"/mnt/{m.group(1).lower()}/{m.group(2)}" if m else s
JADX_DEX_SECS = 180          # 单个 dex 反编译时限
SQLITE_MAGIC = b"SQLite format 3\x00"


def err(msg):
    print(msg, file=sys.stderr)


def run(cmd, timeout=180, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                          encoding="utf-8", errors="replace", **kw)


# ---------------------------------------------------------------- 路径解析
def mounts():
    """检材名 → 火眼挂载的 data 目录。"""
    out = {}
    mt = CASE / "火眼" / "mounts.tsv"
    if mt.exists():
        for ln in mt.read_text(encoding="utf-8", errors="replace").splitlines()[1:]:
            c = ln.split("\t")
            if len(c) >= 3 and c[2].strip():
                out[c[1].strip()] = c[2].strip()
    return out


def resolve_root(arg):
    """把"检材名"或目录解析成安卓 /data 根（底下是 <root>/<包名>/databases）。"""
    p = Path(arg)
    if not p.exists():
        m = mounts().get(arg)
        if m:
            p = Path(m)
    if not p.exists():
        return None
    # 允许传 <手机检材>、<手机检材>/data、<...>/data/data
    for cand in (p / "data" / "data", p / "data", p):
        if cand.is_dir() and any((cand / d / "databases").is_dir() or (cand / d / "shared_prefs").is_dir()
                                 for d in os.listdir(cand)[:5000] if (cand / d).is_dir()):
            return cand
    # 退一步：底下直接是一堆包名目录
    if p.is_dir():
        return p
    return None


def image_dir(image, pkg):
    d = CASE / (image or "_adhoc") / "appcrypt" / (pkg or "_misc")
    d.mkdir(parents=True, exist_ok=True)
    return d


# ---------------------------------------------------------------- 加密判定
def looks_encrypted_db(path):
    """非空、不是明文 SQLite、不是全零、像个库（有 -wal/-shm 兄弟或够大）。"""
    try:
        with open(path, "rb") as f:
            head = f.read(16)
        sz = path.stat().st_size
    except OSError:
        return False
    if sz < 64 or head == SQLITE_MAGIC[:len(head)]:
        return False
    if head[:16] == SQLITE_MAGIC:
        return False
    if set(head) == {0}:
        return False
    # 明文但不是 sqlite 的小文件（json/xml）排除：加密库通常 >= 1KB 且头部高熵
    if sz < 512:
        return False
    hi = sum(1 for b in head if b >= 0x80 or b < 0x20)
    return hi >= 6     # 头 16 字节里多数是非可见字节 → 像密文/盐


HAWK_VAL = re.compile(r".+##.*@[A-Za-z0-9+/_=-]{16,}\s*$")


def is_hawk_value(v):
    return "##" in v and HAWK_VAL.match(v.strip()) is not None


def scan_prefs_hawk(prefs_dir):
    """返回 (有Conceal密钥文件, 命中Hawk格式的加密项数)。"""
    keyfile = (prefs_dir / "crypto.KEY_256.xml").exists() or (prefs_dir / "crypto.KEY_256_mac.xml").exists()
    hawk = 0
    for x in prefs_dir.glob("*.xml"):
        if x.name.startswith("crypto.KEY"):
            continue
        for v in prefs_map(x).values():
            if is_hawk_value(v):
                hawk += 1
    return keyfile, hawk


DECRYPTED_HINT = {       # 取证软件通常能解密的，scan 里标注"火眼已解密，先用 case/火眼"
    "com.tencent.mm": "微信", "com.tencent.mobileqq": "QQ", "com.xingin.xhs": "小红书",
    "com.tencent.androidqqmail": "QQ邮箱",
}


def detect(root):
    """扫提取根，返回 (加密库[(pkg,name,path,size)], Hawk应用[(pkg,prefsdir,项数)])。"""
    enc_db, hawk_app = [], []
    for pkg in sorted(d for d in os.listdir(root) if (root / d).is_dir()):
        dbdir = root / pkg / "databases"
        if dbdir.is_dir():
            for db in dbdir.iterdir():
                if db.is_file() and not db.name.endswith(("-wal", "-shm", "-journal", ".xml")):
                    if looks_encrypted_db(db):
                        enc_db.append((pkg, db.name, db, db.stat().st_size))
        pdir = root / pkg / "shared_prefs"
        if pdir.is_dir():
            keyfile, hawk = scan_prefs_hawk(pdir)
            if keyfile and hawk:
                hawk_app.append((pkg, pdir, hawk))
    return enc_db, hawk_app


def cmd_scan(a):
    root = resolve_root(a.target)
    if not root:
        err(f"找不到提取目录：{a.target}（给安卓 /data 目录，或 case/火眼/mounts.tsv 里的检材名）")
        return 2
    enc_db, hawk_app = detect(root)
    print(f"提取根：{root}\n")
    print(f"== 加密数据库（SQLCipher 等，取证软件没解析的）{len(enc_db)} 个：")
    for pkg, name, _path, sz in enc_db:
        tag = f"  ← {DECRYPTED_HINT[pkg]}：火眼通常已解密，先用 case/火眼" if pkg in DECRYPTED_HINT else ""
        print(f"  {pkg}/databases/{name}  {sz:,} B{tag}")
        if tag == "":
            print(f"     找密钥：python tools/appcrypt.py key {pkg} --db {name}")
    print(f"\n== Hawk/Conceal 加密的配置（shared_prefs 带 crypto.KEY_256.xml）{len(hawk_app)} 个：")
    for pkg, pdir, n in hawk_app:
        print(f"  {pkg}  ({n} 个加密项)   解：python tools/appcrypt.py hawk {shq(str(pdir))} --pkg {pkg}")
    if not enc_db and not hawk_app:
        print("（没发现 App 自带加密的库或配置。）")
    print("\n一键全解：python tools/appcrypt.py auto " + shq(a.target) + (" --image " + a.image if a.image else ""))
    return 0


def cmd_auto(a):
    import time
    root = resolve_root(a.target)
    if not root:
        err(f"找不到提取目录：{a.target}")
        return 2
    enc_db, hawk_app = detect(root)
    print(f"提取根：{root}；加密库 {len(enc_db)} 个，Hawk 应用 {len(hawk_app)} 个。时限 {a.secs}s。\n")
    t0 = time.time()
    # Hawk 先解（快、确定）
    for pkg, pdir, _n in hawk_app:
        print(f"[hawk] {pkg}")
        cmd_hawk(argparse.Namespace(target=str(pdir), hawk="", image=a.image, pkg=pkg))
    # SQLCipher：反编译找密钥 → 解库
    for pkg, dbname, dbpath, _sz in enc_db:
        if pkg in DECRYPTED_HINT:
            print(f"[skip] {pkg}/{dbname}：取证软件通常已解密，用 case/火眼")
            continue
        if time.time() - t0 > a.secs:
            print(f"[时间到] 跳过 {pkg}/{dbname}（手动：appcrypt key {pkg} --db {dbname}）")
            continue
        apk = locate_apk(pkg, [root])
        if not apk:
            print(f"[skip] {pkg}：提取里找不到 base.apk，SQLCipher 密钥要手动找")
            continue
        print(f"[key] {pkg}  反编译 {apk.name} 找密钥…")
        cmd_key(argparse.Namespace(target=str(apk), db=dbname, pkg=pkg, root=str(root)))
        kf = ROOT / "tmp" / ("appcrypt_keys_" + pkg + ".txt")
        if kf.exists() and kf.read_text(encoding="utf-8").strip():
            print(f"[db] {pkg}/{dbname}  试候选密钥解库…")
            cmd_db(argparse.Namespace(target=str(dbpath), key="", keyfile=str(kf), rawkey=False,
                                      compat=0, image=a.image, pkg=pkg))
        else:
            print(f"[db] {pkg}/{dbname}：没找到字符串密钥候选，跳过")
    print(f"\n全部完成，用时 {time.time()-t0:.0f}s。结果在 case/{a.image or '_adhoc'}/appcrypt/，cs 能搜。")
    return 0


def shq(s):
    return '"' + s + '"' if (" " in s or "\\" in s) else s


# ---------------------------------------------------------------- 找 SQLCipher 密钥（jadx）
def locate_apk(pkg, extra_roots=()):
    """找 app/<包名>-*/base.apk：先在给定的提取根附近，再到火眼挂载里。"""
    appdirs = []
    for r in extra_roots:
        if r:
            rp = Path(r)
            # root 可能是 /data/data、/data 或检材根
            appdirs += [rp / "app", rp.parent / "app", rp.parent.parent / "app"]
    for data in mounts().values():
        appdirs += [Path(data) / "app", Path(data).parent / "app"]
    for appdir in appdirs:
        if appdir.is_dir():
            for sub in appdir.glob(f"{pkg}-*"):
                apk = sub / "base.apk"
                if apk.exists():
                    return apk
            # 包名目录名可能不带 -随机后缀
            apk = appdir / pkg / "base.apk"
            if apk.exists():
                return apk
    return None


def jadx(src, outdir):
    cmd = [_bash(), str(KALI), "jadx", "-q", "--no-res", "--no-imports", "-j", "8", "-d", str(outdir), str(src)]
    run(cmd, timeout=JADX_DEX_SECS)
    return outdir / "sources"


KEY_CALL = re.compile(r"\.(?:getWritableDatabase|getReadableDatabase|openDatabase|openOrCreateDatabase|changePassword|rawExecSQL)\s*\(")
# 匹配 `String x = "..."` 和 `java.lang.String x = "..."`（\bString 命中限定名里的 String）
FIELD_DECL = re.compile(r'\bString\s+(\w+)\s*=\s*"((?:\\.|[^"\\]){1,128})"\s*;')
PRAGMA_KEY = re.compile(r"""PRAGMA\s+key\s*=\s*['"]([^'"]{1,128})['"]""", re.I)


def find_sqlcipher_sources(srcdir):
    hits = []
    for j in srcdir.rglob("*.java"):
        parts = j.as_posix()
        if "/net/sqlcipher/" in parts or "/com/tencent/wcdb/" in parts:
            continue
        try:
            t = j.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if "net.sqlcipher" in t or "SQLiteOpenHelper" in t and "sqlcipher" in t.lower():
            if KEY_CALL.search(t) or "SQLiteOpenHelper" in t:
                hits.append((j, t))
    return hits


def cmd_key(a):
    target = a.target
    tmp = Path(tempfile.mkdtemp(prefix="appcrypt_", dir=str(ROOT / "tmp")))
    srcdir = None
    try:
        p = Path(target)
        if p.is_dir() and (p / "sources").is_dir():
            srcdir = p / "sources"
        elif p.is_dir() and any(p.glob("**/*.java")):
            srcdir = p
        else:
            apk = p if p.suffix.lower() in (".apk", ".dex") and p.exists() else locate_apk(target, [getattr(a, "root", "")])
            if not apk or not apk.exists():
                err(f"找不到 APK：{target}（给包名、base.apk、classes.dex 或已反编译的源码目录）")
                return 2
            # 只反编译引用了 net/sqlcipher 的 dex
            dexes = pick_dexes(apk, tmp, a.db)
            if not dexes:
                err("APK 里没有引用 SQLCipher 的 dex；可能用的是 WCDB 或其它方案，或库其实没加密。")
                return 1
            print(f"反编译 {len(dexes)} 个 dex（引用了 SQLCipher）：{', '.join(d.name for d in dexes)}")
            srcdir = tmp / "src"
            for d in dexes:
                jadx(d, tmp / ("out_" + d.stem))
            srcdir = tmp / "out_merged" / "sources"
            srcdir.mkdir(parents=True, exist_ok=True)
            for d in dexes:
                s = tmp / ("out_" + d.stem) / "sources"
                if s.is_dir():
                    merge_tree(s, srcdir)
        hits = find_sqlcipher_sources(srcdir)
        if not hits:
            err("反编译了，但没找到 SQLCipher 开库处。手动看：" + str(srcdir))
            return 1
        print(f"\n用到 SQLCipher 的类 {len(hits)} 个。密钥候选（App 写死的字符串）：\n")
        cand = []     # (rel, name, val, strong)
        seen = set()
        for j, t in hits:
            fields = FIELD_DECL.findall(t)
            pragmas = PRAGMA_KEY.findall(t)
            rel = j.relative_to(srcdir).as_posix()
            # 这个类里有字段 == 目标库名 → 它就是开那个库的 Helper，其它字符串字段是高可能密钥
            names_here = {v for _, v in fields}
            is_helper = bool(a.db) and (a.db in names_here or a.db.rsplit(".", 1)[0] in names_here)
            for name, val in fields:
                if not val or val in seen or len(val) > 64:
                    continue
                if a.db and (val == a.db or val == a.db.rsplit(".", 1)[0]):
                    continue        # 这是库名本身，不是密钥
                seen.add(val)
                strong = is_helper and not val.startswith(("http", "/", "content://"))
                cand.append((rel, name, val, strong))
            for val in pragmas:
                if val and val not in seen:
                    seen.add(val)
                    cand.append((rel, "PRAGMA key", val, True))
        cand.sort(key=lambda c: (not c[3], len(c[2])))      # 高可能在前，再按短到长
        if not cand:
            print("（没抓到明显的字符串密钥字段；可能是拼接/取自 native。手动看上面的类。）")
        # 候选值不直接印全：只给来源、字段名、长度和打码预览，够你 --key 时照抄一次
        for rel, name, val, strong in cand[:40]:
            star = "⭐ " if strong else "   "
            print(f"  {star}{rel}  字段 {name}  长度 {len(val)}  预览 {mask(val)}")
        print(f"\n找到 {len(cand)} 个候选（⭐=库名同类里的字段，最可能）。用它解库（值不在这里回显）：")
        print(f"  python tools/appcrypt.py db <加密库> --keyfile {TOOLS.parent / 'tmp' / ('appcrypt_keys_' + (a.pkg or Path(target).stem) + '.txt')}{(' --pkg ' + a.pkg) if a.pkg else ''}")
        print(f"反编译源码留在：{srcdir}（看完可删 {tmp}）")
        # 把候选值写到一个只给机器读的文件（不进 case，放 tmp），db --keyfile 逐个试；⭐的在前
        kf = tmp.parent / ("appcrypt_keys_" + (a.pkg or Path(target).stem) + ".txt")
        kf.write_text("\n".join(v for _, _, v, _ in cand), encoding="utf-8")
        print(f"候选值清单（供 --keyfile 取用，⭐在前）：{kf}")
        return 0
    finally:
        pass


def mask(v):
    if len(v) <= 4:
        return v[0] + "***" if v else ""
    return v[:2] + "***" + v[-2:]


def merge_tree(src, dst):
    for root, _, files in os.walk(src):
        rroot = Path(root).relative_to(src)
        (dst / rroot).mkdir(parents=True, exist_ok=True)
        for f in files:
            try:
                shutil.copy2(Path(root) / f, dst / rroot / f)
            except OSError:
                pass


def pick_dexes(apk, tmp, dbname):
    """解出引用了 net/sqlcipher 的 dex（有 dbname 时再要求含该库名）。"""
    import zipfile
    out = []
    want = b"Lnet/sqlcipher/"
    try:
        with zipfile.ZipFile(apk) as z:
            names = [n for n in z.namelist() if re.fullmatch(r"classes\d*\.dex", n)]
            for n in names:
                data = z.read(n)
                if want in data and (not dbname or dbname.encode() in data):
                    p = tmp / n
                    p.write_bytes(data)
                    out.append(p)
            if not out and dbname:      # 放宽：只要引用 sqlcipher
                for n in names:
                    data = z.read(n)
                    if want in data:
                        p = tmp / n
                        p.write_bytes(data)
                        out.append(p)
    except (zipfile.BadZipFile, OSError) as e:
        err(f"读 APK 失败：{e}")
    return out


# ---------------------------------------------------------------- 解 SQLCipher 库
def stage_db(dbpath):
    """把库和 -wal/-shm 一起拷到 tmp，返回拷贝路径。"""
    d = Path(tempfile.mkdtemp(prefix="appdb_", dir=str(ROOT / "tmp")))
    base = Path(dbpath)
    dst = d / base.name
    for suf in ("", "-wal", "-shm", "-journal"):
        s = Path(str(base) + suf)
        if s.exists():
            shutil.copy2(s, str(dst) + suf)
    return dst


def sqlcipher(dbcopy, key, rawkey, compat, extra_sql=""):
    """用 kali 的 sqlcipher 跑一段脚本，返回 (stdout, stderr, rc)。key 不回显。"""
    keyexpr = (f"x'{key}'" if rawkey else "'" + key.replace("'", "''") + "'")
    pragmas = f"PRAGMA key = {keyexpr};"
    if compat:
        pragmas += f" PRAGMA cipher_compatibility = {compat};"
    # sqlcipher 的点命令（.tables 等）必须各占一行；这里统一用 SQL，调用方的 extra_sql 也各占一行
    script = pragmas + "\n" + extra_sql + "\n"
    cmd = [_bash(), str(KALI), "sqlcipher", "-batch", str(dbcopy)]
    r = subprocess.run(cmd, input=script, capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=180)
    return r.stdout, r.stderr, r.returncode


def cmd_db(a):
    key = a.key
    if not key and a.keyfile and Path(a.keyfile).exists():
        # 从 key 子命令写出的候选清单里逐个试
        key = None
    dbsrc = Path(a.target)
    if not dbsrc.exists():
        err(f"找不到库：{a.target}")
        return 2
    copy = stage_db(dbsrc)
    keys = []
    if a.key:
        keys = [a.key]
    elif a.keyfile and Path(a.keyfile).exists():
        keys = [k for k in Path(a.keyfile).read_text(encoding="utf-8").splitlines() if k.strip()]
    if not keys:
        err("没给密钥：--key \"<值>\" 或 --keyfile <key子命令生成的清单>")
        return 2
    # 哨兵式探测：右密钥/右 compat 才会打印 "TBLS=<表名…>"；错的会在读 sqlite_master 时报 hmac/解密错误
    test_sql = "SELECT 'TBLS=' || COALESCE(group_concat(name),'(空库)') FROM sqlite_master WHERE type='table';"
    compats = (a.compat,) if a.compat else (4, 3, 2, 1)
    chosen = None
    for k in keys:
        for compat in compats:
            out, serr, rc = sqlcipher(copy, k, a.rawkey, compat, test_sql)
            m = re.search(r"TBLS=(.*)", out)
            if m:
                chosen = (k, compat, m.group(1).strip())
                break
        if chosen:
            break
    if not chosen:
        err("所有候选密钥都打不开（compat 4/3/2/1 都试过）。可能密钥不对，或用了自定义 pragma（page_size/kdf_iter）。")
        return 1
    k, compat, tables = chosen
    print(f"解开了（cipher_compatibility={compat}）。表：{tables[:500]}")
    # 记录打开密钥（取证结论：这个库的"打开密码"就是它；写进 case，不回显到屏幕）
    outdir0 = image_dir(a.image, a.pkg or dbsrc.parent.parent.name)
    (outdir0 / (dbsrc.name + ".key.txt")).write_text(
        f"库\t{dbsrc.name}\n打开密钥/口令\t{k}\n来源\tApp 写死的常量（SQLCipher，cipher_compatibility={compat}）\n",
        encoding="utf-8")
    # 导出明文副本
    outdir = image_dir(a.image, a.pkg or dbsrc.parent.parent.name)
    plain = outdir / (dbsrc.name + ".plain.db")
    if plain.exists():
        plain.unlink()
    exp = (f"ATTACH DATABASE '{wsl_path(plain)}' AS plain KEY '';"
           " SELECT sqlcipher_export('plain'); DETACH DATABASE plain;")
    out, serr, rc = sqlcipher(copy, k, a.rawkey, compat, exp)
    if not plain.exists() or plain.stat().st_size < 100:
        err("导出明文副本失败：" + (serr or out)[:300])
        return 1
    # 列表名 + 行数
    summ = outdir / (dbsrc.name + ".tables.txt")
    rows = table_counts(plain)
    summ.write_text("\n".join(f"{t}\t{c}" for t, c in rows), encoding="utf-8")
    # 文本转储，让 cs 能搜到解出来的内容（.plain.db 是二进制，cs 跳过）
    dump = outdir / (dbsrc.name + ".dump.tsv")
    nrows = dump_tables_tsv(plain, dump)
    print(f"明文副本：{plain}")
    print(f"表和行数（也写进 {summ}）：")
    for t, c in rows[:40]:
        print(f"  {t}\t{c}")
    print(f"文本转储（cs 能搜）：{dump}（{nrows} 行）")
    print(f"\n读它：python tools/sqlq.py {shq(str(plain))} --dump   /   cs 关键词 能搜到（在 case/ 下）")
    return 0


def dump_tables_tsv(dbpath, outfile, max_rows_per_table=5000, cell_cap=800):
    """把明文库每张表导成 TSV 文本（cs 能搜）。行数/单元格有上限，避免超大。"""
    import sqlite3
    n = 0
    try:
        con = sqlite3.connect(f"file:{dbpath}?mode=ro", uri=True)
        con.text_factory = lambda b: b.decode("utf-8", "replace")
        cur = con.cursor()
        tabs = [r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
        with open(outfile, "w", encoding="utf-8") as f:
            for t in tabs:
                try:
                    cols = [c[1] for c in cur.execute(f'PRAGMA table_info("{t}")')]
                    f.write(f"## {t}\n" + "\t".join(cols) + "\n")
                    for row in cur.execute(f'SELECT * FROM "{t}" LIMIT {max_rows_per_table}'):
                        cells = []
                        for v in row:
                            s = "" if v is None else (v if isinstance(v, str) else str(v))
                            s = s.replace("\t", " ").replace("\r", " ").replace("\n", " ")
                            cells.append(s[:cell_cap])
                        f.write("\t".join(cells) + "\n")
                        n += 1
                    f.write("\n")
                except sqlite3.Error:
                    continue
        con.close()
    except sqlite3.Error:
        pass
    return n


def table_counts(dbpath):
    import sqlite3
    out = []
    try:
        con = sqlite3.connect(f"file:{dbpath}?mode=ro", uri=True)
        cur = con.cursor()
        tabs = [r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
        for t in tabs:
            try:
                n = cur.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0]
            except sqlite3.Error:
                n = "?"
            out.append((t, n))
        con.close()
    except sqlite3.Error as e:
        out.append((f"(打开明文副本出错: {e})", ""))
    return out


# ---------------------------------------------------------------- 解 Hawk / Conceal
def _need_crypto():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: F401
        return True
    except Exception:
        return False


def prefs_map(path):
    out = {}
    try:
        for s in ET.parse(path).getroot().findall("string"):
            out[s.get("name")] = (s.text or "")
    except ET.ParseError:
        pass
    return out


def conceal_key(keyxml):
    raw = prefs_map(keyxml).get("cipher_key", "").strip()
    for dec in (lambda x: binascii.unhexlify(x),
                lambda x: base64.b64decode(x),
                lambda x: base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))):
        try:
            b = dec(raw)
            if len(b) in (16, 24, 32):
                return b
        except Exception:
            pass
    return None


def hawk_blob(value):
    return value.split("@", 1)[1].strip() if "@" in value else value.strip()


def conceal_decrypt(key, entity, blob):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    try:
        data = base64.b64decode(blob)
    except Exception:
        return None
    ent = entity.encode()
    for iv_off, iv_len in ((2, 12), (2, 16), (0, 12), (1, 12), (2, 8)):
        if len(data) < iv_off + iv_len + 16:
            continue
        hdr, iv, ct = data[:iv_off], data[iv_off:iv_off + iv_len], data[iv_off + iv_len:]
        for aad in (hdr + ent, ent, ent + hdr, hdr, b""):
            try:
                return AESGCM(key).decrypt(iv, ct, aad)
            except Exception:
                continue
    return None


def cmd_hawk(a):
    if not _need_crypto():
        err("需要 cryptography 库：用 pyx 跑（tools/pyx tools/appcrypt.py hawk …）。")
        return 2
    t = Path(a.target)
    if t.is_dir():
        keyxml = t / "crypto.KEY_256.xml"
        hawkxml = Path(a.hawk) if a.hawk else next((x for x in [t / "Hawk2.xml", t / "Hawk.xml"] if x.exists()), None)
    else:
        keyxml = t
        hawkxml = Path(a.hawk) if a.hawk else (t.parent / "Hawk2.xml")
    if not keyxml.exists():
        err(f"找不到 Conceal 密钥文件：{keyxml}（crypto.KEY_256.xml）")
        return 2
    if not hawkxml or not hawkxml.exists():
        err(f"找不到 Hawk 配置：{hawkxml}（Hawk2.xml）")
        return 2
    key = conceal_key(keyxml)
    if not key:
        err("密钥文件里的 cipher_key 解不出 16/24/32 字节。")
        return 1
    entries = prefs_map(hawkxml)
    res = []
    ok = 0
    for name, val in entries.items():
        pt = conceal_decrypt(key, name, hawk_blob(val))
        if pt is not None:
            ok += 1
            try:
                res.append((name, pt.decode("utf-8")))
            except UnicodeDecodeError:
                res.append((name, "b64:" + base64.b64encode(pt).decode()))
        else:
            res.append((name, "(解不出)"))
    outdir = image_dir(a.image, a.pkg or hawkxml.parent.parent.name)
    tsv = outdir / "hawk.tsv"
    tsv.write_text("name\t明文\n" + "\n".join(f"{n}\t{v}" for n, v in res), encoding="utf-8")
    print(f"解了 {ok}/{len(entries)} 个加密项（AES-GCM tag 自校验布局）。")
    print(f"结果写进：{tsv}   cs 能搜到（在 case/ 下）")
    print("项（值不回显，去上面的 tsv 看）：")
    for n, v in res:
        print(f"  {n}\t明文 {('(解不出)' if v == '(解不出)' else str(len(v)) + ' 字符')}")
    return 0


# ----------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description="App 自带加密的取数通道（只用检材里现成的密钥）")
    sub = ap.add_subparsers(dest="cmd")

    p = sub.add_parser("scan", help="发现加密库 / Hawk 配置")
    p.add_argument("target", help="安卓 /data 目录，或 case/火眼/mounts.tsv 里的检材名")
    p.add_argument("--image", default="")

    p = sub.add_parser("key", help="反编译找 SQLCipher 密钥候选")
    p.add_argument("target", help="包名 / base.apk / classes.dex / 已反编译的源码目录")
    p.add_argument("--db", default="", help="库名，缩小 dex 范围")
    p.add_argument("--pkg", default="")
    p.add_argument("--root", default="", help="提取根（在它附近找 base.apk）")

    p = sub.add_parser("auto", help="一键：scan → 解 Hawk → 反编译找 SQLCipher 密钥 → 解库")
    p.add_argument("target", help="安卓 /data 目录，或 case/火眼/mounts.tsv 里的检材名")
    p.add_argument("--image", default="")
    p.add_argument("--secs", type=int, default=600, help="SQLCipher 反编译总时限（秒，默认 600）")

    p = sub.add_parser("db", help="解 SQLCipher 库成明文副本")
    p.add_argument("target", help="加密库路径")
    p.add_argument("--key", default="", help="密钥/口令（值不回显）")
    p.add_argument("--keyfile", default="", help="key 子命令生成的候选清单，逐个试")
    p.add_argument("--rawkey", action="store_true", help="key 是十六进制原始密钥（x'...'）")
    p.add_argument("--compat", type=int, default=0, help="指定 cipher_compatibility（默认 4→3 自动试）")
    p.add_argument("--image", default="")
    p.add_argument("--pkg", default="")

    p = sub.add_parser("hawk", help="解 Hawk/Conceal 配置")
    p.add_argument("target", help="crypto.KEY_256.xml 或 shared_prefs 目录")
    p.add_argument("hawk", nargs="?", default="", help="Hawk2.xml（不给就同目录找）")
    p.add_argument("--image", default="")
    p.add_argument("--pkg", default="")

    a = ap.parse_args()
    if not a.cmd:
        ap.print_help()
        return 1
    # hawk / auto 要 cryptography（AES-GCM）；本机 python 没有就整进程换到带库的 pyx，再继续跑
    if a.cmd in ("hawk", "auto") and not _need_crypto() and PYX.exists():
        os.execv(str(PYX), [str(PYX), "-B", str(Path(__file__)), *sys.argv[1:]])
    return {"scan": cmd_scan, "auto": cmd_auto, "key": cmd_key, "db": cmd_db, "hawk": cmd_hawk}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main() or 0)
