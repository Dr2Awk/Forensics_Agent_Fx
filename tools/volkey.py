#!/usr/bin/env python3
r"""加密卷钥匙登记（BitLocker、LUKS）：材料里找到恢复密钥、口令、BEK 启动密钥文件，登记到这里，它马上去解检材里还锁着的
加密卷（只读）。解开了：卷里的文件并进 case/<编号>/files.tsv 和 smalltext.txt（cs 能搜到），关联的"等人工"自动销项；
以后 dissect 的工具（fslist、target-query、target-fs、win_facts…）打开这块镜像都自动解锁，不用再给密钥。

用法（工作区根目录；dx 是带 dissect 的 Python）：
  dx tools/volkey.py add "<值>" --where "<出处>"    登记并试着解锁
        值：48 位恢复密钥（空格、全角、不带横线都行）、口令、.BEK 文件路径、写着恢复密钥的文本文件路径，
            或检材里的文件 "fsN:/路径"（要加 --image）
        [--image 编号或镜像路径]   只试这块检材（默认试 case/ 里所有还锁着的加密卷）
        [--type recovery|password|bek|raw]   不让它自动认类型（raw = 十六进制的 FVEK/主密钥）
  dx tools/volkey.py scan [编号…] [--max-secs 900]   各检材有哪些加密卷、解开没有；已登记的值对还锁着的卷再试一遍；
                                                     解开的卷没列完的接着列（prep 自动跑）
  dx tools/volkey.py list [--show]   已登记的值（默认打码）和加密卷状态
  dx tools/volkey.py rm K-02         删掉登记错的值
  dx tools/volkey.py install         （prep、add 自动做）把自动解锁钩子装进 dissect-env

规矩：只登记材料里现成找到的值（文件里写着的、别的题答出来的、用户给的），--where 写清出处；不猜、不爆破。
VeraCrypt/TrueCrypt 容器、加密压缩包、加密文档不归这里管：照旧 wp.py hold 登记等人工。
登记的值在 case/keys.tsv（编号、类型、值、出处、登记时间、结果、绑定、试过），加密卷状态在 case/locks.tsv。
"""
import argparse
import datetime as dt
import hashlib
import os
import re
import shutil
import sys
import time
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOLS = ROOT / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))
CASE = ROOT / "case"
KEYS = CASE / "keys.tsv"
LOCKS = CASE / "locks.tsv"
KEYDIR = CASE / "keys"
HOOK_KEYS = ROOT / "case" / "keys.tsv"  # 钩子里写死的路径（测试改 KEYS 不影响它）
SITE = TOOLS / "dissect-env" / "Lib" / "site-packages"
HOOK_PY = SITE / "fx_volkey_hook.py"
HOOK_PTH = SITE / "zz_fx_volkey.pth"
BJ = dt.timezone(dt.timedelta(hours=8))

KEY_COLS = ["编号", "类型", "值", "出处", "登记时间", "结果", "绑定", "试过"]
LOCK_COLS = ["编号", "来源", "卷号", "卷名", "偏移", "大小", "类型", "保护方式", "标识", "说明", "状态", "解开用", "文件系统",
             "检查时间", "源签名"]
COLS_LINE = "# fs\t路径\t类型\t大小\t修改\t访问\t变更\t创建"
TYPE_CN = {"recovery_key": "恢复密钥", "passphrase": "口令", "file": "BEK 启动密钥文件", "raw": "十六进制原始密钥"}
TYPE_ALIAS = {"recovery": "recovery_key", "recovery_key": "recovery_key", "恢复密钥": "recovery_key",
              "password": "passphrase", "passphrase": "passphrase", "pass": "passphrase", "口令": "passphrase",
              "密码": "passphrase", "bek": "file", "file": "file", "keyfile": "file", "raw": "raw", "fvek": "raw",
              "hex": "raw"}
KIND_CN = {"bitlocker": "BitLocker", "luks": "LUKS"}
PROT = {0x0000: "明文密钥（保护已暂停）", 0x0100: "TPM", 0x0200: "启动密钥（BEK 文件）", 0x0300: "TPM+启动密钥",
        0x0400: "TPM+PIN", 0x0500: "TPM+PIN+启动密钥", 0x0800: "恢复密钥（48 位数字）", 0x1000: "智能卡",
        0x2000: "口令"}
IMG_EXT = (".e01", ".ex01", ".l01", ".s01", ".dd", ".raw", ".img", ".bin", ".001", ".vmdk", ".vhd", ".vhdx", ".qcow2",
           ".dmg", ".vdi")
RK_RE = re.compile(r"(?<!\d)\d{6}(?:[ \t\-–—_]\d{6}){7}(?!\d)")
VOLKEY_TRUNC = re.compile(r"# ⚠ fs\d+（volkey")
NOFS_LINE = "# ⚠ 没认出任何文件系统（加密分区？未知格式？）。看分区表：wsl -e mmls <镜像>"


def now():
    return dt.datetime.now(BJ).strftime("%Y-%m-%d %H:%M:%S")


def clean(s):
    return " ".join(str(s if s is not None else "").replace("\t", " ").split())


def gb(n):
    n = int(n or 0)
    return f"{n / 2**30:.2f} GB" if n >= 2**30 else f"{n / 2**20:.0f} MB"


# ---------------------------------------------------------------- 表和锁
def read_tsv(path, cols):
    rows = []
    try:
        with open(path, encoding="utf-8-sig") as f:
            for line in f:
                line = line.rstrip("\r\n")
                if not line or line.startswith("#"):
                    continue
                c = line.split("\t")
                if c[0] == cols[0]:  # 表头
                    continue
                c += [""] * (len(cols) - len(c))
                rows.append(dict(zip(cols, c)))
    except FileNotFoundError:
        pass
    return rows


def replace_retry(src, dst):
    for _ in range(50):
        try:
            os.replace(src, dst)
            return
        except PermissionError:  # 别的进程正开着它（Windows 不让替换），等一下
            time.sleep(0.2)
    os.replace(src, dst)


def write_tsv(path, cols, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = ["\t".join(cols)] + ["\t".join(str(r.get(c, "")) for c in cols) for r in rows]
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    tmp.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    replace_retry(tmp, path)


class Lock:
    """几个 pi 同时登记、同时刷新同一份清单时排队。"""

    def __init__(self, name, wait=120, stale=1800):
        self.path = CASE / f".volkey-{re.sub(r'[^\w.-]+', '_', name)}.lock"
        self.wait, self.stale = wait, stale

    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        t0, said = time.time(), False
        while True:
            try:
                self.fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                os.write(self.fd, str(os.getpid()).encode())
                return self
            except FileExistsError:
                try:
                    if time.time() - self.path.stat().st_mtime > self.stale:
                        self.path.unlink()
                        continue
                except OSError:
                    pass
                if time.time() - t0 > self.wait:
                    raise SystemExit(f"{self.path.name} 被另一个 volkey 占着超过 {self.wait} 秒。确认没有别的 volkey 在跑，"
                                     f"删掉 {self.path.as_posix()} 再试。") from None
                if not said and time.time() - t0 > 3:
                    print(f"（另一个 volkey 正在用 {self.path.name}，等它做完…）", flush=True)
                    said = True
                time.sleep(0.3)

    def __exit__(self, *_):
        os.close(self.fd)
        try:
            self.path.unlink()
        except OSError:
            pass


# ---------------------------------------------------------------- 值
def norm_recovery(v):
    """48 位恢复密钥 → 123456-123456-…（8 组，横线分隔）；不像恢复密钥就返回 None。"""
    s = unicodedata.normalize("NFKC", v or "").strip().strip("\"'")
    if not s or re.search(r"[^\d\s\-–—_.,，、]", s):
        return None
    digits = re.sub(r"\D", "", s)
    if len(digits) != 48:
        return None
    return "-".join(digits[i:i + 6] for i in range(0, 48, 6))


def recovery_problem(k):
    """和 dissect 一样的校验：8 组，每组是 11 的倍数、小于 720896（第 6 位是校验位）。没问题返回 None。"""
    blocks = k.split("-")
    if len(blocks) != 8 or not all(len(b) == 6 and b.isdigit() for b in blocks):
        return "恢复密钥是 48 位数字：8 组，每组 6 位"
    for i, b in enumerate(blocks, 1):
        v = int(b)
        if v >= 720896:
            return f"第 {i} 组超过 720895，不是恢复密钥（抄错或 OCR 认错了？）"
        if v % 11:
            return f"第 {i} 组校验不对（每组都是 11 的倍数）：抄错或 OCR 认错了一位？回原文件再核对"
    return None


def decode(b):
    if b[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return b.decode("utf-16", "replace")
    if b[:3] == b"\xef\xbb\xbf":
        return b[3:].decode("utf-8", "replace")
    if b.count(b"\x00") > len(b) // 4:
        return b.decode("utf-16-le", "replace")
    for enc in ("utf-8", "gbk"):
        try:
            return b.decode(enc)
        except UnicodeDecodeError:
            continue
    return b.decode("latin-1")


def classify(value, forced=None):
    """一个直接写出来的值 → (类型, 规范化的值, 问题说明或 None)。"""
    t = TYPE_ALIAS.get((forced or "").strip().lower()) if forced else None
    if forced and not t:
        return None, value, f"--type 只认 recovery / password / bek / raw，你写的是 {forced}"
    v = value.strip("\r\n")
    if t in (None, "recovery_key"):
        rk = norm_recovery(v)
        if rk:
            return "recovery_key", rk, recovery_problem(rk)
        if t == "recovery_key":
            return t, v, "恢复密钥是 48 位数字（8 组，每组 6 位）"
    if t == "file":
        return t, v, f"文件不存在：{v}（镜像里的 .BEK 直接写 \"fsN:/路径\" 加 --image）"
    h = v[2:] if v.lower().startswith("0x") else v
    if t == "raw" or (t is None and re.fullmatch(r"[0-9a-fA-F]{32}(?:[0-9a-fA-F]{32}){0,3}", h)):
        if not re.fullmatch(r"[0-9a-fA-F]+", h) or len(h) % 2:
            return "raw", h, "原始密钥要写成十六进制（偶数位）"
        return "raw", h.lower(), None
    if not v or "\t" in v or "\n" in v:
        return "passphrase", v, "口令不能是空的，也不能有制表符或换行"
    return "passphrase", v, None


def from_file(p, forced=None):
    """值是一个文件：.BEK → 启动密钥文件；文本文件 → 里面写着的 48 位恢复密钥（可能几个）。"""
    t = TYPE_ALIAS.get((forced or "").strip().lower()) if forced else None
    if t == "file" or p.suffix.lower() == ".bek":
        return [("file", str(p.resolve()), None)]
    try:
        text = decode(p.read_bytes()[: 4 << 20])
    except OSError as e:
        return [(None, str(p), f"读不了 {p}：{e}")]
    found = []
    for m in RK_RE.finditer(text):
        k = norm_recovery(m.group(0))
        if k and k not in found:
            found.append(k)
    if found and t in (None, "recovery_key"):
        return [("recovery_key", k, recovery_problem(k)) for k in found]
    if t in ("passphrase", "raw"):
        return [(None, str(p), f"--type {forced} 时直接写值，不写文件路径")]
    return [(None, str(p), f"{p.name} 不是 .BEK 启动密钥文件，里面也没有 48 位恢复密钥；口令请直接把值写出来")]


def looks_path(v):
    return len(v) < 400 and ("/" in v or "\\" in v or re.search(r"\.\w{1,5}$", v)) and Path(v).is_file()


def values_from(value, forced, images):
    """命令行给的值 → [(类型, 值, 问题)]。"fsN:/路径" 从检材里取文件（存到 case/keys/），本地文件看是 BEK 还是写着恢复密钥的文本。"""
    v = value.strip()
    if re.match(r"^fs\d+:/", v):
        if len(images) != 1:
            return [(None, v, "值写成 \"fsN:/路径\"（检材里的文件）时，用 --image 指明是哪块检材")]
        import fslist

        eid, src = images[0]
        try:
            ent, local = fslist.resolve(src, v)
            data = local.read_bytes()[: 4 << 20] if local else ent.open().read(4 << 20)
        except SystemExit as e:
            return [(None, v, str(e))]
        except Exception as e:  # noqa: BLE001
            return [(None, v, f"读不出 {v}：{type(e).__name__}")]
        KEYDIR.mkdir(parents=True, exist_ok=True)
        name = re.sub(r"[^\w.\-]+", "_", v.rstrip("/").rsplit("/", 1)[-1])[:80] or "key"
        p = KEYDIR / f"from_{re.sub(r'[^\w.-]+', '_', eid or 'img')}_{name}"
        p.write_bytes(data)
        return from_file(p, forced)
    if looks_path(v):
        return from_file(Path(v), forced)
    return [classify(value, forced)]


def mask(r):
    t, v = r.get("类型"), r.get("值", "")
    if t == "recovery_key":
        return "<48 位恢复密钥>"
    if t == "file":
        return v
    if t == "raw":
        return f"<{len(v) // 2} 字节十六进制密钥>"
    return f"<{len(v)} 个字符的口令>"


def sha1_file(p):
    try:
        return hashlib.sha1(Path(p).read_bytes()).hexdigest()
    except OSError:
        return ""


def register(ktype, val, where):
    """登记一个值 → (行, 是不是新登记的)。同一个值登记过就返回原来那行（出处并进去）。"""
    with Lock("keys"):
        rows = read_tsv(KEYS, KEY_COLS)
        if ktype == "file":
            h = sha1_file(val)
            dup = next((r for r in rows if r["类型"] == "file" and h and sha1_file(r["值"]) == h), None)
        else:
            dup = next((r for r in rows if r["类型"] == ktype and r["值"] == val), None)
        if dup:
            if where and where not in dup["出处"]:
                dup["出处"] = clean(f"{dup['出处']}；{where}")[:400]
                write_tsv(KEYS, KEY_COLS, rows)
            return dup, False
        nums = [int(r["编号"][2:]) for r in rows if re.fullmatch(r"K-\d+", r["编号"])]
        kid = f"K-{max(nums or [0]) + 1:02d}"
        if ktype == "file":
            KEYDIR.mkdir(parents=True, exist_ok=True)
            dst = KEYDIR / f"{kid}_{Path(val).name}"
            shutil.copyfile(val, dst)
            val = str(dst)
        row = {"编号": kid, "类型": ktype, "值": val, "出处": clean(where)[:400], "登记时间": now(), "结果": "",
               "绑定": "", "试过": ""}
        rows.append(row)
        write_tsv(KEYS, KEY_COLS, rows)
        return row, True


def update_key(kid, tried=None, bind=None, result=None):
    with Lock("keys"):
        rows = read_tsv(KEYS, KEY_COLS)
        for r in rows:
            if r["编号"] != kid:
                continue
            for col, add in (("试过", tried), ("绑定", bind)):
                if add:
                    s = [x for x in r[col].split(";") if x]
                    if add not in s:
                        s.append(add)
                    r[col] = ";".join(s)
            if result is not None:
                r["结果"] = clean(result)[:400]
        write_tsv(KEYS, KEY_COLS, rows)


def kid_for(d, keys):
    """解开这个卷的是哪个登记的值（按绑定的卷标识认）。"""
    want = {f"{d['kind']}:{x}" for x in d.get("ids", [])}
    for r in keys:
        if want & set(filter(None, r.get("绑定", "").split(";"))):
            return r["编号"]
    return ""


# ---------------------------------------------------------------- dissect
def reload_keychain():
    """本进程的 dissect 钥匙链换成 keys.tsv 里验证过的值（规则和钩子一样）。"""
    try:
        from dissect.target.helpers import keychain as kc
    except ImportError:
        return 0
    kc.KEYCHAIN.clear()
    n = 0
    for r in read_tsv(KEYS, KEY_COLS):
        for b in filter(None, r.get("绑定", "").split(";")):
            prov, _, ident = b.partition(":")
            try:
                kc.register_key(kc.KeyType(r["类型"]), r["值"], identifier=ident or None, provider=prov, is_wildcard=True)
                n += 1
            except Exception:  # noqa: BLE001
                pass
    return n


_T = {}


def target(src):
    if src not in _T:
        import fslist

        try:
            _T[src] = fslist.open_target(src)
        except SystemExit:
            raise
        except Exception as e:  # noqa: BLE001
            _T[src] = None
            print(f"（{src} 打不开：{type(e).__name__}: {str(e)[:120]}）")
    return _T[src]


def forget(src):
    import fslist

    _T.pop(src, None)
    fslist._FS_CACHE.pop(src, None)
    getattr(fslist, "_T_CACHE", {}).pop(src, None)


def detect_kind(v):
    from dissect.target import volume as V

    for m in V.ENCRYPTED_VOLUME_MANAGERS:
        try:
            if m.detect(v):
                return m.__type__
        except Exception:  # noqa: BLE001
            continue
    return None


def probe(d):
    """读加密卷的元数据：保护方式、卷标识（VMK GUID / LUKS 密钥槽）、卷说明（BitLocker 记着主机名、盘符、加密日期）。"""
    v = d["obj"]
    try:
        v.seek(0)  # BDE/LUKS 从当前位置读卷头；detect 只把位置还原到调用前，不一定是 0
        if d["kind"] == "bitlocker":
            from dissect.fve import bde

            b = bde.BDE(v)
            d["ids"] = [str(x).lower() for x in b.identifiers]
            d["desc"] = clean(b.description() or "")
            names = []
            for vm in b.information.dataset.find_vmk():
                p = int(getattr(vm.priority, "value", vm.priority)) & 0xFF00
                n = PROT.get(p, f"0x{p:04x}")
                if n not in names:
                    names.append(n)
            d["prot"] = names
            d["has"] = {"recovery_key": b.has_recovery_password(), "passphrase": b.has_passphrase(),
                        "file": b.has_bek(), "raw": True}
            d["clear"] = b.has_clear_key()
        else:
            from dissect.fve.luks.luks import LUKS

            lk = LUKS(v)
            d["ids"] = [str(k) for k in lk.keyslots]
            d["prot"] = [f"{len(lk.keyslots)} 个密钥槽"]
            d["has"] = {"recovery_key": False, "passphrase": True, "file": True, "raw": True}
    except Exception as e:  # noqa: BLE001
        d["err"] = f"{type(e).__name__}: {str(e)[:100]}"


def enc_volumes(t):
    """镜像里的加密卷（按起始位置排）→ [{obj, kind, number, name, offset, size, prot, ids, desc, has, fs}]；
    fs = 解开后是第几个文件系统（和 files.tsv 的 fsN 一致），没解开是 None。"""
    fss = list(t.filesystems)
    opened = {}
    for i, fs in enumerate(fss):
        dv = getattr(fs, "volume", None)
        if getattr(getattr(dv, "vs", None), "__type__", None) in KIND_CN and getattr(dv, "raw", None) is not None:
            opened[id(dv.raw)] = i
    out, seen = [], set()
    for v in list(t.volumes):
        if id(v) in seen:
            continue
        seen.add(id(v))
        if getattr(getattr(v, "vs", None), "__type__", None) in KIND_CN:  # 解开后的卷本身
            continue
        kind = detect_kind(v)
        if not kind:
            continue
        d = {"obj": v, "kind": kind, "number": getattr(v, "number", "") or "", "name": clean(getattr(v, "name", "") or ""),
             "offset": int(getattr(v, "offset", 0) or 0), "size": int(getattr(v, "size", 0) or 0), "prot": [], "ids": [],
             "desc": "", "has": {}, "clear": False, "fs": opened.get(id(v))}
        probe(d)
        out.append(d)
    out.sort(key=lambda d: d["offset"])
    return out


def try_key(v, kind, ktype, value):
    """用一个值试解一个加密卷：解开、并且认得出里面的文件系统、读得出根目录才算 → {bind, fstype} 或 None。"""
    from dissect.target import filesystem
    from dissect.target import volume as V
    from dissect.target.helpers import keychain as kc

    mgr = next((m for m in V.ENCRYPTED_VOLUME_MANAGERS if m.__type__ == kind), None)
    if mgr is None:
        return None
    saved = kc.KEYCHAIN[:]
    try:
        kc.KEYCHAIN.clear()
        kc.register_key(kc.KeyType(ktype), value, provider=kind, is_wildcard=True)
        if not kc.KEYCHAIN:  # 十六进制写错了，dissect 不收
            return None
        v.seek(0)
        m = mgr(v)
        vols = list(m.volumes)
        if not vols:
            return None
        fs = filesystem.open(vols[0])
        list(fs.get("/").listdir())
        if kind == "bitlocker":
            ids = list(m.bde.identifiers)
            ident = str(ids[0]).lower() if ids else ""
        else:
            ks = getattr(m.luks, "_active_keyslot_id", None)
            ident = "" if ks is None else str(ks)
        return {"bind": f"{kind}:{ident}", "fstype": str(getattr(fs, "__type__", "?"))}
    except Exception:  # noqa: BLE001
        return None
    finally:
        kc.KEYCHAIN[:] = saved


def compatible(k, d):
    """这个值能不能用在这个卷上 → None（能试）或说明。"""
    if d.get("err"):
        return f"读不出加密卷的元数据（{d['err']}）"
    t = k["类型"]
    if d["kind"] == "luks" and t == "recovery_key":
        return "LUKS 卷没有 BitLocker 恢复密钥这一说"
    if not (d.get("has") or {}).get(t, True):
        return f"这个卷的保护方式是 {'、'.join(d['prot']) or '?'}，没有{TYPE_CN[t]}这一项，{TYPE_CN[t]}解不开它"
    return None


# ---------------------------------------------------------------- 检材
def is_image(p):
    n = p.name.lower()
    return n.endswith(IMG_EXT) or bool(re.search(r"\.(?:e|ex|l|s)01$", n))


def known_images():
    """case/*/files.tsv 第一行的来源 → [(编号, 镜像路径)]；只要磁盘镜像文件（本地目录、手机包不算）。"""
    out = []
    for ft in sorted(CASE.glob("*/files.tsv")):
        try:
            with open(ft, encoding="utf-8", errors="replace") as f:
                first = f.readline()
        except OSError:
            continue
        m = re.search(r"来源：(.+)$", first.strip())
        if not m:
            continue
        src = m.group(1).strip()
        p = Path(src) if Path(src).is_absolute() else ROOT / src
        if p.is_file() and is_image(p):
            out.append((ft.parent.name, p.as_posix()))  # D:/… 写法，和 fslist 记的来源一致，bash 里也能直接用
    return out


def pick_images(arg):
    imgs = known_images()
    if not arg:
        return imgs
    p = Path(arg)
    if p.is_file():
        rp = p.resolve()
        for eid, src in imgs:
            if Path(src).resolve() == rp:
                return [(eid, src)]
        return [("", str(p))]  # 还没有文件清单的镜像（例如刚拷到 tmp/nested/ 的）
    low = arg.lower()
    hit = [(e, s) for e, s in imgs if e.lower() == low] or \
          [(e, s) for e, s in imgs if low in e.lower() or low in Path(s).stem.lower()]
    if not hit:
        raise SystemExit(f"认不出 --image {arg}：case/ 里有文件清单的镜像是 {'、'.join(e for e, _ in imgs) or '（没有）'}；"
                         "也可以直接写镜像路径")
    return hit


def src_sig(src):
    try:
        s = Path(src).stat()
        return f"{s.st_size}:{int(s.st_mtime)}"
    except OSError:
        return ""


def norm_src(s):
    """比较镜像路径用：D:/x 和 D:\\x、相对工作区根目录的路径都算同一个。"""
    p = Path(str(s or "").strip())
    return os.path.normcase(os.path.normpath(str(p if p.is_absolute() else ROOT / p)))


def cached(eid, src):
    """locks.tsv 里这块镜像的记录（镜像文件没变过才算数），没有就 None。"""
    me = norm_src(src)
    rows = [r for r in read_tsv(LOCKS, LOCK_COLS) if r["编号"] == eid and norm_src(r["来源"]) == me]
    if not rows or rows[0]["源签名"] != src_sig(src):
        return None
    return rows


def save_locks(eid, src, vols, keys=None):
    keys = read_tsv(KEYS, KEY_COLS) if keys is None else keys
    sig, ts, me = src_sig(src), now(), norm_src(src)
    src = str(src).replace("\\", "/")
    new = []
    for d in vols:
        fs = d.get("fs")
        new.append({"编号": eid, "来源": src, "卷号": d["number"], "卷名": d["name"], "偏移": d["offset"], "大小": d["size"],
                    "类型": d["kind"], "保护方式": "、".join(d.get("prot", [])), "标识": ",".join(d.get("ids", [])),
                    "说明": clean(d.get("desc")), "状态": "已解开" if fs is not None else "未解开",
                    "解开用": kid_for(d, keys) or ("保护已暂停" if d.get("clear") else ""),
                    "文件系统": f"fs{fs}" if fs is not None else "", "检查时间": ts, "源签名": sig})
    if not vols:
        new.append({"编号": eid, "来源": src, "类型": "无", "检查时间": ts, "源签名": sig})
    with Lock("locks"):
        rows = [r for r in read_tsv(LOCKS, LOCK_COLS) if not (r["编号"] == eid and norm_src(r["来源"]) == me)]
        write_tsv(LOCKS, LOCK_COLS, rows + new)


def vol_name(eid, src, d):
    return (f"{eid or Path(src).name} 第 {d['number']} 个卷" + (f"「{d['name']}」" if d.get("name") else "")
            + f"（{gb(d['size'])}，{KIND_CN[d['kind']]}）")


def vol_lines(eid, vols, keys=None):
    """files.tsv 头部的 🔒（还锁着）/ 🔓（已解开）行。"""
    keys = read_tsv(KEYS, KEY_COLS) if keys is None else keys
    out = []
    for d in vols:
        head = (f"第 {d['number']} 个卷" + (f"「{d['name']}」" if d.get("name") else "")
                + f"（{gb(d['size'])}，起始字节 {d['offset']}）是 {KIND_CN[d['kind']]} 加密卷")
        extra = "；".join(x for x in (f"保护方式：{'、'.join(d['prot'])}" if d.get("prot") else "",
                                      f"卷说明：{d['desc']}" if d.get("desc") else "") if x)
        if d.get("fs") is not None:
            kid = kid_for(d, keys)
            how = f"用 {kid} 解开" if kid else ("保护已暂停，不用密钥" if d.get("clear") else "已解开")
            out.append(f"# 🔓 {head}，{how} → fs{d['fs']}（dissect 的工具打开这块镜像时自动解锁）" + (f"；{extra}" if extra else ""))
        else:
            out.append(f"# 🔒 {head}，没解开，里面的文件不在这份清单里" + (f"；{extra}" if extra else "")
                       + "。材料里找到恢复密钥或口令后：dx tools/volkey.py add \"<值>\" --where \"<出处>\""
                       + (f" --image {eid}" if eid else ""))
    return out


def dec_note(i, vols, keys=None):
    """解开的卷在 files.tsv 头部 fsN 那行后面加的说明。"""
    d = next((x for x in vols if x.get("fs") == i), None)
    if not d:
        return ""
    kid = kid_for(d, read_tsv(KEYS, KEY_COLS) if keys is None else keys)
    return f"；🔓 {KIND_CN[d['kind']]} 加密卷解开后的内容（第 {d['number']} 个卷，{gb(d['size'])}{'，' + kid if kid else ''}）"


def note_volumes(eid, src, t):
    """fslist 列清单时调：记下这块镜像的加密卷（locks.tsv），返回头部的 🔒/🔓 行。"""
    try:
        vols = enc_volumes(t)
        keys = read_tsv(KEYS, KEY_COLS)
        save_locks(eid, src, vols, keys)
        return vols, vol_lines(eid, vols, keys)
    except Exception:  # noqa: BLE001
        return [], []


# ---------------------------------------------------------------- 清单
def copy_smalltext(src, out, first):
    """smalltext.txt 里 fs 编号小于 first 的段原样抄过去（解开的卷的段重新生成）。"""
    keep = True
    try:
        with open(src, encoding="utf-8", errors="replace") as f:
            for ln in f:
                if ln.startswith("==== fs"):
                    m = re.match(r"==== fs(\d+):", ln)
                    if m:
                        keep = int(m.group(1)) < first
                if keep:
                    out.write(ln)
    except FileNotFoundError:
        pass


def refresh(eid, src, max_secs=300, text_mb=20, force=False):
    """按现在的解锁状态重写 case/<编号>/files.tsv 和 smalltext.txt：普通分区的行原样留着；解开的卷重新列一遍（两个加密卷
    先后解开时编号会变：dissect 按卷的顺序排在普通分区后面）；头部写 🔒/🔓 行；locks.tsv 跟着更新。"""
    import fslist

    reload_keychain()
    forget(src)
    res = {"vols": [], "dec": [], "walked": {}, "skipped": True, "made": [], "trunc": False, "secs": 0.0}
    t = target(src)
    if t is None:
        return res
    fss = list(t.filesystems)
    keys = read_tsv(KEYS, KEY_COLS)
    vols = enc_volumes(t)
    res["vols"] = vols
    save_locks(eid, src, vols, keys)
    dec = sorted(d["fs"] for d in vols if d.get("fs") is not None)
    res["dec"] = dec
    ft = CASE / eid / "files.tsv" if eid else None
    if ft is None or not ft.is_file():
        return res
    stx = ft.with_name("smalltext.txt")
    new_vl = vol_lines(eid, vols, keys)
    with Lock(f"refresh-{eid}", wait=1200):
        old = ft.read_text(encoding="utf-8", errors="replace").splitlines()
        head_end = next((i for i, ln in enumerate(old) if not ln.startswith("#")), len(old))
        old_vl = [ln for ln in old[:head_end] if ln.startswith(("# 🔒", "# 🔓"))]
        if old_vl == new_vl and not any(VOLKEY_TRUNC.match(ln) for ln in old) and not force:
            return res
        res["skipped"] = False
        first = dec[0] if dec else len(fss)
        labels = {}
        for ln in old[:head_end]:
            m = re.match(r"# fs(\d+) = ", ln)
            if m:
                labels[int(m.group(1))] = ln
        title = old[0] if old and old[0].startswith("# 文件清单") else f"# 文件清单（fslist.py）来源：{src}"
        heads = [title]
        for i, fs in enumerate(fss):
            if i < first and i in labels and "🔓" not in labels[i]:
                heads.append(labels[i])
            else:
                heads.append("# " + fslist.fs_label(fs, i) + ("" if "🔓" in fslist.fs_label(fs, i) else dec_note(i, vols, keys)))
        heads += new_vl
        if not fss:
            heads.append(NOFS_LINE)
        heads.append(COLS_LINE)
        body, tail = [], []
        for ln in old[head_end:]:
            if ln.startswith("#"):
                if ln.startswith("# ⚠") and not VOLKEY_TRUNC.match(ln):
                    tail.append(ln)
                continue
            m = re.match(r"fs(\d+)\t", ln)
            if m and int(m.group(1)) >= first:
                continue
            body.append(ln)
        tmp_t = ft.with_name(f"files.tsv.{os.getpid()}.tmp")
        tmp_x = stx.with_name(f"smalltext.txt.{os.getpid()}.tmp")
        t0 = time.time()
        w = None
        with open(tmp_t, "w", encoding="utf-8", newline="\n") as tsv, open(tmp_x, "w", encoding="utf-8", newline="\n") as txt:
            tsv.write("\n".join(heads + body) + "\n")
            copy_smalltext(stx, txt, first)
            for i in dec:
                fs = fss[i]
                is_win = "Windows" in fslist.fs_label(fs, i)
                w2 = fslist.Walker(t0 + max_secs, 64, text_mb, tsv, txt, win=is_win)
                if w is not None:
                    w2.text_bytes = w.text_bytes
                w2.walk_fs(fs, f"fs{i}", ("/Users", "/ProgramData") if is_win else ())
                res["walked"][i] = {"files": w2.n_files, "dirs": w2.n_dirs, "text": w2.n_text, "errors": w2.errors,
                                    "trunc": w2.truncated}
                w = w2
                if w2.truncated:
                    res["trunc"] = True
                    tail.append(f"# ⚠ fs{i}（volkey 解开的加密卷）只列了 {max_secs} 秒，没列完：dx tools/volkey.py scan {eid} "
                                "--max-secs 3600 接着列")
                    break
            if tail:
                tsv.write("\n".join(tail) + "\n")
        replace_retry(tmp_t, ft)
        replace_retry(tmp_x, stx)
        res["secs"] = time.time() - t0
    if dec:
        try:
            import prep

            res["made"] = prep.nested_archives(src, ft, eid, lambda m: None, only={f"fs{i}" for i in dec})
        except TypeError:  # 旧版 prep 没有 only 参数：不列，免得把普通分区的包重列一遍
            res["made"] = []
        except Exception as e:  # noqa: BLE001
            res["made"] = [f"（列压缩包出错：{type(e).__name__}）"]
        try:  # 卷里的图也进图片 OCR 索引（后台认，马上返回）
            res["made"] += prep.ocr_index_auto(eid, lambda m: None) if eid else []
        except Exception:  # noqa: BLE001
            pass
    try:
        import casemap

        f = getattr(casemap, "splice_evidence", None)
        if f:
            f(eid)
    except Exception:  # noqa: BLE001
        pass
    return res


# ---------------------------------------------------------------- 等人工
VOL_HOLD = {"bitlocker": re.compile(r"BitLocker|\bBDE\b|FVE|恢复密钥|recovery\s*key", re.I),
            "luks": re.compile(r"LUKS|dm-crypt|cryptsetup", re.I)}
GENERIC_HOLD = re.compile(r"加密(?:的)?(?:分区|卷|磁盘|盘)|(?:分区|卷|磁盘|[A-Za-z]\s*盘)\S{0,6}加密|encrypted\s+(?:volume|partition|drive)", re.I)
NOT_VOL = re.compile(r"VeraCrypt|TrueCrypt|压缩包|\.(?:zip|rar|7z)\b|文档|Office|\.docx?\b|\.xlsx?\b|PDF|数据库|SQLCipher|"
                     r"EnMicroMsg|keystore|钱包|容器文件", re.I)


def hold_note(g):
    eid, src, d = g["eid"], g["src"], g["d"]
    fs = f"fs{g['fs']}" if g.get("fs") is not None else "（清单编号见 files.tsv 头部）"
    s = (f"volkey 用 {g['k']['编号']}（{TYPE_CN[g['k']['类型']]}，出处：{g['k']['出处']}）解开了 {vol_name(eid, src, d)} → {fs}"
         f"（{g.get('fstype', '?')}）。")
    if eid:
        s += f"文件清单已并入 case/{eid}/files.tsv（{fs} 开头的行）和 smalltext.txt，cs 能搜到；"
    s += (f"看根目录 dx tools/fslist.py ls \"{Path(src).as_posix()}\" \"{fs}:/\"；"
          "dissect 的工具（fslist、target-query、win_facts…）打开这块镜像时自动解锁。")
    return s


def resolve_holds(got):
    """解开了加密卷：登记过这个卷的"等人工"自动销项（只认 BitLocker/LUKS/加密分区一类，不碰 VeraCrypt、压缩包、文档）。"""
    if not got:
        return []
    import wp

    multi = len({r["编号"] or r["来源"] for r in read_tsv(LOCKS, LOCK_COLS) if r["类型"] in KIND_CN})
    done = []
    with wp.Lock():
        hs = wp.load_holds()
        for h in hs:
            if h.get("status") == "done":
                continue
            what = f"{h.get('kind', '')} {h.get('obj', '')}"
            low = f"{what} {h.get('clue', '')}".lower()
            for g in got:
                kind = g["d"]["kind"]
                if not (VOL_HOLD[kind].search(what) or (GENERIC_HOLD.search(what) and not NOT_VOL.search(what))):
                    continue
                names = {x.lower() for x in (g["eid"], Path(g["src"]).stem) if x}
                if not (any(n in low for n in names) or multi <= 1):
                    continue
                h.update(status="done", done_time=dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), note=hold_note(g))
                done.append((h, g))
                break
        if done:
            wp.save_holds(hs)
    return done


# ---------------------------------------------------------------- 试解
def attempt(keys, images):
    """keys 里的值，对 images 里还锁着的加密卷各试一次（试过的组合不再试）→ (解开的, 说明, 查过的镜像)。"""
    got, notes, looked = [], [], []
    for eid, src in images:
        name = eid or Path(src).name
        c = cached(eid, src)
        if c is not None and not any(r["类型"] in KIND_CN and r["状态"] != "已解开" for r in c):
            looked.append(f"{name}（{'加密卷都已解开' if any(r['类型'] in KIND_CN for r in c) else '没有加密卷'}）")
            continue
        t = target(src)
        if t is None:
            looked.append(f"{name}（打不开）")
            continue
        vols = enc_volumes(t)
        save_locks(eid, src, vols)
        locked = [d for d in vols if d.get("fs") is None]
        looked.append(f"{name}（{len(vols)} 个加密卷，{len(locked)} 个锁着）" if vols else f"{name}（没有加密卷）")
        for d in locked:
            tag = f"{eid or src}#{d['offset']}"
            for k in keys:
                if tag in k.get("试过", "").split(";"):
                    continue
                why = compatible(k, d)
                if why:
                    notes.append(f"{vol_name(eid, src, d)}：{k['编号']}——{why}")
                    continue
                t0 = time.time()
                r = try_key(d["obj"], d["kind"], k["类型"], k["值"])
                update_key(k["编号"], tried=tag, bind=r["bind"] if r else None)
                k["试过"] = ";".join(x for x in (k.get("试过", ""), tag) if x)
                if r:
                    got.append({"eid": eid, "src": src, "offset": d["offset"], "d": d, "k": k, **r})
                    break
                notes.append(f"{vol_name(eid, src, d)}：{k['编号']}（{TYPE_CN[k['类型']]}）没解开（试了 {time.time() - t0:.0f} 秒）")
    return got, notes, looked


def run_keys(keys, images, max_secs, quiet=False):
    """试解 → 刷新解开了的镜像的清单 → 销项等人工 → 打印。返回解开的列表。"""
    got, notes, looked = attempt(keys, images)
    by = {}
    for g in got:
        by.setdefault((g["eid"], g["src"]), []).append(g)
    for (eid, src), gs in by.items():
        r = refresh(eid, src, max_secs=max_secs, force=True)
        for g in gs:
            d = next((x for x in r["vols"] if x["offset"] == g["offset"]), None)
            g["fs"] = d.get("fs") if d else None
            g["r"] = r
            cur = next((x for x in read_tsv(KEYS, KEY_COLS) if x["编号"] == g["k"]["编号"]), {}).get("结果", "")
            add = f"解开 {vol_name(eid, src, g['d'])} → fs{g['fs']}"
            update_key(g["k"]["编号"], result=(f"{cur}；{add}" if cur.startswith("解开") and add not in cur else add))
    for k in keys:
        if not any(g["k"]["编号"] == k["编号"] for g in got):
            row = next((x for x in read_tsv(KEYS, KEY_COLS) if x["编号"] == k["编号"]), None)
            if row and not row["绑定"] and row["试过"]:
                update_key(k["编号"], result=f"没解开（试过 {len(row['试过'].split(';'))} 个加密卷）")
    done = resolve_holds(got)
    for (eid, src), gs in by.items():
        r = gs[0]["r"]
        for g in gs:
            d = g["d"]
            print(f"✓ 解开：{vol_name(eid, src, d)}，用 {g['k']['编号']} → fs{g['fs']}（{g['fstype']}）"
                  + (f"；卷说明：{d['desc']}" if d.get("desc") else ""))
        if eid:
            for i, wk in sorted(r["walked"].items()):
                print(f"  文件清单：case/{eid}/files.tsv 里 fs{i} 开头的行（{wk['files']} 个文件、{wk['dirs']} 个目录"
                      f"{'，⚠ 没列完' if wk['trunc'] else ''}），小文本 {wk['text']} 个并入 smalltext.txt；cs 现在能搜到里面。")
            if r["trunc"]:
                print(f"  ⚠ 列了 {max_secs} 秒还没列完：dx tools/volkey.py scan {eid} --max-secs 3600 接着列（可以放后台）")
            for m in r["made"]:
                print(f"  压缩包：{m}")
        else:
            print(f"  这块镜像还没有文件清单：dx tools/fslist.py \"{Path(src).as_posix()}\" --name <编号>-<子名> 生成（会自动解锁）")
        for g in gs:
            print(f"  看根目录：dx tools/fslist.py ls \"{Path(src).as_posix()}\" \"fs{g['fs']}:/\"")
        print("  以后 dissect 的工具（fslist、target-query、target-fs、win_facts…）打开这块镜像都自动解锁，不用再给密钥。")
    for h, g in done:
        print(f"等人工 {h['id']}（{h.get('kind') or '加密'}：{h.get('obj')}）已自动销项，关联第 {'、'.join(h.get('qids', []))} 题。")
    if not quiet and not got:
        for x in notes[:8]:
            print(f"  {x}")
        if len(notes) > 8:
            print(f"  …还有 {len(notes) - 8} 条")
        if looked:
            print(f"  查过：{'；'.join(looked)}")
    return got


def warn_many():
    bad = [r for r in read_tsv(KEYS, KEY_COLS) if not r["绑定"] and r["试过"]]
    if len(bad) >= 5:
        print(f"⚠ 已经有 {len(bad)} 个值一个卷也没解开。规矩：只登记材料里现成找到的值（写清出处），不猜、不爆破；"
              "材料里找不到就 wp.py hold 登记等人工。")


# ---------------------------------------------------------------- 钩子
HOOK_SRC = r'''"""fx 加密卷钩子（tools/volkey.py install 生成，别手改）。

dissect 的钥匙链模块一加载，就把 case/keys.tsv 里已经验证过的 BitLocker/LUKS 密钥（"绑定"列不空的行）登记进去：
target-query、target-fs、fslist、win_facts… 打开镜像时这些卷自动解锁（只读）。
FX_NO_KEYS=1 关掉；FX_KEYS_FILE=<路径> 换一份密钥表（测试用）。
"""
import importlib.machinery
import logging
import os
import sys

KEYS_FILE = @KEYS_FILE@
NAME = "dissect.target.helpers.keychain"


def rows(path):
    out = []
    try:
        with open(path, encoding="utf-8-sig") as f:
            for line in f:
                c = line.rstrip("\r\n").split("\t")
                if len(c) >= 7 and c[0].startswith("K-") and c[6].strip():
                    out.append(c)
    except OSError:
        pass
    return out


def register(kc, path=None):
    if os.environ.get("FX_NO_KEYS"):
        return 0
    n = 0
    lg = logging.getLogger(NAME)  # register_key 会把密钥原文写进 INFO 日志（target-query -v 时会显示），登记时关掉
    was = lg.disabled
    lg.disabled = True
    try:
        for c in rows(path or os.environ.get("FX_KEYS_FILE") or KEYS_FILE):
            for b in c[6].split(";"):
                prov, _, ident = b.strip().partition(":")
                if not prov:
                    continue
                try:
                    kc.register_key(kc.KeyType(c[1]), c[2], identifier=ident or None, provider=prov, is_wildcard=True)
                    n += 1
                except Exception:
                    pass
    finally:
        lg.disabled = was
    return n


class _Loader:
    def __init__(self, orig):
        self.orig = orig

    def __getattr__(self, name):
        return getattr(self.orig, name)

    def create_module(self, spec):
        return self.orig.create_module(spec)

    def exec_module(self, module):
        self.orig.exec_module(module)
        try:
            module.FX_KEYS_REGISTERED = register(module)
        except Exception as e:
            module.FX_KEYS_ERROR = repr(e)


class _Finder:
    fx_volkey = True

    def find_spec(self, fullname, path=None, target=None):
        if fullname != NAME:
            return None
        spec = importlib.machinery.PathFinder.find_spec(fullname, path)
        if spec is not None and spec.loader is not None and not isinstance(spec.loader, _Loader):
            spec.loader = _Loader(spec.loader)
        return spec


if not any(getattr(f, "fx_volkey", False) for f in sys.meta_path):
    sys.meta_path.insert(0, _Finder())
'''
PTH_SRC = r'import sys; exec("try:\n    import fx_volkey_hook\nexcept Exception:\n    pass")' + "\n"


def install(quiet=False):
    if not SITE.is_dir():
        if not quiet:
            print(f"没找到 dissect-env 的 site-packages：{SITE}")
        return False
    want = {HOOK_PY: HOOK_SRC.replace("@KEYS_FILE@", repr(str(HOOK_KEYS))), HOOK_PTH: PTH_SRC}
    changed = []
    for p, s in want.items():
        try:
            if p.is_file() and p.read_text(encoding="utf-8") == s:
                continue
            p.write_text(s, encoding="utf-8", newline="\n")
            changed.append(p.name)
        except OSError as e:
            if not quiet:
                print(f"写不了 {p}：{e}")
            return False
    if not quiet:
        print(("钩子已装好（写了 " + "、".join(changed) + "）" if changed else "钩子本来就装好了") + f"：{SITE.as_posix()}")
    return True


# ---------------------------------------------------------------- 命令
def cmd_add(a):
    install(quiet=True)
    where = clean(a.where)
    if not where:
        print("没登记：--where 要写出处（哪个文件、第几题的答案、用户给的）。规矩：只用材料里现成的值，不猜、不爆破。")
        return 2
    images = pick_images(a.image)
    vals = values_from(a.value, a.type, images)
    rc = 0
    for ktype, val, prob in vals:
        if prob:
            print(f"没登记：{prob}")
            rc = 2
            continue
        row, new = register(ktype, val, where)
        print(("已登记 " if new else "这个值登记过了：") + f"{row['编号']}（{TYPE_CN[ktype]}，出处：{row['出处']}）")
        if not images:
            print("  case/ 里没有带文件清单（files.tsv）的磁盘镜像可试；用 --image <镜像路径> 指明要解哪块。")
            rc = rc or 1
            continue
        got = run_keys([row], images, a.max_secs)
        if not got:
            fresh = next((x for x in read_tsv(KEYS, KEY_COLS) if x["编号"] == row["编号"]), row)
            if fresh.get("绑定"):
                print(f"  它之前已经解开过：{fresh['结果']}")
            else:
                print("没解开。值留在 case/keys.tsv（fx 的线索板会把它给卡在口令上的题）；有新检材时 prep 会再试一遍。"
                      "VeraCrypt、压缩包、文档这类加密不归 volkey：wp.py hold 登记等人工。")
                rc = rc or 1
    warn_many()
    return rc


def cmd_scan(a):
    install(quiet=True)
    images = [img for e in a.eids for img in pick_images(e)] if a.eids else known_images()
    keys = read_tsv(KEYS, KEY_COLS)
    got = run_keys(keys, images, a.max_secs, quiet=True) if keys else []
    done = {(g["eid"], g["src"]) for g in got}
    for eid, src in images:
        if (eid, src) in done or not eid:
            continue
        c = cached(eid, src)
        if c is not None and not any(r["类型"] in KIND_CN for r in c):
            continue
        r = refresh(eid, src, max_secs=a.max_secs)
        if not r["skipped"] and not a.quiet:
            n = sum(1 for d in r["vols"] if d.get("fs") is None)
            print(f"{eid}：files.tsv 头部写上了加密卷状态（{len(r['vols'])} 个加密卷，{n} 个锁着）"
                  + ("，解开的卷重新列了一遍" if r["walked"] else ""))
    if not a.quiet:
        show_locks({e for e, _ in images})
    return 0


def show_locks(eids=None):
    rows = [r for r in read_tsv(LOCKS, LOCK_COLS) if r["类型"] in KIND_CN and (eids is None or r["编号"] in eids)]
    if not rows:
        print("没有发现加密卷（BitLocker/LUKS）。" if eids is None or eids else "")
        return
    print("加密卷（case/locks.tsv）：")
    for r in rows:
        d = {"number": r["卷号"], "name": r["卷名"], "size": r["大小"], "kind": r["类型"]}
        st = f"已解开 → {r['文件系统']}（{r['解开用'] or '?'}）" if r["状态"] == "已解开" else f"没解开（保护方式：{r['保护方式'] or '?'}）"
        print(f"  {vol_name(r['编号'], r['来源'], d)}：{st}" + (f"；卷说明：{r['说明']}" if r["说明"] else ""))


def cmd_list(a):
    rows = read_tsv(KEYS, KEY_COLS)
    if rows:
        print(f"已登记的值（case/keys.tsv，{len(rows)} 个{'' if a.show else '；--show 显示原值'}）：")
        for r in rows:
            print(f"  {r['编号']} {TYPE_CN.get(r['类型'], r['类型'])} {r['值'] if a.show else mask(r)}｜出处：{r['出处']}｜"
                  f"{r['结果'] or '还没试'}")
    else:
        print("还没有登记的值。")
    show_locks()
    return 0


def cmd_rm(a):
    kid = a.kid.strip().upper()
    with Lock("keys"):
        rows = read_tsv(KEYS, KEY_COLS)
        r = next((x for x in rows if x["编号"] == kid), None)
        if not r:
            print(f"没有 {kid}。现有：{'、'.join(x['编号'] for x in rows) or '无'}")
            return 2
        if r["绑定"] and not a.force:
            print(f"{kid} 已经解开过加密卷（{r['结果']}）。真要删加 --force：删了以后 dissect 不再自动解锁这些卷，"
                  "再跑 dx tools/volkey.py scan 会把 files.tsv 里它们的行去掉。")
            return 2
        rows.remove(r)
        write_tsv(KEYS, KEY_COLS, rows)
    print(f"已删除 {kid}。")
    return 0


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    import logging

    logging.disable(logging.ERROR)  # 锁着的卷每次打开都报"Failed to unlock BDE volume"；状态由本脚本自己说
    ap = argparse.ArgumentParser(description="加密卷（BitLocker/LUKS）钥匙登记，见文件开头的说明")
    sp = ap.add_subparsers(dest="cmd")
    p = sp.add_parser("add")
    p.add_argument("value")
    p.add_argument("--where", default="")
    p.add_argument("--image")
    p.add_argument("--type")
    p.add_argument("--max-secs", type=int, default=300)
    p = sp.add_parser("scan")
    p.add_argument("eids", nargs="*")
    p.add_argument("--max-secs", type=int, default=900)
    p.add_argument("--quiet", action="store_true")
    p = sp.add_parser("list")
    p.add_argument("--show", action="store_true")
    p = sp.add_parser("rm")
    p.add_argument("kid")
    p.add_argument("--force", action="store_true")
    sp.add_parser("install")
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help", "help"):
        print(__doc__)
        return 0 if len(sys.argv) >= 2 else 1
    a = ap.parse_args()
    if a.cmd in ("add", "scan"):
        import fslist

        fslist.need_dissect()
        return cmd_add(a) if a.cmd == "add" else cmd_scan(a)
    if a.cmd == "list":
        return cmd_list(a)
    if a.cmd == "rm":
        return cmd_rm(a)
    if a.cmd == "install":
        return 0 if install() else 1
    print(__doc__)
    return 1


if __name__ == "__main__":
    sys.exit(main())
