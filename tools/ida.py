"""无界面调用 IDA Pro 9.5（idalib + Hex-Rays 反编译器）做静态逆向。只读：先把样本拷到 cache/ida/ 再分析，检材原件不动。

用法：python tools/ida.py <文件> <命令> [参数] [--max N] [--rebuild]
  info                    格式、架构、入口、编译器、段（含熵，提示加壳）、导入 DLL、函数/字符串数量、main 在哪
  funcs [词]              函数列表（地址 大小 名字）。默认只列非库函数、按大小排序；给词就按名字过滤
  strings [词]            字符串（ASCII + UTF-16），每条后面带引用它的函数；给词就过滤（不分大小写）
  imports [词]            导入函数（按 DLL 分组），给词就过滤，如 crypt / http / reg / socket
  exports                 导出函数
  decomp <函数|地址>       Hex-Rays 伪代码（反编译失败退回反汇编）
  disasm <函数|地址>       反汇编
  xrefs <名字|地址|"字符串">  谁引用了它：所在函数、地址、那一行反汇编
  find <文本>             一步到位：搜含这段文本的字符串 → 找引用它的函数 → 直接给这些函数的伪代码（最多 3 个）
  callers <函数> / callees <函数>   调用关系
  main                    找 main / WinMain / DllMain / JNI_OnLoad / main.main 并反编译
  bytes <地址> [长度]      看一段字节（十六进制 + ASCII）
  crypto                  认加密/哈希/编码算法：找 AES/DES/SM4 S 盒、MD5/SHA/SM3 常量、TEA delta、ChaCha、换表 Base64、
                          RSA 密钥 blob 等（tools/cryptoscan.py 的表），并给出用到它们的函数，接着 decomp 那个函数
  py "<IDAPython 代码>"    兜底：在数据库上跑一段 IDAPython（print 的内容会输出）
地址写 0x401000 或 401000；函数可写名字或名字的一部分（唯一匹配时）。
第一次分析一个样本要几秒到几分钟（看大小），之后复用 cache/ida/ 里的数据库，一两秒出结果。
"""
import hashlib
import io
import math
import os
import re
import shutil
import subprocess
import sys
import time
from contextlib import redirect_stdout

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IDADIR = os.environ.get("IDADIR") or r"D:\IDA_Professional_9.5"
# IDA 的 IDAPython 绑定的是 uv 的 CPython 3.13（注册表 Python3TargetDLL），dissect-env 就是基于它建的
DX_PY = os.path.join(ROOT, "tools", "dissect-env", "Scripts", "python.exe")
CACHE = os.path.join(ROOT, "cache", "ida")
FULL = False  # --full：伪代码不折叠局部变量声明
MAIN_NAMES = ["main", "_main", "wmain", "_wmain", "WinMain", "wWinMain", "_WinMain@16", "DllMain", "_DllMain@12",
              "DllEntryPoint", "JNI_OnLoad", "main_main", "main.main", "start", "_start"]


def die(msg, code=2):
    print(msg)
    sys.exit(code)


def norm_path(p):
    p = p.strip().strip('"').strip("'")
    m = re.match(r"^/([a-zA-Z])/(.*)$", p)  # Git Bash 的 /c/xxx
    if m:
        p = f"{m.group(1).upper()}:/{m.group(2)}"
    return os.path.abspath(p)


def file_key(path):
    st = os.stat(path)
    h = hashlib.sha1()
    with open(path, "rb") as f:
        if st.st_size <= 256 * 1024 * 1024:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        else:  # 太大就只取头尾各 64MB + 大小
            h.update(f.read(64 << 20))
            f.seek(-64 << 20, 2)
            h.update(f.read(64 << 20))
            h.update(str(st.st_size).encode())
    return h.hexdigest()[:16]


class Lock:
    def __init__(self, path):
        self.path = path
        self.fd = None

    def __enter__(self):
        t0 = time.time()
        while True:
            try:
                self.fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                os.write(self.fd, str(os.getpid()).encode())
                return self
            except FileExistsError:
                # 锁超过 15 分钟当作残留（上次进程被杀）
                try:
                    if time.time() - os.path.getmtime(self.path) > 900:
                        os.remove(self.path)
                        continue
                except OSError:
                    pass
                if time.time() - t0 > 180:
                    die(f"[ida] 这个样本的数据库正被另一个 ida.py 进程占用（{self.path}），等了 3 分钟。别同时对同一个样本跑多条 ida.py。")
                time.sleep(1)

    def __exit__(self, *a):
        try:
            os.close(self.fd)
            os.remove(self.path)
        except OSError:
            pass


def parse_ea(s):
    s = s.strip()
    if re.fullmatch(r"(0x)?[0-9a-fA-F]{4,16}h?", s):
        return int(s.lower().rstrip("h").replace("0x", ""), 16)
    return None


def main():
    argv = sys.argv[1:]
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return
    # 不是 dissect-env 的 Python 就换它重跑（IDA 绑定的是那个 Python）
    if not os.environ.get("IDA_CHILD") and os.path.normcase(os.path.abspath(sys.executable)) != os.path.normcase(DX_PY) and os.path.isfile(DX_PY):
        env = dict(os.environ, IDA_CHILD="1", PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
        sys.exit(subprocess.call([DX_PY, os.path.abspath(__file__), *argv], env=env))
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        pass
    import warnings

    warnings.filterwarnings("ignore", category=DeprecationWarning)  # IDA 9.5 把 get_func/getseg 等标成过时，但还能用

    maxn = 200
    rebuild = False
    rest = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--max" and i + 1 < len(argv):
            maxn = int(argv[i + 1])
            i += 2
            continue
        if a == "--rebuild":
            rebuild = True
            i += 1
            continue
        if a == "--full":
            global FULL
            FULL = True
            i += 1
            continue
        rest.append(a)
        i += 1
    if len(rest) < 2:
        die("用法：python tools/ida.py <文件> <命令> [参数]（python tools/ida.py -h 看全部命令）")
    src = norm_path(rest[0])
    cmd = rest[1].lower()
    args = rest[2:]
    if not os.path.isfile(src):
        die(f"[ida] 找不到文件：{src}")

    key = file_key(src)
    wdir = os.path.join(CACHE, key)
    os.makedirs(wdir, exist_ok=True)
    base = os.path.basename(src)
    work = os.path.join(wdir, base)
    idb = work + (".i64")
    with Lock(os.path.join(wdir, ".lock")):
        if rebuild:
            for f in os.listdir(wdir):
                if f != ".lock":
                    try:
                        os.remove(os.path.join(wdir, f))
                    except OSError:
                        pass
        fresh = not os.path.exists(idb)
        if fresh and not os.path.exists(work):
            shutil.copy2(src, work)
        os.environ["IDADIR"] = IDADIR
        sys.path.insert(0, os.path.join(IDADIR, "idalib", "python"))
        t0 = time.time()
        try:
            import idapro  # noqa: F401
        except Exception as e:  # noqa: BLE001
            die(f"[ida] 加载 idalib 失败：{e}")
        if fresh:
            print(f"[ida] 第一次分析 {base}（{os.path.getsize(work) / 1048576:.1f} MB），数据库存到 cache/ida/{key}/ …", flush=True)
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = idapro.open_database(idb if not fresh else work, True)
        if rc != 0:
            die(f"[ida] IDA 打不开这个文件（返回码 {rc}）。可能不是可执行文件/库，或格式 IDA 不认；先 `file` 看类型。")
        import ida_auto

        ida_auto.auto_wait()
        if fresh:
            print(f"[ida] 分析完成，用时 {time.time() - t0:.0f} 秒", flush=True)
        try:
            out = run(cmd, args, maxn)
        finally:
            idapro.close_database(True)
    if out:
        lines = out.rstrip("\n").split("\n")
        if len(lines) > maxn:
            lines = lines[:maxn] + [f"…（共 {len(lines)} 行，只显示前 {maxn} 行；加 --max N 看更多，或给个词过滤）"]
        print("\n".join(lines))


# ---------------- 以下在 IDA 里执行 ----------------

def run(cmd, args, maxn):
    import ida_bytes
    import ida_funcs
    import ida_hexrays
    import ida_ida
    import ida_lines
    import ida_loader
    import ida_nalt
    import ida_name
    import ida_segment
    import ida_typeinf
    import ida_xref
    import idautils
    import idc

    BAD = 0xFFFFFFFFFFFFFFFF
    have_hr = False
    try:
        have_hr = bool(ida_hexrays.init_hexrays_plugin())
    except Exception:  # noqa: BLE001
        pass

    def demangled(name):
        try:
            d = idc.demangle_name(name, idc.get_inf_attr(idc.INF_SHORT_DN))
            return d or name
        except Exception:  # noqa: BLE001
            return name

    def short(name):
        """C++ 修饰名 → 可读短名（去参数表），给引用列表用"""
        if not name:
            return name
        d = demangled(name)
        if "(" in d:
            d = d[: d.index("(")]
        return d if len(d) <= 60 else d[:57] + "…"

    def fname(ea):
        f = ida_funcs.get_func(ea)
        if not f:
            return None
        return short(ida_funcs.get_func_name(f.start_ea))

    def resolve(s):
        """名字或地址 → 地址；函数名可以只写一部分（唯一匹配）"""
        ea = parse_ea(s)
        if ea is not None and ida_bytes.is_loaded(ea):
            return ea, None
        ea = ida_name.get_name_ea(BAD, s)
        if ea != BAD:
            return ea, None
        low = s.lower()
        hits = []
        for f in idautils.Functions():
            n = ida_funcs.get_func_name(f)
            if low in n.lower() or low in demangled(n).lower():
                hits.append((f, n))
        exact = [h for h in hits if low.strip("_") in (h[1].lower().strip("_"), short(h[1]).lower().strip("_"))]
        if len(exact) == 1:
            return exact[0][0], None
        if len(hits) == 1:
            return hits[0][0], None
        if hits:
            return None, "名字不唯一，候选：" + "；".join(f"{n} @{f:#x}" for f, n in hits[:15]) + ("…" if len(hits) > 15 else "")
        # 再试导入名
        for i in range(ida_nalt.get_import_module_qty()):
            found = []

            def cb(ea, name, ordv, found=found):
                if name and low == name.lower():
                    found.append(ea)
                return True

            ida_nalt.enum_import_names(i, cb)
            if found:
                return found[0], None
        return None, f"找不到 {s}：不是地址、函数名，也不是导入函数。先 `funcs {s}` 或 `imports {s}` 看看。"

    def decompile_text(ea, limit=None):
        f = ida_funcs.get_func(ea)
        if not f:
            return f"{ea:#x} 不在任何函数里（可能是数据）。用 bytes 看。"
        if have_hr:
            try:
                cf = ida_hexrays.decompile(f.start_ea)
                if cf:
                    txt = str(cf)
                    head = f"// {short(ida_funcs.get_func_name(f.start_ea))} @ {f.start_ea:#x}（{f.end_ea - f.start_ea} 字节）\n"
                    lines = txt.split("\n")
                    # 局部变量声明一大串对读逻辑没用，超过 8 行就折叠（--full 保留）
                    if not FULL and "{" in lines:
                        b = lines.index("{") + 1
                        e = b
                        while e < len(lines) and lines[e].strip():
                            e += 1
                        if e - b > 8:
                            keep = [x for x in lines[b:e] if re.search(r"\[\w+\];|BYREF", x)][:6]
                            lines = lines[:b] + keep + [f"  // （省略 {e - b - len(keep)} 行局部变量声明，要看加 --full）"] + lines[e:]
                    if limit and len(lines) > limit:
                        lines = lines[:limit] + [f"// …（共 {len(lines)} 行，只显示前 {limit} 行）"]
                    return head + "\n".join(lines)
            except Exception as e:  # noqa: BLE001
                return f"// 反编译失败（{e}），改给反汇编：\n" + disasm_text(f.start_ea, limit or 150)
        return "// 没有可用的反编译器，给反汇编：\n" + disasm_text(f.start_ea, limit or 150)

    def disasm_text(ea, limit=150):
        f = ida_funcs.get_func(ea)
        items = list(idautils.FuncItems(f.start_ea)) if f else []
        if not items:
            items = []
            cur = ea
            for _ in range(limit):
                items.append(cur)
                cur = idc.next_head(cur, BAD)
                if cur == BAD:
                    break
        out = []
        for x in items[:limit]:
            out.append(f"{x:#x}  {ida_lines.tag_remove(idc.generate_disasm_line(x, 0) or '')}")
        if len(items) > limit:
            out.append(f"…（共 {len(items)} 条指令）")
        return "\n".join(out)

    def string_list():
        s = idautils.Strings(default_setup=False)
        s.setup(strtypes=[ida_nalt.STRTYPE_C, ida_nalt.STRTYPE_C_16], minlen=4, ignore_instructions=True, display_only_existing_strings=False)
        res = []
        for it in s:
            try:
                txt = str(it)
            except Exception:  # noqa: BLE001
                continue
            res.append((it.ea, txt, it.strtype))
        return res

    def refs_to(ea):
        out = []
        for x in idautils.XrefsTo(ea, 0):
            out.append((x.frm, fname(x.frm)))
        return out

    def entropy(data):
        if not data:
            return 0.0
        cnt = [0] * 256
        for b in data:
            cnt[b] += 1
        n = len(data)
        return -sum(c / n * math.log2(c / n) for c in cnt if c)

    def find_main():
        for n in MAIN_NAMES:
            ea = ida_name.get_name_ea(BAD, n)
            if ea != BAD and ida_funcs.get_func(ea):
                return ea, n
        return None, None

    o = []
    p = o.append

    if cmd == "info":
        p(f"文件：{ida_nalt.get_root_filename()}  类型：{ida_loader.get_file_type_name()}")
        p(f"处理器：{ida_ida.inf_get_procname()}  {'64' if ida_ida.inf_is_64bit() else '32'} 位  入口：{ida_ida.inf_get_start_ea():#x}")
        try:
            p(f"编译器：{ida_typeinf.get_compiler_name(ida_ida.inf_get_cc_id())}")
        except Exception:  # noqa: BLE001
            pass
        try:
            p(f"MD5：{ida_nalt.retrieve_input_file_md5().hex()}  SHA256：{ida_nalt.retrieve_input_file_sha256().hex()}")
        except Exception:  # noqa: BLE001
            pass
        fs = list(idautils.Functions())
        lib = sum(1 for f in fs if ida_funcs.get_func(f).flags & (ida_funcs.FUNC_LIB | ida_funcs.FUNC_THUNK))
        p(f"函数：{len(fs)} 个（库/跳板函数 {lib} 个）  反编译器：{'有' if have_hr else '无'}")
        mea, mn = find_main()
        if mea:
            p(f"主函数：{mn} @ {mea:#x}（`main` 命令直接反编译）")
        p("段：")
        packed = []
        for sea in idautils.Segments():
            seg = ida_segment.getseg(sea)
            name = ida_segment.get_segm_name(seg)
            size = seg.end_ea - seg.start_ea
            data = ida_bytes.get_bytes(seg.start_ea, min(size, 4 << 20)) or b""
            ent = entropy(data)
            perm = "".join(c if seg.perm & m else "-" for c, m in (("r", 4), ("w", 2), ("x", 1)))
            p(f"  {name:<12} {seg.start_ea:#x}-{seg.end_ea:#x}  {size:>9}  {perm}  熵 {ent:.2f}")
            if ent > 7.2 or re.search(r"upx|vmp|themida|aspack|mpress|petite|enigma|\.packed", name, re.I):
                packed.append(name)
        mods = []
        total = 0
        for i in range(ida_nalt.get_import_module_qty()):
            names = []
            ida_nalt.enum_import_names(i, lambda ea, n, ordv, names=names: names.append(n) or True)
            total += len(names)
            mods.append(f"{ida_nalt.get_import_module_name(i)}({len(names)})")
        p(f"导入：{total} 个，来自 {', '.join(mods[:30])}")
        if packed or (total and total < 15):
            p(f"⚠ 疑似加壳/压缩：{'高熵或壳特征段 ' + ','.join(packed) if packed else ''}{'；导入很少' if total and total < 15 else ''}。先脱壳或看字符串/资源，伪代码可能是壳的。")
        try:
            strs = string_list()
            p(f"字符串：{len(strs)} 条（`strings 词` 过滤，`find 词` 直接看用到它的代码）")
        except Exception:  # noqa: BLE001
            pass
        tname = ida_loader.get_file_type_name().lower()
        if ".net" in tname or "cli" in tname:
            p("⚠ 这是 .NET 程序：Hex-Rays 不反编译 IL。看类名/方法名用 funcs，字符串用 strings；要 C# 源码得用 ILSpy/dnSpy 一类工具。")

    elif cmd == "funcs":
        word = args[0].lower() if args else None
        rows = []
        for f in idautils.Functions():
            fn = ida_funcs.get_func(f)
            n = ida_funcs.get_func_name(f)
            dn = demangled(n)
            islib = bool(fn.flags & (ida_funcs.FUNC_LIB | ida_funcs.FUNC_THUNK))
            if word:
                if word not in n.lower() and word not in dn.lower():
                    continue
            elif islib:
                continue
            rows.append((fn.end_ea - fn.start_ea, f, dn, islib))
        rows.sort(key=lambda r: (-r[0], r[1]) if not word else (r[1],))
        p(f"{'过滤 ' + repr(word) + ' ' if word else '非库函数，按大小排序 '}共 {len(rows)} 个：")
        for size, f, dn, islib in rows[: maxn - 2]:
            p(f"{f:#x}  {size:>7}  {dn}{'  [库]' if islib else ''}")

    elif cmd == "strings":
        word = args[0].lower() if args else None
        rows = string_list()
        hit = [r for r in rows if not word or word in r[1].lower()]
        p(f"{'含 ' + repr(word) + ' 的' if word else '全部'}字符串 {len(hit)} 条（共 {len(rows)} 条）：")
        for ea, txt, st in hit[: maxn - 2]:
            refs = refs_to(ea)
            fns = sorted({n or f"{a:#x}" for a, n in refs})
            kind = "U16" if st == ida_nalt.STRTYPE_C_16 else ""
            t = txt if len(txt) <= 160 else txt[:160] + "…"
            p(f"{ea:#x} {kind:<3} {t!r}" + (f"  ← {', '.join(fns[:4])}{'…' if len(fns) > 4 else ''}" if fns else ""))

    elif cmd == "imports":
        word = args[0].lower() if args else None
        for i in range(ida_nalt.get_import_module_qty()):
            mod = ida_nalt.get_import_module_name(i) or "?"
            names = []
            ida_nalt.enum_import_names(i, lambda ea, n, ordv, names=names: names.append((ea, n or f"#{ordv}")) or True)
            if word:
                names = [x for x in names if word in x[1].lower() or word in mod.lower()]
            if not names:
                continue
            p(f"{mod}（{len(names)}）")
            for ea, n in names:
                callers = sorted({fn for a, fn in refs_to(ea) if fn})
                p(f"  {ea:#x}  {n}" + (f"  ← {', '.join(callers[:5])}{'…' if len(callers) > 5 else ''}" if word and callers else ""))

    elif cmd == "exports":
        for idx, ordv, ea, name in idautils.Entries():
            p(f"{ea:#x}  #{ordv}  {name}")

    elif cmd in ("decomp", "decompile", "disasm"):
        if not args:
            return f"用法：{cmd} <函数名|地址>"
        ea, err = resolve(args[0])
        if err:
            return err
        p(decompile_text(ea, maxn - 2) if cmd != "disasm" else disasm_text(ea, maxn - 2))

    elif cmd == "main":
        ea, n = find_main()
        if not ea:
            ea = ida_ida.inf_get_start_ea()
            p(f"// 没认出 main，给入口 {ea:#x}")
        p(decompile_text(ea, maxn - 2))

    elif cmd == "xrefs":
        if not args:
            return "用法：xrefs <名字|地址|字符串>"
        ea, err = resolve(args[0])
        targets = []
        if ea is not None:
            targets = [(ea, args[0])]
        else:
            low = args[0].lower()
            targets = [(e, t) for e, t, _ in string_list() if low in t.lower()][:10]
            if not targets:
                return err
        for tea, label in targets:
            refs = refs_to(tea)
            p(f"{label!r} @ {tea:#x}：被引用 {len(refs)} 次")
            for a, n in refs[:40]:
                p(f"  {a:#x}  {n or '-':<28}  {ida_lines.tag_remove(idc.generate_disasm_line(a, 0) or '')}")

    elif cmd == "find":
        if not args:
            return "用法：find <文本>"
        low = args[0].lower()
        hits = [(e, t) for e, t, _ in string_list() if low in t.lower()]
        if not hits:
            # 再试名字
            ea, err = resolve(args[0])
            if ea is None:
                return f"没有含 {args[0]!r} 的字符串，也没有这个名字。换个词，或 `strings` 看全部。"
            p(decompile_text(ea, maxn - 2))
            return "\n".join(o)
        p(f"含 {args[0]!r} 的字符串 {len(hits)} 条：")
        funcs = []
        for e, t in hits[:20]:
            refs = refs_to(e)
            p(f"  {e:#x} {t[:120]!r}  ← {', '.join(sorted({n or hex(a) for a, n in refs})[:5]) or '没有代码引用'}")
            for a, n in refs:
                f = ida_funcs.get_func(a)
                if f and f.start_ea not in funcs:
                    funcs.append(f.start_ea)
        for fea in funcs[:3]:
            p("")
            p(decompile_text(fea, 80))
        if len(funcs) > 3:
            p(f"\n…还有 {len(funcs) - 3} 个函数引用了它：" + ", ".join(f"{ida_funcs.get_func_name(x)}@{x:#x}" for x in funcs[3:12]))

    elif cmd in ("callers", "callees"):
        if not args:
            return f"用法：{cmd} <函数>"
        ea, err = resolve(args[0])
        if err:
            return err
        f = ida_funcs.get_func(ea)
        if cmd == "callers":
            seen, taken = {}, {}
            code = (ida_xref.fl_CN, ida_xref.fl_CF, ida_xref.fl_JN, ida_xref.fl_JF)
            for x in idautils.XrefsTo(f.start_ea if f else ea, 0):
                (seen if x.type in code else taken).setdefault(fname(x.frm) or f"{x.frm:#x}", []).append(x.frm)
            p(f"{len(seen)} 个调用者：")
            for n, lst in sorted(seen.items()):
                p(f"  {n}  @ {', '.join(hex(a) for a in lst[:5])}")
            if taken:
                p(f"另有 {len(taken)} 处取地址引用（函数指针：回调、线程入口、虚表、注册表项……）：")
                for n, lst in sorted(taken.items()):
                    p(f"  {n}  @ {', '.join(hex(a) for a in lst[:5])}")
        else:
            seen = {}
            for it in idautils.FuncItems(f.start_ea):
                for x in idautils.XrefsFrom(it, 0):
                    if x.type in (ida_xref.fl_CN, ida_xref.fl_CF):
                        n = ida_name.get_name(x.to) or f"{x.to:#x}"
                        seen.setdefault(demangled(n), it)
            p(f"{len(seen)} 个被调函数：")
            for n, it in seen.items():
                p(f"  {it:#x}  → {n}")

    elif cmd == "bytes":
        if not args:
            return "用法：bytes <地址> [长度]"
        ea, err = resolve(args[0])
        if err:
            return err
        n = int(args[1], 0) if len(args) > 1 else 128
        data = ida_bytes.get_bytes(ea, n) or b""
        for off in range(0, len(data), 16):
            chunk = data[off: off + 16]
            p(f"{ea + off:#x}  {chunk.hex(' '):<47}  {''.join(chr(c) if 32 <= c < 127 else '.' for c in chunk)}")

    elif cmd == "crypto":
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import cryptoscan as cs

        found = []
        for i in range(ida_segment.get_segm_qty()):
            seg = ida_segment.getnseg(i)
            if not seg:
                continue
            size = seg.end_ea - seg.start_ea
            if size <= 0 or size > 256 * 1048576:
                continue
            data = ida_bytes.get_bytes(seg.start_ea, size)
            if not data:
                continue
            for h in cs.scan_bytes(data, 5):
                h["off"] += seg.start_ea
                h["end"] += seg.start_ea
                found.append(h)
        arm = "arm" in ida_ida.inf_get_procname().lower()
        if not found:
            p("没找到已知的加密/哈希常量。可能是：自己写的算法（XOR、RC4 没有固定常量，看循环里的 ^ 和 256 次初始化）、"
              "常量运行时才算出来、加了壳（看 info 的段熵）、或调用系统/库函数（imports crypt、strings AES）。")
            if arm:
                p("ARM 程序的 32 位常量常拆成 MOVW/MOVT（ARM64 是 MOVZ/MOVK）两条指令装载，按字节找不到：对可疑函数 decomp，Hex-Rays 会把常量合起来。")
            return "\n".join(o)

        by_fn = {}  # 函数 → 用到的算法常量

        def where(h):
            ea = h["off"]
            f = ida_funcs.get_func(ea)
            if f:  # 落在函数里：指令里的立即数
                n = short(ida_funcs.get_func_name(f.start_ea))
                by_fn.setdefault(n, set()).add(h["algo"])
                ins = ida_lines.tag_remove(idc.generate_disasm_line(ida_bytes.get_item_head(ea), 0) or "").strip()
                return f"{ea:#x} {n} 里的立即数（{ins[:50]}）"
            cands = [ida_bytes.get_item_head(ea)] + [ea - k for k in range(0, 257)]
            for x in cands:  # 数据表：找引用表头的函数
                refs = refs_to(x)
                users = sorted({n or f"{a:#x}" for a, n in refs})
                if users:
                    for a, n in refs:
                        if n:
                            by_fn.setdefault(n, set()).add(h["algo"])
                    start = f"（表从 {x:#x} 开始）" if x != ea else ""
                    return f"{ea:#x}{start} ← {', '.join(users[:4])}{'…' if len(users) > 4 else ''}"
            sg = ida_segment.getseg(ea)
            return f"{ea:#x}（{(ida_segment.get_segm_name(sg) if sg else '') or '?'} 段，没找到引用）"

        for line in cs.format_hits(found, where, 3):
            p(line)
        if by_fn:
            p("按函数汇总（先 decomp 这些）：")
            for n, al in sorted(by_fn.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:15]:
                p(f"  {n}：{'、'.join(sorted(al))}")
        p("下一步：decomp 上面的函数，对照伪代码确认算法、模式、密钥和 IV 从哪来；复现后拿一个真实样本解出来验证。")
        if arm:
            p("（ARM 程序还可能有拆成两条指令装载的常量没被找到；可疑函数直接 decomp 看。）")

    elif cmd == "py":
        if not args:
            return '用法：py "<IDAPython 代码>"'
        code = args[0]
        buf = io.StringIO()
        g = {"__name__": "__ida_py__"}
        with redirect_stdout(buf):
            try:
                exec("import idaapi, idautils, idc, ida_funcs, ida_bytes, ida_name, ida_hexrays, ida_nalt, ida_segment\n" + code, g)
            except Exception as e:  # noqa: BLE001
                print(f"[py 出错] {type(e).__name__}: {e}")
        p(buf.getvalue())
    else:
        return f"不认识的命令 {cmd}。python tools/ida.py -h 看全部命令。"
    return "\n".join(o)


if __name__ == "__main__":
    main()
