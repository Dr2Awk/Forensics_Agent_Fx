r"""PE 文件（exe/dll/sys/ocx/scr）静态信息一次看全。只读，不执行样本。用 pefile（装在 dx 里）。

用法：
  dx tools/peinfo.py <文件…>                     每个 PE 一段
  dx tools/peinfo.py <目录>                      目录里所有 PE 一行一个（编译时间、PDB、原始文件名、签名、可疑 API 组）
  dx tools/peinfo.py <镜像> "fsN:/路径/x.exe"     镜像里的文件（路径照抄 files.tsv），不用先拷出来
  --imports     列全部导入函数（默认只列按用途分好组的可疑 API）
  --exports N   列前 N 个导出函数（默认 30）
  --tsv 文件    目录模式另写一张表
看什么：
  编译时间  文件头 TimeDateStamp（UTC，另给北京时间）。时间戳能改：调试目录、导出表、资源目录里的时间戳一起列出来对照；
            0、1992-06-19（老 Delphi）、比文件落盘时间晚、VS 确定性编译（调试目录有 REPRO，时间戳其实是哈希）都要写进口径
  PDB 路径  CodeView（RSDS）：路径里常有作者的用户名、工程名、盘符；GUID/Age 能对上符号文件
  版本信息  CompanyName / FileDescription / FileVersion / ProductName / OriginalFilename / InternalName / LegalCopyright
  .NET      有 CLR 头就是 .NET 程序（运行时版本一起给），逆向看 /skill:reverse-general
  壳        节名（UPX0、.vmp0、.themida、.aspack、MPRESS1…）、节熵 > 7.2、入口点不在第一个代码节、导入函数极少
  导入      imphash；按用途分组的可疑 API（进程注入、持久化、网络、加解密、反调试、键盘、截屏、执行命令、提权…）
  其他      签名（列证书里的 CN/O，不验证有效性）、overlay（附加数据）、资源里嵌的 PE、Rich 头哈希
"""
import datetime as dt
import hashlib
import math
import os
import re
import struct
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DX = ROOT / "tools" / "dissect-env" / "Scripts" / "python.exe"
BJ = dt.timezone(dt.timedelta(hours=8))
MAX_BYTES = 200 << 20


def ensure_dx(mod: str):
    """bash 里的 python 是 Miniconda，没有 pefile：换 dx 把同一条命令原样重跑。"""
    try:
        __import__(mod)
        return
    except ImportError:
        pass
    if DX.is_file() and Path(sys.executable).resolve() != DX.resolve() and not os.environ.get("DX_REEXEC"):
        print(f"（这个 Python 没有 {mod}，换 dx 重跑同一条命令）", file=sys.stderr, flush=True)
        sys.exit(subprocess.call([str(DX), *sys.argv], env=dict(os.environ, DX_REEXEC="1", PYTHONUTF8="1")))
    raise SystemExit(f"没有 {mod}：请用 dx 运行（dx tools/{Path(sys.argv[0]).name} …）")


GROUPS = {
    "进程注入": "VirtualAllocEx WriteProcessMemory CreateRemoteThread CreateRemoteThreadEx NtCreateThreadEx RtlCreateUserThread "
                "QueueUserAPC NtQueueApcThread SetThreadContext NtUnmapViewOfSection ZwUnmapViewOfSection NtWriteVirtualMemory "
                "OpenProcess VirtualProtectEx",
    "持久化": "RegSetValueEx RegSetValue RegCreateKeyEx RegCreateKey CreateService ChangeServiceConfig StartService "
              "SHSetValue RegSetKeyValue",
    "网络": "InternetOpen InternetOpenUrl InternetConnect HttpOpenRequest HttpSendRequest InternetReadFile URLDownloadToFile "
            "WinHttpOpen WinHttpConnect WinHttpOpenRequest WinHttpSendRequest WinHttpReadData WSAStartup socket connect send "
            "recv sendto recvfrom gethostbyname getaddrinfo inet_addr WSASocket WSAConnect bind listen accept",
    "加解密": "CryptEncrypt CryptDecrypt CryptAcquireContext CryptCreateHash CryptHashData CryptDeriveKey CryptImportKey "
              "CryptGenKey BCryptEncrypt BCryptDecrypt BCryptOpenAlgorithmProvider BCryptGenerateSymmetricKey "
              "CryptStringToBinary CryptBinaryToString CryptProtectData CryptUnprotectData",
    "反调试": "IsDebuggerPresent CheckRemoteDebuggerPresent NtQueryInformationProcess ZwQueryInformationProcess "
              "OutputDebugString NtSetInformationThread ZwSetInformationThread",
    "键盘鼠标": "SetWindowsHookEx GetAsyncKeyState GetKeyState GetKeyboardState RegisterRawInputDevices GetRawInputData",
    "截屏": "BitBlt GetDC GetWindowDC CreateCompatibleBitmap PrintWindow GetDIBits",
    "执行命令": "WinExec ShellExecute ShellExecuteEx CreateProcess CreateProcessAsUser CreateProcessWithLogon system _wsystem",
    "提权": "AdjustTokenPrivileges LookupPrivilegeValue OpenProcessToken ImpersonateLoggedOnUser DuplicateTokenEx",
    "剪贴板": "OpenClipboard GetClipboardData SetClipboardData",
    "动态加载": "LoadLibrary LoadLibraryEx GetProcAddress LdrLoadDll LdrGetProcedureAddress",
}
API_GROUP = {}
for _g, _names in GROUPS.items():
    for _n in _names.split():
        API_GROUP[_n.lower()] = _g
PACKER_SECTIONS = {"upx0": "UPX", "upx1": "UPX", "upx2": "UPX", ".vmp0": "VMProtect", ".vmp1": "VMProtect", ".vmp2": "VMProtect",
                   ".themida": "Themida", ".winlice": "WinLicense", ".aspack": "ASPack", ".adata": "ASPack", "mpress1": "MPRESS",
                   "mpress2": "MPRESS", ".petite": "Petite", ".nsp0": "NsPack", ".nsp1": "NsPack", "pec1": "PECompact",
                   ".enigma1": "Enigma", ".enigma2": "Enigma", ".boom": "Boomerang", ".mew": "MEW", ".packed": "?",
                   ".rlpack": "RLPack", ".taz": "PESpin", ".spack": "?", ".ccg": "CCG", ".perplex": "Perplex",
                   ".sforce3": "StarForce", ".svkp": "SVKP", ".yp": "Y0da", "bitarts": "Crunch", ".pelock": "PELock"}
VS_KEYS = ("CompanyName", "FileDescription", "FileVersion", "ProductName", "ProductVersion", "OriginalFilename",
           "InternalName", "LegalCopyright", "Comments")


def utc_bj(ts: int) -> str:
    if not ts:
        return "0（被清零）"
    try:
        u = dt.datetime.fromtimestamp(ts, dt.timezone.utc)
    except (OverflowError, OSError, ValueError):
        return f"{ts}（不是有效时间）"
    note = ""
    if ts == 0x2A425E19:
        note = "（老 Delphi 编译器的固定值，不是真实编译时间）"
    elif u.year < 1995 or u > dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1):
        note = "（不合理，多半被改过或是哈希）"
    return f"{u:%Y-%m-%d %H:%M:%S} UTC = {u.astimezone(BJ):%Y-%m-%d %H:%M:%S} 北京时间{note}"


def entropy(b: bytes) -> float:
    if not b:
        return 0.0
    n = len(b)
    return -sum(c / n * math.log2(c / n) for c in Counter(b).values())


def der_names(blob: bytes) -> list:
    """证书里的 CN（2.5.4.3）和 O（2.5.4.10），按出现顺序去重；不验证签名。"""
    out = []
    for m in re.finditer(rb"\x06\x03\x55\x04([\x03\x0a])([\x0c\x13\x14\x16\x1e])([\x01-\x7f])", blob):
        kind, typ, ln = m.group(1), m.group(2), m.group(3)[0]
        raw = blob[m.end(): m.end() + ln]
        try:
            val = raw.decode("utf-16-be") if typ == b"\x1e" else raw.decode("utf-8")
        except UnicodeDecodeError:
            val = raw.decode("latin-1")
        item = ("CN=" if kind == b"\x03" else "O=") + val
        if item not in out:
            out.append(item)
    return out


def read_input(args):
    """返回 [(显示名, bytes)]；镜像里的文件经 fslist 读。"""
    if len(args) == 2 and re.match(r"fs\d+:", args[1]) and Path(args[0]).exists():
        sys.path.insert(0, str(ROOT / "tools"))
        from fslist import need_dissect, resolve  # noqa: E402

        need_dissect()
        import logging

        logging.disable(logging.WARNING)
        ent, local = resolve(args[0], args[1])
        is_dir = local.is_dir() if local else bool(getattr(ent, "is_dir", lambda: False)())
        if is_dir or args[1].split(":", 1)[1] in ("", "/"):
            raise SystemExit(f"{args[1]} 是目录。先看里面有什么：dx tools/fslist.py ls {args[0]} \"{args[1]}\"；"
                             f"整个目录找 PE 用 dx tools/yarascan.py --rule 'rule pe {{ condition: uint16(0) == 0x5A4D }}' "
                             f"{args[0]} \"{args[1]}\"")
        if local:
            return [(str(local), Path(local).read_bytes()[:MAX_BYTES])]
        fh = ent.open()
        return [(f"{args[0]} → {args[1]}", fh.read(MAX_BYTES))]
    return None


def analyse(name: str, data: bytes, want_imports=False, n_exports=30, brief=False):
    import pefile

    info = {"name": name, "size": len(data)}
    if data[:2] != b"MZ":
        info["error"] = f"不是 PE（文件头 {data[:8].hex(' ')}）"
        return info, []
    try:
        pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories()
    except pefile.PEFormatError as e:
        info["error"] = f"PE 头坏了：{e}"
        return info, []
    L = []
    fh, oh = pe.FILE_HEADER, pe.OPTIONAL_HEADER
    machine = {0x14c: "x86", 0x8664: "x64", 0xaa64: "ARM64", 0x1c0: "ARM", 0x1c4: "ARMv7"}.get(fh.Machine, hex(fh.Machine))
    kind = "DLL" if fh.Characteristics & 0x2000 else ("驱动(.sys)" if oh.Subsystem == 1 else "EXE")
    subsys = {1: "原生/驱动", 2: "GUI", 3: "控制台", 9: "WinCE", 10: "EFI", 16: "Windows 启动"}.get(oh.Subsystem, str(oh.Subsystem))
    clr = oh.DATA_DIRECTORY[14] if len(oh.DATA_DIRECTORY) > 14 else None
    net = ""
    if clr and clr.VirtualAddress:
        net = ".NET 程序"
        try:
            hdr = pe.get_data(clr.VirtualAddress, 72)
            md_rva, md_size = struct.unpack_from("<II", hdr, 8)
            md = pe.get_data(md_rva, 64)
            if md[:4] == b"BSJB":
                ln = struct.unpack_from("<I", md, 12)[0]
                net += "，运行时 " + md[16:16 + ln].split(b"\0")[0].decode("ascii", "replace")
        except Exception:  # noqa: BLE001
            pass
    info.update(machine=machine, kind=kind, net=net, ts=fh.TimeDateStamp)
    info["md5"], info["sha1"], info["sha256"] = (hashlib.md5(data).hexdigest(), hashlib.sha1(data).hexdigest(),
                                                  hashlib.sha256(data).hexdigest())
    try:
        info["imphash"] = pe.get_imphash()
    except Exception:  # noqa: BLE001
        info["imphash"] = ""
    L.append(f"类型：{'PE32+' if oh.Magic == 0x20b else 'PE32'} {kind}，{machine}，子系统 {subsys}" + (f"，{net}" if net else ""))
    L.append(f"哈希：MD5 {info['md5']}  SHA1 {info['sha1']}")
    L.append(f"      SHA256 {info['sha256']}  imphash {info['imphash'] or '-'}")
    # 其他时间戳、PDB
    stamps, pdb, repro = [], [], False  # stamps: [(来源, 值)]，调试目录的来源记成 type 号
    for d in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []) or []:
        t = d.struct.Type
        if t == 16:
            repro = True
        if d.struct.TimeDateStamp:
            stamps.append((t, d.struct.TimeDateStamp))
        e = getattr(d, "entry", None)
        if e is not None and hasattr(e, "PdbFileName"):
            path = e.PdbFileName.rstrip(b"\0")
            for enc in ("utf-8", "gbk"):
                try:
                    path = path.decode(enc)
                    break
                except UnicodeDecodeError:
                    continue
            else:
                path = path.decode("latin-1")
            guid = (getattr(e, "Signature_String", "") or "")[:32]  # pefile 拼好的是 GUID（32 位十六进制）+ Age
            pdb.append(f"{path}（GUID {guid or '?'}，Age {getattr(e, 'Age', '?')}）")
    exp = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    if exp is not None and exp.struct.TimeDateStamp:
        stamps.append(("导出表", exp.struct.TimeDateStamp))
    res = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
    if res is not None and getattr(res.struct, "TimeDateStamp", 0):
        stamps.append(("资源目录", res.struct.TimeDateStamp))
    info["repro"] = repro
    if repro:
        L.append(f"编译时间（文件头）：{fh.TimeDateStamp:#010x}——调试目录有 REPRO（VS 确定性编译），这个值是哈希，不是时间；"
                 "编译时间只能看别的痕迹（文件落盘时间、签名时间）")
    else:
        L.append(f"编译时间（文件头）：{utc_bj(fh.TimeDateStamp)}")
    groups = {}
    for src, v in stamps:  # 同一个值只写一行
        groups.setdefault(v, []).append(src)
    for v, srcs in groups.items():
        dbg = [str(s) for s in srcs if isinstance(s, int)]
        names = "、".join(([f"调试目录(type {'/'.join(dbg)})"] if dbg else []) + [s for s in srcs if isinstance(s, str)])
        if v == fh.TimeDateStamp:
            L.append(f"  对照：{names}和文件头相同")
        else:
            L.append(f"  对照：{names} {f'{v:#010x}（REPRO，哈希）' if repro else utc_bj(v)}")
    info["pdb"] = pdb[0] if pdb else ""
    for p in pdb:
        L.append(f"PDB：{p}")

    # 版本信息
    ver = {}
    for fi in getattr(pe, "FileInfo", []) or []:
        for entry in fi if isinstance(fi, list) else [fi]:
            if getattr(entry, "Key", b"") in (b"StringFileInfo", "StringFileInfo"):
                for st in entry.StringTable:
                    for k, v in st.entries.items():
                        k = k.decode("utf-8", "replace") if isinstance(k, bytes) else k
                        v = v.decode("utf-8", "replace") if isinstance(v, bytes) else v
                        if v and k not in ver:
                            ver[k] = v.strip()
    info["ver"] = ver
    if ver:
        L.append("版本信息：" + "；".join(f"{k}={ver[k]}" for k in VS_KEYS if k in ver)
                 + "".join(f"；{k}={v}" for k, v in ver.items() if k not in VS_KEYS))

    # 节区、入口点、壳
    ep = oh.AddressOfEntryPoint
    first_code = next((s for s in pe.sections if s.Characteristics & 0x20000000), None)
    packers, rows = set(), []
    ep_sec = ""
    for s in pe.sections:
        nm = s.Name.rstrip(b"\0").decode("latin-1")
        ent = entropy(s.get_data()[: 4 << 20])
        flags = ("R" if s.Characteristics & 0x40000000 else "-") + ("W" if s.Characteristics & 0x80000000 else "-") + \
                ("X" if s.Characteristics & 0x20000000 else "-")
        if s.contains_rva(ep):
            ep_sec = nm
        if nm.lower() in PACKER_SECTIONS:
            packers.add(PACKER_SECTIONS[nm.lower()])
        rows.append(f"{nm:<9} 虚拟 {s.Misc_VirtualSize:>9}  原始 {s.SizeOfRawData:>9}  熵 {ent:4.2f}  {flags}"
                    + ("  ←熵高" if ent > 7.2 else "") + ("  ←可写可执行" if flags == "RWX" else ""))
    imports = []
    for imp in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
        dll = imp.dll.decode("latin-1") if imp.dll else "?"
        for f in imp.imports:
            fn = f.name.decode("latin-1") if f.name else f"#{f.ordinal}"
            imports.append((dll, fn))
    hints = []
    if packers:
        hints.append("节名像 " + "、".join(sorted(packers)) + " 壳")
    if first_code is not None and ep_sec and ep_sec != first_code.Name.rstrip(b"\0").decode("latin-1"):
        hints.append(f"入口点在 {ep_sec} 节（不在第一个代码节）")
    if not ep_sec and ep:
        hints.append("入口点不在任何节里")
    if len(imports) < 10 and not net and kind != "驱动(.sys)":
        hints.append(f"导入函数只有 {len(imports)} 个")
    if b"UPX!" in data[:4096] or b"UPX!" in data[-4096:]:
        hints.append("有 UPX! 标记")
    ep_txt = "入口点 0（.NET 程序没有原生入口）" if not ep and net else f"入口点 RVA 0x{ep:x}（{ep_sec or '?'} 节）"
    L.append(f"{ep_txt}，镜像基址 0x{oh.ImageBase:x}，{len(pe.sections)} 个节："
             + ("加壳线索：" + "；".join(hints) if hints else "没看到加壳迹象"))
    info["packer"] = "；".join(hints)
    if not brief:
        L += ["  " + r for r in rows]

    # 导入
    groups = {}
    for dll, fn in imports:
        base = re.sub(r"(Ex)?[AW]$", lambda m: m.group(1) or "", fn) if fn[-1:] in "AW" else fn
        g = API_GROUP.get(base.lower()) or API_GROUP.get(fn.lower()) or API_GROUP.get(base.lower().rstrip("ex"))
        if g:
            groups.setdefault(g, []).append(fn)
    info["groups"] = {g: len(v) for g, v in groups.items()}
    dlls = sorted({d for d, _ in imports}, key=str.lower)
    L.append(f"导入：{len(dlls)} 个 DLL，{len(imports)} 个函数" + (f"（{', '.join(dlls[:12])}{' …' if len(dlls) > 12 else ''}）" if dlls else ""))
    for g in GROUPS:
        if g in groups and not brief:
            L.append(f"  {g}：{', '.join(sorted(set(groups[g]))[:14])}")
    if want_imports:
        cur = None
        for dll, fn in imports:
            if dll != cur:
                L.append(f"  [{dll}]")
                cur = dll
            L.append(f"    {fn}")
    if exp is not None and not brief:
        names = [(e.name.decode("latin-1") if e.name else f"#{e.ordinal}") for e in exp.symbols]
        dll_name = exp.name.decode("latin-1") if getattr(exp, "name", None) else ""
        L.append(f"导出：{len(names)} 个" + (f"（模块名 {dll_name}）" if dll_name else "") + "："
                 + ", ".join(names[:n_exports]) + (" …" if len(names) > n_exports else ""))

    # 签名、overlay、资源
    sec = oh.DATA_DIRECTORY[4] if len(oh.DATA_DIRECTORY) > 4 else None
    signers, signer = [], ""
    if sec and sec.VirtualAddress and sec.Size:
        signers = der_names(data[sec.VirtualAddress: sec.VirtualAddress + sec.Size])
        # 证书链里还有根证书、中间 CA、时间戳服务的名字，顺序不固定：去掉这些，剩下的 CN 就是签名者
        cns = [s[3:] for s in signers if s.startswith("CN=")]
        orgs = {s[2:] for s in signers if s.startswith("O=")}
        ca = re.compile(r"(?i)\b(P?CA|Root|Certificat\w*|Authority|Time-?Stamp\w*|TSA|Timestamping|Services?|"
                        r"Code Signing|Trust\w*|Assured ID|Usertrust|Verisign|DigiCert|GlobalSign|Sectigo|Comodo|thawte|Entrust)\b")
        signer = next((c for c in cns if c in orgs and not ca.search(c)), "") or next((c for c in cns if not ca.search(c)), "")
        L.append(f"签名：有 Authenticode（只看了证书里的名字，没验证是否有效）。签名者{'：' + signer if signer else '没认出'}；"
                 f"证书链里的名字：{'；'.join(signers[:8])}")
    else:
        L.append("签名：文件里没有（Windows 自带程序多用目录签名 .cat，不在文件里，不能据此说系统文件没签名）")
    info["signer"] = signer
    ov = pe.get_overlay_data_start_offset()
    if sec and sec.VirtualAddress and ov is not None and sec.VirtualAddress >= ov:
        ov_end = sec.VirtualAddress  # 签名本身也算在 overlay 里，扣掉
    else:
        ov_end = len(data)
    if ov is not None and ov_end - ov > 0:
        head = data[ov: ov + 16]
        what = ("zip" if head[:2] == b"PK" else "7z" if head[:6] == b"7z\xbc\xaf'\x1c" else "MZ（又一个 PE）" if head[:2] == b"MZ"
                else "NSIS" if b"NullsoftInst" in data[ov: ov + 64] else "PyInstaller(MEI)" if b"MEI\x0c\x0b\x0a\x0b\x0e" in data[-4096:] else "")
        L.append(f"附加数据（overlay）：偏移 0x{ov:x}，{ov_end - ov} 字节，开头 {head[:8].hex(' ')}" + (f" → {what}" if what else ""))
    if res is not None and not brief:
        types, embedded = {}, []
        for t in res.entries:
            tname = str(t.name) if t.name is not None else pefile.RESOURCE_TYPE.get(t.id, str(t.id))
            for n in getattr(getattr(t, "directory", None), "entries", []) or []:
                for lang in getattr(getattr(n, "directory", None), "entries", []) or []:
                    dat = getattr(lang, "data", None)
                    if dat is None:
                        continue
                    types[tname] = types.get(tname, 0) + 1
                    try:
                        blob = pe.get_data(dat.struct.OffsetToData, min(dat.struct.Size, 4))
                    except Exception:  # noqa: BLE001
                        blob = b""
                    if blob[:2] == b"MZ":
                        nid = str(n.name) if n.name is not None else str(n.id)
                        embedded.append(f"{tname}/{nid}（{dat.struct.Size} 字节）")
        if types:
            L.append("资源：" + "，".join(f"{k.replace('RT_', '')}×{v}" for k, v in types.items())
                     + (f"；内嵌 PE：{'；'.join(embedded[:6])}" if embedded else ""))
    try:
        rh = pe.get_rich_header_hash()
        if rh:
            L.append(f"Rich 头：有（MSVC 链接），哈希 {rh}")
    except Exception:  # noqa: BLE001
        pass
    return info, L


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    argv = sys.argv[1:]
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    ensure_dx("pefile")
    want_imports = "--imports" in argv
    n_exp = 30
    tsv = None
    rest = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--exports" and i + 1 < len(argv):
            n_exp, i = int(argv[i + 1]), i + 2
            continue
        if a == "--tsv" and i + 1 < len(argv):
            tsv, i = argv[i + 1], i + 2
            continue
        if a != "--imports":
            rest.append(a)
        i += 1
    items = read_input(rest)
    if items is not None:
        for name, data in items:
            info, lines = analyse(name, data, want_imports, n_exp)
            print(f"== {name}（{len(data)} 字节）")
            print(info.get("error") or "\n".join(lines))
        return 0
    rc = 0
    for a in rest:
        p = Path(a)
        if p.is_dir():
            rows = []
            for dp, _, fns in os.walk(p):
                for fn in sorted(fns):
                    f = Path(dp) / fn
                    try:
                        if f.stat().st_size > MAX_BYTES or f.stat().st_size < 64:
                            continue
                        with open(f, "rb") as fh:
                            if fh.read(2) != b"MZ":
                                continue
                        data = f.read_bytes()
                    except OSError:
                        continue
                    info, _ = analyse(str(f), data, brief=True)
                    rows.append(info)
            print(f"== {p}：{len(rows)} 个 PE")
            print("文件\t类型\t编译时间(北京)\tPDB\t原始文件名\t产品\t签名\t加壳线索\t可疑 API 组")
            out_rows = []
            for r in rows:
                if r.get("error"):
                    print(f"{r['name']}\t{r['error']}")
                    continue
                ts = r.get("ts") or 0
                try:
                    bjt = dt.datetime.fromtimestamp(ts, BJ).strftime("%Y-%m-%d %H:%M:%S") if ts else "0"
                except (OverflowError, OSError, ValueError):
                    bjt = str(ts)
                if r.get("repro"):
                    bjt = "确定性编译（不是时间）"
                v = r.get("ver", {})
                row = [os.path.relpath(r["name"], p), f"{r['kind']} {r['machine']}{' .NET' if r['net'] else ''}", bjt,
                       r.get("pdb", "").split("（")[0], v.get("OriginalFilename", ""), v.get("ProductName", ""),
                       r.get("signer", ""), r.get("packer", ""), ",".join(f"{g}{n}" for g, n in r.get("groups", {}).items()
                                                                          if g != "动态加载")]
                out_rows.append(row + [r["sha256"]])
                print("\t".join(row))
            if tsv:
                with open(tsv, "w", encoding="utf-8") as fh:
                    fh.write("文件\t类型\t编译时间(北京)\tPDB\t原始文件名\t产品\t签名\t加壳线索\t可疑API组\tSHA256\n")
                    fh.writelines("\t".join(x.replace("\t", " ") for x in r) + "\n" for r in out_rows)
                print(f"表已写到 {tsv}")
            continue
        if not p.is_file():
            print(f"找不到：{p}")
            rc = 1
            continue
        data = p.read_bytes()[:MAX_BYTES]
        info, lines = analyse(str(p), data, want_imports, n_exp)
        print(f"== {p}（{p.stat().st_size} 字节）")
        print(info.get("error") or "\n".join(lines))
    return rc


if __name__ == "__main__":
    sys.exit(main())
