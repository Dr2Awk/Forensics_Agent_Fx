#!/usr/bin/env python3
r"""雷电APP智能分析 → MCP（stdio）桥，给 pi 用。只用标准库。

雷电APP智能分析自己只带 MCP 客户端，没有 MCP 服务端；它对外的接口是 thunder-app-cli（JSON）。
这个桥把 CLI 包成 3 个工具：

  apk_report  一步出 APK/IPA 静态报告：应用名、包名、版本、启动 Activity、文件哈希、签名证书、
              加固、权限、打包服务商、SDK/三方线索；decompile=true 再给 JADX 源码目录。
              没打开案件时自动建/开 "pi-auto" 案件（存放在 cache/thunder/），APK 先复制一份再导入，
              同一个包（按 SHA256）第二次调用直接复用。
  query       只读查询（案件、证据、静态结果、脱壳产物、动态/抓包/Frida 的结果）。
  run         会起任务或动设备的命令（脱壳、动态监控、抓包、Frida、选设备、建案…）：
              必须先问用户，user_approved=true 才执行。

协议：MCP stdio，每行一条 JSON-RPC 消息；stdout 只写协议消息，日志写 cache/thunder/bridge.log。
自测：python -I thunder_mcp.py --selftest <apk路径>
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import zipfile

def _find_cli():
    """THUNDER_CLI 优先；否则按常见安装位置找（本机装在 D:\\Honglian\\APPAnalysis，队友包里可能是 D:\\APPAnalysis）。"""
    env = os.environ.get("THUNDER_CLI")
    if env:
        return env
    cands = (r"D:\Honglian\APPAnalysis\skills\bin\thunder-app-cli.exe",
             r"D:\APPAnalysis\skills\bin\thunder-app-cli.exe")
    return next((p for p in cands if os.path.isfile(p)), cands[0])


CLI = _find_cli()
SERVER = os.environ.get("THUNDER_SERVER", "")  # 空 = CLI 默认 http://127.0.0.1:9112
CASE_NAME = os.environ.get("THUNDER_CASE", "pi-auto")
CASE_ROOT = os.environ.get("THUNDER_CASE_ROOT", r"D:\Forensics\cache\thunder")
WORKSPACE = os.environ.get("THUNDER_WORKSPACE", r"D:\Forensics")
INBOX = os.path.join(CASE_ROOT, "in")
LOG = os.path.join(CASE_ROOT, "bridge.log")
NO_WINDOW = 0x08000000 if os.name == "nt" else 0
VERSION = "1.0.0"
PROTOCOLS = ("2025-06-18", "2025-03-26", "2024-11-05")
APP_EXT = (".apk", ".ipa", ".xapk", ".apks", ".aab", ".hap")


class BridgeError(Exception):
    pass


def log(msg):
    try:
        os.makedirs(CASE_ROOT, exist_ok=True)
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(time.strftime("%m-%d %H:%M:%S ") + msg[:2000] + "\n")
    except OSError:
        pass


# ---------------------------------------------------------------- CLI
def cli(args, timeout=60):
    """跑一条 thunder-app-cli，返回解析后的 JSON（失败也包装成 {success:false,error:{...}}）。"""
    timeout = max(5, int(timeout))
    cmd = [CLI] + [str(a) for a in args] + ["--timeout", f"{timeout}s"]
    if SERVER:
        cmd += ["--server", SERVER]
    t0 = time.time()
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout + 20, creationflags=NO_WINDOW,
                           stdin=subprocess.DEVNULL)
    except FileNotFoundError:
        return {"success": False, "error": {"code": "CLI_MISSING", "message": f"找不到 {CLI}"}}
    except subprocess.TimeoutExpired:
        return {"success": False, "error": {"code": "BRIDGE_TIMEOUT", "message": f"{' '.join(args[:2])} 超过 {timeout + 20} 秒没返回"}}
    out = p.stdout.decode("utf-8", "replace").strip()
    log(f"cli {' '.join(str(a) for a in args)[:300]} -> rc={p.returncode} {time.time() - t0:.1f}s {len(out)}B")
    try:
        return json.loads(out)
    except ValueError:
        err = (out or p.stderr.decode("utf-8", "replace")).strip()
        return {"success": False, "error": {"code": "BAD_OUTPUT", "message": err[:2000]}}


def ok(r):
    return bool(r.get("success"))


def need(r, what):
    if not ok(r):
        e = r.get("error") or {}
        hint = ""
        if e.get("code") in ("CLI_MISSING",) or "connect" in str(e.get("message", "")).lower() or "9112" in str(e.get("message", "")):
            hint = "（雷电APP智能分析没开？请用户打开它，后端在 127.0.0.1:9112）"
        raise BridgeError(f"{what} 失败：{json.dumps(e, ensure_ascii=False)}{hint}")
    return r.get("data")


def flags(args):
    """{"cid":1,"include_content":true,"script_id":["a","b"]} → --cid 1 --include-content --script-id a --script-id b"""
    out = []
    for k, v in (args or {}).items():
        name = str(k).strip().lstrip("-").replace("_", "-").lower()
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,30}", name):
            raise BridgeError(f"参数名不合法：{k}")
        if name in ("server", "audit-dir", "task-id", "operation-id", "timeout"):
            continue  # 由桥管理
        if v is None:
            continue
        if isinstance(v, bool):
            if v:
                out.append("--" + name)
        elif isinstance(v, (list, tuple)):
            for x in v:
                out += ["--" + name, str(x)]
        else:
            out += ["--" + name, str(v)]
    return out


# ---------------------------------------------------------------- helpers
def norm_path(p):
    p = str(p).strip().strip('"').strip("'")
    m = re.match(r"^/mnt/([a-zA-Z])/(.*)$", p) or re.match(r"^/([a-zA-Z])/(.*)$", p)
    if m:
        p = f"{m.group(1).upper()}:/{m.group(2)}"
    if not os.path.isabs(p):
        p = os.path.join(WORKSPACE, p)
    return os.path.normpath(p)


def file_hashes(path):
    h256, h1, h5 = hashlib.sha256(), hashlib.sha1(), hashlib.md5()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h256.update(chunk)
            h1.update(chunk)
            h5.update(chunk)
    return h256.hexdigest(), h1.hexdigest(), h5.hexdigest()


def guess_ext(path):
    ext = os.path.splitext(path)[1].lower()
    if ext in APP_EXT:
        return ext
    try:
        with zipfile.ZipFile(path) as z:
            names = z.namelist()[:4000]
    except (zipfile.BadZipFile, OSError):
        raise BridgeError(f"{path} 不是 zip 格式的安装包（APK/IPA 都是 zip）。先确认文件头是 PK")
    if any(n.startswith("Payload/") and ".app/" in n for n in names):
        return ".ipa"
    if "AndroidManifest.xml" in names:
        return ".apk"
    if any(n.endswith(".apk") for n in names):
        return ".apks" if any(n == "toc.pb" for n in names) else ".xapk"
    if "module.json" in names or any(n.endswith(".hap") for n in names):
        return ".hap"
    return ".apk"


def current_case():
    d = need(cli(["case", "current"], 15), "case current") or {}
    if d.get("opened") and d.get("cid"):
        return int(d["cid"]), (d.get("case") or {}).get("name", "")
    return None, ""


def ensure_case():
    """有打开的案件就用它；没有就建/开 pi-auto。返回 (cid, 说明)。"""
    cid, name = current_case()
    if cid:
        return cid, f"用当前打开的案件 {name}（cid={cid}）"
    lst = need(cli(["case", "list", "--keyword", CASE_NAME, "--size", "50"], 15), "case list") or {}
    for c in lst.get("data") or []:
        if c.get("name") == CASE_NAME:
            cid = int(c["id"])
            break
    note = f"打开了 {CASE_NAME} 案件"
    if cid is None:
        os.makedirs(CASE_ROOT, exist_ok=True)
        d = need(cli(["case", "create", "--name", CASE_NAME, "--case-path", CASE_ROOT,
                      "--description", "pi 自动静态分析用（thunder MCP 桥）"], 30), "case create")
        cid = int(d["id"])
        note = f"新建并打开了 {CASE_NAME} 案件（{CASE_ROOT}）"
    need(cli(["case", "open", "--cid", cid], 30), "case open")
    return cid, note


def ensure_open(cid):
    cur, _ = current_case()
    if cur != int(cid):
        need(cli(["case", "open", "--cid", cid], 30), "case open")


def by_hash(cid, sha256):
    r = cli(["evidence", "by-hash", "--cid", cid, "--algorithm", "sha256", "--hash", sha256], 20)
    d = r.get("data") if ok(r) else None
    return d if isinstance(d, dict) and d.get("id") else None


def import_app(cid, src, sha256, wait_s):
    os.makedirs(INBOX, exist_ok=True)
    ext = guess_ext(src)
    base = os.path.splitext(os.path.basename(src))[0]
    safe = re.sub(r"[^0-9A-Za-z._-]+", "_", base).strip("_")[:50] or "app"
    dst = os.path.join(INBOX, f"{sha256[:12]}_{safe}{ext}")
    if not os.path.exists(dst):
        shutil.copyfile(src, dst)
    d = need(cli(["evidence", "add", "--cid", cid, "--file", dst.replace("\\", "/")], max(60, wait_s)), "evidence add")
    aid = int(d["id"])
    deadline = time.time() + wait_s
    while str(d.get("analysis", "")).lower() not in ("success", "failed", "fail", "error") and time.time() < deadline:
        time.sleep(2)
        r = cli(["evidence", "detail", "--cid", cid, "--aid", aid], 20)
        if ok(r) and isinstance(r.get("data"), dict):
            d = r["data"]
    return d


DN_OIDS = {"1.2.840.113549.1.9.1": "E", "2.5.4.5": "SERIALNUMBER", "2.5.4.12": "T", "2.5.4.42": "GN", "2.5.4.4": "SN"}


def decode_dn(dn):
    """把 1.2.840.113549.1.9.1=#0c0f6d69… 这类 DER 十六进制值解成文字（证书邮箱常这样显示）。"""
    if not dn or "#" not in dn:
        return None

    def rep(m):
        oid, hx = m.group(1), m.group(2)
        key = DN_OIDS.get(oid, oid)
        try:
            b = bytes.fromhex(hx)
            tag, ln, off = b[0], b[1], 2
            if ln & 0x80:
                n = ln & 0x7F
                ln, off = int.from_bytes(b[2:2 + n], "big"), 2 + n
            val = b[off:off + ln]
            txt = val.decode("utf-16-be") if tag == 0x1E else val.decode("utf-8", "replace")
            return f"{key}={txt}"
        except (ValueError, IndexError):
            return m.group(0)

    out = re.sub(r"([0-9.]+)=#([0-9a-fA-F]+)", rep, dn)
    return out if out != dn else None


def short_perm(name):
    return name[len("android.permission."):] if name.startswith("android.permission.") else name


def compact_report(ev, det, perm, tp, full):
    rep = {"cid": ev.get("cid"), "aid": ev.get("id"),
           "应用名": ev.get("appName"), "包名": ev.get("pkgName"), "版本": ev.get("appVersion"),
           "平台": ev.get("appOs"), "类型": ev.get("appType"), "启动Activity": ev.get("launchActivity"),
           "大小": ev.get("size"), "md5": ev.get("md5Val"), "sha1": ev.get("sha1Val"), "sha256": ev.get("sha256Val"),
           "静态分析": ev.get("analysis")}
    d = ((det or {}).get("detail") or {})
    sig = dict(d.get("signature") or {})
    if sig:
        pk = sig.pop("public_key", "")
        if full:
            sig["public_key"] = pk
        for k in ("certificate_user", "certificate_issuer"):
            dec = decode_dn(sig.get(k))
            if dec:
                sig[k + "_解码"] = dec
        rep["签名证书"] = sig
    fields = d.get("fields") or {}
    if fields:
        rep["加固"] = fields.get("hardening_name")
        rep["开发者"] = fields.get("developer")
        uf = fields.get("unpack_files") or []
        if uf:
            rep["脱壳产物"] = uf[:20]
    if (d.get("support") or {}).get("supported") is False:
        rep["详情不支持"] = d["support"].get("reason")
    p = (perm or {}).get("permissions") or {}
    if p:
        groups = {}
        for it in p.get("items") or []:
            groups.setdefault(it.get("level", "?"), []).append(short_perm(it.get("name", "")))
        rep["权限计数"] = p.get("counts")
        rep["权限"] = {k: (v if full else v[:60]) for k, v in sorted(groups.items())}
    t = (tp or {}).get("third_party") or {}
    if t:
        prov = t.get("provider")
        if prov:
            rep["打包服务商"] = {k: prov.get(k) for k in ("company", "value", "compilerVersion", "description", "website", "homePage") if prov.get(k)}
        sdks = t.get("sdks") or []
        if sdks:
            keep = ("name", "biz_name", "company", "type", "value", "suspected", "source")
            rep["SDK"] = [{k: s.get(k) for k in keep if s.get(k) not in (None, "")} for s in sdks[: (400 if full else 40)]]
            if len(sdks) > 40 and not full:
                rep["SDK_省略"] = len(sdks) - 40
        clues = t.get("clues") or []
        if clues:
            keep = ("name", "malicious", "className", "engineer", "link", "introduce") if full else ("name", "malicious", "className", "link")
            rep["三方线索"] = [{k: c.get(k) for k in keep if c.get(k) not in (None, "")} for c in clues[: (400 if full else 30)]]
            if len(clues) > 30 and not full:
                rep["三方线索_省略"] = len(clues) - 30
    return rep


# ---------------------------------------------------------------- tools
def tool_apk_report(a):
    full = bool(a.get("full"))
    wait_s = min(int(a.get("wait_s") or 300), 1800)
    notes = []
    need(cli(["health"], 10), "health")
    if a.get("aid"):
        cid = int(a.get("cid") or 0) or ensure_case()[0]
        ensure_open(cid)
        ev = need(cli(["evidence", "detail", "--cid", cid, "--aid", int(a["aid"])], 20), "evidence detail")
    else:
        if not a.get("path"):
            raise BridgeError("要给 path（APK/IPA 文件路径）或 aid")
        src = norm_path(a["path"])
        if not os.path.isfile(src):
            raise BridgeError(f"文件不存在：{src}。镜像里的包先用 dx tools/fslist.py cp 拷出来，再传本地路径")
        sha256, _, _ = file_hashes(src)
        cid, note = ensure_case()
        notes.append(note)
        ev = by_hash(cid, sha256)
        if ev:
            notes.append(f"按 SHA256 复用已导入的证据 aid={ev['id']}")
        else:
            ev = import_app(cid, src, sha256, wait_s)
            notes.append(f"已导入副本，aid={ev.get('id')}")
    cid, aid = int(ev.get("cid")), int(ev.get("id"))
    det = cli(["analysis", "detail", "--cid", cid, "--aid", aid], 60)
    perm = cli(["analysis", "permissions", "--cid", cid, "--aid", aid], 60)
    tp = cli(["analysis", "third-party", "--cid", cid, "--aid", aid], 60)
    for name, r in (("detail", det), ("permissions", perm), ("third-party", tp)):
        if not ok(r):
            notes.append(f"analysis {name} 失败：{json.dumps(r.get('error'), ensure_ascii=False)[:300]}")
    rep = compact_report(ev, det.get("data") if ok(det) else None, perm.get("data") if ok(perm) else None,
                         tp.get("data") if ok(tp) else None, full)
    if a.get("decompile"):
        r = cli(["source", "decompile", "--cid", cid, "--aid", aid], min(int(a.get("decompile_timeout_s") or 900), 1800))
        if ok(r):
            s = r.get("data") or {}
            rep["源码目录"] = s.get("root")
            rep["源码节点数"] = s.get("tree_count")
            notes.append("搜源码：rg -n -F 关键词 \"<源码目录>\"（java/ 是代码，res/、assets/ 是资源）")
        else:
            notes.append(f"反编译失败：{json.dumps(r.get('error'), ensure_ascii=False)[:400]}")
    rep["说明"] = notes + ["静态结果只代表包内声明/代码线索；空字段不等于没有。完整字段：query analysis detail"]
    return rep


READ_ONLY = {
    "health": "后端是否在线",
    "case current": "当前打开的案件",
    "case list": "案件列表（keyword/page/size）",
    "case detail": "案件详情（cid）",
    "evidence list": "案件里的应用证据（cid/page/size）",
    "evidence detail": "证据详情（cid,aid）",
    "evidence by-hash": "按哈希找证据（cid,algorithm=md5|sha1|sha256,hash）",
    "analysis detail": "静态详情：身份、哈希、签名证书、加固、Manifest 路径（cid,aid）",
    "analysis permissions": "权限全表（cid,aid）",
    "analysis third-party": "打包服务商、SDK、三方线索全表（cid,aid）",
    "unpack files": "脱壳产物列表（cid,aid）",
    "device list": "检测到的安卓/iOS 设备（refresh）",
    "device info": "当前选中设备的诊断信息",
    "dynamic overview": "动态监控状态与行为计数（cid,aid,tid）",
    "dynamic results": "动态行为记录（cid,aid,category,keyword,limit,offset,tid）",
    "capture overview": "抓包状态与汇总（cid,aid,mode,tid）",
    "capture results": "抓包记录（cid,aid,host,ip,keyword,net_type,include_content,limit,offset,tid）",
    "frida catalog": "按目标找 Frida 脚本能力（cid,aid,goal,category,limit）",
    "frida status": "当前 Frida 任务（cid,aid,tid）",
    "frida results": "Frida 原始输出分段（cid,aid,tid,offset,limit）",
}

MUTATING = {
    "source decompile": "用雷电内置 JADX 反编译（apk_report decompile=true 也能做）",
    "source stop": "停止反编译",
    "unpack start": "脱壳（要连设备，会安装并运行 App）",
    "unpack stop": "停止脱壳（tid）",
    "dynamic start": "动态行为监控（要连设备，会安装并运行 App）",
    "dynamic stop": "停止动态监控",
    "capture start": "抓包（要连设备/配代理证书）",
    "capture stop": "停止抓包",
    "frida start": "Frida hook（要连 root 设备；先 dry_run=true 预检）",
    "frida stop": "停止 Frida",
    "frida add": "登记本地 Frida 脚本",
    "device select": "选择设备（id）",
    "device disconnect": "断开当前设备",
    "case create": "建案件（name,case_path）",
    "case open": "打开案件（cid）",
    "case quit": "退出案件",
    "evidence add": "导入 APK/IPA（cid,file；apk_report 会自动做）",
}


def trim(obj, max_chars, verbose):
    if isinstance(obj, dict) and not verbose:
        obj = json.loads(json.dumps(obj, ensure_ascii=False))
        data = obj.get("data")
        if isinstance(data, dict):
            data.pop("field_descriptions", None)
    s = json.dumps(obj, ensure_ascii=False, indent=1)
    if len(s) > max_chars:
        s = s[:max_chars] + f"\n…（截断：原长 {len(s)} 字符。用 limit/offset、keyword 或更具体的命令缩小范围）"
    return s


def tool_query(a):
    cmd = str(a.get("command", "")).strip()
    if cmd not in READ_ONLY:
        if cmd in MUTATING:
            raise BridgeError(f"{cmd} 会起任务或改状态，要用 run 工具，并先问用户")
        raise BridgeError(f"不认识的命令：{cmd}。可用：{', '.join(READ_ONLY)}")
    args = dict(a.get("args") or {})
    if args.get("cid") and cmd not in ("case list", "case detail", "case current", "health"):
        ensure_open(args["cid"])
    r = cli(cmd.split() + flags(args), int(a.get("timeout_s") or 60))
    s = trim(r, int(a.get("max_chars") or 20000), bool(a.get("verbose")))
    if not ok(r):
        raise BridgeError(s)
    return s


def tool_run(a):
    cmd = str(a.get("command", "")).strip()
    if cmd not in MUTATING:
        raise BridgeError(f"run 只接受这些命令：{', '.join(MUTATING)}")
    if a.get("user_approved") is not True:
        raise BridgeError(f"「{cmd}」：{MUTATING[cmd]}。这类操作要先在对话里问用户，用户明确同意后再带 user_approved=true 调用。")
    args = dict(a.get("args") or {})
    if args.get("cid") and cmd not in ("case open", "case create", "case quit"):
        ensure_open(args["cid"])
    r = cli(cmd.split() + flags(args), min(int(a.get("timeout_s") or 300), 1800))
    s = trim(r, int(a.get("max_chars") or 20000), bool(a.get("verbose")))
    if not ok(r):
        raise BridgeError(s)
    return s


TOOLS = [
    {
        "name": "apk_report",
        "description": (
            "雷电APP智能分析：一步出 APK/IPA 静态报告——应用名、包名、版本、启动 Activity、文件 MD5/SHA1/SHA256、"
            "签名证书（证书 MD5/SHA1/SHA256、所有者/颁发者、序列号、有效期、签名方案 V1/V2/V3）、加固厂商、"
            "权限（D危险/S签名/N普通/O其他）、打包服务商、SDK 与三方组件线索。decompile=true 再用内置 JADX "
            "反编译并返回源码目录（之后用 rg 搜）。同一个包第二次调用直接复用。镜像里的包先拷到本地再传路径。"
            "需要雷电APP智能分析在运行。打包平台/服务器地址/产品名候选仍先用 tools/apkpack.py。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "APK/IPA 文件路径，如 D:/Forensics/tmp/x.apk 或 /d/Forensics/tmp/x.apk"},
                "decompile": {"type": "boolean", "description": "true=顺带 JADX 反编译，返回源码目录；大包要几分钟"},
                "full": {"type": "boolean", "description": "true=权限、SDK、线索全量并带公钥"},
                "aid": {"type": "integer", "description": "已导入证据的 aid（不给 path 时用）"},
                "cid": {"type": "integer", "description": "配合 aid 用的案件号"},
            },
        },
        "annotations": {"title": "APK/IPA 静态报告", "readOnlyHint": False, "destructiveHint": False,
                        "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "query",
        "description": "雷电APP智能分析的只读查询（thunder-app-cli）。command 取值：" + "；".join(f"{k}={v}" for k, v in READ_ONLY.items()),
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "string", "enum": list(READ_ONLY)},
                "args": {"type": "object", "description": "命令参数，如 {\"cid\":1,\"aid\":2}、{\"keyword\":\"api\",\"limit\":50}"},
                "max_chars": {"type": "integer", "description": "返回最多多少字符，默认 20000"},
                "verbose": {"type": "boolean", "description": "true=保留字段说明 field_descriptions"},
            },
            "required": ["command"],
        },
        "annotations": {"title": "雷电只读查询", "readOnlyHint": True, "openWorldHint": False},
    },
    {
        "name": "run",
        "description": "雷电APP智能分析里会起任务或动设备的命令：" + "；".join(f"{k}={v}" for k, v in MUTATING.items())
        + "。必须先在对话里问用户，用户同意后才带 user_approved=true 调用。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "string", "enum": list(MUTATING)},
                "args": {"type": "object", "description": "命令参数，如 {\"cid\":1,\"aid\":2}；frida start 的 script_id 可给数组"},
                "user_approved": {"type": "boolean", "description": "用户已在对话里明确同意本次操作"},
                "timeout_s": {"type": "integer", "description": "超时秒数，默认 300，最大 1800"},
            },
            "required": ["command", "user_approved"],
        },
        "annotations": {"title": "雷电任务/设备操作（须用户同意）", "readOnlyHint": False, "destructiveHint": True,
                        "openWorldHint": True},
    },
]

HANDLERS = {"apk_report": tool_apk_report, "query": tool_query, "run": tool_run}


# ---------------------------------------------------------------- MCP stdio
def send(obj):
    sys.stdout.buffer.write((json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8"))
    sys.stdout.buffer.flush()


def handle(msg):
    mid = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}
    if method is None:
        return  # 响应或垃圾，忽略
    if mid is None:
        return  # 通知：initialized / cancelled 等
    try:
        if method == "initialize":
            want = params.get("protocolVersion")
            result = {
                "protocolVersion": want if want in PROTOCOLS else PROTOCOLS[0],
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "thunder", "version": VERSION},
                "instructions": "雷电APP智能分析桥。APK/IPA 题用 apk_report；只读查询用 query；脱壳/动态/抓包/Frida 用 run 且须先问用户。",
            }
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": TOOLS}
        elif method == "tools/call":
            name = params.get("name")
            fn = HANDLERS.get(name)
            if not fn:
                send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": f"unknown tool {name}"}})
                return
            t0 = time.time()
            try:
                out = fn(params.get("arguments") or {})
                text = out if isinstance(out, str) else json.dumps(out, ensure_ascii=False, indent=1)
                result = {"content": [{"type": "text", "text": text}], "isError": False}
            except BridgeError as e:
                result = {"content": [{"type": "text", "text": str(e)}], "isError": True}
            except Exception as e:  # noqa: BLE001 — 工具内部错误照实返回给模型
                result = {"content": [{"type": "text", "text": f"桥内部错误：{type(e).__name__}: {e}"}], "isError": True}
            log(f"call {name} {time.time() - t0:.1f}s isError={result['isError']}")
        elif method in ("resources/list", "prompts/list", "resources/templates/list"):
            result = {method.split("/")[0]: []} if method != "resources/templates/list" else {"resourceTemplates": []}
        else:
            send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"method not found: {method}"}})
            return
        send({"jsonrpc": "2.0", "id": mid, "result": result})
    except Exception as e:  # noqa: BLE001
        send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32603, "message": f"{type(e).__name__}: {e}"}})


def serve():
    log(f"start pid={os.getpid()}")
    while True:
        raw = sys.stdin.buffer.readline()
        if not raw:
            break
        line = raw.decode("utf-8", "replace").strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            send({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}})
            continue
        for m in (msg if isinstance(msg, list) else [msg]):
            if isinstance(m, dict):
                handle(m)
    log("stdin closed, exit")


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "--selftest":
        sys.stdout.reconfigure(encoding="utf-8")
        print(json.dumps(tool_apk_report({"path": sys.argv[2], "decompile": "--decompile" in sys.argv}), ensure_ascii=False, indent=1))
    else:
        serve()
