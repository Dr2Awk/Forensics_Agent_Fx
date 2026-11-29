"""IDA 的 MCP 服务（离线、无界面）：把 tools/ida.py 的能力包成 MCP 工具。

为什么要它：官方两套 IDA MCP 都要联网装/登录——
  * Hex-Rays IDA MCP Server：uvx ida-hcli mcp install（本机无外网，装不了）
  * IDA Assist 的桥 assist.exe --mcp：要手动开 IDA 图形界面、载入样本、Settings 里把权限设成 On，
    而且本机的 idapro.hexlic 里没有 ASSIST 授权码，能不能起来不确定（配在 mcp.json 的 ida-assist，默认关）。
本服务只调 tools/ida.py（idalib + Hex-Rays 反编译器，已在本机跑通），不联网、不开界面、不动检材原件
（ida.py 会把样本拷到 cache/ida/ 再分析）。

协议：stdio，一行一条 JSON-RPC（pi 用 stdio 启动）。只用标准库。
诊断写 stderr；stdout 只有 JSON-RPC。

手动试：  python -I tools/ida_mcp.py   然后手敲
  {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}
  {"jsonrpc":"2.0","method":"notifications/initialized"}
  {"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}
  {"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ida_info","arguments":{"path":"tools/bin/fd.exe"}}}
"""
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IDA_PY = os.path.join(ROOT, "tools", "ida.py")
TIMEOUT = int(os.environ.get("PI_IDA_TIMEOUT") or 420)   # 秒；首次分析大样本要几分钟
MAX_CHARS = int(os.environ.get("PI_IDA_MAX_CHARS") or 14000)

SERVER = {"name": "ida-headless", "version": "1.0"}
PROTOS = ["2025-06-18", "2025-03-26", "2024-11-05"]

# 工具名 -> (ida.py 的子命令, 额外位置参数取哪个字段, 说明)
TOOLS = [
    ("ida_info", "info", None,
     "静态概况：格式、架构、入口、编译器、MD5/SHA256、段表（含熵，高熵提示加壳）、导入 DLL、函数与字符串数量、main 在哪。"
     "第一次分析一个样本要几秒到几分钟，之后复用 cache/ida/ 里的数据库，一两秒出结果。"),
    ("ida_funcs", "funcs", "pattern",
     "函数列表（地址 大小 名字）。默认只列非库函数、按大小排序；给 pattern 就按名字过滤。"),
    ("ida_strings", "strings", "pattern",
     "字符串（ASCII + UTF-16），每条后面带引用它的函数；给 pattern 过滤（不分大小写）。找口令、URL、IP、协议名先用它。"),
    ("ida_imports", "imports", "pattern",
     "导入函数（按 DLL 分组），给 pattern 过滤，如 crypt / http / reg / socket / sleep。"),
    ("ida_exports", "exports", None, "导出函数（DLL 样本看入口）。"),
    ("ida_decomp", "decomp", "target",
     "Hex-Rays 伪代码。target 写函数名（或名字的一部分，唯一匹配时）、地址 0x401000。反编译失败会退回反汇编。"),
    ("ida_disasm", "disasm", "target", "反汇编。target 同上。"),
    ("ida_xrefs", "xrefs", "target",
     "谁引用了它：所在函数、地址、那一行反汇编。target 可写函数名、地址，或字符串本身（带引号）。"),
    ("ida_find", "find", "pattern",
     "一步到位：搜含这段文本的字符串 → 找引用它的函数 → 直接给这些函数的伪代码（最多 3 个）。"
     "题目里给了报错文案、按钮文字、注册提示时先用这个。"),
    ("ida_callers", "callers", "target", "谁调用了这个函数。"),
    ("ida_callees", "callees", "target", "这个函数调用了谁。"),
    ("ida_main", "main", None,
     "找 main / WinMain / DllMain / JNI_OnLoad / main.main（Go 是 main.main）并反编译。"),
    ("ida_bytes", "bytes", "target", "看一段字节（十六进制 + ASCII）。target 写地址，可再给长度（arguments.length）。"),
    ("ida_crypto", "crypto", None,
     "认加密/哈希/编码算法：AES/DES/SM4 S 盒、MD5/SHA/SM3 常量、TEA delta、ChaCha、换表 Base64、RSA 密钥 blob，"
     "并给出用到它们的函数（接着 ida_decomp 那个函数）。"),
    ("ida_py", "py", "code",
     "兜底：在这个数据库上跑一段 IDAPython（print 的内容会输出）。只读用；上面工具够用就别用它。"),
]

SCHEMA = {
    "type": "object",
    "properties": {
        "path": {"type": "string",
                 "description": "样本路径（exe/dll/elf/apk 里的 so 等）。写 D:/... 或相对工作区的路径；"
                                "镜像里的文件先拷到 tmp/ 再传。原件不动，ida.py 会拷到 cache/ida/。"},
        "pattern": {"type": "string", "description": "过滤词（名字/文本片段，不分大小写）"},
        "target": {"type": "string", "description": "函数名或名字片段，或地址 0x401000，或字符串（带引号）"},
        "code": {"type": "string", "description": "IDAPython 代码（ida_py 用）"},
        "arg": {"type": "string", "description": "其他位置参数，如 bytes 的长度"},
        "max": {"type": "integer", "description": "最多输出多少字符，默认 14000"},
        "rebuild": {"type": "boolean", "description": "true=丢掉 cache/ida/ 里的数据库重新分析（换过 IDA 设置或结果可疑时用）"},
    },
    "required": ["path"],
}


def log(msg):
    try:
        sys.stderr.buffer.write(f"[ida-mcp] {msg}\n".encode("utf-8", "replace"))
        sys.stderr.buffer.flush()
    except Exception:
        pass


def emit(obj):
    sys.stdout.buffer.write(json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n")
    sys.stdout.buffer.flush()


def norm_path(p):
    p = str(p).strip().strip('"').strip("'")
    if os.path.sep == "\\":
        import re
        m = re.match(r"^/([a-zA-Z])/(.*)$", p)      # Git Bash 的 /c/xxx
        if m:
            p = f"{m.group(1).upper()}:/{m.group(2)}"
    return os.path.abspath(os.path.join(ROOT, p)) if not os.path.isabs(p) else p


def run_ida(args, max_chars):
    env = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
    try:
        r = subprocess.run([sys.executable, IDA_PY, *args], cwd=ROOT, env=env,
                           capture_output=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        return f"[ida-mcp] 超时（{TIMEOUT} 秒）：{' '.join(args)}。大样本首次分析慢，" \
               f"可用 PI_IDA_TIMEOUT 加大限时，或先在 bash 里跑 python tools/ida.py 把数据库建好。", True
    out = r.stdout.decode("utf-8", "replace")
    err = r.stderr.decode("utf-8", "replace").strip()
    if r.returncode != 0 and not out:
        return f"[ida-mcp] tools/ida.py 退出码 {r.returncode}：{err[:1500] or '（无输出）'}", True
    text = out
    if err:
        text += "\n[stderr]\n" + err[:2000]
    if len(text) > max_chars:
        text = text[:max_chars] + f"\n…（输出截断到 {max_chars} 字符。要全部：bash 里跑 python tools/ida.py {args[1]} {args[2] if len(args)>2 else ''} > tmp/ida_out.txt 再 grep）"
    return text, r.returncode != 0


def call_tool(name, args):
    args = args or {}
    spec = {t[0]: t for t in TOOLS}[name]
    sub = spec[1]
    field = spec[2]
    if not args.get("path"):
        return "缺 path 参数（样本路径）", True
    p = norm_path(args["path"])
    if not os.path.isfile(p):
        return f"找不到样本：{p}", True
    argv = [p, sub]
    extra = args.get(field) if field else None
    if field == "code" and extra:
        argv.append(str(extra))
    elif extra not in (None, ""):
        argv.append(str(extra))
    if args.get("arg"):
        argv.append(str(args["arg"]))
    if args.get("rebuild"):
        argv.append("--rebuild")
    if args.get("max"):
        argv += ["--max", str(int(args["max"]))]
    return run_ida(argv, int(args.get("max") or MAX_CHARS))


def tools_list():
    out = []
    for name, sub, _f, desc in TOOLS:
        out.append({"name": name, "description": f"IDA（无界面 idalib）{desc}",
                    "inputSchema": SCHEMA})
    return {"tools": out}


def handle(msg):
    """处理一条请求；需要应答就 emit。"""
    mid = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}
    if method == "initialize":
        want = str(params.get("protocolVersion") or "")
        proto = want if want in PROTOS else PROTOS[-1]
        emit({"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": proto, "capabilities": {"tools": {}},
            "serverInfo": SERVER}})
    elif method in ("notifications/initialized", "initialized"):
        pass
    elif method == "ping":
        emit({"jsonrpc": "2.0", "id": mid, "result": {}})
    elif method == "tools/list":
        emit({"jsonrpc": "2.0", "id": mid, "result": tools_list()})
    elif method == "tools/call":
        name = params.get("name")
        if name not in {t[0] for t in TOOLS}:
            emit({"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": f"没有这个工具：{name}"}})
            return
        text, is_err = call_tool(name, params.get("arguments"))
        emit({"jsonrpc": "2.0", "id": mid, "result": {
            "content": [{"type": "text", "text": text}], "isError": bool(is_err)}})
    elif method in ("resources/list", "prompts/list"):
        emit({"jsonrpc": "2.0", "id": mid, "result": {method.split("/")[0]: []}})
    elif mid is not None:      # pi 发来的应答或未知方法
        emit({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"不支持的方法：{method}"}})


def main():
    if not os.path.isfile(IDA_PY):
        log(f"找不到 {IDA_PY}")
    for line in sys.stdin.buffer:
        raw = line.strip()
        if not raw:
            continue
        try:
            msg = json.loads(raw)
        except ValueError:
            log(f"不是 JSON，丢弃：{raw[:120]!r}")
            continue
        if not isinstance(msg, dict):
            continue
        try:
            handle(msg)
        except Exception as e:      # 单条出错不应答整个服务就挂
            log(f"处理 {msg.get('method')} 出错：{e}")
            if msg.get("id") is not None:
                emit({"jsonrpc": "2.0", "id": msg.get("id"),
                      "error": {"code": -32000, "message": f"ida-mcp 内部错误：{e}"}})
    sys.stdout.buffer.flush()


if __name__ == "__main__":
    main()
