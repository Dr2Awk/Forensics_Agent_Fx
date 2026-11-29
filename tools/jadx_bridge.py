"""JADX MCP 的 stdio 桥：pi 用 stdio 启动它，它把消息转发给本窗口自己的 JADX 服务（Streamable HTTP）。

为什么要桥：.pi/mcp.json 里的 url 是写死的，本地窗口和云端窗口读同一份配置，只能连同一个 JADX；
而 JADX 一个实例同一时间只装一个 APK，两个窗口同时分析不同的 APK 会互相顶掉。
桥按环境变量 PI_JADX_PORT 选端口（start-pi-cloud 设 8653；没设就是 8652，即本地窗口）。
pi 启动 stdio 服务时把自己的环境变量传下来，所以每个窗口连各自的实例。

  手动试：  set PI_JADX_PORT=8653 & python -I tools/jadx_bridge.py   （stdin 一行一条 JSON-RPC）
只用标准库。stdout 只写 JSON-RPC 消息（一行一条）；诊断写 stderr（pi 连不上时会显示 stderr 末尾）。
JADX 服务中途重启过（会话失效，HTTP 404）时，桥用 pi 当初的 initialize 重新握手、重发一次，pi 那边无感。
"""
import http.client
import json
import os
import sys
import threading

HOST = "127.0.0.1"
PORT = int(os.environ.get("PI_JADX_PORT") or 8652)
PATH = "/mcp"
TIMEOUT = 900        # 秒；pi 自己每个请求最多等 600 秒（mcp.json 的 timeout）

_out = threading.Lock()
_sess = threading.Lock()
state = {"sid": None, "proto": None, "init": None}


class SessionGone(Exception):
    """服务器不认这个会话了（JADX 重启过）。"""


def log(msg):
    try:      # 固定 UTF-8（python -I 不看 PYTHONIOENCODING，默认会按 GBK 写，pi 显示出来是乱码）
        sys.stderr.buffer.write(f"[jadx-bridge {PORT}] {msg}\n".encode("utf-8"))
        sys.stderr.buffer.flush()
    except Exception:
        pass


def emit(obj):
    data = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
    with _out:
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()


def reply_error(req_id, message):
    if req_id is not None:
        emit({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": message}})


def headers():
    h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    if state["sid"]:
        h["Mcp-Session-Id"] = state["sid"]
    if state["proto"]:
        h["MCP-Protocol-Version"] = state["proto"]
    return h


def sse_payloads(resp):
    """逐个产出 SSE 事件的 data（多行 data 用换行拼起来）。"""
    data = []
    while True:
        line = resp.readline()
        if not line:
            break
        line = line.rstrip(b"\r\n")
        if not line:
            if data:
                yield b"\n".join(data)
                data = []
            continue
        if line.startswith(b":"):
            continue
        field, _, value = line.partition(b":")
        if field == b"data":
            data.append(value[1:] if value.startswith(b" ") else value)
    if data:
        yield b"\n".join(data)


def post(raw, req_id=None, deliver=True, is_init=False):
    """POST 一条消息给 JADX。应答里的 JSON-RPC 消息逐条交给 pi（deliver=False 时不交）。会话失效抛 SessionGone。"""
    conn = http.client.HTTPConnection(HOST, PORT, timeout=TIMEOUT)
    try:
        conn.request("POST", PATH, body=raw, headers=headers())
        resp = conn.getresponse()
        if resp.status == 404 and state["sid"] and not is_init:
            resp.read()
            raise SessionGone()
        sid = resp.getheader("Mcp-Session-Id")
        if sid:
            state["sid"] = sid
        if resp.status in (202, 204):
            resp.read()
            return

        def handle(payload):
            """处理一段 JSON；本请求的应答到了就返回 True。"""
            payload = payload.strip()
            if not payload:
                return False
            msg = json.loads(payload)
            done = False
            for m in msg if isinstance(msg, list) else [msg]:
                if not isinstance(m, dict):
                    continue
                mine = req_id is not None and m.get("id") == req_id and ("result" in m or "error" in m)
                if mine and is_init and isinstance(m.get("result"), dict) and m["result"].get("protocolVersion"):
                    state["proto"] = str(m["result"]["protocolVersion"])   # 先记下再交给 pi，之后的请求都带上
                if deliver:
                    emit(m)
                done = done or mine
            return done

        ctype = (resp.getheader("Content-Type") or "").lower()
        if resp.status >= 400:
            body = resp.read()
            try:
                if handle(body):          # 服务器给了 JSON-RPC 格式的错误，原样交给 pi
                    return
            except ValueError:
                pass
            raise RuntimeError(f"HTTP {resp.status}: {body.decode('utf-8', 'replace').strip()[:300]}")
        if "text/event-stream" in ctype:
            for payload in sse_payloads(resp):
                if handle(payload):
                    break
        else:
            handle(resp.read())
    finally:
        conn.close()


def reinit():
    """JADX 重启过：用 pi 当初的 initialize 重新握手（应答不交给 pi），再补发 initialized 通知。"""
    init = state["init"]
    if init is None:
        raise RuntimeError("还没握过手，无法重连")
    state["sid"] = None
    state["proto"] = None
    post(init[0], req_id=init[1], deliver=False, is_init=True)
    post(b'{"jsonrpc":"2.0","method":"notifications/initialized"}')
    log("JADX 服务重启过，已重新握手")


def forward(raw, msg):
    req_id = msg.get("id") if "method" in msg else None      # 只有请求要应答；pi 回给服务器的应答没有 method
    is_init = msg.get("method") == "initialize"
    if is_init:
        state["init"] = (raw, req_id)
        state["sid"] = None
        state["proto"] = None
    for attempt in (1, 2):
        sid_before = state["sid"]
        try:
            post(raw, req_id=req_id, is_init=is_init)
            return
        except SessionGone:
            if attempt == 2:
                reply_error(req_id, "JADX 会话失效，重新握手后仍然失败")
                return
            with _sess:
                if state["sid"] == sid_before:                 # 别的线程已经重新握过手就不再握
                    try:
                        reinit()
                    except Exception as e:
                        reply_error(req_id, f"JADX 服务重启过，重新握手失败：{e}")
                        return
        except (OSError, http.client.HTTPException) as e:
            reply_error(req_id, f"连不上本窗口的 JADX 服务（127.0.0.1:{PORT}）：{str(e).rstrip('。. ')}。"
                                f"运行 tools\\start-jadx.ps1 -Port {PORT} 启动它，再在 pi 里输入 /mcp 重连。")
            return
        except Exception as e:
            reply_error(req_id, f"转发给 JADX 时出错：{e}")
            return


def main():
    for line in sys.stdin.buffer:
        raw = line.strip()
        if not raw:
            continue
        try:
            msg = json.loads(raw)
        except ValueError:
            log(f"不是 JSON，丢弃：{raw[:120]!r}")
            continue
        if not isinstance(msg, dict):                 # 旧协议的批量消息：原样转发
            forward(raw, {})
        elif "method" in msg and "id" in msg and msg["method"] != "initialize":
            threading.Thread(target=forward, args=(raw, msg), daemon=True).start()   # 请求可以并发
        else:
            forward(raw, msg)                         # initialize、通知、应答：按顺序发
    # stdin 关了 = pi 退出或断开：结束会话（尽力而为）后退出
    if state["sid"]:
        try:
            conn = http.client.HTTPConnection(HOST, PORT, timeout=3)
            conn.request("DELETE", PATH, headers=headers())
            conn.getresponse().read()
            conn.close()
        except Exception:
            pass
    sys.stdout.buffer.flush()
    os._exit(0)


if __name__ == "__main__":
    main()
