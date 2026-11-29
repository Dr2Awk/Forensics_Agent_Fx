#!/usr/bin/env python3
r"""读 mitmproxy 的流量文件（mitmdump -w 保存的 .flow / dump 文件，tnetstring 格式），不需要安装 mitmproxy。只读。

用法：
  python tools/flowread.py <文件> [--grep 关键词] [--body] [--max 100] [--tsv 输出.tsv] [--dump 目录]
输出（每个 HTTP 流一行）：序号、请求时间（北京时间）、客户端 IP、方法、URL、状态码、请求体长度、响应体长度、请求 Content-Type
  --body   同时打印请求体（表单拆成 键=值；其他内容截前 300 字节）和响应体开头
  --grep   只显示 URL / 请求头 / 请求体 / 响应体里含关键词的流（不区分大小写）
  --dump   把每个流的请求体、响应体存成文件（<序号>_req.bin / <序号>_resp.bin），再用 file / exiftool / sha256sum 看
时间：文件里是 Unix 时间戳（UTC），这里统一换成北京时间；抓包机时钟不准时另行说明。
说明：按 mitmproxy 的公开文件格式实现；字段名随版本略有不同，认不出的流会列出它有哪些键。
"""
import argparse
import datetime as dt
import gzip
import sys
import urllib.parse
import zlib
from pathlib import Path


def parse(buf: bytes, pos: int = 0):
    """解一个 tnetstring，返回 (值, 下一个位置)。"""
    colon = buf.index(b":", pos)
    n = int(buf[pos:colon])
    start, end = colon + 1, colon + 1 + n
    data, kind = buf[start:end], buf[end:end + 1]
    if kind == b",":
        val = data
    elif kind == b";":
        val = data.decode("utf-8", "replace")
    elif kind == b"#":
        val = int(data)
    elif kind == b"^":
        val = float(data)
    elif kind == b"!":
        val = data == b"true"
    elif kind == b"~":
        val = None
    elif kind == b"]":
        val, p = [], 0
        while p < len(data):
            item, p = parse(data, p)
            val.append(item)
    elif kind == b"}":
        val, p = {}, 0
        while p < len(data):
            k, p = parse(data, p)
            v, p = parse(data, p)
            val[k.decode("utf-8", "replace") if isinstance(k, bytes) else k] = v
    else:
        raise ValueError(f"未知类型标记 {kind!r}（偏移 {end}）")
    return val, end + 1


def s(x) -> str:
    if x is None:
        return ""
    return x.decode("utf-8", "replace") if isinstance(x, (bytes, bytearray)) else str(x)


def bj(ts) -> str:
    try:
        return (dt.datetime(1970, 1, 1) + dt.timedelta(seconds=float(ts) + 8 * 3600)).strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError, OverflowError):
        return ""


def header(headers, name: str) -> str:
    for h in headers or []:
        if isinstance(h, (list, tuple)) and len(h) >= 2 and s(h[0]).lower() == name.lower():
            return s(h[1])
    return ""


def decoded(content, headers) -> bytes:
    if not isinstance(content, (bytes, bytearray)):
        return b""
    enc = header(headers, "content-encoding").lower()
    try:
        if "gzip" in enc:
            return gzip.decompress(content)
        if "deflate" in enc:
            return zlib.decompress(content)
    except Exception:  # noqa: BLE001
        pass
    return bytes(content)


def peer(conn) -> str:
    if not isinstance(conn, dict):
        return ""
    for k in ("peername", "address", "ip_address"):
        v = conn.get(k)
        if isinstance(v, dict):  # 老版本把地址包在 {"address": [ip, port], "use_ipv6": …} 里
            v = v.get("address")
        if isinstance(v, (list, tuple)) and v:
            return s(v[0])
    return ""


def show_body(label: str, body: bytes, ctype: str):
    if not body:
        return
    if "x-www-form-urlencoded" in ctype:
        pairs = urllib.parse.parse_qsl(body.decode("utf-8", "replace"), keep_blank_values=True)
        print(f"      {label}（表单）：" + "；".join(f"{k}={v}" for k, v in pairs))
    else:
        text = body[:300].decode("utf-8", "replace").replace("\r", " ").replace("\n", " ")
        print(f"      {label}（{len(body)} 字节，前 300）：{text}")


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description="读 mitmproxy 流量文件")
    ap.add_argument("file")
    ap.add_argument("--grep")
    ap.add_argument("--body", action="store_true")
    ap.add_argument("--max", type=int, default=100)
    ap.add_argument("--tsv")
    ap.add_argument("--dump")
    a = ap.parse_args()

    buf = Path(a.file).read_bytes()
    flows, pos = [], 0
    while pos < len(buf):
        if buf[pos:pos + 1] in b"\r\n \t":
            pos += 1
            continue
        try:
            val, pos = parse(buf, pos)
        except (ValueError, IndexError) as e:
            print(f"⚠ 偏移 {pos} 之后解析失败（{str(e)[:80]}）：文件可能被截断，或者不是 mitmproxy 流量文件。已解出 {len(flows)} 个流。")
            break
        flows.append(val)
    if not flows:
        print("没有解出任何流。用 xxd -l 64 看文件头：mitmproxy 文件以 数字+冒号 开头（如 4123:7:version;）。")
        return 2

    kw = (a.grep or "").lower().encode()
    rows, shown, other = [], 0, 0
    if a.dump:
        Path(a.dump).mkdir(parents=True, exist_ok=True)
    print(f"共 {len(flows)} 个流。时间为北京时间。")
    print("序号\t时间\t客户端\t方法\tURL\t状态\t请求体\t响应体\t请求类型")
    for i, f in enumerate(flows, 1):
        req = f.get("request") if isinstance(f, dict) else None
        if not isinstance(req, dict):
            other += 1
            if other <= 3 and not kw:
                keys = ", ".join(list(f)[:12]) if isinstance(f, dict) else type(f).__name__
                print(f"{i}\t（不是 HTTP 流：type={s(f.get('type')) if isinstance(f, dict) else ''}，键：{keys}）")
            continue
        resp = f.get("response") if isinstance(f.get("response"), dict) else {}
        host = header(req.get("headers"), "host") or s(req.get("host"))
        port = req.get("port")
        scheme = s(req.get("scheme")) or "http"
        url = f"{scheme}://{host}" + (f":{port}" if port and str(port) not in ("80", "443") and ":" not in host else "") + s(req.get("path"))
        rbody = decoded(req.get("content"), req.get("headers"))
        sbody = decoded(resp.get("content"), resp.get("headers"))
        ctype = header(req.get("headers"), "content-type")
        if kw:
            hay = (url + " " + " ".join(s(h[0]) + ":" + s(h[1]) for h in req.get("headers") or [] if len(h) >= 2)).lower().encode() + rbody.lower() + sbody.lower()
            if kw not in hay:
                continue
        row = [i, bj(req.get("timestamp_start")), peer(f.get("client_conn")), s(req.get("method")), url,
               resp.get("status_code", ""), len(rbody), len(sbody), ctype]
        rows.append(row)
        if shown < a.max:
            print("\t".join(str(x) for x in row))
            if a.body:
                show_body("请求体", rbody, ctype)
                show_body("响应体", sbody, header(resp.get("headers"), "content-type"))
        shown += 1
        if a.dump:
            if rbody:
                (Path(a.dump) / f"{i:05d}_req.bin").write_bytes(rbody)
            if sbody:
                (Path(a.dump) / f"{i:05d}_resp.bin").write_bytes(sbody)
    if shown > a.max:
        print(f"…… 还有 {shown - a.max} 个，用 --grep 缩小或 --tsv 导出")
    if other:
        print(f"（另有 {other} 个不是 HTTP 的流：TCP/WebSocket/错误记录等）")
    if a.tsv:
        with open(a.tsv, "w", encoding="utf-8-sig", newline="") as fh:
            fh.write("序号\t时间(北京)\t客户端\t方法\tURL\t状态\t请求体字节\t响应体字节\t请求类型\n")
            for row in rows:
                fh.write("\t".join(str(x).replace("\t", " ") for x in row) + "\n")
        print(f"[TSV] {a.tsv}（{len(rows)} 行）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
