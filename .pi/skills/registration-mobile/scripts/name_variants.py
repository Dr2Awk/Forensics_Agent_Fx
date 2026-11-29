#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""把中文姓名/关键词生成三种编码，拼成可直接粘贴的 tshark 显示过滤器。

本机没有 QikoAgent 的 search_pcap_text / searchUnicodeVariants，用 tshark 代替：
    python scripts\name_variants.py 秦贵天
    python scripts\name_variants.py 秦贵天 --file 流量.pcapng     # 顺便打印整条 tshark 命令

HTTP(S) 明文流量里中文姓名常见三种形态，必须都搜（漏一种就可能错过注册包）：
  1. UTF-8 原始字节   —— 普通表单、multipart、未转义 body
  2. URL 编码 %XX     —— application/x-www-form-urlencoded、URL 查询串
  3. JSON \uXXXX 转义 —— JSON 请求体里中文几乎总是这种（最常见）

生成的过滤器用 tshark -Y 使用，例如：
    tshark -r 流量.pcapng -Y '<过滤器>' -T fields -e tcp.stream -e ip.src -e ip.dst -e http.host
"""
import argparse
import sys


def utf8_hex(s, sep=":"):
    return sep.join("%02x" % b for b in s.encode("utf-8"))


def url_enc(s):
    return "".join("%%%02X" % b for b in s.encode("utf-8"))


def ju_escape(s):
    # 每个码点 \uXXXX（BMP）；补充平面用代理对，和 JSON 序列化一致
    out = []
    for ch in s:
        cp = ord(ch)
        if cp <= 0xFFFF:
            out.append("\\u%04x" % cp)
        else:
            cp -= 0x10000
            out.append("\\u%04x\\u%04x" % (0xD800 + (cp >> 10), 0xDC00 + (cp & 0x3FF)))
    return "".join(out)


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass
    ap = argparse.ArgumentParser(description="中文姓名 → tshark 三编码过滤器")
    ap.add_argument("name")
    ap.add_argument("--file", help="pcap/pcapng 路径，给了就打印完整 tshark 命令")
    a = ap.parse_args()
    name = a.name

    u_hex = utf8_hex(name)
    u_url = url_enc(name)
    j_str = ju_escape(name)
    j_hex = utf8_hex(j_str)          # \uXXXX 这串 ASCII 本身的字节（body 里就是这些字节）

    print("姓名：%s" % name)
    print("  UTF-8 字节 : %s" % u_hex)
    print("  URL 编码   : %s" % u_url)
    print("  JSON \\u    : %s" % j_str)
    print("  JSON \\u 字节: %s" % j_hex)
    print()

    f1 = "frame contains %s" % u_hex
    f2 = 'http contains "%s"' % u_url
    f3 = "frame contains %s" % j_hex
    combined = "(%s) or (%s) or (%s)" % (f1, f2, f3)
    print("三条分别用（逐一验证命中的 tcp.stream）：")
    print("  [UTF-8] %s" % f1)
    print("  [URL  ] %s" % f2)
    print("  [JSON ] %s" % f3)
    print()
    print("一次全覆盖：")
    print("  %s" % combined)

    if a.file:
        print()
        print("完整命令（列出命中的流和收发方）：")
        print("  tshark -r \"%s\" -Y '%s' -T fields -e tcp.stream -e ip.src -e ip.dst -e http.host -e http.request.uri"
              % (a.file, combined))


if __name__ == "__main__":
    main()
