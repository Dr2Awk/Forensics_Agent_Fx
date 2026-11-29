---
name: registration-mobile
description: 从流量包（pcap/pcapng）里分析注册手机号、短信验证码、嫌疑人姓名、注册 Token、接码/短信平台 IP。当题目涉及注册/登录流程、手机号、验证码、短信验证、嫌疑人中文姓名、贷款审批金额等，且证据在 HTTP(S) 流量里时使用。中文姓名在流量里有 UTF-8/URL 编码/JSON \u 转义三种形态，必须都搜；姓名命中流往往只有身份信息，手机号与验证码常在相邻流（N±1）或同客户端 IP 的其它流里。用 tshark 操作（本机没有 QikoAgent 的 search_pcap_text 等 pcap MCP）。
---

# 注册手机号与验证码分析（tshark）

本机没有 QikoAgent 的 `search_pcap_text` / `trace_http_stream` / `scan_raw_tcp_payloads`，全部用 **tshark 4.4.9**（PATH 上）代替。中文姓名三编码由 `scripts\name_variants.py` 生成现成过滤器。方法移植自 QikoAgent registration-mobile 技能（原许可 MIT，作者 wiremcp）。

> HTTPS 流量：没有 TLS 密钥就只能看到握手，看不到 body。若题目给了 keylog（SSLKEYLOGFILE）：`tshark -r f.pcapng -o tls.keylog_file:keys.log ...`，解密后 `http`/`http2` 才有明文。

## Step 1　搜嫌疑人姓名 — 三编码一个都不能少
中文姓名在 HTTP body 里可能是 UTF-8 原始字节、URL 编码 `%XX`、JSON `\uXXXX` 转义（JSON body 最常见）。生成过滤器并列出命中流：
```
python scripts\name_variants.py 秦贵天 --file 流量.pcapng
```
它打印三条分过滤器和一条合并过滤器，并给出完整命令，如：
```
tshark -r "流量.pcapng" -Y '(frame contains e7:a7:a6:...) or (http contains "%E7%A7%A6...") or (frame contains 5c:75:37:39:...)' \
  -T fields -e tcp.stream -e ip.src -e ip.dst -e http.host -e http.request.uri
```
记下所有命中的 `tcp.stream`。也可按注册接口筛：`-Y 'http.request.uri contains "register" || http.request.uri contains "signup" || http.request.uri contains "reg"'`。

## Step 2　看命中流的内容
```
tshark -r 流量.pcapng -q -z follow,tcp,ascii,<流号>        # 整条流 ASCII
# 只看该流 HTTP body（JSON \u 需解码，见下）：
tshark -r 流量.pcapng -Y 'tcp.stream==<流号> && http' -T fields -e http.request.uri -e http.file_data
```
找 `mobile`/`phone`/`tel`/`userMobile`/`code`/`verify` 和 `token`/`access_token`/`user_token`。JSON body 里中文是 `\uXXXX`，解码：
```
tshark -r 流量.pcapng -Y 'tcp.stream==<流号> && http.file_data' -T fields -e http.file_data \
 | python -c "import sys;[print(bytes.fromhex(l.strip()).decode('utf-8','replace').encode('utf-8').decode('unicode_escape')) for l in sys.stdin if l.strip()]"
```

## Step 3　相邻流与关联流（强制 — 约 90% 的手机号/验证码在这里）
姓名命中流常只有身份提交，验证码/手机号在：
- **3a 相邻流（最高优先级）**：`-Y 'tcp.stream==<N+1>'` 和 `tcp.stream==<N-1>`，各 follow 一遍。典型：N 是注册请求（含姓名），N+1 是短信验证码响应。
- **3b 同客户端 IP**：取姓名流的 `ip.src`，`-Y 'ip.src==<客户端IP> && http'` 列出该客户端全部请求，找手机号/验证码/Token。
- **3c 同 Host 时间邻近**：取姓名流的 `frame.time_relative`（`-T fields -e frame.time_relative`），`-Y 'http.host contains "<短信平台Host>" && frame.time_relative>t-5 && frame.time_relative<t+5'`。

## Step 4　短信/接码平台 IP 归因
问"接码平台 IP""短信平台 IP"时：
1. 认出短信平台 Host（如 `sms*.xxx`）。
2. follow 其 HTTP 流，取端点 IP：请求时 `ip.dst`、响应时 `ip.src` —— **承载短信业务流量的 HTTP endpoint IP 为准**。
3. DNS 若解析出别的 IP：`-Y 'dns.qry.name contains "sms"'` 看 `dns.a`；与 HTTP endpoint 不同时，以 HTTP endpoint IP 为准，DNS 候选作低置信旁证。

## Step 5　Raw TCP 兜底
HTTP 层完全没有手机号字段（body 被截断/自定义协议/非标准编码）时，降级到原始 TCP 载荷：
```
tshark -r 流量.pcapng -Y 'frame contains 6d:6f:62:69:6c:65' -T fields -e tcp.stream -e tcp.payload   # "mobile" 的 hex
```
或对可疑流 `-z follow,tcp,raw,<N>` 拿十六进制，`python tools\strs.py` / 手工解码。关键词覆盖 `mobile/phone/tel/code/verify` 及姓名三编码。

## 注册 Token
在登录/注册成功响应里搜 `token`/`access_token`/`user_token`/`auth_token`，通常在 JSON 响应体或 `Set-Cookie`。输出完整值 + 题目要求的前 N 位。

## 答题证据要求（每个值都要带）
目标值 + 命中字段名 + `tcp.stream` + `frame` 号 + 源/目标 IP + HTTP Host + payload 片段（前 200 字符）+ 用的 tshark 过滤器与方法（如"从 tcp.stream 208 的相邻流 209 提取""经同客户端 IP 10.0.0.1 关联"）。

## 常见误判
- **别停在第一个命中流**：姓名流常只是身份提交，注册数据在下一流或同客户端其它流。
- **别只搜 mobile**：字段可能是 phone/tel/telephone/userMobile/phoneNumber/loginName。
- **别忽略编码**：JSON `\u` 最常见，三编码必须都搜（`name_variants.py` 已覆盖）。
- **别跳过 raw TCP 兜底**。
- **接码平台 IP 以 HTTP endpoint 为准**，不以 DNS 的多候选为准。
- **相邻流最高优先**：当前流只有姓名时，先查 N±1 再谈其它关联。
- 手机号归一化：去空格/横线/括号，识别 +86/86/0086，保留原始值与规范值。
- 验证码要有上下文：同时见手机号、注册接口、短信发送方、时间戳，别把订单号/快递单号/随机数字当验证码。

答完每题交 WP：`python tools\wp.py add ...`。

## 脚本
- `scripts/name_variants.py` — 姓名/关键词 → UTF-8 / URL / JSON \u 三编码的 tshark 过滤器（纯标准库）。
