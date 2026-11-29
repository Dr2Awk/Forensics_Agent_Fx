---
name: phishing-url-trace
description: 钓鱼/涉诈 URL 多源交叉验证与流量溯源。需要确定涉诈 URL 在不同设备/浏览器中的分布、区分涉诈主站与钓鱼子页面（如伪造微信零钱页）、从流量包还原最终访问的钓鱼页、或追 DNS/HTTP/TLS/ICMP 隐蔽信道外传时使用。触发词：钓鱼网址、涉诈网站、伪造页面、浏览器历史、browser2.db、浏览记录、Edge/Chrome 历史、URL 溯源、ICMP 外传。用 tools/sqlq.py 查浏览器库、tshark 分析流量。
---

# 钓鱼/涉诈 URL 多源交叉验证

涉诈/钓鱼 URL 散布在多设备多浏览器的历史、流量、聊天记录里。同一团伙常有**主站域名**和多个**钓鱼子页面**（如伪造微信零钱页）。**关键：不同数据源存储不同粒度的 URL，先确认题目要哪种。** 先 `python tools/wp.py find`，先对流量包/镜像/库算哈希。

## 工具
- 浏览器库/聊天库：`python tools/sqlq.py <库> --tables|--schema 表|"SELECT..."`（自动连 -wal/-shm 一起拷到 tmp 再读）。
- 流量：`tshark`（PATH 上）。镜像里文件定位用 pi 的 `find`/`ls`，或走 MYOS（`myos-mcp`）。
- 编码还原：bash `base64 -d`、`xxd`，python/`pyx`。

## 步骤 1 · 明确 URL 归类
| 类型 | 示例 | 典型存储位置 |
|---|---|---|
| 涉诈主站 | `xinnongcunfazhanjijin.com` | 电脑 Edge/Chrome History、DNS、TLS SNI |
| 钓鱼子页面 | `imgml.com/wechat-balance.html` | **手机浏览器** browser2.db、HTTP URI |
| 支付/登录钓鱼页 | `xxx.com/pay.html` | 手机浏览器 / 聊天记录链接 / HTTP POST |
| CDN/API 域名 | `api.xxx.com` | APK 硬编码、JS 源码 |

## 步骤 2 · 浏览器历史（sqlq.py）
```bash
python tools/sqlq.py browser2.db --tables       # 先看表结构，不同厂商不同
# vivo/OPPO 自带浏览器 browser2.db：
python tools/sqlq.py browser2.db "SELECT u.url,u.title,datetime(v.visit_time/1000000,'unixepoch') \
 FROM visits v JOIN urls u ON v.url_id=u.id WHERE u.url LIKE '%imgml%' OR u.url LIKE '%wechat%' OR u.url LIKE '%balance%' ORDER BY v.visit_time DESC"
# Chrome/Edge History（WebKit 17 位微秒时间戳）：
python tools/sqlq.py History "SELECT url,title,datetime(last_visit_time/1000000-11644473600,'unixepoch') FROM urls WHERE url LIKE '%关键词%'"
```
Chrome 路径 `Users\*\AppData\Local\Google\Chrome\User Data\Default\History`；Edge `...\Microsoft\Edge\...\History`；手机 Chrome `data/data/com.android.chrome/app_chrome/Default/History`。搜不到就同时查 `downloads` 表（可能在下载记录里）。

## 步骤 3 · 聊天记录里的链接
```bash
python tools/sqlq.py msg.db "SELECT content FROM messages WHERE content LIKE '%http%' AND (content LIKE '%投资%' OR content LIKE '%理财%')"
```
微信加密库 `EnMicroMsg.db` 本地打不开，走 MYOS 解析结果（`myos-mcp`）。

## 步骤 4 · 流量溯源（tshark，无 Wireshark GUI）
先协议分层，再流追踪，再载荷解码。
```bash
tshark -r t.pcapng -q -z io,phs                               # 协议分层占比
tshark -r t.pcapng -Y 'dns' -T fields -e dns.qry.name | sort | uniq -c | sort -rn   # DNS 域名
tshark -r t.pcapng -Y 'http.request' -T fields -e http.host -e http.request.uri -e http.request.method
tshark -r t.pcapng -Y 'tls.handshake.extensions_server_name' -T fields -e tls.handshake.extensions_server_name | sort -u   # SNI
tshark -r t.pcapng -q -z follow,tcp,ascii,<streamnum>        # 还原某条 TCP 流完整请求响应
tshark -r t.pcapng -Y 'http.request.method==POST' -T fields -e http.file_data   # POST 表单/凭据
```
- 跳转链记全：初始 URL → Location 中间跳(301/302) → 最终 200 页面。
- HTTPS 无 key.log/私钥时只能确认到 SNI/证书/连接时间/字节长度，**不得把加密字节当明文**。有 key 用 `tshark -o tls.keylog_file:key.log` 解密后按 HTTP 流程走。

## 步骤 5 · ICMP 等隐蔽信道外传（整合自 data-extraction）
```bash
tshark -r t.pcapng -Y 'icmp.type==8 || icmp.type==0' -T fields \
  -e frame.number -e frame.time_epoch -e ip.src -e ip.dst -e icmp.id -e icmp.seq -e data.data > icmp.tsv
```
- 同时取 Echo Request(8) 与 Reply(0)，别只看单向；注意 ICMP Error 报文(类型 3/11)内嵌的原始包不是隧道载荷。
- 按 `icmp.id`+`icmp.seq`+时间排序；遇 IP 分片先重组再拼接。
- 按线索拼接：首字符编码、固定偏移片段、完整字符串；再试 Base64/Hex/XOR（XOR 优先找 key/EDU/配置常量）。
- 验证是否外传：解码内容与内部敏感数据碰撞 + 行为异常（非工作时间、固定目的 IP、载荷长度/熵异常）且无法用合法业务（监控探测/MTU 测试/心跳）解释。三级结论：确认外传/高度可疑/证据不足。

## 步骤 6 · 编码还原判定
- Base64：字母数字+`/`/`+`，末尾 `=`，解码出 http/html/login/pay 即高价值。
- URL 编码 `%2F`/`%3D`/`%3A` 先解码；Hex 偶数长度转字节；gzip/zip 先识别文件头再解。
- 每个解码结果保留：输入偏移、原始载荷、解码方法、解码后文本。

## 步骤 7 · 交叉比对与定题
汇总表：数据源 / 时间 / 设备 / 域名 / 完整 URL / 路径参数 / 响应状态 / 匹配度。时间先统一（浏览器本地时间、流量 UTC、手机时区）。判定：
- 要**主站** → 跨设备出现最多、域名层证据最充分的根域名。
- 要**伪造页面** → 含具体路径且响应成功的子页面 URL（路径常含 wechat/balance/pay/login）。
- 要**支付/登录页** → POST 提交凭据或标题命中品牌词的最终 200 页。
- 多个同名参数版本：优先不含查询参数的根路径版本，必要时保留候选集。

常见 SQL 模板、表结构差异处理见 `references/browser-sql.md`。每答一题交 WP。
