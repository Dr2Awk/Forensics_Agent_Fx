---
name: pcap-exam
description: 抓包文件（pcap/pcapng/cap）取证：用 tshark 4.4 做概况、协议分层、会话统计、DHCP/DNS/HTTP/表单/TLS SNI/WiFi 字段提取、按时间对齐其他检材。题目问"谁（哪个 MAC/IP/主机名）在什么时候连了什么""提交了什么表单""访问了哪些域名""下载了什么文件""包数/会话数/某协议多少包"时使用；树莓派热点上的抓包、和手机 WiFi 记录对时间也用它。
---

# 抓包取证（tshark）

PATH 里只有 `tshark`。完整的 Wireshark 装在 `D:\Wireshark`（`capinfos.exe`、`editcap.exe`、`mergecap.exe`、图形界面 `Wireshark.exe`），要用就写全路径，如 `"/d/Wireshark/capinfos.exe" "<文件>"`；图形界面由用户操作。所有命令在 bash 里跑，路径加引号。下面的 tshark 命令都在本机验证过。

## 时间：先定时区再读数

- `-t ud` = UTC 绝对时间；`-t ad` = 本地时间。pi 的 bash 已固定 `TZ=CST-8`，所以 **`-t ad` 显示的就是北京时间**。
- 字段方式取时间：`-e frame.time_epoch`（Unix 秒，最稳，用 `python tools/ts.py` 换算）或 `-e frame.time_utc`。
- 抓包机自己的时钟可能不准（树莓派没有硬件时钟）：找一个能和外部对上的包（NTP 应答、HTTP 响应头 `Date:`、TLS 握手里的时间）估出偏移，写进"口径"。

## 概况（先跑这四条）

```bash
P="<抓包文件>"
tshark -r "$P" -t ad | head -5;  tshark -r "$P" -t ad | tail -3     # 首尾包时间
tshark -r "$P" | wc -l                                               # 总包数
tshark -r "$P" -q -z io,phs                                          # 协议分层：有哪些协议、各多少包
tshark -r "$P" -q -z endpoints,eth; tshark -r "$P" -q -z conv,ip     # 有哪些 MAC；谁和谁通信、流量多少
```
`-z endpoints,eth` 会把 MAC 前三字节翻成厂商名（如 `RaspberryPiF_44:55:66`），答 MAC 时要完整地址就用字段方式：`-T fields -e eth.src`。

## 按协议取字段

```bash
# DHCP：谁拿了哪个 IP、主机名是什么（设备—MAC—IP—时间 的对照表）
tshark -r "$P" -Y dhcp -T fields -e frame.number -e frame.time_epoch -e dhcp.hw.mac_addr \
  -e dhcp.option.hostname -e dhcp.option.requested_ip_address -e dhcp.ip.your -e dhcp.option.dhcp
#   最后一列是消息类型：1 Discover 2 Offer 3 Request 5 ACK

# DNS：查了哪些域名
tshark -r "$P" -Y "dns.flags.response==0" -T fields -e frame.time_epoch -e ip.src -e dns.qry.name | sort -k3 | uniq -c -f2 | sort -rn | head -30
tshark -r "$P" -Y "dns.flags.response==1 && dns.a" -T fields -e dns.qry.name -e dns.a | sort -u      # 域名解析到了哪个 IP（假热点常把所有域名指向自己）

# HTTP：请求清单；表单提交
tshark -r "$P" -Y http.request -T fields -e frame.number -e frame.time_epoch -e eth.src -e ip.src \
  -e http.request.method -e http.host -e http.request.uri -e http.user_agent
tshark -r "$P" -Y 'http.request.method=="POST"' -T fields -e frame.number -e frame.time_epoch -e ip.src \
  -e http.host -e http.request.uri -e urlencoded-form.key -e urlencoded-form.value
tshark -r "$P" -q -z http,tree                                       # 各方法、各状态码的数量
tshark -r "$P" -q -z follow,tcp,ascii,<流号>                         # 看一条 TCP 流的全文；流号用 -e tcp.stream 取
tshark -r "$P" -q --export-objects http,tmp/http_objs                # 导出 HTTP 传输的文件，再 sha256sum / exiftool
kali tcpflow -r "$P" -o tmp/flows                                   # 每条 TCP 流还原成一个文件（文件名是两端 IP 和端口），再 grep -l / file 找内容

# TLS：只能看到握手里的域名（SNI），内容是密文
tshark -r "$P" -Y "tls.handshake.type==1" -T fields -e frame.time_epoch -e ip.src -e ip.dst -e tls.handshake.extensions_server_name | sort -u -k4

# WiFi 管理帧（monitor 模式抓的 802.11 包才有）
tshark -r "$P" -Y "wlan.fc.type_subtype==8" -T fields -e wlan.bssid -e wlan.ssid | sort -u            # 信标：有哪些热点
tshark -r "$P" -Y eapol -T fields -e frame.time_epoch -e wlan.sa -e wlan.da                            # 四次握手：谁在什么时候接入
```
- `http.file_data` 在 4.4 里输出十六进制：表单用 `urlencoded-form.key/value`，其他正文用 `| xxd -r -p` 还原。
- `wlan.ssid` 可能是十六进制串：`echo <hex> | xxd -r -p`。
- 过滤表达式里有 `==` 和引号时，外层用单引号。

## 计数题

- "多少个包/请求/会话"：用 `| wc -l`，或 `-q -z io,stat,0,"<过滤表达式>"`。先说清数的是包、请求、还是 TCP 流（`-e tcp.stream | sort -u | wc -l`）。
- 重传的包会让"请求数"偏大：加 `&& !tcp.analysis.retransmission`，两个数都报。

## 和其他检材对上

- 抓包里的 `eth.src` / `dhcp.hw.mac_addr` ↔ 手机的 WiFi MAC（iOS/安卓可能用随机 MAC）↔ 树莓派 `dnsmasq.leases` 和 `events.tsv`。
- 时间对齐按 cross-check.md 的时间基准表做，结论里写"抓包时间（UTC）→ 北京时间"和估出的时钟偏移。
- 表单里出现卡号、验证码这类内容时：答题按题目要求写；WP 和交接文件里只留前 6 后 4 位。连过热点不等于被窃取，要有这一条提交记录才算证据。

## 不是 pcap 的流量文件

- `tshark -r` 报格式错：先 `file "<文件>"`、`xxd -l 16 "<文件>"` 看文件头（pcap `d4c3b2a1`/`a1b2c3d4`，pcapng `0a0d0d0a`）。
- mitmproxy 的 `.flow` / dump 文件不是 pcap（文件头是"数字+冒号"，如 `4123:7:version;`；常在 `~/.mitmproxy/`、`/root/`、网站目录旁边）：
  ```bash
  python tools/flowread.py <文件>                      # 每个 HTTP 流一行：北京时间、客户端 IP、方法、URL、状态码、请求/响应体长度
  python tools/flowread.py <文件> --body --grep 关键词  # 打印请求体（表单拆成 键=值）和响应体开头
  python tools/flowread.py <文件> --tsv tmp/flows.tsv --dump tmp/flows/   # 全量导出；请求体、响应体存成文件
  ```
  这个脚本按公开的文件格式写成，只用合成样本测过。解析失败时会说明停在哪，再退一步用 `grep -a -o -E "(GET|POST) [^ ]+ HTTP|Host: [^\r]+" <文件> | head -50`（Git Bash 里没有 `strings`，要用就 `wsl -e strings` 或 `python tools/strs.py`），并把情况报给人。
