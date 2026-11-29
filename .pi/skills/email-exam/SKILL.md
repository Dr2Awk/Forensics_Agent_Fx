---
name: email-exam
description: 邮件取证答题：.eml/.msg/.mbox/.pst 邮件头分析（真实发件 IP、发信客户端、SPF/DKIM/DMARC 结果、Received 链时间顺序、Reply-To 不一致）、正文和附件提取与哈希、钓鱼链接的显示文字和真实地址对比、相似域名。题目问"这封邮件从哪个 IP 发出""用什么客户端发的""附件哈希""是不是伪造的发件人""钓鱼链接指向哪"时使用。
---

# 邮件取证

来源：mukul975/Anthropic-Cybersecurity-Skills 的两个邮件/钓鱼技能（Apache-2.0），只留离线能做的部分，错误已改正。全程只读，不点链接、不联网查信誉。

## 解析 .eml（一律二进制读，GBK、8bit 邮件用文本模式会出错）

```python
from email import policy
from email.parser import BytesParser
from email.utils import parsedate_to_datetime
m = BytesParser(policy=policy.default).parse(open(r'x.eml', 'rb'))
for k in ('From', 'To', 'Subject', 'Date', 'Return-Path', 'Reply-To', 'Message-ID', 'X-Mailer', 'X-Originating-IP',
          'Authentication-Results', 'Received-SPF', 'DKIM-Signature'):
    print(k, '=', m.get(k))
print('发信时间', parsedate_to_datetime(m['Date']))          # 带时区，换北京时间再答
for h in reversed(m.get_all('Received', [])): print('RCV', ' '.join(str(h).split()))   # reversed 后是时间顺序
body = m.get_body(preferencelist=('html', 'plain'))
print(body.get_content()[:3000] if body else '')
import hashlib
for p in m.walk():
    if p.get_content_disposition() == 'attachment':
        d = p.get_payload(decode=True); print('附件', p.get_filename(), len(d), hashlib.md5(d).hexdigest(), hashlib.sha256(d).hexdigest())
```
主题里的 `=?GB2312?B?…?=` 用 `policy.default` 会自动解码。.msg（Outlook 单封，OLE 复合文档）没有现成库，先 `strings`/`rg -a` 找头部字段。

## Outlook 邮箱 .pst / .ost

```bash
grep -iE '\.(pst|ost)\b' case/<编号>/files.tsv                     # 先找文件（常在 Documents\Outlook Files、AppData\Local\Microsoft\Outlook）
dx tools/pst.py <镜像> "fsN:/路径/x.pst"                             # 镜像里直接读，不用拷出来；本地文件就 dx tools/pst.py x.pst
dx tools/pst.py <镜像> "fsN:/路径/x.pst" --find 关键词                # 主题/发件人/收件人/正文/附件名/信头里搜
dx tools/pst.py <镜像> "fsN:/路径/x.pst" --show 12 [--export]         # 第 12 封：全部收件人、各个时间、正文、信头 IP、附件（--export 存到 tmp/mail/12/）
dx tools/pst.py <镜像> "fsN:/路径/x.pst" --name <编号>                # 存 case/<编号>/mail_<名>.tsv（每封一行）和 .txt（全部正文，cs 能搜）
```
- 时间：列表是北京时间，TSV 里 UTC 也有。发送 = client_submit_time，送达 = delivery_time。
- 删除：在"已删除邮件"文件夹里的照常列出；"孤立项"是不属于任何文件夹的残留项，也会列出。
- 约会、联系人、任务：列表每行末尾括号里是"要点"——约会的起止时间、地点、重复、参与人，联系人的邮箱和电话，任务截止日期，分类标签。问会议/约会时间看这里，不是看发送时间。
- 发件人 IP：`--show` 列出信头里所有 IP（离发件人最近的在前，X-Originating-IP 排第一），每个标了公网/内网/链路本地；问发件人 IP 先看"离发件人最近的公网 IP"（TSV 的 `最近公网IP` 列）。内网、链路本地的是发件方服务器内部的跳。
- OST 和 PST 同格式，直接读，不需要原账户。libpff 读不了的（新版压缩 OST、损坏文件），看火眼/美亚的邮件解析结果；WSL 里还有 `readpst`（转成 eml）。

## 各字段怎么读

| 字段 | 含义 |
|---|---|
| From | 显示用，可以伪造 |
| Return-Path | 信封发件人（MAIL FROM、退信地址） |
| Reply-To | 和 From 不一致是钓鱼指标 |
| Message-ID | 由始发服务器生成，@ 后的域名提示真实发信系统 |
| X-Mailer / User-Agent | 发信客户端 |
| X-Originating-IP | 部分邮件服务记录的客户端原始 IP |
| Authentication-Results | spf=pass/fail/softfail/neutral/none/temperror/permerror；dkim=pass/fail/none；dmarc=pass/fail |
| DKIM-Signature | `d=` 签名域，`s=` selector，`h=` 被签名的头，`bh=` 正文哈希 |

**Received 链**：每条格式是 `from <对方自报 HELO> (<反解名> [IP]) by <接收方> …; <时间>`。方括号里的 IP 是接收方实际看到的连接 IP，HELO 名可以造假。最底下一条最早；**真实发件 IP 取本方 MX 那一跳记录的 `[IP]`**。比本方 MX 更早的 Received 可能是发件方伪造塞进去的，不可全信。

## 判断规则

- From 与 Reply-To 不一致 → 标记。SPF=fail → 发信 IP 没被授权。DMARC 要求 From 域和 SPF 域（Return-Path）或 DKIM 的 `d=` 对齐，dmarc=fail 判伪造。
- SPF/DKIM 通过不代表可信：盗号发信、正规群发平台都能过。
- 链接显示文字和实际 href 不一致 → 钓鱼。超链接正则：`<a[^>]*href=["']([^"']+)["'][^>]*>(.*?)</a>`（加 re.DOTALL）；URL：`https?://[^\s<>"']+`。
- 相似域名：`difflib.SequenceMatcher(None, a, b).ratio() > 0.8` 算可疑（如 examp1e-corp.com 和 example-corp.com）。
- 报告里的 URL、域名要去活化：`hxxps://`、`[.]`。
