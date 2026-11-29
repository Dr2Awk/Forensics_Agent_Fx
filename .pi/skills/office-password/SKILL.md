---
name: office-password
description: 加密或口令保护的文件（Office doc/docx/xls/xlsx/ppt/pptx、压缩包 zip/rar/7z、PDF）：先认清是不是真加密，ZIP 伪加密直接修；真加密只用材料里找到的口令或用户给的口令打开，不猜、不爆破；找不到口令就用 wp.py hold 登记给人处理，转下一题。
---

# 加密文件：认清类型、用已知口令打开、打不开交给人

规则（AGENTS.md 第四节）：要口令或密钥才能打开的内容，只用材料里现成找到的口令或用户给的口令，**不猜、不爆破**。先 `python tools/wp.py find`。先哈希原件、只读分析，产物（修好的包、解出来的文件）写 `tmp/`，不写证据目录。

> 原技能 cracking-password-protected-documents（作者 honglian，Apache-2.0，见本目录 LICENSE）。2026-11-13 按本工作区规则删改：去掉了口令恢复部分（`references/crack-strategy.md` 和 `zip_tool.py` 的 brute），原文件存档在 `D:\LocalLLM\归档\skills-口令爆破部分-20261113\`。

## 1. 认清是什么

```bash
python .pi/skills/office-password/scripts/zip_tool.py inspect <file.zip>
```
`inspect` 报告是 ZipCrypto 还是 WinZip AES，以及**伪加密迹象**（本地文件头和中央目录的加密位对不上）。先分清：没加密 / 伪加密 / 损坏 / 真加密。

按文件头认类型：`PK\x03\x04`=zip/docx/xlsx（改名即可）、`Rar!`、`7z\xbc\xaf`、`\x1f\x8b`=gzip、`%PDF`、`\xd0\xcf\x11\xe0`=OLE（老版 Office，加密的新版 Office 也是这个头）。steghide 提取出来的 zip 结构可能变形，`unzip` 和 Python 两种都试。

## 2. ZIP 伪加密 → 直接修

```bash
python .pi/skills/office-password/scripts/zip_tool.py fixpseudo <file.zip> tmp/fixed.zip
```
清掉加密标志位，`testzip` 通过就确属伪加密，再正常 `unzip`。内容本来就没加密，这一步不涉及口令。

## 3. 真加密 → 在材料里找口令

口令通常是嫌疑人自己写下或用过的东西。用 `cs` 搜一轮口令线索（password、口令、密码、key、备份、提示，还有加密文件的文件名本身），重点看便签、记事本、聊天记录、文档里被标记或高亮的句子、软件和浏览器保存的口令、配置文件，以及别的检材里已经出现过的口令。也找找有没有没加密的明文副本。

> **口令常藏在没加密的文档里**：Word 的白色字 / 隐藏字(w:vanish) / 极小字号、批注、文档属性，Excel 的隐藏工作表。`.docx/.xlsx` 被 fslist 当二进制，正文进不了 smalltext——prep/casemap 已用 `tools/doctext.py` 把正文和这些藏起来的字抽进 `case/<编号>/doctext.tsv`（cs 能搜）。找口令先 `cs 密码 口令 password`，命中 doctext 里标〔白字〕〔隐藏〕的就是藏的口令。没跑过就 `python tools/doctext.py <检材名|镜像> --image <编号>`。
> **口令写在邮件/便签正文里**（"解压密码是258369"）：officecrypt、arccrypt 的 `--from-case` 已经会从 smalltext 正文自动凑这类口令，不用手动抄。

- **找到了口令**：原样核对，不要自己变形、拼接、补位去试。
  - ZipCrypto：`python .pi/skills/office-password/scripts/zip_tool.py test <file.zip> <口令>`，通过再 `extract <file.zip> <口令> tmp/<目录>`。
  - 压缩包（zip/RAR/7z/AES-zip）：优先 `python tools/arccrypt.py open <包 | 镜像 "fsN:/路径"> --from-case <检材>`（或 `--password "<口令>"`）——它用检材里凑的口令逐个试、解出来放 `case/<编号>/arccrypt/<名>/`，解出的 Office 文档还自动过一遍 doctext 把隐藏字翻出来；分卷会凑同一套卷。prep/casemap 已自动跑过一轮（`case/<编号>/arccrypt/`、`arccrypt.log`）。手动核对单个口令时用 Bandizip：`bz t -y -p:<口令> <包>`（`All OK` 才对），再 `bz x -y -p:<口令> -o:tmp/<目录> <包>`。**一定带 `-y`**，不带口令不对时会卡等输入。镜像里的包先拷出来（`dx tools/arclist.py` 列 7z/rar 时会自动拷到 `tmp/arc/`）。
  - Office（docx/xlsx/pptx、老版 doc/xls/ppt）：`python tools/officecrypt.py open <文档> --password "<口令>"`（或 `--from-case <检材>` 从这块检材凑候选口令逐个试）。解开后明文副本和文本转储在 `case/<编号>/doccrypt/`，cs/sqlq 能读；引擎是 Kali 的 msoffcrypto-tool。手机检材 prep/casemap 已自动跑过一轮（`case/<编号>/doccrypt/`、`officecrypt.log`）。PDF：本机暂无解密库，交给人用 Office/火眼/美亚，或登记 hold。
- **没找到，或本机打不开**：答"需要口令，未解"和已找到的线索，登记后转下一题：
  ```bash
  python tools/wp.py hold --q <题号[,题号…]> --obj "<检材:路径>" --kind "<加密类型>" --clue "<线索和出处>"
  ```
  交卷前人会用火眼/美亚的解密功能处理或给出口令。之后 `python tools/wp.py q 题号` 会显示解开没有、内容在哪。

## 4. 自定义加密（XOR、凯撒、RC4、AES，且密钥已经在材料或程序里找到）

用 `pyx` 的 `cryptography`（AES/HMAC）或纯 Python（XOR/RC4）还原，双向验证：重新加密后对比，或检查明文结构。见 `reverse-general`。

## 验证与报告

- 口令核对通过不等于可用：必须真的打开、解压、查询，看内容合理。
- 答案只来自打开后的内容。外面找到的文件不满足题干条件时，不要拿它顶替加密里面的东西。
- 没打开就写"需要口令，未解"、已找到的线索和 `hold` 编号；不写"不可破解"，也不编口令。每答一题交 WP。

> iTunes/Finder 备份口令（Manifest.plist / BackupKeyBag）不走本技能，转 `itunes-backup-password`。
