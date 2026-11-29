---
name: phone-exam
description: 手机取证答题的深度路由（Android/iOS 镜像、备份、App 沙箱、SQLite/Plist/LevelDB）。先 cs 搜火眼/ALEAPP 已解析的结果，再用 sqlq 回到火眼挂载里的原始库核对（--scan 按文件头找库、--find 全库找值、--dump 看结构和时间）；给出 SQLite 解题手册、各 App 原始痕迹位置，以及计数/时间/多选/删除/平台误导等高频坑的复核规则。拿到手机类题目（短信、通话、通讯录、聊天、浏览器、应用列表、安装/使用时间、相册、位置、钱包、删除记录等）、或平台结果可疑需要回源核对时使用。iOS 细路径走 ios-forensics；加密 SQLCipher 库走 android-sqlcipher。
---

# 手机取证答题（深度路由）

forensics-exam 的六步主流程里"手机类"题指到这。这里管**答案从哪来、平台结果门禁、原始库定位、高频坑复核**。

> 本机美亚（超级取证大师）的**手机模块没有授权**：手机检材不在美亚里，别调 `query_phone_*` 这类手机 MCP 工具（只会报错或返回空，白费时间）。手机题靠火眼解析结果 + 原始库。

## 三层答案优先级（按序）
1. **先 `cs` 搜已解析的结果**（一秒）：火眼的解析结果在 `case/火眼/<编号>_<镜像名>/<分类>/<项目>/data.csv`（`case/MAP.md` 的火眼段列了解析出哪些分类、各多少条），ALEAPP 报告在 `case/<编号>/aleapp-*/`，另有全盘文件清单 `files.tsv`、小文本全文 `smalltext.txt`、图片里的字 `ocr.tsv`（相册、截图、聊天图的 OCR 索引，带 MD5；后台在认，`ocr index --status` 看认完没有）。设备信息、应用列表、WiFi、SIM 卡、通讯录、短信、通话、聊天、浏览器、图片 EXIF、实体分类（手机号/网址/钱包地址/身份证…）先从这里取，记下来源 CSV 和行。
2. **回源原始库核对 / 解析结果里没有的**：原始文件在火眼挂载目录（`case/火眼/mounts.tsv` 列了路径，只读，可直接读）。
   - 不知道在哪个库：`python tools/sqlq.py --scan "<data分区>/data" --find 值`（按文件头认库，连 -wal 一起搜；一个 data 分区约 15 秒）
   - 知道 App：`python tools/sqlq.py --scan "<data分区>/data/<包名>"` 列出它的库和表 → `sqlq <库> --dump` 看每张表的列、样例值和时间换算 → `--find 值` / `--cols` 定位 → 写 SELECT 核对
   - 完整套路（时间戳表、常用 SQL、删除记录、WAL）见 `references/sqlite-playbook.md`
3. **主域没命中再有限扩展**：别停在"待定"，也别把所有 App 的库挨个全开。按 `references/pitfalls.md` 的题型路由找下一个高概率路径 → `references/app-artifacts.md` 找该 App 的表/文件 → 最多 1–2 个次域排除，仍无果才输出"存疑 + 已查路径"。

## 平台候选必过三门禁（高风险题）
平台命中（火眼 CSV、ALEAPP 报告）只是**候选答案 + 位置线索**，不是终点。提交前过：
- **题干匹配**：候选要对上题干限定的字段、对象、时间范围、统计口径、选项映射。字段名不同、相似对象、选项值/字母没闭合 → 不直接交。
- **证据可溯**：每个答案能落到具体 库/表/字段/文件/记录ID/EXIF/plist/原始路径。只有平台自然语言摘要、没有来源字段 → 只当线索；高风险题必须落到原始 DB/文件/字段。
- **风险门禁**：统计、时间、多选、金额、EXIF/GPS、删除、钱包、版本号、设备标识、文件路径、同名对象、多账号/历史登录、缓存当真实记录、WAL/SHM —— 默认回源复核。

证据可信度：原始文件/原始DB字段 > DB+WAL/SHM 合并 > 平台结构化表 > 平台摘要/分类 > 旧报告/记忆。冲突时降级为线索，回原始字段闭合。

## 常用定位（题型 → 先做）
| 题 | 先做 |
|---|---|
| 计数/明细（短信、通话、通讯录、聊天、浏览器） | `cs` 找火眼对应分类的 data.csv → 回原始库用 SQL 重数；计数按口径拆开 |
| 不知道数据在哪个 App / 哪个库 | `python tools/sqlq.py --scan "<data分区>/data" --find 值` |
| 原始库（解析结果里没有的） | `--scan "<data分区>/data/<包名>"` 列库 → `python tools/sqlq.py <库> --dump` |
| 应用安装时间 | `data/system/packages.xml` 该包的 `ft`/`it`（十六进制毫秒），`python tools/ts.py 0x<值>` |
| 应用使用时长/最后使用 | `data/system/usagestats/`；候选接近时都列出 |
| 目录数/文件数 | 挂载路径下 python `os.walk` 计数，说明是否含子目录/隐藏 |
| 时间戳 | `sqlq --dump/--cols` 已自动换算（〔〕里按数字大小猜，结合列名挑）；单个值 `python tools/ts.py <值>`；统一 `YYYY-MM-DD HH:MM:SS`（北京时间） |
| iOS 提取包细节 | 走 ios-forensics |
| 加密库（`--scan` 里"文件头不是 SQLite"的，如 EnMicroMsg.db、WCDB） | 微信/QQ/小红书用火眼解析结果；火眼不认的第三方 App 先 `python tools/appcrypt.py auto <检材名>`（自动找密钥+解库+解 Hawk 配置，结果在 `case/<编号>/appcrypt/`，prep/casemap 常已跑过），它解不开（WCDB、动态拼接口令、native 密钥）再走 android-sqlcipher |
| App 启动密码/锁屏密码存在 shared_prefs（值像 `类名##…@base64`，同目录有 `crypto.KEY_256.xml`） | Hawk/Conceal 加密：`python tools/appcrypt.py hawk <包的shared_prefs目录> --pkg <包名>`（用设备密钥文件解，结果 `hawk.tsv`，cs 能搜） |

## 计数要拆口径（照 AGENTS.md）
```
共 N 条
├─ 真实记录 X 条（写过滤条件，如 folder=0 AND deleted=0）
├─ 文件夹/容器 Y 个
└─ 已删除 Z 条（deleted<>0）
```
答案填真实记录 X（书签的根目录 Bookmarks、文件夹、空行都不算），N、Y、Z 写进口径；题干明说含文件夹或含已删除才换。
下结论前看内容：全是 Google/Yahoo/Facebook 等英文大站 = 出厂预置，不是用户数据，必须说明；标题全空、时间全 1970 = 没解析全。不许心算，计数一律 SQL/python 跑。

## 认包名（照 AGENTS.md）
小米浏览器是 `com.android.browser`（MIUI 内置），不只 `com.mi.globalbrowser`；先看 `data/<包名>/databases/` 有没有 `browser2.db`。可疑 App 常伪装成 `com.android.*`，先看有没有 `databases/`/`shared_prefs/`。认准包名仍没有，才说"该分区无此 App"。

## 高频坑复核
时间/统计/多选/删除/媒体/账号/设备标识/钱包/Wi-Fi 等的具体复核规则见 `references/pitfalls.md`（含题型路由表）。两个候选差不多时两个都报、各附出处，让用户定。

## 参考文件
- `references/sqlite-playbook.md` — 手机 SQLite 解题手册：固定套路、时间戳换算、常用 SQL、删除记录与 WAL。
- `references/app-artifacts.md` — 各 App（微信/WhatsApp/Telegram/浏览器/米家/钱包/外卖等）原始痕迹位置与字段。
- `references/pitfalls.md` — 高频坑复核规则 + 题型路由表。
- `references/myos-phone-tables.md` — 美亚 `.mfs` 手机结果库速查（本机手机模块没授权，用户说能用了才看）。
