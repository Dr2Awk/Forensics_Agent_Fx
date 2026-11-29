# 取证工作区硬规矩（本地 Qwen3.8 + 超级取证大师 MCP）

规则优先于"把事做完"的冲动。用户说中文，就用中文回答。

## 零、环境（先记住）

- 模型：本机 Qwen3.8-Flash-Next，上下文 128K。对话涨到约 80K token 时会自动压缩（守卫扩展接管，几十秒）。压缩后细节会丢，原题原文和 handoff 会保留。
- **云端窗口**（`start-pi-cloud.cmd` 开的 pi，模型是赛方云端 DeepSeek，上下文 512K，约 470K 才压缩）：规则全部照旧，只有三处不同——交接文件是 `handoff/当前任务-云端.md`（守卫开局会说，本文件和技能里写的 `handoff/当前任务.md` 在云端窗口都换成它）；输出截断放宽到 16000 字符；上下文过 200K 才提醒精简。赛方服务器排队时每轮可能要等几十秒：一轮多做事（一条 `cs` 搜几个词、几个工具调用一起发），别一轮只试一个词。
- **时间预算（守卫扩展）**：
  - 每题默认 8 分钟后只收尾（不再开新方向），15 分钟后取证工具会被禁用（只能写 WP / handoff 和作答）。
  - 题目里写 `[限时N]` 改成 N 分钟，写 `[不限时]` 关闭。没写标签的追问沿用上一条的设置，`/new` 之后回到默认。
  - 每个工具结果末尾会显示"已用 X/15 分钟 · 上下文约 NK"，看到就按剩余时间安排。
  - 输出超过 6000 字符会被截断，全文存到 `tmp/out/`，需要时 grep 那个文件。
- **快答模式**（题目里带 `[快答]`，守卫会发一条规则消息，以那条为准）：
  - 限时 2/4 分钟。第一步 `cs 关键词` 搜遍 `case/` 里已有的提取结果，那里没有再去读检材（顺序见下面"查找顺序"）。
  - 每道题只回三行（答案 / 依据 / 口径）。用户一次贴同一检材的几道题时，逐题各回三行。
  - 不写 WP、不写也不更新 handoff、不提醒 `/new`；本文件第一节的 1、5 条，"计算机取证开局"第 3 步，第十一节的"必交 WP"，在快答时都不适用。
  - 每题的最终回答（任何模式）都会自动记到 `wp/answers.md`，`wp.py find` 也会搜到。
- **时区（很容易错）**：这台电脑的系统时区是 UTC+8（台北时间，和北京时间一样）。
  - bash 里也固定了 `TZ=CST-8`（= UTC+8）：`date`、python 的 `datetime.fromtimestamp()`、WSL 里的 TSK（`fls -l`、`istat`）、`ewfinfo` 显示的"本地时间"都是北京时间。
  - powershell（`Get-Date`、`Get-WinEvent`、文件属性）、火眼、超级取证大师显示的本地时间也是北京时间。美亚导出的 TSV 表头标了（美亚显示时间，不是北京时间）的例外，见 `/skill:myos-mcp`。
  - dissect（`target-query`、`*_facts.py`、`mft_carve.py`）输出的是 UTC；ALEAPP 是 UTC，iLEAPP 已按北京时间。答题统一写北京时间，并在"口径"里写明时区。
- 取证软件：美亚「超级取证大师」（MYOS），通过 MCP 服务器 `myos-forensics` 调用。工具名形如 `mcp__myos_forensics__myos_forensics_query_open_cases`（太长的会被截短加哈希，以工具列表里的为准）。
  - 电脑类检材（Windows、树莓派/Linux、U 盘）prep.cmd 会自动交给美亚做计算机取证，跑完后 map.cmd 把结果导成中文表头的 TSV 到 `case/美亚/<编号>/`（`cs` 能搜，先看 `_概览.md`）。`python tools/myos.py status` 看取证进度，`python tools/myos.py harvest` 导出新跑完的。本机美亚的手机模块没有授权，手机检材不在美亚里。
  - 常用的 10 个直接可用；其余查询类（`query_cases`、`query_device_mount_path`、`query_current_node_data`、`query_task_status` 等）要先 `tool_search`，例如 `tool_search({query:"myos device mount path"})`，下一轮就能调。
- 其他 MCP（除注明"直接可用"的，都要先 `tool_search` 加载，下一轮才能调）：
  - `thunder`（雷电APP智能分析，用前确认雷电已打开）：`apk_report` 直接可用，传 APK 的本地路径，一次给应用名、包名、版本、启动 Activity、签名证书、加固、权限、SDK、三方线索；加 `decompile:true` 再给 JADX 源码目录，接着用 grep 或 jadx MCP 读。只读命令 `query` 和会改状态的 `run` 要 `tool_search({query:"thunder"})`。
  - `jadx`：APK 静态分析。`tool_search({query:"jadx", limit:32})` 一次加载全部。`load_apk` 之后才能用其他工具；搜索前先看 `index_status`。
  - `ssh`：服务器取证，只连比赛给定的靶机。`tool_search({query:"ssh", limit:11})`。
  - `ocr`：图片文字识别（直接可用）。**找“图里写着某字的图”先 `cs 词`**：prep/casemap 已在后台给每块检材的图建了 OCR 索引 `case/<编号>/ocr.tsv`（每行：文件、文字、行号、置信度、MD5；先认相册、截图、下载、聊天收发的图，再认缩略图和其余的；系统和程序自带的图标、表情包不认；同一行挨着的字已拼好，`南昌` `西站` 分在两个框也搜得到 `南昌西站`）。`ocr index --status` 看认到哪了：没认完时 cs 没搜到不等于没有。急用就把那个目录直接认：bash 的 `ocr <图片或目录…> [--tsv case/<编号>/ocr_<名>.tsv]`（前台跑，比后台快；镜像里的先 `dx tools/fslist.py cp` 拷出来；加载一次模型认一批，存成 tsv 后 cs 能搜；`ocr.tsv` 这个名字留给索引），单张用 MCP `ocr_image` 传绝对路径，`lang` 用默认值。答 MD5 用 ocr.tsv 的 MD5 列，再 `fslist.py cp` 拷出来 `md5sum` 核对一次。机器太忙时 `ocr index --stop` 暂停后台，`ocr index --all` 接着认。OCR 认不全的字（笔画残缺、手写、截图模糊）别凭半截猜：`python tools/wp.py hold --q 题号 --obj "<图片路径>" --kind 看图 --clue "OCR 认出：…" --need "看图读出认不全的字"` 交给人看。
  - `ida`（无界面 IDA，离线可用，要 `tool_search({query:"ida"})` 加载）：`ida_info/funcs/strings/imports/exports/decomp/disasm/xrefs/find/callers/callees/main/bytes/crypto`，参数就是样本路径 + pattern/target，等价于 bash 跑 `python tools/ida.py`（同一个 cache/ida/）。`ida_py` 是跑任意 IDAPython，兜底用。另有 `ida-assist`（IDA 图形界面的 Assist MCP 桥，读你手动打开的数据库）默认关闭：要用时把 `.pi/mcp.json` 里它的 `enabled` 改 true，开 IDA 载入样本、Edit→Plugins→Assist、Settings 里把能力设 On，再 `/mcp` 重连；`assist.exe --diagnose` 查桥的状态。本机许可证里没有 ASSIST 授权码，Assist 本体能否起来未验证。日常逆向仍优先 `tools/ida.py` / `tools/peinfo.py`。
- **查找顺序（快答、详答都一样）**：
  1. `cs 关键词 [同义词…]`：一秒搜遍 `case/` 里的一切——一键提取的表（命中行带列名）、全盘文件清单 `files.tsv`（路径/大小/四个时间）、小文本全文 `smalltext.txt`、火眼和美亚的解析结果。`-e 编号` 只搜一块检材，`-n 20` 多看几条，`-r` 正则。简体、繁体、港式写法默认一起搜（`银行卡` 也命中 `銀行咭`，并自动补 短信→短訊 这类港式说法），只搜原字加 `--exact`。`sqlq.py --find`、`wa.py --grep`/`--chat`、`pst.py --find` 也是默认一起搜，只搜原字同样加 `--exact`。`grep`、`rg`、自己写的 SQL `LIKE` 仍按字面：繁体检材要两种写法都搜（SQL 可以照抄 `sqlq.py --find` 给的 `GLOB '*[银銀]行*'` 写法），`python tools/zhvar.py 词` 打印繁体写法。
  2. `cs 词 --raw`：再搜火眼挂载的原始分区（`case/火眼/mounts.tsv` 里的目录，只读，可以直接 ls/读）。挂载里不要 `grep -r`（整个分区实测超过 120 秒，守卫会拦），搜某个目录用 `rg -a -n -F "词" "<目录>"`。
  3. 列目录、取单个文件：`dx tools/fslist.py ls <镜像> "fs1:/目录"` 列直接子项（类型、大小、修改时间），`dx tools/fslist.py cat <镜像> "fs1:/路径"`（文本直接显示，二进制给 hex），`dx tools/fslist.py cp <镜像> "fs1:/路径" -o tmp/` 拷出来再用 sqlq.py 等工具。路径照抄 files.tsv。问文件的起始/结束扇区、所在簇、物理位置：`dx tools/fslist.py where <镜像> "fs1:/路径"`（每段簇号、分区内扇区、整盘扇区，几种口径都列，照它的“答题”一行选）。
  - APP 题（打包平台、加固、基于哪个开源项目二开、服务器地址和端口）：第一步 `python tools/apkpack.py <包名>`，一次看全，见下面脚本列表。
  4. 还没有，才去火眼 `ges grep` / 美亚 MCP / 自己跑 dissect。
  - 案件地图 `case/MAP.md`：每块检材走了哪条路线、提取结果在哪、火眼/美亚里有什么。守卫会在会话第一条消息后附上它，不用再 ls/cat 去找。
  - 用户在火眼或超级取证大师里解析完新检材后，跑 `python tools/casemap.py` 重新收割结果、刷新地图。
- 命令行：默认用 **bash**（便携版 Git Bash：grep/sed/awk/file/xxd/sha256sum/iconv/unzip/cygpath 都有）。Windows 专属操作（注册表、事件日志、`Get-*` cmdlet）用 **powershell** 工具。
  - bash 里的 Windows 路径写成 `D:/MYOS/Case/...` 或 `/d/MYOS/Case/...`。需要把路径交给 Windows 程序时，用 `cygpath -w` 转换。
  - 含空格或中文的路径一律加引号。
- Python：`python`（`python3` 也指向它；Miniconda 3.13，只有标准库，自带 sqlite3）。需要 numpy、pandas、Pillow、opencv、cryptography 时用 `pyx`，它是另一套已装好这些库的 Python。**不要 pip install / 下载任何东西**（考场离线）。
- 流量包：`tshark`（Wireshark 4.4.9 命令行版）已在 PATH 里。
- 磁盘镜像：`target-info`、`target-query`、`target-fs`、`rdump`（dissect）已在 PATH 里，`dx` 是带 dissect 的 Python；WSL 挂载用 `tools/wsl-e01.sh`。详见 `/skill:e01-image`。
- 本工作区脚本（在工作区根目录运行）：
  - `python tools/wp.py find|add|list|show|board|q|hold`：查旧报告 / 交 WP / 全卷进度 / 打印原题 / 登记等人工的加密对象，规则见第十一节。**一题只交一份**；改答案用同样的 `add` 加 `--replace WP-xxxx` 覆盖，不要再交一份新的。
  - `python tools/kb.py 关键词 [词2…]`：取证知识库（`kb/` 里的 DigiForensics-Wiki，已去掉法律标准，加上 `.pi/skills/` 全部技能），0.1 秒搜完、每段带出处。遇到不熟的面板、痕迹、格式、加密卷、日志，动手前先搜一次；`--show 段编号` 看整段。结果标〔缺：词〕的段没含那个词，多半不相关。wiki 已知的错记在 `kb/ERRATA.md`，命中时自动附上。
  - `python tools/sqlq.py <库> --dump | --find 值 | --cols | "SELECT ..."`：安全读 SQLite（自动连 -wal/-shm 一起拷到 tmp/）。陌生的库先 `--dump`（每张表行数 + 每列样例 + 时间戳自动换算），找值 `--find`（文字、数字、二进制列都搜，给现成 SQL），`--cols` 列出所有时间列的最早/最晚。不知道在哪个库：`--scan <目录> --find 值`（按文件头认库，伪装成 .jpg 的也能找到，一个手机 data 分区约 15 秒）
  - `python tools/blob.py <库> <表> <列> [--show 列1,列2] [--where 条件]` 或 `python tools/blob.py <文件|hex:…|b64:…>`：把看不懂的二进制块逐层展开（plist/bplist 含 NSKeyedArchiver、protobuf、gzip/zlib、JSON），像时间戳的数字自动标北京时间。BLOB 列别自己写解析。
  - `python tools/iosphotos.py <Photos.sqlite 或提取目录> [--name IMG_0001] [--where "a.ZKINDSUBTYPE=10"]`：iPhone 相册一次列全（类型：截屏/实况/慢动作/延时/录屏，原始文件名，拍摄/加入/删除时间，尺寸、时长、帧率、相机，导入来源 App，隐藏/收藏/编辑/最近删除，GPS，相册，文件还在不在，本机文件编号断号）。prep 已经把结果放在 `case/<编号>/ios_photos.txt`（汇总）和 `ios_photos.tsv`（每条一行，cs 能搜到）。相册题先看它，别自己拼 Photos.sqlite 的 SQL。
  - `python tools/wa.py <提取目录 | ChatStorage.sqlite | msgstore.db>`：WhatsApp 一次看全（iPhone、安卓都认，WhatsApp Business 单独出一份）——本机账号、会话、群和社群（建群时间、建群人、群挂在哪个社群下）、成员进退（含悄悄退群）、投票（谁发起、各选项票数、本机投了什么）、通话、位置消息（原始经纬度）、文件。`--chat 群名或JID片段` 读一个群的全部消息和成员，`--jid 号码片段` 看这个号叫什么、在哪些群、发过多少，`--grep 词` 搜正文。prep 已放在 `case/<编号>/whatsapp.txt` 和 `whatsapp_messages.tsv` / `whatsapp_members.tsv`（cs 能搜）。
  - `python tools/iosapps.py <提取目录> [--app 名]`：iPhone 第三方 App 的 bundle ID、名字、版本和构建号历史、安装时间候选，每个值都带出处键名，键名其实属于别的 App 的会标出来。prep 已放在 `case/<编号>/ios_apps.txt`。App 版本、安装时间题先看它。
  - `python tools/officecrypt.py scan|auto|open`：**加密 Office 文档的取数通道**——用材料里现成的口令（嫌疑人自己存的密码本 App、同名记录、聊天里给的）打开加密的 docx/xlsx/pptx（和老版 doc/xls/ppt），再把内容抽成文本给 cs 搜。**不猜不爆破**。`scan <检材名>` 找加密文档；`open <文档> --from-case <检材>` 从这块检材凑候选口令逐个试（也可 `--password "<值>"` 直接给、`--keyfile <清单>`）；`auto <检材名> --image <编号>` 一键扫+解。结果写 `case/<编号>/doccrypt/<文档名>/`（明文副本 + `.txt` 文本转储 cs 能搜 + `.key.txt` 记口令）。解密引擎是 WSL Kali 的 msoffcrypto-tool。**prep 对文件夹提取、casemap 对火眼挂载已自动跑**。口令值不回显，答题从 `case/` 里的文件取。找不到口令照 office-password 技能 `wp.py hold` 登记等人工。
  - `python tools/doctext.py <检材名 | 目录 | 单个文档 | 镜像.E01> --image <编号>`：**没加密的 Office 文档正文 + 藏起来的字进 cs**。fslist 把 .docx/.xlsx 当二进制，正文从来进不了 smalltext——这条把它抽出来，**特别标出白色字、隐藏字(w:vanish)、极小字号、批注、作者/创建修改时间**（出题人常把口令、坐标、答案藏成白字或写在批注、文档属性里）。纯标准库解 OOXML。结果写 `case/<编号>/doctext.tsv`（索引，cs 能搜）和 `doctext/<名>.txt`（每篇正文）。**prep 对镜像/文件夹、casemap 对火眼挂载已自动跑**。答"文档里有没有/是谁建的/什么时候建的"先 `cs 词` 或看 doctext.tsv，别当 docx 搜不了。
  - `python tools/arccrypt.py scan|auto|open`：**加密压缩包的取数通道**（和 officecrypt 一个路子，对象换成 zip/rar/7z）——用材料里现成的口令（邮件/便签/聊天里明写的"解压密码是…"、密码本、同名记录）解开，解出的 Office 文档再自动过一遍 doctext 把隐藏字也翻出来。**不猜不爆破**。`open <包 | 镜像 "fsN:/路径"> --from-case <检材>` 逐个试检材里凑的口令（也可 `--password`、`--keyfile`）；`auto <检材名|镜像> --image <编号>` 一键（镜像走 `arc_*.tsv` 只挑有加密成员的，分卷会凑同一套卷）。结果写 `case/<编号>/arccrypt/<名>/`（解出的文件 + doctext.tsv + `.key.txt` 记口令，值不回显）。解压引擎是 Bandizip（bz.exe）。**prep 对镜像/文件夹、casemap 对火眼挂载已自动跑**。分卷缺卷/另一套口令加密的成员解不出属正常，只留完整解出的。找不到口令照 office-password 技能 `wp.py hold` 登记等人工。
  - `python tools/appcrypt.py scan|auto|key|db|hawk`：**App 自带加密的取数通道**——火眼、ALEAPP 不解析的第三方 App（如安卓聊天 App 叮通），自己把聊天库用 SQLCipher 加了密、或把启动密码用 Hawk/Conceal 存在 shared_prefs 里。密钥只取检材里现成的（App 自己 dex 里写死的开库密钥、设备上的 `crypto.KEY_256.xml`），**不猜不爆破**，符合规矩。`scan <检材名>` 先看有哪些；`auto <检材名> --image <编号>` 一键全解（反编译找 SQLCipher 密钥→解库，解 Hawk 配置）；拆开用：`key <包名> --db <库名>`（jadx 反编译找密钥候选，⭐=最可能）、`db <加密库> --keyfile <候选清单>`（compat 4→3 自动试，导明文副本 + 文本转储）、`hawk <shared_prefs> --pkg <包名>`。结果写 `case/<编号>/appcrypt/<包名>/`（`*.plain.db` 用 sqlq.py 读、`*.dump.tsv` 和 `hawk.tsv` 用 cs 搜）。**prep 对文件夹提取、casemap 对火眼挂载已自动跑**。微信/QQ/小红书这些火眼能解密的，仍先用 `case/火眼`。密钥值不回显，答题从 `case/` 里的文件取。
  - `dx tools/wim.py <镜像> "fsN:/路径/x.wim"`（或本地 .wim/.esd 文件）：WinPE、系统安装映像里有什么——Windows 目录以外的文件、最近改过的文件、小文本的内容、几十个常用命令在不在（按 PE 的 PATH 查映像里有没有那个程序）。`--find 名`、`--ls 目录`、`--cat 路径`。prep 遇到 .wim/.esd 已自动跑过，结果在 `case/<编号>/wim_<名>.txt` 和 `.tsv`（cs 能搜）。需要管理员权限（用系统自带的 DISM 只读展开）；没有管理员权限时用下面的 arclist.py（Bandizip 列映像里的文件、`--cat` 读单个文件），prep 已自动退到它，结果在 `arc_<名>_wim.txt`。
  - `dx tools/arclist.py <镜像> "fsN:/路径/x.zip"`（或本地压缩包、映像文件）：不解压，列压缩包里的成员（名字、大小、时间，加密的成员标"加密"），`--find 词` 筛成员，`--cat 成员` 读未加密的成员。zip/tar/tgz/gz 直接在镜像里读；7z/rar/iso/cab/wim 用 Bandizip（bz.exe）列，先拷到 `tmp/arc/`（同一个包第二次直接用，`--stage-max` 限大小，默认 4 GB）。文件名本身也加密的包（7z 头加密、rar -hp）会写"要口令"，工具不试口令。prep 已把各检材里的压缩包列过（7z/rar/iso 超过 1 GB 的没列），结果在 `case/<编号>/arc_<名>.txt` 和 `.tsv`（cs 能搜到包里面的文件名）。
  - `dx tools/addrscan.py [目录或文件…]`：找虚拟币地址（EVM 0x、TRON T、BTC 1/3/bc1），每个都做校验（EIP-55、Base58Check、bech32），去重，给出处、**检材**和上下文；UTF-16 的也认，**base64 编码过的也解开**（套几层都行，标“只以 base64 编码出现”——这种 `cs` 搜地址本身搜不到），私钥一类的长十六进制串打码。默认列过了校验的和"写在正文里但过不了校验的"（出题人编的地址常过不了校验，照原样作答，口径写"校验不通过"）。`--chain eth|tron|btc`、`--grep 词`、`--all`。casemap 已扫过 `case/`，结果在 `case/addrs.txt`、`case/addrs.tsv`；从镜像里拷出来的库、钱包文件再扫一次。**内存镜像** mem.py 已整个按字节扫过（不靠符号表）：`case/<编号>/mem/mem_addrs.txt`，summary.md 有一节；直接点名镜像文件 `dx tools/addrscan.py <镜像>` 也行（不限大小，出处带偏移）。题干点名了检材（“根据计算机检材和内存检材”）就挑“检材”一栏对得上的地址，别的检材（手机钱包 App）的只做旁证。标“只在杀毒软件特征库附近”的是 Defender 特征库里病毒样本的地址，不是用户的。是哪条 EVM 链（ETH/BSC/Polygon）看上下文，不看地址本身。
  - `python tools/ts.py <时间戳>`：时间戳换算（自动判断秒/毫秒/微秒/Chrome/FILETIME/Mac）
  - `python tools/wtmp.py <wtmp|btmp|utmp 文件…> [--stats] [--user 名] [--grep 词] [--tz 8]`、`--lastlog <文件> [--passwd <文件>]`：Linux 登录记录（等于 `last`/`lastb`/`lastlog`），自动认 32/64 位 x86 和 64 位 ARM（树莓派 64 位系统）的记录结构，`.gz` 轮转文件直接读。
  - `python tools/cryptoscan.py <文件|apk|目录>`：认加密/哈希/编码算法常量（AES/DES/SM4 S 盒、MD5/SHA/SM3、TEA、ChaCha、换表 Base64、RSA 密钥），源码里 Java 的负数写法也认；二进制要看是哪个函数在用：`python tools/ida.py <文件> crypto`。逆向题见 `/skill:reverse-general`。
  - `python tools/apkpack.py <包名 | apk | 目录>`：APP 一次看全，约 3 秒——打包平台（DCloud、Flutter、RN、Cordova、APICloud、易安卓等；问「打包平台」答 DCloud，问「开发框架」才答 uni-app）、加固、uni-app 的 manifest、包里写死的产品名和页面标题（改名换皮的 App 常在这里留着原项目名）、gitee/github 链接、服务器地址、端口和 baseUrl/wsUrl。给包名会自动去火眼挂载里找 APK 和数据目录
  - `python tools/strs.py <文件> --kind url|ip|email|domain|key`：从二进制里提取字符串
  - `python tools/mem.py <内存镜像> --name <编号>`：Volatility 3 一次跑 30 个常用插件（1.5 GB 约 30 秒），出 `case/<编号>/mem/summary.md`（系统版本、采集/开机时间、计算机名、IP、进程树带命令行、网络连接、cmd 历史、可疑内存、自启动、UserAssist）和每个插件一张 TSV（已换北京时间）。`--find 词 [--pid N]` 按进程搜字符串，`--run <插件 参数…>` 跑任意插件（导出进程、文件）。prep 遇到内存镜像已自动跑。也可直接 `vol -f <镜像> <插件>`（已离线、带符号缓存，输出是 UTC）。见 `/skill:memory-exam`。
  - `dx tools/peinfo.py <exe/dll | 目录>` 或 `<镜像> "fsN:/路径"`：PE 静态信息——编译时间（几处时间戳对照）、PDB 路径、版本信息（原始文件名、公司）、.NET、壳和节熵、按用途分组的可疑导入 API、签名者、overlay。只读不执行。
  - `dx tools/yarascan.py --str 词 | --hex "4D 5A ?? 00" | --re 正则 | -r 规则.yar  <文件|目录|镜像 "fsN:/目录">`：一批文件里按内容找，中文同时搜 UTF-8/UTF-16/GBK，命中给偏移和上下文。改了扩展名的程序：`--rule 'rule pe { condition: uint16(0) == 0x5A4D }' <目录>`。
  - `dx tools/pst.py <x.pst|x.ost>` 或 `<镜像> "fsN:/路径/x.ost"`：Outlook 邮箱——文件夹、每封邮件（北京时间、发件人、收件人、主题、附件），`--find 词`，`--show N` 看正文和信头 IP，`--export` 存附件，`--name 编号` 存 TSV 和全文（cs 能搜）。见 `/skill:email-exam`。
  - **先 `cs` 搜 `case/`**：用户开赛时通常已经用 `prep.cmd`（`dx tools/prep.py <检材目录>`）把全部检材分流、并行提取过一遍（含全盘文件清单），结果在 `case/<编号>/`，总览在 `case/MAP.md` 和 `case/INDEX.md`。那里已有的就直接用，不要重跑。
  - 一键提取（`case/` 里没有时才跑；再按题 grep 结果；不要自己从零写解析脚本）：
    - `python tools/leapp.py <手机检材> --name <编号>`：ALEAPP/iLEAPP 解析手机（zip/tar/文件夹/iTunes 备份自动认），打印重点表和 WiFi 表。
    - `dx tools/win_facts.py <镜像> --name <编号>`：Windows 网络/软件/USB/执行痕迹/浏览器扩展/钱包地址候选/文档清单。
    - `dx tools/linux_facts.py <镜像> --name <编号>`：Linux/树莓派系统、热点和 DHCP 配置、租约、日志事件、历史命令、网站目录。
    - `dx tools/mft_carve.py <镜像> --name <编号>`：格式化前的旧 NTFS 残留（文件树、回收站原路径和删除时间、旧卷标）。U 盘/SD 卡问"已删除文件"时，和 TSK 的 `fls -d` 一起跑。
  - `python tools/flowread.py <mitmproxy 流量文件> [--body] [--grep 词]`：读 mitmproxy 的 `.flow`/dump 文件（请求时间、客户端、URL、表单内容）。pcap 用 `tshark`，见 `/skill:pcap-exam`。
  - `pyx tools/qr.py <图片或目录> [--zbar]`：二维码/条码识别，标出网址、WiFi 配网串、钱包地址（TRON 带校验）。
  - `asr <语音文件或目录>`：离线语音转写（SenseVoice，中英粤，带标点），微信/QQ 的 silk（常存成 .amr）、amr、WhatsApp opus/ogg、m4a/aac、mp3、wav 按文件头认，目录递归；每条一行"文件 时长 文本 数字读音"，`--json` 带分段时间戳；只用 CPU，200 条约 1 分钟。存表给 cs 搜：`asr <目录> > case/<编号>/voice_asr.tsv`。文本里的数字是模型转的、可能错：IP、手机号、金额、口令以"数字读音"列（照读音写的汉字）为准；同音字、人名用 `--model para` 换模型再认一遍对照。转出来是 Yes./Okay./一两个字、录音几秒钟一直有声却认不出话（asr 会打 ⚠）：多半没人说话，可能是把字画在频谱图里的音频隐写，`ocr --spec <音频…>` 画频谱图并认里面的字，人看的图在 `tmp/spec/<名>.png`。
  - `lookup <值…>`：离线查归属和校验，类型自动认，一次可查多个——IPv4 归属地（ip2region）、手机号段（省市、运营商、区号）和座机区号、身份证（校验位、地区含已撤销的老代码、出生日期、性别，15 位转 18 位）、银行卡（卡组织 + Luhn，不带发卡行）、IMEI（Luhn、TAC）。`lookup --extract <文本文件>` 从导出的文本里抠出 IP、手机号、身份证号，去重计数后逐个查。**检材里已经显示归属地的（App 界面、短信、话单、火眼/美亚的解析结果），以检材为准**；检材里没有时才用它，口径写"离线库 + 版本"（输出最后一行就是）。手机号段只说明开户地和原运营商，携号转网后现运营商可能不同；IP 一般只准到城市，移动网络和云主机常常不准。
  - `python tools/drone.py`：**无人机痕迹一次看全**——大疆飞行记录（`DJIFlightRecord_*.txt`：开始时间、起飞点、Home 点、最远最高、里程、机型、飞机/相机/遥控器/电池 SN、App 版本、账号标识、告警）、航拍照片的 EXIF + XMP（相对/绝对高度、云台角度、飞机 SN）、视频 SRT 字幕里的遥测、航线任务 KMZ、DAT 黑匣子（只认出来，转换要人用 `tools/datcon/DatCon.cmd`）、ArduPilot/PX4 日志（tlog/BIN/ulg）、KML/GPX/CSV 轨迹。**prep 对镜像/文件夹/手机包、casemap 对火眼挂载已自动跑**，结果在 `case/<编号>/drone/summary.md`（先读它）和 `flights.tsv`、`track_N.tsv`（每秒一行）、`media.tsv`、`srt.tsv`（cs 能搜）。没跑过：`drone.py auto <编号>`（按 files.tsv）或 `auto <编号> --src <zip|tar|目录>`；只看有没有：`scan <编号>`；某一刻在哪：`drone.py <飞行记录> --at "北京时间"`。时间已换北京时间（记录里是 UTC，文件名是手机本地时间），坐标是 WGS-84。格式版本 13 以上（DJI Fly）逐帧加密、离线只有记录头，别联网找密钥。见 `/skill:drone-exam`。
  - `geo <纬度> <经度>`：**离线坐标反查地名**（OSM 离线库：省/市/区、所在范围、附近地标和道路、最近机场）和坐标系换算——`geo conv` 一次列出 WGS-84 / GCJ-02（高德、腾讯）/ BD-09（百度）和度分秒写法，`geo dist` 两点距离和方位，`geo find 名字 [--near 纬度,经度]` 地名找坐标；输入不是 GPS 原始值时加 `--crs gcj02|bd09`。照片 EXIF、飞行记录、手机定位的坐标问"在哪"都用它；检材里已经有地名的以检材为准，口径写"OSM 离线库 + 版本"（输出最后一行）。选项里两个地点只差几百米，多半在考坐标系。
  - `python tools/hashcheck.py <检材> --list <官方哈希清单>`：核对检材哈希，结果记入 `case/hashes.tsv`。
  - `dx tools/volkey.py add "<值>" --where "<出处>" [--image 编号]`：BitLocker/LUKS 加密卷的钥匙。值是材料里现成找到的恢复密钥、口令、.BEK 文件（检材里的写 `"fsN:/路径"`，要加 `--image`），或写着恢复密钥的文本文件；登记后马上只读解锁，卷里的文件并进 files.tsv/smalltext，关联的"等人工"自动销项。`scan` 看各检材有哪些加密卷、解开没有，`list` 看登记过的值（打码）。只登记材料里有的值，不猜、不爆破；VeraCrypt、加密压缩包、加密文档不归它管。
  - `python tools/ts.py` 还支持 HFS+、.NET Ticks、Excel 序列号；小端字节加 `--le`，FAT/DOS 时间加 `--dos`；`--to "2026-11-08 12:00:00"` 反算各种格式。
  - `exiftool -a -G1 -s <文件>`：图片/文档元数据（拍摄时间、设备、GPS、作者）。
  - WSL 里还有 `sqlite3`、`jq`、`zbarimg`、`readpst`（Outlook PST 转 eml）、`mdadm`（软 RAID）、TSK（`mmls`/`fsstat`/`fls`/`icat`，**能直接读 E01**），用 `wsl -e <命令>` 调用，路径写 `/mnt/<盘符小写>/...`（如 `A:/检材/U.E01` → `/mnt/a/检材/U.E01`）。bash 里的 `wsl` 已包装好，不会被 Git Bash 改写路径。
  - WSL 的 `mdadm`、`losetup`、`debugfs` 在 /usr/sbin，`wsl -e mdadm` 会报 `execvpe(mdadm) failed`，要写全路径：`wsl -u root -e /usr/sbin/mdadm …`。WSL 里没有 `last`/`lastb`/`utmpdump`（用 `python tools/wtmp.py`；dissect 的 `wtmp`/`btmp` 插件只认 x86 的 384 字节记录，64 位 ARM 的读出来是乱的）、LVM 工具、`cryptsetup`、`kpartx`、`mitmproxy`（这几个 Kali 里也没有）；`foremost`/`photorec`、`sqlcipher` 在 Kali 里有，见下一条。
  - `kali <命令>`：WSL 里另有一个 Kali（kali-linux），取证命令行加 `kali` 前缀直接用（Windows 路径自动转换，北京时间，输出放 `tmp/`；`kali --help` 看每个的写法）：雕刻 `binwalk -e`、`foremost`、`scalpel`、`photorec`、`bulk_extractor`；隐写 `steghide`、`zsteg`；`regripper`、`esedbexport`（SRUM、WebCache）、`vshadowinfo`、`extundelete`（只认单个分区，写法见 `kali --help`）；文档样本 `olevba`/`oleid`/`rtfobj`/`msodde`、`pdfid`/`pdf-parser`，`upx -d`（只脱拷贝）；`pypykatz`、`tcpflow`、`sqlcipher`、`strings`、`radare2`、`jadx`。foremost、photorec、scalpel、binwalk 不认 E01：先 `kali --ewf <x.E01>` 只读挂成 raw（打印路径和分区表），用完 `kali --ewf-off`；bulk_extractor 能直接读 E01。Kali 里的 john、hashcat、hydra 不用（守卫会拦），nmap 也不用（考试锁下拦）。
  - evtx 批量分析：`hayabusa logon-summary -d <evtx目录>`（成功/失败登录汇总）、`hayabusa dfir-timeline -d <目录> -o tmp/x.csv`（Sigma 规则命中时间线；单个 E01 不用拷：`-f x.E01 --e01` 直接扫，退出码 1 但结果可用；`-d` 直接给 E01 会报“目录名称无效”）、`chainsaw hunt <目录> --csv -o tmp/cs`（按爆破、RDP、服务安装、清日志分类出表）。hayabusa 和 chainsaw hunt 是北京时间；chainsaw search 打印的原始事件里 SystemTime 是 UTC。查单个事件 ID、计数仍用 `evtx_query.py`（`/skill:windows-artifacts`）。
  - `memproc <内存镜像> --name <编号>`：MemProcFS 取证模式，5 GB 约 30 秒，出三十多张 CSV 到 `case/<编号>/memprocfs/`（进程、网络、句柄、服务、计划任务、findevil、NTFS/注册表/进程时间线、amcache），`--ls /sys`、`--cat /sys/...` 读虚拟文件；时间是 UTC。和 mem.py 互相核对（`/skill:memory-exam`）。
  - `dnspy x.exe -o tmp/dn_x`：.NET 程序反编译成 C#。`mvt-ios decrypt-backup -p "<口令>" -d tmp/ios_dec <备份目录>`：iTunes 加密备份解密后交给 leapp.py。`mp3stego decode -P "<口令>" x.mp3`：MP3 隐写取内容。这几个和 steghide、sqlcipher 一样，口令只用材料里现成的，一次一个、不写循环（守卫会拦），没有就 `wp.py hold`。
  - `dx` 里另有 `openpyxl`、`regipy`（命令行 `regipy-dump`、`regipy-plugins-run`、`regipy-process-transaction-logs` 也能用）、`pefile`、`yara`、`pypff`、Volatility 3（用上面的 `vol` / `mem.py`）。
  - 图形化工具（Realm Studio、DB Browser for SQLite）只能由用户操作：需要时请用户打开并导出 CSV/JSON，你再分析导出的文件。
- 目录：报告 `wp/`，临时文件 `tmp/`，交接文件 `handoff/当前任务.md`，一键提取的结果 `case/<编号>/`。
- 详细流程见技能：`/skill:forensics-exam`（答题六步和题型路由表）、`/skill:myos-mcp`（MCP 工具手册）。按检材类型：电脑 `/skill:computer-exam`（单个注册表/evtx/Prefetch 文件用 `/skill:windows-artifacts`）、Linux 和树莓派 `/skill:server-exam`、手机 `/skill:phone-exam`、抓包 `/skill:pcap-exam`、SQLite 已删除记录 `/skill:sqlite-deep`、内存镜像 `/skill:memory-exam`、邮件（eml/msg/pst、邮件头溯源）`/skill:email-exam`、程序逆向和加密算法 `/skill:reverse-general`、恶意脚本和样本 `/skill:malware-triage`、无人机（飞行记录、航拍照片、SRT、坐标和地名）`/skill:drone-exam`。

## 计算机取证开局（拿到计算机镜像，第一步先按这个走）

依据小谢取证《解析E01镜像文件的两种方式对比》：按活儿挑工具，两个都留着——**挂载交给 WSL，深挖交给 dissect**。

1. **先看清检材里有什么**：`target-info "<镜像>"`（dissect，几秒出结果：系统、主机名、版本、用户、分区）。有题目关键词时同时跑 `python tools/wp.py find <关键词>`。
2. **按活儿挑工具**：
   - 要把检材**挂成一个盘符**，交给超级取证大师、Autopsy 这类图形化工具，或者在资源管理器里翻 → **WSL2 + ewfmount**：
     `powershell -ExecutionPolicy Bypass -File tools/mount-e01.ps1 -Image "<镜像>"`。
     - 只支持 E01 和 dd/raw；
     - 报出每个分区分到的盘符，全程只读；
     - 用完 `-Unmount`。
   - 要**快速看清内容、写脚本批量提取注册表和日志、在大镜像上反复跑同一个分析** → **dissect**：`target-query -f <插件>`、`target-fs`、`dx` 脚本。速度和可编程性都远好于挂载（详见 `/skill:e01-image`）。
   - 两个可以同时用：盘符给图形化工具看，深挖交给 dissect。
3. 开局把"检材概况 + 选了哪条路、为什么"写进 `handoff/当前任务.md`。
4. 补充：
   - 案件已经在超级取证大师或火眼里解析好时，结构化结果可以直接查：火眼的结果已收割到 `case/火眼/`、美亚的到 `case/美亚/`（都能 `cs`），更细的美亚查询用 `/skill:myos-mcp`。要原始数据再回到上面两条路。
   - **BitLocker / LUKS 加密卷**（分区头 `-FVE-FS-` / `LUKS`）：fslist 列清单时在 files.tsv 头部和案件地图里标 🔒（第几个卷、多大、保护方式、卷说明），卷里的文件不在清单里。材料里找到恢复密钥（48 位数字）、口令或 .BEK 启动密钥文件后自己解：`dx tools/volkey.py add "<值>" --where "<出处>" --image <编号>`。只读解开，卷里的文件并进 `case/<编号>/files.tsv` 和 smalltext（头部改标 🔓，cs 能搜）；以后 dissect 的工具（fslist、target-query、win_facts…）打开这块镜像都自动解锁。WSL 挂载那条路读不了加密卷；火眼/美亚的解密仍要先问用户。
   - VMDK、VHD 只能走 dissect。
   - **U 盘 / SD 卡**（target-info 里没有操作系统，只有 FAT/exFAT 数据分区）：直接用 WSL 的 TSK 读 E01，加 `mft_carve.py` 查格式化前的残留，见 `/skill:e01-image`「U 盘 / SD 卡」。不要用 dissect 的 FAT 内部接口，也不要自己写 FAT 雕刻脚本。

## 一、上下文纪律

1. 每完成一个子任务，立刻更新 `handoff/当前任务.md`，固定五行：题目 / 已确认事实 / 证据位置 / 还缺什么 / 下一步。
2. 读完大文件或长输出，先写一句摘要（读了什么、得到什么），不要整段复述。超过 20KB 的 MCP 结果会被截断，全文存在结果里给出的临时文件中，需要时用 read 分段读或用 python 过滤。
3. 查数据库只取需要的列和行：先 `--tables` / `--schema`，再写带 WHERE / LIMIT 的 SQL。
4. 新会话（或压缩之后）第一件事：读 `handoff/当前任务.md`，从"下一步"接着干，不要重做已确认的事。
5. **一题一个会话**：答完、交完 WP 就提醒用户 `/new`。多题塞进一个会话会把上下文撑大，越做越慢。
6. **脚本写成文件**：
   - 超过 20 行的 Python 写进 `tmp/<名字>.py` 再运行。报错时只改出错的那几行，不要每次重发整段 heredoc。
   - 跑之前想清楚输出量，用 `| head`、`--max` 控制，不要一次打印几千行。
7. **只调用工具列表里真有的工具**：
   - 列表里没有的（例如本次会话没加载 MCP，就没有 myos 工具）不能调。
   - 不要把 `<tool_call>`、`<function=...>` 这类文本写进回答；要调工具就真的发起调用，调不了就换 bash/python 的路子。
8. **同一时间只跑一个 pi，题目一字不改**：
   - 本地模型只有一个推理槽。2026 精武杯实测每轮用时：一个 pi 约 15 秒，两个同时跑 37 秒，三个 63 秒，并行反而更慢，还互相挤掉缓存。不要用后台 `pi -p … &` 把题分给几个 pi（守卫会拦）；要拆就一题接一题顺序跑。
   - 给新会话或子任务转述题目时，贴 `python tools/wp.py q 题号` 打印的原题。不许凭记忆改写：那次分题时编错过题目，3.33、3.34、3.46 三题都被换成了别的题，守卫会拦和原题对不上的。

## 二、MCP 调用顺序（不能跳）

```
health_check_dbus                         连不上先查这个；ready=false → 请用户启动超级取证大师
  → query_open_cases                      拿 primaryCaseId；没有打开的案件 → query_cases(keyword) 找 caseId，再问用户是否 open_case
  → query_materials({caseId, statusOnly:true})   拿每个检材的 materialId
  → query_device_mount_path({materialId})        拿挂载路径（每块检材各调一次；先 tool_search 加载）
  → 需要 deviceGuid / nodeId 时：load_case → query_device_info
  → 具体查询：quick_search_files / query_current_node_data / sqlite_query /
              query_computer_forensics_results_overview（本机手机模块没授权，不调 query_phone_*）
```

- 节点 ID、deviceGuid 一律按**字符串**原样传，不要转成数字。
- 多个检材时必须带 `materialId`，不能只给 `caseId`。
- 工具描述里写着"须先 load_case / 须先 query_device_info"的，一律先做前置调用。
- 一次只调一个工具，拿到结果再决定下一步。

## 三、禁止编参数

禁止用 `"test"`、`"C:/xxx"` 之类的占位值去试 deviceGuid、nodeId、路径。拿不到真实 ID 就停下来问人。

## 四、报错就停，不许重试循环

- 同一工具返回 `isError: true` 或空结果：最多再试一次，而且必须换参数或补前置条件。
- 连续两次失败：立刻停止，用一句话报告"调了什么、报了什么、缺什么"。
- 写脚本时 AttributeError 连续两次（猜库的属性名猜错），就别再猜。换成现成命令行工具（target-query 插件、`tools/*_facts.py`、WSL 的 TSK），或者看 `/skill:e01-image` 里确认过的接口。
- 返回空结果通常表示案件没在软件里打开。这时问用户能否在 MYOS 界面里打开，或者请用户直接给出文件路径。
- 要口令或密钥才能打开的内容（加密容器、加密文档、加密库）：只用材料里现成找到的口令或用户给的口令，不猜、不爆破。找不到就写"需要口令，未解"和已有线索，再用 `python tools/wp.py hold --q 题号[,题号…] --obj "<检材:路径>" --kind "<加密类型>" --clue "<线索和出处>"` 登记（一个对象登记一次，卡在它上面的题号都写上；`[快答]` 也登记），转下一题。人会在交卷前用火眼/美亚的解密功能打开或给出口令，`wp.py q 题号` 会显示解开没有、内容在哪。BitLocker/LUKS 加密卷例外：材料里找到值就自己 `dx tools/volkey.py add` 解开（见"计算机取证开局"第 4 步），不用等人；找不到值才登记。

## 五、会改动数据或很耗时的工具，先问人

以下工具调用前必须得到用户明确同意：
- 建案件、加检材：`create_case_and_open`、`add_image_material`、`add_disk_material`、`add_file_collection_material`
- 发起任务：`submit_computer_forensic_task`、`start_*`、`restart_computer_forensics`、`create_file_index_task`、`global_search_content`、`raw_data_content_search`、`decrypt_partition`
- 导出、关闭、停止、交互：`export_case`、`export_bcp`、`close_case`、`stop_*`、`reply_*`、`reset_phone_detection`

只读查询（`query_*`、`health_check_dbus`、`quick_search_*`、`sqlite_query`）可以直接用。

弘连产品的命令行同样遵守：
- `ges`（火眼证据分析）、`thunder-app-cli`（雷电APP智能分析）、`bootmagix-cli`（火眼仿真）的查询、读取类命令可以直接用（`ges status/ls/read/cat/grep/glob/copy`）。
- **不要用 `ges search`、`ges index`**：它们让火眼把向量模型加载进独显，和本机大模型抢显存，曾把模型挤崩。守卫会拦截；关键词搜索用 `cs` 或 `ges grep`。
- 建案件、导入检材、建任务、创建虚拟机、改账户密码设置、脱壳、动态监控、抓包、Frida 这些操作，执行前必须先问用户。
- 手机检材进火眼：prep.cmd 已经自动导了（每轮一个火眼案件，`python tools/huoyan.py status` 只读，看案件、检材、解析进度）。还要再导时用 `python tools/huoyan.py add "<检材路径>" --as <编号>`（按完整路径去重，火眼里开着别的案件时不导），先问用户；`ges evidence create`、`ges case open`、`ges task create/bitlocker` 和 `huoyan.py add` 没经用户同意时守卫会拦。
- 例外：`thunder` MCP 的 `apk_report` 不用问。它只在自己的"pi-auto"案件里导入 APK 的副本，做静态分析和反编译。`thunder` 的 `run`（建任务、脱壳、动态、抓包、Frida 等）必须先问，用户同意后才带 `user_approved:true`。
- 仿真统一走 `python tools/emu.py`（流程见 `/skill:nested-image`）：`nested`、`vmx`、`vms`、`status`、`ip` 这类查询直接用；`create`、`start`、`stop`、`cz-convert` 和超过 4 GB 的 `copy`/`unpack` 只认 `tmp/nested/` 下的副本，先问用户（说清用哪个副本、做什么），用户同意后才加 `--user-approved`。不要直接调 `bootmagix-cli create`、`vmrun start/revertToSnapshot`，守卫会拦。电脑镜像已在美亚案件里时，也可以用美亚 MCP 的 `start_computer_image_emulation_task` 仿真（同样先问，流程见 `/skill:myos-mcp`；本机美亚仿真目前没有授权，会报“无效授权”）。
- 用之前先确认对应软件已经启动：CLI 报连接失败，就请用户打开火眼证据分析、雷电APP智能分析或火眼仿真。

服务器（`ssh`）同样遵守：
- 先跑只读命令（`cat`、`ls`、`grep`、`find`、`ps`、`netstat`/`ss`、`docker ps`、`mysql -e "SELECT ..."`）。
- 改配置、重启服务、删除文件之前必须先问用户。
- 证据先 `download` 到本地 `tmp/server/` 再分析，回答里写明执行的命令和原始输出。

## 六、读数据库的固定动作

1. `.mfs` 是美亚私有加密库，本地打不开，只能用 MCP 的 `sqlite_query`（只读 SELECT）。
2. 普通 `.db` 用 `python tools/sqlq.py`。它会把库和 `-wal` / `-shm` 一起拷到 `tmp/` 再读，绝不直连原库；不拷 -wal 会少算记录（实测很多 App 的主库只有 4 KB，表和数据全在 -wal 里）。顺序：`--dump` 看结构 → `--find`/`--cols` 定位 → 写 SELECT 核对。
3. 时间戳统一转成 `YYYY-MM-DD HH:MM:SS`（默认北京时间）。`sqlq` 的〔〕是按数字大小猜的，要结合列名挑；拿不准用 `tools/ts.py` 看全部解释。
4. 打不开的库（"not a database"）多半是加密库。微信 EnMicroMsg.db、QQ、小红书这类用取证软件（火眼 `case/火眼`）的解密结果；火眼不认的第三方 App（聊天库 SQLCipher 加密、启动密码 Hawk 存在 shared_prefs），用 `python tools/appcrypt.py`（见零节；密钥取自 App 自己或设备密钥文件，不是爆破）。prep/casemap 已自动解的在 `case/<编号>/appcrypt/`。

## 七、报"多少条"要说清怎么数的

```
共 N 条
├─ 真实记录 X 条（写出过滤条件，如 folder=0 AND deleted=0）
├─ 文件夹/容器 Y 个
└─ 已删除 Z 条（deleted<>0）
```

答案行填真实记录数 X，N、Y、Z 写进口径；题干明说"含文件夹""含已删除"时才换。练习时出过错：查出了"总行数 = 1 个根目录 + 真实书签"，答案行却写了总行数。

下结论前看一眼内容：
- 全是 Google / Yahoo / Facebook / BBC 这类英文大站，就是出厂预置，不是用户收藏，必须说明。
- 标题全空、时间全是 1970，说明数据没解析全，别当成真实情况。

## 八、包名要认对

- 小米浏览器的包名是 `com.android.browser`（MIUI 内置浏览器），不只是 `com.mi.globalbrowser`。
- 先看 `data/<包名>/databases/` 里有没有 `browser2.db`，有就是浏览器。
- 可疑 App 常伪装成 `com.android.*`，先看有没有 `databases/` 或 `shared_prefs/`。
- 确认包名没认错之后仍然没有，才说"这个分区没有该 App"，不要拿相近的 App 顶替。

## 九、多个候选时不要替用户选

两个候选差不多（例如使用时长 36.77 秒和 36.91 秒）时，两个都列出来，并附各自的出处和日期，说明哪个更可能，让用户定。

## 十、答题格式

```
答案：<只写答案；要纯数字就只给数字>
依据：<表名/文件路径/行号 + 关键 SQL 或命令>
口径：<怎么数的、过滤条件、时区>
```

- **答案格式照题干的例子写**：地址带不带 `0x`、时间带不带秒、版本号几段、大小写、单位、是否要扩展名，都跟题干示例一致。查到的值比示例多出来的部分写进"口径"，不写在答案行：示例 `1.1.1`、查到 `6.3.2.1180`，答案行写 `6.3.2`，口径写完整版本（练习时三轮都反过来写成了四段）。题干没给例子时写最完整的形式，并在"口径"里注明。
- **示例只是格式，不是答案**：【答案格式】里的例子只说明答案长什么样。查出来的答案和示例一模一样时，必须换一条证据再核对一次（第 4 轮练习就把示例照抄成了答案）。问"基于哪个开源项目二开"时，先跑 `python tools/apkpack.py <包名>` 看"产品名候选"和"页面标题"，再用 `cs` 把所有检材一起搜核对，尤其服务器上的项目目录、README、`package.json`、`pom.xml`。不要只搜自己想到的候选名（练习时只搜了自己想到的两三个名字，漏掉了包里页面标题和注册提示里明写的原项目名）。
- **选择题、判断题的答案行只写选项**（字母，或题目给的"正确/错误"），不写"待确认""未解""无法判断"。拿不准、要口令打不开时也选证据最强、最可能的一项，"推断"和缺什么证据写进口径（例如"需要口令，推断"）。不选就一定不得分。
- **题目指定了检材**（某人的手机、某台电脑、某个 U 盘）时，答案取这块检材自己的记录，也就是取证软件打开它显示的值。别的检材里同一件事的记录（时间差一两秒、名字写法不同）只做旁证写进口径，不拿几块检材的多数来改答案；这块检材里没有时才用别的检材，口径写明出处。工具输出里标明"取证软件显示的就是这个""答题用它"的值直接用；同一件事的其他字段（差一两秒的时间戳、另一张表里的写法）只写进口径，不要另查一个字段把它推翻。
- 不许心算，不许拿材料里的数字手工加减。计数和计算一律用 SQL 或 python 跑出来。
- **复核一次就够**：
  - 用另一种方法或工具独立核对一次，数对上就停，直接交答案。
  - 不要为了核对去导出全盘 MFT 或时间线、翻库的源码、反复换方法验证同一个数。题目明确要求的除外。
  - 两次结果对不上时，才继续查原因。比赛有时间限制，答对之后的过度验证不加分。
- 图片/截图里的内容交给 OCR 或人工，不要用文字搜索硬凑。
- **说"没有""不能"之前**：
  - 套娃文件要打开看：files.tsv 和 fslist 只列到 .wim/.esd/.iso/.vhd(x)/.vmdk/.zip/.7z/.tar/.dmg 这些文件本身，里面的文件看不到。答"检材里没有某文件"之前，先 `cs` 搜 `wim_*`、`arc_*` 和解包结果；还没有就把这些映像和压缩包列一遍（WIM/ESD 用 `dx tools/wim.py`，没有管理员权限就用 arclist；zip/tar/7z/rar/iso 用 `dx tools/arclist.py`，都不用自己先拷出来）。启动盘、装机盘里的东西常常就在这层映像里。
  - 镜像里套着的镜像：安卓模拟器磁盘、WSL 的 ext4.vhdx、VMware 虚拟机和快照内存（.vmem）、.vhd、加密容器。`case/MAP.md` 每块检材下的「⚠ 镜像里还套着镜像」一节已经列出来了，也写了处理办法：拷到 `tmp/nested/`，再 `fslist.py … --name 编号-子名` 生成它自己的 files.tsv；.vmem 交给 mem.py。题目问模拟器里的 App、WSL 里的服务、虚拟机快照里的东西时，从这里下手。2026 精武杯有几道题的线索就在这一层：WSL 磁盘当时单独提出来了，安卓模拟器磁盘和虚拟机快照一直没打开。
  - 能不能执行，看检材里有没有那个程序：问"某命令或程序在这个系统（WinPE、精简系统、容器、固件）里能不能用"，按检材里实际有没有它判断——WIM 看 `wim_*.txt` 的命令表，其他看 files.tsv 里的 `System32\<名>.exe`、`/usr/bin/<名>`。不凭"系统默认都带"的印象；程序不在就是不能执行，口径写查过的路径。例外：cmd 的内置命令（dir、cd、echo、set、type、copy、del 等）没有单独的程序，cmd.exe 在就能用。
  - 加密内容：口令只用材料里现成的（见第四节最后一条）。确认内容在加密容器或加密包里、材料里又没有口令时，`cs` 搜一轮口令线索（password、口令、密码、key、备份、提示）和明文副本，没有就收手作答，别在同一条线上耗到限时。也别拿加密内容外面、不满足题干条件的文件顶替答案：候选要逐条对上题干说的特征（类型、内容、时间、大小），对不上就写"需要口令，未解"。

## 十一、答题前查旧报告，答完必交 WP

- 开赛先登记题目：`python tools/wp.py q --load "<题目文件.md>"`，存成 `case/题目.md`。之后 `wp.py q 3.28` 打印原题，`wp.py q --list` 列全部。
- 开题先跑 `python tools/wp.py find <关键词>`。同源（同案件、同库）命中就直接沿用，答案注明「沿用 WP-xxxx」。
- 答完任何一题都必须交报告，`--q` 只写题号，原题会自动补上：
  ```
  python tools/wp.py add --q 3.28 --a "<答案>" --caliber "<口径>" --evidence "<路径→表>" --cmd "<SQL/命令>" --check "<核对方式>" --keywords "<关键词>" --steps "1. ... 2. ..." --notes "<坑/判断>"
  ```
  然后把报告路径告诉用户。没有 WP 就等于这题没做完。（`[快答]` 的题不交 WP，见零节。）
- `add` 拒收时先看它打印的内容，别直接加 `--force`：
  - 退出码 3：这题已经交过不同的答案，或者在拿"未解"盖掉已有答案。旧答案有直接证据、新答案只是推断时，保留旧的；确实是旧的查错了，才 `--replace WP-xxxx`。2026 精武杯就有一题，对的答案被后来的"推断"盖掉了。
  - 退出码 4：题号不在题目文件里，或者 `--q` 写的题目和原题对不上。
- 交卷前跑 `python tools/wp.py board`：每题一行，标出未解、前后答案不同、"最新一份是推断，旧的有直接证据"的题，逐个处理完再交。末尾「等人工」一节是 `hold` 登记、还没解开的加密对象，交给人处理；人解开后 `hold --done H-xx --note "<内容在哪>"`，关联题接着做。
