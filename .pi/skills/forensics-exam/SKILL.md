---
name: forensics-exam
description: 电子数据取证比赛答题流程（手机/计算机/服务器/U盘/虚拟币/逆向）。六步固定流程：查旧 WP → 认类型 → 定位证据 → 跑一条命令 → 写答案 → 交 WP。拿到任何取证题目时使用。
---

# 取证答题六步（所有题型一样）

1. **查旧报告**：`python tools/wp.py find <关键词>`。同源（同案件、同库）命中就直接沿用，注明「沿用 WP-xxxx」。原题用 `python tools/wp.py q 题号` 打印（开赛时 `wp.py q --load <题目.md>` 登记过）。
2. **认类型**：手机 / 计算机 / 服务器 / U 盘 / 虚拟币 / 逆向。不熟的 App、痕迹、格式、面板，先 `python tools/kb.py 关键词` 搜一次知识库。
3. **定位证据**：
   - 有 MYOS 案件：按 `/skill:myos-mcp` 的调用链 A，拿到 caseId、materialId 和挂载路径。
   - 找具体文件：pi 的 `find` 工具（glob），或 `fd -HI -g "<文件名>" <盘符或目录>`。**不要写死盘符和路径**，考场换机器后先问路。
   - 题目问模拟器里的 App、WSL 里的服务、虚拟机快照：看 `case/MAP.md` 那块检材下的「⚠ 镜像里还套着镜像」，按那里写的拷出来再查（`python tools/emu.py nested <编号>` 给出拷贝命令；要看运行状态见 `/skill:nested-image`）。
4. **跑一条命令**：每一类先只跑一条，输出什么抄什么，不要心算。
5. **写答案**：三行，`答案 / 依据 / 口径`。题目要纯数字就只给数字。
6. **交 WP**：`python tools/wp.py add --q 题号 ...`，然后把报告路径告诉用户。**没有 WP 就等于没做完。** 被拒收（退出码 3、4）按 AGENTS.md 第十一节处理，别直接 `--force`。

整卷做完、交卷前：`python tools/wp.py board`，逐个处理标了 ⚠ 的题；末尾「等人工」列出要人解开的加密对象。

## 题型 → 先用什么

| 类型 | 先做 |
|---|---|
| 开赛核对检材哈希 | `python tools/hashcheck.py <检材目录> --list <官方清单.txt>`；不一致先报人 |
| 题目问某个文件的起始扇区、结束扇区、所在簇、在盘上的物理位置 | `dx tools/fslist.py where <镜像> "fs1:/路径"`（路径照抄 files.tsv）：每段簇号、分区内扇区、整盘扇区，起止扇区按几种口径各给一个。题目没写“物理/整盘/绝对”时答分区内、最后一簇末扇区那组，另外几种写进口径；文件有碎片时结束扇区看最后一段。问的是镜像（VHD、VMDK）这个**文件**在外层盘上的位置，就对这个文件跑，别拿它里面的扇区数答 |
| 题目问镜像的哈希、采集时间、取证人员、扇区数 | 两种哈希别混：**E01 文件本身的哈希**看 `case/hashes.tsv`（或 `sha256sum`）；**源盘哈希（采集时记在 E01 里的）**和采集信息看 `case/<编号>/ewfinfo.txt`（`wsl -e ewfinfo "/mnt/…/x.E01"`）。要重新验证镜像完整性：`wsl -e ewfverify "/mnt/…/x.E01"`（大镜像要几分钟到十几分钟） |
| 手机·逻辑提取包（zip/tar/文件夹/iTunes 备份，没进取证软件） | `python tools/leapp.py <检材> --name <编号>`：ALEAPP/iLEAPP 出重点表和 WiFi 表；再 `awk`/`sqlq.py` 查 |
| 手机·计数/明细（短信、通话、联系人、聊天、浏览器、应用列表） | `cs` 搜火眼解析结果（`case/火眼/<编号>_<镜像>/…/data.csv`）→ 回原始库用 SQL 重数；计数按口径拆开。本机美亚手机模块没授权，别调 `query_phone_*` |
| 手机·原始库（解析结果里没有的） | 不知道在哪个库：`python tools/sqlq.py --scan "<data分区>/data" --find 值`；知道 App：`--scan "<data分区>/data/<包名>"` 列库 → `sqlq <库> --dump`（细节 `/skill:phone-exam`） |
| 手机·安装时间 | `data/system/packages.xml` 里该包的 `ft`（十六进制毫秒）或 `it`，再用 `python tools/ts.py 0x<值>` 换算 |
| 手机·使用时长 | `data/system/usagestats/` 或解析结果里的应用使用记录；候选接近时都列出 |
| 手机·目录数/文件数 | 挂载路径下用 python `os.walk` 计数，说明"是否含子目录、是否含隐藏" |
| 计算机/U 盘·系统信息（主机名、用户、安装时间、USB 记录、网络） | `query_computer_forensics_results_overview` → `sqlite_query` 插件库；原始注册表在 `Windows\System32\config\` |
| 拿到计算机镜像（E01/dd/VMDK/VHD） | 按 AGENTS.md「计算机取证开局」：先 `target-info "<镜像>"`；要挂成盘符给图形化工具 → `tools/mount-e01.ps1`（WSL2+ewfmount）；要快速看清、批量提取注册表和日志、反复分析 → dissect（`/skill:e01-image`）。也可以直接用 `/pc <镜像> [要做的事]` 开局 |
| Windows 镜像·一键事实（网络/网关 MAC、软件、USB、执行痕迹、浏览器扩展、钱包地址候选、文档清单） | `dx tools/win_facts.py "<镜像>" --name <编号>` → `case/<编号>/win/facts.md`，再 grep 各 tsv |
| Linux/树莓派镜像（热点、DHCP、日志、历史命令、网站目录） | `dx tools/linux_facts.py "<镜像>" --name <编号>` → `case/<编号>/linux/facts.md`、events.tsv、macs.tsv、files/ |
| U 盘/SD 卡（E01 或 raw，FAT/exFAT）、卷标、已删除文件 | WSL 的 TSK 直接读 E01：`mmls` → `fsstat -o` → `fls -r -d -p -o` → `icat`，路径写 `/mnt/a/...`；中文卷标要按 GBK 转（命令见 `/skill:e01-image`「U 盘 / SD 卡」）；格式化前的旧 NTFS 和回收站原路径用 `dx tools/mft_carve.py <镜像>`。不要猜 dissect 底层属性，不要自己写 FAT 雕刻脚本 |
| 已经跑过开赛预处理（`prep.cmd`） | 先 `cs 关键词 [同义词…]`（一秒搜遍 case/：提取表、全盘文件清单、小文本、火眼结果），再按需读 `case/<编号>/` 里的 facts.md 和 tsv；那里有答案就不要重跑提取。顺序：`cs` → `cs --raw` → `fslist.py ls/cat` → ges grep / MCP |
| Windows 电脑题怎么找（系统/用户/登录/USB/程序运行/最近文件/浏览器/回收站） | `/skill:computer-exam`：按题型给出先查哪张表、不够时用哪个脚本 |
| 注册表 hive、evtx、Prefetch、LNK、回收站 $I 单个文件 | `/skill:windows-artifacts`：`regview.py report`、`evtx_query.py --stats / --id / --count-by`、`winart.py pf / lnk / rb`（默认北京时间）；一整个日志目录（或单个 E01）先 `hayabusa logon-summary` / `chainsaw hunt` 出总表 |
| 内存镜像（.raw/.mem/.vmem/.dmp/.lime）：进程、命令行、网络、注入、凭据 | `/skill:memory-exam`：先看 `case/<编号>/mem/summary.md`（mem.py，Volatility 3，北京时间）；`memproc <镜像> --name <编号>`（MemProcFS，UTC）对照核对 |
| 抓包文件（pcap/pcapng）、mitmproxy 流量文件 | `/skill:pcap-exam`（tshark：DHCP/DNS/HTTP 表单/TLS SNI/会话统计）；`.flow` 用 `python tools/flowread.py`；整批还原 TCP 流 `kali tcpflow -r x.pcap -o tmp/flows` |
| 无人机（大疆飞行记录、航拍照片 XMP、视频 SRT 字幕、DAT、航线 KMZ、tlog/ulg）；坐标问"在哪"、坐标系换算 | `/skill:drone-exam`：先看 `case/<编号>/drone/summary.md`（prep 已自动跑 `drone.py auto`）；某一刻在哪 `python tools/drone.py <飞行记录> --at "北京时间"`；`geo <纬度> <经度>` 离线反查地名，`geo conv` 换 WGS-84/GCJ-02/BD-09 |
| SQLite 已删除记录、WAL、条数对不上 | `/skill:sqlite-deep`：`sqlite_carve.py info / wal / replay / carve` |
| Linux 服务器 / 树莓派 / Kali 题怎么找（登录、命令历史、热点、租约、网站、装包、时间线） | `/skill:server-exam`：facts.md 12 节对照表、登录和 Web 日志统计命令、时区规则 |
| 案件已在火眼证据分析里解析好 | 结果已由 `tools/casemap.py` 收割到 `case/火眼/`（`cs` 直接搜）；更细的数据用 `ges grep/ls/read`（先确认火眼证据分析已打开；不要用 `ges search`） |
| APK 的应用名、包名、版本、签名证书、加固、权限、SDK、三方线索 | `thunder` MCP 的 `apk_report`（直接可用，传 APK 路径；雷电APP智能分析要开着），`decompile:true` 另给 JADX 源码目录。脱壳、动态监控、抓包、Frida 走 `run`，先问人 |
| 镜像里套着镜像（虚拟机和快照内存、模拟器盘、WSL、.vhd）；要把镜像仿真成虚拟机看运行状态 | `/skill:nested-image`：`python tools/emu.py nested / vmx / copy` 先静态；仿真用 `emu.py create`（火眼仿真）或 `emu.py start --snapshot`（VMware），先问用户、同意后加 `--user-approved`；不要直接调 `bootmagix-cli create` |
| 计算机·浏览器/文档/日志 | 结果库优先；原始文件从 dokan_path 读：`Users\<用户>\AppData\`、`winevt\Logs\` |
| 服务器（给了 SSH） | `ssh` MCP：`list-servers` → 为空时 `open-config-ui` 让用户填；内网靶机也可以 `register-server` 登记 → `test-connection` → `execute-command` 跑只读命令 → `download` 证据到 `tmp/server/` |
| 服务器（给了镜像） | 按计算机镜像处理：MYOS 加载后读 `/etc/passwd`、`/var/log/`、`~/.bash_history`、网站目录、数据库配置文件 |
| 虚拟币 | CSV/表格先看表头再算（python csv / sqlite）；地址格式：BTC `1`/`3`/`bc1` 开头，ETH `0x`+40 位，TRON `T` 开头 34 位。“用户的钱包地址是？”先看 `case/addrs.txt`（全部检材，带校验和“检材”一栏），按题干点名的检材挑；内存镜像的在 `case/<编号>/mem/mem_addrs.txt`（整个镜像按字节扫，base64 编码过的也解开，标“只以 base64 编码出现”的 cs 搜不到原文）。二维码里的地址用 `pyx tools/qr.py`（TRON 带校验）；电脑上的钱包扩展地址看 win_facts 的 `wallet_addrs.tsv` |
| 二维码/条码（宣传单、海报、截图） | `pyx tools/qr.py <图片或目录> --zbar`：网址、WiFi 配网串、钱包地址 |
| 图片/文档元数据（拍摄时间、设备、GPS、作者） | `exiftool -a -G1 -s <文件>`；批量出坐标表：`exiftool -n -csv -FileName -DateTimeOriginal -OffsetTimeOriginal -GPSDateTime -GPSLatitude -GPSLongitude -r "<目录>" > tmp/gps.csv`（DateTimeOriginal 是拍摄设备的墙上时间，GPSDateTime 是 UTC；"最后一次定位"取时间最大的一行） |
| 逆向·APK/DEX/安卓样本 | `/skill:apk-static`：先 `python tools/apkpack.py <包名或apk>`（打包平台、加固、包里的产品名/标题、服务器地址一次看全），再用 `jadx` MCP 提取包名、权限、IOC、关键逻辑 |
| 逆向·PyInstaller 打包的 exe（Python 程序，常见 5–15MB） | `/skill:pyinstaller-reverse`：解 CArchive/PYZ → 提常量池/IOC |
| 逆向·通用二进制/算法还原/私有格式/坐标纠偏 | `/skill:reverse-general`（strs.py + pyx cryptography；GPS 坐标转换用其中的 wgs2gcj.py）；.NET 程序 `dnspy x.exe -o tmp/dn_x`；Kali 里有 binwalk、radare2、`upx -d`、jadx |
| 恶意样本初筛（一批 exe/dll/elf/apk） | `/skill:malware-triage`：哈希/类型/熵/IOC，再分流到专项技能；Office 宏和 PDF 样本 `kali olevba` / `kali pdfid` |
| 图片/截图里的文字（“包含某字的图片”“截图里的单号”） | 先 `cs 词`：图片 OCR 索引 `case/<编号>/ocr.tsv`（文件、文字、置信度、MD5，prep 后台建的），`ocr index --status` 看认完没有——没认完时搜不到不算没有；没认到的目录 `ocr <目录>` 直接认（镜像里的先 `fslist.py cp` 拷出来），单张 `ocr` MCP `ocr_image(image_path=<绝对路径>)`。置信度低于 90% 的行要人工核对；OCR 会吞掉空格（如"日期时间"会连在一起），抄日期、金额、单号前要对照原图 |
| 语音消息/录音里说了什么（微信 voice2、QQ ptt、WhatsApp opus、录音文件） | `asr <文件或目录>`：离线转写，每条一行"文件 时长 文本 数字读音"，`--json` 带分段时间；格式按文件头认（微信 .amr 其实是 silk 也行）。数字以"数字读音"列为准；同音字、人名可能错，抄之前用 `--model para` 再认一遍对照。转出来是 Yes./一两个字、录音一直有声却没人说话（asr 打 ⚠）：多半是字画在频谱图里，`ocr --spec <音频>` 画图认字 |
| 图片隐写/藏文件/LSB/PNG 宽高被改/盲水印 | `/skill:image-stego`：identify → carve → pngfix → lsb → fft；PNG/BMP 先 `kali zsteg`，口令隐写 `kali steghide`、MP3 `mp3stego`（口令只用材料里的） |
| 图片真伪/篡改/AI 生成/明水印 | `/skill:image-forgery` |
| 文档里藏的字/口令/答案（白字、隐藏字、极小字、批注、文档属性） | 先 `cs 词`：没加密的 Office 文档正文和藏起来的字 prep 已用 `tools/doctext.py` 抽进 `case/<编号>/doctext.tsv`（标〔白字〕〔隐藏〕〔极小字〕），cs 搜「密码」「口令」直接命中。没跑过就 `python tools/doctext.py <检材名|镜像|单个文档> --image <编号>`。别把 docx 当搜不了就说没有 |
| 加密文档/压缩包/加密卷要口令 | 只用材料里找到的口令或用户给的口令，不猜、不爆破（AGENTS.md 第四节）。加密 Office→`tools/officecrypt.py`，加密压缩包→`tools/arccrypt.py`（都能 `--from-case` 自动凑口令，含邮件正文里"解压密码是…"；prep/casemap 已跑一轮，结果在 `case/<编号>/doccrypt|arccrypt/`）。ZIP 伪加密照 `/skill:office-password` 修；真要口令、材料里又找不到的，`python tools/wp.py hold --q 题号 --obj … --kind … --clue …` 登记给人处理，转下一题。BitLocker/LUKS 加密卷找到值就自己 `dx tools/volkey.py add "<值>" --where "<出处>" --image <编号>` 解开，不用等人 |
| 钓鱼网址/浏览器历史/ICMP 外传 | `/skill:phishing-url-trace` |
| 比赛常见知识速查（注册表键、时间戳格式、常见路径） | `/skill:forensics-wiki` |
| exe/二进制里找 URL、IP、密码 | `python tools/strs.py <文件> --kind url`（url/ip/email/domain/key），或 `--grep "pass\|pwd\|token"` |
| 时间戳 | `python tools/ts.py <值>`，先确认秒还是毫秒，统一转成 `YYYY-MM-DD HH:MM:SS`（北京时间） |
| IP、手机号、座机、身份证、银行卡、IMEI 的归属地或校验（检材里没写的） | `lookup <值…>`（离线库，类型自动认）；一批文本里的用 `lookup --extract <文件>`。检材里已经显示归属地的以检材为准，口径写"离线库 + 版本"；号段归属≠携号转网后的现运营商 |

## 交 WP（唯一格式）

```bash
python tools/wp.py add --q 3.28 --a "<答案>" --caliber "<口径>" \
  --evidence "<路径→表/文件>" --cmd "<SQL/命令>" --keywords "<关键词>" \
  --check "<核对方式>" --steps "1. ... 2. ..." --notes "<坑/判断>"
```

产物是 `wp/WP-xxxx.md`，六段式（题目/答案/证据链/复现步骤/判断备注/复用），UTF-8 带 BOM。

## 三条禁令

1. 不许心算，不许拿材料里的数字做加减。计算一律用 SQL 或 python。
2. 同一命令失败两次就停，报告"调了什么、报了什么、缺什么"。
3. 图片/截图内容交给 OCR 或人工，不用文字搜索硬凑。

## 通用坑

- `.mfs` 是美亚私有加密库，本地打不开 → 用 MCP 的 `sqlite_query`。
- SQLite：`.db` + `-wal` + `-shm` 三件一起拷（`tools/sqlq.py` 自动做）。
- 计数要拆口径：真实记录 / 文件夹容器 / 已删除；出厂预置（英文大站书签等）要单独说明。
- 两个候选差不多时，两个都报，各附出处，让用户定。
- 中文乱码：python 读写文件一律 `encoding="utf-8"`；读 GBK 文本时试 `gb18030`。
