---
name: computer-exam
description: 计算机（Windows）取证答题的路由：先查 prep/win_facts 的一键结果，再按题型选 dissect 插件、单文件解析脚本或 MYOS 计算机取证结果库；附 MYOS 结果库表结构查询脚本和常见题型对照表、计数/时间/时区的复核规则。拿到 Windows 电脑类题目（系统信息、用户、登录、USB、网络、软件、程序运行、最近文件、浏览器、回收站、加密容器、时间线）时使用。
---

# 计算机取证答题路由

## 查找顺序（前一步有答案就停）

1. **一键结果**：`case/<编号>/win/facts.md` 和同目录的 `*.tsv`（`dx tools/win_facts.py <镜像> --name <编号>`，或开赛时 `prep.cmd` 已经跑过）。
   `grep -n "关键词" case/<编号>/win/facts.md`；表格用 `awk -F'\t' 'NR==1||/关键词/' case/<编号>/win/<表>.tsv | head`；有哪些表先 `ls case/<编号>/win/`（文件名就是 dissect 插件名）。
2. **dissect 插件**：`target-query -f <插件> "<镜像>" | rdump -C > tmp/x.csv`（插件清单 `.pi/skills/e01-image/references/dissect-plugins.txt`，时间是 UTC）。
3. **单文件解析**：`/skill:windows-artifacts`（注册表、evtx、Prefetch、LNK、回收站，默认北京时间）。
4. **MYOS 计算机取证结果库**（案件已在超级取证大师里解析时）：
   ```bash
   python .pi/skills/computer-exam/scripts/mfs_schema.py Prefetch        # 关键词搜插件、表、字段中文名（中文或英文都试）
   python .pi/skills/computer-exam/scripts/mfs_schema.py --plugin Win_Prefetch   # 该插件的全部表和字段
   python .pi/skills/computer-exam/scripts/mfs_schema.py --list           # 全部插件
   ```
   查到表名和字段后，用 MCP 的 `query_computer_forensics_results_overview` → `sqlite_query`（只能 SELECT）。不要猜列名。

## 题型 → 先看哪里

| 题目问 | facts.md / tsv | 不够时 |
|---|---|---|
| 主机名、系统版本、安装时间、时区、用户列表 | 第 1 节 | `regview.py report SOFTWARE/SYSTEM/SAM` |
| IP、网关、连过的网络、网关 MAC | 第 2 节、`wifi.tsv` | `regview.py`（NetworkList）；WLAN 事件 8001/8003 |
| 什么时候连上网络、连了多久、哪个程序走了多少流量 | `sru.network_connectivity.tsv`（`connect_start_time` 连上时间 UTC、`connected_time` 已连秒数）、`sru.network_data.tsv`（各程序收发字节） | SRUM 大约每小时写一次，`ts` 是写入时间，不是事件时间。`l2_profile_id` 是 WLAN 配置文件编号，对应注册表 `SOFTWARE\Microsoft\WlanSvc\Interfaces\{接口}\Profiles\{GUID}` 的 `ProfileIndex`（经验判断，用 `regview.py find` 核对）；0 一般是有线 |
| 映射过的网络驱动器、已删除程序的 SHA1 | `mru.networkdrive.tsv`、`amcache.application_files.tsv` | 程序文件已经不在盘上时，Amcache 里还留着路径和 SHA1 |
| 装了什么软件、什么时候装的 | 第 3 节、`software.tsv` | Uninstall 键；Amcache；Prefetch 里的安装程序 |
| 某程序运行过吗、几次、最后一次 | `prefetch.tsv`、`userassist.tsv`、`bam.tsv`、`amcache.applications.tsv`、`shimcache.tsv` | `winart.py pf`；口径不同会有不同的数，都列出来 |
| USB 设备、序列号、首次/最后接入 | `usb.tsv`（`serial_ascii` 是十六进制编码的序列号解码后的值，`*_bj` 是北京时间，直接用，不用再去解析注册表核对） | `regview.py report SYSTEM`；setupapi.dev.log；事件 2003/2100 |
| 最近打开的文件、访问过的文件夹 | `mru.recentdocs.tsv`、`mru.opensave.tsv`、`mru.msoffice.tsv`、`lnk.tsv`、`jumplist.automatic_destination.tsv`、`shellbags.tsv`、`activitiescache.tsv` | `winart.py lnk` |
| 运行框、PowerShell 历史、远程桌面连过谁 | `mru.run.tsv`、`powershell_history.tsv`、`mru.mstsc.tsv` | `regview.py report NTUSER.DAT` |
| 开机自启动、服务、计划任务 | `runkeys.tsv`、`services.tsv`、`tasks.tsv` | 事件 7045（新装服务） |
| 浏览器历史、下载、扩展、钱包 | 第 4 节、`browser.history.tsv`、`browser.downloads.tsv`、`extensions.tsv`、`wallet_addrs.tsv` | `/skill:phishing-url-trace`；`tools/sqlq.py` 直接查 History |
| 登录、爆破、远程桌面、清日志 | — | `evtx_query.py`；`dx .pi/skills/e01-image/scripts/logons.py`；整个日志目录先 `hayabusa logon-summary -d <evtx目录>`（单个 E01 直接 `-f x.E01 --e01`）、`chainsaw hunt <evtx目录> --csv -o tmp/cs` 出总表（`/skill:windows-artifacts`） |
| 本地账号的 NT 哈希 | — | 拷出 `Windows/System32/config/SAM`、`SYSTEM`，`kali pypykatz registry --sam tmp/art/SAM tmp/art/SYSTEM`；照抄作答，不爆破 |
| 卷影副本（VSS） | — | `kali vshadowinfo -o <分区起始字节> <raw 或 /mnt/ewf/<名>/ewf1>`（`/skill:windows-artifacts`） |
| 已删除文件、回收站 | `recyclebin.tsv` | `dx .pi/skills/e01-image/scripts/deleted.py`；格式化过的盘 `tools/mft_carve.py` |
| 加密容器、BitLocker | 第 3 节"值得注意" | 有 VeraCrypt/TrueCrypt 时找大小是 512 整数倍、没有文件头的大文件；BitLocker/LUKS 分区（files.tsv 头部标 🔒）在材料里找到恢复密钥、口令或 .BEK 后，`dx tools/volkey.py add "<值>" --where "<出处>" --image <编号>` 自己只读解开 |
| 图片里写着某字的图、截图里的文字 | `case/<编号>/ocr.tsv`（图片 OCR 索引，`cs 词` 直接搜，带 MD5；微信电脑版 .dat 已解开再认） | `ocr index --status` 看认完没有；没认到的目录拷出来 `ocr <目录>` 直接认 |
| 文档、表格、账目 | 第 6 节、`user_docs.tsv` | `target-fs "<镜像>" cp "<路径>" -o tmp/` 取出后用 `pyx`（openpyxl/pandas）读，注意隐藏工作表 |
| 时间线（某天发生了什么） | — | `target-query -f mft.timeline`（大，先按日期 grep）；evtx；Prefetch；浏览器历史并排对时间 |

## 复核规则

- **时区**：facts.md 开头写了每类时间的时区。dissect 是 UTC；NetworkList 是当地时间；`windows-artifacts` 脚本是北京时间；本机 powershell 和美亚显示的是北京时间（系统时区 UTC+8；美亚导出表头标了"不是北京时间"的除外）。答题写北京时间。
- **系统时间被改过**：facts.md 提示"修改时间在未来"时，相关时间单独说明，不直接当真实时间。
- **计数题**：先确认数的是什么（记录数 / 去重后的对象数 / 是否含系统自带项），用 `awk`、`sort -u | wc -l` 或 SQL 数，不心算。
- **程序运行次数**：Prefetch 运行次数、UserAssist 次数、BAM 最后运行时间是三套记录，题目没说明时都列出，并标明来源。Prefetch 次数看 `prefetch.tsv` 的 `runcount` 列（已更正）；**不要用 `target-query -f prefetch` 直接给出的 runcount，新版 Win10/11 上它是错的**。次数不超过 8 时应当等于时间戳个数（`ts` + `previousruns`），可以用来自检。
- **最后关机时间**：facts.md 第 1 节的"最后关机时间"取自注册表 `ShutdownTime`（关机流程结束时写入）；事件 6006（日志服务停止）、1074（发起关机）会早几秒。题目问"最后一次关机时间"默认答注册表值，并把事件日志的时间写进口径。
- 同一事实用另一种来源核对一次就够。
