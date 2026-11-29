---
name: forensics-wiki
description: 电子数据取证比武速查手册（基于 Forensics-Wiki 整理）。解比武/取证题涉及 Windows 磁盘镜像、内存镜像、Linux 服务器、手机备份、加密容器、注册表、时间戳换算、Volatility、WebShell、宝塔、MySQL 恢复、CDN 溯源时查本手册拿命令模板、注册表路径、时间戳公式、Volatility 2→3 插件对照与工具用法。速查性质，具体答题流程走 forensics-exam，MYOS 调用走 myos-mcp。
---

# 电子数据取证比武速查

> 基于 Forensics-Wiki 整理。速查性质：拿路径/公式/命令模板。答题六步走 `forensics-exam`，MYOS 调用链走 `myos-mcp`，时间戳换算优先用 `python tools/ts.py <值>`。

本机可用：bash、powershell（`reg`/`wevtutil`/`Get-*`）、`tshark`、`python`/`pyx`、`tools/sqlq.py`、`tools/ts.py`。**X-Ways、Passware、FTK、qemu-img 本机未安装**（Volatility 3 已装：`vol`、`tools/mem.py`；ewftools 在 WSL 里）——下面相关内容是**知识/命令模板**，用于指导在 MYOS 或带这些工具的环境里操作，或理解数据结构后用 python 自己解。

## 分类速查索引
- **Windows 注册表取证**（系统信息/用户/USB/程序痕迹/WiFi，离线 hive 加载命令）→ `references/windows-registry.md`
- **时间戳换算 + Volatility 内存取证**（6 类时间戳公式、vol2→vol3 插件对照、构建号→系统版本）→ `references/memory-and-time.md`
- **Linux 服务器 + 加密 + 工具 + 镜像仿真**（宝塔、MySQL .frm/.ibd 恢复、CDN 溯源、WebShell 流量特征、BitLocker/VeraCrypt/EFS、X-Ways/Passware、E01 挂载）→ `references/linux-and-net.md`

## 高频答题要点（直接记）

### Windows 磁盘
| 问题 | 来源 | 方法 |
|---|---|---|
| 系统版本/安装时间 | SOFTWARE 注册表 `...\CurrentVersion` | `ProductName`/`CurrentBuild`/`InstallDate`(Unix 秒) |
| 最后关机时间 | SYSTEM `...\Control\Windows\ShutdownTime` | FILETIME（`tools/ts.py`） |
| 计算机名 | SYSTEM `...\ComputerName\ComputerName` | reg query |
| 用户/SID | SAM `...\Users\Names` | reg query 或 ls Users/ |
| 已连 USB | SYSTEM `...\Enum\USBSTOR` | 子键名=序列号，`Ven_*`=厂商 |
| 浏览器历史 | Chrome/Edge `Default/History` | SQLite，WebKit 17 位微秒时间戳 |
| 程序执行痕迹 | `Windows\Prefetch\*.pf` | 解析 Prefetch |
| 回收站 | `$Recycle.Bin\<SID>\` | `$I`(元数据) + `$R`(内容) |

离线 hive 用 powershell `reg load HKLM\OFF F:\Windows\System32\config\SOFTWARE` 加载后 `reg query`，用完 `reg unload`（详见 references）。

### 内存镜像（本机已装 Volatility 3，答题走 `/skill:memory-exam`）
先看 `case/<编号>/mem/summary.md`（prep 自动跑的），没有就 `python tools/mem.py <镜像> --name <编号>`。vol3 插件：进程 `windows.pslist`/`psscan`/`pstree`，网络 `windows.netscan`，命令行 `windows.cmdline`/`cmdscan`/`consoles`，注入 `windows.malware.malfind`，注册表 `windows.registry.hivelist`/`printkey`。vol3 没有 profile（不用 imageinfo/kdbgscan），也没有剪贴板插件。

### 时间戳（优先 `python tools/ts.py <值>`，它自动判类型）
- Unix 秒(10 位)/毫秒(13 位)；Chrome/WebKit 微秒(17 位)=`ts/1e6 - 11644473600`；FILETIME(18 位)=`ts/1e7 - 11644473600`；统一转北京时间 `YYYY-MM-DD HH:MM:SS`。

### 服务器
宝塔账号 `/www/server/panel/data/userInfo.json`，端口 8888；Web 日志 `/var/log/nginx/`、`/var/log/httpd/`；SSH `/var/log/auth.log`/`secure`；计划任务 `crontab -l`、`/etc/cron*`、`systemctl`。给了 SSH 走 `ssh` MCP 跑只读命令。

### 虚拟币地址格式
BTC `1`/`3`/`bc1` 开头；ETH `0x`+40 位十六进制；TRON `T` 开头 34 位。

### 手机备份
华为 `backupinfo.ini`→`product_model`/`pwdtip`；小米 `MIbackupend.json`→`Product_model`/`IMEI`/`BackSoftVer`。

## 答题纪律
- 时间统一北京时间并保留原始时间戳；计数拆口径（真实记录/文件夹容器/已删除）；出厂预置（英文大站书签）单独说明。
- 同一事实至少两个独立来源；冲突不自动覆盖，两套都报、标待人工裁决。
- 不许心算，计数/计算用 SQL 或 python。每答一题交 WP（`python tools/wp.py add ...`）。
