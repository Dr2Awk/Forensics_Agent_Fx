---
name: windows-artifacts
description: Windows 单个痕迹文件的离线解析（纯标准库脚本，默认按北京时间输出）：注册表 hive（SYSTEM/SOFTWARE/SAM/NTUSER.DAT/UsrClass.dat/Amcache.hve）、事件日志 .evtx（按事件 ID/字段过滤和统计）、Prefetch(.pf)、快捷方式(.lnk)、回收站 $I。win_facts.py 和 dissect 插件的结果不够细、要核对某个值、或手里只有导出的单个文件时使用。题目问主机名、时区、最后关机时间、网卡 IP、USB 首次/最后接入、盘符映射、登录/爆破/服务安装/日志清除事件、程序运行次数和时间、最近打开的文件、回收站原路径时使用。
---

# Windows 痕迹文件解析（regview / evtx_query / winart）

先看 `case/<编号>/win/facts.md`（`win_facts.py` 的结果）。那里没有、或者要核对时，再用这三个脚本。三个脚本都**默认输出北京时间**（`--tz 8`；要 UTC 加 `--tz 0`），只读。

## 第一步：把文件从镜像里取出来

```bash
target-fs "<镜像>" cp "c:/Windows/System32/config/SYSTEM"   -o tmp/art
target-fs "<镜像>" cp "c:/Windows/System32/config/SOFTWARE" -o tmp/art
target-fs "<镜像>" cp "c:/Users/<用户>/NTUSER.DAT"          -o tmp/art
target-fs "<镜像>" cp "c:/Windows/System32/winevt/Logs/Security.evtx" -o tmp/art
target-fs "<镜像>" cp "c:/Windows/Prefetch"                 -o tmp/art/pf      # 目录会被摊平到输出目录
target-fs "<镜像>" cp "c:/Users/<用户>/AppData/Roaming/Microsoft/Windows/Recent" -o tmp/art/recent
```
镜像已经挂成盘符时直接给路径即可。

## 注册表：`regview.py`

```bash
S=.pi/skills/windows-artifacts/scripts
python $S/regview.py report tmp/art/SYSTEM          # 自动认 hive 类型，一次列出常考项
python $S/regview.py report tmp/art/SOFTWARE
python $S/regview.py report tmp/art/NTUSER.DAT
python $S/regview.py ls   tmp/art/SYSTEM "HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR" --depth 2
python $S/regview.py get  tmp/art/SOFTWARE "Microsoft\Windows NT\CurrentVersion" InstallDate
python $S/regview.py find tmp/art/NTUSER.DAT "关键词或正则" --max 50
```

| 题目问 | hive | report 里的位置 / 键 |
|---|---|---|
| 主机名、时区、最后关机时间 | SYSTEM | `ComputerName`、`TimeZoneKeyName`、`ActiveTimeBias`、`ShutdownTime`（Bias 的方向：UTC = 本地 + Bias，北京/香港是 −480，见 `/skill:forensics-wiki` 的 `references/windows-registry.md`） |
| 网卡 IP、网关、DHCP 服务器、租约时间 | SYSTEM | `Tcpip\Parameters\Interfaces\{GUID}` |
| USB 存储设备、序列号、首次安装/最后接入 | SYSTEM | `Enum\USBSTOR`（时间看 Properties，键 LastWrite 只作参考；0064–0067 的含义和佐证位置见 `/skill:forensics-wiki` 的 `references/windows-registry.md`「USB 设备解析」） |
| 盘符 ↔ 分区/设备 | SYSTEM | `MountedDevices` |
| 系统版本、安装时间、注册用户、产品 ID | SOFTWARE | `Microsoft\Windows NT\CurrentVersion` |
| 装过的软件、开机启动 | SOFTWARE | `...\Uninstall`、`...\Run` |
| 连过的网络（SSID、首次/最后连接、网关 MAC） | SOFTWARE | `...\NetworkList\Profiles`、`Signatures\Unmanaged`（**DateCreated/DateLastConnected 是本地时间的 SYSTEMTIME，不是 UTC**） |
| 最近文档、运行框、打开保存对话框、UserAssist（程序运行次数，键名 ROT13） | NTUSER.DAT | report 会解好 |
| ShellBags（访问过的文件夹） | UsrClass.dat | report |

坑：
- `CurrentControlSet` 在离线 hive 里不存在，脚本按 `Select\Current` 自动换成 `ControlSet00N`。手写路径时可以照写 CurrentControlSet。
- report 开头提示"脏 hive"时，`.LOG1/.LOG2` 里的最新改动没合并，个别值可能偏旧：把同目录的 `.LOG1`、`.LOG2` 一起取出来，用 dissect（`target-query -f <插件>` 或 `win_facts.py`）的结果核对，两个不一致就都报。
- 中文值：dissect 环境已装中文补丁；regview 是独立实现，不受影响。
- 另一套对照：`kali regripper -r tmp/art/NTUSER.DAT -p userassist`（`-l` 列插件，`-a` 全跑；输出时间是 UTC）。本地账号的 NT 哈希：`kali pypykatz registry --sam tmp/art/SAM tmp/art/SYSTEM`（照抄作答，不爆破）。

## SRUM、WebCache、卷影副本（Kali）

- `kali esedbexport -t tmp/srum tmp/art/SRUDB.dat` → `tmp/srum.export/` 每张表一个文本文件（SRUDB.dat 在 `Windows/System32/sru/`；WebCacheV01.dat、Windows.edb 也这样导）。win_facts.py 已经解好的 `sru.*.tsv` 先看那里。
- 卷影副本有几个、什么时候建的：`kali vshadowinfo -o <分区起始字节> <raw>`。E01 先 `kali --ewf x.E01`（打印分区表，起始扇区 × 512 = 字节偏移），再给 `/mnt/ewf/<名>/ewf1`，用完 `kali --ewf-off`。

## 事件日志：`evtx_query.py`

```bash
python $S/evtx_query.py tmp/art/Security.evtx --stats                       # 先看有哪些事件 ID、各多少条
python $S/evtx_query.py tmp/art/Security.evtx --id 4624 --where LogonType=10 --fields TargetUserName,IpAddress
python $S/evtx_query.py tmp/art/Security.evtx --id 4625 --count-by IpAddress # 登录失败按来源统计
python $S/evtx_query.py tmp/art/System.evtx --id 7045 --start "2025-09-01 00:00:00" --end "2025-09-02 00:00:00"
python $S/evtx_query.py tmp/art/Security.evtx --id 4688 --grep "powershell|certutil" --csv tmp/4688.csv
```
- `--start/--end` 和输出都是北京时间。中文用户名或路径乱码时加 `--engine ps`。
- 常考事件 ID：
  | ID | 含义 | 日志 |
  |---|---|---|
  | 4624 / 4625 / 4634 / 4647 | 登录成功 / 失败 / 注销 / 用户主动注销 | Security |
  | 4648 | 用显式凭据登录（runas、映射网络驱动器） | Security |
  | 4672 | 特权登录 | Security |
  | 4688 | 进程创建（要开了审计才有） | Security |
  | 4720 / 4722 / 4724 / 4726 / 4732 | 建用户 / 启用 / 重置密码 / 删用户 / 加入本地组 | Security |
  | 1102 / 104 | 安全日志被清除 / 其他日志被清除 | Security / System |
  | 7045 / 7036 | 安装新服务 / 服务状态变化 | System |
  | 6005 / 6006 / 6008 / 41 / 1074 | 日志服务启动（开机）/ 停止（关机）/ 异常关机 / 意外断电重启 / 用户发起关机重启 | System |
  | 1149、21 / 24 / 25 | 远程桌面：通过认证；会话登录 / 断开 / 重连 | TerminalServices-RemoteConnectionManager、-LocalSessionManager |
  | 2003 / 2100 / 2102 | USB 设备装载 / 卸除 | Microsoft-Windows-DriverFrameworks-UserMode/Operational |
  | 8001 / 8003、11001 | 连上 / 断开 WLAN；有线网络接入 | WLAN-AutoConfig/Operational、Wired-AutoConfig |
- LogonType：2 本机交互，3 网络（共享、爆破常见），5 服务，7 解锁，10 远程桌面，11 缓存凭据。
- 计数题先 `--stats` 或 `--count-by`，再说明口径（是否只算某个 LogonType、是否去掉机器账户 `$`）。

### 一整个日志目录先过一遍：hayabusa、chainsaw

```bash
target-fs "<镜像>" cp "c:/Windows/System32/winevt/Logs" -o tmp/art/evtx     # 先把整个 Logs 目录拷出来
hayabusa logon-summary -d tmp/art/evtx                         # 各账号、来源 IP 的成功/失败登录次数和首末次时间
hayabusa dfir-timeline -d tmp/art/evtx -o tmp/hb.csv           # Sigma 规则命中的时间线（级别、规则名、详情）
hayabusa logon-summary -f "<x.E01>" --e01                      # 不拷：直接扫单个 E01 里的全部 evtx（-d 加 --e01 是放镜像的目录）
chainsaw hunt tmp/art/evtx --csv -o tmp/cs                     # 按类别出表：登录爆破、RDP、新装服务、清日志、建账户……
chainsaw search -t 'Event.System.EventID: =4624' tmp/art/evtx  # 按字段筛原始事件
```
- 直接扫 E01 时镜像里个别目录读不了会报 `[ERROR]`，退出码 1，结果照常可用。
- 时间：hayabusa 和 chainsaw hunt 是北京时间（+08:00）；chainsaw search 打印的原始事件里 `SystemTime` 是 UTC。
- 它们给的是规则命中，适合看"发生过什么、从什么时候开始"；"多少次"仍用上面的 `--count-by` 数，口径写清过滤条件。`hayabusa update-rules` 要联网，不用（规则随包带着）。

## Prefetch / LNK / 回收站：`winart.py`

```bash
python $S/winart.py pf  tmp/art/pf --grep VERACRYPT          # 程序名、完整路径、运行次数、最近 8 次运行时间、所在卷序列号
python $S/winart.py lnk tmp/art/recent --grep 关键词         # 目标路径、参数、目标文件 MAC 时间、卷序列号、机器名、网卡 MAC
python $S/winart.py rb  "<$Recycle.Bin 下某个 SID 目录>"     # 原路径、删除时间、原大小
```
- Prefetch：Win10 以后一个 .pf 最多记 8 次运行时间；"运行次数"是系统记录值；同名程序在不同路径会有多个 .pf。服务器版 Windows 默认不开 Prefetch。
- LNK 里的三个时间是**目标文件**的时间。LNK 文件自己的创建时间 ≈ 第一次打开目标，修改时间 ≈ 最后一次打开。
- 回收站：`$I` 记原路径和删除时间，同名 `$R` 是内容。格式化过的盘上的旧回收站用 `dx tools/mft_carve.py`。

## 和其他来源对不上时

各种执行痕迹分别能证明什么（Amcache、ShimCache 单独不能证明运行过）、Win11 的 PCA 运行记录、Amcache 其他子键、系统版本/最初安装时间/StartupApproved 等易错键、把 .LOG1/.LOG2 合进 hive 的方法：`references/registry-amcache.md`。

dissect 插件（`target-query -f prefetch|userassist|usb|evtx|...`）、`win_facts.py`、这里的脚本、MYOS 结果库是四个独立来源。数对不上就把各自的数和口径都列出来，不要挑一个。时间先确认各自的时区：dissect 是 UTC，这里是北京时间，NetworkList 是当地时间，本机 powershell 显示的是北京时间（系统时区 UTC+8）。
