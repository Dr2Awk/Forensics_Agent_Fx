---
name: memory-exam
description: 内存镜像（.raw/.mem/.vmem/.dmp/.lime）取证答题：确认系统版本和采集时间、进程树和命令行、隐藏/注入进程、网络连接、注册表键、服务、导出文件、cmd/bash 历史、内存里找 URL/字符串。题目给的是内存镜像、问"某进程 PID/父进程/命令行""连了哪个 IP 端口""内存里的恶意程序""采集时间"时使用。
---

# 内存镜像取证

本机已装 Volatility 3（2.28，在 dx 里）和 Windows 符号包（官方包 + JPCERT 包，覆盖 XP 到 2024 年中左右的 Win10/11、Server），全部离线可用。

## 第一步：看现成结果

1. prep 遇到内存镜像（.vmem .mem .lime .dmp，或文件头像物理内存的 .raw/.bin）已经自动跑过 `tools/mem.py`：先读 `case/<编号>/mem/summary.md`，再 `cs 关键词` 搜同目录的 TSV（每个插件一张，第一行是列名）。
2. 没跑过就自己跑（1.5 GB 的镜像约 30 秒，8 GB 以上要几分钟）：
   ```bash
   python tools/mem.py <内存镜像> --name <编号>          # 30 个常用插件 → case/<编号>/mem/
   python tools/mem.py <内存镜像> --name <编号> --full   # 再加 handles、ldrmodules、psxview、modules、driverscan、mftscan、timeliner
   ```
3. summary.md 里有：系统版本（注册表 ProductName + build）、采集时间、开机时间、计算机名、域、时区、网卡 IP、进程树带命令行、psscan 多出来的进程、网络连接（已建立的在前、监听端口、UDP）、cmd 历史、malfind 可疑内存、Run 键、非系统目录的服务、计划任务、UserAssist，最后是**虚拟币地址**：addrscan 按字节扫整个镜像（不靠符号表，没符号表也有），明文、UTF-16、base64 编码过的都认，全部在 `mem/mem_addrs.txt`。标“只以 base64 编码出现”的地址 `cs` 搜地址本身搜不到镜像原文；挨着 Trojan:…/Ransom:… 病毒名的是 Defender 特征库载入内存后带出来的，标“只在杀毒软件特征库附近”，不是用户的（摘要里只报个数）。只重扫地址：`python tools/mem.py <镜像> --name <编号> --addrs`。
4. **时间**：mem.py 的 TSV 和摘要已换成北京时间（列名带"(北京)"）。直接用 vol 时输出是 UTC，要自己 +8。采集时间 = windows.info 的 SystemTime。

## 再跑插件

```bash
python tools/mem.py <镜像> --name <编号> --run windows.pslist --pid 1234 --dump        # 导出进程 exe → mem/out/
python tools/mem.py <镜像> --name <编号> --run windows.memmap --pid 1234 --dump        # 导出进程全部内存
grep -i 文件名 case/<编号>/mem/filescan.tsv                                            # 先拿 Offset
python tools/mem.py <镜像> --name <编号> --run windows.dumpfiles --virtaddr 0x…       # 再按偏移导出文件
python tools/mem.py <镜像> --name <编号> --run windows.registry.printkey --key "Software\Microsoft\Windows\CurrentVersion\Run"
python tools/mem.py <镜像> --name <编号> --find 关键词 [--find 词2] [--pid N]           # 按进程搜字符串（ASCII、UTF-16、GBK 一起搜）
dx tools/yarascan.py --str 关键词 <镜像>                                                # 整个镜像按物理偏移搜（不分进程）
```
`--run` 的结果另存 `mem/run_<插件>.tsv`，`--find` 的存 `mem/find_<词>.tsv`。也可以直接用 `vol`（已固定离线和符号缓存）：`vol -r csv -f <镜像> windows.netscan > tmp/net.csv`，`-o 目录` 要写在插件名前面。

| 题型 | 看哪里 |
|---|---|
| 进程、父子关系、命令行 | summary 的进程树；`pslist.tsv`、`pstree.tsv`、`psscan.tsv`、`cmdline.tsv` |
| 环境变量、用户、SID | `envars.tsv`（COMPUTERNAME、USERNAME、USERPROFILE）、`getsids.tsv`、`sessions.tsv` |
| 网络连接 | `netscan.tsv`（Proto、LocalAddr、LocalPort、ForeignAddr、ForeignPort、State、PID、Owner、Created） |
| 注入代码 | `malfind.tsv`：PAGE_EXECUTE_READWRITE + 内容以 `MZ` 开头 = 注入的 PE；`--run windows.memmap --pid N --dump` 导出 |
| 注册表 | `hivelist.tsv`；`reg_*.tsv`（Run/RunOnce、版本、计算机名、时区、网卡）；别的键 `--run windows.registry.printkey --key "…"` |
| 服务、计划任务、执行痕迹 | `svcscan.tsv`、`scheduled_tasks.tsv`、`userassist.tsv`、`shimcache.tsv`、`amcache.tsv` |
| 打开过的文件、互斥体 | `filescan.tsv`、`mutantscan.tsv`；句柄 `--full` 的 `handles.tsv` |
| cmd 历史 | `cmdscan.tsv`、`consoles.tsv`（摘要里已筛出命令行） |
| DLL | `dlllist.tsv`；隐藏模块 `--full` 的 `ldrmodules.tsv`（InLoad/InInit/InMem 有 False） |
| 账号的 NTLM 哈希、LSA 机密、域缓存凭据 | `--run windows.registry.hashdump`（本地账号）、`windows.registry.lsadump`、`windows.registry.cachedump`，各几秒。SYSTEM/SAM 蜂巢的页不在内存里时只出表头（警告 `Hbootkey is not valid`、`Unable to locate SYSTEM hive`），不等于没有账号：从磁盘镜像拷出 `SAM`、`SYSTEM` 后 `kali pypykatz registry --sam tmp/art/SAM tmp/art/SYSTEM`（每行 `用户:RID:LM哈希:NT哈希:::`）。检材里现成的 lsass 转储（.dmp）：`kali pypykatz lsa minidump x.dmp`。哈希照抄作答；要明文口令时不爆破，登记等人工 |
| Linux | `linux.pslist`、`linux.pstree`、`linux.bash`、`linux.sockstat`、`linux.ip.Addr`（要和内核完全匹配的符号表，见下） |
| 虚拟币钱包地址 | summary 最后一节、`mem_addrs.txt`（出处 @0x… 是镜像文件偏移，不分进程；要知道是哪个进程，`--find <地址>`，base64 编码存的用那段编码串搜）。网页笔记、聊天网页这类内容常以 base64 存在浏览器进程内存里，只在内存镜像里有 |

## MemProcFS 对照：`memproc`

另一套引擎，用自带的符号信息（不靠 Volatility 的符号包）。vol 的结果有疑问，或者要 vol 没有的东西（内存里残留的事件日志、DNS 缓存、NTFS 和注册表时间线、findevil）时用：
```bash
memproc <内存镜像> --name <编号>             # 取证模式，5 GB 约 30 秒 → case/<编号>/memprocfs/ 三十多张 CSV 和摘要
memproc <内存镜像> --ls /                    # 不进取证模式，1 秒：conf、forensic、misc、name、pid、registry、sys
memproc <内存镜像> --ls /name                # 进程目录（名字-PID）；/pid 下按 PID 排
memproc <内存镜像> --cat /sys/version.txt    # 读一个虚拟文件（默认打印前 200 行）；-o tmp/x 存成文件
```

| 题型 | 表（关键列） |
|---|---|
| 进程、命令行、用户 | `process.csv`（PID、PPID、User、CreateTime、ExitTime、CommandLine） |
| 网络连接、DNS 缓存 | `net.csv`（SrcAddr/SrcPort、DstAddr/DstPort、Time、Process）、`netdns.csv`（Name → Data） |
| 服务、计划任务 | `services.csv`、`tasks.csv`（TaskName、User、CommandLine、TimeLastRun） |
| 内存里残留的事件日志 | `eventlog.csv`（Log、EventID、TimeCreated）、`eventlog_data.csv`（每条事件的字段）、`eventlog_summary.csv`（各日志首末时间） |
| 内存里还能找回的文件 | `files.csv`（Path、Size）；文件本身在 `/forensic/files/ROOT/` 下，`--cat` 加 `-o` 拷出来 |
| DLL、驱动、句柄、线程 | `modules.csv`（带版本信息）、`unloaded_modules.csv`、`drivers.csv`、`devices.csv`、`handles.csv`、`threads.csv` |
| 可疑进程和内存 | `findevil.csv`（PID、Type、Description；Type 如 PE_PATCHED、HIGH_ENTROPY、PRIVATE_RWX、PE_NOLINK、PROC_USER，多数是正常程序，要结合进程判断） |
| 某天发生了什么 | `timeline_*.csv`（ntfs、registry、process、net、task、web、prefetch、eventlog 各一张） |

- **时间是 UTC**。mem.py 的 TSV 已是北京时间，两边对照时别混。
- 合在一起的 `timeline_all.csv` 默认不导（几十 MB，和各张重复），要整条时：`memproc <镜像> --cat /forensic/csv/timeline_all.csv -o tmp/timeline_all.csv`。
- 某个进程的内存转储：`memproc <镜像> --cat /name/<进程名>-<PID>/minidump/minidump.dmp -o tmp/x.dmp`，只有还在跑的用户态进程才有。**lsass 没有**：MemProcFS 出于安全考虑故意不生成，凭据走上面表里 hashdump 那一行。
- `yara.csv` 和 findevil 里的 yara 结果要接受 Elastic 许可证才有，这里没接受，是空的。

## 判断规则

- psscan 有、pslist 没有：多数只是已经退出的进程（先看 ExitTime），不要直接说"隐藏进程"。
- svchost.exe 的父进程应是 services.exe，命令行带 `-k`；lsass.exe、smss.exe 各只应有一个；csrss/lsass 父进程异常要查。
- Office（winword/excel/outlook）派生子进程、从 Temp 运行的程序、非浏览器进程连外网 80/443：都值得写进答案的依据。
- malfind 的命中很多是 .NET/JIT、杀软的正常内存；只有 MZ 头或明显 shellcode 才算强证据。

## 符号表和格式

- 本地符号包里没有这个 Windows 内核时，mem.py 会报出 PDB 名和 GUID，退出码 2。考场离线：直接走最后一节的字符串检索，答案口径写"没有符号表"。（能联网时 `--online` 只下这一个 PDB。）
- Linux 内存要用 dwarf2json 从同版本 vmlinux 生成的符号表，现场基本做不到；题目附带 .json/.json.xz 符号文件时放进 `tools/dissect-env/Lib/site-packages/volatility3/symbols/linux/` 再跑。
- 能读：raw/mem/dd、VMware .vmem（同目录的 .vmss/.vmsn 一起用）、LiME、Windows 崩溃转储（PAGEDU64）、VirtualBox ELF core。不能读：hiberfil.sys、minidump（MDMP）。

## 改正过的常见错误

1. `-o` 写在插件后面会报错，必须在前面（mem.py 的 `--run` 已自动加好）。
2. `windows.strings` 不抽字符串，它要 `--strings-file`；按进程搜字符串用 `mem.py --find`。
3. 没有 `windows.yarascan` 这个名字：按进程扫是 `windows.vadyarascan`，整个内核空间是 `yarascan.YaraScan`。`--yara-string` 只接受**一个字符串**（不是整条规则），规则文件用 `--yara-file`。
4. `windows.clipboard` 是 vol2 的插件，vol3 没有。vol2 的 `imageinfo`/`kdbgscan`/`--profile` 在 vol3 里都不存在。
5. 新名字是 `windows.malware.malfind`、`windows.malware.psxview`、`windows.registry.userassist` 这类；旧名还能用但会打印弃用警告。

## 没有符号表时（离线也能做）

```bash
dx tools/yarascan.py --str 关键词 --ctx 60 <镜像>       # ASCII/UTF-16/GBK 都搜，给物理偏移和上下文
grep -a -o -E 'https?://[[:print:]]{4,200}' <镜像> | sort | uniq -c | sort -rn | head -50   # URL 按次数
grep -a -o -E '.{0,80}关键词.{0,80}' <镜像> | head
```
UTF-16 字符串（Windows 进程里大多是这种）：
```python
import mmap, re
f = open(r'mem.raw', 'rb'); mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
for m in re.finditer(rb'(?:[ -~]\x00){6,}', mm):
    s = m.group().decode('utf-16-le')
    if '关键词' in s: print(hex(m.start()), s)
```
字符串检索只能说明"内存里出现过"，给不出属于哪个进程、什么时间；答案口径要写明。
