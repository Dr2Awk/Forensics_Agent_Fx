# 时间戳换算 + Volatility 内存取证速查

## 时间戳换算

**优先用 `python tools/ts.py <值>`**（自动判秒/毫秒/微秒/Chrome/FILETIME/Mac）。公式备查：

| 类型 | 长度 | 换算 → Unix 秒 |
|---|---|---|
| Unix 秒 | 10 位 | 直接 |
| Unix 毫秒 | 13 位 | `ts/1000` |
| Chrome/WebKit 微秒 | 17 位 | `ts/1000000 - 11644473600` |
| Windows FILETIME(100ns) | 18 位 | `ts/10000000 - 11644473600` |
| HFS+/Mac 绝对时间 | — | `ts + 978307200`（取前 9 位，1904 基准另算） |
| OLE 自动化日期 | 浮点 | `datetime(1899,12,30) + days=ts` |

```python
# Chrome 17 位 → 北京时间（python）
from datetime import datetime, timezone, timedelta
utc = chrome_ts/1000000 - 11644473600
print(datetime.fromtimestamp(utc, tz=timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M:%S"))
# FILETIME 8 字节 → datetime
import struct
ft = struct.unpack("<Q", ft_bytes)[0]
print(datetime(1601,1,1) + timedelta(microseconds=ft//10))
```

## Volatility 3（本机已装，离线带符号包；完整用法见 `/skill:memory-exam`）

内存镜像先跑 `python tools/mem.py <镜像> --name <编号>`（prep 遇到内存镜像已自动跑过），结果在 `case/<编号>/mem/`。
vol3 没有 profile：网上教程里 vol2 的 `imageinfo`、`kdbgscan`、`--profile=Win7SP1x64` 都不用，`vol -f mem.raw windows.info` 按内核 PDB 自动配符号表。

### 常用插件（vol2 名字 → vol3 名字）
| 问题 | vol2 | vol3 |
|---|---|---|
| 进程列表 | pslist / psscan / pstree | windows.pslist / windows.psscan / windows.pstree |
| 网络连接 | netscan / connscan / sockets | windows.netscan / windows.netstat（connscan、sockets 只有 XP/2003 才有） |
| 命令行 | cmdline / cmdscan / consoles | windows.cmdline / windows.cmdscan / windows.consoles |
| DLL/模块 | dlllist / modscan / ldrmodules | windows.dlllist / windows.modscan / windows.malware.ldrmodules |
| 注入、镂空进程 | malfind / hollowfind | windows.malware.malfind / windows.malware.hollowprocesses |
| 注册表 | hivelist / printkey / userassist | windows.registry.hivelist / windows.registry.printkey / windows.registry.userassist |
| 文件对象、导出文件 | filescan / dumpfiles | windows.filescan / windows.dumpfiles --virtaddr 0x… |
| 导出进程 | procdump -p / memdump -p | windows.pslist --pid N --dump / windows.memmap --pid N --dump |
| 时间线 | timeliner / mftparser | timeliner / windows.mftscan.MFTScan |
| 剪贴板 | clipboard | vol3 没有 |

### 系统版本（windows.info 的 NtBuildLab、注册表 CurrentBuild）
| 构建号 | 版本 |
|---|---|
| 7601 | Win7 SP1 / Server 2008 R2 SP1 |
| 9600 | Win8.1 / Server 2012 R2 |
| 10240–19045 | Win10 1507–22H2（14393 也是 Server 2016，17763 也是 Server 2019） |
| 20348 | Server 2022 |
| 22000 / 22621 / 22631 / 26100 | Win11 21H2 / 22H2 / 23H2 / 24H2（26100 也是 Server 2025） |
