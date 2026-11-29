# Windows 注册表取证速查

## 关键取证路径

| 取证项 | 注册表路径 | 值 |
|---|---|---|
| 系统安装时间 | HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion | InstallDate (Unix 秒) |
| 系统版本 | 同上 | ProductName / CurrentBuild / DisplayVersion |
| 关机时间 | HKLM\SYSTEM\ControlSet001\Control\Windows | ShutdownTime (FILETIME) |
| 计算机名 | HKLM\SYSTEM\ControlSet001\Control\ComputerName\ComputerName | ComputerName |
| 时区 | HKLM\SYSTEM\ControlSet001\Control\TimeZoneInformation | TimeZoneKeyName |
| 时区偏移 | 同上 | `Bias` / `ActiveTimeBias`，单位分钟，UTC = 本地时间 + Bias。北京、香港时间是 **−480**（注册表里显示成 0xfffffe20 或 4294966816）；480 是太平洋时间。直接看：`target-reg -k "HKLM\SYSTEM\CurrentControlSet\Control\TimeZoneInformation" "<镜像>"` |
| 本地用户列表 | HKLM\SAM\SAM\Domains\Account\Users\Names | （子键名=用户名） |
| 最后登录用户 | HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI | LastLoggedOnUser |
| U盘序列号 | HKLM\SYSTEM\ControlSet001\Enum\USBSTOR | （子键名=序列号） |
| USB 卷标 | HKLM\SOFTWARE\Microsoft\Windows Portable Devices\Devices | （子键） |
| 已安装程序路径 | HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths | （默认值） |
| 卸载程序列表 | HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall | DisplayName |
| 最近运行命令 | HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU | MRUList |
| 最近使用文件 | HKCU\Software\...\Explorer\ComDlg32\OpenSavePidlMRU | （子键） |
| 网络连接历史 | HKLM\SYSTEM\ControlSet001\Services\Tcpip\Parameters\Interfaces | DhcpIPAddress |
| WiFi 配置 | HKLM\SOFTWARE\Microsoft\WlanSvc\Interfaces | （WiFi 密码多在 ProgramData\...\Wlansvc\Profiles\*.xml） |

## 配置单元文件（离线镜像里的路径）

```
SYSTEM   → HKLM\SYSTEM   → C:\Windows\System32\config\SYSTEM
SAM      → HKLM\SAM      → C:\Windows\System32\config\SAM
SECURITY → HKLM\SECURITY → C:\Windows\System32\config\SECURITY
SOFTWARE → HKLM\SOFTWARE → C:\Windows\System32\config\SOFTWARE
NTUSER   → HKCU          → C:\Users\<用户名>\NTUSER.DAT
```

## 离线加载与查询（powershell 工具）

```powershell
reg load HKLM\OFFLINE_SOFTWARE F:\Windows\System32\config\SOFTWARE
reg load HKLM\OFFLINE_SYSTEM   F:\Windows\System32\config\SYSTEM
reg query "HKLM\OFFLINE_SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v InstallDate
reg query HKLM\OFFLINE_SYSTEM\ControlSet001\Enum\USBSTOR /s
reg query "HKLM\OFFLINE_SYSTEM\ControlSet001\Control\ComputerName\ComputerName" /v ComputerName
reg unload HKLM\OFFLINE_SOFTWARE
reg unload HKLM\OFFLINE_SYSTEM
```

## USB 设备解析

USBSTOR 路径格式：
```
HKLM\...\USBSTOR\Disk&Ven_<厂商>&Prod_<型号>&Rev_<版本>\<序列号>&0
```
- `Ven_WD`=西部数据，`Ven_Kingston`=金士顿，`Ven_SanDisk`=闪迪。
- 序列号 = 子键名 `&0` 前面的部分。
- 有的设备（常见于移动硬盘）把序列号写成十六进制编码的 ASCII：`3132333435363738&0` → `12345678`。题目示例是纯数字或字母时答解码后的值，原串写进口径。`usb.tsv` 的 `serial_ascii` 列已经解好（解出来是乱码就留空，说明本来就是十六进制序列号）。
- 时间在 `…\USBSTOR\<设备>\<序列号>\Properties\{83da6326-97a6-4088-9453-a1923f573b29}\` 下，都是 FILETIME（UTC），答题 +8。按 dissect `usb` 插件（win_facts 的 `usb.tsv` 列名）：`0064` 首次安装（first_install）、`0065` 首次接入（first_insert）、`0066` 最后接入（last_insert）、`0067` 最后拔出（last_removal）。经验判断：微软属性名依次是 InstallDate、FirstInstallDate、LastArrivalDate、LastRemovalDate；0064 和 0065 通常相同，不同时两个都报。
- 序列号的第二个字符是 `&`（如 `6&2a1b3c4d&0`）：设备没有唯一序列号，这串是 Windows 生成的，不能用来认定是同一只 U 盘（经验判断）。
- 同一只 U 盘只有一条记录，Properties 只留最新值。首次安装的佐证：`target-fs "<镜像>" cat "c:/Windows/INF/setupapi.dev.log" | grep -n -i -A3 "<序列号>"`（`Section start` 的时间是检材本地时间）。问"第 N 次接入"或接入次数要数事件日志（事件 ID 见 `/skill:windows-artifacts`），并写明口径。
- 佐证：`HKLM\SYSTEM\MountedDevices`（盘符）、`HKLM\SOFTWARE\Microsoft\Windows Portable Devices\Devices`（卷标）、`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\EMDMgmt`（卷序列号）、`HKCU\…\Explorer\MountPoints2`（哪个用户用过）。直接看键：`target-reg -k "HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR" -d 2 "<镜像>"`

## 事件日志（powershell）

```powershell
wevtutil epl "F:\Windows\System32\winevt\Logs\Security.evtx" "$env:TEMP\sec.evtx"
wevtutil gp "$env:TEMP\sec.evtx" /q:"*[System[EventID=4624]]" /e:"$env:TEMP\sec.xml"
```
常用 EventID：4624 登录成功 / 4625 登录失败 / 4634 注销 / 4720 新建账户 / 7045 新建服务。

## 快速搜索（powershell，挂载镜像后）

```powershell
Get-ChildItem "F:\Users" -Recurse -File -ErrorAction SilentlyContinue |
  Select-String -Pattern "password|pwd|flag|key|secret|token|bitlocker|recovery" -SimpleMatch |
  Select-Object Path, LineNumber, Line
Get-ChildItem "F:\Windows\Prefetch" -ErrorAction SilentlyContinue |
  Sort-Object LastWriteTime -Descending | Select-Object Name, LastWriteTime
```
