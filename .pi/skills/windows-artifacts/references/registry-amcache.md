# 注册表与 Amcache 补充（regview.py 的 report 没覆盖、或容易判错的点）

部分整理自 mukul975/Anthropic-Cybersecurity-Skills（Apache-2.0）的 Amcache、注册表技能，已改正原文错误。基本键位见 `/skill:forensics-wiki` 的 `references/windows-registry.md`。

## 先把事务日志合进去（hive "脏"时）

regview 报"脏 hive"时，最新改动还在 `.LOG1/.LOG2` 里。用 regipy 合进去（只写新文件，不动原件）：
```bash
regipy-process-transaction-logs tmp/art/NTUSER.DAT -p tmp/art/NTUSER.DAT.LOG1 -s tmp/art/NTUSER.DAT.LOG2 -o tmp/art/NTUSER.rec.dat
python .pi/skills/windows-artifacts/scripts/regview.py report tmp/art/NTUSER.rec.dat
```
（regipy 的其他命令行也能用：`regipy-dump <hive> -o tmp/x.json [-p 起始键]` 导出键值（整个 SYSTEM 约 90 秒），`regipy-plugins-run <hive> -t system|software|ntuser|sam|amcache -o tmp/x.json --continue-on-error` 跑内置插件；不写 `-t` 时认不出 hive 类型就一个插件都不跑。）
多个用户的 NTUSER.DAT 要按用户分目录拷，同名文件会互相覆盖。

## 程序执行痕迹：各自能证明什么

| 痕迹 | 位置 | 能证明 | 注意 |
|---|---|---|---|
| Prefetch | `Windows\Prefetch\*.pf` | 运行过、次数、最近 8 次时间 | 服务器版默认关；`winart.py pf` |
| BAM | `SYSTEM\ControlSet00X\Services\bam\State\UserSettings\{SID}`（1809 之前没有 `State` 这一层） | 某用户运行过、最后运行时间（值数据前 8 字节 FILETIME，UTC） | 只留约一周 |
| UserAssist | `NTUSER\…\Explorer\UserAssist\{GUID}\Count` | 通过资源管理器/开始菜单启动过、次数、最后时间 | 值名 ROT13；`{CEBFF5CD-…}` 记 exe，`{F4E57C4B-…}` 记快捷方式；值数据 +4 次数、+12 获得焦点时长（毫秒）、+60 最后运行时间 |
| ShimCache | `SYSTEM\…\Control\Session Manager\AppCompatCache` | **Win10 起只证明文件存在过**，不能证明执行 | 关机时才写入；新的在前；条目以 `10ts` 开头 |
| Amcache | `Windows\appcompat\Programs\Amcache.hve` | 文件被系统登记过（存在、安装） | 单独**不能证明执行**，要和 Prefetch/BAM/UserAssist 互相印证 |
| PCA（Win11 22H2 起） | `Windows\appcompat\pca\PcaAppLaunchDic.txt`（每行"路径\|最后运行时间"，UTC）、`PcaGeneralDb0.txt` | 运行过、最后运行时间 | 文本文件，直接读；dissect：`amcache.applaunches` |

问"运行过没有""运行了几次"：先 Prefetch，再 BAM/UserAssist；Amcache、ShimCache 只做旁证，口径写清楚。

## Amcache 里有什么（regview `report` 已列出文件条目，下面是其他子键）

- `Root\InventoryApplicationFile\*`：LowerCaseLongPath、Name、Size、LinkDate（PE 编译时间）、Publisher（空 = 没签名）、ProductName、BinFileVersion、ProgramId；`FileId` 去掉开头 4 个 0 就是 SHA1。**SHA1 只对文件前 30MB 计算**，大文件和完整哈希对不上是正常的。子键 LastWrite ≈ 登记时间。
- `Root\InventoryApplication\<ProgramId>`：Name、Publisher、Version、InstallDate、RootDirPath、UninstallString（装过什么软件，卸载后可能还在）。
- `Root\InventoryDriverBinary`（驱动：DriverInBox、DriverSigned 都是 false 时要注意）、`InventoryDevicePnp`、`InventoryDeviceContainer`（接过的设备）、`InventoryApplicationShortcut`（开始菜单快捷方式）。
- Win7/8 的旧格式在 `Root\File\{卷GUID}\*`：值 15 是路径，值 101 是 SHA1。
- 可疑：没签名且路径含 `\temp\`、`\appdata\`、`\downloads\`、`\public\`、`\programdata\`；远控/隧道工具（AnyDesk、TeamViewer、ngrok、frp、Chisel、PsExec、plink、socat）。

## 容易判错的键

- **系统版本**：`SOFTWARE\Microsoft\Windows NT\CurrentVersion` 的 ProductName 在 Win11 上仍写 Windows 10，看 `CurrentBuild`：≥ 22000 是 Win11。DisplayVersion 是 22H2 这种版本号。
- **安装时间**：InstallDate（Unix 秒）在大版本升级后会被改成升级时间。最初安装时间看 `SYSTEM\Setup\Source OS (Updated on <日期>)` 下各子键的 InstallDate，取最早的；题目问"系统安装时间"时两个都报并说明。
- **网络历史**：`SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles\{GUID}`，NameType：0x47 无线、0x06 有线、0x17 移动宽带；DateCreated/DateLastConnected 是 16 字节 SYSTEMTIME，**本地时间**，不用再加 8 小时。
- **开机启动**：`…\Explorer\StartupApproved\Run`（NTUSER 和 SOFTWARE 下都有）的值首字节 02 = 启用，03 = 被用户禁用，禁用时后 8 字节是禁用时间（FILETIME）。Run 键里有、这里标 03 的程序实际不会启动。
- **最后登录用户**：`SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI` 的 LastLoggedOnUser、LastLoggedOnSAMUser。
- **用户 SID ↔ 目录**：`SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{SID}` 的 ProfileImagePath。
- **网卡**：`SYSTEM\…\Services\Tcpip\Parameters\Interfaces\{GUID}`：IPAddress 或 DhcpIPAddress、DhcpServer、DefaultGateway、DhcpNameServer；LeaseObtainedTime、LeaseTerminatesTime 是 Unix 秒。
- **用户操作**：`NTUSER\…\Explorer\` 下的 RecentDocs、TypedPaths（地址栏手输路径）、RunMRU（运行框，MRUList 给出先后）、WordWheelQuery（资源管理器搜索词，UTF-16）、ComDlg32\OpenSavePidlMRU；IE/旧 Edge 手输网址在 `Software\Microsoft\Internet Explorer\TypedURLs`，时间在 TypedURLsTime。
- **SAM 账户**（`regview report SAM` 已解）：`Users\<RID>\F` 值 +8 最后登录、+24 最后改密码、+40 最后登录失败（都是 FILETIME）、+48 RID、+56 账户标志、+64 登录失败次数、+66 登录次数；`Names\<用户名>` 默认值的"类型"就是 RID，键的 LastWrite ≈ 账户创建时间。

## 一次取多项（整机镜像）

`target-query -f userassist,shimcache,bam,runkeys,amcache.application_files,amcache.applaunches "<镜像>" | rdump -C > tmp/exec.csv`（时间是 UTC；插件名全表见 `/skill:e01-image` 的 `references/dissect-plugins.txt`）。
