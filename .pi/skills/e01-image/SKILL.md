---
name: e01-image
description: 计算机磁盘镜像（E01/Ex01、dd/raw/img、VMDK、VHD/VHDX）的打开与分析，按活儿挑工具：要把检材挂成盘符交给超级取证大师、Autopsy 等图形化工具或资源管理器，用 WSL2+ewfmount（tools/mount-e01.ps1）；要快速看清检材、写脚本批量提取注册表和日志、在大镜像上反复跑同一个分析，用 dissect（target-info/target-query/target-fs，覆盖系统信息、用户、事件日志、MFT/已删除文件、浏览器、Prefetch、Amcache、USB、服务、计划任务、Linux 日志与历史命令、网站日志、Docker 等）。拿到计算机镜像时使用。
---

# 磁盘镜像打开与分析（dissect / WSL 挂载）

来源：小谢取证《AI取证实战第32期：解析E01镜像文件的两种方式对比》，已在本机装好并实测。

## 怎么选（文章原则：按活儿挑工具，两个都留着——挂载交给 WSL，深挖交给 dissect）

开局第一步统一先 `target-info "<镜像>"` 看清检材，然后：

| 要做的事 | 用哪条路 |
|---|---|
| 想把检材**挂成一个盘符**，交给超级取证大师、Autopsy 这类图形化工具，或在资源管理器里翻 | **WSL2 + ewfmount**：`tools/mount-e01.ps1`（它天生就是干这个的） |
| 想**快速看清检材里有什么**、**写脚本批量提取注册表和日志**、**在大镜像上反复跑同一个分析** | **dissect**（速度和可编程性都不在一个量级，作者实测快 5–10 倍） |
| 两类活儿都有 | 两个一起用：盘符给图形化工具，深挖交给 dissect |
| 已删除文件 | NTFS：dissect 走 MFT（`deleted.py`，快约 5 倍）或 TSK。**FAT/exFAT（U 盘、SD 卡）只用 TSK + `mft_carve.py`**，见下面"U 盘 / SD 卡" |
| 一键提取 Windows 事实（网络、软件、USB、执行痕迹、浏览器扩展、文档清单） | `dx tools/win_facts.py "<镜像>" --name <编号>` |
| 一键提取 Linux/树莓派事实（热点/DHCP 配置、租约、日志事件、历史命令、网站目录） | `dx tools/linux_facts.py "<镜像>" --name <编号>` |

补充：
- 两条路都是只读，不会改动镜像；
- 分段镜像（.E01 .E02 …）只给第一个 `.E01`；
- VMDK、VHD 只能走 dissect；
- 软 RAID、LVM、Btrfs、XFS 不用挂载：dissect 自带这些卷和文件系统的支持，多块成员盘写成 `target-info "盘1.img+盘2.img"`（没在 RAID/LVM 镜像上实测）。本机 WSL 没有 LVM 工具和 cryptsetup；
- 案件已在超级取证大师或火眼里解析好时，结构化结果可以直接查：火眼的已收割到 `case/火眼/`（`cs` 能搜），美亚用 `/skill:myos-mcp`。
- 单个文件不用写 dissect 脚本：`dx tools/fslist.py cat <镜像> "fs1:/路径"` 直接看，`… cp … -o tmp/` 拷出来（路径照抄 `case/<编号>/files.tsv`）。

## 一、dissect：快速看清、批量提取、反复分析

命令（bash 和 PowerShell 都能直接用）：

```bash
target-info "<镜像>"                                     # 一屏看完：系统、主机名、版本、IP、用户、分区
dx .pi/skills/e01-image/scripts/overview.py "<镜像>"     # 同上，中文输出；加 --json 输出 JSON
target-query -f hostname,version,ips,install_date "<镜像>"
target-query -f users "<镜像>" | rdump -C > tmp/users.csv          # 任何插件结果都能这样导出 CSV
target-fs "<镜像>" ls "c:/Users"                        # 列目录（Windows 路径写 c:/...，Linux 写 /...）
target-fs "<镜像>" cat "c:/Users/xx/Desktop/a.txt"       # 读文件
target-fs "<镜像>" cp "c:/Users/xx/Desktop" -o tmp/out  # 复制出来再用 sqlq.py 等工具分析
dx tools/fslist.py where "<镜像>" "fs1:/路径"          # 文件在盘上的位置：每段簇号、分区内/整盘扇区、起止扇区（NTFS/ext/FAT/exFAT）
```

常用插件（`target-query -f <插件>`；全部插件见 `references/dissect-plugins.txt`，用 grep 按关键词查）：

- **Windows**：`evtx`、`prefetch`、`amcache.applications`、`shimcache`、`userassist`、`shellbags`、`lnk`、`jumplist.automatic_destination`、`recyclebin`、`runkeys`、`services`、`tasks`、`usb`、`sru.application`、`browser.history`/`browser.downloads`、`defender.evtx`、`anydesk.logs`、`teamviewer.incoming`、`mft.timeline`
- **Linux / 服务器**：`users`、`bashhistory`、`authlog`、`wtmp`、`btmp`、`lastlog`、`syslog`、`cronjobs`、`services`、`ssh.authorized_keys`、`ssh.known_hosts`、`webserver.access`、`nginx.access`、`apache.access`、`docker.containers`、`docker.images`、`journal`、`dpkg.log`、`dpkg.status`、`apt.logs`、`network.interfaces`、`iptables`、`timezone`

本技能的脚本（都用 `dx` 运行，它是装了 dissect 的 Python）：

```bash
dx .pi/skills/e01-image/scripts/overview.py "<镜像>"
dx .pi/skills/e01-image/scripts/deleted.py  "<镜像>" [--grep 关键词] [--out tmp/deleted.csv]   # NTFS 已删除文件，按 MFT 编号去重
dx .pi/skills/e01-image/scripts/logons.py   "<镜像>" [--ids 4624,4625] [--out tmp/logons.csv]  # 安全日志登录/账户事件 + 统计
```

Python 里直接用（`dx -c "..."` 或写成脚本）：

```python
from dissect.target import Target
t = Target.open(r"D:/case/x.E01")
t.hostname, t.version, t.ips, t.install_date
for u in t.users(): print(u.name, u.sid)
for ev in t.evtx(): ...                           # 事件日志记录：ev.EventID、ev.Channel、ev.ts、ev.TargetUserName …
t.fs.path("c:/Users/xx/NTUSER.DAT").read_bytes()  # 读任意文件
```

### dissect 的坑（文章实测 + 本机实测）

1. **不要用 `rglob` 逐个 `stat` 全盘文件**：14 万个文件要跑将近 10 分钟。全盘文件清单走 MFT：`target-query -f mft.timeline` 或 `deleted.py`，百万级记录一两分钟。
2. `mft.records` 对同一个文件按时间戳类型输出多条，统计文件数要按 `segment` 去重（`deleted.py` 已处理）。
3. 时间一律是 UTC。题目要北京时间时用 `python tools/ts.py` 换算，不要心算。
4. dissect 解析事件日志比 python-evtx 能多解出损坏或残缺的记录。数量和其他工具对不上时，两个数都报，说明各自的口径。
5. BitLocker 分区（分区头带 `-FVE-FS-` 签名）和 LUKS 分区没有钥匙就读不了：files.tsv 头部标 🔒 的就是。材料里找到恢复密钥、口令或 .BEK 文件后，`dx tools/volkey.py add "<值>" --where "<出处>" --image <编号>` 只读解开，卷里的文件并进 files.tsv（fsN，标 🔓），之后 target-query、target-fs、fslist、win_facts 打开这块镜像都自动解锁，不用再给密钥。不要自己写 `keychain.register_*` 脚本，也不要往 target-query 传 `-K`。
6. **不要猜 dissect 的内部属性名。** 练习时一题连撞二十多次 AttributeError，全是猜出来的属性：
   - `FatFilesystem.bootrecord/.fat/.label`、`Dirent.name/.entry`
   - `EwfContainer.open/.fs/.sync`、`Volume.open`、`t.physical_disks`
   - `fsutil.open_file`、`Target.from_disks`、`stat_result.created`

   重跑时它又去翻 `dissect/fat/fat.py` 源码、自己写了 6 个 FAT 雕刻脚本，15 分钟没做完。U 盘这类活儿 TSK 一条命令就有。

   只用下面这些确认过的接口。别的需求用现成工具（target-query 插件、`tools/*_facts.py`、TSK），不要往底层挖。
   ```python
   t = Target.open(r"<镜像>")                 # E01/raw/vmdk 都行
   t.volumes          # 分区：v.name v.size v.offset
   t.filesystems      # 文件系统：fs.__type__（"ntfs"/"fat"/"ext"…），fs.path("/")
   p = t.fs.path("sysvol/Users")              # Windows 系统盘 = sysvol（也可 "c:/Users"）；Linux 用 "/etc"
   p.iterdir(); p.exists(); p.is_dir(); p.read_bytes(); p.read_text("utf-8", errors="replace")
   p.stat().st_size / .st_mtime（Unix 秒，UTC）；p.lstat()
   for k in t.registry.keys(r"HKLM\SOFTWARE\..."):   # 键可能在多个 hive 里出现，所以是复数
       k.subkeys(); k.values()（v.name, v.value）; k.ts（最后写入 UTC）
   rec._asdict()     # 插件记录转 dict；插件带参数：t.prefetch(compact=True)
   ```
7. 中文注册表字符串：dissect 原版会把 `网络` 解成 `Q\x7fÜ~`、`微信` 解成 `®_áO`。dissect 环境里已经装了启动补丁 `dissect_cjk_fix`（`dx`、`target-*` 自动生效）。如果又看到这种乱码，先报给人，不要当成真实值。
8. dissect 的 `lnk` 插件会全盘 rglob，碰到坏 MFT 会整体失败（BrokenMftError）。只看最近文件时，`win_facts.py` 只扫 Recent/桌面，不受影响。
9. **dissect `prefetch` 插件的 `runcount`（运行次数）在新版 Win10/11 上是错的**：字段偏移差 8 字节，实测 156 个 .pf 里 153 个读错（VeraCrypt 实际 5 次读成 3 次，很多读成 0）。运行次数题只用这两个来源：`case/<编号>/win/prefetch.tsv` 的 `runcount` 列（`win_facts.py` 已按 .pf 文件内的值更正，dissect 原值留在 `runcount_dissect` 列），或 `python .pi/skills/windows-artifacts/scripts/winart.py pf <.pf 或目录>`。时间戳（`ts`、`previousruns`）没有问题。

## U 盘 / SD 卡（FAT、exFAT，或分区表不明）

WSL 里的 The Sleuth Kit **直接读 E01**（也读 raw/dd/vmdk/vhd），不用挂载，不用先导出 raw。路径换成 WSL 写法：`A:/检材-U盘/U.E01` → `/mnt/a/检材-U盘/U.E01`（盘符小写）。已实测，每条不到 1 秒：
```bash
wsl -e mmls "/mnt/a/<路径>/U.E01"                              # 分区表：记下数据分区的 Start（扇区）
wsl -e fsstat -o <Start> "/mnt/a/<路径>/U.E01" | grep -a "Volume Label" | iconv -f GBK -t UTF-8   # 卷标（中文是 GBK）
wsl -e fsstat -o <Start> "/mnt/a/<路径>/U.E01" | head -30      # 文件系统类型、卷序列号、簇大小
wsl -e fls -r -p -o <Start> "/mnt/a/<路径>/U.E01"              # 全部文件（带 inode）；加 -d 只看已删除
wsl -e icat -o <Start> "/mnt/a/<路径>/U.E01" <inode> > tmp/恢复的文件   # 取文件内容（含已删除）
dx tools/mft_carve.py "A:/<路径>/U.E01" --name <编号>          # 格式化前的旧 NTFS：文件树、回收站原路径和删除时间、旧卷标
```
- 在 pi 的 bash 里 `wsl` 是 `tools/bin/wsl` 包装：Git Bash 会把 `/mnt/...` 参数改写成 `D:/Forensics/tools/PortableGit/mnt/...`，包装只对 wsl 关掉这个改写。报 "No such file" 且路径里出现 PortableGit，就是没走包装。
- **卷标**：Windows 显示的是根目录里的卷标项，引导扇区里常是 `NO NAME`。两个都报，以根目录卷标项为准。fsstat/fls 打出来的中文卷标是 GBK 原始字节（看着像 `�¼Ӿ�`），按上面用 `iconv -f GBK -t UTF-8` 转。
- **已删除文件分两层，都要看**：
  1. 当前文件系统：`fls -r -d -p`。`$OrphanFiles` 下名字全是 `^`（控制字符）、时间是 1980/2006、大小 0、没有扇区的条目，是孤儿扫描的误报，不算已删除文件。
  2. 格式化前的旧文件系统：U 盘常被"快速格式化"（NTFS → FAT32），旧 MFT 还躺在空闲区里。**空闲区里看到 UTF-16 文件名、`$RECYCLE.BIN`、`$MFT`、`temp_xx.tmp` 这类字样，就是旧 MFT 残留，不是"文件内容噪声"**，跑 `mft_carve.py`。回收站 `$I` 记录给出原路径、原大小、删除时间（UTC）。
- 作答时写清口径：哪些来自当前 FAT 目录项，哪些来自格式化前的 NTFS 残留（格式化时间 = 旧 `$MFT` 创建时间之后）。
- 别自己写 FAT/NTFS 解析脚本：TSK + mft_carve 覆盖了常见题。确实要看原始字节时，用 `wsl -e blkcat -o <Start> "/mnt/..." <簇号>` 或 `xxd`。
- Linux 镜像（ext4）同样能用 TSK 查 inode 和四个时间：
  ```bash
  wsl -e ifind -o <Start> -n "etc/hostapd/hostapd.conf" "/mnt/<…>/pi.img"   # 路径 → inode
  wsl -e istat -o <Start> "/mnt/<…>/pi.img" <inode>                         # Accessed、File Modified、Inode Modified（ctime）、File Created（crtime）
  target-fs "<镜像>" stat "/etc/hostapd/hostapd.conf"                        # 同一组时间，UTC
  ```
  TSK 的时间：pi 的 bash 里已固定为北京时间（行尾标 `(CST)`）；输出里看到 PST/PDT/-0800 说明没走 bash（例如用了 powershell 工具），这时加 `env TZ=Asia/Shanghai`（`wsl -e env TZ=Asia/Shanghai istat …`）。
- ctime 晚于 mtime 只说明元数据后来变过（chmod、mv、解包、装包都会），是线索，不能直接写"被篡改"。
- `tsk_recover` 默认只导出未分配（已删除）的文件；`-e` 才是全部，`-a` 只导出现存文件；`-d` 是起始目录的 inode。

## 二、WSL2 + ewfmount：挂成盘符给图形化工具

WSL 的 Ubuntu 里已装好 ewf-tools、sleuthkit、ntfs-3g。

**挂成 Windows 盘符**（给超级取证大师、Autopsy、资源管理器用）：

```bash
powershell -ExecutionPolicy Bypass -File tools/mount-e01.ps1 -Image "D:/case/x.E01"   # 报出每个分区分到的盘符（只读）
powershell -ExecutionPolicy Bypass -File tools/mount-e01.ps1 -Status
powershell -ExecutionPolicy Bypass -File tools/mount-e01.ps1 -Unmount                  # 用完一定要卸载
```

脚本的做法：WSL 里逐个分区只读挂载，把 `\\wsl.localhost\Ubuntu` 映射成一个网络盘，再用 `subst` 给每个分区一个独立盘符。

**直接在 WSL 里操作**（TSK 找回已删除文件内容等）：

```bash
wsl -d Ubuntu -u root -- bash /mnt/d/Forensics/tools/wsl-e01.sh mount   "D:/case/x.E01"   # 自动 mmls 并逐个分区只读挂载
wsl -d Ubuntu -u root -- bash /mnt/d/Forensics/tools/wsl-e01.sh status
wsl -d Ubuntu -u root -- bash /mnt/d/Forensics/tools/wsl-e01.sh deleted "D:/case/x.E01"   # fls -r -d -p：已删除文件和 inode
wsl -d Ubuntu -u root -- icat -o <分区起始扇区> /mnt/ewf/<镜像名>/raw/ewf1 <inode> > tmp/恢复的文件
wsl -d Ubuntu -u root -- bash /mnt/d/Forensics/tools/wsl-e01.sh umount            # 用完一定要卸载
```

- 挂载点是 `/mnt/ewf/<镜像名>/p<编号>`，编号沿用 mmls 输出的编号。Windows 侧可以直接读 `\\wsl.localhost\Ubuntu\mnt\ewf\<镜像名>\p<编号>\...`。
- 文章里的三个坑脚本都处理了：
  - 扇区号前导零会被 shell 当成八进制，脚本按十进制换算；
  - ntfs-3g 的 offset 参数在虚拟盘上不生效，脚本改用只读 loop 设备；
  - 同一个 ewf1 不能直接挂两个分区，脚本给每个分区单独建 loop 设备。
- 这条路要经过 WSL 的 9P 协议，读取速度只有 dissect 的十分之一左右。大量读取文件时优先用 dissect。
- 电脑重启或执行 `wsl --shutdown` 后挂载会消失，重新 `mount` 即可。

## 时间线、按文件头尾恢复

本机没装 plaso 和 PhotoRec。拼时间线（target-query + rdump 选来源、统一时区、MACB、timestomp 判断）和"元数据没了、按文件头尾切"的特征表与脚本：`references/timeline-carving.md`。

## 交答案

照 `forensics-exam` 的格式写"答案 / 依据 / 口径"。依据里写清镜像路径、插件名或脚本命令、记录条数。每题交 WP：`python tools/wp.py add ...`。
