---
name: server-exam
description: Linux 服务器 / 树莓派 / Kali 镜像的答题路由：先查 linux_facts.py 的一键结果（facts.md 12 节、events.tsv、macs.tsv、files/ 原文件），再按题型取日志、历史命令、热点和 DHCP、网站、数据库、定时任务、软件安装记录，并给出登录/爆破统计、Web 日志统计、时间线拼接的命令和时区规则。题目问 Linux 主机的系统信息、用户、登录来源、执行过的命令、开了什么服务/热点、谁连过、网站和数据库内容、什么时候装了什么时使用。
---

# Linux / 树莓派 / 服务器答题路由

## 先查一键结果

`dx tools/linux_facts.py <镜像> --name <编号>`（开赛 `prep.cmd` 一般已经跑过）产出在 `case/<编号>/linux/`：

| 文件 | 内容 |
|---|---|
| `facts.md` | 12 节摘要，见下表 |
| `events.tsv` | 日志里的关键事件，三列：来源文件、行号、原文（hostapd 接入、DHCPACK、SSH 登录、sudo、校时、USB 网卡、装包…） |
| `macs.tsv` | 日志和配置里出现过的 MAC 地址及出处 |
| `user_files.tsv` | 家目录、/opt、/srv、/tmp 的文件清单（路径、大小、修改时间） |
| `boots.tsv` | 每次开机一行：最早/最晚一条日志、内核、设备型号、有没有联网校时、推算的开机时刻、时钟记录 |
| `browser_history.tsv` | Firefox / Chromium 的访问记录（时间、浏览器、网址、标题；有浏览器时才有） |
| `files/` | 从镜像拷出的原文件，路径和镜像里一致（`files/etc/...`、`files/var/log/...`、`files/root/.bash_history`、`files/journal.tsv`）；树莓派启动分区的 `config.txt`、`cmdline.txt`、首次开机配置在 `files/boot_fsN/` |

| facts.md 节 | 回答什么 |
|---|---|
| 1 系统 | 发行版和版本、内核、主机名、时区、fstab、安装时间线索；树莓派启动分区（FAT，常常没挂到 /boot 下，脚本另外找）：`config.txt`、`cmdline.txt`，以及烧录时写的首次开机配置 `firstrun.sh`、`user-data`、`network-config`、`userconf.txt`、`wpa_supplicant.conf`（主机名、用户名、口令哈希、WiFi 名和口令、时区） |
| 2 用户 | 有登录 shell 的用户、UID、家目录；shadow 里的口令算法和最后改口令的日期 |
| 3 热点、DHCP、DNS、网络配置 | hostapd（SSID、信道、密码）、dnsmasq（地址池、`address=/#/` 劫持）、接口 IP、防火墙/转发规则 |
| 4 DHCP 租约 | 谁连过这台设备开的网络：到期时间、MAC、IP、主机名 |
| 5 服务、自启动、计划任务 | 自定义 systemd 服务、rc.local、cron |
| 6 历史命令 | bash/zsh/fish/mysql/python 历史、bettercap 和 msfconsole 的历史、viminfo（编辑过哪些文件）、最近打开的文件；回收站（原路径和删除时间，设备本地时间） |
| 7 软件包与安装记录 | dpkg.log、apt history（**Start-Date 是设备本地时间**） |
| 8 网站目录、Web 配置、SSH | /var/www、nginx/apache 配置、sshd_config、authorized_keys |
| 9 用户文件清单 | 最近改动的文件；没有扩展名的抓包、SQLite 库、mitmproxy 流量、脚本按文件头认出来并拷到 `files/`（节末单列）；浏览器历史（Chromium 另有下载记录） |
| 10 日志 | wtmp（登录成功）、btmp（登录失败）、lastlog，时间是 UTC。`tools/wtmp.py` 自动认结构（含 64 位 ARM 树莓派的 400 字节记录，dissect 插件读不对），北京时间和统计：`python tools/wtmp.py <文件> --tz 8 --stats`。新版 Debian / Kali 的登录记录可能改存在 SQLite 库里（`/var/lib/wtmpdb/`、`/var/lib/lastlog/` 下的 `.db`，wtmp 里只剩开关机），有的话脚本整表列出 |
| 11 关键事件与 MAC | events.tsv、macs.tsv 的摘要；树莓派厂商前缀的 MAC（多半是这台设备自己的网卡）单列 |
| 12 时间提示 | 时区、有没有硬件时钟；「开机记录」：每次开机的最早/最晚一条、时钟记录（恢复存档时间、联网校时、时钟跳了多少）、推算的开机时刻。**答时间题前先看这一节** |

```bash
grep -n "关键词" case/<编号>/linux/facts.md | head -40
grep -a -i "accepted\|failed password" case/<编号>/linux/events.tsv | head
grep -rn -a "关键词" case/<编号>/linux/files/etc case/<编号>/linux/files/root | head
```
还缺的文件再从镜像取：`target-fs "<镜像>" ls "/var/www"`、`target-fs "<镜像>" cp "/var/lib/misc" -o tmp/x`。

## 题型 → 命令

```bash
F=case/<编号>/linux/files
# 登录：成功、失败、来源 IP 排行（auth.log 或 journal）
grep -a "Accepted" $F/var/log/auth.log* | awk '{print $(NF-3)}' | sort | uniq -c | sort -rn | head       # 成功登录的来源 IP
grep -a "Failed password" $F/var/log/auth.log* | grep -a -oE "from [0-9.]+" | sort | uniq -c | sort -rn | head   # 爆破来源
grep -a -c "Failed password" $F/var/log/auth.log                                                          # 失败次数
grep -a "sshd\|sudo\|useradd\|passwd" $F/journal.tsv | head                                               # 没有 auth.log 时看 journal

# Web 访问日志（nginx/apache combined 格式）：访问最多的 IP、URL、状态码；POST 了什么
awk '{print $1}' $F/var/log/nginx/access.log | sort | uniq -c | sort -rn | head
awk '{print $7}' $F/var/log/nginx/access.log | sort | uniq -c | sort -rn | head
awk '$6 ~ /POST/ {print $4, $1, $7, $9}' $F/var/log/nginx/access.log | head -30

# 历史命令里找关键动作
grep -n -a -E "wget|curl|scp|ssh |mysql|hostapd|dnsmasq|iptables|tcpdump|mitm|python|rm -rf|history -c" $F/root/.bash_history

# 计划任务、自启动
cat $F/etc/crontab; ls $F/etc/cron.d $F/var/spool/cron/crontabs 2>/dev/null; cat $F/etc/rc.local 2>/dev/null

# 什么时候装了什么
grep -a " install " $F/var/log/dpkg.log | grep -a -i "关键词"
```

- **数据库**：配置看 `files/etc/mysql/`；库文件在镜像的 `/var/lib/mysql/<库名>/`（`.ibd`/`.frm` 不能当文本读）。优先找导出的 `.sql`、备份、Web 程序的配置文件（库名、账号、表前缀）和 `~/.mysql_history`；需要查库内容时把情况报给人，由人用仿真或取证软件导出。SQLite 库直接 `python tools/sqlq.py`。
- **Docker**：`target-query -f docker.containers,docker.images "<镜像>"`；容器里的文件在 `/var/lib/docker/overlay2/`。
- **已删除文件（ext3/ext4）**：先 TSK `fls -r -d -o <起始扇区>` 看删了什么（`/skill:e01-image`）。要恢复内容试 extundelete，它只认单个分区：E01 先 `kali --ewf x.E01`（打印分区表），再 `kali losetup -r -f --show -o $((起始扇区*512)) /mnt/ewf/<名>/ewf1`（dd/raw 直接给文件）拿到 `/dev/loopN`，`kali extundelete /dev/loopN --restore-all -o tmp/eu`（`-o` 写相对路径，绝对路径的新目录它建不了）；用完 `kali losetup -d /dev/loopN` 再 `kali --ewf-off`。名字对不上的存成 `file.<inode号>`。实测 ext3 能恢复；新版 ext4（`kali dumpe2fs -h /dev/loopN` 的 features 有 64bit、metadata_csum）一个也恢复不出来，报 `No files were undeleted` 不等于没删过，这时内容只能 `kali photorec` 雕刻（没有文件名和时间），口径写明。
- **抓包、代理流量**：pcap 用 `/skill:pcap-exam`；mitmproxy 文件用 `python tools/flowread.py`。
- **正在运行的服务器（给了 SSH）**：用 `ssh` MCP，只跑只读命令，证据先下载到 `tmp/server/`（规则见 AGENTS.md 第五节）。
- **对外端口（容器端口 / 宿主映射 / 入口端口三选一）、PARTUUID 和 UUID、网站配置里的数据库密码和后台路径、数据库按稳定键查人、哈希前缀定加密方式、容器配置**：`references/live-server-checklist.md`。
- **宝塔、Docker、K8s、IIS/Nginx、WebShell 流量、远控工具等更细的知识**：`python tools/kb.py 关键词`（kb/ 里的取证知识库）。
- **wtmp/btmp/lastlog 细节**（`last`/`lastb` 等价用法、按用户或来源过滤、轮转的 `.1`/`.gz`、lastlog 对 passwd）、各发行版日志位置、syslog 格式陷阱（无年份、RFC3339、"message repeated"）、auth.log 正则、audit.log、持久化位置表、离线校验 dpkg 文件完整性：`references/linux-artifacts.md`。

## 时间

- syslog 类文本日志（`auth.log`、`syslog`）记的是**设备本地时间，没有年份**；journal、wtmp/btmp 是 UTC；apt history 是本地时间。先在 facts.md 第 1、12 节确认设备时区，再换算成北京时间。
- 树莓派没有硬件时钟：开机后到 NTP 校时前，日志时间停在上次关机时刻附近（fake-hwclock）。第 12 节会列出校时记录；校时前的时间要用锚点事件估偏移，并在"口径"里说明。
  - 每次开机的头几条日志从一个固定的旧时间起步（同一台设备好几次开机的「最早一条」常常只差几秒），`journalctl --list-boots` 和取证软件显示的开机时间就是它，是假的。校时服务先把时钟拨到上次存下的时间（`restored from recorded timestamp`），联网后才校准（`Initial clock synchronization`、`Synchronized to time server`）。
  - 整次开机都没联网校时（现场开热点、不接外网时常见）：这次开机的全部时间都偏慢，慢了"上次存时间到这次开机"那一段。和手机上同一件事（连上热点、打开钓鱼页）的时间对一下求出差值，口径里写明。
  - 题目问开机时间：第 12 节「开机记录」的「最早」（原始记录，取证软件显示的值）和「推算开机时刻」（最后一条日志的时间 − 已运行时长）两个都列给用户。答案行默认写原始记录；题干问"实际""真实"的开机时间才写推算的。另一个写进口径。
  - 这次开机校过时的话，校时前某条日志的真实时间 = 推算开机时刻 + 这条日志的开机后秒数。秒数这样看（把 journal 拷出来用 WSL 的 journalctl 读，已在真机镜像上验证；`--list-boots` 显示的是北京时间，标 CST）：
    ```bash
    target-fs "<镜像>" cp "/var/log/journal" -o tmp/<编号>-journal
    wsl -e journalctl --directory tmp/<编号>-journal --list-boots
    wsl -e journalctl --directory tmp/<编号>-journal -b <boot_id> -o short-monotonic --no-pager | grep -a "关键词"
    ```
    每行开头方括号里是开机后秒数，例如 `[  224.330549] … Initial clock synchronization to …`。
- 树莓派启动分区是 FAT，文件时间没有时区：树莓派自己写的（升级内核、改 config.txt）是 UTC；在电脑上烧录、插卡时写的（`System Volume Information`、烧录工具放的首次开机配置）是那台电脑的本地时间。
- 设备时区和 `/etc/localtime` 不一致时以 localtime 为准。

## 拼时间线

1. 每个来源各取"时间、来源、事件"三列，时间统一换成北京时间：`events.tsv`、wtmp、Web 日志、历史命令（有 `HISTTIMEFORMAT` 时带 `#时间戳` 行）、文件修改时间（`user_files.tsv`）。
2. 合并后按时间排序：`sort -k1,2 tmp/timeline.tsv | less`。只保留和题目有关的时间段。
3. 跨设备（手机 ↔ 树莓派 ↔ 电脑）对齐：先对时间基准，再用 MAC > BSSID > IP > 主机名 > 时间 的顺序找对应关系。
