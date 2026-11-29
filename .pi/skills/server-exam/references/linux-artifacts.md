# Linux 痕迹速查（日志、登录记录、账户、历史命令、持久化）

部分内容整理自 mukul975/Anthropic-Cybersecurity-Skills（Apache-2.0）的三个 Linux 技能，已改正原文错误、去掉要联网或只能在运行中系统上做的步骤。

## 日志在哪

| 内容 | Debian/Ubuntu/树莓派 | RHEL/CentOS |
|---|---|---|
| 认证（ssh、sudo、su、PAM） | `/var/log/auth.log` | `/var/log/secure` |
| 系统 | `/var/log/syslog` | `/var/log/messages` |
| USB 接入、驱动 | `/var/log/kern.log`（或 syslog 里的 kernel 行） | messages |
| 登录记录（二进制） | `/var/log/wtmp`（成功）、`btmp`（失败）、`lastlog`（每人最后一次） | 同 |
| cron | syslog 里带 `CRON` 的行 | `/var/log/cron` |
| 审计 | `/var/log/audit/audit.log`（装了 auditd 才有） | 同 |
| journal | `/var/log/journal/<machine-id>/`（不落盘的在 `/run`，镜像里没有） | 同 |
| 装包 | `/var/log/dpkg.log`、`/var/log/apt/history.log`（有 Start-Date 和完整 Commandline） | `yum.log`、`dnf.log` |

轮转的旧日志 `.1`、`.2.gz` 都要看：`zgrep -a "关键词" auth.log*`。

## 日志格式的坑（答时间题、计数题前看）

1. 传统 syslog 行首 `Mar 14 10:22:33` **没有年份**，是设备本地时间。年份从 dpkg.log、apt history、文件修改时间推。
2. Ubuntu 24.04 起默认是 `2024-03-14T10:22:33.123456+08:00` 这种格式，带年份和时区；按月份缩写写的正则全部失效。
3. Debian 12 起默认不装 rsyslog，可能**没有 auth.log**，只能看 journal（linux_facts 已导出 `files/journal.tsv`，时间 UTC）。
4. rsyslog 会把重复行合并成 `message repeated N times: [ … ]`，按行数统计会少算，要把 N 加回去。
5. journal、wtmp/btmp/lastlog、audit 的时间是 UTC 时间戳；syslog 文本、apt history 是本地时间。

## 认证日志常用正则（按行匹配，两种时间格式都适用）

```text
成功登录   sshd\[\d+\]:\s+Accepted (\S+) for (\S+) from (\S+) port (\d+)
失败登录   Failed (?:password|publickey) for (?:invalid user )?(\S*) from (\S+) port (\d+)
不存在的用户 Invalid user (\S*) from (\S+)
sudo       sudo:\s+(\S+)\s*:.*COMMAND=(.*)
新建用户   useradd\[\d+\]:\s+new user: name=([^,\s]+)
```
- 原文的失败正则漏了 `for invalid user X from` 这种行，`[\d.]+` 也匹配不到 IPv6；上面的已改。
- 公钥登录的 Accepted 行带 `RSA SHA256:…` 指纹，和 `ssh-keygen -lf authorized_keys` 的输出对照，就知道用的是哪把钥匙。
- 爆破的判定口径（同一 IP 失败多少次算爆破）要在答案里写明；题目没给口径时报具体次数。

## 登录记录：`python tools/wtmp.py`

```bash
python tools/wtmp.py case/<编号>/linux/files/var/log/wtmp            # 逐条：时间、类型、用户、终端、来源、登出时间和时长
python tools/wtmp.py case/<编号>/linux/files/var/log/btmp --stats    # 失败登录按用户、按来源统计
python tools/wtmp.py --lastlog tmp/x/lastlog --passwd case/<编号>/linux/files/etc/passwd
```
- 默认北京时间，`--tz 0` 为 UTC。类型：7 登录，8 登出，2 开机（用户名 reboot），1 且用户名 shutdown 是关机；btmp 里都是类型 6（失败登录）。
- **64 位 ARM（树莓派 64 位系统）的记录是 400 字节一条**（x86 是 384），lastlog 是 296 字节（x86 是 292）。dissect 的 wtmp/btmp/lastlog 插件只认 x86 结构，在 aarch64 镜像上会解出乱码或漏记录；wtmp.py 自动判断，第一行会写用了哪种结构。
- lastlog 是稀疏文件（按 UID×记录长度定位），不要整个拷出来；`target-fs "<镜像>" cp /var/log/lastlog -o tmp/x` 之后用 `--passwd` 只读需要的 UID。
- 新发行版可能改用 SQLite：`/var/lib/wtmpdb/wtmp.db`、`/var/lib/lastlog/lastlog2.db`，用 `python tools/sqlq.py` 查。

## 账户

- `/etc/passwd` 7 段：`用户名:x:UID:GID:注释:家目录:shell`。UID 0 但名字不是 root → 后门账户；UID ≥ 1000 且 shell 不是 `nologin`/`false` → 普通交互用户；UID 1–999 却有 bash/sh → 可疑。
- `/etc/shadow` 第 3 段是最后改密码日期，单位是"距 1970-01-01 的天数"：`python -c "import datetime;print(datetime.date(1970,1,1)+datetime.timedelta(days=N))"`。
- 第 2 段 `*`、`!`、`!!` 表示没有密码或已锁定；`$6$` 是 SHA-512、`$y$` 是 yescrypt（只用来回答"哈希算法是什么"）。
- `/etc/group` 里 sudo、wheel、adm 组的成员 = 有管理权限的人。

## 历史命令

| 文件 | 格式 |
|---|---|
| `~/.bash_history` | 一行一条；设置了 HISTTIMEFORMAT 时，命令前一行是 `#1710382953`（Unix 秒，UTC），就是这条命令的执行时间 |
| `~/.zsh_history` | 扩展格式 `: 1710382953:0;命令`（开始时间:耗时;命令） |
| `~/.python_history`、`~/.mysql_history`、`~/.viminfo`、`~/.lesshst`、`~/.wget-hsts` | 解释器里敲过的语句；vim 编辑过的文件和搜索词；wget 访问过的 HSTS 主机 |

bash 默认退出时才写历史，多个终端同时开时互相覆盖；`history -c` 只清内存，文件里的旧记录可能还在。
值得关注的命令：wget、curl、scp、rsync、nc、ncat、socat、`/dev/tcp`、`python -c`、`perl -e`、base64、`chmod +x`/`+s`/`777`、useradd、passwd、crontab、`systemctl enable`、ssh-keygen、`iptables -F`、`ufw disable`、`history -c`、shred、`tar czf`、`zip -r`、`openssl enc`、gpg、以及 `/tmp/`、`/dev/shm/` 下的路径。按完整单词匹配，不要用子串（`at `、`nc ` 误报多）。

## audit.log

- `msg=audit(1710382953.123:4567)`：Unix 秒（UTC）.毫秒:事件序号；同一序号的多行属于同一事件。
- EXECVE 行的参数如果写成十六进制（`a1=2F746D70…`），用 `python -c "print(bytes.fromhex('2F746D70'))"` 还原。
- `auid` 是最初登录的那个 UID，su/sudo 之后也不变，用来追"到底是谁"；4294967295 表示未设置。

## 持久化位置

| 类别 | 位置 |
|---|---|
| cron | `/etc/crontab`、`/etc/cron.d/`、`/etc/cron.{hourly,daily,weekly,monthly}/`、`/etc/anacrontab`；用户的在 `/var/spool/cron/crontabs/<用户>`（RHEL：`/var/spool/cron/<用户>`） |
| at | `/var/spool/cron/atjobs/`（Debian）、`/var/spool/at/`（RHEL） |
| systemd | `/etc/systemd/system/*.service`、`*.timer`，用户级 `~/.config/systemd/user/`；**是否开机启用看 `/etc/systemd/system/*.wants/` 下有没有指向它的软链接**；`/usr/lib/systemd/system/` 下是软件包自带的 |
| 启动脚本 | `/etc/rc.local`、`/etc/init.d/`、`/etc/profile`、`/etc/profile.d/`、`~/.bashrc`、`~/.bash_profile`、`~/.profile` |
| 动态库预加载 | `/etc/ld.so.preload`；`grep -r LD_PRELOAD etc/` |
| SSH | `~/.ssh/authorized_keys`（注意行首的 `command="…"`、`from=` 选项）、`/etc/ssh/sshd_config` |
| 其他 | `/etc/update-motd.d/`、`/etc/udev/rules.d/`（`RUN+=`）、`~/.config/autostart/*.desktop`、`/etc/modules-load.d/`、`/lib/modules/<版本>/extra/`、`/etc/pam.d/` |

找新加的东西：比较文件修改时间和系统安装时间（facts.md 第 1 节），不要只靠 `find -newer`。

## 系统程序有没有被替换（离线版 debsums）

`/var/lib/dpkg/info/<包名>.md5sums` 里是该包每个文件的 MD5。把镜像里对应文件取出来算 MD5 比对，不一致 = 被改过（配置文件除外）。

## 导出文件到 Windows 后丢失的信息

权限位、属主、SUID 位、软链接在 NTFS 上都没了。问"哪些文件有 SUID""属主是谁"时，在 dissect 里看：`target-fs "<镜像>" stat <路径>`，不要在拷出来的文件上查。

## 常见场景

- SSH 爆破得手：大量失败之后同一 IP 出现 Accepted；接着看这个 IP 登录后的 bash_history、authorized_keys、crontab、新账户。
- Web 入侵：`/tmp`、`/dev/shm`、网站目录里新出现的脚本，www-data 用户的活动，access.log 里对应的 POST。
- 挖矿：`/tmp` 里的矿机程序、cron 定时拉起、配置里的矿池地址和钱包地址。
