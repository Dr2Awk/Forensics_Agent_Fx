# Linux 服务器 + 加密 + 工具 + 镜像仿真速查

## 宝塔面板
```
默认端口 8888；面板配置 /www/server/panel/data/userInfo.json；命令 bt
站点配置 /www/server/panel/vhost/nginx/  和  /apache/
MySQL 配置 /www/server/mysql/my.cnf
```
给了 SSH 走 `ssh` MCP 跑只读命令：`cat /www/server/panel/data/userInfo.json`。

## MySQL 恢复（仅 .frm + .ibd）
```sql
CREATE DATABASE target_db;
-- 用原 .frm 建同名同结构表
ALTER TABLE t DISCARD TABLESPACE;
-- 复制 .ibd 到数据库目录
ALTER TABLE t IMPORT TABLESPACE;
```

## CDN 真实 IP（概念，考场离线多靠镜像/日志）
历史 DNS 解析、SSL 证书透明度(crt.sh)、邮件头源 IP、子域名、网站日志里的源站回连。离线时优先从镜像的 Nginx/Apache 配置与日志、`/etc/hosts`、应用配置找源站。

## WebShell 流量特征
| 工具 | 特征 |
|---|---|
| 蚁剑 AntSword | `?xxx=` 参数，Base64，`@ini_set` |
| 冰蝎 Behinder | AES 加密 payload，`Accept: application/octet-stream` |
| 哥斯拉 Godzilla | 自定义加密，Cookie 携带密钥 |
| 菜刀 Cknife | 明文，`&z0=` 等参数 |
用 `tshark -r x.pcap -Y http` 看请求；follow stream 用 `tshark -z follow,tcp,ascii,<stream>`。

## Windows 加密取证
- **EFS**：用户证书加密，重装前须导出证书(.cer)；`certmgr.msc` → 个人 → 加密文件系统。
- **BitLocker 恢复密钥位置**：微软账户(onedrive.live.com/recoverykey)、AD、打印/保存的 .txt/.pdf、内存镜像(Volatility `bitlocker`)、Passware。格式 `XXXXXX-...`(8 组 6 位)。
- **VeraCrypt**：扩展名 `.hc`/`.tc`/无，文件头无魔数像随机数据；密钥可在内存镜像搜。本机无 Passware，优先找内存密钥/密码提示/配置。

## 取证工具（本机未装，知识参考）
- **X-Ways**：New Case → Add Evidence(E01/DD) → Refine Snapshot → File Filter → Search → Registry Report → Event List → Export。
- **Passware Kit**：全盘加密(BitLocker/VeraCrypt/LUKS/FileVault2)、压缩包、Office/PDF/WPS、系统密码；拖入→选类型→字典/掩码→GPU 破解。已知格式造字典：
```python
with open("dict.txt","w") as f:
    for i in range(10000): f.write(f"Pgs{i:04d}d3j\n")
```

## 镜像仿真（本机无 qemu-img/ewftools，知识参考）
- FTK Imager → Image Mounting 挂 E01。
- `qemu-img convert -f raw -O vmdk src.dd out.vmdk`；`ewfmount src.E01 /mnt/ewf/`。
- VMware 报"物理磁盘已被使用"：用 ewfmount + vmdk 描述文件(`RW <扇区数> FLAT "/mnt/ewf/ewf1" 0`)，别直挂物理盘。
- 考场有 MYOS：镜像优先交超级取证大师加载解析（走 `myos-mcp`），不要手工仿真。

## Linux 命令易混项（理论题）
| 一对 | 区别 |
|---|---|
| `>` / `>>` | 覆盖 / 追加 |
| `grep -E` / `egrep` | 等价（扩展正则） |
| `find` / `locate` | 实时遍历 / 查预建数据库（可能过时） |
| `ps` / `top` | 快照 / 动态刷新 |
| `df` / `du` | 文件系统占用 / 目录或文件占用 |
| 硬链接 / 软链接 | 同一 inode、不能跨分区 / 独立文件、存的是路径 |
| `chmod 755` / `chmod +x` | 精确设全部权限位 / 只加执行位 |
| `/etc/passwd` / `/etc/shadow` | 账号公开信息、所有人可读 / 只有 root 可读 |

## Python 取证片段
```python
# 二进制里搜 ASCII+Unicode 字符串（无 strings 时）——也可直接用 tools/strs.py
import re
def search_strings(data, n=4):
    out = [m.group().decode("ascii","replace") for m in re.finditer(rb"[\x20-\x7e]{%d,}"%n, data)]
    out += [m.group().decode("utf-16-le","replace") for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}"%n, data)]
    return out
```
