---
name: nested-image
description: 镜像里套着镜像（VMware/VirtualBox 虚拟机和快照内存、安卓模拟器磁盘、WSL 的 ext4.vhdx、.vhd/.vhdx/.vmdk、.ova、加密容器）：看快照树、拷副本、先静态取证，要看运行状态时用火眼仿真或 VMware 把副本跑起来。题目问"模拟器里的 App""虚拟机快照里开着什么""WSL 里的服务""桌面上那个 .vhd 里有什么"时使用。
---

# 镜像里套着的镜像

**规矩**（AGENTS.md 第五节）：原始检材只读，只对 `tmp/nested/` 下的副本做仿真。建虚拟机、开机、回快照、关机挂起、在虚拟机里执行程序、超过 4 GB 的拷贝，都要先问用户（说清用哪个副本、做什么），用户明确同意后命令末尾加 `--user-approved`。不加只打印计划（退出码 4）；没同意就加，守卫会拦。

## 1. 先看有什么（只读，直接用）

- `case/MAP.md` 那块检材下的「⚠ 镜像里还套着镜像」。
- `python tools/emu.py nested <编号>`：按目录归组（虚拟机目录算一项），每项给出现成的 `vmx`、`copy` 命令和处理路线。
- 虚拟机：`python tools/emu.py vmx <镜像> "fsN:/…/x.vmx"`，直接读镜像里的，不用拷。列出系统、内存、磁盘链（缺哪个文件）、网卡和 MAC、共享文件夹、是否加密、快照树（名称、北京时间、有没有内存、哪个是当前）、挂起状态、锁目录（做镜像时虚拟机开着）。问快照名、快照时间、网卡模式、内存大小的题，到这一步就有答案。

## 2. 拷副本

```bash
python tools/emu.py copy <镜像> "fsN:/…/虚拟机目录/" --dir --name <编号>-<名>   # 虚拟机要整个目录：.vmx、.vmdk 链、.vmsd/.vmsn/.vmem
python tools/emu.py copy <镜像> "fsN:/…/x.vhdx" --name <编号>                  # 单个盘
python tools/emu.py copy <检材文件>                                             # 检材本身就是 .vhd/.vmdk/.ova
python tools/emu.py unpack tmp/nested/<…>/x.ova                                # .ova 是 tar
```

- 还要拷的合计 ≤4 GB 直接拷，更大的先问用户。
- 每次最多跑 9 分钟，没拷完就再跑同一条命令（`.part` 续传）。
- SHA-256 和原修改时间记在目标目录的 `_来源.tsv`。
- Clonezilla 镜像目录：`python tools/emu.py cz-info --src <目录>` 看有几块盘。转 E01 用 `emu.py cz-convert`，要先问。

## 3. 先静态：大多数题到这里就够

| 套着的东西 | 怎么查 |
|---|---|
| 虚拟机（.vmx + .vmdk 链） | `dx tools/fslist.py tmp/nested/<子目录>/<x>.vmx --name <编号>-vm`：dissect 顺着差异盘读到当前状态。之后 `cs`、`win_facts.py`、`linux_facts.py` 照常用 |
| 快照或挂起时的内存（.vmem；同名 .vmsn/.vmss 留在旁边） | `python tools/mem.py tmp/nested/<子目录>/<x>.vmem --name <编号>-mem`：当时的进程、命令行、网络连接（`/skill:memory-exam`） |
| 安卓模拟器磁盘（.vmdk/.vdi/.qcow2/.img；模拟器导出的 .ova 先 unpack） | 火眼仿真不支持安卓，只做静态：`dx tools/fslist.py tmp/nested/<…>/<数据盘> --name <编号>-模拟器`。App 数据在 `/data/data/<包名>/`，照片在 `/data/media/0/`，再按 `/skill:phone-exam` 查 |
| WSL / Docker 的 ext4.vhdx | `dx tools/fslist.py tmp/nested/<编号>/ext4.vhdx --name <编号>-wsl`（`/skill:server-exam`）；case/ 下已有这块盘就不用再拷 |
| .vhd/.vhdx/.vmdk 认不出文件系统 | 多半是 BitLocker / LUKS / VeraCrypt。fslist 给它列清单时头部标 🔒 的是 BitLocker/LUKS：口令或恢复密钥在别的题里找，找到后 `dx tools/volkey.py add "<值>" --where "<出处>" --image <编号>-子名` 自己只读解开。VeraCrypt 请用户在取证软件里解密挂载。不爆破 |

## 4. 要看运行状态才仿真（每一步都先问用户）

**拷来的 VMware 虚拟机（有快照或挂起）用 VMware 直接开：**

```bash
python tools/emu.py start tmp/nested/<子目录>/<x>.vmx --snapshot "<快照名>"     # 先不带参数：打印计划 → 告诉用户 → 同意后加 --user-approved
```

开机前，emu.py 会自动对副本做这些事：

- 备份 `.vmx.orig`，日志、`.nvram`、`.vmsd` 备份到 `_开机前的原文件/`（VMware 开机会轮换 `vmware.log`、删掉最旧的；要看原来的日志看这里）；
- 网卡改仅主机（`--net none` 是不连网，`--net keep` 是保持原样，后者只在用户明确要求时用）；
- 关掉共享文件夹和 USB 自动连接，保留 UUID 和 MAC，断开缺失的光盘；
- 第一次开机前拍快照 `pi-as-copied`，以后用 `--snapshot pi-as-copied` 就能回到拷来时的样子。

回到一个有内存的快照，看到的就是拍快照那一刻的画面：开着的窗口、已登录的 App、没保存的文档。加密的虚拟机要请用户自己在 VMware 里输密码。窗口里点了“关闭客户机”或 `emu.py stop` 之后，这次运行的内存就没了；要再看那一刻，重新 `start --snapshot "<快照名>"`（会丢掉上次开机后的改动；拷来时的状态一直在 `pi-as-copied` 里）。

**磁盘镜像里的 Windows / Linux / macOS 系统盘（.E01/.vmdk/.vhd/.vhdx/.dd）用火眼仿真建虚拟机：**

```bash
python tools/emu.py create --image tmp/nested/<…>/<系统盘> [--image <数据盘>]   # 同样先看计划、问用户，再加 --user-approved
```

- 前提：火眼仿真已用管理员身份打开（否则退出码 3），本机装了 VMware。
- 火眼仿真只读挂载副本，改动只写进差异盘。默认两张仅主机网卡，虚拟机放在 `tmp/nested/vm/<名>/`。
- 拷来的 VMware 虚拟机也能交给火眼仿真冷启动：`--image` 给 `emu.py vmx` 显示的“当前差异盘”（`-00000N.vmdk`），火眼仿真会顺着差异盘链读到基础盘。
- 退出码 10：在系统盘里找到了 Windows 明文密码（空密码也会停）。输出里列出账户和密码，记进 WP（可能就是答案）。然后问用户选 keep、reset 还是 skip，再加 `--account-action <选的> --user-approved` 重跑。密码为空或已知时建议 keep：不改虚拟机里的 SAM，也不改启动逻辑。
- 建得慢时看进度：`python tools/emu.py log --wait 300`。

**整块电脑镜像已在美亚案件里**（不是套在里面的那种）：也可以用美亚 MCP 的 `start_computer_image_emulation_task` 直接仿真，没有分区表、没有引导分区的卷镜像也能用。做法见 `/skill:myos-mcp`，同样先问用户。本机美亚仿真目前没有授权（报“无效授权”），补上授权之前走火眼仿真。

## 5. 在仿真里取证

- **看画面**：VMware 窗口就是虚拟机屏幕。请用户看，或请用户截图存到 `tmp/nested/<子目录>/screens/`，再用 `ocr` MCP 的 `ocr_image` 识别。
- **进去执行命令**：
  1. 查 IP：火眼仿真建的用 `python tools/emu.py ip --vm-id N`，其他用 `--vmx <x.vmx>`。
  2. 请用户把 IP 和账户加进 `ssh` MCP（`open-config-ui`）。火眼仿真建的 Windows 虚拟机默认开了 OpenSSH，端口 22。
  3. 用 `execute-command` 只跑只读命令：`tasklist`、`netstat -ano`、`ipconfig /all`、`reg query`、`dir`。
  4. 取出的文件用 `download` 放到 `tmp/nested/<子目录>/from-guest/`。
- **有客机账户密码时**，可以直接用 VMware 的只读命令：`vmrun -T ws -gu <用户> -gp <密码> listProcessesInGuest <x.vmx>`、`captureScreen <x.vmx> <宿主机上的.png>`、`copyFileFromGuestToHost`。`runProgramInGuest` 这类会在虚拟机里执行程序的命令，要先问用户。
- **要那一刻的内存**：`python tools/emu.py stop <x.vmx> --suspend`（先问），挂起后生成新的 .vmem，再交给 `mem.py`。
- **关机**：`python tools/emu.py stop <x.vmx>`；没装 VMware Tools 的加 `--hard`。

## 注意

- 开过机的系统，时间戳、日志、最近使用记录都变了。时间类和“最后一次…”类答案以第 3 步的静态副本为准。仿真只用来看静态看不出的东西：登录后的界面、开着的窗口、自动登录的 App、浏览器保存的会话、解密挂载后的内容。
- 别让虚拟机上外网，证据里的程序可能同步、自毁或通知嫌疑人。保持仅主机网卡；用户明确要求才用 `--net keep` 或 `--nic nat`。
- 守卫的一次同意只放行一条命令，原样重跑可以。换副本、换快照、换操作，要再问一次。
- 不要直接调 `bootmagix-cli create`、`vmrun start` 或 `vmrun revertToSnapshot`，守卫会拦，统一走 emu.py。
- `python tools/emu.py status`：火眼仿真和 VMware 在不在、`tmp/nested/` 占了多少、还剩多少空间。`vms`：列出虚拟机。
