---
name: pyinstaller-reverse
description: 静态逆向 PyInstaller 打包的 Python 可执行文件（恶意样本分析/电子数据取证）。拿到可疑 exe（体积 5–15MB、怀疑 Python 打包）、要还原内部脚本与 IOC、提取 C2/User-Agent/Mutex/Base64 载荷/密钥时使用。定位 MEI cookie、解析 CArchive、解压 PYZ、反序列化主脚本常量池并反汇编。全程不执行样本，纯标准库脚本（不依赖 pefile，无 uncompyle），用 pyx 做 marshal 反序列化。
---

# PyInstaller 样本静态逆向

把 PyInstaller 打包的 exe 还原成可读 Python 逻辑与 IOC。**全程不执行样本**，只读解析，产物落隔离目录。先 `python tools/wp.py find`。

## 何时使用
- 拿到 exe，体积异常大（几 MB 以上）是打包器强信号；怀疑 Python 打包。
- 要提取 C2 地址/端口、User-Agent、Mutex、Base64 载荷、加密密钥。
- 取证场景判断样本持久化/注入/远控行为。

## 能力边界
- **有**：本技能两个纯标准库脚本（直接在文件尾 overlay 搜 cookie，无需 PE 解析）；`pyx`（Python 3.13，做 marshal 反序列化）；`tools/strs.py`；`dx tools/peinfo.py <样本>`（pefile：编译时间、PDB 路径、版本信息、导入表、overlay 大小）。
- **没有**：uncompyle/decompyle（不反编译回源码，用 `dis` 反汇编 + 常量池）。

## 工作流

### 1. 基础画像
```bash
python tools/strs.py <样本> --kind url    # 外层通常只有 loader 残留，搜不到 C2 很正常
file <样本>; ls -l <样本>                  # 体积 5–15MB + 下一步能找到 MEI cookie = PyInstaller
```
**首轮搜不到 C2/UA/Mutex 不代表没有**——都压在 CArchive/PYZ 里，必须进第 2 步。

### 2. 提取 CArchive 与 PYZ
```bash
python .pi/skills/pyinstaller-reverse/scripts/pyi_extract.py <样本.exe> <out_dir>
```
脚本：尾部搜 `MEI\x0c\x0b\x0a\x0b\x0e` cookie → 解析 `pkglen/tocoff/toclen/pyvers/pylibname` → 校验 `arc_start+tocoff+toclen==cookie_pos` → 导出 `s`(主脚本)/`m`(模块)/`b`(二进制依赖 .pyd)/`x`(数据) 条目 → 解压 PYZ 导出全部模块到 `pyz_modules/`（按体积排序列出最大模块）。输出会提示候选主脚本（非 `pyi`/`pyiboot`/`pyimod` 前缀的 `s` 条目）。

### 3. 反序列化主脚本，提取常量池
```bash
pyx .pi/skills/pyinstaller-reverse/scripts/const_extract.py <out_dir>/s__<主脚本> --dis
```
递归遍历 code object，收集字符串/bytes 常量、`co_names`（import/调用名），`dis` 反汇编还原控制流，末尾做 URL/IP/关键字 IOC 快筛。
**marshal 版本必须匹配**：cookie 的 `pyvers`（0x139=313=Python 3.13）要与跑脚本的解释器一致。本机 `pyx` 是 3.13——样本若也是 3.13 可直接反序列化；若不是，脚本自动退化为对文件做可打印字符串正则（marshal 里字符串常量是明文存放的）。

### 4. 字符串解密与配置还原
对 Base64/Hex/ROT/XOR/RC4/AES 识别并还原（XOR 爆破见 `reverse-general`）。还原 C2、端口、路径、URL、UA、Mutex、注册表键、服务名、计划任务、落盘路径。RFC 5737 保留地址（192.0.2.0/24、198.51.100.0/24、203.0.113.0/24）要提示是文档保留地址、不公网路由，多为教学/靶场样本。

### 5. 能力边界判定（关键防误报）
**最大的坑**：对全部字节码关键字扫描会因 Python 标准库自身 docstring/符号（`subprocess`/`ctypes`/`socket` 里天然有 "CreateProcess"/"WinDLL"/"Popen"）大量误报。按四层判据逐层收紧，依赖层（`.pyd` 清单）给的是"**做不到**"级别证据，最强。详表见 `references/format-notes.md`：
1. **代码层**：主脚本 `co_names` 实际 import 了什么。
2. **模块层**：PYZ 里有无非标准库的自定义模块。
3. **导入表层**：有无 `RegSetValue`/`CreateService`/`CreateMutex`/`CreateRemoteThread` 等（`dx tools/peinfo.py <样本> --imports` 看外层 loader 的导入表；Python 代码经 ctypes 调的 API 不在导入表里，要回到代码层和依赖层判断）。
4. **依赖层**：`b` 类型 `.pyd` 清单——无 `_ctypes.pyd` 则不能调 Win32 API，无 `_ssl.pyd` 则无 TLS，无 `_socket.pyd` 则网络能力存疑。
**Mutex 特判**：定义 MUTEX 常量 ≠ 创建互斥体，要确认是否引入 ctypes/kernel32 并调用 CreateMutex。

### 6. 输出
样本画像 / IOC 清单（标来源：常量池/反汇编/归档元数据）/ 还原代码 / 行为矩阵（逐项"有/无"+判据）/ 误报排除。传输层与应用层协议分开写（`socket.AF_INET+SOCK_STREAM`=TCP，不等于 HTTP）。无法确认写"证据不足"不写"不存在"。每答一题交 WP。

格式踩坑速记在 `references/format-notes.md`（cookie 结构、压缩标志是字节 `0x01`、PYZ TOC 新版是 list、条目命名前缀）。
