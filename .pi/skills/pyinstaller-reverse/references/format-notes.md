# PyInstaller 格式要点与踩坑

## cookie 结构（文件尾部 overlay）

```
magic[8]    = 'MEI\x0c\x0b\x0a\x0b\x0e'
pkglen[4]   = 整个 package 长度（大端 uint32）
tocoff[4]   = TOC 偏移
toclen[4]   = TOC 长度
pyvers[4]   = 解释器版本（0x139 = 313 = Python 3.13）
pylibname[64]
```
共 88 字节。`arc_start = cookie_pos + 88 - pkglen`；校验 `arc_start + tocoff + toclen == cookie_pos`（必须严格相等）。

## 五个踩坑

1. **TOC 偏移与条目 pos 都是相对 arc_start 的**，不是文件绝对偏移。
2. **条目压缩标志是字节 `0x01`，不是字符 `'1'`**。写成 `if flag == b"1"` 会静默跳过解压，得到仍是 zlib 数据（头 `78 da`），反序列化必然失败。本技能脚本用 `flag == 1`。
3. **PYZ 的 TOC 在 PyInstaller 6.x / Python 3.13 下是 list，不是 dict**：`[(name,(typ,pos,length)),...]`。老版本是 dict。脚本两种都兼容。
4. **CArchive 里 `s`/`m` 条目是裸 marshal，跳过 0 字节**；只有从 PYZ 取出的模块才可能带 16 字节 pyc 头。`const_extract.py` 依次尝试 skip 16/0/12/8。
5. **条目命名**：`pyimod0*_`、`pyiboot0*`、`pyi_rth_*` 是 PyInstaller 框架自身代码，与样本无关。真正的样本主脚本通常是唯一不带这些前缀的 `s` 条目。

## 四层能力判据与 .pyd 清单

PyInstaller 样本的能力边界由打包进 CArchive 的 `.pyd`（`b` 类型条目）决定——这是"做不到"级别证据，强于代码层的"没写"。

| 缺失的 `.pyd` | 不可能具备的能力 |
|---|---|
| 无 `_ctypes.pyd` | 无法调用任何 Win32 API（注册表、服务、计划任务、CreateMutex 全部不可达） |
| 无 pywin32 二进制（`pywintypes`/`win32api`/`win32service`/`win32task`） | 无 Windows 系统管理能力 |
| 无 `_ssl.pyd` | 无 TLS 加密通信（只能明文） |
| 无 `_hashlib.pyd` | 无哈希/加密能力 |
| 无 `_socket.pyd` | 网络能力存疑 |

**陷阱**：CArchive 里出现 `pyimod03_ctypes`、`pyimod04_pywin32` **不代表**具备对应能力——它们只是 PyInstaller 的 hook 框架纯 Python 代码，没有配套二进制即能力不可用。用 `pyi_extract.py` 的 `_toc.txt` 看有没有真正的 `.pyd`（`b` 条目）。

## 导入表误判提醒
- `IsDebuggerPresent` 常是 Python 运行时与 CRT 的常规导入，**不等于**反分析。
- `CreateProcessW`/`CreateFileW`/`WriteFile` 是 `os`/`subprocess` 标准库所需，主脚本未必调用。
- 主 exe 通常**不静态链接 `WS2_32`**，网络能力由 `_socket.pyd` 运行时加载——导入表查不到网络 API 不代表无网络通信。
