---
name: reverse-general
description: 通用逆向与数据还原方法论。涉及二进制静态分析、加解密算法还原、硬编码密钥/密钥派生定位、私有日志/数据格式解析、协议还原、GPS 轨迹坐标纠偏与可视化，或"逆向、反编译、字符串提取、加密算法定位、日志解析、数据恢复、轨迹可视化"类请求时使用。配 tools/strs.py 与本技能 scripts/wgs2gcj.py。APK 走 apk-static，PyInstaller 走 pyinstaller-reverse，加密压缩包/文档走 office-password。
---

# 通用逆向分析

六阶段：**侦查 → 静态分析 → 算法还原 → 解密 → 数据解析 → 可视化**。先 `python tools/wp.py find <关键词>`。

## 能力边界
- **有**：bash（`file`/`xxd`/`od`/`grep`/`sed`/`awk`/`openssl`/`unzip`/`perl`）、`tools/strs.py`（ASCII+UTF16LE 字符串与 IOC）、`pyx`（numpy/pandas/PIL/cv2/cryptography）、`python`（stdlib + marshal/zlib）。
- **有 IDA Pro 9.5（无界面）**：`python tools/ida.py <文件> <命令>`，PE/ELF/so/Mach-O、x86/x64/ARM/ARM64/MIPS 都能反编译成 C 伪代码。第一次分析几秒到几分钟，之后每条命令约 1 秒。样本会先拷到 cache/ida/，检材原件不动。
- **认算法**：`python tools/cryptoscan.py <文件|apk|反编译目录>`（不用 IDA，纯 Python）或 `ida.py <文件> crypto`（多给"哪个函数用它"）：S 盒、哈希初值、TEA delta、ChaCha 常量、换表 Base64、RSA 密钥 blob/PEM、SM2/SM3/SM4、secp256k1。
- **复现算法**：`pyx` 的 cryptography 50（AES、ChaCha20、SM4、SM3；Blowfish、RC4（ARC4）、3DES 在 `cryptography.hazmat.decrepit.ciphers.algorithms`），或 `dx` 的 pycryptodome（`from Crypto.Cipher import AES, DES, DES3, Blowfish, ARC4, ChaCha20, Salsa20`）。TEA/XTEA/RC4 的纯 Python 写法见 `references/crypto-and-parsing.md`。
- **Kali 里有（加 `kali` 前缀，2026-11-20）**：`kali strings -n 8 x.bin`、`kali binwalk x.bin`（内嵌文件，`-e -C tmp/bw` 解出）、`kali radare2 -q -c 'iI;iz' x.elf`、`kali upx -d -o tmp/x_unp.exe tmp/x.exe`（只脱拷贝，原件不动）、`kali jadx -d tmp/jx x.apk`。
- **.NET 程序**（peinfo 显示 .NET / CLR）：`dnspy x.exe -o tmp/dn_x` 反编译成 C# 工程，`-t 命名空间.类名` 只出一个类；IDA 对 .NET 只能看 IL。
- **没有**：Ghidra 不接（IDA 够用）、pyzipper。

## IDA 用法（二进制题先走这里）
```bash
python tools/ida.py s.exe info              # 架构/编译器/段熵(>7.2 疑似加壳)/导入DLL/主函数位置；.NET、加壳会提示
python tools/ida.py s.exe find "password"   # 一步到位：含该文本的字符串 → 引用它的函数 → 直接给伪代码
python tools/ida.py s.exe main              # main/WinMain/DllMain/JNI_OnLoad/main.main 反编译
python tools/ida.py s.exe strings http      # 字符串过滤，每条带“谁引用它”
python tools/ida.py s.exe imports crypt     # 按关键词看导入（crypt/http/socket/reg/file），带调用者
python tools/ida.py s.exe decomp sub_401000 # 伪代码；名字可写一部分；--full 不折叠变量声明
python tools/ida.py s.exe xrefs 0x403010    # 谁引用了这个地址/函数/字符串
python tools/ida.py s.exe callees main      # 这个函数调用了谁（看流程）；callers 反过来
python tools/ida.py s.exe crypto            # 认加密/哈希/编码算法，列出用到这些常量的函数（再 decomp）
python tools/ida.py s.exe bytes 0x403010 64 # 看常量表/密钥/S 盒
python tools/ida.py s.exe py "print(hex(idc.get_qword(0x403010)))"   # 兜底 IDAPython
```
- 题目问"程序连哪个 IP/域名/端口"→ `strings` 过滤 `http`/`.`/数字，再 `find` 看拼接逻辑（端口常是 `htons(0x1F90)` 这种立即数，换算十进制）。
- 问"加密算法/密钥/IV"→ 先 `crypto`（常量 → 函数），再 `imports crypt`（CryptEncrypt/BCrypt*/EVP_*）、`strings AES`；decomp 用到的函数，伪代码里抄密钥、IV、模式、轮数，Python 复现后**解一个真文件验证**。常量对照、模式和填充的判断、"没有常量时"怎么认：`references/crypto-and-parsing.md`。
- 问"编译时间/语言/壳"→ `info`；Go 程序函数名带 `main_`，Rust 带 `core::`，PyInstaller 的 exe 里有 `_MEIPASS`/`PYZ` 字符串（转 pyinstaller-reverse）。
- `.NET` 程序 IDA 只能看类名方法名，不出 C# 源码；`strings`、`funcs` 照样能用。
- 安卓 so：先从 APK 里解出 `lib/arm64-v8a/*.so` 到 case/ 再分析；`JNI_OnLoad`、`Java_包名_类名_方法名` 是入口。
- 不要同时对同一个样本跑多条 ida.py（共用一个数据库，会排队）。

## 阶段一 · 侦查
- 先榨文件名：时间戳、时区、设备号(IMEI 末 6 位)、版本号、`_1`/`old` 旧版本后缀（常是弱算法）常藏在名里，记下来交叉验证。
- `file <f>`、`xxd <f> | head`、`python tools/strs.py <f>` 定类型与明显线索。
- 加密压缩包识别转 `office-password`（其 `scripts/zip_tool.py inspect`）。

## 阶段二 · 静态分析
- 字符串：`python tools/strs.py <f> --kind url|ip|email|domain|key`，或 `--grep "AES|Cipher|SecretKey|HMAC|generatePwd|deriveKey|getPassword"`。
- 二进制结构：`xxd`/`od -A x -t x1z` 看文件头、魔数、节区、偏移；`grep -aboE` 定位签名偏移。
- 加密原语关键词与常见混淆模式见 `references/crypto-and-parsing.md`。

## 阶段三 · 算法还原（核心）
把目标方法**逐字**翻译成 Python，用 `pyx`（`from cryptography.hazmat.primitives.ciphers import Cipher`）复现：
1. 固定 IV/盐/常量**原样照抄**，不要"修正"看似 bug 的逻辑（如 `yyyyddMM` 日在月前常是故意的）。
2. 字符串编码、字节序、补位方式必须一致。
3. 第一次失败先**交换参数顺序**（`yyyyddMM`↔`yyyyMMdd`）。
4. **先验证再下结论**：端到端解出至少 1 个文件并报告字节数，再宣布成功。
派生逻辑模板（设备号+时间戳派生 AES 密钥等）见 `references/crypto-and-parsing.md`。

## 阶段四 · 解密
- 弱加密压缩包（ZipCrypto/伪加密）→ `office-password/scripts/zip_tool.py`。
- AES-256 压缩包：暴力不可行，**必须还原密钥派生算法**。候选口令来源优先级：文件名解析出的设备号/时间戳/版本号组合 → 案件数据里已恢复的密码/密钥 → 应用名+数字变体 → 通用弱口令。
- 自定义 XOR/RC4/AES：定位加解密函数，复现后批量处理；保留输入/输出/密钥/偏移/模式/填充。

## 阶段五 · 数据解析
- 每类日志采样 50+ 行，识别时间戳格式（设备日志常缺年份，从文件名/构建日期推断）。
- 按事件类型建正则，锚定最独特字符串；数值用 `([\-\d.]+)` 兼容负数小数。
- 多监听器常在同一毫秒重复记录，按 `(ts, key, value)` 去重。
- 结构化输出 `{ts, key, value, label, file}`（JSON）。通用正则目录见 `references/crypto-and-parsing.md`。

## 阶段六 · 可视化（轨迹）
- **原始安卓 GPS = WGS-84**，直接画在高德/腾讯（GCJ-02）瓦片上偏移约 300–500 米，务必转换：
```bash
python .pi/skills/reverse-general/scripts/wgs2gcj.py conv <lat> <lon>
python .pi/skills/reverse-general/scripts/wgs2gcj.py batch in.json out.json   # [{lat,lon,...}]
python .pi/skills/reverse-general/scripts/wgs2gcj.py js                        # 输出可嵌 HTML 的 JS 版
```
- 产出独立 HTML（无服务端依赖），提供"纠偏/原始"切换开关让用户核对对齐。

## 输出标准
先验证再宣告；报计数（"117/117 解压成功"）；给证据（产生密码的精确方法名/行号/输入参数）。每答一题交 WP。
