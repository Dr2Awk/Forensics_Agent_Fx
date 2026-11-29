---
name: android-sqlcipher
description: Android APK 里 SQLCipher / WCDB 加密 SQLite 库的识别、密钥重建与离线解密。当拿到 APK（或反编译结果）加上从 /data/data/<包名>/databases/ 提取的、库头不是明文 SQLite 的 .db/.sqlite 文件，需要定位密钥派生逻辑、还原口令模板、确定 KDF/HMAC/迭代/页大小参数并把库解成明文来统计聊天/账户/消息时使用。覆盖 SQLCipher 直连、腾讯 WCDB/WCDB2、Room+WCDBOpenHelperFactory 三种常见封装；密钥在 native .so / Keystore 里，或为 Realm/自研加密时不适用。
---

# Android SQLCipher / WCDB 加密库解密

**先试自动通道**：`python tools/appcrypt.py auto <检材名>`（或 `key <包名> --db <库名>` → `db <库> --keyfile …`）。它反编译引用 SQLCipher 的 dex，抓 Helper 子类里写死的字符串密钥（⭐ 标最可能，即库名同类里的字段），用 `kali sqlcipher` compat 4→3 自动解，导明文副本 + 文本转储到 `case/<编号>/appcrypt/`。**密钥是 App 写死的单个字符串常量时，它直接搞定，不用本技能**。本技能用于它解不开的：口令是**动态拼接**的（prefs/账号 ID/设备标识拼出来）、WCDB 的 `CipherVersion` 枚举不可信要逐页 HMAC 验参数、密钥在 **native .so / Keystore** 里、或页大小/KDF 非默认。shared_prefs 里 Hawk/Conceal 存的启动密码用 `appcrypt hawk`，不在本技能。

两段式方法：**静态定位密钥 → 动态验证参数**。核心教训：**WCDB 的 `CipherVersion` 枚举不可信**，源码写 `version4` 的库现实中常按 SQLCipher v3 默认参数（SHA1/64000）才打开。最终一定用"真正读第 1 页并校验 HMAC"来确认，不靠源码枚举下结论。

## 何时用（三者都满足）
- 有 APK 或其解码产物；
- 有至少一个加密 SQLite（库头前 16 字节不是 `SQLite format 3\0`，用 `bash -c 'xxd -l16 <库>'` 看）；
- 目标是**解密**，不只是判断引擎。

先用 `bash -c 'xxd -l16 <库>'`：开头是 `53 51 4c 69 74 65 ...`（"SQLite format 3"）= 明文，直接 `python tools\sqlq.py`，不走本技能。

## 一、静态定位（Stage A）

本机没有 apktool、没有 sqlcipher3（Python 库）；jadx 和 sqlcipher 的命令行在 Kali 里（`kali jadx`、`kali sqlcipher`，见第二节末尾）。先用这些：

1. **加固判断**：`python tools\apkpack.py <apk>`。命中 360/乐固/梆梆/爱加密等，且只有一个很小的 classes.dex → 是壳，dex 基本是空的，先脱壳（本技能不适用，见第 7 节）。
2. **包名 / Application 类 / 权限**：jadx MCP（属 `jadx` 服务）`load_apk(apk路径)` → 等 `index_status` 就绪 → `get_android_manifest`。Application 类名像 `*SecApplication`/`*StubApp`/`*StubShell` = 加固壳。
3. **定位密钥代码**：jadx `search_string_constants` / `search_in_code` 搜 `setCipherKey`、`passphrase`、`SQLiteCipherSpec`、`setSQLCipherVersion`、`setPageSize`、`setKDFIteration`、`WCDBOpenHelperFactory`、`sqlite3_key`；命中后 `get_class_source` 看实现。
   - 不想用 jadx 时，可从 APK 里 `bash -c 'unzip -o <apk> classes*.dex -d <目录>'`，再 `python tools\strs.py <目录>\classes.dex --grep "setCipherKey|passphrase|SQLiteCipher"` 粗扫（字符串能穿过多数混淆）。

### 每个库要采集四件事
| 事实 | 在哪看 |
|---|---|
| 口令**模板** | `setCipherKey()`/`passphrase()` 往回追的 `append()`/`concat()`/`format()`/`getBytes()` 链 |
| 口令**动态参数** | SharedPreferences、账号 SDK getter、设备标识、运行时计算 |
| `CipherVersion` 枚举 | `setSQLCipherVersion(... .ordinal())` |
| `pageSize`/`kdfIter` 常量 | `static final int` 字段 |

### 口令还原
没有通用口令分类，照这个过程走：从调用 `setCipherKey`/`passphrase` 处往回追字符串/字节链 → 标出动态输入（prefs、账号 ID、设备标识）→ 用 `shared_prefs/*.xml` 把动态值解析成具体值 → 拼成完整口令。库文件名常含账号/设备标识（如 `<前缀>_<id>.db`），prefs 丢失时文件名就是线索。
在 shared_prefs 里找 uid/sec_uid/token：`bash -c 'grep -rniE "uid|sec_uid|user_id|account|device|imei" <shared_prefs目录>'`。

## 二、动态验证与解密（Stage B）

脚本（必须用 **pyx**，纯 cryptography 实现，不依赖 sqlcipher CLI）：
```
pyx scripts\sqlcipher_dump.py info    <库>                 # 看盐、给下一步建议
pyx scripts\sqlcipher_dump.py verify  <库> <口令>          # 不带参数=自动走参数梯子
pyx scripts\sqlcipher_dump.py decrypt <库> <口令> <明文.db> --page-size 4096 --kdf-iter 64000 --cipher sha1
```
- 口令是 64 位十六进制主密钥（`PRAGMA key="x'...'"`）时加 `--raw-key`。
- `verify` 判据 = **第 1 页 HMAC 校验通过**，错 key / 错参数必 FAIL，没有"差不多对"。先 `verify` 找对参数，再 `decrypt`（`decrypt` 第 1 页不过会拒绝导出，避免伪明文）。
- 解出后：`python tools\sqlq.py <明文.db> --tables`，再带 WHERE/LIMIT 查。

### 参数梯子（verify 不带参数时按序自动试，命中即停）
1. `--page-size 4096 --cipher sha1`（compat3，**WCDB 封装最常见**）
2. `--page-size 4096 --kdf-iter 256000 --cipher sha512 --compat 4`（SQLCipher 4 默认）
3. `--page-size 1024 --cipher sha1`（SQLCipher 3 原生默认）
4. 仍失败：库可能无逐页 HMAC（加 `--no-hmac`）、页大小 8192、或 kdf/hmac 算法不同组合，手动试。

参考参数档见 `references/profiles.md`。

### 用 Kali 的 sqlcipher 交叉核对（可选）
`kali sqlcipher <库> "PRAGMA key='<口令>'; PRAGMA cipher_compatibility=3; SELECT count(*) FROM sqlite_master;"`（一行写完，没有交互输入；SQLCipher 4 的库去掉 compatibility 那句；64 位十六进制主密钥写 `PRAGMA key="x'…'"`）。导出明文副本：把 SELECT 换成 `ATTACH DATABASE 'tmp/x_plain.db' AS p KEY ''; SELECT sqlcipher_export('p'); DETACH DATABASE p;`。口令只用材料里的或逆向出来的，一次一个，不写循环（守卫会拦）。

## 三、解密后的合理性核对（Stage C）
1. 读一张非空表真实一行（`SELECT * FROM <表> LIMIT 1`），后续页 HMAC 问题会在这暴露，不只在第 1 页。
2. 带上 `-wal`/`-shm`：`tools\sqlq.py` 会自动把 `-wal/-shm` 一起拷；少了 `-wal` 会漏最新写入。
3. 账号 id 交叉核对：库文件名、prefs、逆向出的账号 SDK key 三处是否一致，不一致说明多账号。
4. 改口令一个字节再 `verify` 应变 FAIL，排除"碰巧解开"的假阳性。

## 四、常见坑
| 现象 | 多半原因 | 处置 |
|---|---|---|
| 到处 `hmac check failed` / verify 全 FAIL | KDF/HMAC 算法或 key 错 | 走梯子，compat3↔compat4、sha1↔sha512 都试 |
| decrypt 后 sqlq 报 "file is not a database/malformed" | 页大小或 cipher 参数错，不是方法错 | 回 `verify` 换 `--page-size`/`--cipher` 找对再 decrypt |
| 源码声明 version4 却要 compat3 才开 | WCDB 枚举不等于 SQLCipher 版本 | 以 verify 实测为准，报告写"声明版本 vs 实际生效" |
| 模板对、换个库就失败 | 口令含该库独有的 uid/sec_uid/文件名 | 重查模板是否嵌账号/文件名 |
| 右参数但 SELECT 0 行 | WAL 未并入 | 确认拷了 `-wal`（sqlq 自动拷） |

## 五、不适用（需换手段）
- **密钥在 native `.so`（JNI）或 Android Keystore/TEE 生成**：静态拿不到口令。本机没有 frida/IDA，需动态 hook `sqlite3_key`/`setCipherKey` 时，请用户到 QikoAgent 的 APK 动态分析环境做，或提供运行时抓到的 key 再回本技能 `--raw-key` 解密。
- **非 SQLCipher 加密**（Realm、自研 AES/ChaCha20）：看文件头魔数几秒排除，不走本技能。
- **仍在加固壳内**（Application 是壳类、dex 近空）：先脱壳。本机无脱壳工具，交 QikoAgent。

## 文件
- `scripts/sqlcipher_dump.py` — 校验/解密/自检（pyx）。开工前 `pyx scripts\sqlcipher_dump.py self-test`。
- `references/profiles.md` — 参数参考档与排错表。
