# SQLCipher / WCDB 参数参考档

密码学固定：AES-256-CBC。差异在页大小、KDF 迭代、KDF/HMAC 哈希。`sqlcipher_dump.py` 的保留区（每页尾部 IV+HMAC，向上取整到 16 的倍数）由 `--cipher` 自动算：sha1/sha256 → 48，sha512 → 80，`--no-hmac` → 16。

| 档位 | page | kdf_iter | KDF | HMAC | 脚本参数 |
|---|---|---|---|---|---|
| SQLCipher v3 默认 | 1024 | 64000 | PBKDF2-HMAC-SHA1 | HMAC-SHA1 | `--page-size 1024 --cipher sha1` |
| SQLCipher v4 默认 | 4096 | 256000 | PBKDF2-HMAC-SHA512 | HMAC-SHA512 | `--compat 4`（= page 4096 / iter 256000 / sha512） |
| WCDB version3（典型） | 4096 | 64000 | PBKDF2-HMAC-SHA1 | HMAC-SHA1 | `--page-size 4096 --cipher sha1` |
| WCDB version4（典型） | 4096 | 64000 | PBKDF2-HMAC-SHA1 | HMAC-SHA1 | `--page-size 4096 --cipher sha1` |

**要点：WCDB 的 `version4` 现实中多用 v3 风格参数（SHA1/64000），不是 SQLCipher v4 标准。** 永远以 verify 实测为准。

## 密钥派生（脚本内部，备查）
- 盐 = 库文件前 16 字节。
- 主密钥 = PBKDF2-HMAC-<kdf>(口令, 盐, kdf_iter, 32 字节)；`--raw-key` 时跳过，直接用传入的 32 字节。
- HMAC 密钥 = PBKDF2-HMAC-<hmac>(主密钥, 盐⊕0x3a, 2, 32 字节)。
- 每页 HMAC = HMAC(HMAC密钥, 密文‖IV‖页号小端4字节)。
- 第 1 页前 16 字节是盐（明文不加密），其余为密文；其它页整页密文。

## 排错梯子（verify 不带参数自动走，手动时按序）
1. `--page-size 4096 --cipher sha1`（WCDB 封装最常见）
2. `--compat 4`（SQLCipher 4 默认）
3. `--page-size 1024 --cipher sha1`（SQLCipher 3 原生）
4. `--page-size 8192 --cipher sha1` / `--page-size 4096 --cipher sha256` / `--no-hmac`
5. 以上全失败：key 可能错，或密钥在 native/Keystore（见 SKILL.md 第 5 节）。

## 判阳性/阴性
- verify OK = 第 1 页 HMAC 通过（强判据）。`--no-hmac` 时退化为"解出的 SQLite 头字段是否自洽（页大小匹配、读写版本 1/2）"，较弱，仅供排除。
- decrypt 成功后务必读一张非空表真实一行，确认后续页也对。
- 改口令一字节重 verify 应 FAIL，排除假阳性。
