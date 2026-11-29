# 加密还原与数据解析参考

## 加密原语关键词（grep）

```
Cipher.getInstance("AES/CBC/PKCS5Padding") / ("AES/GCM/NoPadding")
SecretKeySpec(key,"AES")   IvParameterSpec(iv)
MessageDigest.getInstance("MD5"|"SHA-1"|"SHA-256")
Mac.getInstance("HmacSHA256")   KeyGenerator   SecureRandom   PBKDF2WithHmacSHA1
generatePwd / deriveKey / getPassword / buildCipher / encrypt / decrypt
```

## 认算法：先跑工具，再看函数

```bash
python tools/cryptoscan.py 样本.exe              # 二进制：报文件偏移；apk/jar/ipa 自动逐个成员扫（classes.dex、lib/*.so）
python tools/cryptoscan.py tmp/jadx_out/          # 反编译出的源码目录：报行号；Java/smali 的负数写法、byte 数组里的 S 盒都认
python tools/ida.py 样本.exe crypto               # 同一张表，另外给出"哪个函数用了它"，接着 decomp 那个函数
```
结果分"强/弱"：有整张表、或同一算法两个以上常量为强；只有一个 4 字节常量为弱（可能是巧合，看函数）。

| 算法 | 认法（工具自动找的常量 + 看伪代码的结构） |
|---|---|
| AES | S 盒 `63 7c 77 7b f2 6b 6f c5`；逆 S 盒 `52 09 6a d5 30 36 a5 38`（有它 = 程序里有解密）；T 表首项 0xC66363A5，解密 T 表 0x51F4A750；10/12/14 轮 ↔ 128/192/256 位密钥；也可能直接用 `aesenc`/`aesdec` 指令 |
| DES / 3DES | S1 `14 4 13 1 2 15 11 8`、IP 表 `58 50 42 34`、PC-1 `57 49 41 33`；快速实现只剩 SP 表（首项 0x01010400 或 0x02080800）；16 轮；3DES 密钥 16 或 24 字节 |
| SM4（国密） | S 盒 `d6 90 e9 fe cc e1 3d b7`、FK 0xA3B1BAC6、CK 0x00070E15；32 轮，分组和密钥都是 16 字节 |
| TEA / XTEA / XXTEA | delta 0x9E3779B9（编译器可能写成 `sub x, 61C88647h`；Java 里是 -1640531527）；32 轮解密的 sum 初值 0xC6EF3720；三者的区别见下面代码 |
| RC4 | **没有常量**：256 次 `S[i]=i` 初始化 + `j=(j+S[i]+key[i%len])%256` 交换，之后逐字节 XOR |
| ChaCha20 / Salsa20 | "expand 32-byte k"，或拆成 0x61707865 0x3320646E 0x79622D32 0x6B206574 四个立即数；20 轮；ChaCha20 nonce 12 字节（原版 8 字节） |
| Blowfish | P 盒 0x243F6A88 0x85A308D3（π 的小数）；4 个 256 项 S 盒；16 轮 |
| MD5 | 初值 0x67452301 0xEFCDAB89 0x98BADCFE 0x10325476 + 64 个 T 常量（0xD76AA478…）；输出 16 字节 |
| SHA-1 | 同样四个初值再加 0xC3D2E1F0；轮常量 0x5A827999 0x6ED9EBA1 0x8F1BBCDC 0xCA62C1D6；80 步；输出 20 字节 |
| SHA-256 / 224 | 初值 0x6A09E667 0xBB67AE85…（SHA-224 是 0xC1059ED8…）；K 0x428A2F98 0x71374491…；64 步 |
| SHA-512 / 384 | 8 字节常量 0x6A09E667F3BCC908…（高 4 字节和 SHA-256 一样，别报成 SHA-256）；80 步 |
| SM3（国密） | 初值 0x7380166F 0x4914B2B9…；T 0x79CC4519（前 16 步）/ 0x7A879D8A；输出 32 字节 |
| CRC32 | 多项式 0xEDB88320，表 T[1] 0x77073096 |
| Base64 | 64 个字符的码表；**换表**常考：64 个字符不重复、顺序不同（工具会把码表原样打出来），先 `密文.translate(bytes.maketrans(自定义表, 标准表))` 再 `b64decode` |
| RSA | PEM `-----BEGIN … KEY-----`；DER 私钥 `30 82 ?? ?? 02 01 00 …`；Windows 密钥 blob 魔数 `RSA1`（公钥）/`RSA2`（私钥）后面跟位数；公钥指数多为 65537（0x10001） |
| 椭圆曲线 | secp256k1（比特币/以太坊）p = `FFFF…FFFE FFFFFC2F`；SM2 p = `FFFFFFFE FFFF… 00000000 FFFF…` |

调用系统或库的程序，算法直接写在导入函数和参数里：
- CryptoAPI：`CryptAcquireContext` → `CryptImportKey`/`CryptGenKey`/`CryptDeriveKey` → `CryptEncrypt`/`CryptDecrypt`。ALG_ID 立即数：0x6601 DES、0x6603 3DES、0x660E/0x660F/0x6610 AES-128/192/256、0x6801 RC4、0x8003 MD5、0x8004 SHA1、0x800C SHA-256、0xA400 RSA 交换密钥。
- CNG：`BCryptOpenAlgorithmProvider` 的算法名是宽字符串（L"AES"、L"RSA"、L"SHA256"），`BCryptSetProperty(…, L"ChainingMode", L"ChainingModeCBC")` 给出模式，`BCryptGenerateSymmetricKey` 的参数是密钥。
- OpenSSL：`EVP_aes_256_cbc`、`EVP_EncryptInit_ex(ctx, 算法, NULL, key, iv)`；Java：`Cipher.getInstance("AES/CBC/PKCS5Padding")`、`SecretKeySpec`；.NET：`Aes.Create`/`RijndaelManaged`/`Rfc2898DeriveBytes`；Go：`crypto/aes.NewCipher`、`cipher.NewCBCDecrypter`。

模式、填充、密钥长度：
- ECB 没有 IV，密文里有重复的 16 字节块就是明文有重复块（ECB 特征）；CBC 有 16 字节 IV（常放在密文前 16 字节或硬编码），解出来末尾是 PKCS#7 填充（末字节 N，最后 N 个字节都等于 N）；CTR/GCM/流密码密文和明文一样长，GCM 另有 16 字节 tag、nonce 常 12 字节。
- 解出来只有第一块乱、后面对 → IV 错；全乱 → 密钥、算法或模式错；对了一半 → 字节序或填充错。
- 密钥长度：AES 16/24/32，DES 8，3DES 16/24，SM4 16，ChaCha20 32，Blowfish 4–56，RC4 任意。代码里的字符串密钥常先做 MD5/SHA-256 变成 16/32 字节，或补 0、截断到 16/32：几种都试，以能解出正确文件头为准（`PK`、`%PDF`、`\x89PNG`、`FF D8 FF`、`SQLite format 3`）。

没有库可用时的纯 Python 写法（题目改了 delta、轮数、移位时照伪代码改）：
```python
M = 0xFFFFFFFF
def tea_dec(v0, v1, k, delta=0x9E3779B9, rounds=32):          # k 是 4 个 32 位整数
    s = (delta * rounds) & M
    for _ in range(rounds):
        v1 = (v1 - (((v0 << 4) + k[2]) ^ (v0 + s) ^ ((v0 >> 5) + k[3]))) & M
        v0 = (v0 - (((v1 << 4) + k[0]) ^ (v1 + s) ^ ((v1 >> 5) + k[1]))) & M
        s = (s - delta) & M
    return v0, v1
def xtea_dec(v0, v1, k, delta=0x9E3779B9, rounds=32):
    s = (delta * rounds) & M
    for _ in range(rounds):
        v1 = (v1 - ((((v0 << 4) ^ (v0 >> 5)) + v0) ^ (s + k[(s >> 11) & 3]))) & M
        s = (s - delta) & M
        v0 = (v0 - ((((v1 << 4) ^ (v1 >> 5)) + v1) ^ (s + k[s & 3]))) & M
    return v0, v1
def rc4(key, data):                                            # 加密解密是同一个函数
    S, j = list(range(256)), 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xFF; S[i], S[j] = S[j], S[i]
    i = j = 0; out = bytearray()
    for b in data:
        i = (i + 1) & 0xFF; j = (j + S[i]) & 0xFF; S[i], S[j] = S[j], S[i]
        out.append(b ^ S[(S[i] + S[j]) & 0xFF])
    return bytes(out)
```
- 字节 ↔ 32 位字：x86/ARM 程序多半小端 `struct.unpack('<2I', blk)`，Java 实现常用大端 `'>2I'`，两种都试。XXTEA（btea）一次处理整段 n 个字，轮数 6 + 52/n，用 MX 宏，照伪代码逐行翻。

## 密钥派生通用模板（设备号 + 时间戳 → AES 密钥）

很多应用用「设备号 + 时间戳」派生 AES 密钥。用 `pyx` 的 cryptography 复现（无 pycryptodome）：

```python
# pyx 跑
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.padding import PKCS7
import base64

IV = b"<16-byte-IV-原样照抄>"          # 固定 IV/盐从反编译源码照抄，不要重新生成

def derive_key(device_id, timestamp):
    # 1. 解析时间戳：注意目标代码字段顺序，可能是 yyyyddMM 而非 yyyyMMdd（日在月前常是故意的）
    # 2. 拼 AES 密钥（常见 device_id + formatted_time）
    # 3. 拼明文（常见 formatted_time + device_id）
    # 4. AES/CBC 加密
    # 5. 后处理（XOR 两段 base64 子串 / base64 / 截取）
    raise NotImplementedError("按目标算法逐行翻译")

def aes_cbc_enc(key, iv, data):
    pad = PKCS7(128).padder(); data = pad.update(data) + pad.finalize()
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return enc.update(data) + enc.finalize()

def aes_cbc_dec(key, iv, ct):
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    pt = dec.update(ct) + dec.finalize()
    un = PKCS7(128).unpadder(); return un.update(pt) + un.finalize()
```

关键原则：看似 bug 的逻辑常是故意的；固定 IV/盐/常量原样照抄；第一次失败先交换参数顺序。

### 常见混淆模式

| 模式 | 破解 |
|---|---|
| Base64(XOR(s1,s2)) | 复现 s1/s2 索引，XOR 后 base64 解码 |
| 两步：AES 后 XOR 子串 | 反序：先 XOR 再 AES 解密（同密钥） |
| 硬编码 16 字节 IV | 原样复制，无熵 |
| 密钥 = 设备号 + 时间戳 | 复现派生，无需暴力 |

### 单字节 XOR 爆破（pyx 或 python）
```python
data = open("blob.bin","rb").read()
for k in range(256):
    out = bytes(b ^ k for b in data)
    if b"flag{" in out or out[:4] in (b"PK\x03\x04", b"\x89PNG", b"\xff\xd8\xff\xe0"):
        print(hex(k), out[:64])
```

## 通用日志解析正则

锚定时间戳前缀（按目标调整）：`(\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3})`

```python
r"(\w+)=(\S+)"                       # key=value
r"(\w+):\s*(\S+)"                    # key: value
r'"(\w+)":\s*"([^"]*)"'              # JSON 字符串字段
r'"(\w+)":\s*(\d+(?:\.\d+)?)'        # JSON 数值字段
r"on(\w+)Changed.*?area\s*[=:]\s*(\d+).*?state\s*[=:]\s*(\d+)"   # 状态变更
```

GPS 模式（无显式声明时默认 WGS-84）：
```
lat=([-\d.]+)&lon=([-\d.]+)
"latitude":\s*([-\d.]+),\s*"longitude":\s*([-\d.]+)
\$GPGGA,...   (NMEA, WGS-84)
```

## 坐标数学补充

GCJ-02 → BD-09（百度）：
```python
import math
def gcj2bd(lng, lat):
    x_pi = math.pi * 3000.0 / 180.0
    z = math.sqrt(lng*lng + lat*lat) + 0.00002*math.sin(lat*x_pi)
    theta = math.atan2(lat, lng) + 0.000003*math.cos(lng*x_pi)
    return z*math.cos(theta)+0.0065, z*math.sin(theta)+0.006
```
两点方位角、WGS84→GCJ02 的 Python/JS 实现见 `scripts/wgs2gcj.py`（`conv`/`batch`/`js`）。
