#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""SQLCipher / WCDB 加密库校验 + 解密（离线，纯 pyx 实现，不依赖 sqlcipher CLI）。

必须用 pyx 运行（需要 cryptography）：
    pyx tools\...\sqlcipher_dump.py self-test
实战（相对本技能目录）：
    pyx scripts\sqlcipher_dump.py info     <库>
    pyx scripts\sqlcipher_dump.py verify   <库> <口令或十六进制key> [选项]
    pyx scripts\sqlcipher_dump.py decrypt  <库> <口令或十六进制key> <输出明文.db> [选项]

选项：
  --compat 3|4        一键套用 SQLCipher v3 / v4 默认档（见下表），不传则 verify 会自动走梯子
  --page-size N       页大小（默认 v3=1024, v4=4096；WCDB 常见 4096）
  --kdf-iter N        PBKDF2 迭代（默认 v3=64000, v4=256000）
  --cipher sha1|sha256|sha512   KDF 与 HMAC 的哈希（默认 v3=sha1, v4=sha512）
  --no-hmac           库没有逐页 HMAC（只有 IV），此时 verify 退化为"解出的 SQLite 头是否合理"
  --raw-key           口令参数其实是 64 位十六进制主密钥（对应 PRAGMA key="x'...'"），跳过 KDF

默认档（AES-256-CBC 固定）：
  v3: page=1024 kdf_iter=64000 kdf=HMAC-SHA1  hmac=SHA1  reserve=48
  v4: page=4096 kdf_iter=256000 kdf=HMAC-SHA512 hmac=SHA512 reserve=80
  WCDB version3/version4 实测多为 page=4096 + v3 参数 → 用: --page-size 4096 --compat 3

verify 成功判据 = 第 1 页 HMAC 校验通过（强判据，错 key 必失败）；--no-hmac 时判据较弱，仅供排除。
"""
from __future__ import annotations

import argparse
import hashlib
import hmac as _hmac
import os
import struct
import sys
from typing import List, Optional, Tuple

HMAC_SIZE = {"sha1": 20, "sha256": 32, "sha512": 64}


def _need_crypto():
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: F401
        return Cipher, algorithms, modes
    except Exception as e:  # noqa: BLE001
        sys.exit("本脚本需要 cryptography（请用 pyx 运行，而不是 python）。导入失败：%s" % e)


def aes_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    Cipher, algorithms, modes = _need_crypto()
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    return dec.update(data) + dec.finalize()


def aes_cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    Cipher, algorithms, modes = _need_crypto()
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return enc.update(data) + enc.finalize()


def reserve_size(hmac_algo: Optional[str]) -> int:
    """SQLCipher 每页尾部保留区 = IV(16) + HMAC，向上取整到 16 的倍数。"""
    r = 16
    if hmac_algo:
        r += HMAC_SIZE[hmac_algo]
    if r % 16:
        r = (r // 16 + 1) * 16
    return r


def derive_keys(password: bytes, salt: bytes, kdf_iter: int, kdf_algo: str,
                hmac_algo: Optional[str], raw_key: Optional[bytes]) -> Tuple[bytes, Optional[bytes]]:
    if raw_key is not None:
        key = raw_key
    else:
        key = hashlib.pbkdf2_hmac(kdf_algo, password, salt, kdf_iter, dklen=32)
    hmac_key = None
    if hmac_algo:
        hmac_salt = bytes(b ^ 0x3A for b in salt)
        hmac_key = hashlib.pbkdf2_hmac(hmac_algo, key, hmac_salt, 2, dklen=32)
    return key, hmac_key


def page_hmac(hmac_key: bytes, hmac_algo: str, ciphertext_plus_iv: bytes, pgno: int) -> bytes:
    h = _hmac.new(hmac_key, None, getattr(hashlib, hmac_algo))
    h.update(ciphertext_plus_iv)
    h.update(struct.pack("<I", pgno))
    return h.digest()


def verify_page1(raw: bytes, key: bytes, hmac_key: Optional[bytes], page_size: int,
                 hmac_algo: Optional[str]) -> bool:
    reserve = reserve_size(hmac_algo)
    page = raw[:page_size]
    if len(page) < page_size:
        return False
    body = page[16:page_size - reserve]          # 第 1 页前 16 字节是盐，不加密
    iv = page[page_size - reserve: page_size - reserve + 16]
    if hmac_algo and hmac_key is not None:
        stored = page[page_size - reserve + 16: page_size - reserve + 16 + HMAC_SIZE[hmac_algo]]
        calc = page_hmac(hmac_key, hmac_algo, body + iv, 1)
        return _hmac.compare_digest(stored, calc)
    # 无 HMAC：解出第 1 页，看 SQLite 头字段是否自洽
    try:
        dec = aes_cbc_decrypt(key, iv, body)
    except Exception:  # noqa: BLE001
        return False
    # 解密得到的是 SQLite 头第 16 字节之后：offset16-17 = 页大小(BE)
    if len(dec) < 4:
        return False
    hdr_page = struct.unpack(">H", dec[0:2])[0]
    hdr_page = 65536 if hdr_page == 1 else hdr_page
    return hdr_page == page_size and (dec[2] in (1, 2))


def decrypt_db(raw: bytes, key: bytes, page_size: int, hmac_algo: Optional[str]) -> bytes:
    reserve = reserve_size(hmac_algo)
    out = bytearray()
    n = (len(raw) + page_size - 1) // page_size
    for i in range(n):
        page = raw[i * page_size: (i + 1) * page_size]
        if len(page) < page_size:
            out += page            # 尾部残页原样写出
            continue
        iv = page[page_size - reserve: page_size - reserve + 16]
        if i == 0:
            body = page[16:page_size - reserve]
            dec = aes_cbc_decrypt(key, iv, body)
            out += b"SQLite format 3\x00" + dec + page[page_size - reserve:]
        else:
            body = page[0:page_size - reserve]
            dec = aes_cbc_decrypt(key, iv, body)
            out += dec + page[page_size - reserve:]
    return bytes(out)


def profile(compat: Optional[int], page_size: Optional[int], kdf_iter: Optional[int],
            cipher: Optional[str], no_hmac: bool):
    if compat == 4:
        ps, it, ci = 4096, 256000, "sha512"
    else:  # 默认/compat3
        ps, it, ci = 1024, 64000, "sha1"
    if page_size:
        ps = page_size
    if kdf_iter:
        it = kdf_iter
    if cipher:
        ci = cipher
    return ps, it, ci, (None if no_hmac else ci)


def parse_password(pw: str, raw_key: bool) -> Tuple[bytes, Optional[bytes]]:
    if raw_key:
        h = pw.lower().replace("0x", "").replace("'", "").replace("x", "")
        rk = bytes.fromhex(h)
        if len(rk) != 32:
            sys.exit("--raw-key 需要 64 位十六进制（32 字节）主密钥")
        return b"", rk
    return pw.encode("utf-8"), None


LADDER = [  # (说明, compat, page, iter, cipher)
    ("WCDB默认: compat3 + 4096", 3, 4096, 64000, "sha1"),
    ("SQLCipher4默认: compat4 + 4096", 4, 4096, 256000, "sha512"),
    ("SQLCipher3默认: compat3 + 1024", 3, 1024, 64000, "sha1"),
    ("显式v4参数: 4096 + 256000", 4, 4096, 256000, "sha512"),
]


def cmd_info(path: str) -> int:
    raw = open(path, "rb").read()
    if raw[:16] == b"SQLite format 3\x00":
        print("这是**明文** SQLite 库（开头为 'SQLite format 3\\0'），无需解密，直接用 tools\\sqlq.py。")
        return 0
    print("文件大小：%d 字节" % len(raw))
    print("前 16 字节(盐, hex)：%s" % raw[:16].hex())
    print("页数估计(按4096)：%d；按1024：%d" % (len(raw) // 4096, len(raw) // 1024))
    print("下一步：verify <库> <口令> 自动走梯子，或指定 --compat/--page-size/--kdf-iter/--cipher。")
    return 0


def _try(raw, pw_bytes, raw_key, ps, it, ci, hm):
    key, hk = derive_keys(pw_bytes, raw[:16], it, ci, hm, raw_key)
    return verify_page1(raw, key, hk, ps, hm), key


def cmd_verify(a) -> int:
    raw = open(a.db, "rb").read()
    if raw[:16] == b"SQLite format 3\x00":
        print("明文库，无需 key。")
        return 0
    pw_bytes, raw_key = parse_password(a.password, a.raw_key)
    if a.compat or a.page_size or a.kdf_iter or a.cipher or a.no_hmac:
        ps, it, ci, hm = profile(a.compat, a.page_size, a.kdf_iter, a.cipher, a.no_hmac)
        ok, _ = _try(raw, pw_bytes, raw_key, ps, it, ci, hm)
        print(("OK  " if ok else "FAIL") + " page=%d iter=%d cipher=%s hmac=%s" % (ps, it, ci, hm))
        return 0 if ok else 1
    for desc, cp, ps, it, ci in LADDER:
        ok, _ = _try(raw, pw_bytes, raw_key, ps, it, ci, ci)
        print(("OK  " if ok else "..  ") + "%-28s (page=%d iter=%d %s)" % (desc, ps, it, ci))
        if ok:
            print("命中 → decrypt 用: --page-size %d --kdf-iter %d --cipher %s%s"
                  % (ps, it, ci, " --compat 4" if cp == 4 else ""))
            return 0
    print("梯子全失败：key 可能错误 / 库非标准 SQLCipher / 密钥在 native 层。见 SKILL.md 第 6 节。")
    return 1


def cmd_decrypt(a) -> int:
    raw = open(a.db, "rb").read()
    if raw[:16] == b"SQLite format 3\x00":
        sys.exit("已是明文库，直接用 tools\\sqlq.py。")
    pw_bytes, raw_key = parse_password(a.password, a.raw_key)
    ps, it, ci, hm = profile(a.compat, a.page_size, a.kdf_iter, a.cipher, a.no_hmac)
    ok, key = _try(raw, pw_bytes, raw_key, ps, it, ci, hm)
    if not ok:
        sys.exit("第 1 页校验未通过，拒绝导出（避免产生伪明文）。先用 verify 找对参数。")
    plain = decrypt_db(raw, key, ps, hm)
    with open(a.out, "wb") as f:
        f.write(plain)
    print("OK 导出明文库：%s（%d 字节）" % (a.out, len(plain)))
    print("用 tools\\sqlq.py %s --tables 查看。" % a.out)
    return 0


def cmd_self_test() -> int:
    _need_crypto()
    fails = 0
    # 1) PBKDF2 与 stdlib 一致（cryptography 走 hashlib，这里交叉自洽）
    salt = os.urandom(16)
    k = hashlib.pbkdf2_hmac("sha1", b"pw", salt, 4000, dklen=32)
    if len(k) != 32:
        print("SELFTEST FAIL: pbkdf2 dklen"); fails += 1
    else:
        print("SELFTEST OK: pbkdf2")
    # 2) AES-CBC 往返
    key = os.urandom(32); iv = os.urandom(16); pt = os.urandom(64)
    if aes_cbc_decrypt(key, iv, aes_cbc_encrypt(key, iv, pt)) != pt:
        print("SELFTEST FAIL: aes-cbc roundtrip"); fails += 1
    else:
        print("SELFTEST OK: aes-cbc")
    # 3) 合成一整页（含盐/密文/IV/HMAC），走 verify_page1 + decrypt_db 往返
    for ci in ("sha1", "sha512"):
        ps = 1024
        reserve = reserve_size(ci)
        password = b"secret"
        salt = os.urandom(16)
        ekey, hkey = derive_keys(password, salt, 1000, ci, ci, None)
        # 第 1 页明文区（头16字节之后）
        body_plain = bytes(ps - reserve - 16)        # 全零即可（自由空间）
        iv = os.urandom(16)
        ct = aes_cbc_encrypt(ekey, iv, body_plain)
        mac = page_hmac(hkey, ci, ct + iv, 1)
        page = salt + ct + iv + mac
        page += bytes(ps - len(page))                # 补足到页大小
        ok, key2 = _try(page, password, None, ps, 1000, ci, ci)
        bad, _ = _try(page, b"WRONG", None, ps, 1000, ci, ci)
        if ok and not bad:
            print("SELFTEST OK: page1 HMAC verify (%s, reserve=%d)" % (ci, reserve))
        else:
            print("SELFTEST FAIL: page1 verify (%s) ok=%s bad=%s" % (ci, ok, bad)); fails += 1
        plain = decrypt_db(page, key2, ps, ci)
        if plain[:16] == b"SQLite format 3\x00" and len(plain) == ps:
            print("SELFTEST OK: decrypt_db page1 shape (%s)" % ci)
        else:
            print("SELFTEST FAIL: decrypt_db (%s)" % ci); fails += 1
    print("SELFTEST DONE: %d failure(s)" % fails)
    return 1 if fails else 0


def main(argv=None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass
    p = argparse.ArgumentParser(description="SQLCipher/WCDB 校验与解密（pyx）")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("self-test").set_defaults(func=lambda a: cmd_self_test())
    ip = sub.add_parser("info"); ip.add_argument("db"); ip.set_defaults(func=lambda a: cmd_info(a.db))

    def add_opts(sp):
        sp.add_argument("db"); sp.add_argument("password")
        sp.add_argument("--compat", type=int, choices=(3, 4))
        sp.add_argument("--page-size", type=int)
        sp.add_argument("--kdf-iter", type=int)
        sp.add_argument("--cipher", choices=("sha1", "sha256", "sha512"))
        sp.add_argument("--no-hmac", action="store_true")
        sp.add_argument("--raw-key", action="store_true")

    vp = sub.add_parser("verify"); add_opts(vp); vp.set_defaults(func=cmd_verify)
    dp = sub.add_parser("decrypt"); add_opts(dp); dp.add_argument("out"); dp.set_defaults(func=cmd_decrypt)
    a = p.parse_args(argv)
    return int(a.func(a))


if __name__ == "__main__":
    sys.exit(main())
