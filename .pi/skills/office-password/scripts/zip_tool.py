#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""zip_tool.py — 纯标准库 ZIP 处理：识别加密类型、修复伪加密、用已知口令核对和解压。
工作区规则：只用材料里找到的或用户给的口令，不猜、不爆破；找不到口令就
python tools/wp.py hold 登记给人处理。原来的 brute 子命令 2026-11-13 已删
（原文件存档在 D:/LocalLLM/归档/skills-口令爆破部分-20261113/）。

  python zip_tool.py inspect   <zip>                 看加密类型 / 伪加密迹象
  python zip_tool.py fixpseudo <zip> [out.zip]       清除通用位标志第0位（修复伪加密）
  python zip_tool.py test      <zip> <password>       核对一个已知口令（ZipCrypto）
  python zip_tool.py extract   <zip> <password> <out> 用已知口令解压（ZipCrypto）

能力边界（离线、仅标准库 zipfile）：
  - ZipCrypto（传统加密）：有口令可核对、可解压。
  - 伪加密（标志位造假、实则未加密）：可识别并修复。
  - WinZip AES-256（compress_type==99 / 0x9901 扩展字段）：标准库解不了，本机也无 pyzipper，
    只能判定类型。有口令用 Bandizip：bz t -y -p:<口令> <zip>，再 bz x -y -p:<口令> -o:tmp/<目录> <zip>；
    没口令就 wp.py hold 登记给人处理。
"""
import os
import sys
import struct
import zipfile

LFH = b"PK\x03\x04"   # local file header
CDH = b"PK\x01\x02"   # central directory header


def is_aes(zip_path):
    try:
        with zipfile.ZipFile(zip_path) as zf:
            for info in zf.infolist():
                if info.flag_bits & 0x0001:
                    if info.compress_type == 99:
                        return True
                    if info.extra and (0x9901).to_bytes(2, "little") in info.extra:
                        return True
    except Exception:  # noqa: BLE001
        pass
    return False


def cmd_inspect(zip_path):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass
    print(f"=== {os.path.basename(zip_path)}  ({os.path.getsize(zip_path)} 字节) ===")
    aes = is_aes(zip_path)
    print(f"加密类型：{'WinZip AES-256（标准库解不了：有口令用 bz，没口令 wp.py hold 登记）' if aes else 'ZipCrypto 或无加密（标准库可处理）'}")
    with open(zip_path, "rb") as f:
        raw = f.read()
    # 比对 local header 与 central directory 的加密位，判伪加密
    lfh_enc = _flag_bit0_set(raw, LFH, 6)
    cdh_enc = _flag_bit0_set(raw, CDH, 8)
    print(f"本地文件头加密位: {lfh_enc.count(True)}/{len(lfh_enc)} 置位；"
          f"中央目录加密位: {cdh_enc.count(True)}/{len(cdh_enc)} 置位")
    if lfh_enc != cdh_enc or (any(cdh_enc) and not any(lfh_enc)):
        print("⚠ 本地头与中央目录加密位不一致 → 典型【伪加密】，试 fixpseudo。")
    with zipfile.ZipFile(zip_path) as zf:
        print(f"注释: {zf.comment!r}")
        infos = zf.infolist()
        print(f"条目 {len(infos)}：")
        for i, info in enumerate(infos[:12]):
            print(f"  [{i}] {info.filename!r} size={info.file_size} "
                  f"ct={info.compress_type} enc={bool(info.flag_bits & 1)}")


def _flag_bit0_set(raw, sig, flag_off):
    """扫描所有 sig 头，返回每个头的 bit0 是否置位列表。"""
    res, p = [], raw.find(sig)
    while p != -1:
        if p + flag_off + 2 <= len(raw):
            flag = struct.unpack("<H", raw[p + flag_off:p + flag_off + 2])[0]
            res.append(bool(flag & 0x0001))
        p = raw.find(sig, p + 4)
    return res


def cmd_fixpseudo(zip_path, out_path=None):
    out_path = out_path or os.path.splitext(zip_path)[0] + "_fixed.zip"
    with open(zip_path, "rb") as f:
        raw = bytearray(f.read())
    n = 0
    for sig, off in ((LFH, 6), (CDH, 8)):
        p = raw.find(sig)
        while p != -1:
            fp = p + off
            if fp + 2 <= len(raw):
                flag = struct.unpack("<H", raw[fp:fp + 2])[0]
                if flag & 0x0001:
                    flag &= ~0x0001
                    raw[fp:fp + 2] = struct.pack("<H", flag)
                    n += 1
            p = raw.find(sig, p + 4)
    with open(out_path, "wb") as f:
        f.write(raw)
    print(f"清除了 {n} 处加密位 → {out_path}")
    try:
        with zipfile.ZipFile(out_path) as zf:
            bad = zf.testzip()
            if bad is None:
                print("校验通过：修复后可正常解压（确属伪加密）。")
            else:
                print(f"仍有坏条目 {bad}：可能是真加密，不是伪加密。")
    except Exception as exc:  # noqa: BLE001
        print(f"打开修复文件失败：{exc}（可能是真加密）。")


def _first_payload(zf):
    for info in zf.infolist():
        if not info.is_dir() and info.file_size > 0:
            return info
    return None


def cmd_test(zip_path, pwd):
    if is_aes(zip_path):
        print("AES 加密：标准库核对不了。有口令用 bz t -y -p:<口令> <zip>；没口令就 python tools/wp.py hold 登记给人处理。")
        return False
    try:
        with zipfile.ZipFile(zip_path) as zf:
            info = _first_payload(zf)
            if info is None:
                print("无可测试条目。")
                return False
            data = zf.read(info.filename, pwd=pwd.encode())
            print(f"OK：口令 {pwd!r} 正确，{info.filename} -> {len(data)} 字节")
            return True
    except Exception as exc:  # noqa: BLE001
        print(f"FAIL：{type(exc).__name__}: {exc}")
        return False


def cmd_extract(zip_path, pwd, out_dir):
    if is_aes(zip_path):
        print("AES 加密：标准库解不了。有口令用 bz x -y -p:<口令> -o:tmp/<目录> <zip>；没口令就 python tools/wp.py hold 登记给人处理。")
        return
    os.makedirs(out_dir, exist_ok=True)
    ok = fail = 0
    with zipfile.ZipFile(zip_path) as zf:
        for info in zf.infolist():
            if info.is_dir() or info.file_size == 0:
                continue
            try:
                data = zf.read(info.filename, pwd=pwd.encode())
                dst = os.path.join(out_dir, info.filename.replace("/", os.sep))
                os.makedirs(os.path.dirname(dst) or ".", exist_ok=True)
                with open(dst, "wb") as f:
                    f.write(data)
                ok += 1
            except Exception as exc:  # noqa: BLE001
                fail += 1
                print(f"  FAIL {info.filename}: {exc}")
    print(f"解压完成 ok={ok} fail={fail} → {out_dir}")


def main():
    a = sys.argv
    if len(a) < 3:
        print(__doc__)
        return 1
    cmd = a[1]
    if cmd == "inspect" and len(a) == 3:
        cmd_inspect(a[2])
    elif cmd == "fixpseudo" and len(a) in (3, 4):
        cmd_fixpseudo(a[2], a[3] if len(a) == 4 else None)
    elif cmd == "test" and len(a) == 4:
        cmd_test(a[2], a[3])
    elif cmd == "brute":
        print("brute 已停用：工作区规则是只用材料里找到的或用户给的口令，不猜、不爆破（AGENTS.md 第四节）。"
              "材料里找到口令就用 test 核对；找不到就 python tools/wp.py hold 登记给人处理。")
        return 2
    elif cmd == "extract" and len(a) == 5:
        cmd_extract(a[2], a[3], a[4])
    else:
        print(__doc__)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
