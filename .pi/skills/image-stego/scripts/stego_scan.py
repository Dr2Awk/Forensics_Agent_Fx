#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""stego_scan.py — 图片隐写排查（用 pyx 跑：PIL + numpy + zlib）。

  pyx stego_scan.py identify <img>                  真实类型/尺寸/尾部追加/PNG高度疑点
  pyx stego_scan.py carve    <img> [outdir]         分离 IEND/FFD9 后的追加数据 + 内嵌文件雕复
  pyx stego_scan.py pngfix   <img> [out.png]        爆破 PNG 宽高并按 IHDR CRC 导正
  pyx stego_scan.py lsb      <img> [--chan rgb] [--bit 0]   提取 LSB 位平面为字节并找可读串
  pyx stego_scan.py planes   <img> [outdir]         导出各通道×各位平面 PNG 供人工看
  pyx stego_scan.py fft      <img> [out.png]        FFT 幅度谱（盲水印/频域周期图案）

排查顺序：尾部追加(carve) → PNG高度(pngfix) → LSB/位平面(lsb/planes) → EXIF(用 ocr/PIL) → 频域(fft)。
一项无结果不代表没隐写，常见"尾部追加 + LSB"叠加。只读原图，产物写独立目录。
缺失工具替代：无 zsteg/binwalk/steghide/exiftool；本脚本是其 Python 兜底。
steghide/jphide/outguess 口令隐写（DCT域）本机无二进制也无等价库，无法离线处理，需人工。
"""
import os
import sys
import zlib
import struct

import numpy as np
from PIL import Image

SIGS = [
    (b"PK\x03\x04", "zip", ".zip"), (b"Rar!\x1a\x07", "rar", ".rar"),
    (b"7z\xbc\xaf\x27\x1c", "7z", ".7z"), (b"%PDF", "pdf", ".pdf"),
    (b"\x89PNG\r\n\x1a\n", "png", ".png"), (b"\xff\xd8\xff", "jpg", ".jpg"),
    (b"GIF8", "gif", ".gif"), (b"ID3", "mp3", ".mp3"), (b"\x1f\x8b", "gzip", ".gz"),
    (b"BM", "bmp", ".bmp"), (b"RIFF", "riff", ".riff"), (b"\x50\x4b\x05\x06", "zipend", ".zip"),
]
FLAG_HINT = (b"flag{", b"FLAG{", b"ctf", b"key{", b"http", b"PK\x03\x04", b"Rar!")


def real_type(data):
    for sig, name, _ext in SIGS:
        if data.startswith(sig):
            return name
    return "unknown"


def cmd_identify(path):
    with open(path, "rb") as f:
        data = f.read()
    rt = real_type(data)
    ext = os.path.splitext(path)[1].lstrip(".").lower()
    print(f"文件: {path}  大小: {len(data)}")
    print(f"真实类型(魔数): {rt}  扩展名: {ext}  "
          + ("⚠ 不一致" if rt != "unknown" and ext and rt not in ext and ext not in rt else ""))
    try:
        im = Image.open(path)
        print(f"PIL: format={im.format} size={im.size} mode={im.mode}")
    except Exception as exc:  # noqa: BLE001
        print(f"PIL 打开失败: {exc}（可能头被改，试 pngfix / 手工修头）")
    # 尾部追加
    tail_off = None
    if rt == "png":
        iend = data.rfind(b"IEND")
        if iend != -1 and iend + 8 < len(data):
            tail_off = iend + 8
    elif rt == "jpg":
        ffd9 = data.rfind(b"\xff\xd9")
        if ffd9 != -1 and ffd9 + 2 < len(data):
            tail_off = ffd9 + 2
    if tail_off:
        print(f"⚠ 结束标记后有 {len(data) - tail_off} 字节追加数据 @0x{tail_off:x} → 用 carve 分离")
    # 多签名
    extra = [name for sig, name, _e in SIGS
             if data.count(sig) > (1 if rt == name else 0) and sig not in (b"BM", b"RIFF")]
    if extra:
        print(f"文件体内出现多个签名: {set(extra)} → 可能拼接/内嵌，用 carve")
    if rt == "png":
        _png_height_hint(data)


def _png_ihdr(data):
    # 返回 (ihdr_data_off, width, height, stored_crc)
    off = 8
    length = struct.unpack(">I", data[off:off + 4])[0]
    assert data[off + 4:off + 8] == b"IHDR"
    dstart = off + 8
    w, h = struct.unpack(">II", data[dstart:dstart + 8])
    crc = struct.unpack(">I", data[dstart + length:dstart + length + 4])[0]
    return dstart, length, w, h, crc


def _png_height_hint(data):
    try:
        dstart, length, w, h, crc = _png_ihdr(data)
    except Exception:  # noqa: BLE001
        return
    calc = zlib.crc32(data[dstart - 4:dstart + length]) & 0xffffffff
    if calc != crc:
        print(f"⚠ IHDR CRC 不符(存={crc:#x} 算={calc:#x})→ 宽{w}/高{h} 疑被改，用 pngfix 爆破导正")


def cmd_pngfix(path, out=None):
    with open(path, "rb") as f:
        data = bytearray(f.read())
    dstart, length, w0, h0, crc = _png_ihdr(data)
    chunk = data[dstart - 4:dstart + length]  # "IHDR"+data
    print(f"当前 宽={w0} 高={h0}  存储CRC={crc:#x}")
    found = None
    for w in range(1, 8193):
        struct.pack_into(">I", chunk, 4, w)
        for h in range(1, 8193):
            struct.pack_into(">I", chunk, 8, h)
            if zlib.crc32(bytes(chunk)) & 0xffffffff == crc:
                found = (w, h)
                break
        if found:
            break
    if not found:
        print("未爆破出匹配 CRC 的宽高（可能 CRC 本身也被改，或非高度隐写）。")
        return
    w, h = found
    struct.pack_into(">II", data, dstart, w, h)
    out = out or os.path.splitext(path)[0] + "_fixed.png"
    with open(out, "wb") as f:
        f.write(data)
    print(f"原始尺寸应为 宽={w} 高={h} → 已导正写入 {out}")


def cmd_carve(path, outdir=None):
    outdir = outdir or os.path.splitext(path)[0] + "_carve"
    os.makedirs(outdir, exist_ok=True)
    with open(path, "rb") as f:
        data = f.read()
    rt = real_type(data)
    n = 0
    # 尾部追加
    tail_off = None
    if rt == "png":
        i = data.rfind(b"IEND")
        tail_off = i + 8 if i != -1 else None
    elif rt == "jpg":
        i = data.rfind(b"\xff\xd9")
        tail_off = i + 2 if i != -1 else None
    if tail_off and tail_off < len(data):
        dst = os.path.join(outdir, f"tail_0x{tail_off:x}.bin")
        with open(dst, "wb") as f:
            f.write(data[tail_off:])
        print(f"尾部追加 {len(data) - tail_off} 字节 → {dst}")
        n += 1
    # 内嵌签名雕复（跳过文件自身开头那个）
    for sig, name, ext in SIGS:
        start = 1
        while True:
            idx = data.find(sig, start)
            if idx == -1:
                break
            if idx > 0:
                dst = os.path.join(outdir, f"carve_0x{idx:x}_{name}{ext}")
                with open(dst, "wb") as f:
                    f.write(data[idx:])
                print(f"内嵌 {name} @0x{idx:x} → {dst}")
                n += 1
            start = idx + 4
    print(f"共雕出 {n} 个候选 → {outdir}（压缩包/图片需再单独验证）")


def _bits_to_bytes(bits):
    bits = bits[: len(bits) // 8 * 8]
    return np.packbits(bits).tobytes()


def cmd_lsb(path, chan="rgb", bit=0):
    im = Image.open(path).convert("RGB")
    arr = np.array(im)
    order = {"r": 0, "g": 1, "b": 2}
    ch = [order[c] for c in chan if c in order]
    planes = [arr[:, :, c] for c in ch]
    inter = np.stack(planes, axis=-1).reshape(-1)  # 通道交织，行优先
    bits = ((inter >> bit) & 1).astype(np.uint8)
    raw = _bits_to_bytes(bits)
    printable = bytes(b if 32 <= b < 127 or b in (9, 10, 13) else 46 for b in raw[:4000])
    print(f"LSB chan={chan} bit={bit}，字节数={len(raw)}")
    for hint in FLAG_HINT:
        idx = raw.find(hint)
        if idx != -1:
            print(f"⚠ 命中 {hint!r} @字节 {idx}: {raw[idx:idx + 80]!r}")
    print("前 4000 字节可读视图：")
    print(printable.decode("ascii", "replace"))
    print("\n若无结果，换 --chan r/g/b/rgb/bgr、--bit 0..7，或用 planes 人工看。")


def cmd_planes(path, outdir=None):
    outdir = outdir or os.path.splitext(path)[0] + "_planes"
    os.makedirs(outdir, exist_ok=True)
    im = Image.open(path).convert("RGB")
    arr = np.array(im)
    for ci, cn in enumerate("RGB"):
        for bit in range(8):
            plane = (((arr[:, :, ci] >> bit) & 1) * 255).astype(np.uint8)
            Image.fromarray(plane, "L").save(os.path.join(outdir, f"{cn}_bit{bit}.png"))
    print(f"导出 24 张位平面图 → {outdir}（低位平面像素图藏信息常见）")


def cmd_fft(path, out=None):
    im = Image.open(path).convert("L")
    arr = np.array(im, dtype=float)
    f = np.fft.fftshift(np.fft.fft2(arr))
    mag = np.log1p(np.abs(f))
    mag = (mag / mag.max() * 255).astype(np.uint8)
    out = out or os.path.splitext(path)[0] + "_fft.png"
    Image.fromarray(mag, "L").save(out)
    print(f"FFT 幅度谱 → {out}")
    print("看中心外的对称亮点对/规则网格：多为盲水印或周期性隐写（源自水印检测的频域思路）。")


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass
    a = sys.argv
    if len(a) < 3:
        print(__doc__)
        return 1
    cmd = a[1]
    kw = {}
    if "--chan" in a:
        kw["chan"] = a[a.index("--chan") + 1]
    if "--bit" in a:
        kw["bit"] = int(a[a.index("--bit") + 1])
    pos = [x for x in a[2:] if not x.startswith("--") and a[a.index(x) - 1] not in ("--chan", "--bit")]
    if cmd == "identify":
        cmd_identify(pos[0])
    elif cmd == "carve":
        cmd_carve(pos[0], pos[1] if len(pos) > 1 else None)
    elif cmd == "pngfix":
        cmd_pngfix(pos[0], pos[1] if len(pos) > 1 else None)
    elif cmd == "lsb":
        cmd_lsb(pos[0], **kw)
    elif cmd == "planes":
        cmd_planes(pos[0], pos[1] if len(pos) > 1 else None)
    elif cmd == "fft":
        cmd_fft(pos[0], pos[1] if len(pos) > 1 else None)
    else:
        print(__doc__)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
