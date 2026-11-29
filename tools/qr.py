#!/usr/bin/env python3
r"""识别图片里的二维码/条码（宣传单、海报、聊天截图里的投资链接、钱包地址、WiFi 二维码）。

用法（用 pyx 运行，它带 OpenCV）：
  pyx tools/qr.py <图片或目录> [更多...] [--zbar] [--out <结果.tsv>]

三路解码互证：OpenCV QRCodeDetector、QRCodeDetectorAruco、微信 WeChatQRCode；
都没解出来会自动放大 / 二值化 / 反色再试。--zbar 再用 WSL 里的 zbarimg 解一遍（也认一维条码）。
中文路径没问题。识别出的内容会顺手标注：网址、WiFi 配网串（拆出 SSID/加密/密码）、TRON/ETH/BTC 地址。
"""
import re
import shutil
import subprocess
import sys
import uuid
from pathlib import Path

import cv2
import numpy as np

EXTS = {".png", ".jpg", ".jpeg", ".bmp", ".gif", ".webp", ".tif", ".tiff"}
ROOT = Path(__file__).resolve().parent.parent
TRON = re.compile(r"\bT[1-9A-HJ-NP-Za-km-z]{33}\b")
ETH = re.compile(r"\b0x[0-9a-fA-F]{40}\b")
BTC = re.compile(r"\b(bc1[0-9a-z]{25,62}|[13][1-9A-HJ-NP-Za-km-z]{25,34})\b")


def load(p: Path):
    try:
        img = cv2.imdecode(np.fromfile(str(p), dtype=np.uint8), cv2.IMREAD_COLOR)
        if img is not None:
            return img
    except Exception:  # noqa: BLE001
        pass
    try:
        from PIL import Image

        with Image.open(p) as im:
            return cv2.cvtColor(np.array(im.convert("RGB")), cv2.COLOR_RGB2BGR)
    except Exception:  # noqa: BLE001
        return None


def variants(img):
    yield "原图", img
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    h, w = gray.shape
    if max(h, w) < 1600:
        gray = cv2.resize(gray, None, fx=2, fy=2, interpolation=cv2.INTER_CUBIC)
    yield "灰度放大", gray
    _, otsu = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    yield "二值化", otsu
    yield "反色", 255 - otsu


def decoders():
    out = []
    out.append(("opencv", cv2.QRCodeDetector()))
    if hasattr(cv2, "QRCodeDetectorAruco"):
        out.append(("aruco", cv2.QRCodeDetectorAruco()))
    if hasattr(cv2, "wechat_qrcode_WeChatQRCode"):
        try:
            out.append(("wechat", cv2.wechat_qrcode_WeChatQRCode()))
        except Exception:  # noqa: BLE001
            pass
    return out


def run_decoder(name, d, img):
    try:
        if name == "wechat":
            res, _ = d.detectAndDecode(img)
            return [r for r in res if r]
        ok, texts, _, _ = d.detectAndDecodeMulti(img)
        return [t for t in (texts or []) if t] if ok else []
    except Exception:  # noqa: BLE001
        return []


def zbar(p: Path):
    tmp = ROOT / "tmp" / "qr"
    tmp.mkdir(parents=True, exist_ok=True)
    q = tmp / f"{uuid.uuid4().hex}{p.suffix.lower()}"
    shutil.copyfile(p, q)
    wslp = "/mnt/" + q.drive[0].lower() + q.as_posix()[2:]
    try:
        # -Sbinary：不让 zbar 猜字符集（它会把 UTF-8 中文当成 Shift-JIS），自己按 UTF-8 → GBK 解
        r = subprocess.run(["wsl", "-e", "zbarimg", "-q", "--raw", "-Sbinary", wslp], capture_output=True, timeout=60)
        for enc in ("utf-8", "gbk"):
            try:
                text = r.stdout.decode(enc)
                break
            except UnicodeDecodeError:
                continue
        else:
            text = r.stdout.decode("latin-1")
        return [ln for ln in text.splitlines() if ln.strip()]
    except Exception as e:  # noqa: BLE001
        return [f"<zbar 失败 {type(e).__name__}>"]
    finally:
        q.unlink(missing_ok=True)


B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def tron_ok(s: str) -> bool:
    """TRON 地址 Base58Check 校验（0x41 前缀 + 双 SHA256 校验和）。"""
    import hashlib

    n = 0
    for ch in s:
        i = B58.find(ch)
        if i < 0:
            return False
        n = n * 58 + i
    if n.bit_length() > 200:
        return False
    raw = n.to_bytes(25, "big")
    return raw[0] == 0x41 and hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()[:4] == raw[21:]


def tag(text: str) -> str:
    tags = []
    if re.match(r"(?i)^(https?|wxp|alipays?|weixin)://", text):
        tags.append("网址")
    m = re.match(r"(?i)^WIFI:(.*)$", text)
    if m:
        fields = dict(re.findall(r"(?i)([STPH]):((?:\\.|[^;])*)", m.group(1)))
        tags.append(f"WiFi配网 SSID={fields.get('S', '?')} 加密={fields.get('T', '?')} 密码={fields.get('P', '')} 隐藏={fields.get('H', '')}")
    for a in TRON.findall(text):
        tags.append(f"TRON地址 {a}（" + ("校验通过" if tron_ok(a) else "校验不通过，可能抄错/伪造") + "）")
    for rx, label in ((ETH, "ETH/BSC地址"), (BTC, "BTC地址")):
        for a in rx.findall(text):
            tags.append(f"{label} {a}")
    return "；".join(tags)


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    args = sys.argv[1:]
    if not args or args[0] in ("-h", "--help"):
        print(__doc__)
        return 1
    use_zbar = "--zbar" in args
    out = None
    if "--out" in args:
        i = args.index("--out")
        out = Path(args[i + 1])
        del args[i:i + 2]
    args = [a for a in args if a != "--zbar"]
    files = []
    for a in args:
        p = Path(a)
        if p.is_dir():
            files += sorted(x for x in p.rglob("*") if x.suffix.lower() in EXTS)
        elif p.exists():
            files.append(p)
        else:
            print(f"找不到：{a}")
    decs = decoders()
    print(f"{len(files)} 张图片；解码器：{', '.join(n for n, _ in decs)}{' + zbar' if use_zbar else ''}")
    rows = []
    for p in files:
        img = load(p)
        if img is None:
            print(f"  ✘ 读不了：{p}")
            continue
        found = {}
        for vname, im in variants(img):
            for dname, d in decs:
                for t in run_decoder(dname, d, im):
                    found.setdefault(t, []).append(f"{dname}/{vname}")
            if found:
                break
        if use_zbar:
            for t in zbar(p):
                found.setdefault(t, []).append("zbar")
        if not found:
            continue
        for t, who in found.items():
            rows.append((p.as_posix(), t, ",".join(dict.fromkeys(who)), tag(t)))
            print(f"  ✔ {p.name}: {t[:300]}")
            print(f"      解码器 {','.join(dict.fromkeys(who))}" + (f"；{tag(t)}" if tag(t) else ""))
    print(f"有码的图片 {len({r[0] for r in rows})} 张，不同内容 {len({r[1] for r in rows})} 条。")
    if out:
        out.parent.mkdir(parents=True, exist_ok=True)
        with open(out, "w", encoding="utf-8") as fh:
            fh.write("file\ttext\tdecoders\ttags\n")
            for r in rows:
                fh.write("\t".join(x.replace("\t", " ").replace("\n", "\\n") for x in r) + "\n")
        print(f"结果：{out.as_posix()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
