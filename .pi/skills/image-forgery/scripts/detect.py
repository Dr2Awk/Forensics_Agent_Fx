#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""detect.py — 图像伪造/篡改/AI生成 启发式初筛（用 pyx 跑：PIL + numpy）。

  pyx detect.py <图片路径>

多维启发式：① 元数据（编辑软件标签、AIGC/内容溯源签名）② JPEG 量化表质量
③ ELA 误差级别分析 ④ 噪声/拉普拉斯方差一致性 ⑤ 全局亮度/饱和度/纹理。
输出 JSON；review_status ∈ {有伪造, 待确认, 截图, 无伪造}。

定位：风险筛查，非司法鉴定。单一指标（仅无EXIF/仅ELA异常/仅纹理平滑）不得单独下结论；
社交平台二次压缩、美颜、HDR、扫描摩尔纹是常见误报源，需交叉验证并调原图。
只读原图，不覆盖、不改名。
"""
import io
import os
import sys
import json

import numpy as np
from PIL import Image, ExifTags

SOFTWARE_KW = ["photoshop", "gimp", "lightroom", "美图", "meitu", "snapseed",
               "picsart", "mihoyo", "inshot", "canva", "剪映", "capcut", "ps "]
AIGC_KW = ["label=1", "contentproducer", "doubao", "豆包", "stable diffusion",
           "midjourney", "dall-e", "dalle", "firefly", "aigc", "generativeai",
           "c2pa", "sora", "liblib", "comfyui"]


def meta_inspect(im, raw):
    info = {"software_tags": [], "aigc_tags": [], "has_exif": False, "fields": {}}
    blob = ""
    try:
        exif = im.getexif()
        if exif:
            info["has_exif"] = True
            for tag, val in exif.items():
                name = ExifTags.TAGS.get(tag, str(tag))
                sval = str(val)
                info["fields"][name] = sval[:120]
                blob += f" {name}={sval}"
    except Exception:  # noqa: BLE001
        pass
    for k, v in (im.info or {}).items():
        blob += f" {k}={v}"
    for k, v in getattr(im, "text", {}).items():
        blob += f" {k}={v}"
    low = blob.lower()
    info["software_tags"] = [k for k in SOFTWARE_KW if k in low]
    info["aigc_tags"] = [k for k in AIGC_KW if k in low]
    # 原始字节里也找（PNG 文本块 / XMP）
    rawlow = raw[:65536].decode("latin1", "ignore").lower()
    for k in AIGC_KW:
        if k in rawlow and k not in info["aigc_tags"]:
            info["aigc_tags"].append(k)
    return info


STD_LUM = np.array([
    16, 11, 10, 16, 24, 40, 51, 61, 12, 12, 14, 19, 26, 58, 60, 55,
    14, 13, 16, 24, 40, 57, 69, 56, 14, 17, 22, 29, 51, 87, 80, 62,
    18, 22, 37, 56, 68, 109, 103, 77, 24, 35, 55, 64, 81, 104, 113, 92,
    49, 64, 78, 87, 103, 121, 120, 101, 72, 92, 95, 98, 112, 100, 103, 99], dtype=float)


def jpeg_quality(im):
    q = getattr(im, "quantization", None)
    if not q or 0 not in q:
        return None
    tbl = np.array(q[0], dtype=float)
    if tbl.shape[0] != 64:
        return None
    ratio = np.mean(tbl / STD_LUM)
    if ratio <= 1:
        quality = 100 - ratio * 50
    else:
        quality = 50 / ratio if ratio > 0 else 0
    return round(float(np.clip(quality, 1, 100)), 1)


def ela(im):
    buf = io.BytesIO()
    rgb = im.convert("RGB")
    rgb.save(buf, "JPEG", quality=90)
    buf.seek(0)
    re_im = Image.open(buf).convert("RGB")
    a = np.asarray(rgb, dtype=int)
    b = np.asarray(re_im, dtype=int)
    diff = np.abs(a - b).astype(float)
    g = diff.mean(axis=2)
    # 分块看误差不一致（篡改区常误差突出）
    bs = 16
    h, w = g.shape
    blocks = [g[y:y + bs, x:x + bs].mean()
              for y in range(0, h - bs, bs) for x in range(0, w - bs, bs)]
    blocks = np.array(blocks) if blocks else np.array([g.mean()])
    return {"ela_mean": round(float(g.mean()), 2),
            "ela_max": round(float(g.max()), 2),
            "ela_block_std": round(float(blocks.std()), 2)}


def noise_inspect(im):
    g = np.asarray(im.convert("L"), dtype=float)
    lap = (np.abs(4 * g[1:-1, 1:-1] - g[:-2, 1:-1] - g[2:, 1:-1]
                  - g[1:-1, :-2] - g[1:-1, 2:]))
    return {"laplacian_var": round(float(lap.var()), 1),
            "laplacian_mean": round(float(lap.mean()), 2)}


def visual(im):
    rgb = np.asarray(im.convert("RGB"), dtype=float)
    hsv = np.asarray(im.convert("HSV"), dtype=float)
    return {"brightness_mean": round(float(rgb.mean()), 1),
            "brightness_std": round(float(rgb.std()), 1),
            "saturation_mean": round(float(hsv[:, :, 1].mean()), 1)}


def is_screenshot(im):
    w, h = im.size
    ratios = [16 / 9, 9 / 16, 4 / 3, 3 / 4, 2 / 1, 1 / 2, 19.5 / 9, 9 / 19.5]
    r = w / h if h else 0
    return any(abs(r - t) < 0.02 for t in ratios)


def decide(meta, jq, elar, noise):
    evidence = 0
    reasons = []
    if meta["software_tags"]:
        evidence += 2
        reasons.append("编辑软件标签: " + ",".join(meta["software_tags"]))
    if meta["aigc_tags"]:
        evidence += 2
        reasons.append("AIGC/溯源签名: " + ",".join(meta["aigc_tags"]))
    if elar and elar["ela_block_std"] > 6:
        evidence += 1
        reasons.append(f"ELA 分块不一致(std={elar['ela_block_std']})")
    if elar and elar["ela_max"] > 60:
        evidence += 1
        reasons.append(f"ELA 局部高误差(max={elar['ela_max']})")
    if noise["laplacian_var"] < 5:
        reasons.append("纹理过度平滑(低拉普拉斯方差)——注意AI生成/强降噪")
    status = "无伪造"
    if meta["aigc_tags"]:
        status = "待确认"  # 需人工确认是否 AI 生成
    if evidence >= 3:
        status = "有伪造"
    elif evidence == 2:
        status = "待确认"
    return status, evidence, reasons


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    path = sys.argv[1]
    with open(path, "rb") as f:
        raw = f.read()
    im = Image.open(path)
    meta = meta_inspect(im, raw)
    jq = jpeg_quality(im) if (im.format == "JPEG") else None
    try:
        elar = ela(im)
    except Exception as exc:  # noqa: BLE001
        elar = {"error": str(exc)}
    noise = noise_inspect(im)
    vis = visual(im)
    shot = is_screenshot(im)
    status, ev, reasons = decide(meta, jq, elar if "error" not in elar else None, noise)
    if status == "无伪造" and shot:
        status = "截图"
    out = {
        "file": os.path.abspath(path),
        "size": im.size, "format": im.format, "mode": im.mode,
        "review_status": status,
        "tamper_evidence_count": ev,
        "findings": reasons or ["未发现显著异常（不等于绝对真实）"],
        "metadata_inspection": meta,
        "jpeg_quality_estimate": jq,
        "ela": elar,
        "noise": noise,
        "visual": vis,
        "screenshot_like": shot,
        "note": "风险筛查，非鉴定意见；平台压缩/美颜/HDR/扫描摩尔纹为常见误报源，需调原图交叉验证。",
    }
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
