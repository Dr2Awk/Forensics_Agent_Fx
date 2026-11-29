---
name: image-forgery
description: 图像伪造/篡改/AI生成 检测与明水印溯源初筛。用户给图片要求检查是否伪造/篡改/修图/假图/AI生成/深度伪造，或做图像取证、看编辑软件痕迹、看平台/明水印来源时使用。启发式分析：元数据与 AIGC/内容溯源签名、JPEG 量化表质量、ELA 误差级别、噪声/纹理一致性、截图特征。pyx(PIL+numpy) 脚本。盲水印/频域暗水印转 image-stego 的 fft；单一指标不单独定性。
---

# 图像伪造检测与明水印溯源

多维启发式初筛图片是否被伪造/篡改/AI 生成，并看明水印与平台来源。**定位：风险筛查，非司法鉴定意见。** 先哈希、只读原图。

```bash
sha256sum suspect.jpg
pyx .pi/skills/image-forgery/scripts/detect.py suspect.jpg
```

## 能力边界
- **有**：`scripts/detect.py`（pyx：PIL+numpy）、`ocr` MCP（读图里/明水印文字）、`image-stego/scripts/stego_scan.py fft`（盲水印/频域暗水印）。
- **没有**：FotoForensics/Ghiro/Photoshop/ExifTool。明水印**文字内容**识别靠 `ocr` MCP；暗水印频域分析用 `image-stego` 的 `fft`。本脚本做元数据+压缩+纹理+ELA 层面的线索筛查。

## 检测输出（detect.py，JSON）
- `review_status`：`有伪造` / `待确认` / `截图` / `无伪造`。
- `tamper_evidence_count` 与 `findings`：触发的证据逐条列出。
- `metadata_inspection`：EXIF、编辑软件标签（Photoshop/GIMP/美图/剪映…）、AIGC/内容溯源签名（Label=1/ContentProducer/doubao/Stable Diffusion/C2PA…）。
- `jpeg_quality_estimate`：量化表估算质量（二次压缩线索）。
- `ela`：误差级别分析（`ela_block_std` 高、`ela_max` 高 = 局部篡改线索）。
- `noise`：拉普拉斯方差（过低 = 纹理过度平滑，注意 AI 生成/强降噪）。

## 判读
- `有伪造`：看 findings 是否有强信号——编辑软件标签、AIGC 签名、ELA 明显不一致、局部纹理断裂、噪声分布异常。
- `待确认`：人工复核，重点元数据、压缩伪影、ELA 分块、纹理一致性。
- `截图`：结合宽高比/边缘/纯色区域；截图≠未篡改，仍要查二次编辑。
- `无伪造`：表述为"未发现显著异常"，**非绝对真实**。

## 明水印 / 平台溯源
- 明水印区域：四角、中心平铺、半透明图层、页眉页脚；裁剪后交 `ocr` MCP 读文字内容。
- 平台特征：抖音/快手角标、扫描全能王角标等命中只能输出"疑似来源"，不作唯一结论。
- 暗水印/盲水印（ID/昵称/URL 溯源线索）：转 `image-stego` 的 `fft`（频谱对称亮点）与 LSB/DCT 回读。

## 常见误报（必须排除后再定性）
- 微信/QQ/微博二次压缩破坏 EXIF 并产生压缩伪影 → 优先调原图/原始附件。
- ELA 对保存参数敏感，单张 ELA 异常只能作线索。
- 美颜/HDR/夜景降噪造成纹理平滑与噪声不一致。
- 截图/翻拍/扫描件天然有边缘锐化、摩尔纹、纯色区域，不简单视为伪造。
- **不要仅凭"无 EXIF"或"仅 ELA 异常"或"仅纹理平滑"单独下结论**，至少两类独立信号交叉验证。

## 证据链
归档原图哈希、工作副本哈希、检测命令、脚本/依赖版本、JSON 输出、人工复核记录。URL 图片保存抓取命令、响应头、下载哈希。用于诉讼/仲裁时提示委托方：本技能属辅助筛查，需有资质机构出正式鉴定。每答一题交 WP。
