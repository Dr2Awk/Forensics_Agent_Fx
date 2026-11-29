---
name: image-stego
description: 图片隐写识别与破解，以及盲水印/频域检测。图片可能藏有隐藏文件/flag/附加数据、LSB 位平面隐写、EXIF 元数据线索、文件尾追加、PNG 高度/宽度被改、通道位平面、二维码隐藏、盲水印/频域，或对可疑图片做取证、解 Misc/Stego 题时使用。方法论：先判真实类型，再按隐写类型逐层穷举。以 pyx(PIL+numpy) 自带脚本为主；元数据用 exiftool，二维码用 tools/qr.py；本机无 zsteg/binwalk/steghide，均有 Python 兜底，steghide 口令隐写无法离线处理。
---

# 图片隐写识别与破解

对可疑图片做隐写排查：是否藏了文件/flag/附加数据/隐写信息，并给出提取办法。**先哈希留证、在原图上只读分析**，产物写独立输出目录（不改原件、不必复制原图）。

```bash
sha256sum suspect.png          # 先留存原图哈希（bash 有 sha256sum）
```

## 能力边界
- **有**：
  - `scripts/stego_scan.py`（pyx 跑，PIL+numpy+zlib）
  - `ocr` MCP（截图、位平面图里的文字）
  - `exiftool -a -G1 -s <图>`（全部元数据，含注释和缩略图信息）
  - `pyx tools/qr.py <图> --zbar`：二维码/条码，OpenCV 三路加 zbar
  - bash（`xxd`/`unzip`/`file`/`base64`）
- **Kali 里有（加 `kali` 前缀，2026-11-20）**：`kali zsteg x.png`（PNG/BMP 各通道各位的 LSB 一次扫完，`-a` 全组合）、`kali binwalk x.png`（尾部追加、内嵌文件；`-e -C tmp/bw` 解出来）、`kali steghide info x.jpg` / `kali steghide extract -sf x.jpg -p "<口令>" -xf tmp/out.bin`（JPEG/BMP/WAV 的口令隐写）。MP3 用 `mp3stego decode -P "<口令>" x.mp3`。
- **口令**：只用材料里现成的或用户给的，一次一个；没有就 `python tools/wp.py hold` 登记（线索写进 `--clue`），不写口令循环、不用字典（守卫会拦）。steghide 口令错和“没藏东西”报的是同一句话，不能据此说没有隐写。
- **没有**：stegseek（字典爆破，不装）、pngcheck、jphide/outguess/F5。本脚本是 Python 兜底。

## 排查顺序（先判类型，再逐层穷举）
一项无结果不代表没隐写，常见"尾部追加 + LSB"叠加。

### 步骤 0 · 判真实类型
```bash
pyx .pi/skills/image-stego/scripts/stego_scan.py identify suspect.png
```
报告：真实格式 vs 扩展名、尺寸/颜色模式、IEND/FFD9 后追加数据、多签名拼接、**PNG 高度/宽度疑似被改（IHDR CRC 不符）**。

### 步骤 1 · 文件尾追加 / 内嵌文件
```bash
pyx .pi/skills/image-stego/scripts/stego_scan.py carve suspect.png out_dir
```
分离 IEND/FFD9 后数据 + 按签名（PK/Rar/7z/PDF/MZ/ELF…）雕复内嵌文件。压缩包加密转 `office-password`。

### 步骤 2 · PNG 高度/宽度篡改
```bash
pyx .pi/skills/image-stego/scripts/stego_scan.py pngfix suspect.png fixed.png
```
按 IHDR 存储 CRC 爆破真实宽高并导正（图显示不全、下半缺失的典型手法）。

### 步骤 3 · LSB / 位平面
```bash
pyx .pi/skills/image-stego/scripts/stego_scan.py lsb suspect.png --chan rgb --bit 0
pyx .pi/skills/image-stego/scripts/stego_scan.py planes suspect.png out_dir   # 导 24 张位平面图人工看
```
PNG/BMP 先跑 `kali zsteg x.png`（一次扫完各通道、各位、行列顺序，比下面逐个试快）；它没结果再用 `lsb` 细调。`lsb` 提取 LSB 位平面为字节并找 `flag{`/`PK`/`http` 等；无结果就换 `--chan r/g/b/rgb/bgr`、`--bit 0..7`。**JPEG 不要做像素 LSB**（有损压缩破坏低位）。

### 步骤 4 · EXIF / 元数据
PIL 读 EXIF：`pyx -c "from PIL import Image,ExifTags; im=Image.open('x.jpg'); print({ExifTags.TAGS.get(k,k):v for k,v in (im.getexif() or {}).items()})"`。重点 Comment/Description/Artist/GPS、缩略图≠主图。图里的文字/二维码交 `ocr` MCP：`ocr_image(image_path=...)`。

### 步骤 5 · 盲水印 / 频域
```bash
pyx .pi/skills/image-stego/scripts/stego_scan.py fft suspect.png fft.png
```
看 FFT 幅度谱中心外的对称亮点对/规则网格 = 盲水印或周期性隐写（整合自原水印检测的频域思路）。

## per-format 清单
- **PNG**：真实格式/尺寸 → IEND 后追加 → LSB/位平面 → tEXt/zTXt/iTXt 文本块（`xxd`/carve）→ 高度宽度 → 调色板 → APNG 多帧。
- **JPEG**：EXIF/Comment → 缩略图≠主图 → FFD9 后追加 → 多个 FFD8 拼接 → steghide 口令隐写：材料里有口令时 `kali steghide extract -sf x.jpg -p "<口令>" -xf tmp/out.bin`，没有就 hold 登记。**不做像素 LSB**。
- **BMP**：LSB 容量大 → 行 padding 藏数据 → 尾部追加。
- **GIF**：多帧逐帧 → Comment Extension → 调色板。

## 套路速查 & 现写脚本
特征→解法对照、调色板隐写、双图异或、像素值转文本、单字节异或爆破等可直接改的片段见 `references/recipes.md`。隐写破解本质是"有思路就能穷举"：通道、位平面、像素遍历顺序、比特序、起始偏移、是否异或/再解码，一个组合没结果换一个维度继续。

## 注意
先哈希后只读；多手法叠加排查；找到疑似数据再判编码（base64/hex/压缩包/套娃）；高价值结论（flag/口令/坐标）要求两种方法或两个工具交叉验证。每答一题交 WP。
