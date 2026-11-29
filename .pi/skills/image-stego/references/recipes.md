# 隐写套路速查与可直接改的 pyx 片段

## 特征 → 解法

| 套路 | 特征 | 解法 |
|---|---|---|
| PNG 高度被改 | 图显示不全 / IHDR CRC 错 | `stego_scan.py pngfix` |
| LSB 隐写 | 图看着正常但有隐藏信息 | `stego_scan.py lsb --show`，换通道/位 |
| EXIF 隐藏 | 元数据藏 flag/提示 | PIL getexif，重点 Comment/Description/Artist/GPS |
| 文件拼接/图后藏包 | 体积偏大 / 尾部有数据 | `stego_scan.py carve` |
| 通道隐写 | 某颜色通道异常 | `stego_scan.py planes` 导各通道×位平面 |
| 二维码隐藏 | 图中有码 / 位平面是码图 | 导出后交 `ocr` MCP（无 pyzbar） |
| 像素值编码 | 像素值对应 ASCII | 下方"像素值转文本"片段 |
| 盲水印/频域 | 像素域查不到 / 有周期纹理 | `stego_scan.py fft` 看幅度谱 |

## 常见线索模式（搜字符串重点看）
`flag{` / `FLAG{` / `ctf` / `PK\x03\x04`(zip) / `Rar!`(rar) / `http(s)://` / base64 串 `[A-Za-z0-9+/]{20,}={0,2}` / 十六进制串 / Morse / 坐标。

## pyx 片段

### 通道分离 + 位平面提取（自定义遍历）
```python
import numpy as np
from PIL import Image
arr = np.array(Image.open("x.png").convert("RGB"))
# 单通道单位平面，按列优先（.T）试
plane = (arr[:,:,0] >> 0) & 1          # R 通道最低位
bits = plane.T.reshape(-1)             # 列优先；行优先用 plane.reshape(-1)
raw = np.packbits(bits).tobytes()
print(raw[:200])
```

### 双图异或（两张同尺寸图找差异）
```python
import numpy as np
from PIL import Image
a = np.array(Image.open("a.png").convert("RGB"))
b = np.array(Image.open("b.png").convert("RGB"))
Image.fromarray((a ^ b).astype("uint8"), "RGB").save("xor.png")   # 差异常显现隐藏图
```

### 像素值转文本（像素值本身就是 ASCII）
```python
import numpy as np
from PIL import Image
arr = np.array(Image.open("x.png").convert("L")).reshape(-1)
print(bytes(int(v) for v in arr if 9 <= v < 127)[:300])
```

### palette（调色板）隐写
```python
from PIL import Image
im = Image.open("x.png")
if im.mode == "P":
    pal = im.getpalette()              # [r,g,b, r,g,b, ...]
    print(bytes(pal[:256])[:200])      # 调色板项里藏数据常见
```

### 最小 LSB 提取（任意比特序/通道序自定义）
```python
import numpy as np
from PIL import Image
arr = np.array(Image.open("x.png").convert("RGB"))
for order in ("rgb","bgr","grb"):
    idx = [{"r":0,"g":1,"b":2}[c] for c in order]
    inter = np.stack([arr[:,:,i] for i in idx], -1).reshape(-1)
    raw = np.packbits(inter & 1).tobytes()
    if b"flag" in raw.lower() or raw[:2] in (b"PK", b"\x89P"):
        print(order, raw[:120]); break
```

## 音频/多媒体扩展（如图里掏出音频）
- `tshark` 不处理音频；没有 sox，ffmpeg 在 `tools/asr/ffmpeg.exe`（asr、ocr 用它转格式）。WAV 可用 Python `wave` 做 PCM LSB 提取（numpy 用 `pyx` 跑）：
```python
import wave, numpy as np
w = wave.open("a.wav","rb"); n = w.getnframes()
data = np.frombuffer(w.readframes(n), dtype=np.int16)
raw = np.packbits(data & 1).tobytes(); print(raw[:200])
```
- 频谱图藏字：`ocr --spec <音频…>` 画频谱图（`tmp/spec/<名>.png` 给人看）并用 PaddleOCR 认里面的字；音频里笔画本来就残缺的字 OCR 认不全，别凭半截猜，`wp.py hold --kind 看图` 交给人看图。征兆：asr 转出来是 Yes./Okay./一两个字，或者几秒钟一直有声却没人说话。摩斯电码看 `tmp/spec/<名>.png` 里的长短横。
