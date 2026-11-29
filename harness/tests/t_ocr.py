"""tools/ocr.py（ocr 命令）和 asr 的“像是没人说话”提示。
数证杯 2025 有一题的答案画在一段 5 秒 wav 的频谱图里（字是“代号：…”），asr 只吐出 Yes.，pi 也没想到看频谱。
这里：
  1. asr.looks_unspoken：几秒长却只认出一两个词才提示，正常说话不提示。
  2. 合成一段频谱里画着字的 wav（PIL 画字 → 每行像素一个正弦频率），ocr --spec 要把字认出来、给出人看的图。
  3. ocr <图片>：同一套模型直接认图，--tsv 存明细。
用法：python harness/tests/t_ocr.py（OCR 模型加载约 30 秒，整个测试一分钟左右）"""
import importlib.util
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VENV = ROOT / "tools" / "paddleocr-mcp" / ".venv" / "Scripts" / "python.exe"
bad = 0


def ck(label, ok, detail=""):
    global bad
    bad += not ok
    print(("✓ " if ok else "✗ ") + label + ("" if ok else f"  ← {detail[:900]}"))


spec = importlib.util.spec_from_file_location("asr", ROOT / "tools" / "asr.py")
asr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(asr)
ck("5 秒只认出 Yes. → 提示", asr.looks_unspoken("Yes.", 5.0))
ck("5 秒什么也没认出 → 提示", asr.looks_unspoken("", 5.0))
ck("5 秒一句完整的中文 → 不提示", not asr.looks_unspoken("我明天下午三点到公司门口等你。", 5.0))
ck("2 秒的“好的” → 不提示（太短，不算）", not asr.looks_unspoken("好的。", 2.0))
ck("4 秒的英文整句 → 不提示", not asr.looks_unspoken("Send the money to my account tonight.", 4.0))

SYNTH = r'''
import sys, wave
import numpy as np
from PIL import Image, ImageDraw, ImageFont
out, text = sys.argv[1], sys.argv[2]
font = None
for f in ("C:/Windows/Fonts/msyhbd.ttc", "C:/Windows/Fonts/msyh.ttc", "C:/Windows/Fonts/simhei.ttf"):
    try:
        font = ImageFont.truetype(f, 44)
        break
    except OSError:
        pass
if font is None:
    font = ImageFont.load_default()
    text = "CODE42"
W, H = 240, 56
im = Image.new("L", (W, H), 0)
ImageDraw.Draw(im).text((6, 2), text, fill=255, font=font)
px = np.array(im, dtype=np.float64) / 255.0          # 行 = 频率（上高下低），列 = 时间
sr, dur = 22050, 4.0
n = int(sr * dur)
t = np.arange(n) / sr
col = np.minimum((t / dur * W).astype(int), W - 1)
freqs = np.linspace(7000, 800, H)
x = np.zeros(n)
for r in range(H):
    env = px[r][col]
    if env.max() > 0:
        x += env * np.sin(2 * np.pi * freqs[r] * t)
rng = np.random.default_rng(1)
x = x / np.abs(x).max() * 0.8
if len(sys.argv) > 3 and sys.argv[3] == "inv":
    # 立体声，左右两个声道的字反相：一混就抵消，只有单看声道才有字
    noise = lambda: rng.normal(0, 0.04, n)
    y = np.stack([x + noise(), -x + noise()], axis=1)
    nch = 2
else:
    y = (x + rng.normal(0, 0.04, n))[:, None]
    nch = 1
y = (np.clip(y, -1, 1) * 32767).astype("<i2")
with wave.open(out, "wb") as w:
    w.setnchannels(nch); w.setsampwidth(2); w.setframerate(sr); w.writeframes(y.tobytes())
im.save(out[:-4] + "_text.png")
print(text)
'''

if not VENV.exists():
    print(f"跳过 OCR 部分：没有 {VENV}")
else:
    TMP = Path(tempfile.mkdtemp(prefix="t_ocr_"))
    try:
        (TMP / "synth.py").write_text(SYNTH, encoding="utf-8")
        wav = TMP / "hidden.wav"
        r = subprocess.run([str(VENV), "-I", "-X", "utf8", str(TMP / "synth.py"), str(wav), "代号12"], capture_output=True,
                           text=True, encoding="utf-8", errors="replace")
        text = r.stdout.strip()
        ck("合成频谱里画字的 wav", r.returncode == 0 and wav.exists(), r.stderr)

        def ocr(*args):
            p = subprocess.run([str(VENV), "-I", "-X", "utf8", str(ROOT / "tools" / "ocr.py"), *args], capture_output=True,
                               text=True, encoding="utf-8", errors="replace", cwd=ROOT)
            return p.returncode, p.stdout, p.stderr

        wav2 = TMP / "hidden2.wav"
        r2 = subprocess.run([str(VENV), "-I", "-X", "utf8", str(TMP / "synth.py"), str(wav2), text, "inv"], capture_output=True,
                            text=True, encoding="utf-8", errors="replace")
        ck("合成立体声、两声道反相的 wav", r2.returncode == 0 and wav2.exists(), r2.stderr)

        def heard(out, name):
            m = re.search(rf"{re.escape(name)}\t[^\t]*\t频谱图里认出(?:（([^）]*)）)?：([^\n]*)", out)
            return (m.group(1) or "", m.group(2)) if m else ("", "")

        rc, out, err = ocr("--spec", str(wav), str(wav2))   # 两个文件一次给：模型只加载一次
        _, got = heard(out, "hidden.wav")
        hits = sum(ch in got for ch in text)
        ck(f"ocr --spec 认出频谱里的字（画的是 {text}，认出 {got or '无'}）", rc == 0 and hits >= len(text) - 1, out + err)
        human = ROOT / "tmp" / "spec" / "hidden.png"
        ck("给出人看的频谱图，路径打在结果里", human.exists() and "tmp/spec/hidden.png" in out, out)
        ck("Paddle 加载日志和子进程的 GBK 提示都没漏到输出里", "Model files" not in out + err and "\ufffd" not in out + err, out + err)

        src, got2 = heard(out, "hidden2.wav")
        hits2 = sum(ch in got2 for ch in text)
        ck(f"立体声反相：混音里字抵消了，单看声道认出（{src or '?'}：{got2 or '无'}）",
           hits2 >= len(text) - 1 and src in ("左声道", "右声道"), out)
        ck("立体声：各声道的人看的图都给了",
           all((ROOT / "tmp" / "spec" / f).exists() for f in ("hidden2.png", "hidden2_ch0.png", "hidden2_ch1.png")) and "hidden2_ch" in out, out)

        rc, out, err = ocr(str(TMP / "hidden_text.png"), "--tsv", str(TMP / "o.tsv"))
        rows = (TMP / "o.tsv").read_text(encoding="utf-8").splitlines() if (TMP / "o.tsv").exists() else []
        ck("ocr <图片>：直接认图，--tsv 存明细", rc == 0 and len(rows) >= 2 and rows[0].startswith("文件\t行号\t文字"), out + err)
        rc, out, err = ocr(str(TMP / "没有这张.png"))
        ck("图片不存在：报找不到，退出码非 0", rc != 0 and "找不到" in err, out + err)
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
        for f in (ROOT / "tmp" / "spec").glob("hidden*.png"):
            f.unlink()

print("全部通过" if not bad else f"{bad} 项不对")
sys.exit(1 if bad else 0)
