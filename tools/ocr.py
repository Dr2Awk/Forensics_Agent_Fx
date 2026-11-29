#!/usr/bin/env python3
r"""离线 OCR 命令行（PaddleOCR PP-OCRv5，和 ocr MCP 的 ocr_image 是同一套模型），外加“音频频谱图里的字”。
在 PaddleOCR 自己的环境里跑（tools/paddleocr-mcp/.venv），bash 里直接敲 ocr。

用法：
  ocr <图片或目录…>          每张图一行：文件、认出的文字（置信度）。目录递归，认 png/jpg/jpeg/bmp/gif/webp/tif/tiff
      [--min 0.5]              置信度低于它的行不要（默认 0.5）
      [--tsv 输出.tsv]         另存“文件、行号、文字、置信度”，放进 case/<编号>/ 后 cs 能搜
  ocr --spec <音频…>         画频谱图再认里面的字（音频隐写常把字画在频谱里）
      立体声 / 多声道：混音和每个声道各认一遍，取认得最全的（字可能只在一个声道里，或两声道反相、一混就抵消）
      人看的图：tmp/spec/<名>.png（混音，高频在上、时间从左到右），各声道 <名>_ch0.png、_ch1.png；认字用的黑白图：<名>*_ocr*.png
      什么时候用：asr 转出来是 Yes. / Okay. / 一两个字的乱码，或者几秒钟一直有声却认不出话（asr 会打 ⚠ 提示）。
      认不全的字（音频里笔画本来就残缺）去看 tmp/spec/<名>.png 原图，别凭认出的半截猜。
  ocr index <编号…> | --all  给检材里的图建 OCR 索引（后台慢慢认，马上返回）：结果 case/<编号>/ocr.tsv，
      每行“文件、文字、行号、置信度、MD5”，cs 能搜图里的字（cs 南昌西站 → 哪张图、MD5）。
      按路径分三层，先认完所有检材的第 1 层再认第 2 层：1 相册、截图、下载、聊天收发的图、桌面和文档、回收站；
      2 缩略图、存储卡和用户目录里其余的图；3 App 私有目录、缓存、网站素材（≥20KB 的，大的先认，默认最多 1000 张）。
      系统和程序自带的图、res/drawable、表情包、皮肤这类资源目录不认。同一份内容（MD5 相同）只认一次。
      边认边写，随时能搜；进程没了下次接着认（prep/casemap 会自动开）。后台优先级低于正常，不和前台抢。
      ocr index --status        看进度（每层认了多少、有字的多少张、还要多久）
      ocr index <编号> --list   只看会认哪些图，不认
      ocr index --stop          认完手上这张就停；接着认：ocr index --all（或 ocr index <编号>）
      ocr index <编号> --fg     在前台认完再返回
      急着认某个目录：直接 ocr <目录>（前台、正常优先级，比后台的快）。
模型加载要 20–30 秒：一次多给几个文件，别一个个调。只读：图片和音频只读不改。
"""
import argparse
import contextlib
import io
import os
import re
import subprocess
import sys
import tempfile
import time
import wave
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
ROOT = TOOLS.parent
MODELS = TOOLS / "paddleocr-mcp" / "models"
FFMPEG = TOOLS / "asr" / "ffmpeg.exe"
SPEC_DIR = ROOT / "tmp" / "spec"
IMG_EXT = {".png", ".jpg", ".jpeg", ".bmp", ".gif", ".webp", ".tif", ".tiff"}
_OCR = []


@contextlib.contextmanager
def quiet():
    """加载和识别时 Paddle 会刷一屏“模型已存在”的彩色日志，还有子进程直接往控制台写 GBK 的“信息: 用提供的模式无法找到文件”。
    Python 层和文件描述符层都先导到空设备，完了再接回来。"""
    sys.stdout.flush()
    sys.stderr.flush()
    saved = [os.dup(1), os.dup(2)]
    null = os.open(os.devnull, os.O_WRONLY)
    sink = io.StringIO()
    try:
        os.dup2(null, 1)
        os.dup2(null, 2)
        with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
            yield
    finally:
        os.dup2(saved[0], 1)
        os.dup2(saved[1], 2)
        for fd in (*saved, null):
            os.close(fd)


# 推理线程默认值。实测（32 逻辑核的机器、6 张手机照片）：4 线程 3.2 秒一张，6 线程 2.3 秒，8 线程 2.5 秒，
# 16 线程反倒 5.5 秒（大小核混合，分得越细越等慢核）。核少的机器按一半逻辑核算，最少 2。
THREADS = max(2, min(6, (os.cpu_count() or 4) // 2))
THREAD_ENV = ("OMP_NUM_THREADS", "MKL_NUM_THREADS", "OPENBLAS_NUM_THREADS", "NUMEXPR_NUM_THREADS")


def limit_threads(n):
    """把 OpenMP/MKL/OpenBLAS 的线程池限到 n。Paddle 的 cpu_threads 只管它自己的数学库，这几个池不限的话按逻辑核数
    各开一池、叠在一起抢核：实测 cpu_threads=8 时进程吃满 25 核、6.9 秒一张，限住以后 8 核、2.5 秒一张。
    要在第一次 import numpy/paddle 之前调用才管用（池子在库加载时就建好了）。"""
    for k in THREAD_ENV:
        os.environ[k] = str(n)


def engine(threads=None):
    """建 PaddleOCR 引擎（只在第一次调用时建）：threads 是推理线程，默认 THREADS；各线程池一起限住（limit_threads）。"""
    if not _OCR:
        n = threads or THREADS
        limit_threads(n)
        os.environ["PADDLE_PDX_CACHE_HOME"] = str(MODELS)
        os.environ.setdefault("PADDLE_PDX_DISABLE_MODEL_SOURCE_CHECK", "True")
        import warnings

        warnings.filterwarnings("ignore")
        with quiet():
            from paddleocr import PaddleOCR

            _OCR.append(PaddleOCR(lang="ch", use_textline_orientation=True, cpu_threads=n,
                                  use_doc_orientation_classify=False, use_doc_unwarping=False))
    return _OCR[0]


def read_image(path: Path):
    """PaddleOCR 认不了中文路径和 gif/webp 的多帧：统一用 cv2 从字节解码成数组再给它。"""
    import cv2
    import numpy as np

    data = np.frombuffer(path.read_bytes(), dtype=np.uint8)
    img = cv2.imdecode(data, cv2.IMREAD_COLOR)
    if img is None:
        from PIL import Image

        with Image.open(path) as im:
            img = cv2.cvtColor(np.array(im.convert("RGB")), cv2.COLOR_RGB2BGR)
    return img


def ocr_lines(img, min_conf, **det):
    """det：传给 PaddleOCR predict 的检测参数（如 text_det_limit_type="max", text_det_limit_side_len=1600）"""
    eng = engine()
    with quiet():
        res = eng.predict(img, **det)
    out = []
    for r in res or []:
        d = r.json if hasattr(r, "json") else {}
        d = d.get("res", d)
        for t, s in zip(d.get("rec_texts", []), d.get("rec_scores", [])):
            t = str(t).strip()
            if t and float(s) >= min_conf:
                out.append((t, float(s)))
    return out


def fmt(lines):
    return "｜".join(f"{t}（{s:.0%}）" for t, s in lines) or "（没认出字）"


def walk_images(inputs):
    for raw in inputs:
        p = Path(raw)
        if p.is_dir():
            for q in sorted(p.rglob("*")):
                if q.is_file() and q.suffix.lower() in IMG_EXT:
                    yield q
        elif p.is_file():
            yield p
        else:
            print(f"[ocr] 找不到：{raw}", file=sys.stderr)


MAX_CH = 4  # 5.1 这类多声道只看前几个


def load_audio(path: Path):
    """返回 ([(信号名, 浮点数组)…], 采样率)：先是混音（单声道文件就是它自己），多声道再给每个声道一份——
    字可能只画在一个声道里，或者两个声道反相、一混就抵消（数证杯 2025 那段立体声 wav：混音只认出“代号：小”，
    pi 单拆左声道才认全）。和混音一样的声道（单声道复制成立体声）、没声音的声道不再单算。
    PCM wav 直接读；别的格式用 ffmpeg 转成 wav，保留原采样率和声道（频谱高处的字不能丢）。"""
    import numpy as np

    def from_wav(p):
        with wave.open(str(p)) as w:
            ch, sw, fr, n = w.getnchannels(), w.getsampwidth(), w.getframerate(), w.getnframes()
            raw = w.readframes(n)
        if sw == 2:
            a = np.frombuffer(raw, dtype="<i2").astype(np.float64)
        elif sw == 1:
            a = np.frombuffer(raw, dtype=np.uint8).astype(np.float64) - 128
        elif sw == 4:
            a = np.frombuffer(raw, dtype="<i4").astype(np.float64)
        elif sw == 3:
            b = np.frombuffer(raw, dtype=np.uint8).reshape(-1, 3)
            a = (b[:, 0].astype(np.int32) | (b[:, 1].astype(np.int32) << 8) | (b[:, 2].astype(np.int32) << 16))
            a = np.where(a >= 1 << 23, a - (1 << 24), a).astype(np.float64)
        else:
            raise ValueError(f"不认识的采样宽度 {sw}")
        if ch <= 1:
            return [("单声道", a, "")], fr
        a = a.reshape(-1, ch)
        mix = a.mean(axis=1)
        sigs = [("混音", mix, "")]
        names = {0: "左声道", 1: "右声道"} if ch == 2 else {}
        for i in range(min(ch, MAX_CH)):
            c = a[:, i]
            if not np.any(c) or np.allclose(c, mix):
                continue
            sigs.append((names.get(i, f"第{i + 1}声道"), c, f"_ch{i}"))
        return sigs, fr

    try:
        return from_wav(path)
    except (wave.Error, EOFError, ValueError):
        pass
    if not FFMPEG.exists():
        raise RuntimeError(f"不是 PCM wav，又没有 ffmpeg（{FFMPEG}）")
    with tempfile.TemporaryDirectory(prefix="ocrspec_") as td:
        out = Path(td) / "a.wav"
        r = subprocess.run([str(FFMPEG), "-nostdin", "-v", "error", "-y", "-i", str(path), "-c:a", "pcm_s16le",
                            "-f", "wav", str(out)], capture_output=True)
        if r.returncode != 0 or not out.exists():
            msg = r.stderr.decode("utf-8", "replace").strip().splitlines()
            raise RuntimeError("ffmpeg 转不了：" + (msg[-1] if msg else f"退出码 {r.returncode}"))
        return from_wav(out)


def spectrogram(x, nfft, max_cols=3000):
    import numpy as np

    hop = max(nfft // 16, (len(x) - nfft) // max_cols + 1)
    if len(x) < nfft:
        x = np.pad(x, (0, nfft - len(x)))
    win = np.hanning(nfft)
    frames = np.lib.stride_tricks.sliding_window_view(x, nfft)[::hop]
    S = np.abs(np.fft.rfft(frames * win, axis=1)).T  # 频率 × 时间
    return 20 * np.log10(S + 1e-6)


def spec_images(path: Path, stem: str):
    """每个信号（混音或单声道，再加各声道）画一张人看的频谱图和几张认字用的黑白图。
    返回 ([(信号名, 人看的图, [认字用的图…])…], 时长秒, 采样率)；人看的图：混音 <名>.png，声道 <名>_ch0.png、_ch1.png…"""
    sigs, fr = load_audio(path)
    dur = len(sigs[0][1]) / fr if fr else 0
    SPEC_DIR.mkdir(parents=True, exist_ok=True)
    return [(name, *_spec_one(x, f"{stem}{tag}")) for name, x, tag in sigs], dur, fr


def _spec_one(x, stem):
    import cv2
    import numpy as np

    S = spectrogram(x, 1024)
    lo, hi = np.percentile(S, 5), np.percentile(S, 99.5)
    human = (np.clip((S - lo) / max(hi - lo, 1e-6), 0, 1)[::-1] * 255).astype(np.uint8)
    human = cv2.resize(human, (min(2000, max(400, human.shape[1])), 512), interpolation=cv2.INTER_AREA)
    hp = SPEC_DIR / f"{stem}.png"
    cv2.imencode(".png", human)[1].tofile(str(hp))
    outs = []
    for nfft in (1024, 2048):
        S = spectrogram(x, nfft)
        S = S - np.median(S, axis=1, keepdims=True)  # 每个频带减去自己的底噪，字的笔画才显出来
        for kind in ("g", "b"):
            if kind == "g":
                a0, a1 = np.percentile(S, 85), np.percentile(S, 99.7)
                g = (np.clip((S - a0) / max(a1 - a0, 1e-6), 0, 1)[::-1] * 255).astype(np.uint8)
                g = cv2.GaussianBlur(g, (1, 0), sigmaX=0.1, sigmaY=max(1.0, g.shape[0] / 300))  # 把横条纹连成笔画
            else:
                if nfft != 1024:
                    continue
                g = ((S > np.percentile(S, 95)).astype(np.uint8) * 255)[::-1]
                g = cv2.morphologyEx(g, cv2.MORPH_CLOSE, cv2.getStructuringElement(cv2.MORPH_RECT, (3, 9)))
            rows = np.nonzero(g.max(axis=1) > 128)[0]
            cols = np.nonzero(g.max(axis=0) > 128)[0]
            if len(rows) and len(cols):
                g = g[max(0, rows.min() - 8): rows.max() + 8, max(0, cols.min() - 8): cols.max() + 8]
            g = 255 - g  # 白底黑字
            h = max(g.shape[0], 1)
            g = cv2.resize(g, (min(4000, max(1, int(g.shape[1] * 200 / h))), 200), interpolation=cv2.INTER_AREA)
            g = cv2.copyMakeBorder(g, 40, 40, 40, 40, cv2.BORDER_CONSTANT, value=255)
            op = SPEC_DIR / f"{stem}_ocr{nfft}{kind}.png"
            cv2.imencode(".png", g)[1].tofile(str(op))
            outs.append(op)
    return hp, outs


def score(lines):
    return sum(s * len(re.sub(r"\W", "", t)) for t, s in lines)


def cmd_spec(files, min_conf):
    bad = 0
    for raw in files:
        p = Path(raw)
        if not p.is_file():
            print(f"[ocr] 找不到：{raw}", file=sys.stderr)
            bad += 1
            continue
        stem = re.sub(r"[^\w.-]", "_", p.stem)[:60] or "audio"
        try:
            sets, dur, fr = spec_images(p, stem)
        except Exception as e:  # noqa: BLE001
            print(f"{p}\t[失败] {e}")
            bad += 1
            continue
        multi = len(sets) > 1
        tries = [(name, hp, ocr_lines(read_image(op), min_conf)) for name, hp, outs in sets for op in outs]
        best = max(tries, key=lambda t: score(t[2]))
        print(f"{p}\t{dur:.1f}s，{fr} Hz\t频谱图里认出{'（' + best[0] + '）' if multi else ''}：{fmt(best[2])}")
        others = {}
        for name, _, lines in tries:
            if lines and fmt(lines) != fmt(best[2]):
                others.setdefault(fmt(lines), name)
        for o, name in sorted(others.items()):
            print(f"\t\t另一种处理{'（' + name + '）' if multi else ''}认出：{o}")
        print(f"\t\t人看的频谱图：{best[1].as_posix()}（{best[0] + '；' if multi else ''}认不全、笔画残缺的字看这张）")
        if multi:
            print("\t\t其余的：" + "、".join(f"{name} {hp.as_posix()}" for name, hp, _ in sets if hp != best[1]))
    return 1 if bad else 0


def cmd_images(inputs, min_conf, tsv):
    rows, n, hit = [], 0, 0
    for p in walk_images(inputs):
        n += 1
        try:
            lines = ocr_lines(read_image(p), min_conf)
        except Exception as e:  # noqa: BLE001
            print(f"{p}\t[失败] {type(e).__name__}: {e}")
            continue
        hit += bool(lines)
        print(f"{p}\t{fmt(lines)}")
        rows += [(str(p), i, t, s) for i, (t, s) in enumerate(lines, 1)]
    if tsv and Path(tsv).name.lower() == "ocr.tsv":
        new = str(Path(tsv).with_name("ocr_手动.tsv"))
        print(f"[ocr] {tsv} 这个名字留给图片 OCR 索引（ocr index），明细改存到 {new}", file=sys.stderr)
        tsv = new
    if tsv:
        Path(tsv).parent.mkdir(parents=True, exist_ok=True)
        with open(tsv, "w", encoding="utf-8") as fh:
            fh.write("文件\t行号\t文字\t置信度\n")
            for f, i, t, s in rows:
                fh.write(f"{f}\t{i}\t{t}\t{s:.2f}\n")
    print(f"[ocr] {n} 张图，认出字的 {hit} 张" + (f"；明细存到 {tsv}" if tsv else ""), file=sys.stderr)
    return 0 if n else 2


# ============================================================ 图片 OCR 索引：ocr index <编号>
# 题目常问“图里写着某字的那张图”（站牌、截图、票据、聊天里收的图）：后台把每块检材的图片挨个认一遍，
# 存进 case/<编号>/ocr.tsv（文件、文字、行号、置信度、MD5），cs 直接搜得到。
# 机器忙（别的容器、取证软件、本地模型）也能用：一个后台进程排队认所有检材，优先级调低，断了从停下的地方接着认，
# 认一张存一张（边认边能搜），先认人拍的、截的、收发的图（第 1 层），资源图标不认。
CASE = ROOT / "case"
DX_PY = TOOLS / "dissect-env" / "Scripts" / "python.exe"
IDX_HEADER = "文件\t文字\t行号\t置信度\tMD5"
IDX_EXT = IMG_EXT | {".jfif"}
HEIC_EXT = {".heic", ".heif"}  # 这套环境解不开（没有 libheif），记下来让人知道；iPhone 的 PhotoData/Thumbnails 里有它们的 JPG 缩略图
BATCH = 40  # 镜像里的图一批拷出来（每批开一次镜像）
STALE = 1200  # 心跳超过这么久没更新，就当后台进程已经不在了
MAX_BYTES = 80 << 20
MIN_BYTES = 4 << 10  # 更小的多半是图标
T3_MIN = 20 << 10
T3_CAP = 1000
CJK = "\u3400-\u9fff\uf900-\ufaff"
TIER_DESC = {1: "相册、截图、下载、聊天收发的图、桌面和文档、回收站",
             2: "缩略图、存储卡和用户目录里其余的图、上传目录",
             3: f"App 私有目录、缓存、网站素材（只认 ≥{T3_MIN >> 10}KB 的，大的先认）"}
# 第 1 层：按这个顺序认（路径先转小写、反斜杠换成 /）。第 3 项：App 私有目录（AppData、/data/data、Android/data）里也算不算——
# “图片”“下载”“文档”这类通用目录名在 App 目录里多半是程序资源（WPS 的 addons/photo），只认用户区的；
# App 里又套着一整个安卓用户区（分身、虚拟空间 App 的 .../storage/emulated/0/）的，那一段按用户区算。
T1_RULES = [(n, re.compile(r), app_ok) for n, r, app_ok in (
    ("相册", r"/dcim/(?!(?:.*/)?\.thumbnails/)", True),
    ("截图", r"/(?:screenshots?|screen ?shots?|截屏|截图|屏幕截图|录屏)/", True),
    ("最近任务截图", r"/system_ce/\d+/(?:snapshots|recent_images)/", True),
    ("回收站", r"/(?:\$recycle\.bin|recycler|\.trash[^/]*|trash|回收站|\.recycle[^/]*|\.recyclebin)/", True),
    ("微信", r"/micromsg/[0-9a-f]{32}/(?:image2|attachment|favorite)/|/micromsg/weixin/|/wechat files/[^/]+/filestorage/", True),
    ("QQ", r"/(?:qq_images|qqfile_recv|chatpic)/|/tencent files/[^/]+/(?:image|filerecv)/", True),
    ("其他聊天", r"/(?:telegram[^/]*|whatsapp/media|dingtalk|钉钉)/", True),
    ("拖放", r"/vmwarednd/", True),
    ("邮件附件", r"/(?:attach(?:ments?)?|content\.outlook)/", True),
    ("图片", r"/(?:pictures|图片|photos?|照片)/", False),
    ("下载", r"/(?:downloads?|下载)/", False),
    ("导入", r"/(?:importfile|import|导入)/", False),
    ("桌面文档", r"/(?:desktop|桌面|documents|文档|我的文档|onedrive[^/]*|camera|相机)/", False),
    ("存储根目录", r"/(?:data/media/\d+|storage/emulated/\d+|sdcard)/[^/]+$|^/users/[^/]+/[^/]+$|^/(?:home/[^/]+|root)/[^/.][^/]*$", False),
)]
APP_RX = re.compile(r"/appdata/|/data/data/|/data/user(?:_de)?/\d+/|/android/data/|/library/(?:caches|application support|containers)/")
USER_AREA_RX = re.compile(r"/(?:storage/emulated/\d+|data/media/\d+|sdcard)/")
# 系统和程序自带的图：不认（在第 1 层之前判断）
SYS_RX = re.compile(
    r"^/(?:system|vendor|product|apex|odm|system_ext|oem|cust|proc|sys|dev|usr|lib|lib64|bin|sbin|snap|boot|efi|etc|opt)/"
    r"|^/(?:windows|program files[^/]*|\$windows\.~[^/]*|msocache|intel|nvidia|amd|perflogs)/|^/programdata/(?:microsoft|package cache)/"
    r"|/data/app/|/data/dalvik-cache/|/data/resource-cache/|/system/(?:app|priv-app|framework|fonts|media|usr)/"
    r"|^/var/lib/(?:docker|dpkg|apt|snapd|flatpak|rpm|yum|dnf)/")
# 程序资源目录：不认（在第 1 层之后判断，第 1 层目录里的不受影响）
SKIP_RX = re.compile(
    r"/(?:res|assets|drawable[^/]*|mipmap[^/]*|lottie[^/]*|__macosx|emojis?|emoji_[^/]*|emoticons?|stickers?|sticker_[^/]*|"
    r"icons?|iconfont|themes?|\.theme|skins?|gpucache|code_cache|shader_?cache|app_lib|liteapp|fts_feature|node_modules|"
    r"site-packages|dist-packages|\.git|\.svn|splash|fonts?|wallpapers?|bootanimation|__pycache__|\.vscode|\.idea|"
    r"\.hotexp|expressions?|表情[^/]*|animconfig|vas_material_folder|luckymoney|xlab|asset_img|bitmaps|"
    r"resources?|static|addons?|extensions?|plugins?|visualelements|templates?|app\.asar[^/]*|dist|office6|presetlayout|"
    r"textures?|mui|locales?|help|onboarding|images/skin[^/]*)/"
    r"|/appdata/local/(?:microsoft|packages)/")
UPLOAD_RX = re.compile(r"/(?:uploads?|upfiles?|上传)/")  # 网站上传目录：在资源目录规则之前判断
T2_RX = re.compile(
    r"/\.?thumbnails?/"
    r"|/(?:data/media/\d+|storage/emulated/\d+|sdcard)/(?!android/(?:data|obb)/)"
    r"|^/users/[^/]+/(?!appdata/)|^/(?:home/[^/]+|root)/(?!\.)|^/tmp/")


def norm_text(t):
    """TSV 里不能有 Tab、换行；汉字之间识别出的空格去掉（站牌、标语字距大，常认成“南 昌 西 站”）"""
    t = re.sub(r"\s+", " ", str(t)).strip()
    return re.sub(f"(?<=[{CJK}]) (?=[{CJK}])", "", t)


def ocr_items(img, min_conf, **det):
    """[(文字, 置信度, (x1, y1, x2, y2) 或 None)]"""
    eng = engine()
    with quiet():
        res = eng.predict(img, **det)
    out = []
    for r in res or []:
        d = r.json if hasattr(r, "json") else {}
        d = d.get("res", d)
        boxes = d.get("rec_boxes")
        boxes = list(boxes) if boxes is not None else []
        for i, (t, s) in enumerate(zip(d.get("rec_texts", []), d.get("rec_scores", []))):
            t = norm_text(t)
            if t and float(s) >= min_conf:
                b = boxes[i] if i < len(boxes) else None
                out.append((t, float(s), tuple(float(v) for v in b) if b is not None and len(b) == 4 else None))
    return out


def visual_lines(items):
    """同一行上、挨得近的几个框（一行字被拆成几段认）：返回 [[框序号…]…]，每组至少两个，从左到右。"""
    rows = []  # [y1, y2, [序号…]]
    boxed = [(i, it[2]) for i, it in enumerate(items) if it[2]]
    for i, (x1, y1, x2, y2) in sorted(boxed, key=lambda ib: (ib[1][1] + ib[1][3]) / 2):
        h = max(y2 - y1, 1.0)
        for r in rows:
            if min(y2, r[1]) - max(y1, r[0]) >= 0.6 * min(h, max(r[1] - r[0], 1.0)):
                r[0], r[1] = min(r[0], y1), max(r[1], y2)
                r[2].append(i)
                break
        else:
            rows.append([y1, y2, [i]])
    out = []
    for _, _, idx in rows:
        if len(idx) < 2:
            continue
        idx.sort(key=lambda i: items[i][2][0])
        grp = [idx[0]]
        for a, b in zip(idx, idx[1:]):
            ba, bb = items[a][2], items[b][2]
            if bb[0] - ba[2] <= 1.5 * max(ba[3] - ba[1], bb[3] - bb[1], 1.0):
                grp.append(b)
            else:
                if len(grp) > 1:
                    out.append(grp)
                grp = [b]
        if len(grp) > 1:
            out.append(grp)
    return out


def join_texts(ts):
    out = ts[0]
    for t in ts[1:]:
        out += ("" if re.search(f"[{CJK}]$", out) and re.match(f"[{CJK}]", t) else " ") + t
    return out


def index_rows(items):
    """每个框一行（行号 1、2…）；同一行被拆开的几个框再合成一行（行号 2+3），跨框的词也搜得到。"""
    rows = [(t, str(i), s) for i, (t, s, _) in enumerate(items, 1)]
    for grp in visual_lines(items):
        rows.append((join_texts([items[i][0] for i in grp]), "+".join(str(i + 1) for i in grp), min(items[i][1] for i in grp)))
    return rows


def decode_image(data: bytes, ext: str):
    """字节 → BGR 数组；解不开返回 None。微信电脑版的 .dat 图片是整文件异或一个字节，先按文件头试出密钥再解。"""
    import cv2
    import numpy as np

    if ext == ".dat" and len(data) > 4:
        for magic in (b"\xff\xd8\xff", b"\x89PNG", b"GIF8", b"BM", b"RIFF"):
            k = data[0] ^ magic[0]
            if all((data[i] ^ k) == magic[i] for i in range(1, len(magic))):
                data = (np.frombuffer(data, np.uint8) ^ k).tobytes()
                break
    img = cv2.imdecode(np.frombuffer(data, np.uint8), cv2.IMREAD_COLOR)
    if img is None:
        try:
            from PIL import Image

            with Image.open(io.BytesIO(data)) as im:
                im.seek(0)
                img = cv2.cvtColor(np.array(im.convert("RGB")), cv2.COLOR_RGB2BGR)
        except Exception:  # noqa: BLE001
            return None
    return img


def image_kind(path_l: str, ext: str):
    if ext in IDX_EXT or ext in HEIC_EXT:
        return True
    if ext == ".dat":  # 微信电脑版
        return "/filestorage/image/" in path_l or "/filestorage/msgattach/" in path_l
    if ext == "":  # 手机微信 image2 里的图没有扩展名
        return "/image2/" in path_l
    return False


def classify(path_l: str):
    """(层, 第 1 层里的类别序号)；不认返回 (None, None)"""
    if SYS_RX.search(path_l):
        return None, None
    apps = list(APP_RX.finditer(path_l))
    in_app = bool(apps) and not USER_AREA_RX.search(path_l, apps[-1].end())
    for i, (_, rx, app_ok) in enumerate(T1_RULES):
        if (app_ok or not in_app) and rx.search(path_l):
            return 1, i
    if UPLOAD_RX.search(path_l):
        return 2, 0
    if SKIP_RX.search(path_l):
        return None, None
    return (2, 0) if T2_RX.search(path_l) else (3, 0)


def ft_stamp(d: Path) -> str:
    """files.tsv 的大小和修改时间：认完以后清单变了（volkey 解开加密卷、并进新文件），新加的图要接着认"""
    try:
        st = (d / "files.tsv").stat()
    except OSError:
        return ""
    return f"{st.st_size}:{int(st.st_mtime)}"


class Evidence:
    """一块检材的候选图片和进度：case/<编号>/files.tsv → 候选；ocr.state → 认过的；ocr.tsv → 结果；ocr.idx → 进度摘要（JSON）。"""

    def __init__(self, d: Path, t3cap=T3_CAP):
        self.d, self.name, self.t3cap = d, d.name, t3cap
        self.src, self.roots, self.cands, self.n3all, self.heic = "", {}, [], 0, 0
        self.ft = ft_stamp(d)  # 读清单之前取：读的时候清单又变了，下次比对就对不上，会再读一遍
        self._load_list()
        self.done = {}  # spec -> (md5, 行数, 备注)
        sp = d / "ocr.state"
        if sp.is_file():
            for ln in sp.read_text(encoding="utf-8", errors="replace").splitlines():
                f = ln.split("\t")
                if len(f) >= 3 and f[0].startswith("fs"):
                    self.done[f[0]] = (f[1], int(f[2]) if f[2].isdigit() else 0, f[3] if len(f) > 3 else "")

    def _load_list(self):
        fp = self.d / "files.tsv"
        if not fp.is_file():
            return
        c1, c2, c3 = [], [], []
        with open(fp, encoding="utf-8", errors="replace") as fh:
            for ln in fh:
                if ln.startswith("#"):
                    s = ln.rstrip("\r\n")
                    if not self.src:
                        m = re.search(r"来源：(.+)$", s)
                        self.src = m.group(1).strip() if m else ""
                    m = re.match(r"# (fs\d+) = 本地目录 (.+)$", s)
                    if m:
                        self.roots[m.group(1)] = Path(m.group(2).strip())
                    continue
                f = ln.rstrip("\r\n").split("\t")
                if len(f) < 4 or f[2] != "f":
                    continue
                pl = f[1].lower().replace("\\", "/")
                base = pl.rsplit("/", 1)[-1]
                ext = os.path.splitext(base)[1] if "." in base else ""
                if not image_kind(pl, ext):
                    continue
                size = int(f[3]) if f[3].isdigit() else 0
                if size < MIN_BYTES or size > MAX_BYTES:
                    continue
                tier, sub = classify(pl)
                if tier is None:
                    continue
                spec = f"{f[0]}:{f[1]}"
                if ext in HEIC_EXT:
                    self.heic += 1
                    continue
                if tier == 1:
                    c1.append((sub, pl, spec, size, ext))
                elif tier == 2:
                    c2.append((-size, pl, spec, size, ext))
                elif size >= T3_MIN:
                    c3.append((-size, pl, spec, size, ext))
        self.n3all = len(c3)
        c1.sort()
        c2.sort()
        c3.sort()
        if self.t3cap >= 0:
            c3 = c3[: self.t3cap]
        self.cands = ([(1, T1_RULES[k][0], s, z, e) for k, _, s, z, e in c1]
                      + [(2, "", s, z, e) for _, _, s, z, e in c2] + [(3, "", s, z, e) for _, _, s, z, e in c3])

    def todo(self):
        return [c for c in self.cands if c[2] not in self.done]

    def summary(self, state, rate=None, note=""):
        tiers = {}
        for t, _, spec, _, _ in self.cands:
            d = tiers.setdefault(str(t), [0, 0, 0])
            d[1] += 1
            if spec in self.done:
                d[0] += 1
                d[2] += self.done[spec][1] > 0
        errs = sum(1 for v in self.done.values() if v[2].startswith("出错"))
        return {"name": self.name, "state": state, "updated": time.time(), "tiers": tiers, "t3_all": self.n3all,
                "t3_cap": self.t3cap, "heic": self.heic, "errors": errs, "rate": rate, "note": note, "ft": self.ft}

    def write_summary(self, *a, **k):
        s = self.summary(*a, **k)
        write_json(self.d / "ocr.idx", s)
        return s


def write_json(p: Path, obj):
    import json

    tmp = p.with_name(p.name + ".tmp")
    try:
        tmp.write_text(json.dumps(obj, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, p)
    except OSError:  # 别的进程正好在读：下次再写
        pass


def read_json(p: Path):
    import json

    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def pid_alive(pid) -> bool:
    """注意：Windows 上 os.kill(pid, 0) 会直接结束那个进程，不能拿来探活。"""
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return False
    if pid <= 0:
        return False
    if os.name == "nt":
        import ctypes

        k = ctypes.windll.kernel32
        k.OpenProcess.restype = ctypes.c_void_p
        k.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
        k.CloseHandle.argtypes = [ctypes.c_void_p]
        h = k.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            return False
        code = ctypes.c_ulong()
        ok = k.GetExitCodeProcess(h, ctypes.byref(code))
        k.CloseHandle(h)
        return bool(ok) and code.value == 259  # STILL_ACTIVE
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def worker_info(root: Path):
    """后台进程（case/ocr.lock）：活着返回锁里的信息，否则 None"""
    d = read_json(root / "ocr.lock")
    if d and pid_alive(d.get("pid")) and time.time() - float(d.get("beat", 0)) < STALE:
        return d
    return None


def take_lock(root: Path) -> bool:
    lp = root / "ocr.lock"
    for _ in range(2):
        try:
            fd = os.open(str(lp), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.close(fd)
            write_json(lp, {"pid": os.getpid(), "start": time.time(), "beat": time.time(), "cur": ""})
            return True
        except FileExistsError:
            if worker_info(root):
                return False
            try:
                lp.unlink()  # 上一个后台进程没收尾就没了
            except OSError:
                return False
    return False


def read_queue(root: Path):
    qp = root / "ocr.queue"
    try:
        names = [x.strip() for x in qp.read_text(encoding="utf-8").splitlines() if x.strip()]
    except OSError:
        return []
    return list(dict.fromkeys(names))


def write_queue(root: Path, names):
    qp = root / "ocr.queue"
    try:
        if names:
            qp.write_text("".join(n + "\n" for n in dict.fromkeys(names)), encoding="utf-8")
        elif qp.exists():
            qp.unlink()
    except OSError:
        pass


def enqueue(root: Path, names):
    have = set(read_queue(root))
    with open(root / "ocr.queue", "a", encoding="utf-8") as fh:
        for n in names:
            if n not in have:
                fh.write(n + "\n")
                have.add(n)


def set_low_priority():
    if os.name == "nt":
        import ctypes

        k = ctypes.windll.kernel32
        k.GetCurrentProcess.restype = ctypes.c_void_p
        k.SetPriorityClass.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
        k.SetPriorityClass(k.GetCurrentProcess(), 0x4000)  # BELOW_NORMAL_PRIORITY_CLASS
    else:
        try:
            os.nice(10)
        except OSError:
            pass


def src_path(src: str) -> Path:
    p = Path(src)
    return p if p.is_absolute() else ROOT / p


def fetch(ev: Evidence, batch, stage: Path, log):
    """[(候选, 本地文件 或 None, 出错原因, 是不是临时拷出来的)]：本地目录直接读；镜像里的用 dx fslist.py cpmany 一批拷到 stage。"""
    out, remote = {}, []
    for c in batch:
        fsid, path = c[2].split(":", 1)
        if fsid in ev.roots:
            p = ev.roots[fsid] / path.lstrip("/")
            out[c[2]] = (p, "", False) if p.is_file() else (None, "出错：文件不在了", False)
        else:
            remote.append(c)
    if remote:
        src = src_path(ev.src) if ev.src else None
        if not src or not src.exists():
            for c in remote:
                out[c[2]] = (None, f"出错：来源不在了（{ev.src or 'files.tsv 没写来源'}）", False)
        else:
            stage.mkdir(parents=True, exist_ok=True)
            for old in stage.iterdir():
                if old.is_file():
                    old.unlink()
            lst = stage / "_list.txt"
            lst.write_text("".join(c[2] + "\n" for c in remote), encoding="utf-8")
            try:
                r = subprocess.run([str(DX_PY), str(TOOLS / "fslist.py"), "cpmany", str(src), "--list", str(lst), "-o", str(stage)],
                                   capture_output=True, timeout=1800, cwd=str(ROOT))
                for ln in r.stdout.decode("utf-8", "replace").splitlines():
                    f = ln.split("\t")
                    if len(f) >= 5 and f[1]:
                        out[f[1]] = (Path(f[2]), "", True) if f[2] and not f[4] else (None, f"出错：拷不出来（{f[4][:80]}）", False)
                if r.returncode != 0:
                    log(f"[{ev.name}] cpmany 退出码 {r.returncode}：{r.stderr.decode('utf-8', 'replace').strip()[-300:]}")
            except (OSError, subprocess.TimeoutExpired) as e:
                log(f"[{ev.name}] cpmany 失败：{e}")
    return [(c, *out.get(c[2], (None, "出错：没拷出来", False))) for c in batch]


def run_worker(root: Path, a, log):
    """排队认 root（case 目录）下 ocr.queue 里每块检材的图：先所有检材的第 1 层，再第 2 层、第 3 层。"""
    import hashlib

    if not take_lock(root):
        log("已经有一个后台进程在认，不再开第二个")
        return 0
    if a.prio == "low":
        set_low_priority()
    det = {"text_det_limit_type": "max", "text_det_limit_side_len": a.side}
    evs, md5rows, outs, state_fh, stopped = {}, {}, {}, {}, False
    t_start, n_run, t_ocr = time.time(), 0, 0.0
    stage = ROOT / "tmp" / "ocr"
    lp = root / "ocr.lock"
    lock = {"pid": os.getpid(), "start": t_start, "beat": t_start, "cur": ""}

    def beat(cur="", ev=""):
        lock.update(beat=time.time(), cur=cur, ev=ev, n=n_run, rate=(t_ocr / n_run) if n_run else None)
        write_json(lp, lock)

    def ev_of(name):
        d = root / name
        ev = evs.get(name)
        if ev is None or ev.ft != ft_stamp(d):  # 第一次，或者 files.tsv 变了：重新挑图，认过的从 ocr.state 读回来
            ev = evs[name] = Evidence(d, a.t3)
            if not (d / "files.tsv").is_file():
                ev.write_summary("出错", note="没有 files.tsv")
        if name not in md5rows:
            md5rows[name] = {}
            tp = d / "ocr.tsv"
            if tp.is_file():
                for ln in tp.read_text(encoding="utf-8", errors="replace").splitlines()[1:]:
                    f = ln.split("\t")
                    if len(f) >= 5:
                        md5rows[name].setdefault(f[4], {}).setdefault(f[0], []).append((f[1], f[2], float(f[3] or 0)))
                md5rows[name] = {m: next(iter(v.values())) for m, v in md5rows[name].items()}  # 同一份内容只留一个文件的行
            for md5, n, note in ev.done.values():  # 认过、没字的图：ocr.tsv 里没有行，从 ocr.state 补上
                if md5 and n == 0 and not note.startswith("出错"):
                    md5rows[name].setdefault(md5, [])
        return evs[name]

    def writer(ev):
        if ev.name not in outs:
            tp = ev.d / "ocr.tsv"
            if tp.is_file() and tp.stat().st_size:
                with open(tp, encoding="utf-8", errors="replace") as fh:
                    first = fh.readline().rstrip("\r\n")
                if first != IDX_HEADER:  # 以前手动 ocr --tsv 存的明细：改名留着，索引从头写
                    k, old = 0, ev.d / "ocr_手动.tsv"
                    while old.exists():
                        k += 1
                        old = ev.d / f"ocr_手动{k}.tsv"
                    os.replace(tp, old)
                    log(f"[{ev.name}] ocr.tsv 不是索引的格式（以前手动存的），改名为 {old.name}")
            new = not tp.is_file() or tp.stat().st_size == 0
            outs[ev.name] = open(tp, "a", encoding="utf-8", newline="\n")
            if new:
                outs[ev.name].write(IDX_HEADER + "\n")
            state_fh[ev.name] = open(ev.d / "ocr.state", "a", encoding="utf-8", newline="\n")
        return outs[ev.name], state_fh[ev.name]

    try:
        beat()
        loaded = False
        while True:
            queue = read_queue(root)
            plan = []
            for qi, name in enumerate(queue):
                ev = ev_of(name)
                td = ev.todo()
                if not td:
                    idx = read_json(ev.d / "ocr.idx") or {}
                    if (ev.d / "files.tsv").is_file() and (idx.get("state") != "完成" or idx.get("ft") != ev.ft):
                        ev.write_summary("完成", lock.get("rate"))
                    continue
                plan.append((td[0][0], qi, name))
            if not plan:
                break
            if (root / "ocr.stop").exists():
                stopped = True
                break
            tier, _, name = min(plan)
            ev = evs[name]
            batch = [c for c in ev.todo() if c[0] == tier][:BATCH]
            if not loaded:
                t0 = time.time()
                beat("加载模型")
                engine(a.threads)
                loaded = True
                log(f"模型加载 {time.time() - t0:.0f} 秒；线程 {a.threads}，检测边长上限 {a.side}，优先级 {a.prio}")
            ev.write_summary("在认", lock.get("rate"))
            log(f"[{name}] 第 {tier} 层：这批 {len(batch)} 张（还剩 {len(ev.todo())} 张）")
            beat("拷图", name)
            tsv, st = writer(ev)
            for c, path, err, staged in fetch(ev, batch, stage / name, log):
                if (root / "ocr.stop").exists():
                    stopped = True
                rows, note, md5 = [], err, ""
                if path and not stopped:
                    t1 = time.time()
                    try:
                        data = path.read_bytes()
                        md5 = hashlib.md5(data).hexdigest()
                        if md5 in md5rows[name]:
                            rows, note = md5rows[name][md5], "同内容已认过"
                        else:
                            img = decode_image(data, c[4])
                            if img is None:
                                note = "出错：解不开（不是图片或格式不认）"
                            elif min(img.shape[:2]) >= 16:
                                rows = index_rows(ocr_items(img, a.min, **det))
                                md5rows[name][md5] = rows
                                n_run += 1
                                t_ocr += time.time() - t1
                    except Exception as e:  # noqa: BLE001
                        note = f"出错：{type(e).__name__}: {str(e)[:120]}"
                if staged and path:
                    try:
                        path.unlink()
                    except OSError:
                        pass
                if stopped:
                    continue
                for t, ln, s in rows:
                    tsv.write(f"{c[2]}\t{t}\t{ln}\t{s:.2f}\t{md5}\n")
                tsv.flush()
                note = re.sub(r"\s+", " ", note)
                st.write(f"{c[2]}\t{md5}\t{len(rows)}\t{note}\n")
                st.flush()
                ev.done[c[2]] = (md5, len(rows), note)
                beat(c[2], name)
                ev.write_summary("在认", lock.get("rate"))
            ev.write_summary("在认", lock.get("rate"))
            if stopped:
                break
    finally:
        for fh in list(outs.values()) + list(state_fh.values()):
            fh.close()
        rate = (t_ocr / n_run) if n_run else None
        left = []
        for name in read_queue(root):
            ev = evs.get(name) or ev_of(name)
            if ev.todo():
                left.append(name)
                ev.write_summary("已停" if stopped else "没认完", rate)
            elif (ev.d / "files.tsv").is_file():
                ev.write_summary("完成", rate)
        write_queue(root, [] if stopped else left)
        import shutil

        for name in evs:
            shutil.rmtree(stage / name, ignore_errors=True)
        try:
            (root / "ocr.stop").unlink()  # 停止请求只对这个进程有效
        except OSError:
            pass
        try:
            lp.unlink()
        except OSError:
            pass
        log(f"{'已按要求停下' if stopped else '队列认完'}：这次认了 {n_run} 张"
            + (f"，平均 {rate:.1f} 秒一张" if rate else "") + f"，用时 {time.time() - t_start:.0f} 秒")
    return 0


def fmt_status(root: Path, names):
    w = worker_info(root)
    queue = read_queue(root)
    out = []
    if w:
        rate = w.get("rate")
        out.append(f"后台进程在跑（pid {w['pid']}，开始于 {time.strftime('%m-%d %H:%M', time.localtime(w['start']))}，"
                   f"这次认了 {w.get('n', 0)} 张" + (f"，约 {rate:.1f} 秒一张" if rate else "") + f"）；正在：{w.get('cur') or '准备'}")
    else:
        out.append("后台没有在认" + (f"（排队的还有：{'、'.join(queue)}，用 ocr index {queue[0]} 接着认）" if queue else ""))
    for name in names:
        ev = Evidence(root / name, T3_CAP)
        idx = read_json(root / name / "ocr.idx") or {}
        if not (root / name / "files.tsv").is_file():
            out.append(f"{name}：没有 files.tsv，不能建索引")
            continue
        cap = idx.get("t3_cap", T3_CAP)
        if cap != T3_CAP:
            ev = Evidence(root / name, cap)
        s = ev.summary(idx.get("state", "没开始"))
        state = s["state"]
        if w and w.get("ev") == name:
            state = "在认"
        elif w and name in queue:
            state = "排队等着认"
        elif state == "在认":
            state = "停了（后台进程不在了；接着认：ocr index " + name + "）"
        elif state == "已停":
            state = "已停（按 --stop 停下的；接着认：ocr index " + name + "，或 ocr index --all）"
        elif state == "完成" and idx.get("ft") != ev.ft:
            state = "认完以后文件清单变了，新加的图还没认（接着认：ocr index " + name + "）"
        elif state == "没认完":
            state = "没认完（后台进程出错退出了，看 " + (root / "ocr.out").as_posix() + "；接着认：ocr index " + name + "）"
        if not sum(v[1] for v in s["tiers"].values()):
            out.append(f"{name}：没有要认的图（系统和程序自带的图、资源图标不认"
                       + (f"；HEIC {s['heic']} 张认不了" if s["heic"] else "") + "）")
            continue
        tsv = (root / name / "ocr.tsv")
        out.append(f"{name}：{state}；结果 {tsv.as_posix() if tsv.is_file() else '（还没有）'}")
        rate = (w or {}).get("rate") or idx.get("rate")
        for t in ("1", "2", "3"):
            dn, tot, hit = s["tiers"].get(t, [0, 0, 0])
            if not tot:
                continue
            extra = f"（共 {s['t3_all']} 张够大的，只认最大的 {tot} 张）" if t == "3" and s["t3_all"] > tot else ""
            mins = (tot - dn) * rate / 60 if rate and tot > dn and state.startswith(("在认", "排队")) else None
            eta = "" if mins is None else f"，还要约 {mins:.0f} 分钟" if mins >= 1 else "，还要不到 1 分钟"
            out.append(f"  第 {t} 层 {TIER_DESC[int(t)]}：已认 {dn}/{tot}，有字的 {hit} 张{extra}{eta}")
        if s["heic"]:
            out.append(f"  HEIC/HEIF {s['heic']} 张认不了（这套环境解不开）：看 PhotoData/Thumbnails 下同名的 JPG 缩略图，或在火眼里看")
        if s["errors"]:
            out.append(f"  出错 {s['errors']} 张（原因在 {(root / name / 'ocr.state').as_posix()} 第 4 列）")
    return "\n".join(out)


def map_line(root: Path, name: str) -> str:
    """case/MAP.md 里这块检材的图片 OCR 索引一行（tools/casemap.py 调）：结果在哪、认到哪了、没认完怎么办。没有要认的图返回空串。"""
    idx = read_json(root / name / "ocr.idx") or {}
    w = worker_info(root)
    busy = bool(w) and (name in read_queue(root) or w.get("ev") == name)
    tiers = idx.get("tiers") or {}
    tot = sum(v[1] for v in tiers.values())
    dn = sum(v[0] for v in tiers.values())
    hit = sum(v[2] for v in tiers.values())
    head = f"- 图片里的字（OCR 索引）：case/{name}/ocr.tsv，cs 能搜（每行：文件、文字、行号、置信度、MD5）"
    if not idx:
        return head + f" —— 后台刚开始认；进度 `ocr index {name} --status`" if busy else ""
    if not tot:
        return ""
    stale = idx.get("ft") != ft_stamp(root / name)
    if idx.get("state") == "完成" and not stale:
        body = f" —— {tot} 张都认完了，有字的 {hit} 张"
    else:
        if busy:
            how = "后台在认"
        elif idx.get("state") == "已停":
            how = f"按 --stop 停着（接着认 `ocr index {name}`）"
        elif stale:
            how = f"文件清单后来变了，新加的图还没认（`ocr index {name}`）"
        else:
            how = f"后台没在认（接着认 `ocr index {name}`）"
        body = (f" —— {how}：已认 {dn}/{tot} 张（先认相册、截图、下载、聊天收发的图，再认缩略图和其余的）；"
                f"没认到的图 cs 搜不到，急用就把那个目录交给 `ocr <目录>` 直接认（镜像里的先 fslist.py cp 拷出来）；"
                f"进度 `ocr index {name} --status`")
    heic = idx.get("heic") or 0
    return head + body + (f"；HEIC {heic} 张认不了" if heic else "")


def list_cands(root: Path, name, n, t3):
    ev = Evidence(root / name, t3)
    if not ev.cands:
        print(f"{name}：没有要认的图（{'没有 files.tsv' if not (root / name / 'files.tsv').is_file() else '候选为 0'}）")
        return 0
    from collections import Counter

    cnt = Counter((c[0], c[1]) for c in ev.cands)
    print(f"{name}：候选 {len(ev.cands)} 张（第 3 层够大的共 {ev.n3all} 张，上限 {t3}；HEIC {ev.heic} 张认不了）")
    for (t, sub), k in sorted(cnt.items()):
        print(f"  第 {t} 层{(' ' + sub) if sub else ''}：{k} 张")
    for t in (1, 2, 3):
        sel = [c for c in ev.cands if c[0] == t][:n]
        if sel:
            print(f"第 {t} 层前 {len(sel)} 张：")
            for c in sel:
                print(f"  {c[2]}\t{c[3]}{'（已认）' if c[2] in ev.done else ''}")
    return 0


def spawn_worker(root: Path, a):
    out = open(root / "ocr.out", "a", encoding="utf-8")
    cmd = [sys.executable, "-I", "-X", "utf8", str(Path(__file__).resolve()), "index", "--worker", "--root", str(root),
           "--threads", str(a.threads), "--side", str(a.side), "--t3", str(a.t3), "--min", str(a.min), "--prio", a.prio]
    p = None
    if os.name == "nt":
        # CREATE_NO_WINDOW 而不是 DETACHED_PROCESS：venv 的 python.exe 是个启动器，真解释器是它的子进程，
        # 父进程没有控制台时子进程会自己弹一个黑窗口。BREAKAWAY：调用方（终端、pi 的 bash 工具）在作业对象里、
        # 命令结束就连子进程一起结束时，后台进程要脱离出来；作业不允许脱离就退回不带它的。
        flags = subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP
        if a.prio == "low":
            flags |= subprocess.BELOW_NORMAL_PRIORITY_CLASS
        for extra in (subprocess.CREATE_BREAKAWAY_FROM_JOB, 0):
            try:
                p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT,
                                     creationflags=flags | extra, close_fds=True, cwd=str(ROOT))
                break
            except OSError:
                continue
    else:
        p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT, close_fds=True,
                             cwd=str(ROOT), start_new_session=True)
    out.close()
    if p is None:
        return False
    for _ in range(40):  # 等它拿到锁（几秒）
        if worker_info(root):
            return True
        if p.poll() is not None:
            return bool(worker_info(root))
        time.sleep(0.25)
    return False


def cmd_index(argv):
    ap = argparse.ArgumentParser(prog="ocr index", description="给检材的图片建 OCR 索引：case/<编号>/ocr.tsv，cs 能搜图里的字")
    ap.add_argument("names", nargs="*", help="检材编号（case/ 下的目录名）；--all 是所有有 files.tsv 的")
    ap.add_argument("--all", action="store_true", help="所有有 files.tsv 的检材（已经认完的跳过；按 --stop 停下的接着认）")
    ap.add_argument("--status", action="store_true", help="看进度")
    ap.add_argument("--list", type=int, nargs="?", const=15, help="只看会认哪些图（每层前 N 张），不认")
    ap.add_argument("--stop", action="store_true", help="让后台进程认完手上这张就停（之后 ocr index <编号> 接着认）")
    ap.add_argument("--fg", action="store_true", help="在前台认完再返回（默认交给后台进程，马上返回）")
    ap.add_argument("--auto", action="store_true", help="prep/casemap 自动调用：有检材按 --stop 暂停着就什么都不做")
    ap.add_argument("--threads", type=int, default=THREADS,
                    help=f"推理线程（默认 {THREADS}；这台机器上 6 最快，再多反而慢）")
    ap.add_argument("--side", type=int, default=1280, help="文字检测时把图缩到最长边不超过它（默认 1280；认字仍用原图）")
    ap.add_argument("--t3", type=int, default=T3_CAP, help=f"第 3 层最多认几张（默认 {T3_CAP}，-1 不限）")
    ap.add_argument("--min", type=float, default=0.5, help="置信度下限（默认 0.5）")
    ap.add_argument("--prio", choices=("low", "normal"), default="low", help="后台进程优先级（默认 low：低于正常，不和前台抢）")
    ap.add_argument("--root", help=argparse.SUPPRESS)  # case 目录（测试用）
    ap.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    root = Path(a.root).resolve() if a.root else CASE
    root.mkdir(parents=True, exist_ok=True)

    def log(msg):
        print(f"[{time.strftime('%m-%d %H:%M:%S')}] {msg}", flush=True)

    if a.worker:
        limit_threads(a.threads)
        return run_worker(root, a, log)
    if a.stop:
        if worker_info(root):
            (root / "ocr.stop").write_text("stop\n", encoding="utf-8")
            print("已让后台进程停下（认完手上这张）；接着认：ocr index <编号>")
        else:
            print("后台没有在认")
        return 0
    names = list(a.names)
    if a.all:
        for d in sorted(p for p in root.iterdir() if (p / "files.tsv").is_file()):
            idx = read_json(d / "ocr.idx") or {}
            if idx.get("state") == "完成" and idx.get("ft") == ft_stamp(d) and d.name not in names:
                continue
            names.append(d.name)
    if a.list is not None:
        for n in names or [""]:
            list_cands(root, n, a.list, a.t3)
        return 0
    if a.auto and not a.status:
        paused = [p.name for p in root.iterdir() if (read_json(p / "ocr.idx") or {}).get("state") == "已停"]
        if paused:
            print(f"图片 OCR 索引按 --stop 暂停着（{'、'.join(paused)}），不自动开；接着认：ocr index --all")
            return 0
        if not names:
            print("没有要建图片 OCR 索引的检材（都认完了，或者没有 files.tsv）")
            return 0
    if a.status or not names:
        shown = names or [p.name for p in sorted(root.iterdir()) if (p / "ocr.idx").is_file() or p.name in read_queue(root)]
        print(fmt_status(root, shown))
        return 0
    missing = [n for n in names if not (root / n / "files.tsv").is_file()]
    for n in missing:
        print(f"{n}：case/{n}/files.tsv 不存在，先列文件清单（dx tools/fslist.py <检材> --name {n}）")
    names = [n for n in names if n not in missing]
    if not names:
        return 2
    enqueue(root, names)
    if not worker_info(root):
        try:
            (root / "ocr.stop").unlink()
        except OSError:
            pass
    if a.fg:
        if worker_info(root):
            print("后台进程已经在认，排进它的队列了；前台不再开一个。进度：ocr index --status")
            return 0
        return run_worker(root, a, log)
    if worker_info(root):
        print(f"排进后台进程的队列：{'、'.join(names)}")
    elif spawn_worker(root, a):
        print(f"已在后台开始认（优先级 {a.prio}，日志 {(root / 'ocr.out').as_posix()}）：{'、'.join(names)}")
    else:
        print(f"后台进程没起来，看日志 {(root / 'ocr.out').as_posix()}")
        return 1
    if not a.auto:
        print(fmt_status(root, names))
    return 0


def main():
    for s in (sys.stdout, sys.stderr):
        s.reconfigure(encoding="utf-8", errors="replace")
    if sys.argv[1:2] == ["index"]:
        return cmd_index(sys.argv[2:])
    ap = argparse.ArgumentParser(description="离线 OCR（PaddleOCR）；--spec 认音频频谱图里的字")
    ap.add_argument("inputs", nargs="+", help="图片或目录；--spec 时是音频文件")
    ap.add_argument("--spec", action="store_true", help="把输入当音频：画频谱图再认字")
    ap.add_argument("--min", type=float, default=0.5, help="置信度下限（默认 0.5）")
    ap.add_argument("--tsv", help="图片模式：另存明细 TSV")
    a = ap.parse_args()
    limit_threads(THREADS)
    if a.spec:
        return cmd_spec(a.inputs, a.min)
    return cmd_images(a.inputs, a.min, a.tsv)


if __name__ == "__main__":
    sys.exit(main())
