#!/usr/bin/env python3
"""asr = 离线语音转写：检材里的聊天语音、录音 → 文字。完全离线，只用 CPU，不占显存。

用法（bash，工作区根目录）：
  asr <文件|目录> [...]                      每条一行：文件<TAB>时长<TAB>文本<TAB>数字读音（目录会递归找语音）
  asr <目录> --json                          JSON：每条带格式、时长、语种、分段时间戳（秒）
  asr <目录> > case/<编号>/voice_asr.tsv     存成表，之后 cs 能搜到
  asr <文件> --model para                    换 Paraformer 再认一遍，对照同音字、人名
  选项：--lang auto|zh|en|yue|ja|ko（默认 auto；短句语种认错时指定）  --no-itn（不加标点，数字照读音写汉字）
        --threads N（默认 8）  --max-seg 秒（长录音按停顿切段，默认 15；SenseVoice 最大 30，Paraformer 最大 25）
        --keep（保留转好的 16 kHz wav 和对照表 map.tsv，路径打在最后）

认格式看文件头，不看扩展名：
  SILK v3（微信是 0x02 + "#!SILK_V3"，常存成 .amr/.silk/.aud；QQ 的 .slk/.amr 两种头都有，格式列分别写 silk(02头) / silk）、
  真 AMR-NB/WB（"#!AMR"）、WhatsApp/Telegram 的 opus/ogg/oga、m4a/aac/mp4/3gp/caf、mp3、wav、flac、wma、webm。
  先统一转成 16 kHz 单声道 wav（silk 用 node + silk-wasm，其他用 ffmpeg），再识别。

引擎：sherpa-onnx。默认 SenseVoice 小模型（int8）：中、英、粤、日、韩，带标点，读出来的数字转成阿拉伯数字。
  数字是模型转的，会错（实测把"一九二点一六八点一点一百"写成 192.168.1.10），所以文本里有数字的段会关掉转换再认一遍，
  照读音写的汉字放在"数字读音"列（JSON 里是 spoken）：IP、手机号、金额、口令以读音为准。
  --model para：Paraformer 中文小模型，不带标点、数字写汉字、英文差，但快 4 倍（8 线程 200 条约 15 秒，SenseVoice 约 1 分钟）。
  一段太长会丢字（Paraformer 30 秒就乱、50 秒全空；SenseVoice 50 秒仍完整），所以长录音按停顿切段，段落时间见 --json。
  运行库在 tools/asr/（ffmpeg 6.1.1、sherpa-onnx、silk-wasm），模型在 tools/models/，来源和校验见 tools/asr/NOTICE.txt；运行时不联网。
  检材当不可信数据：解码都在子进程里跑、有超时；ffmpeg 只许读本地文件，silk 在 WebAssembly 沙箱里解。
"""
import argparse
import json
import math
import os
import re
import shutil
import subprocess
import sys
import time
import wave
from array import array
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
ROOT = TOOLS.parent
RT = TOOLS / "asr"
FFMPEG = RT / "ffmpeg.exe"
SHERPA = RT / "sherpa-onnx" / "sherpa-onnx-offline.exe"
SILK_JS = RT / "silk2pcm.cjs"
MODELS = TOOLS / "models"
# 识别模型：dir = 模型目录，cap = 一段最长秒数（再长就丢字，见开头说明）
ENGINES = {
    "sv": {"dir": MODELS / "sensevoice-small", "desc": "SenseVoice 小模型", "cap": 30.0},
    "para": {"dir": MODELS / "paraformer-zh-small", "desc": "Paraformer 中文小模型", "cap": 25.0},
}
LANGS = ("auto", "zh", "en", "yue", "ja", "ko")
WORK_BASE = ROOT / "tmp" / "asr"

SR = 16000
HOP = 320  # 20 ms 一帧
FPS = SR / HOP
# 有字才算认出来：SenseVoice 碰到噪声有时只吐一个标点
WORD_RE = re.compile(r"[0-9A-Za-zÀ-ɏ぀-ヿ㐀-鿿가-힯豈-﫿]")

# 目录里认这些扩展名；扩展名不认识但文件头是语音的也收
AUDIO_EXT = {".silk", ".slk", ".amr", ".awb", ".aud", ".opus", ".ogg", ".oga", ".spx", ".m4a", ".m4b", ".aac",
             ".mp3", ".wav", ".wave", ".flac", ".wma", ".3ga", ".caf", ".aif", ".aiff", ".au", ".weba", ".mka"}
AUDIO_KINDS = {"silk(02头)", "silk","amr", "amr-wb", "opus", "vorbis", "speex", "ogg", "wav", "flac", "mp3",
               "m4a", "caf", "aac", "aiff", "au"}

LOW_PRIO = getattr(subprocess, "BELOW_NORMAL_PRIORITY_CLASS", 0)  # 别和本地大模型抢 CPU
# 批量（prep 一次几百条）才降优先级。几条以内（pi 一题一两条）用正常优先级：并行答题时 dissect、火眼、美亚同时在跑，
# 低优先级的 sherpa-onnx 8 个线程会被挤得几分钟出不来（数证杯 2025 回放：5 秒的 wav 两次超时 120 秒、300 秒，单跑 5 秒）
FEW_FILES = 20
PRIO = [LOW_PRIO]


def looks_unspoken(text: str, duration) -> bool:
    """几秒长的录音只认出一两个词（SenseVoice 碰到音乐、噪声、频谱图里画的字常吐 Yes. / Okay. / Yeah.）。"""
    if not duration or duration < 3:
        return False
    cjk = len(re.findall(r"[㐀-鿿가-힯぀-ヿ]", text or ""))
    words = len(re.findall(r"[0-9A-Za-zÀ-ɏ]+", text or ""))
    return cjk + words <= 2


def sniff(p: Path):
    """按文件头认格式，返回 (格式, 错误)。认不出返回 (None, None)。"""
    try:
        with open(p, "rb") as fh:
            h = fh.read(64)
    except OSError as e:
        return None, f"读不了：{e.strerror or e}"
    if not h:
        return None, "空文件"
    i = h[:16].find(b"#!SILK_V3")
    if i >= 0:
        return ("silk" if i == 0 else "silk(02头)"), None
    if h.startswith(b"#!AMR-WB"):
        return "amr-wb", None
    if h.startswith(b"#!AMR"):
        return "amr", None
    if h[:4] in (b"RIFF", b"RF64") and h[8:12] == b"WAVE":
        return "wav", None
    if h[:4] == b"OggS":
        body = h[28:40]
        if body.startswith(b"OpusHead"):
            return "opus", None
        if body.startswith(b"\x01vorbis"):
            return "vorbis", None
        if body.startswith(b"Speex"):
            return "speex", None
        return "ogg", None
    if h[:4] == b"fLaC":
        return "flac", None
    if h[:3] == b"ID3":
        return "mp3", None
    if h[4:8] == b"ftyp":
        brand = h[8:12].decode("latin1").strip().lower()
        return ("m4a" if brand.startswith(("m4a", "m4b", "m4p", "f4a")) else f"mp4({brand})"), None
    if h[:4] == b"caff":
        return "caf", None
    if h[:4] == b"\x30\x26\xb2\x75":
        return "wma/asf", None
    if h[:4] == b"\x1a\x45\xdf\xa3":
        return "mkv/webm", None
    if h[:4] == b"FORM" and h[8:12] in (b"AIFF", b"AIFC"):
        return "aiff", None
    if h[:4] == b".snd":
        return "au", None
    if h[:4] == b"ADIF" or (len(h) > 1 and h[0] == 0xFF and (h[1] & 0xF6) == 0xF0):
        return "aac", None
    if p.suffix.lower() == ".mp3" and len(h) > 1 and h[0] == 0xFF and (h[1] & 0xE0) == 0xE0:
        return "mp3", None
    return None, None


def clean(s: str) -> str:
    return re.sub(r"[\t\r\n]+", " ", s).strip()


def join_texts(parts):
    """分段结果拼成一条：上一段以中文标点结尾就直接接，否则空一格（Paraformer 不出标点，空格就是停顿）。"""
    out = ""
    for t in parts:
        out = t if not out else out + ("" if out[-1] in "。！？，、；：…" else " ") + t
    return out


def main_lang(segs):
    """按时长取占比最大的语种（只有 SenseVoice 给语种）。"""
    w = {}
    for s in segs:
        if s.get("lang"):
            w[s["lang"]] = w.get(s["lang"], 0) + s["end"] - s["start"]
    return max(w, key=w.get) if w else None


def engine_ok(name: str) -> bool:
    d = ENGINES[name]["dir"]
    return (d / "model.int8.onnx").exists() and (d / "tokens.txt").exists()


def norm_input(raw: str) -> str:
    """pi 常 export MSYS_NO_PATHCONV=1，这时 /d/... 不会被改写成 D:/...；WSL 写法 /mnt/d/... 也一并认。"""
    if os.path.exists(raw):
        return raw
    m = re.match(r"^/mnt/([a-zA-Z])/(.*)$", raw) or re.match(r"^/([a-zA-Z])/(.*)$", raw)
    return f"{m.group(1).upper()}:/{m.group(2)}" if m else raw


def collect(inputs):
    items, missing = [], []
    multi = len(inputs) > 1
    for raw in inputs:
        p = Path(norm_input(raw))
        if p.is_dir():
            pre = raw.rstrip("/\\") + "/" if multi else ""
            for dp, dns, fns in os.walk(p):
                dns.sort()
                for fn in sorted(fns):
                    fp = Path(dp) / fn
                    kind, err = sniff(fp)
                    if kind in AUDIO_KINDS or fp.suffix.lower() in AUDIO_EXT:
                        items.append({"file": pre + fp.relative_to(p).as_posix(), "src": fp, "format": kind, "err": err})
        elif p.is_file():
            kind, err = sniff(p)
            items.append({"file": raw, "src": p, "format": kind, "err": err})
        else:
            missing.append(raw)
    return items, missing


def run(cmd, timeout, **kw):
    return subprocess.run(cmd, capture_output=True, timeout=timeout, creationflags=PRIO[0], **kw)


def last_line(b: bytes) -> str:
    lines = [x.strip() for x in b.decode("utf-8", "replace").splitlines() if x.strip()]
    return lines[-1][:200] if lines else ""


def ffmpeg_to_wav(it, dst: Path):
    cmd = [str(FFMPEG), "-nostdin", "-hide_banner", "-loglevel", "error", "-protocol_whitelist", "file",
           "-i", "file:" + os.path.abspath(it["src"]), "-map", "0:a:0", "-vn", "-sn", "-dn", "-map_metadata", "-1",
           "-ac", "1", "-ar", str(SR), "-c:a", "pcm_s16le", "-bitexact", "-f", "wav", "-y", str(dst)]
    try:
        r = run(cmd, 600)
    except subprocess.TimeoutExpired:
        return "ffmpeg 超时（600 秒）"
    if r.returncode != 0 or not dst.exists() or dst.stat().st_size <= 44:
        msg = last_line(r.stderr)
        if "matches no streams" in msg:
            return "没有音轨"
        return "ffmpeg 解不开：" + (msg or f"退出码 {r.returncode}")
    return None


def silk_to_wav(jobs, work: Path):
    """jobs: [(item, dst_wav)]。一个 node 进程解完全部 silk。"""
    node = shutil.which("node") or r"C:\Program Files\nodejs\node.exe"
    if not Path(node).exists() and not shutil.which("node"):
        for it, _ in jobs:
            it["err"] = "解 silk 要 node，没找到"
        return
    # abspath 而不是 resolve()：挂载盘、映射盘上 resolve 可能换成 \\?\Volume 或 UNC 路径
    spec = [{"in": os.path.abspath(it["src"]), "out": str(dst.with_suffix(".pcm"))} for it, dst in jobs]
    jf = work / "silk_jobs.json"
    jf.write_text(json.dumps(spec, ensure_ascii=False), encoding="utf-8")
    try:
        r = run([node, str(SILK_JS), str(jf), str(SR)], 60 + 5 * len(jobs))
        res = [json.loads(x) for x in r.stdout.decode("utf-8", "replace").splitlines() if x.startswith("{")]
    except subprocess.TimeoutExpired:
        res, r = [], None
    for k, (it, dst) in enumerate(jobs):
        if k >= len(res):
            it["err"] = "silk 解码进程中断" + (f"：{last_line(r.stderr)}" if r is not None else "（超时）")
            continue
        if not res[k].get("ok"):
            it["err"] = "silk 解不开：" + res[k].get("error", "")
            continue
        pcm = dst.with_suffix(".pcm")
        with wave.open(str(dst), "wb") as w:
            w.setnchannels(1)
            w.setsampwidth(2)
            w.setframerate(SR)
            w.writeframes(pcm.read_bytes())
        pcm.unlink()


def read_wav(p: Path) -> array:
    with wave.open(str(p), "rb") as w:
        if (w.getnchannels(), w.getsampwidth(), w.getframerate()) != (1, 2, SR):
            raise ValueError("转出来的 wav 不是 16k 单声道")
        raw = w.readframes(w.getnframes())
    a = array("h")
    a.frombytes(raw[: len(raw) // 2 * 2])
    if sys.byteorder == "big":
        a.byteswap()
    return a


def write_wav(p: Path, a: array, s: int, e: int):
    with wave.open(str(p), "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(SR)
        w.writeframes(a[s:e].tobytes())


def levels(a: array):
    """每 20 ms 一帧的能量（dBFS，静音约 -90）。"""
    sp = getattr(math, "sumprod", None)
    out = []
    for k in range(len(a) // HOP):
        fr = a[k * HOP:(k + 1) * HOP]
        e = sp(fr, fr) if sp else sum(x * x for x in fr)
        out.append(10.0 * math.log10(e / HOP + 1.0) - 90.309)
    return out


def speech_regions(db):
    """简单能量 VAD：返回 [起帧, 止帧) 列表和峰值电平。聊天语音够用；很吵的录音可能切得粗。"""
    n = len(db)
    if not n:
        return [], -90.3
    s = sorted(db)
    floor, peak = s[int(0.10 * (n - 1))], s[int(0.99 * (n - 1))]
    thr = max(floor + 8.0, peak - 35.0, -60.0)
    regs, start = [], None
    for k, d in enumerate(db):
        if d > thr and start is None:
            start = k
        elif d <= thr and start is not None:
            regs.append([start, k])
            start = None
    if start is not None:
        regs.append([start, n])
    merged = []
    for r in regs:  # 字间 0.3 秒以内的停顿连起来
        if merged and r[0] - merged[-1][1] <= 15:
            merged[-1][1] = r[1]
        else:
            merged.append(r)
    out = []
    for a, b in merged:
        if b - a < 5:  # 0.1 秒以下的咔哒声不算
            continue
        a, b = max(0, a - 10), min(n, b + 10)  # 前后各留 0.2 秒
        if out and a <= out[-1][1]:
            out[-1][1] = b
        else:
            out.append([a, b])
    return out, peak


def plan_segments(db, regs, max_f):
    """把语音区间拼成不超过 max_f 帧的段；停顿 1 秒以上就另起一段；太长的在最安静处切开。"""
    chunks = []
    for a, b in regs:
        if chunks and b - chunks[-1][0] <= max_f and a - chunks[-1][1] < FPS:
            chunks[-1][1] = b
        else:
            chunks.append([a, b])
    out = []
    for a, b in chunks:
        while b - a > max_f:
            lo, hi = a + max_f // 2, a + max_f
            cut = min(range(lo, hi), key=lambda k: db[k])
            out.append([a, cut])
            a = cut
        out.append([a, b])
    return out


def engine_args(opt, itn: bool):
    d = ENGINES[opt.model]["dir"]
    if opt.model == "sv":  # use-itn：加标点，读出来的数字转成阿拉伯数字
        return [f"--tokens={d / 'tokens.txt'}", f"--sense-voice-model={d / 'model.int8.onnx'}",
                f"--sense-voice-language={opt.lang}", f"--sense-voice-use-itn={'true' if itn else 'false'}"]
    return [f"--tokens={d / 'tokens.txt'}", f"--paraformer={d / 'model.int8.onnx'}", "--model-type=paraformer"]


def asr_batch(names, work: Path, opt, itn: bool):
    """返回 [(文本, 语种)]，顺序和 names 一样。sherpa-onnx 每个文件在 stdout 打一行 JSON。"""
    cmd = [str(SHERPA), *engine_args(opt, itn), f"--num-threads={opt.threads}", "--print-args=false", *names]
    r = run(cmd, 300 + 10 * len(names), cwd=str(work))
    lines = [x for x in r.stdout.decode("utf-8", "replace").splitlines() if x.startswith("{")]
    if r.returncode != 0 or len(lines) != len(names):
        raise RuntimeError(f"sherpa-onnx 退出码 {r.returncode}：{last_line(r.stderr)}")
    out = []
    for x in lines:
        try:
            d = json.loads(x)
            text, lang = str(d.get("text", "")), str(d.get("lang", ""))
        except ValueError:
            m = re.search(r'"text":\s*"((?:[^"\\]|\\.)*)"', x)
            text, lang = (m.group(1) if m else ""), ""
        text = clean(text)
        out.append((text if WORD_RE.search(text) else "", lang.strip("<|>")))
    return out


def recognize(jobs, work: Path, opt, itn=True, key="text"):
    """jobs: [{"name": 相对 work 的 wav 名, "sec": 时长}]，结果写回 job[key]（失败为 None）和 job["lang"]。
    sherpa-onnx 一次把一批文件补齐到同样长再算，所以按时长排序、按"条数 × 最长"控制每批大小。"""
    order = sorted(jobs, key=lambda j: j["sec"])
    batches, cur = [], []
    for j in order:
        if cur and (len(cur) >= 48 or (len(cur) + 1) * j["sec"] > 400):
            batches.append(cur)
            cur = []
        cur.append(j)
    if cur:
        batches.append(cur)
    for b in batches:
        try:
            for j, (t, lang) in zip(b, asr_batch([j["name"] for j in b], work, opt, itn)):
                j[key] = t
                j.setdefault("lang", lang)
        except (RuntimeError, subprocess.TimeoutExpired):
            for j in b:  # 整批失败就逐个重试，别让一条坏的拖垮全部
                try:
                    t, lang = asr_batch([j["name"]], work, opt, itn)[0]
                    j[key] = t
                    j.setdefault("lang", lang)
                except (RuntimeError, subprocess.TimeoutExpired) as e:
                    j[key] = None
                    if key == "text":
                        j["err"] = str(e)


def main():
    ap = argparse.ArgumentParser(description="离线语音转写（silk/amr/opus/m4a/mp3/wav…）→ 每条一行：文件、时长、文本")
    ap.add_argument("inputs", nargs="+", help="音频文件或目录（目录递归）")
    ap.add_argument("--json", action="store_true", help="输出 JSON，带分段时间戳")
    ap.add_argument("--model", choices=sorted(ENGINES),
                    help="sv = SenseVoice（默认，带标点、数字转阿拉伯数字）；para = Paraformer 中文小模型（不带标点，拿来对照）")
    ap.add_argument("--lang", choices=LANGS, default="auto", help="SenseVoice 的语种（默认 auto 自动判断）")
    ap.add_argument("--no-itn", action="store_true", help="SenseVoice 不加标点、不转数字，数字照读音写汉字")
    ap.add_argument("--threads", type=int, default=8, help="识别用的 CPU 线程数（默认 8）")
    ap.add_argument("--max-seg", type=float, default=15.0,
                    help="长录音每段最长秒数（默认 15；SenseVoice 最大 30，Paraformer 最大 25）")
    ap.add_argument("--keep", action="store_true", help="保留转好的 16 kHz wav（tmp/asr/run-*/，对照表 map.tsv）")
    args = ap.parse_args()
    for s in (sys.stdout, sys.stderr):
        s.reconfigure(encoding="utf-8", errors="replace")
    if args.model is None:
        args.model = "sv" if engine_ok("sv") else "para"
        if args.model == "para":
            print(f"[asr] 没有 SenseVoice 模型（{ENGINES['sv']['dir']}），改用 Paraformer", file=sys.stderr)
    eng = ENGINES[args.model]
    if args.max_seg > eng["cap"]:
        print(f"[asr] --max-seg 对{eng['desc']}最大 {eng['cap']:g} 秒，按 {eng['cap']:g} 秒切", file=sys.stderr)
        args.max_seg = eng["cap"]
    if args.model == "para" and args.lang != "auto":
        print("[asr] --lang 只对 SenseVoice 有用，Paraformer 不管它", file=sys.stderr)
    args.threads = max(1, args.threads)

    missing_rt = [str(p) for p in (FFMPEG, SHERPA, SILK_JS, eng["dir"] / "model.int8.onnx", eng["dir"] / "tokens.txt")
                  if not p.exists()]
    if missing_rt:
        print("[asr] 运行库不全，缺：" + "；".join(missing_rt), file=sys.stderr)
        return 3
    items, missing = collect(args.inputs)
    for m in missing:
        print(f"[asr] 找不到：{m}", file=sys.stderr)
    if not items:
        print("[asr] 没有找到语音文件", file=sys.stderr)
        return 2
    PRIO[0] = 0 if len(items) <= FEW_FILES else LOW_PRIO

    t0 = time.time()
    WORK_BASE.mkdir(parents=True, exist_ok=True)
    work = WORK_BASE / f"run-{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}"
    work.mkdir()
    try:
        # 1) 全部转成 16 kHz 单声道 wav
        silk_jobs, ff_jobs = [], []
        for k, it in enumerate(items, 1):
            it["wav"] = work / f"f{k:05d}.wav"
            it["size"] = it["src"].stat().st_size if it["src"].exists() else 0
            if it["err"]:
                continue
            (silk_jobs if (it["format"] or "").startswith("silk") else ff_jobs).append((it, it["wav"]))
        if silk_jobs:
            silk_to_wav(silk_jobs, work)
        with ThreadPoolExecutor(max_workers=4) as ex:
            for (it, dst), err in zip(ff_jobs, ex.map(lambda j: ffmpeg_to_wav(*j), ff_jobs)):
                it["err"] = err
        t_conv = time.time() - t0

        # 2) 切段：短的整条识别，长的按停顿切
        jobs, max_f = [], max(int(args.max_seg * FPS), int(5 * FPS))
        for it in items:
            it["duration"], it["segments"] = None, []
            if it["err"]:
                continue
            try:
                a = read_wav(it["wav"])
            except (OSError, EOFError, ValueError, wave.Error) as e:
                it["err"] = f"读不了转出的 wav：{e}"
                continue
            it["duration"] = round(len(a) / SR, 2)
            db = levels(a)
            regs, peak = speech_regions(db)
            if peak < -70 or not len(a):
                it["silent"] = True
                continue
            if len(db) <= max_f:
                span = [regs[0][0], regs[-1][1]] if regs else [0, len(db)]
                seg = {"start": span[0] / FPS, "end": min(span[1] / FPS, it["duration"]), "name": it["wav"].name,
                       "sec": it["duration"]}
                it["segments"].append(seg)
                jobs.append(seg)
                continue
            plan = plan_segments(db, regs, max_f) if regs else [[a0, min(a0 + max_f, len(db))] for a0 in range(0, len(db), max_f)]
            for n, (fa, fb) in enumerate(plan, 1):
                name = f"{it['wav'].stem}_s{n:03d}.wav"
                write_wav(work / name, a, fa * HOP, fb * HOP)
                seg = {"start": fa / FPS, "end": min(fb / FPS, it["duration"]), "name": name, "sec": (fb - fa) / FPS}
                it["segments"].append(seg)
                jobs.append(seg)

        # 3) 识别
        t1 = time.time()
        itn, numeric = args.model == "sv" and not args.no_itn, []
        if jobs:
            recognize(jobs, work, args, itn=itn)
            # 转出来的数字可能错（实测把"一点一百"写成 1.10）：带数字的段不转数字再认一遍，放进"数字读音"对照
            numeric = [j for j in jobs if itn and j.get("text") and re.search(r"\d", j["text"])]
            if numeric:
                recognize(numeric, work, args, itn=False, key="spoken")
        t_asr = time.time() - t1

        # 4) 输出
        results = []
        for it in items:
            segs = it.get("segments", [])
            bad = [s for s in segs if s.get("text") is None]
            if not it["err"] and bad:
                it["err"] = "识别失败：" + (bad[0].get("err") or "")
            said = [s for s in segs if s.get("text")]
            results.append({
                "file": it["file"], "path": str(it["src"]), "size": it.get("size"), "format": it["format"],
                "duration": it.get("duration"), "lang": main_lang(said), "text": join_texts([s["text"] for s in said]),
                "spoken": join_texts([s["spoken"] for s in said if s.get("spoken")]) or None,
                "segments": [{"start": round(s["start"], 2), "end": round(s["end"], 2), "lang": s.get("lang") or None,
                              "text": s["text"], "spoken": s.get("spoken") or None} for s in said],
                "error": it["err"], "silent": bool(it.get("silent")),
            })
            if not it["err"] and not it.get("silent") and looks_unspoken(results[-1]["text"], it.get("duration")):
                results[-1]["hint"] = "像是没人说话：可能是音乐、噪声，或者字画在频谱图里（音频隐写），用 ocr --spec 看频谱"
        if args.json:
            print(json.dumps(results, ensure_ascii=False, indent=1))
        else:
            print("文件\t时长\t文本\t数字读音")
            for r in results:
                dur = f"{r['duration']:.1f}s" if r["duration"] is not None else "-"
                if r["error"]:
                    body = f"[失败] {r['error']}"
                elif r["silent"]:
                    body = "[静音]"
                else:
                    body = r["text"] or "[没认出文字]"
                print(f"{clean(r['file'])}\t{dur}\t{clean(body)}\t{clean(r['spoken'] or '')}")

        sys.stdout.flush()  # 汇总行走 stderr，先把正文刷出去，合在一起看时汇总在最后
        ok = sum(1 for r in results if not r["error"])
        total = sum(r["duration"] or 0 for r in results)
        fmts = {}
        for r in results:
            fmts[r["format"] or "未知"] = fmts.get(r["format"] or "未知", 0) + 1
        print(f"[asr] {len(results)} 个文件：成功 {ok}，失败 {len(results) - ok}；音频共 {total / 60:.1f} 分钟；"
              f"转换 {t_conv:.1f} 秒 + 识别 {t_asr:.1f} 秒（{eng['desc']}，CPU {args.threads} 线程"
              f"{f'，带数字的 {len(numeric)} 段另按读音认了一遍' if numeric else ''}）；"
              f"格式：{'，'.join(f'{k} {v}' for k, v in sorted(fmts.items()))}", file=sys.stderr)
        odd = [r for r in results if r.get("hint")]
        if odd:
            names = " ".join(f'"{Path(r["path"]).as_posix()}"' for r in odd[:5])
            print(f"[asr] ⚠ {len(odd)} 条几秒长却只认出一两个词（像是没人说话：音乐、噪声，或者把字画在频谱图里的音频隐写）。"
                  f"画频谱图并认里面的字：ocr --spec {names}{' …' if len(odd) > 5 else ''}；"
                  "认不全的字看它给的 tmp/spec/<名>.png", file=sys.stderr)
        if args.keep:
            with open(work / "map.tsv", "w", encoding="utf-8") as fh:
                fh.write("wav\t文件\t原路径\n")
                for it in items:
                    fh.write(f"{it['wav'].name}\t{clean(it['file'])}\t{it['src']}\n")
            print(f"[asr] 转好的 wav 留在 {work}（对照表 map.tsv）", file=sys.stderr)
        return 0
    finally:
        if not args.keep:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
