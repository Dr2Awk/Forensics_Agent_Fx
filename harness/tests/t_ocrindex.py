"""tools/ocr.py index：检材图片的 OCR 索引（case/<编号>/ocr.tsv，cs 能搜图里的字）。
数证杯 2025 Q77 问“包含『南昌西站』的图片的 MD5”，pi 没法逐张 OCR（时间受限），按 GPS 猜了一张，错了。
这里：
  1. 选图规则：相册/截图/下载/聊天图片是第 1 层；App 目录里“图片”“下载”这类通用名不算（WPS 的 addons/photo）；
     分身 App 里套的安卓用户区按用户区算；程序资源、系统目录、太小的图不认。
  2. 同一行被拆成几个框的字合成一行（“南昌”“西站” → “南昌西站”），汉字间的空格去掉。
  3. 真跑一遍（后台进程）：文件夹检材 + 手搓的 FAT16 镜像（走 fslist cpmany 拷图）+ 来源不在了的检材；
     结果行带 MD5；同内容的图不重认；微信电脑版 .dat（异或）能解；坏图记出错不中断；
     先认完所有检材的第 1 层再认第 2 层；断点续认不重复；--auto 遇到暂停的不自动开。
用法：python harness/tests/t_ocrindex.py（OCR 模型加载约 30 秒，整个测试一两分钟）"""
import hashlib
import importlib.util
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VENV = ROOT / "tools" / "paddleocr-mcp" / ".venv" / "Scripts" / "python.exe"
DX = ROOT / "tools" / "dissect-env" / "Scripts" / "python.exe"
bad = 0


def ck(label, ok, detail=""):
    global bad
    bad += not ok
    print(("✓ " if ok else "✗ ") + label + ("" if ok else f"  ← {str(detail)[:900]}"))


spec = importlib.util.spec_from_file_location("ocr_mod", ROOT / "tools" / "ocr.py")
O = importlib.util.module_from_spec(spec)
spec.loader.exec_module(O)


def tier(p):
    t, i = O.classify(p.lower())
    return (t, O.T1_RULES[i][0] if t == 1 else "")


# ---------- 1. 选图规则 ----------
H32 = "6e30ed974586ce4cd765cebcdcdb7edb"
cases = [
    ("/data/media/0/DCIM/Camera/IMG_0436.JPG", (1, "相册")),
    ("/data/media/0/DCIM/.thumbnails/123.jpg", (2, "")),
    (f"/data/data/com.tencent.mm/MicroMsg/{H32}/image2/ab/cd/th_abcd", (1, "微信")),
    ("/data/system_ce/0/snapshots/12.jpg", (1, "最近任务截图")),
    ("/data/data/com.yiqiang.xmaster/vprom/sys/sys01/storage/emulated/0/DCIM/a.jpg", (1, "相册")),
    ("/data/data/com.yiqiang.xmaster/vprom/sys/sys01/storage/emulated/0/Pictures/a.jpg", (1, "图片")),
    ("/data/data/com.yiqiang.xmaster/vprom/sys/sys01/storage/emulated/0/Android/data/com.x/files/Pictures/a.jpg", (3, "")),
    ("/data/data/com.example/files/pictures/a.png", (3, "")),
    ("/data/media/0/Android/data/com.bjchuhai/cache/a.jpg", (3, "")),
    ("/Users/LXM/Pictures/a.jpg", (1, "图片")),
    ("/Users/LXM/AppData/Local/Temp/vmware-LXM/VMwareDnD/09e7056b/a.jpg", (1, "拖放")),
    ("/Users/Administrator/AppData/Roaming/Foxmail7/Temp-7188-20251006120938/Attach/a.png", (1, "邮件附件")),
    ("/Users/LXM/Documents/WeChat Files/wxid_x/FileStorage/Image/2025-01/a.dat", (1, "微信")),
    ("/var/www/html/public/uploads/2025/a.jpg", (2, "")),
]
for path, want in cases:
    got = tier(path)
    ck(f"{path} → {want}", got == want, got)
for path in ("/Users/Administrator/AppData/Local/kingsoft/WPS Office/12.1.0.22529/office6/addons/photo/mui/html/static/img/a.png",
             "/Windows/Web/Wallpaper/Windows/img0.jpg", "/data/data/com.example/res/drawable-xxhdpi/icon.png",
             "/data/app/~~x/com.example-1/base.apk.png", "/usr/share/pixmaps/debian-logo.png",
             "/var/www/html/static/img/logo.png",
             "/data/data/com.yiqiang.xmaster/vprom/sys/sys01/storage/emulated/0/sogou/.hotexp/d7d8.gif"):
    ck(f"不认：{path}", tier(path) == (None, ""), tier(path))

# ---------- 2. 合并同一行的框、规整文字 ----------
ck("汉字间的空格去掉，英文词间的留着，Tab 换成空格", O.norm_text("南 昌 西 站\tNanchang  Xi") == "南昌西站 Nanchang Xi",
   O.norm_text("南 昌 西 站\tNanchang  Xi"))
items = [("南昌", 0.99, (100.0, 10.0, 200.0, 60.0)), ("NANCHANGXI", 0.98, (100.0, 80.0, 330.0, 110.0)),
         ("西站", 0.97, (215.0, 12.0, 315.0, 62.0)), ("12:30", 0.9, (900.0, 15.0, 980.0, 55.0))]
rows = O.index_rows(items)
merged = [r for r in rows if "+" in r[1]]
ck("同一行、挨得近的两个框合成一行（行号 1+3），远处的 12:30 不并进去",
   [(r[0], r[1]) for r in merged] == [("南昌西站", "1+3")], rows)
ck("每个框自己也有一行", [r[0] for r in rows[:4]] == ["南昌", "NANCHANGXI", "西站", "12:30"], rows)
ck("合并行的置信度取最低", merged and abs(merged[0][2] - 0.97) < 1e-9, merged)
ck("探活：自己活着、不存在的 pid 不活（Windows 上不能用 os.kill 探活，会把进程杀掉）",
   O.pid_alive(os.getpid()) and not O.pid_alive(4_000_000_000 // 4 * 4 - 4), "")

# ---------- 3. 真跑 ----------
GEN = r'''
import sys
import numpy as np
from PIL import Image, ImageDraw, ImageFont
out = sys.argv[1]
def font(sz):
    for f in ("C:/Windows/Fonts/msyhbd.ttc", "C:/Windows/Fonts/msyh.ttc", "C:/Windows/Fonts/simhei.ttf"):
        try:
            return ImageFont.truetype(f, sz)
        except OSError:
            pass
    return None
def sign(path, zh, en, seed):
    im = Image.new("RGB", (900, 420), (20, 60, 140))
    d = ImageDraw.Draw(im)
    d.text((80, 50), zh, fill=(255, 255, 255), font=font(150))
    d.text((90, 290), en, fill=(255, 255, 255), font=font(60))
    a = np.array(im).astype(np.int16) + np.random.default_rng(seed).integers(-10, 10, (420, 900, 3))
    Image.fromarray(np.clip(a, 0, 255).astype(np.uint8)).save(path, quality=90)
sign(f"{out}/sign.jpg", "南昌西站", "NANCHANGXI", 1)
sign(f"{out}/sign2.jpg", "开远南站", "KAIYUANNAN", 2)
sign(f"{out}/wx.jpg", "微信图片", "WECHAT", 3)
sign(f"{out}/icon.png", "资源图标", "ICON", 4)
Image.new("RGB", (8, 8), (255, 0, 0)).save(f"{out}/tiny.png")
open(f"{out}/broken.jpg", "wb").write(np.random.default_rng(5).integers(0, 256, 6000, dtype=np.uint8).tobytes())
print("ok" if font(20) else "nofont")
'''


def fat16(path, files):
    """手搓带 MBR 的 FAT16 小镜像：files = {"DCIM/SIGN2.JPG": bytes}，一层子目录，连续分配。"""
    P0, SPC, RSV, NFAT, ROOTENT, FATSZ, NCLUS = 64, 2, 4, 2, 512, 17, 4200
    FDS = RSV + NFAT * FATSZ + ROOTENT * 32 // 512
    TOT = FDS + NCLUS * SPC
    CL = SPC * 512
    vol = bytearray(TOT * 512)
    bs = bytearray(512)
    bs[0:3] = b"\xEB\x3C\x90"
    bs[3:11] = b"MSDOS5.0"
    struct.pack_into("<HBHBHHBHHHII", bs, 11, 512, SPC, RSV, NFAT, ROOTENT, TOT, 0xF8, FATSZ, 63, 255, P0, 0)
    struct.pack_into("<BBBI11s8s", bs, 36, 0x80, 0, 0x29, 0x12345678, b"TESTVOL    ", b"FAT16   ")
    bs[510:512] = b"\x55\xAA"
    vol[0:512] = bs
    fat = [0] * (NCLUS + 2)
    fat[0], fat[1] = 0xFFF8, 0xFFFF
    nxt = [2]
    d = (2025 - 1980) << 9 | 7 << 5 | 8
    t = 12 << 11

    def alloc(data):
        n = max(1, -(-len(data) // CL))
        c0 = nxt[0]
        for c in range(c0, c0 + n):
            fat[c] = c + 1
        fat[c0 + n - 1] = 0xFFFF
        nxt[0] += n
        off = (FDS + (c0 - 2) * SPC) * 512
        vol[off:off + len(data)] = data
        return c0

    def ent(name83, attr, c, sz):
        e = bytearray(32)
        e[0:11] = name83
        e[11] = attr
        struct.pack_into("<HHHHHHHI", e, 14, t, d, d, 0, t, d, c, sz)
        return bytes(e)

    def n83(name):
        b, _, x = name.upper().partition(".")
        return (b[:8].ljust(8) + x[:3].ljust(3)).encode()

    root_ents, dirs = [], {}
    for rel, data in files.items():
        parts = rel.split("/")
        if len(parts) == 1:
            root_ents.append(ent(n83(parts[0]), 0x20, alloc(data), len(data)))
        else:
            dirs.setdefault(parts[0], []).append((parts[1], data))
    for dn, fl in dirs.items():
        sub_c = nxt[0]
        nxt[0] += 1
        fat[sub_c] = 0xFFFF
        sub = [ent(b".          ", 0x10, sub_c, 0), ent(b"..         ", 0x10, 0, 0)]
        for fn, data in fl:
            sub.append(ent(n83(fn), 0x20, alloc(data), len(data)))
        off = (FDS + (sub_c - 2) * SPC) * 512
        blob = b"".join(sub)
        vol[off:off + len(blob)] = blob
        root_ents.append(ent(n83(dn), 0x10, sub_c, 0))
    fb = b"".join(struct.pack("<H", x) for x in fat).ljust(FATSZ * 512, b"\0")
    for i in range(NFAT):
        o = (RSV + i * FATSZ) * 512
        vol[o:o + len(fb)] = fb
    ro = (RSV + NFAT * FATSZ) * 512
    blob = b"".join(root_ents)
    vol[ro:ro + len(blob)] = blob
    disk = bytearray(P0 * 512) + vol
    mbr = bytearray(512)
    struct.pack_into("<B3sB3sII", mbr, 446, 0x00, b"\x00\x02\x00", 0x06, b"\xFE\xFF\xFF", P0, TOT)
    mbr[510:512] = b"\x55\xAA"
    disk[0:512] = mbr
    path.write_bytes(bytes(disk))


def files_tsv(case_dir, src, label, entries):
    case_dir.mkdir(parents=True, exist_ok=True)
    lines = [f"# 文件清单（fslist.py，2026-11-21 10:00:00 北京时间）来源：{src}", f"# {label}",
             "# fs\t路径\t类型\t大小\t修改\t访问\t变更\t创建"]
    ts = "2025-07-08 12:00:00"
    for path, size in entries:
        lines.append(f"fs0\t{path}\t{'d' if size is None else 'f'}\t{size or 0}\t{ts}\t{ts}\t{ts}\t{ts}")
    (case_dir / "files.tsv").write_text("\n".join(lines) + "\n", encoding="utf-8")


def ocr_index(*args, timeout=600):
    p = subprocess.run([str(VENV), "-I", "-X", "utf8", str(ROOT / "tools" / "ocr.py"), "index", *args], capture_output=True,
                       text=True, encoding="utf-8", errors="replace", cwd=ROOT, timeout=timeout)
    return p.returncode, p.stdout + p.stderr


def results(case_dir):
    rows, state = {}, {}
    tp, sp = case_dir / "ocr.tsv", case_dir / "ocr.state"
    if tp.is_file():
        lines = tp.read_text(encoding="utf-8").splitlines()
        rows["_header"] = lines[0] if lines else ""
        for ln in lines[1:]:
            f = ln.split("\t")
            rows.setdefault(f[0], []).append(f[1:])
    if sp.is_file():
        for ln in sp.read_text(encoding="utf-8").splitlines():
            f = ln.split("\t")
            state[f[0]] = f[1:]
    return rows, state


def text_of(rows, spec):
    return "｜".join(r[0] for r in rows.get(spec, []))


if not VENV.exists() or not DX.exists():
    print(f"跳过真跑部分：没有 {VENV if not VENV.exists() else DX}")
else:
    TMP = Path(tempfile.mkdtemp(prefix="t_ocrindex_"))
    try:
        imgs = TMP / "imgs"
        imgs.mkdir()
        (TMP / "gen.py").write_text(GEN, encoding="utf-8")
        r = subprocess.run([str(VENV), "-I", "-X", "utf8", str(TMP / "gen.py"), str(imgs)], capture_output=True, text=True,
                           encoding="utf-8", errors="replace")
        ck("造测试图（PIL 画中文站牌）", r.returncode == 0 and "ok" in r.stdout, r.stdout + r.stderr)
        sign, sign2, wx = (imgs / "sign.jpg").read_bytes(), (imgs / "sign2.jpg").read_bytes(), (imgs / "wx.jpg").read_bytes()
        # 文件夹检材（像手机提取包）
        ev = TMP / "ev"
        put = {
            "data/media/0/DCIM/Camera/sign.jpg": sign,
            "data/media/0/Download/copy_of_sign.jpg": sign,  # 同内容：不该重认
            "Documents/WeChat Files/wxid_t/FileStorage/Image/2025-01/abc.dat": bytes(b ^ 0x5A for b in wx),  # 微信电脑版异或
            "data/data/com.example/res/drawable/icon.png": (imgs / "icon.png").read_bytes(),  # 资源：不认
            "data/media/0/DCIM/tiny.png": (imgs / "tiny.png").read_bytes(),  # 太小：不认
            "data/media/0/DCIM/broken.jpg": (imgs / "broken.jpg").read_bytes(),  # 坏图：记出错
            "data/media/0/DCIM/.thumbnails/t.jpg": sign2,  # 第 2 层
        }
        for rel, data in put.items():
            (ev / rel).parent.mkdir(parents=True, exist_ok=True)
            (ev / rel).write_bytes(data)
        case = TMP / "case"
        files_tsv(case / "测试目录", ev, f"fs0 = 本地目录 {ev}", [("/" + k, len(v)) for k, v in put.items()])
        # 镜像检材：FAT16 里 DCIM/SIGN2.JPG
        img = TMP / "u.img"
        fat16(img, {"DCIM/SIGN2.JPG": sign2})
        files_tsv(case / "测试镜像", img, "fs0 = fat，测试 U 盘", [("/DCIM", None), ("/DCIM/SIGN2.JPG", len(sign2))])
        # 来源已经不在了的检材（例如 tmp/nested 里的 VHD 被清掉了）
        files_tsv(case / "测试缺失", TMP / "gone.vhd", "fs0 = ntfs，测试", [("/Users/u/Pictures/x.jpg", 50000)])

        rc, out = ocr_index("--list", "--root", str(case), "测试目录")
        ck("--list：只看会认哪些图（资源图标、小图不在里面）",
           rc == 0 and "fs0:/data/media/0/DCIM/Camera/sign.jpg" in out and "icon.png" not in out and "tiny.png" not in out, out)

        t0 = time.time()
        rc, out = ocr_index("测试目录", "测试镜像", "测试缺失", "--root", str(case), "--threads", "4", "--prio", "normal", timeout=60)
        ck(f"默认交给后台进程，马上返回（{time.time() - t0:.0f} 秒）", rc == 0 and "已在后台开始认" in out, out)
        deadline = time.time() + 420
        while time.time() < deadline and O.worker_info(case):
            time.sleep(2)
        ck("后台进程认完自己退出", not O.worker_info(case), "")
        log = (case / "ocr.out").read_text(encoding="utf-8", errors="replace") if (case / "ocr.out").is_file() else ""

        rows, state = results(case / "测试目录")
        sp = "fs0:/data/media/0/DCIM/Camera/sign.jpg"
        ck("ocr.tsv 表头：文件、文字、行号、置信度、MD5", rows.get("_header") == "文件\t文字\t行号\t置信度\tMD5", rows.get("_header"))
        ck(f"认出站牌：{text_of(rows, sp) or '无'}", "南昌西站" in text_of(rows, sp), log[-1500:])
        ck("结果行带这张图的 MD5", rows.get(sp) and all(r[3] == hashlib.md5(sign).hexdigest() for r in rows[sp]), rows.get(sp))
        cp = "fs0:/data/media/0/Download/copy_of_sign.jpg"
        ck("同内容的另一份：照样有结果行，不重认", "南昌西站" in text_of(rows, cp) and state.get(cp, ["", "", ""])[2] == "同内容已认过",
           (state.get(cp), text_of(rows, cp)))
        dp = "fs0:/Documents/WeChat Files/wxid_t/FileStorage/Image/2025-01/abc.dat"
        ck(f"微信电脑版 .dat（异或）解开再认：{text_of(rows, dp) or '无'}", "微信" in text_of(rows, dp), state.get(dp))
        ck("资源图标、太小的图不认", not any("icon.png" in k or "tiny.png" in k for k in state), list(state))
        bp = "fs0:/data/media/0/DCIM/broken.jpg"
        ck("坏图记“出错”，不中断", state.get(bp, ["", "", ""])[2].startswith("出错"), state.get(bp))
        tp = "fs0:/data/media/0/DCIM/.thumbnails/t.jpg"
        ck(f"第 2 层（缩略图）也认：{text_of(rows, tp) or '无'}", "开远南站" in text_of(rows, tp), state.get(tp))

        rows2, state2 = results(case / "测试镜像")
        fp = "fs0:/DCIM/SIGN2.JPG"
        ck(f"镜像里的图（fslist cpmany 拷出来再认）：{text_of(rows2, fp) or '无'}",
           "开远南站" in text_of(rows2, fp) and rows2[fp][0][3] == hashlib.md5(sign2).hexdigest(), (state2, log[-1500:]))
        _, state3 = results(case / "测试缺失")
        ck("来源不在了：记出错，不卡住队列", any(v[2].startswith("出错：来源不在了") for v in state3.values()), state3)
        i1, i2 = log.find("[测试镜像] 第 1 层"), log.find("[测试目录] 第 2 层")
        ck("先认完所有检材的第 1 层，再认第 2 层", 0 <= i1 < i2, log[-2000:])
        idx = {n: (O.read_json(case / n / "ocr.idx") or {}).get("state") for n in ("测试目录", "测试镜像", "测试缺失")}
        ck("认完：每块检材 ocr.idx 记“完成”，锁和队列都收掉", set(idx.values()) == {"完成"} and not (case / "ocr.lock").exists()
           and not (case / "ocr.queue").exists(), idx)
        ck("拷图的临时目录清掉了", not (ROOT / "tmp" / "ocr" / "测试镜像").exists(), "")

        n_before = len((case / "测试目录" / "ocr.tsv").read_text(encoding="utf-8").splitlines())
        rc, out = ocr_index("测试目录", "--root", str(case), "--fg", timeout=120)
        n_after = len((case / "测试目录" / "ocr.tsv").read_text(encoding="utf-8").splitlines())
        ck("再跑一次：认过的不重认、不重复写行", rc == 0 and n_before == n_after, out)
        rc, out = ocr_index("--status", "--root", str(case), "测试目录")
        ck("--status：每层已认/总数、有字的张数", "第 1 层" in out and "已认 4/4，有字的 3 张" in out and "第 2 层" in out, out)
        rc, out = ocr_index("--stop", "--root", str(case))
        ck("--stop：后台没在跑就说没在认", "后台没有在认" in out, out)

        # 真停一次：后台开始认就 --stop，停在第一张之前
        ev2 = TMP / "ev2"
        (ev2 / "DCIM").mkdir(parents=True)
        (ev2 / "DCIM" / "a.jpg").write_bytes(sign)
        (ev2 / "DCIM" / "b.jpg").write_bytes(sign2)
        files_tsv(case / "测试暂停", ev2, f"fs0 = 本地目录 {ev2}", [("/DCIM/a.jpg", len(sign)), ("/DCIM/b.jpg", len(sign2))])
        rc, out = ocr_index("测试暂停", "--root", str(case), "--threads", "4", "--prio", "normal", timeout=60)
        rc2, out2 = ocr_index("--stop", "--root", str(case))
        ck("--stop：后台在跑就让它停", rc == 0 and "已在后台开始认" in out and "已让后台进程停下" in out2, out + out2)
        deadline = time.time() + 180
        while time.time() < deadline and O.worker_info(case):
            time.sleep(1)
        st_p = (O.read_json(case / "测试暂停" / "ocr.idx") or {}).get("state")
        _, state_p = results(case / "测试暂停")
        ck("停下：ocr.idx 记“已停”，没认的不记，队列和停止请求都收掉",
           st_p == "已停" and not state_p and not (case / "ocr.queue").exists() and not (case / "ocr.stop").exists()
           and not O.worker_info(case), (st_p, state_p, (case / "ocr.out").read_text(encoding="utf-8", errors="replace")[-800:]))
        rc, out = ocr_index("--status", "--root", str(case), "测试暂停")
        ck("--status：停下的写明怎么接着认", "已停（按 --stop 停下的；接着认" in out, out)
        rc, out = ocr_index("--all", "--auto", "--root", str(case))
        ck("--auto：有检材按 --stop 暂停着，就不自动开", "暂停着" in out and not O.worker_info(case), out)
        rc, out = ocr_index("--all", "--list", "1", "--root", str(case))
        ck("--all 接着认停下的、跳过认完的", "测试暂停：候选 2 张" in out and "测试目录：" not in out, out)
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
        for n in ("测试目录", "测试镜像", "测试缺失", "测试暂停"):
            shutil.rmtree(ROOT / "tmp" / "ocr" / n, ignore_errors=True)

print("全部通过" if not bad else f"{bad} 项不对")
sys.exit(1 if bad else 0)
