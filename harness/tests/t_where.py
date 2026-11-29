"""tools/fslist.py where：文件在盘上的位置（每段簇号、分区内扇区、整盘扇区，起止扇区几种口径）。
数证杯 2025 有一题问 VHD 文件“所处的结束扇区”，pi 只有 cp 没有 where，拿 VHD 里面的扇区数答错了。
这里手搓一个带 MBR 的 FAT16 小镜像（分区从第 64 扇区开始，每簇 2 扇区），放：
  A.BIN：簇链 5→6→7→3→10→11（三段，中间往回跳），5500 B（最后一簇只用了前 1 个扇区）
  B.BIN：簇链 20→19（往回跳一个簇：dissect 自带的 FAT.runlist 会把它错并成 20、21）
  C.TXT：一个簇；D.TXT：空文件
可选：环境变量 T_WHERE_NTFS="<镜像>|fs1:/路径|<分区起始扇区>" 时，再拿 TSK istat -r 核对一个 NTFS 文件的数据段。
用法：python harness/tests/t_where.py"""
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DX = ROOT / "tools" / "dissect-env" / "Scripts" / "python.exe"
bad = 0


def ck(label, ok, detail=""):
    global bad
    bad += not ok
    print(("✓ " if ok else "✗ ") + label + ("" if ok else f"  ← {detail[:900]}"))


P0, SPC, RSV, NFAT, ROOTENT, FATSZ, NCLUS = 64, 2, 4, 2, 512, 17, 4200
FDS = RSV + NFAT * FATSZ + ROOTENT * 32 // 512  # 数据区起始扇区 = 70
TOT = FDS + NCLUS * SPC


def sec(c):  # 簇号 → 分区内扇区
    return FDS + (c - 2) * SPC


def build(path):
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

    def chain(cs):
        for a, b in zip(cs, cs[1:]):
            fat[a] = b
        fat[cs[-1]] = 0xFFFF

    chain([5, 6, 7, 3, 10, 11])
    chain([20, 19])
    chain([30])
    fb = b"".join(struct.pack("<H", x) for x in fat).ljust(FATSZ * 512, b"\0")
    for i in range(NFAT):
        o = (RSV + i * FATSZ) * 512
        vol[o:o + len(fb)] = fb
    d = (2025 - 1980) << 9 | 7 << 5 | 8
    t = 12 << 11
    ents = [(b"A       BIN", 5, 5500), (b"B       BIN", 20, 2048), (b"C       TXT", 30, 100), (b"D       TXT", 0, 0)]
    ro = (RSV + NFAT * FATSZ) * 512
    for i, (nm, c, sz) in enumerate(ents):
        e = bytearray(32)
        e[0:11] = nm
        e[11] = 0x20
        struct.pack_into("<HHHHHHHI", e, 14, t, d, d, 0, t, d, c, sz)
        vol[ro + i * 32: ro + i * 32 + 32] = e
    disk = bytearray(P0 * 512) + vol
    mbr = bytearray(512)
    struct.pack_into("<B3sB3sII", mbr, 446, 0x00, b"\x00\x02\x00", 0x06, b"\xFE\xFF\xFF", P0, TOT)
    mbr[510:512] = b"\x55\xAA"
    disk[0:512] = mbr
    path.write_bytes(bytes(disk))


def where(img, spec):
    r = subprocess.run([str(DX), str(ROOT / "tools" / "fslist.py"), "where", str(img), spec],
                       capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=ROOT)
    return r.returncode, r.stdout + r.stderr


def table(out):
    rows = []
    for ln in out.splitlines():
        m = re.match(r"^ (\d+)\t(\d+)–(\d+)\t(\d+)–(\d+)\t(\d+)–(\d+)(?:\t(\d+)–(\d+))?$", ln)
        if m:
            rows.append(tuple(int(x) if x else None for x in m.groups()))
    return rows


if not DX.exists():
    print(f"跳过：没有 {DX}")
    sys.exit(0)
TMP = Path(tempfile.mkdtemp(prefix="t_where_"))
try:
    img = TMP / "fat16.img"
    build(img)

    rc, out = where(img, "fs0:/A.BIN")
    rows = table(out)
    want = [(1, 0, 2, 5, 7, sec(5), sec(7) + 1, P0 + sec(5), P0 + sec(7) + 1),
            (2, 3, 3, 3, 3, sec(3), sec(3) + 1, P0 + sec(3), P0 + sec(3) + 1),
            (3, 4, 5, 10, 11, sec(10), sec(11) + 1, P0 + sec(10), P0 + sec(11) + 1)]
    ck("A.BIN：三段，簇号、分区内扇区、整盘扇区都对", rc == 0 and rows == want, f"{rows}\n{out}")
    ck("A.BIN：分区起始 = 整盘第 64 扇区", f"起始 = 整盘第 {P0} 扇区" in out, out)
    ck("A.BIN：起始扇区按第一段、结束扇区按最后一段的最后一簇",
       f"起始 {sec(5)}，结束 {sec(11) + 1}（最后一簇的末扇区）" in out and f"起始 {P0 + sec(5)}，结束 {P0 + sec(11) + 1}" in out, out)
    ck("A.BIN：另给“只算到数据末尾”的结束扇区（5500 B，最后一簇只用了 1 个扇区）",
       f"分区内 {sec(11)}，整盘 {P0 + sec(11)}" in out, out)
    ck("A.BIN：提示有碎片、结束扇区要看最后一段", "⚠ 文件分成 3 段" in out, out)

    rc, out = where(img, "fs0:/B.BIN")
    rows = table(out)
    ck("B.BIN：链 20→19 往回跳一个簇，分成两段（不跟着 dissect 的 runlist 错并成 20–21）",
       [r[3:5] for r in rows] == [(20, 20), (19, 19)] and rows[1][5] == sec(19), f"{rows}\n{out}")

    rc, out = where(img, "fs0:/C.TXT")
    rows = table(out)
    ck("C.TXT：一个簇一段，没有碎片提示", [r[3:7] for r in rows] == [(30, 30, sec(30), sec(30) + 1)] and "⚠" not in out, out)

    rc, out = where(img, "fs0:/D.TXT")
    ck("D.TXT：空文件不占簇", rc == 0 and "空文件" in out, out)

    rc, out = where(img, "fs0:/没有.TXT")
    ck("路径写错：给上级目录的提示，不出 traceback", rc != 0 and "看上级目录" in out and "Traceback" not in out, out)

    spec = os.environ.get("T_WHERE_NTFS", "")
    if spec.count("|") == 2:
        nimg, npath, noff = spec.split("|")
        rc, out = where(nimg, npath)
        rec = re.search(r"MFT 记录号 (\d+)", out)
        wimg = subprocess.run(["wsl", "-e", "wslpath", "-a", nimg.replace("\\", "/")], capture_output=True, text=True).stdout.strip()
        tsk = subprocess.run(["wsl", "-e", "istat", "-r", "-o", noff, wimg, rec.group(1)] if rec else ["true"],
                             capture_output=True, text=True, encoding="utf-8", errors="replace").stdout
        sk = [(int(a), int(b)) for a, b in re.findall(r"Starting address: (\d+), length: (\d+)", tsk.split("$DATA")[-1])]
        mine = [(r[3], r[4] - r[3] + 1) for r in table(out)]
        ck(f"NTFS：{npath} 的数据段和 TSK istat -r 一致", bool(sk) and mine == sk, f"mine={mine}\ntsk={sk}\n{out}")
    else:
        print("（没设 T_WHERE_NTFS，跳过 NTFS 和 TSK 的对照）")
finally:
    shutil.rmtree(TMP, ignore_errors=True)

print("全部通过" if not bad else f"{bad} 项不对")
sys.exit(1 if bad else 0)
