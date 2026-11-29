"""2026-11-20 新接入的外部工具的回归测试：kali 包装器（WSL Kali 里的 binwalk、foremost、bulk_extractor、
steghide、zsteg、sqlcipher、pdfid、tcpflow……）和 Windows 侧的 hayabusa、chainsaw、dnspy、memproc、
mvt、mp3stego。样本大多现场生成（PNG/BMP/PDF/pcap/WAV），放在 tmp/t_tools_<pid>/，跑完删掉。

需要真检材的几项（hayabusa、chainsaw、regripper、pypykatz、esedbexport）用 tmp/tooltest/ 里的样本，没有就跳过：
  dx tools/fslist.py cp <电脑镜像> "fs1:/Windows/System32/winevt/Logs/Security.evtx" -o tmp/tooltest/evtx/
  （reg/ 下放 NTUSER.DAT、SAM、SYSTEM、SRUDB.dat）
memproc 要内存镜像：设 T_TOOLS_MEM=<镜像路径> 才测；hayabusa 直接扫 E01：设 T_TOOLS_E01=<E01 路径> 才测。
用法：python harness/tests/t_tools.py [--keep]（exit 0 = 全部通过；重新部署后先跑这个）"""
import io
import os
import random
import re
import shutil
import socket
import struct
import subprocess
import sys
import wave
import zipfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
BASH = str(ROOT / "tools" / "PortableGit" / "bin" / "bash.exe")
PRE = 'export PATH="/d/Forensics/tools/bin:/d/Forensics/tools:$PATH" TZ=CST-8 WSLENV=TZ PYTHONUTF8=1; cd /d/Forensics; '
REL = f"tmp/t_tools_{os.getpid()}"
TMP = ROOT / REL
SAMPLES = ROOT / "tmp" / "tooltest"

# extundelete 测试用的样本盘（做在 Kali 的 /tmp 里）：$1/disk.img = 分区表 + ext3（起始扇区 2048），写了 secret.txt 又删掉。
# sleep 6 留出 ext3 默认 5 秒的日志提交间隔（照实测能恢复的写法）
EU_MK = r"""#!/bin/bash
d=$1; rm -rf $d; mkdir -p $d; cd $d
truncate -s 64M disk.img
printf 'label: dos\nstart=2048, type=83\n' | sfdisk -q disk.img
L=$(losetup -f --show -o $((2048*512)) disk.img)
mkfs.ext3 -q -F $L
mkdir m; mount $L m
echo 'flag{ext3-deleted}' > m/secret.txt
sync; sleep 6; rm m/secret.txt; sync; sleep 6; umount m; losetup -d $L; rmdir m
"""
bad = 0
skipped = []


def check(name, ok, detail=""):
    global bad
    bad += not ok
    d = str(detail).strip().replace("\r", "")
    print(f"{'✓' if ok else '✗'} {name}" + ("" if ok else f"   ← {d[-600:]}"), flush=True)


def skip(name, why):
    skipped.append(name)
    print(f"- {name}（跳过：{why}）", flush=True)


def sh(cmd, timeout=240):
    try:
        r = subprocess.run([BASH, "-c", PRE + cmd], capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124, f"超时 {timeout}s：{cmd}"
    return r.returncode, (r.stdout + r.stderr).decode("utf-8", "replace")


# ------------------------------------------------------------------ 样本生成
def png(w, h, rgb):
    raw = b"".join(b"\x00" + rgb[y * w * 3:(y + 1) * w * 3] for y in range(h))

    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)

    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def lsb_rgb(w, h, msg, seed=7):
    """b1,rgb,lsb,xy：每个像素 R、G、B 的最低位依次装消息的位（字节内高位在前）。"""
    rnd = random.Random(seed)
    bits = [(c >> (7 - i)) & 1 for c in msg for i in range(8)]
    vals = bytearray(rnd.randrange(256) & 0xFE for _ in range(w * h * 3))
    for i, b in enumerate(bits):
        vals[i] |= b
    return bytes(vals)


def bmp(w, h, bgr):
    row = (w * 3 + 3) & ~3
    pix = b"".join(bgr[y * w * 3:(y + 1) * w * 3] + b"\x00" * (row - w * 3) for y in range(h))
    return (b"BM" + struct.pack("<IHHI", 54 + len(pix), 0, 0, 54)
            + struct.pack("<IiiHHIIiiII", 40, w, h, 1, 24, 0, len(pix), 2835, 2835, 0, 0) + pix)


def zip_bytes(name, data):
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(name, data)
    return bio.getvalue()


def csum(b):
    if len(b) % 2:
        b += b"\x00"
    s = sum(struct.unpack(f">{len(b) // 2}H", b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def tcp_frame(src, dst, sport, dport, seq, ack, flags, payload=b""):
    s, d = socket.inet_aton(src), socket.inet_aton(dst)
    tcp = struct.pack(">HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0) + payload
    tcp = tcp[:16] + struct.pack(">H", csum(s + d + struct.pack(">BBH", 0, 6, len(tcp)) + tcp)) + tcp[18:]
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0, s, d)
    ip = ip[:10] + struct.pack(">H", csum(ip)) + ip[12:]
    return b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00" + ip + tcp


def pcap(frames):
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for i, f in enumerate(frames):
        out += struct.pack("<IIII", 1763600000 + i, 0, len(f), len(f)) + f
    return out


def http_pcap():
    c, s = "10.0.0.1", "10.0.0.2"
    req = b"GET /flag HTTP/1.1\r\nHost: test\r\n\r\n"
    rsp = b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nflag{tcpflow}"
    return pcap([
        tcp_frame(c, s, 40000, 80, 100, 0, 0x02),
        tcp_frame(s, c, 80, 40000, 500, 101, 0x12),
        tcp_frame(c, s, 40000, 80, 101, 501, 0x10),
        tcp_frame(c, s, 40000, 80, 101, 501, 0x18, req),
        tcp_frame(s, c, 80, 40000, 501, 101 + len(req), 0x18, rsp),
        tcp_frame(c, s, 40000, 80, 101 + len(req), 501 + len(rsp), 0x11),
        tcp_frame(s, c, 80, 40000, 501 + len(rsp), 102 + len(req), 0x11),
    ])


PDF_JS = b"""%PDF-1.4
1 0 obj << /Type /Catalog /Pages 2 0 R /OpenAction 3 0 R >> endobj
2 0 obj << /Type /Pages /Kids [] /Count 0 >> endobj
3 0 obj << /S /JavaScript /JS (app.alert\\('flag{pdf}'\\);) >> endobj
trailer << /Root 1 0 R >>
%%EOF
"""


def wav(path, seconds=6, rate=44100):
    rnd = random.Random(3)
    with wave.open(str(path), "wb") as w:
        w.setnchannels(2)
        w.setsampwidth(2)
        w.setframerate(rate)
        frames = bytearray()
        for i in range(seconds * rate):
            v = int(9000 * ((i * 440 * 2 // rate) % 2 - 0.5)) + rnd.randrange(-500, 500)
            frames += struct.pack("<hh", v, v)
        w.writeframes(bytes(frames))


def files_containing(d, needle):
    hits = []
    for p in Path(d).rglob("*"):
        if p.is_file():
            try:
                if needle in p.read_bytes():
                    hits.append(p)
            except OSError:
                pass
    return hits


# ------------------------------------------------------------------ 测试
TMP.mkdir(parents=True, exist_ok=True)
try:
    # ---- kali 包装器本身
    rc, out = sh(r"""kali --conv 'D:/a b/x' 'D:\中文\y.bin' /d/x --out=D:/o '-oD:\o2' rel/p /usr/bin""")
    want = ["/mnt/d/a b/x", "/mnt/d/中文/y.bin", "/mnt/d/x", "--out=/mnt/d/o", "-o/mnt/d/o2", "rel/p", "/usr/bin"]
    check("kali：Windows 路径换成 /mnt/…，相对路径和 Linux 路径不动", out.splitlines() == want, out)
    (TMP / "中文 目录").mkdir()
    (TMP / "中文 目录" / "a.txt").write_text("hi\n")
    rc, out = sh(f'kali cat "{REL}/中文 目录/a.txt" && kali cat "D:/Forensics/{REL}/中文 目录/a.txt" && kali date +%Z%z && kali pwd')
    check("kali：中文和空格路径（相对、绝对）都能读；北京时间；当前目录是工作区",
          out.split() == ["hi", "hi", "CST+0800", "/mnt/d/Forensics"], out)
    rc, out = sh("kali false")
    check("kali：退出码原样传回", rc == 1, rc)
    rc, out = sh("kali --check")
    missing = [ln.split()[0] for ln in out.splitlines() if "（没有）" in ln]
    check("kali --check：列表里的工具都装了", rc == 0 and not missing, missing or out)

    # ---- 雕刻：binwalk / foremost / bulk_extractor
    rnd = random.Random(1)
    pic = png(64, 64, bytes(rnd.randrange(256) for _ in range(64 * 64 * 3)))
    (TMP / "appended.png").write_bytes(pic + zip_bytes("flag.txt", b"flag{binwalk}\n"))
    rc, out = sh(f"kali binwalk {REL}/appended.png")
    check("binwalk：认出 PNG 尾部追加的 zip", "Zip archive data" in out, out)
    rc, out = sh(f"kali binwalk -e -C {REL}/bw {REL}/appended.png")
    check("binwalk -e：自动补 --run-as=root，解出 flag.txt", bool(files_containing(TMP / "bw", b"flag{binwalk}")), out)
    blob = bytes(rnd.randrange(256) for _ in range(300_000))
    (TMP / "blob.dd").write_bytes(blob[:100_000] + pic + blob[100_000:] + b" contact: suspect@example.com http://evil.example.org/x ")
    rc, out = sh(f"kali foremost -Q -t png -i {REL}/blob.dd -o {REL}/fm")
    carved = list((TMP / "fm").rglob("*.png"))
    check("foremost：从裸数据里雕出 PNG", any(p.read_bytes() == pic for p in carved), out or carved)
    rc, out = sh(f"kali bulk_extractor -q -o {REL}/be {REL}/blob.dd", timeout=300)
    em = (TMP / "be" / "email.txt")
    check("bulk_extractor：扫出邮箱", em.exists() and "suspect@example.com" in em.read_text("utf-8", "replace"), out)
    # E01：ewfacquire 现场做个小 E01 → kali --ewf 只读挂成 raw → foremost 雕出 PNG → kali --ewf-off
    ew = f"ewf_{os.getpid()}"
    rc, out = sh(f"kali ewfacquire -u -t {REL}/{ew} -f encase6 {REL}/blob.dd", timeout=120)
    check("ewfacquire：做出测试用 E01", (TMP / f"{ew}.E01").exists(), out[-400:])
    rc, out = sh(f"kali --ewf {REL}/{ew}.E01 && kali foremost -Q -t png -i /mnt/ewf/{ew}/ewf1 -o {REL}/fm_e01", timeout=180)
    carved = list((TMP / "fm_e01").rglob("*.png"))
    check("kali --ewf：E01 挂成 raw，foremost 从里面雕出 PNG", f"/mnt/ewf/{ew}/ewf1" in out and any(p.read_bytes() == pic for p in carved), out[-600:])
    rc, out = sh(f"kali --ewf-off {REL}/{ew}.E01 && kali bash -c 'ls /mnt/ewf/{ew} 2>&1'", timeout=60)
    check("kali --ewf-off：卸载并删掉挂载目录", f"已卸载 /mnt/ewf/{ew}" in out and "No such file" in out, out[-400:])

    # ---- 隐写：steghide / zsteg
    noise = bytes(rnd.randrange(256) for _ in range(160 * 160 * 3))
    (TMP / "cover.bmp").write_bytes(bmp(160, 160, noise))
    (TMP / "secret.txt").write_bytes(b"flag{steghide}\n")
    rc, out = sh(f'kali steghide embed -q -f -cf {REL}/cover.bmp -ef {REL}/secret.txt -sf {REL}/stego.bmp -p "pw123"')
    rc2, out2 = sh(f"kali steghide info {REL}/stego.bmp -p pw123")
    rc3, out3 = sh(f'kali steghide extract -q -f -sf {REL}/stego.bmp -p "pw123" -xf {REL}/out.txt')
    ok = (TMP / "out.txt").exists() and (TMP / "out.txt").read_bytes() == b"flag{steghide}\n"
    check("steghide：用给定口令 info / extract 出原文", ok and "secret.txt" in out2, out + out2 + out3)
    (TMP / "lsb.png").write_bytes(png(64, 64, lsb_rgb(64, 64, b"flag{zsteg_lsb_test}")))
    rc, out = sh(f"kali zsteg {REL}/lsb.png")
    check("zsteg：b1,rgb,lsb,xy 读出藏的文字", "flag{zsteg_lsb_test}" in out, out)

    # ---- 文档、样本
    (TMP / "js.pdf").write_bytes(PDF_JS)
    rc, out = sh(f"kali pdfid {REL}/js.pdf")
    check("pdfid：数出 /JavaScript /OpenAction", all(re.search(rf"{k}\s+1\b", out) for k in ("/JS", "/JavaScript", "/OpenAction")), out)
    rc, out = sh(f"kali pdf-parser -s javascript {REL}/js.pdf")
    check("pdf-parser：搜到 JS 对象", "flag{pdf}" in out, out)
    rc, out = sh("kali olevba --help")
    check("olevba：能运行", "olevba" in out.lower() and "usage" in out.lower(), out[:300])
    rc, out = sh(f"kali cp /usr/bin/true {REL}/elf && kali upx -q -o {REL}/elf.upx {REL}/elf && kali upx -q -d -o {REL}/elf.unp {REL}/elf.upx")
    ok = (TMP / "elf.unp").exists() and (TMP / "elf.unp").read_bytes() == (TMP / "elf").read_bytes()
    check("upx：加壳再脱壳还原（只动拷贝）", ok, out)

    # ---- 流量、加密库、内存凭据、ext
    (TMP / "http.pcap").write_bytes(http_pcap())
    rc, out = sh(f"kali tcpflow -r {REL}/http.pcap -o {REL}/flows")
    check("tcpflow：把 TCP 流还原成文件", bool(files_containing(TMP / "flows", b"flag{tcpflow}")), out)
    rc, out = sh(f"""kali sqlcipher {REL}/enc.db "PRAGMA key='k3y'; CREATE TABLE t(v); INSERT INTO t VALUES('flag{{sqlcipher}}');" """
                 f"""&& kali sqlcipher {REL}/enc.db "PRAGMA key='k3y'; SELECT v FROM t;" """)
    rc2, out2 = sh(f"""kali sqlite3 {REL}/enc.db "SELECT v FROM t;" """)
    check("sqlcipher：有密钥能读，普通 sqlite3 读不了", "flag{sqlcipher}" in out and rc2 != 0, out + out2)
    rc, out = sh("kali pypykatz version")
    check("pypykatz：能运行", rc == 0 and re.search(r"\d+\.\d+", out), out)
    rc, out = sh("kali extundelete --version")
    check("extundelete：能运行", "extundelete" in out.lower(), out)
    rc, out = sh("kali debugfs -V && kali losetup --version")
    check("kali：/usr/sbin 里的程序也能跑（debugfs、losetup）", rc == 0 and "debugfs" in out and "losetup" in out, out[-300:])
    # extundelete 整条链：Kali 里现做带分区表的 ext3 盘（文件写了又删）→ kali losetup 带偏移只读挂分区
    # → extundelete -o 相对路径（绝对路径的新目录它建不了）
    eu = f"/tmp/eu_{os.getpid()}"
    (TMP / "eu_mk.sh").write_bytes(EU_MK.replace("\r\n", "\n").encode())
    rc, out = sh(f"kali bash {REL}/eu_mk.sh {eu}", timeout=180)
    rc, loop = sh(f"kali losetup -r -f --show -o 1048576 {eu}/disk.img")
    loop = (loop.strip().splitlines() or [""])[-1].strip()
    if loop.startswith("/dev/loop"):
        rc, out = sh(f"kali extundelete {loop} --restore-all -o {REL}/eu", timeout=180)
        sh(f"kali losetup -d {loop}")
    else:
        out = f"losetup 没给出 loop 设备：{loop}\n{out}"
    sh(f"kali rm -rf {eu}")
    got = files_containing(TMP / "eu", b"flag{ext3-deleted}") if (TMP / "eu").exists() else []
    check("extundelete：losetup 带偏移挂分区，ext3 里删掉的文件恢复出来", bool(got), out[-500:])
    rc, out = sh("kali vshadowinfo -V && kali esedbexport -V")
    check("vshadowinfo、esedbexport：能运行", out.count("20") >= 2, out)

    # ---- 需要真样本的
    reg = SAMPLES / "reg"
    if (reg / "SAM").exists():
        rc, out = sh("kali regripper -r tmp/tooltest/reg/SAM -p samparse")
        check("regripper：samparse 列出账户", "Username" in out, out[:400])
        if (reg / "SYSTEM").exists():
            rc, out = sh("kali pypykatz registry --sam tmp/tooltest/reg/SAM tmp/tooltest/reg/SYSTEM")
            ok = "SAM hive secrets" in out and re.search(r"^[^:\n]+:\d+:[0-9a-fA-F]{32}:[0-9a-fA-F]{32}:::", out, re.M)
            check("pypykatz：离线 SAM+SYSTEM 出 NT 哈希", bool(ok), re.sub(r"[0-9a-fA-F]{32}", "<哈希>", out)[:400])
    else:
        skip("regripper", "没有 tmp/tooltest/reg/SAM")
    if (reg / "SRUDB.dat").exists():
        rc, out = sh(f"kali esedbexport -t {REL}/srum tmp/tooltest/reg/SRUDB.dat")
        tabs = list((TMP / "srum.export").glob("*")) if (TMP / "srum.export").exists() else []
        check("esedbexport：SRUDB.dat 导出成表", len(tabs) > 5, out[-400:])
    else:
        skip("esedbexport", "没有 tmp/tooltest/reg/SRUDB.dat")

    evtx = SAMPLES / "evtx"
    if list(evtx.glob("*.evtx")):
        rc, out = sh(f"hayabusa dfir-timeline -d tmp/tooltest/evtx -o {REL}/hb.csv", timeout=300)
        hb = TMP / "hb.csv"
        check("hayabusa dfir-timeline：出时间线（不进交互向导、不联网）", hb.exists() and hb.stat().st_size > 1000, out[-600:])
        rc, out = sh("hayabusa logon-summary -d tmp/tooltest/evtx", timeout=300)
        check("hayabusa logon-summary：登录汇总", rc == 0 and ("Successful" in out or "成功" in out), out[-600:])
        rc, out = sh("chainsaw search -q -t 'Event.System.EventID: =4624' tmp/tooltest/evtx", timeout=300)
        check("chainsaw search：按事件 ID 搜（坏块的 evtx 跳过，不中止）", rc == 0 and "EventID: 4624" in out, out[-600:])
        rc, out = sh(f"chainsaw hunt -q tmp/tooltest/evtx --csv --output {REL}/cs", timeout=300)
        csvs = list((TMP / "cs").glob("*.csv")) if (TMP / "cs").exists() else []
        check("chainsaw hunt：自动带上 sigma 规则和映射，时间是 +08:00",
              rc == 0 and len(csvs) >= 2 and any("+08:00" in c.read_text("utf-8", "replace") for c in csvs), out[-600:])
        # pi 常先 export MSYS_NO_PATHCONV=1：包装器传给 exe 的规则路径必须是 D:/ 写法，否则 chainsaw 找不到规则
        rc, out = sh(f"export MSYS_NO_PATHCONV=1; chainsaw hunt -q tmp/tooltest/evtx --csv --output {REL}/cs2", timeout=300)
        csvs = list((TMP / "cs2").glob("*.csv")) if (TMP / "cs2").exists() else []
        check("chainsaw hunt：MSYS_NO_PATHCONV=1 时也找得到规则", len(csvs) >= 2 and "does not exist" not in out, out[-600:])
    else:
        skip("hayabusa、chainsaw", "没有 tmp/tooltest/evtx/*.evtx")
    e01 = os.environ.get("T_TOOLS_E01")
    if e01:
        rc, out = sh(f'hayabusa logon-summary -f "{e01}" --e01', timeout=600)
        m = re.search(r"Total event log files:\s*([\d,]+)", re.sub(r"\x1b\[[0-9;]*m", "", out))
        check("hayabusa：-f x.E01 --e01 直接扫镜像里的 evtx", bool(m) and m.group(1) != "0", out[-500:])
    else:
        skip("hayabusa 扫 E01", "没设 T_TOOLS_E01")

    # ---- Windows 侧
    rc, out = sh(f"dnspy C:/Windows/Microsoft.NET/Framework64/v4.0.30319/InstallUtil.exe -o {REL}/dn", timeout=300)
    cs_files = list((TMP / "dn").rglob("*.cs"))
    check("dnspy：把 .NET 程序反编译成 C#", bool(cs_files) and any(b"class" in p.read_bytes() for p in cs_files), out[-600:])
    rc, out = sh("mvt-ios version")
    check("mvt-ios：能运行", rc == 0 and "mvt" in out.lower(), out[-400:])
    rc, out = sh("mvt-ios decrypt-backup --help")
    check("mvt-ios decrypt-backup：在", rc == 0 and "--password" in out, out[-400:])
    wav(TMP / "a.wav")
    (TMP / "hide.txt").write_bytes(b"flag{mp3}")
    rc, out = sh(f"cd {REL} && mp3stego encode -E hide.txt -P pw a.wav a.mp3 && mp3stego decode -P pw a.mp3 -o out", timeout=300)
    got = TMP / "out" / "a.mp3.txt"
    check("mp3stego：编码再按口令解出原文（结果在 -o 目录）", got.exists() and got.read_bytes().startswith(b"flag{mp3}"), out[-600:])
    rc, out = sh(f"mp3stego decode {REL}/a.mp3", timeout=30)
    check("mp3stego：没写 -P 直接拒绝（不卡在输入口令）", rc == 2 and "口令" in out, out[-300:])
    rc, out = sh("memproc --help")
    check("memproc：能运行", rc == 0 and "memproc" in out.lower(), out[-400:])
    mem = os.environ.get("T_TOOLS_MEM")
    if mem:
        rc, out = sh(f'memproc "{mem}" --out {REL}/mp', timeout=900)
        check("memproc：取证模式导出 CSV", bool(list((TMP / "mp").rglob("*.csv"))), out[-600:])
        # 大 CSV 一次读 ≥16 MB 只回表头的坑：timeline_registry.csv 不能只有一行表头；也不能有“只读到”
        reg = TMP / "mp" / "timeline_registry.csv"
        check("memproc：大 CSV 读全（timeline_registry 不止表头，摘要里没有“只读到”）",
              reg.exists() and reg.stat().st_size > 1000 and "只读到" not in out, out[-600:])
        # Git Bash 会把 /sys 改写成 Windows 路径：包装器要原样传虚拟路径
        rc, out = sh(f'memproc "{mem}" --ls /sys && memproc "{mem}" --cat /sys/version.txt', timeout=300)
        check("memproc：--ls /sys、--cat 虚拟路径（不被 Git Bash 改写）", rc == 0 and "proc" in out and re.search(r"\d+\.\d+\.\d+", out), out[-600:])
    else:
        skip("memproc 真镜像", "没设 T_TOOLS_MEM")
finally:
    if "--keep" not in sys.argv:
        shutil.rmtree(TMP, ignore_errors=True)
    else:
        print(f"样本留在 {TMP}")

print(f"\n{'全部通过' if not bad else f'{bad} 项失败'}" + (f"；跳过 {len(skipped)} 项：{'、'.join(skipped)}" if skipped else ""))
sys.exit(1 if bad else 0)
