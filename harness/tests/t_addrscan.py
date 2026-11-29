"""tools/addrscan.py：base64 编码过的地址（套几层、JSON 转义后面紧跟的、UTF-16 存的）、点名的大文件（内存镜像）用 mmap 扫并给偏移、
“检材”一栏；tools/mem.py 的虚拟币地址一节（addr_lines / addr_splice）。
数证杯 2025 Q50（“根据计算机检材和内存检材，用户的虚拟币钱包地址是？”）：答案只在内存镜像里、是 base64 编码过的，
pi 的 cs 和 addrscan 都没扫内存、也不解 base64，就拿了手机检材里 imToken 的地址去答。这里全用现造的地址，不碰真检材。
用法：python harness/tests/t_addrscan.py"""
import base64
import hashlib
import random
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PY = sys.executable
sys.path.insert(0, str(ROOT / "tools"))
import addrscan  # noqa: E402
import mem  # noqa: E402

bad = 0


def ck(label, ok, detail=""):
    global bad
    bad += not ok
    print(("✓ " if ok else "✗ ") + label + ("" if ok else f"  ← {str(detail)[:1200]}"))


B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
rb = random.Random(20251016).randbytes  # 垫在地址两边的“二进制”：固定种子，每次一样（随机的话偶尔紧挨地址的是个 Base58 字符，地址就成了长串的一截）


def b58c(ver: int, seed: str) -> str:
    raw = bytes([ver]) + hashlib.sha256(seed.encode()).digest()[:20]
    raw += hashlib.sha256(hashlib.sha256(raw).digest()).digest()[:4]
    n, s = int.from_bytes(raw, "big"), ""
    while n:
        n, r = divmod(n, 58)
        s = B58[r] + s
    return "1" * (len(raw) - len(raw.lstrip(b"\0"))) + s


def eip55(seed: str) -> str:
    h = hashlib.sha256(seed.encode()).hexdigest()[:40]
    k = addrscan.keccak256(h.encode()).hex()
    return "0x" + "".join(c.upper() if c.isalpha() and int(k[i], 16) >= 8 else c for i, c in enumerate(h))


def enc(s: str, layers: int, nl: bool = True) -> str:
    """echo 风格：每层都带换行再编码（echo x | base64）"""
    v = s.encode()
    for _ in range(layers):
        v = base64.b64encode(v + (b"\n" if nl else b""))
    return v.decode()


A1 = b58c(0x00, "a1")      # 套两层 base64，放在 JSON 里
A2 = b58c(0x05, "a2")      # JSON 里紧跟在反斜杠 n 后面的 base64
A3 = b58c(0x00, "a3")      # UTF-16LE 明文
A4 = b58c(0x41, "a4")      # TRON：明文一次、base64 一次
A5 = b58c(0x05, "a5")      # base64 串本身是 UTF-16LE 存的
A6 = b58c(0x00, "a6")      # 只在“内存镜像”（>64 MB、.img 扩展名）里，base64 一层
A7 = eip55("a7")           # EVM，套三层
A8 = b58c(0x00, "a8")      # 套七层：超过 6 层上限，不该找到
A9 = b58c(0x00, "a9")      # 只出现在杀毒软件特征库里（挨着病毒名）
for x in (A1, A2, A3, A4, A5, A6, A8, A9):
    assert addrscan.check("tron" if x[0] == "T" else "btc", x)[1], x
assert addrscan.check("eth", A7) == ("EIP-55 校验通过", True), A7


def run(*args):
    p = subprocess.run([PY, "-X", "utf8", str(ROOT / "tools" / "addrscan.py"), *map(str, args)],
                       capture_output=True, text=True, encoding="utf-8", errors="replace")
    return p.returncode, p.stdout + p.stderr


def block(out: str, addr: str) -> str:
    """输出里某个地址那一段（地址行 + 检材/出处/上下文）"""
    i = out.find("  " + addr + "  [")
    if i < 0:
        return ""
    j = out.find("\n\n", i)
    return out[out.rfind("\n", 0, i) + 1: j if j > 0 else None]


with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    d = td / "case_like"
    d.mkdir()
    junk = base64.b64encode(rb(300)).decode()
    plain_b64 = base64.b64encode("这是一段普通的笔记，没有任何钱包地址。just some notes here".encode()).decode()
    (d / "note.json").write_text(
        '{"title":"备忘","summary":"' + enc(A1, 2) + '","body":"x\\n' + enc(A2, 1, nl=False) + '\\n' + plain_b64
        + '","att":"' + junk + '","deep":"' + enc(A8, 7) + '","evm":"' + enc(A7, 3) + '"}', encoding="utf-8")
    (d / "blob.bin").write_bytes(rb(200) + "收款地址：".encode("utf-16-le") + A3.encode("utf-16-le") + b"\x00\x00"
                                 + rb(100) + ("cfg=" + enc(A5, 1)).encode("utf-16-le") + b"\x00\x00" + rb(64))
    (d / "tron.txt").write_text(f"TRON 地址 {A4}\n备份：{enc(A4, 1)}\n", encoding="utf-8")
    # 杀毒软件特征库：地址挨着病毒名（这里的病毒名是编的）。A9 只在这里；A3 另在 blob.bin 正文里，不该算特征库的
    (d / "sigdb.bin").write_bytes(rb(300) + b"\x00Trojan:Win32/Madeup.A!test\x00" + rb(500) + b"\x00" + A9.encode()
                                  + b"\x00" + rb(200) + b"\x00Ransom:Win64/Madeup.B\x00" + A3.encode() + b"\x00" + rb(64))
    big = d / "内存检材.img"  # .img 在 SKIP_EXT 里：扫目录时跳过，点名时照扫；>64 MB 走 mmap
    OFF = 70 << 20
    with open(big, "wb") as f:
        f.write(rb(4096))
        f.seek(OFF)
        f.write(b'{"summary":"' + enc(A6, 1).encode() + b'"}')
        f.write(rb(4096))

    rc, out = run(d, "--tsv", td / "a.tsv", "--max", "50")
    ck("扫目录：正常退出", rc == 0, out[-500:])
    b1 = block(out, A1)
    ck("两层 base64 的地址找到，标“只以 base64 编码出现（解 2 层”", "只以 base64 编码出现（解 2 层" in b1, b1 or out[-1500:])
    ck("上下文给出原文编码串和解出来的样子", "⇒ 解出：" in b1 and A1 in b1.split("⇒ 解出：")[-1], b1)
    ck("出处标（base64×2）", "note.json（base64×2）" in b1, b1)
    b2 = block(out, A2)
    ck("JSON 里紧跟反斜杠 n 的 base64 也解开（不把 n 当成编码串的第一个字符）", "解 1 层" in b2, b2 or out[-1500:])
    b3 = block(out, A3)
    ck("UTF-16LE 存的 BTC 地址找到", "blob.bin（UTF-16）" in b3 and "只以 base64" not in b3, b3 or out[-1500:])
    b5 = block(out, A5)
    ck("UTF-16LE 存的 base64 串也解开", "（UTF-16）（base64×1）" in b5, b5 or out[-1500:])
    b4 = block(out, A4)
    ck("明文又有编码的：标“另有 base64 编码的”，不算“只以”", "另有 base64 编码的（1 层）" in b4 and "只以" not in b4, b4)
    ck("同一个文件里明文和编码的算 1 个文件", "出现 2 次 / 1 个文件" in b4, b4)
    b7 = block(out, A7)
    ck("EVM 地址套三层也解开，EIP-55 通过", "EIP-55 校验通过" in b7 and "解 3 层" in b7, b7 or out[-1500:])
    ck("套七层的超过 6 层上限，不找", A8 not in out, block(out, A8))
    ck("扫目录时跳过 .img（不点名的镜像文件不扫）", A6 not in out, block(out, A6))
    hdr = (td / "a.tsv").read_text(encoding="utf-8").splitlines()[0]
    ck("TSV 多了“检材”一栏", hdr.split("\t") == ["链", "地址", "校验", "次数", "文件数", "检材", "出处", "上下文"], hdr)
    found = {ln.split("\t")[1] for ln in (td / "a.tsv").read_text(encoding="utf-8").splitlines()[1:]}
    want = {A1, A2, A3, A4, A5, A7, A9}
    ck("随机二进制、普通文字编码出来的串不出假地址", found == want, found ^ want)
    b9 = block(out, A9)
    ck("挨着病毒名的标“只在杀毒软件特征库附近”、上下文不显示原文", addrscan.AV_TAG in b9 and "原文不显示" in b9 and "Madeup.A" in b9,
       b9 or out[-1500:])
    ck("特征库附近的排在最后", out.find("  " + A9 + "  [") > max(out.find("  " + x + "  [") for x in (A1, A2, A3, A4, A5, A7)), out[:300])
    ck("别处也有的（正文里的）不算特征库的，上下文用正文那处", "另有 1 处在杀毒软件特征库附近" in b3 and "收款地址" in b3, b3)
    ck("表头一行说出特征库附近的个数", f"其中 1 个{addrscan.AV_TAG}" in out.splitlines()[0], out.splitlines()[0])

    rc, out = run(big, "--tsv", td / "b.tsv")
    b6 = block(out, A6)
    ck("点名的 .img 大文件照扫（mmap），找到编码过的地址", "只以 base64 编码出现（解 1 层" in b6, b6 or out[-1500:])
    ck("出处带偏移", f"@0x{OFF + len(b'{\"summary\":\"'):x}" in b6, b6)
    ck("检材一栏是镜像文件名", "检材：内存检材" in b6, b6)
    rc, out = run(big, "--no-b64")
    ck("--no-b64 时不解", A6 not in out, out[-800:])

    # ---- 自己的输出再扫一遍（casemap 扫 case/ 时会碰到 mem.py 存的 mem_addrs.tsv/.txt 和 summary.md）：标记不丢、不重复算 ----
    m2 = td / "case2" / "内存检材" / "mem"
    m2.mkdir(parents=True)
    (m2 / "mem_addrs.tsv").write_bytes((td / "b.tsv").read_bytes())
    rc, out_b = run(big, "--max", "50")
    (m2 / "mem_addrs.txt").write_text(out_b, encoding="utf-8")
    (m2 / "summary.md").write_text(f"# 摘要\n\n## 系统\n- 命令行 pay {A3}\n\n## 虚拟币地址（…）\n- BTC `{A6}`［…］\n\n## 各插件输出\n",
                                   encoding="utf-8")
    rc, out = run(td / "case2")
    b6 = block(out, A6)
    ck("结果表并进来：还是“只以 base64 编码出现”、偏移和检材照旧", "只以 base64 编码出现（解 1 层" in b6 and "@0x" in b6
       and "检材：内存检材" in b6 and "出现 1 次 / 1 个文件" in b6, b6 or out[-1500:])
    ck("屏幕输出存成的 .txt、摘要里的地址一节不当正文再扫", "mem_addrs.txt" not in b6 and "summary.md" not in b6, b6)
    ck("摘要里别的节照扫", "summary.md" in block(out, A3), block(out, A3) or out[-800:])

    # ---- 检材一栏 ----
    ev = addrscan.evidence
    C = ROOT / "case"
    cases = [(C / "手机检材" / "files.tsv", "手机检材"), (C / "火眼" / "1_手机检材" / "微信" / "a.tsv", "手机检材"),
             (C / "火眼" / "mounts.tsv", ""), (C / "addrs.tsv", ""), (C / "美亚" / "计算机检材" / "x.tsv", "计算机检材"),
             (str(C / "内存检材" / "mem" / "mem_addrs.tsv") + "（UTF-16）（base64×2）", "内存检材"),
             (ROOT / "tmp" / "a.db", ""), (Path("D:/检材/内存检材.mem"), "内存检材")]
    for p, want in cases:
        got = ev(str(p))
        ck(f"检材({Path(str(p)).name}) = {want or '空'}", got == want, got)

    # ---- mem.py：summary.md 里的一节 ----
    od = td / "case" / "内存检材" / "mem"
    od.mkdir(parents=True)
    (od / "mem_addrs.tsv").write_text(
        "链\t地址\t校验\t次数\t文件数\t检材\t出处\t上下文\n"
        f"EVM(0x)\t0x{'ab' * 20}\t无大小写校验\t9\t1\t内存检材\tD:/x/内存检材.mem @0x1000 ×9\tabc\n"
        f"BTC\t{A6}\tBase58Check 通过；只以 base64 编码出现（解 1 层才看到；cs 搜地址本身搜不到原文）\t1\t1\t内存检材\t"
        f"D:/x/内存检材.mem（base64×1） @0x4600000\t\"summary\":\"【…】\" ⇒ 解出：{A6}\n"
        f"BTC\t{A9}\tBase58Check 通过；只在杀毒软件特征库附近（旁边 2 KB 内有病毒名）\t1\t1\t内存检材\tD:/x/内存检材.mem @0x99\t（不显示）\n",
        encoding="utf-8")

    class Done:
        returncode = 0

        def poll(self):
            return 0

        def wait(self, timeout=None):
            return 0

    sec = mem.addr_lines(Done(), od)
    txt = "\n".join(sec)
    ck("mem.py 一节：标题、个数", sec[1].startswith(mem.ADDR_HEAD) and "3 个" in txt, txt)
    ck("特征库附近的只报个数、不列", "其中 1 个只出现在杀毒软件特征库附近" in txt and A9 not in txt, txt)
    ck("编码过的排在前面、带偏移", txt.find(A6) < txt.find("0x" + "ab" * 20) and "@0x4600000" in txt, txt)
    ck("说明 cs 搜不到镜像原文", "cs 搜地址本身搜不到" in txt, txt)
    sm = od / "summary.md"
    sm.write_text("# 内存镜像摘要\n\n## 系统\n- x\n\n## 网络连接\n- y\n\n## 各插件输出\n| a |\n", encoding="utf-8")
    mem.addr_splice(sm, sec, Path("D:/x/内存检材.mem"))
    mem.addr_splice(sm, sec[:3], Path("D:/x/内存检材.mem"))  # 再插一次：替换，不重复
    s = sm.read_text(encoding="utf-8")
    ck("--addrs 更新 summary.md：只有一节、在“各插件输出”前面、其余不动",
       s.count(mem.ADDR_HEAD) == 1 and s.find(mem.ADDR_HEAD) < s.find("## 各插件输出") and "## 网络连接\n- y" in s
       and A6 not in s, s)
    sm.unlink()
    mem.addr_splice(sm, sec, Path("D:/x/内存检材.mem"))
    ck("没有 summary.md 时新写一个", sm.read_text(encoding="utf-8").count(mem.ADDR_HEAD) == 1)

print("全部通过" if not bad else f"{bad} 项失败")
sys.exit(1 if bad else 0)
