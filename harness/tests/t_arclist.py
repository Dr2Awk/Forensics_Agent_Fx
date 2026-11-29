"""arclist.rar_meta / rar_note：自己读 RAR 块头，认出成员单独加密（rar -p）、分卷号、后面还有没有卷、跨卷成员。
用手工拼的最小 RAR5 / RAR4 字节流测（CRC 填 0，rar_meta 不校验），不依赖任何检材。用法：python harness/tests/t_arclist.py"""
import importlib.util
import os
import struct
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("arclist", ROOT / "tools" / "arclist.py")
arclist = importlib.util.module_from_spec(spec)
spec.loader.exec_module(arclist)

bad = 0


def ck(label, want, got):
    global bad
    ok = want == got
    bad += not ok
    print(("✓ " if ok else "✗ ") + label + ("" if ok else f"  ← 应为 {want!r}，实际 {got!r}"))


def v(n):  # RAR5 vint
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def blk5(hb, data=b""):
    return b"\0\0\0\0" + v(len(hb)) + hb + data


def rar5(volno=None, more=True, enc=True, before=True, after=True, name="DecryptionTool.exe", hp=False):
    out = b"Rar!\x1a\x07\x01\x00"
    if hp:
        return out + blk5(v(4) + v(0) + v(0) + v(1) + bytes([15]) + b"S" * 16 + b"C" * 12)
    af = 1 | (2 if volno else 0)
    out += blk5(v(1) + v(0) + v(af) + (v(volno) if volno else b""))
    rec = v(1) + b"\0\0" if enc else b""
    extra = v(len(rec)) + rec if enc else b""
    data = b"x" * 9
    hflags = 2 | (1 if extra else 0) | (8 if before else 0) | (0x10 if after else 0)
    nb = name.encode("utf-8")
    hb = v(2) + v(hflags) + (v(len(extra)) if extra else b"") + v(len(data)) + v(0) + v(100) + v(0x20) + v(0) + v(0) + v(len(nb)) + nb + extra
    out += blk5(hb, data)
    out += blk5(v(5) + v(0) + v(1 if more else 0))
    return out


def rar4(first=True, more=True, enc=True, name="联系人.docx"):
    out = b"Rar!\x1a\x07\x00"
    out += struct.pack("<HBHH", 0, 0x73, 0x0001 | (0x0100 if first else 0), 13) + b"\0" * 6
    nb = name.encode("gbk")
    rest = struct.pack("<IIBIIBBHI", 5, 5, 0, 0, 0, 29, 0x30, len(nb), 0x20) + nb
    out += struct.pack("<HBHH", 0, 0x74, 0x8000 | (0x04 if enc else 0) | 0x02, 7 + len(rest)) + rest + b"y" * 5
    out += struct.pack("<HBHH", 0, 0x7B, 0x0001 if more else 0, 7)
    return out


def meta_of(raw):
    with tempfile.NamedTemporaryFile(delete=False, suffix=".rar") as f:
        f.write(raw)
    try:
        return arclist.rar_meta(Path(f.name))
    finally:
        os.unlink(f.name)


m = meta_of(rar5(volno=2))
ck("RAR5 第 3 卷：认成分卷", True, m["volume"])
ck("RAR5 第 3 卷：卷号 2（0 起算）", 2, m["volno"])
ck("RAR5 第 3 卷：后面还有卷", True, m["more"])
ck("RAR5 成员单独加密（文件加密记录）", True, m["members"]["DecryptionTool.exe"]["enc"])
ck("RAR5 续前卷 / 续到下卷", (True, True), (m["members"]["DecryptionTool.exe"]["before"], m["members"]["DecryptionTool.exe"]["after"]))
m = meta_of(rar5(volno=None, more=False, enc=False, before=False, after=False, name="a/b.txt"))
ck("RAR5 首卷：卷号空、最后一卷、没加密", (None, False, False), (m["volno"], m["more"], m["members"]["a/b.txt"]["enc"]))
m = meta_of(rar5(hp=True))
ck("RAR5 -hp：认出加密头，成员读不到", (True, {}), (m["hdr_enc"], m["members"]))
m = meta_of(rar4())
ck("RAR4 首卷：卷号 0、后面还有卷", (True, 0, True), (m["volume"], m["volno"], m["more"]))
ck("RAR4 成员加密 + 续到下卷（GBK 名字）", (True, False, True),
   tuple(m["members"]["联系人.docx"][k] for k in ("enc", "before", "after")))
ck("不是 RAR：返回 None", None, meta_of(b"PK\x03\x04" + b"\0" * 40))
ck("截断的 RAR5：不抛异常", True, isinstance(meta_of(rar5(volno=1)[:30]), (dict, type(None))))

note = arclist.rar_note(meta_of(rar5(volno=2)), "软件.part3.rar")
ck("提示里写第几卷", True, "第 3 卷" in note)
ck("提示里给出同名分卷的搜法（去掉卷号）", True, "grep -F '软件.part' " in note)
ck("提示里说成员要口令", True, "成员单独加了密" in note)
ck("不是分卷、没加密：没有提示", "", arclist.rar_note(meta_of(rar5(volno=None, enc=False, before=False, after=False)) | {"volume": False}, "x.rar"))

print("全部通过" if not bad else f"{bad} 项不对")
sys.exit(1 if bad else 0)
