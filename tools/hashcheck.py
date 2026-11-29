#!/usr/bin/env python3
r"""检材哈希：算 SHA256（可加 MD5 / SHA1），和官方清单或给定值比对。只读，不改检材。

用法：
  python tools/hashcheck.py <文件或目录>... [--list 官方清单.txt] [--expect <哈希>] [--md5] [--sha1]
官方清单：任意文本都行（从网页/表格复制粘贴进 txt），每行里有一个 32/40/64 位十六进制哈希即可，
          同一行其余文字当作名字。
结果追加到 case/hashes.tsv（时间、文件、大小、各哈希、比对结论）。
不一致时会找清单里最接近的那条，报出差几位（官方清单或手抄偶尔有错字）。
E01 提示：官方给的也可能是"镜像内容"的采集哈希（E01 内嵌的 MD5/SHA1），和 .E01 文件本身的哈希不是一回事。
"""
import datetime as dt
import hashlib
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HEX = re.compile(r"\b([0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})\b")
CHUNK = 16 * 1024 * 1024


def parse_list(path: Path):
    ref = {}
    raw = path.read_bytes()
    for enc in ("utf-8-sig", "gbk"):
        try:
            text = raw.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    else:
        text = raw.decode("utf-8", "replace")
    for line in text.splitlines():
        for h in HEX.findall(line):
            label = HEX.sub("", line)
            label = re.sub(r"(?i)\b(sha-?256|sha-?1|md5)\b|哈希值?|校验值|hash", "", label)
            label = re.sub(r"\s+", " ", label).strip(" \t:：|,，=") or path.name
            ref[h.lower()] = label[:80]
    return ref


def hash_file(p: Path, algos):
    hs = {a: hashlib.new(a) for a in algos}
    size = p.stat().st_size
    done = 0
    next_report = 10 * 1024**3
    t0 = time.time()
    with open(p, "rb") as fh:
        while True:
            b = fh.read(CHUNK)
            if not b:
                break
            for h in hs.values():
                h.update(b)
            done += len(b)
            if done >= next_report:
                rate = done / max(time.time() - t0, 1e-6) / 1024**2
                print(f"    … {done / 1024**3:.0f}/{size / 1024**3:.0f} GB，{rate:.0f} MB/s", flush=True)
                next_report += 10 * 1024**3
    return {a: h.hexdigest() for a, h in hs.items()}, time.time() - t0


def nearest(h, ref):
    best = None
    for r, label in ref.items():
        if len(r) != len(h):
            continue
        d = sum(1 for x, y in zip(r, h) if x != y)
        if best is None or d < best[0]:
            best = (d, r, label)
    return best


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    a = sys.argv[1:]
    if not a or a[0] in ("-h", "--help"):
        print(__doc__)
        return 1
    ref = {}
    if "--list" in a:
        i = a.index("--list")
        ref.update(parse_list(Path(a[i + 1])))
        del a[i:i + 2]
    while "--expect" in a:
        i = a.index("--expect")
        ref[a[i + 1].lower()] = "--expect"
        del a[i:i + 2]
    algos = ["sha256"] + (["md5"] if "--md5" in a else []) + (["sha1"] if "--sha1" in a else [])
    # 清单里有 MD5/SHA1 长度的值就顺带算
    if any(len(h) == 32 for h in ref) and "md5" not in algos:
        algos.append("md5")
    if any(len(h) == 40 for h in ref) and "sha1" not in algos:
        algos.append("sha1")
    a = [x for x in a if x not in ("--md5", "--sha1")]
    files = []
    for x in a:
        p = Path(x)
        if p.is_dir():
            files += sorted(f for f in p.rglob("*") if f.is_file())
        elif p.is_file():
            files.append(p)
        else:
            print(f"找不到：{x}")
    if ref:
        print(f"清单 {len(ref)} 条；算 {', '.join(algos)}")
    out = ROOT / "case" / "hashes.tsv"
    out.parent.mkdir(parents=True, exist_ok=True)
    new = not out.exists()
    bad = 0
    with open(out, "a", encoding="utf-8") as fh:
        if new:
            fh.write("time\tfile\tsize\tsha256\tmd5\tsha1\tverdict\n")
        for p in files:
            size = p.stat().st_size
            print(f"{p.as_posix()}（{size:,} 字节）", flush=True)
            hs, secs = hash_file(p, algos)
            verdict = ""
            for alg, h in hs.items():
                print(f"  {alg:6s} {h}")
            if ref:
                hit = [(alg, ref[h]) for alg, h in hs.items() if h in ref]
                if hit:
                    verdict = "一致（" + "，".join(f"{alg} 对上 {lab}" for alg, lab in hit) + "）"
                else:
                    bad += 1
                    near = nearest(hs["sha256"], ref) or (nearest(hs.get("md5", ""), ref) if "md5" in hs else None)
                    if near and near[0] <= 6:
                        verdict = f"不一致：和清单里「{near[2]}」只差 {near[0]} 位，可能是清单/抄写错字，人工核对"
                    else:
                        verdict = "不一致：清单里没有这个值"
                        if p.suffix.lower() in (".e01", ".ex01", ".s01"):
                            verdict += "（E01 的官方值也可能是镜像内容的采集哈希，看 E01 内嵌哈希）"
                print(f"  → {verdict}")
            print(f"  用时 {secs:.0f} 秒")
            fh.write(f"{dt.datetime.now():%Y-%m-%d %H:%M:%S}\t{p.as_posix()}\t{size}\t{hs.get('sha256', '')}\t"
                     f"{hs.get('md5', '')}\t{hs.get('sha1', '')}\t{verdict}\n")
    print(f"结果已追加到 {out.as_posix()}" + (f"；{bad} 个不一致" if ref else ""))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
