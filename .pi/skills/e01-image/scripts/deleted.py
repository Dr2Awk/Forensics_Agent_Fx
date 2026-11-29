#!/usr/bin/env python3
r"""列出 NTFS 已删除文件（MFT 里 inuse=False 的记录），按 MFT 编号去重，可导出 CSV。

用法： dx .pi/skills/e01-image/scripts/deleted.py <镜像路径> [--grep 关键词] [--out tmp/deleted.csv] [--max 50]

说明：
- dissect 的 mft.records 对同一个文件会按时间戳类型各输出一条，这里按 (卷, segment) 去重，时间戳展开成多列。
- 全盘 MFT 走的是 MFT 接口（不是逐个 stat），百万级记录也只要一两分钟；千万别用 rglob 逐个 stat。
- "已删除"只代表 MFT 记录未在用；内容是否还能恢复要看簇有没有被覆盖。小文件（resident=True）内容在 MFT 里，基本都能取回。
"""
import argparse
import csv
import sys
import time

from dissect.target import Target


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser()
    ap.add_argument("image")
    ap.add_argument("--grep", help="路径里包含的关键词（不区分大小写）")
    ap.add_argument("--out", help="导出 CSV 路径（UTF-8 BOM）")
    ap.add_argument("--max", type=int, default=50, help="屏幕最多显示条数")
    a = ap.parse_args()

    t0 = time.time()
    t = Target.open(a.image)
    kinds = [str(getattr(fs, "__type__", "?")) for fs in t.filesystems]
    if "ntfs" not in kinds:
        print(f"这块镜像没有 NTFS 文件系统（文件系统：{', '.join(kinds) or '无'}），本脚本只管 NTFS。")
        print('FAT/exFAT 的已删除文件用 TSK：wsl -e mmls "/mnt/<盘符小写>/..." 找 Start，'
              '再 wsl -e fls -r -d -p -o <Start> "/mnt/<盘符小写>/..."')
        print(f'格式化前的旧 NTFS 残留（回收站原路径等）：dx tools/mft_carve.py "{a.image}"')
        return 0
    files = {}
    ts_types = []
    total = 0
    for rec in t.mft.records():
        total += 1
        if rec.inuse:
            continue
        path = str(rec.path)
        if a.grep and a.grep.lower() not in path.lower():
            continue
        key = (str(rec.volume_uuid), rec.segment)
        f = files.setdefault(key, {"segment": rec.segment, "path": path, "filesize": None,
                                   "resident": rec.resident, "owner": rec.owner})
        if f["filesize"] is None and rec.filesize is not None:
            try:
                f["filesize"] = int(rec.filesize)  # 统一成字节数，方便后续计算
            except (TypeError, ValueError):
                f["filesize"] = str(rec.filesize)
        tt = str(rec.ts_type)
        if tt not in ts_types:
            ts_types.append(tt)
        f[tt] = str(rec.ts)
    rows = sorted(files.values(), key=lambda r: r["path"].lower())
    print(f"扫描 MFT 记录 {total} 条，已删除文件 {len(rows)} 个（去重后），用时 {time.time() - t0:.1f} 秒")
    cols = ["segment", "path", "filesize", "resident", "owner"] + ts_types
    for r in rows[: a.max]:
        print(f"  [{r['segment']}] {r['path']}  大小={r['filesize']}  resident={r['resident']}")
    if len(rows) > a.max:
        print(f"  …… 还有 {len(rows) - a.max} 个，用 --grep 缩小范围或 --out 导出")
    if a.out:
        with open(a.out, "w", newline="", encoding="utf-8-sig") as fh:
            w = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
            w.writeheader()
            w.writerows(rows)
        print(f"[CSV] {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
