r"""iOS 相册库 Photos.sqlite 一次列全。
每条照片/视频：文件名、原始文件名、类型（截屏/实况/慢动作/延时/录屏…）、拍摄/加入/修改/删除时间、尺寸、时长、帧率、相机、
导入来源 App、隐藏/收藏/编辑/最近删除、GPS、所在相册、文件还在不在；再给汇总（类型分布、按日期、来源、相机、相册、文件编号断号）。
只读：先把库和 -wal/-shm 拷到 tmp/iosphotos/ 再查，WAL 里还没合并的记录也算进去。各 iOS 版本的列名按实际有的取。

用法：
  python tools/iosphotos.py <Photos.sqlite 或包含它的目录>              汇总 + 前 60 行 + 全表存 TSV
  python tools/iosphotos.py <…> --name IMG_0003 --name IMG_0004         这几条的全部字段（竖排，空字段不显示）
  python tools/iosphotos.py <…> --where "a.ZKINDSUBTYPE=10"            自定义过滤（a=资产表，aa=附加属性，ea=扩展属性）
选项：--tz 8（默认北京时间）  --rows 60（屏幕上列几行，0 不列）  --sort date|name|pk  --tsv 路径
"""
import argparse
import collections
import hashlib
import os
import re
import shutil
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
ROOT = Path(__file__).resolve().parent.parent
KIND = {0: "照片", 1: "视频"}
SUBTYPE = {0: "普通", 1: "全景", 2: "实况", 10: "截屏", 100: "视频", 101: "慢动作", 102: "延时", 103: "录屏"}
PLAYBACK = {1: "图片", 2: "动图", 3: "实况", 4: "视频", 5: "循环视频"}
# ZADDITIONALASSETATTRIBUTES.ZIMPORTEDBY：只标在真实库里对上过的值（相机拍摄的都是 1/2，WhatsApp 等第三方 3，截屏/相册另存/AirDrop/Safari 8）
IMPORTEDBY = {1: "后摄", 2: "前摄", 3: "第三方App", 8: "系统App"}
COCOA0 = datetime(2001, 1, 1, tzinfo=timezone.utc)

# (表别名, 列名, 显示名, 是否 Cocoa 时间)
FIELDS = [
    ("a", "Z_PK", "Z_PK", 0), ("a", "ZFILENAME", "文件名", 0), ("aa", "ZORIGINALFILENAME", "原始文件名", 0),
    ("a", "ZDIRECTORY", "目录", 0), ("a", "ZKIND", "ZKIND", 0), ("a", "ZKINDSUBTYPE", "ZKINDSUBTYPE", 0),
    ("a", "ZPLAYBACKSTYLE", "ZPLAYBACKSTYLE", 0), ("a", "ZUNIFORMTYPEIDENTIFIER", "UTI", 0),
    ("a", "ZWIDTH", "宽", 0), ("a", "ZHEIGHT", "高", 0), ("a", "ZDURATION", "时长秒", 0), ("ea", "ZFPS", "帧率", 0),
    ("a", "ZDATECREATED", "拍摄时间", 1), ("aa", "ZEXIFTIMESTAMPSTRING", "EXIF时间原文", 0),
    ("aa", "ZTIMEZONENAME", "拍摄时区", 0), ("aa", "ZTIMEZONEOFFSET", "时区偏移秒", 0),
    ("a", "ZADDEDDATE", "加入图库时间", 1), ("a", "ZMODIFICATIONDATE", "库记录修改时间", 1),
    ("a", "ZTRASHEDSTATE", "ZTRASHEDSTATE", 0), ("a", "ZTRASHEDDATE", "删除时间", 1), ("a", "ZTRASHEDREASON", "删除原因码", 0),
    ("a", "ZHIDDEN", "隐藏", 0), ("a", "ZFAVORITE", "收藏", 0),
    ("a", "ZHASADJUSTMENTS", "编辑过", 0), ("a", "ZADJUSTMENTTIMESTAMP", "编辑时间", 1), ("aa", "ZEDITORBUNDLEID", "编辑App", 0),
    ("a", "ZAVALANCHEUUID", "连拍组", 0), ("a", "ZAVALANCHEPICKTYPE", "连拍选取", 0),
    ("a", "ZLATITUDE", "纬度", 0), ("a", "ZLONGITUDE", "经度", 0),
    ("aa", "ZIMPORTEDBY", "ZIMPORTEDBY", 0), ("aa", "ZIMPORTEDBYBUNDLEIDENTIFIER", "导入App", 0),
    ("aa", "ZIMPORTEDBYDISPLAYNAME", "导入App名", 0), ("a", "ZSAVEDASSETTYPE", "ZSAVEDASSETTYPE", 0),
    ("ea", "ZCAMERAMAKE", "相机厂商", 0), ("ea", "ZCAMERAMODEL", "相机型号", 0), ("ea", "ZLENSMODEL", "镜头", 0),
    ("ea", "ZCODEC", "编码", 0), ("ea", "ZDURATION", "扩展属性时长", 0), ("ea", "ZBITRATE", "码率", 0),
    ("ea", "ZISO", "ISO", 0), ("ea", "ZFOCALLENGTH", "焦距", 0), ("ea", "ZAPERTURE", "光圈", 0),
    ("ea", "ZSHUTTERSPEED", "快门", 0), ("ea", "ZFLASHFIRED", "闪光", 0), ("ea", "ZLATITUDE", "EXIF纬度", 0),
    ("ea", "ZLONGITUDE", "EXIF经度", 0), ("ea", "ZDATECREATED", "EXIF拍摄时间", 1),
    ("aa", "ZORIGINALFILESIZE", "原始大小", 0), ("aa", "ZORIGINALWIDTH", "原始宽", 0), ("aa", "ZORIGINALHEIGHT", "原始高", 0),
    ("aa", "ZTITLE", "标题", 0), ("aa", "ZACCESSIBILITYDESCRIPTION", "描述", 0),
    ("aa", "ZVIEWCOUNT", "查看次数", 0), ("aa", "ZPLAYCOUNT", "播放次数", 0), ("aa", "ZSHARECOUNT", "分享次数", 0),
    ("aa", "ZLASTVIEWEDDATE", "最后查看", 1), ("a", "ZLASTSHAREDDATE", "最后分享", 1),
    ("aa", "ZCAMERACAPTUREDEVICE", "前后摄", 0), ("aa", "ZDATECREATEDSOURCE", "时间来源码", 0),
    ("aa", "ZORIGINATINGASSETIDENTIFIER", "来源资产ID", 0), ("aa", "ZSHARETYPE", "共享类型", 0),
    ("a", "ZVIDEOCPDURATIONVALUE", "实况视频时长值", 0), ("a", "ZHIGHFRAMERATESTATE", "高帧率状态", 0),
    ("a", "ZCLOUDASSETGUID", "iCloud GUID", 0), ("a", "ZUUID", "UUID", 0), ("a", "ZMEDIAGROUPUUID", "媒体组UUID", 0),
]


def find_db(p: Path):
    if p.is_file():
        return p
    for rel in ("var/mobile/Media/PhotoData/Photos.sqlite", "itunes-extract/var/mobile/Media/PhotoData/Photos.sqlite",
                "Media/PhotoData/Photos.sqlite", "PhotoData/Photos.sqlite", "Photos.sqlite"):
        if (p / rel).is_file():
            return p / rel
    hits = []
    for n, (dp, dns, fns) in enumerate(os.walk(p)):
        dns[:] = [d for d in dns if not d.lower().startswith(("ileapp", "node_modules"))]
        if "Photos.sqlite" in fns:
            hits.append(Path(dp) / "Photos.sqlite")
            if Path(dp).name == "PhotoData":
                return hits[-1]
        if n > 200000:
            break
    return hits[0] if hits else None


def copy_set(db: Path):
    parts = [x.lower() for x in db.resolve().parts]
    label = db.resolve().parts[parts.index("case") + 1] if "case" in parts[:-1] else "photos"
    h = hashlib.md5(str(db.resolve()).encode("utf-8")).hexdigest()[:6]
    out = ROOT / "tmp" / "iosphotos" / f"{label}-{h}"
    out.mkdir(parents=True, exist_ok=True)
    got = []
    for suf in ("", "-wal", "-shm"):
        s, d = Path(str(db) + suf), out / ("Photos.sqlite" + suf)
        if s.is_file():
            shutil.copyfile(s, d)
            got.append(suf or "库")
        elif d.exists():
            d.unlink()
    return out / "Photos.sqlite", out, got


def ctime(v, tz):
    if v in (None, "", 0):
        return ""
    try:
        return (COCOA0 + timedelta(seconds=float(v), hours=tz)).strftime("%Y-%m-%d %H:%M:%S")
    except (ValueError, OverflowError, TypeError):
        return str(v)


def cols(con, t):
    return [r[1] for r in con.execute(f"PRAGMA table_info({t})")]


def tzs_of(tz):
    return f"UTC{tz:+g}"


def main():
    ap = argparse.ArgumentParser(description="iOS Photos.sqlite 一次列全")
    ap.add_argument("path")
    ap.add_argument("--name", action="append", default=[], help="按文件名/原始文件名包含匹配，可多次给")
    ap.add_argument("--where", default="", help="SQL 过滤条件")
    ap.add_argument("--tz", type=float, default=8)
    ap.add_argument("--rows", type=int, default=60)
    ap.add_argument("--sort", choices=["date", "name", "pk"], default="date")
    ap.add_argument("--tsv", default="")
    a = ap.parse_args()

    src = find_db(Path(a.path))
    if not src:
        sys.exit(f"没找到 Photos.sqlite（在 {a.path} 下面）。iOS 路径一般是 var/mobile/Media/PhotoData/Photos.sqlite")
    copy, outdir, got = copy_set(src)
    con = sqlite3.connect(str(copy))
    con.text_factory = lambda b: b.decode("utf-8", "replace")
    tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    A = "ZASSET" if "ZASSET" in tables else "ZGENERICASSET" if "ZGENERICASSET" in tables else None
    if not A:
        sys.exit(f"{src} 里没有 ZASSET / ZGENERICASSET 表，不是相册库？")
    have = {"a": set(cols(con, A))}
    joins = ""
    if "ZADDITIONALASSETATTRIBUTES" in tables:
        have["aa"] = set(cols(con, "ZADDITIONALASSETATTRIBUTES"))
        on = "aa.ZASSET = a.Z_PK" if "ZASSET" in have["aa"] else "aa.Z_PK = a.ZADDITIONALATTRIBUTES"
        joins += f" LEFT JOIN ZADDITIONALASSETATTRIBUTES aa ON {on}"
    if "ZEXTENDEDATTRIBUTES" in tables:
        have["ea"] = set(cols(con, "ZEXTENDEDATTRIBUTES"))
        on = "ea.ZASSET = a.Z_PK" if "ZASSET" in have["ea"] else "ea.Z_PK = a.ZEXTENDEDATTRIBUTES"
        joins += f" LEFT JOIN ZEXTENDEDATTRIBUTES ea ON {on}"
    fields = [f for f in FIELDS if f[1] in have.get(f[0], ())]
    sel = ", ".join(f"{t}.{c} AS \"{t}_{c}\"" for t, c, _, _ in fields)
    sql = f"SELECT {sel} FROM {A} a{joins}" + (f" WHERE {a.where}" if a.where else "")
    try:
        raw = con.execute(sql).fetchall()
    except sqlite3.Error as e:
        sys.exit(f"SQL 出错：{e}\n{sql[:400]}")
    keys = [f"{t}_{c}" for t, c, _, _ in fields]
    rows = [dict(zip(keys, r)) for r in raw]

    # 相册：Z_<n>ASSETS 连接表（列名带实体编号，各版本不同）
    albums = collections.defaultdict(list)
    if "ZGENERICALBUM" in tables:
        for t in sorted(tables):
            if not re.fullmatch(r"Z_\d+ASSETS", t):
                continue
            cs = cols(con, t)
            ac = next((c for c in cs if re.fullmatch(r"Z_\d+ALBUMS", c)), None)
            sc = next((c for c in cs if re.fullmatch(r"Z_\d+ASSETS", c)), None)
            if ac and sc:
                for pk, title in con.execute(f"SELECT j.{sc}, g.ZTITLE FROM {t} j JOIN ZGENERICALBUM g ON g.Z_PK = j.{ac}"):
                    if title:
                        albums[pk].append(title)

    media_root = src.parent.parent  # …/Media
    for r in rows:
        k, st = r.get("a_ZKIND"), r.get("a_ZKINDSUBTYPE")
        r["类型"] = f"{KIND.get(k, k)}/{SUBTYPE.get(st, st)}({st})"
        if r.get("a_ZPLAYBACKSTYLE") == 3 and st != 2:
            r["类型"] += "+实况"
        flags = []
        if r.get("a_ZTRASHEDSTATE") == 1:
            flags.append("最近删除 " + ctime(r.get("a_ZTRASHEDDATE"), a.tz))
        for col, word in (("a_ZHIDDEN", "隐藏"), ("a_ZFAVORITE", "收藏")):
            if r.get(col) == 1:
                flags.append(word)
        if r.get("a_ZHASADJUSTMENTS") == 1:
            flags.append("编辑过" + (f"({r['aa_ZEDITORBUNDLEID']})" if r.get("aa_ZEDITORBUNDLEID") else ""))
        if r.get("a_ZAVALANCHEUUID"):
            flags.append("连拍")
        fn, d = r.get("a_ZFILENAME") or "", r.get("a_ZDIRECTORY") or ""
        r["文件在不在"] = ("在" if (media_root / d / fn).is_file() else "不在") if fn else ""
        if r["文件在不在"] == "不在":
            flags.append("文件不在")
        r["状态"] = "，".join(flags)
        lat, lon = r.get("a_ZLATITUDE"), r.get("a_ZLONGITUDE")
        r["GPS"] = f"{lat:.6f},{lon:.6f}" if isinstance(lat, float) and lat not in (-180.0, 0.0) else ""
        r["来源"] = r.get("aa_ZIMPORTEDBYBUNDLEIDENTIFIER") or r.get("aa_ZIMPORTEDBYDISPLAYNAME") or ""
        ib = r.get("aa_ZIMPORTEDBY")
        if ib is not None:
            r["来源"] = (r["来源"] + f" [{ib}{' ' + IMPORTEDBY[ib] if ib in IMPORTEDBY else ''}]").strip()
        r["相册"] = "、".join(albums.get(r.get("a_Z_PK"), []))
        r["拍摄"] = ctime(r.get("a_ZDATECREATED"), a.tz)

    srt = {"date": lambda r: (r.get("a_ZDATECREATED") or 0, r.get("a_Z_PK") or 0),
           "name": lambda r: ((r.get("aa_ZORIGINALFILENAME") or r.get("a_ZFILENAME") or "").upper(), r.get("a_Z_PK") or 0),
           "pk": lambda r: r.get("a_Z_PK") or 0}[a.sort]
    rows.sort(key=srt)

    # 全表 TSV
    tsv = Path(a.tsv) if a.tsv else outdir / "assets.tsv"
    # 文件名放最前、紧跟类型和状态：cs 按文件名搜到这一行时，片段里就能看到类型
    lead = ("a_Z_PK", "a_ZFILENAME", "aa_ZORIGINALFILENAME")
    rest = [f for f in fields if f"{f[0]}_{f[1]}" not in lead]
    head = ["Z_PK", "文件名", "原始文件名", "类型", "状态", f"拍摄时间({tzs_of(a.tz)})", "来源", "相册", "GPS", "文件在不在"] + [f[2] for f in rest]
    with open(tsv, "w", encoding="utf-8", newline="") as w:
        w.write("\t".join(head) + "\n")
        for r in rows:
            vals = ["" if r.get(k) is None else str(r.get(k)) for k in lead]
            vals += [r["类型"], r["状态"], r["拍摄"], r["来源"], r["相册"], r["GPS"], r["文件在不在"]]
            for t, c, _, is_t in rest:
                v = r.get(f"{t}_{c}")
                vals.append(ctime(v, a.tz) if is_t else ("" if v is None else str(v)))
            w.write("\t".join(x.replace("\t", " ").replace("\n", " ") for x in vals) + "\n")

    tzs = tzs_of(a.tz)
    print(f"库：{src}（表 {A}，{len(rows)} 条；拷了 {'、'.join(got)}，WAL 已合并）。时间按 {tzs}，原始值是 Cocoa 秒（2001-01-01 起）")

    if a.name:
        pats = [n.lower() for n in a.name]
        hit = [r for r in rows if any(p in (r.get("a_ZFILENAME") or "").lower() or p in (r.get("aa_ZORIGINALFILENAME") or "").lower()
                                      for p in pats)]
        print(f"匹配 {', '.join(a.name)}：{len(hit)} 条")
        for r in hit:
            print(f"\n== Z_PK {r.get('a_Z_PK')}  {r.get('a_ZFILENAME')}  {r['类型']}  {r['状态']}")
            for k in ("GPS", "来源", "相册", "文件在不在"):
                if r[k]:
                    print(f"  {k}: {r[k]}")
            for t, c, name, is_t in fields:
                v = r.get(f"{t}_{c}")
                if v in (None, "", 0) and c not in ("ZKIND", "ZKINDSUBTYPE", "ZTRASHEDSTATE", "ZHIDDEN"):
                    continue
                shown = f"{ctime(v, a.tz)}（原值 {v}）" if is_t else v
                print(f"  {name} [{t}.{c}]: {shown}")
        print(f"\n全表：{tsv}")
        return

    # 汇总
    cnt = collections.Counter(r["类型"].split("+")[0] for r in rows)
    print("类型分布：" + "，".join(f"{k} {v}" for k, v in cnt.most_common()))
    print("  ZKINDSUBTYPE：0 普通 1 全景 2 实况 10 截屏 100 视频 101 慢动作 102 延时 103 录屏（视频类型看这里，不要用帧率推）")
    trashed = [r for r in rows if r.get("a_ZTRASHEDSTATE") == 1]
    live = sum(1 for r in rows if r.get("a_ZKINDSUBTYPE") == 2 or r.get("a_ZPLAYBACKSTYLE") == 3)
    gone = sum(1 for r in rows if r["文件在不在"] == "不在")
    print(f"总数 {len(rows)}（不含最近删除 {len(rows) - len(trashed)}）；最近删除 {len(trashed)}；实况 {live}；"
          f"隐藏 {sum(1 for r in rows if r.get('a_ZHIDDEN') == 1)}；收藏 {sum(1 for r in rows if r.get('a_ZFAVORITE') == 1)}；"
          f"编辑过 {sum(1 for r in rows if r.get('a_ZHASADJUSTMENTS') == 1)}；连拍 {sum(1 for r in rows if r.get('a_ZAVALANCHEUUID'))}；"
          f"有 GPS {sum(1 for r in rows if r['GPS'])}；库里有记录但文件不在 {gone}")
    if trashed:
        print("  最近删除：" + "；".join(f"{r.get('a_ZFILENAME')}（{ctime(r.get('a_ZTRASHEDDATE'), a.tz)}）" for r in trashed[:15]))
    days = collections.Counter(r["拍摄"][:10] for r in rows if r["拍摄"])
    print(f"按拍摄日期（{tzs}）：" + "，".join(f"{d} {n}" for d, n in sorted(days.items())[:40]))
    src_c = collections.Counter(r["来源"] or "（无）" for r in rows)
    print("导入来源（[ ] 里是 ZIMPORTEDBY 原值）：" + "，".join(f"{k} {v}" for k, v in src_c.most_common(12)))
    cam = collections.Counter(" ".join(x for x in (r.get("ea_ZCAMERAMAKE"), r.get("ea_ZCAMERAMODEL")) if x) or "（无）" for r in rows)
    print("相机：" + "，".join(f"{k} {v}" for k, v in cam.most_common(8)))
    alb = collections.Counter(t for r in rows for t in albums.get(r.get("a_Z_PK"), []))
    if alb:
        print("相册（只算有标题的）：" + "，".join(f"{k} {v}" for k, v in alb.most_common(20)))
    # 本机文件编号断号：只看 ZFILENAME（本机 DCIM 编号）；原始文件名可能是别的设备的编号，只用来找“改名/另存”的线索
    seq = {}
    for r in rows:
        m = re.fullmatch(r"IMG_E?(\d{4})\.\w+", r.get("a_ZFILENAME") or "", re.I)
        if m:
            seq.setdefault(int(m.group(1)), []).append(r)
    if len(seq) >= 2:
        ns = sorted(seq)
        runs, cur = [], [ns[0]]
        for n in ns[1:]:
            if n - cur[-1] > 30:
                runs.append(cur)
                cur = [n]
            else:
                cur.append(n)
        runs.append(cur)
        miss = [n for run in runs for n in range(run[0], run[-1] + 1) if n not in seq]
        print("本机文件编号（ZFILENAME）：" + "，".join(f"IMG_{x[0]:04d}–{x[-1]:04d}" for x in runs) +
              (f"；段内缺 {len(miss)} 个号" if miss else "；段内不缺号"))
        orig = {}
        for r in rows:
            m = re.search(r"IMG_E?(\d{4})", r.get("aa_ZORIGINALFILENAME") or "", re.I)
            if m:
                orig.setdefault(int(m.group(1)), []).append(r)
        show = lambda n: f"IMG_{n:04d} {seq[n][0]['类型']}" if n in seq else "-"
        for n in miss[:15]:
            prev = max((k for k in seq if k < n), default=None)
            nxt = min((k for k in seq if k > n), default=None)
            o = "；原始文件名里出现过：" + "、".join(f"Z_PK {x.get('a_Z_PK')}（现名 {x.get('a_ZFILENAME')}）" for x in orig[n][:3]) if n in orig else ""
            print(f"  缺 {n:04d}：前 {show(prev) if prev is not None else '-'}，后 {show(nxt) if nxt is not None else '-'}{o}")
        if len(miss) > 15:
            print(f"  …另有 {len(miss) - 15} 个缺号，见全表")
        if miss:
            print("  缺号不等于删除：逐个查相邻条目的类型和原始文件名（--name）、最近删除、files.tsv 里有没有这个文件，有正面记录再下结论")

    if a.rows:
        print(f"\n前 {min(a.rows, len(rows))} 条（按 {a.sort} 排）：Z_PK | 文件名 | 原始文件名 | 类型 | 拍摄时间 | 宽x高 | 时长 | 帧率 | 来源 | 状态 | 相册")
        for r in rows[:a.rows]:
            dur = r.get("a_ZDURATION")
            fps = r.get("ea_ZFPS")
            print(" | ".join(str(x) for x in (
                r.get("a_Z_PK"), r.get("a_ZFILENAME") or "", r.get("aa_ZORIGINALFILENAME") or "", r["类型"], r["拍摄"],
                f"{r.get('a_ZWIDTH')}x{r.get('a_ZHEIGHT')}", f"{dur:.1f}s" if isinstance(dur, float) and dur else "",
                f"{fps:g}" if isinstance(fps, (int, float)) and fps else "", r["来源"], r["状态"], r["相册"])))
    print(f"\n全表（{len(head)} 列）：{tsv}\n下一步：--name 文件名 看单条全部字段；--where \"a.列=值\" 自定义过滤；EXIF 原文用 exiftool 看 Media/<目录>/<文件名>")


if __name__ == "__main__":
    main()
