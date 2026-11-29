#!/usr/bin/env python3
r"""geo_build.py — 用 OpenStreetMap 的 .osm.pbf 建离线地名库 tools/geo-data/places.db（tools/geo.py 反查地名用）。

只在装机或换数据时跑一次，要 pyosmium，所以用 tools/drone-env 的 Python：

  tools/drone-env/Scripts/python.exe -I -X utf8 tools/geo_build.py <a.osm.pbf> [<b.osm.pbf> …]
        [--geonames <放 cities500.zip / admin1CodesASCII.txt / countryInfo.txt 的目录>]
        [-o tools/geo-data/places.db] [--note "数据来源和日期"]

收什么：所有带名字（name / name:zh / name:en）的点、线、面——行政区划边界（省/市/区/街道，面）、
道路、车站、机场、公园、学校、商场、楼宇、山、水体……每条存名字、类别（OSM 的 key=value）、几何。
几何用 1e-7 度的整数做差分再压缩；R-tree 存外包矩形。GeoNames 的全球城镇表做中国以外的兜底。
先写到 <输出>.tmp，全部成功才替换正式文件。中国全境约 20 分钟，占内存几个 GB。
只给 --geonames、不给 pbf 也能建：得到一个只有全球城镇（人口 500 以上）的粗库，反查只到“最近的城镇”，OSM 数据到了再重建。
"""
import argparse
import datetime
import hashlib
import io
import math
import os
import re
import sqlite3
import struct
import sys
import time
import zipfile
import zlib
from array import array
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "geo-data" / "places.db"
FORMAT = 1                      # geo.py 里的 FORMAT 要和它一致

# 类别取第一个命中的键（越靠前越能说明"这是什么"）
KIND_KEYS = ("aeroway", "military", "boundary", "place", "railway", "public_transport", "highway", "amenity",
             "tourism", "leisure", "shop", "office", "healthcare", "historic", "man_made", "natural", "waterway",
             "water", "landuse", "building", "craft", "sport", "power", "emergency", "barrier", "bridge", "tunnel",
             "route", "club", "telecom")
EXTRA_KEYS = ("ref", "iata", "icao", "alt_name", "old_name", "official_name", "short_name", "loc_name",
              "name:zh-Hans", "name:zh-Hant", "addr:full", "addr:street", "addr:housenumber", "addr:city",
              "addr:district", "operator", "brand", "ele", "wikidata", "admin_level", "border_type", "designation",
              "边界补全")                         # 最后一个不是 OSM 的键：fix_broken_admin 补过缺口时自己加的说明
LINE_HIGHWAY_AREAS = ("services", "rest_area", "platform", "pedestrian")   # 这些 highway 的闭合路按面收


def kind_of(tags):
    for k in KIND_KEYS:
        v = tags.get(k)
        if v and v != "no":
            return f"{k}={v}"
    return "other"


def closed_way_is_area(tags):
    """闭合的路按面收还是按线收（环岛、环形路是线；其余闭合路是面）。"""
    if tags.get("area") == "yes":
        return True
    if tags.get("area") == "no":
        return False
    hw = tags.get("highway")
    if hw and hw not in LINE_HIGHWAY_AREAS:
        return False
    if tags.get("barrier") or tags.get("railway") in ("rail", "subway", "light_rail", "tram", "monorail"):
        return False
    return True


def pack_geom(rings):
    """rings：[array('i') 交替存 lon,lat（1e-7 度）]。差分后压缩。首字节 0=原样 1=zlib。"""
    parts = [struct.pack("<I", len(rings))]
    for v in rings:
        n = len(v)
        d = array("i", v[:2])
        if n > 2:
            d.extend([v[i] - v[i - 2] for i in range(2, n)])
        parts.append(struct.pack("<I", n // 2))
        parts.append(d.tobytes())
    raw = b"".join(parts)
    if len(raw) > 160:
        z = zlib.compress(raw, 6)
        if len(z) < len(raw):
            return b"\x01" + z
    return b"\x00" + raw


def wkb_rings(hexwkb):
    """WKB（小端，hex）→ (几何类型 1 线 2 面, [array('d') lon,lat 交替])。"""
    b = bytes.fromhex(hexwkb)
    typ = struct.unpack_from("<I", b, 1)[0] & 0xFF
    rings = []
    if typ == 2:
        n = struct.unpack_from("<I", b, 5)[0]
        a = array("d")
        a.frombytes(b[9:9 + 16 * n])
        rings.append(a)
        return 1, rings
    if typ == 6:
        npoly = struct.unpack_from("<I", b, 5)[0]
        off = 9
        for _ in range(npoly):
            nr = struct.unpack_from("<I", b, off + 5)[0]
            off += 9
            for _ in range(nr):
                n = struct.unpack_from("<I", b, off)[0]
                off += 4
                a = array("d")
                a.frombytes(b[off:off + 16 * n])
                off += 16 * n
                rings.append(a)
        return 2, rings
    raise ValueError(f"WKB 类型 {typ}")


def to_int(a):
    return array("i", [int(round(x * 1e7)) for x in a])


class Sink:
    def __init__(self, path):
        self.path = path
        self.db = sqlite3.connect(path)
        self.db.executescript("""
            PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; PRAGMA page_size=8192; PRAGMA cache_size=-400000;
            CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);
            CREATE TABLE feat(id INTEGER PRIMARY KEY, osm TEXT, name TEXT, name_zh TEXT, name_en TEXT,
                              kind TEXT, level INTEGER, gtype INTEGER, lat REAL, lon REAL, npts INTEGER,
                              extra TEXT, geom BLOB);
            CREATE VIRTUAL TABLE rt USING rtree(id, minlon, maxlon, minlat, maxlat);
            CREATE TABLE gn(id INTEGER PRIMARY KEY, name TEXT, ascii TEXT, alt TEXT, lat REAL, lon REAL,
                            fcode TEXT, cc TEXT, admin1 TEXT, pop INTEGER);
            CREATE VIRTUAL TABLE gnrt USING rtree(id, minlon, maxlon, minlat, maxlat);
            CREATE TABLE gn_admin1(code TEXT PRIMARY KEY, name TEXT);
            CREATE TABLE gn_country(cc TEXT PRIMARY KEY, name TEXT);
        """)
        self.n = 0
        self.rows, self.boxes = [], []
        self.count = {0: 0, 1: 0, 2: 0}

    def add(self, osm, tags, gtype, lat, lon, box, npts, geom):
        name = tags.get("name") or tags.get("name:zh") or tags.get("name:en")
        if not name:
            return
        zh = tags.get("name:zh") or tags.get("name:zh-Hans") or tags.get("name:zh-Hant")
        en = tags.get("name:en")
        kind = kind_of(tags)
        level = None
        if kind == "boundary=administrative":
            try:
                level = int(tags.get("admin_level") or 0) or None
            except ValueError:
                level = None
        extra = "; ".join(f"{k}={tags.get(k)}" for k in EXTRA_KEYS if tags.get(k)) or None
        self.n += 1
        self.count[gtype] += 1
        self.rows.append((self.n, osm, name, zh if zh != name else None, en if en != name else None,
                          kind, level, gtype, lat, lon, npts, extra, geom))
        self.boxes.append((self.n,) + box)
        if len(self.rows) >= 50000:
            self.flush()

    def flush(self):
        self.db.executemany("INSERT INTO feat VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", self.rows)
        self.db.executemany("INSERT INTO rt VALUES(?,?,?,?,?)", self.boxes)
        self.db.commit()
        self.rows, self.boxes = [], []


def tagdict(tags):
    return {t.k: t.v for t in tags}


def load_pbf(sink, pbf):
    import osmium
    t0 = time.time()
    wkb = osmium.geom.WKBFactory()
    fp = (osmium.FileProcessor(str(pbf)).with_locations().with_areas()
          .with_filter(osmium.filter.KeyFilter("name", "name:zh", "name:en")))
    seen = bad = 0
    for o in fp:
        seen += 1
        if seen % 500000 == 0:
            print(f"  … {pbf.name}: 已看 {seen:,} 个带名字的对象，入库 {sink.n:,}（{time.time() - t0:.0f} 秒）", flush=True)
        try:
            if o.is_node():
                loc = o.location
                if not loc.valid():
                    continue
                lon, lat = loc.lon, loc.lat
                sink.add(f"n{o.id}", tagdict(o.tags), 0, lat, lon, (lon, lon, lat, lat), 1, None)
            elif o.is_way():
                tags = tagdict(o.tags)
                if o.is_closed() and closed_way_is_area(tags):
                    continue                      # 会以面的形式再来一次
                gt, rings = wkb_rings(wkb.create_linestring(o))
                a = rings[0]
                lons, lats = a[0::2], a[1::2]
                mid = (len(lons) // 2)
                sink.add(f"w{o.id}", tags, 1, lats[mid], lons[mid], (min(lons), max(lons), min(lats), max(lats)),
                         len(lons), pack_geom([to_int(a)]))
            elif o.is_area():
                tags = tagdict(o.tags)
                if o.from_way() and not closed_way_is_area(tags):
                    continue                      # 已按线收过
                gt, rings = wkb_rings(wkb.create_multipolygon(o))
                if not rings:
                    continue
                lons = array("d")
                lats = array("d")
                for a in rings:
                    lons.extend(a[0::2])
                    lats.extend(a[1::2])
                big = max(rings, key=len)
                clon, clat = sum(big[0::2]) / (len(big) // 2), sum(big[1::2]) / (len(big) // 2)
                sink.add(("w" if o.from_way() else "r") + str(o.orig_id()), tags, 2, clat, clon,
                         (min(lons), max(lons), min(lats), max(lats)), len(lons), pack_geom([to_int(a) for a in rings]))
        except Exception:                         # 节点缺坐标、几何拼不起来的，跳过
            bad += 1
    sink.flush()
    print(f"  {pbf.name}: 带名字的对象 {seen:,}，跳过 {bad:,}，累计入库 {sink.n:,}（{time.time() - t0:.0f} 秒）", flush=True)
    return seen, bad


def dedupe(sink):
    """几份 pbf 的范围有重叠（金门、马祖在大陆和台湾两份里都有）：同一个 OSM 对象只留点数最多的一条。"""
    rows = sink.db.execute(
        "SELECT id, gtype FROM (SELECT id, gtype, ROW_NUMBER() OVER (PARTITION BY osm ORDER BY npts DESC, id) rn"
        " FROM feat WHERE osm IN (SELECT osm FROM feat GROUP BY osm HAVING COUNT(*) > 1)) WHERE rn > 1").fetchall()
    for i in range(0, len(rows), 500):
        ids = [(r[0],) for r in rows[i:i + 500]]
        sink.db.executemany("DELETE FROM feat WHERE id=?", ids)
        sink.db.executemany("DELETE FROM rt WHERE id=?", ids)
    for _id, gtype in rows:
        sink.count[gtype] -= 1
    sink.db.commit()
    return len(rows)


def _pkey(p):
    return (int(round(p[0] * 1e7)), int(round(p[1] * 1e7)))


def _plen(a, b):
    """两点间的大致距离（米）。"""
    x = math.radians(b[0] - a[0]) * math.cos(math.radians((a[1] + b[1]) / 2))
    y = math.radians(b[1] - a[1])
    return 6371008.8 * math.hypot(x, y)


def stitch(segs):
    """把首尾相接的边界段串起来。segs：[[(lon, lat), …]]。返回 (闭合的环, 没闭合的链)。"""
    ends = {}
    for i, s in enumerate(segs):
        ends.setdefault(_pkey(s[0]), []).append(i)
        ends.setdefault(_pkey(s[-1]), []).append(i)
    used = [False] * len(segs)
    rings, chains = [], []
    for i, s in enumerate(segs):
        if used[i]:
            continue
        used[i] = True
        cur = list(s)
        for _side in (0, 1):                      # 先往尾巴上接，接不动了掉个头再接
            while _pkey(cur[0]) != _pkey(cur[-1]):
                nxt = next((j for j in ends.get(_pkey(cur[-1]), ()) if not used[j]), None)
                if nxt is None:
                    break
                used[nxt] = True
                t = segs[nxt]
                cur.extend(t[1:] if _pkey(t[0]) == _pkey(cur[-1]) else t[-2::-1])
            if _pkey(cur[0]) == _pkey(cur[-1]):
                break
            cur.reverse()
        (rings if _pkey(cur[0]) == _pkey(cur[-1]) and len(cur) >= 4 else chains).append(cur)
    return rings, chains


GAP_MAX = 0.2                   # 补的直线最多占真实边界长度的两成


def close_chains(chains):
    """缺段的链：每次把链尾和最近的一个端点（别的链的头或尾，或自己的头）用直线连上，直到都成环。
    直线超过真实边界两成的环不要（OSM 里本来就没画完的乡镇、孤零零的一小段，补出来的形状不可信）。
    返回 (环, 直线总长 米)。"""
    todo = [c for c in chains if len(c) >= 2]
    rings, gap = [], 0.0
    while todo:
        cur = todo.pop(0)
        real = sum(_plen(cur[k], cur[k + 1]) for k in range(len(cur) - 1))
        fake = 0.0
        while True:
            best = (_plen(cur[-1], cur[0]), None, False)
            for j, c in enumerate(todo):
                for rev in (False, True):
                    d = _plen(cur[-1], c[-1] if rev else c[0])
                    if d < best[0]:
                        best = (d, j, rev)
            fake += best[0]
            if best[1] is None:
                cur.append(cur[0])
                break
            c = todo.pop(best[1])
            real += sum(_plen(c[k], c[k + 1]) for k in range(len(c) - 1))
            cur.extend(reversed(c) if best[2] else c)
        if len(cur) >= 4 and fake <= real * GAP_MAX:
            rings.append(cur)
            gap += fake
    return rings, gap


def fix_broken_admin(sink, pbfs, lo=4, hi=10):
    """行政区关系拼不成面的，自己再拼一次。
    提取范围切在边界上时，关系的一部分边界段不在这份 pbf 里（大陆、台湾两份在海峡处切开：福建省和沿海各市、
    高雄市；国境上：西藏自治区、日喀则市），osmium 就拼不出面。这里把几份 pbf 里有的边界段合起来按首尾相接
    串成环；还缺的口子用直线补上（不超过边界长度的两成），并在 extra 里写“边界补全=…”。
    只管主名字里有汉字的、省到村这几级的；要补缺口的还得名字是汉字打头。"""
    import osmium
    have = {r[0] for r in sink.db.execute("SELECT osm FROM feat WHERE kind='boundary=administrative' AND gtype=2")}
    todo = {}
    for pbf in pbfs:
        fp = osmium.FileProcessor(str(pbf), osmium.osm.RELATION).with_filter(osmium.filter.TagFilter(("boundary", "administrative")))
        for o in fp:
            if o.id in todo or f"r{o.id}" in have:
                continue
            tags = tagdict(o.tags)
            try:
                lv = int(tags.get("admin_level") or 0)
            except ValueError:
                lv = 0
            if not lo <= lv <= hi or not re.search(r"[一-鿿]", tags.get("name") or ""):
                continue
            ms = [(m.ref, m.role) for m in o.members if m.type == "w"]
            if ms:
                todo[o.id] = (tags, ms)
    if not todo:
        return 0, 0
    need = {w for _t, ms in todo.values() for w, _r in ms}
    ways = {}
    for pbf in pbfs:
        fp = (osmium.FileProcessor(str(pbf)).with_locations()
              .with_filter(osmium.filter.EntityFilter(osmium.osm.WAY)).with_filter(osmium.filter.IdFilter(need)))
        for o in fp:
            if o.id in ways or o.id not in need:
                continue
            pts = [(n.location.lon, n.location.lat) for n in o.nodes if n.location.valid()]
            if len(pts) >= 2:
                ways[o.id] = pts
    done = patched = 0
    for rid, (tags, ms) in todo.items():
        outer = [ways[w] for w, role in ms if role != "inner" and w in ways]
        inner = [ways[w] for w, role in ms if role == "inner" and w in ways]
        if not outer:
            continue
        rings, chains = stitch(outer)
        more, gap = close_chains(chains)
        rings += more
        if not rings:
            continue
        rings += stitch(inner)[0]                 # 洞只收本来就闭合的
        if gap > 0 and not re.match(r"[一-鿿]", tags.get("name") or ""):
            continue                              # 名字不是汉字打头的（缅甸佤邦带中文译名的县）：在境外，缺口不补
        if gap > 0:
            tags = dict(tags)
            tags["边界补全"] = f"这份数据里边界缺段，缺口用直线补了约 {gap / 1000:.0f} 公里"
            patched += 1
        lons = [p[0] for r_ in rings for p in r_]
        lats = [p[1] for r_ in rings for p in r_]
        big = max(rings, key=len)
        clon, clat = sum(p[0] for p in big) / len(big), sum(p[1] for p in big) / len(big)
        sink.add(f"r{rid}", tags, 2, clat, clon, (min(lons), max(lons), min(lats), max(lats)), len(lons),
                 pack_geom([array("i", [v for p in r_ for v in _pkey(p)]) for r_ in rings]))
        done += 1
    sink.flush()
    return done, patched


def load_geonames(sink, d):
    d = Path(d)
    n = 0
    z = d / "cities500.zip"
    if z.exists():
        with zipfile.ZipFile(z) as zf, zf.open("cities500.txt") as f:
            rows, boxes = [], []
            for line in io.TextIOWrapper(f, encoding="utf-8"):
                p = line.rstrip("\n").split("\t")
                if len(p) < 15:
                    continue
                gid, lat, lon = int(p[0]), float(p[4]), float(p[5])
                rows.append((gid, p[1], p[2], p[3], lat, lon, p[7], p[8], f"{p[8]}.{p[10]}", int(p[14] or 0)))
                boxes.append((gid, lon, lon, lat, lat))
            sink.db.executemany("INSERT OR REPLACE INTO gn VALUES(?,?,?,?,?,?,?,?,?,?)", rows)
            sink.db.executemany("INSERT OR REPLACE INTO gnrt VALUES(?,?,?,?,?)", boxes)
            n = len(rows)
    a1 = d / "admin1CodesASCII.txt"
    if a1.exists():
        rows = [(p[0], p[1]) for p in (l.rstrip("\n").split("\t") for l in a1.open(encoding="utf-8")) if len(p) >= 2]
        sink.db.executemany("INSERT OR REPLACE INTO gn_admin1 VALUES(?,?)", rows)
    ci = d / "countryInfo.txt"
    if ci.exists():
        rows = []
        for l in ci.open(encoding="utf-8"):
            if l.startswith("#"):
                continue
            p = l.rstrip("\n").split("\t")
            if len(p) > 4:
                rows.append((p[0], p[4]))
        sink.db.executemany("INSERT OR REPLACE INTO gn_country VALUES(?,?)", rows)
    sink.db.commit()
    print(f"  GeoNames：{n:,} 个城镇", flush=True)
    return n


def md5(path):
    h = hashlib.md5()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 22), b""):
            h.update(b)
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser(description="用 .osm.pbf 建离线地名库")
    ap.add_argument("pbf", nargs="*")
    ap.add_argument("--geonames")
    ap.add_argument("-o", "--out", default=str(OUT))
    ap.add_argument("--note", default="")
    a = ap.parse_args()
    if not a.pbf and not a.geonames:
        ap.error("至少给一个 .osm.pbf 或 --geonames 目录")
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(out.suffix + ".tmp")
    if tmp.exists():
        tmp.unlink()
    t0 = time.time()
    sink = Sink(str(tmp))
    src = []
    for p in a.pbf:
        p = Path(p)
        print(f"读 {p}（{p.stat().st_size / 2**20:.0f} MB）", flush=True)
        seen, bad = load_pbf(sink, p)
        src.append(f"{p.name}（{p.stat().st_size} 字节，MD5 {md5(p)}，带名字的对象 {seen}）")
    if len(a.pbf) > 1:
        dup = dedupe(sink)
        print(f"  几份 pbf 重叠的对象：去掉重复 {dup:,} 条", flush=True)
    if a.pbf:
        t1 = time.time()
        fixed, patched = fix_broken_admin(sink, [Path(p) for p in a.pbf])
        print(f"  拼不成面的行政区：合起几份数据的边界段重拼出 {fixed:,} 个，其中 {patched:,} 个的缺口是用直线补的"
              f"（{time.time() - t1:.0f} 秒）", flush=True)
    gn = load_geonames(sink, a.geonames) if a.geonames else 0
    print("建索引 …", flush=True)
    sink.db.executescript("CREATE INDEX feat_kind ON feat(kind); CREATE INDEX feat_level ON feat(level) WHERE level IS NOT NULL;")
    meta = {"format": str(FORMAT), "built": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "sources": "\n".join(src), "note": a.note, "features": str(sum(sink.count.values())),
            "points": str(sink.count[0]), "lines": str(sink.count[1]), "areas": str(sink.count[2]), "geonames": str(gn)}
    sink.db.executemany("INSERT OR REPLACE INTO meta VALUES(?,?)", meta.items())
    sink.db.commit()
    sink.db.execute("ANALYZE")
    sink.db.commit()
    sink.db.close()
    os.replace(tmp, out)
    print(f"完成：{out}（{out.stat().st_size / 2**20:.0f} MB），点 {sink.count[0]:,}、线 {sink.count[1]:,}、面 {sink.count[2]:,}，"
          f"GeoNames {gn:,}，用时 {time.time() - t0:.0f} 秒")
    return 0


if __name__ == "__main__":
    sys.exit(main())
