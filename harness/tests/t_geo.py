"""tools/geo.py + tools/geo_build.py：自造一份很小的 OSM 文件 → 建库 → 反查，整条链路。
不依赖正式的地名库（正式库另由 `geo --selftest` 用真实地点核对）。建库要 pyosmium，所以用 tools/drone-env 的 Python。
用法：python harness/tests/t_geo.py"""
import contextlib
import importlib.util
import io
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ENVPY = ROOT / "tools" / "drone-env" / "Scripts" / "python.exe"
bad = 0


def ck(label, ok, detail=""):
    global bad
    bad += not ok
    print(("✓ " if ok else "✗ ") + label + ("" if ok else f"  ← {str(detail)[:600]}"))


def osm_xml(extra=False):
    """extra=True：同样的对象再加一圈国家级的闭合界线、一条区界线、一个和省同名的 3 级行政区（第二份 pbf 用）。"""
    nodes, ways, rels = [], [], []
    nid = [0]

    def ring(pts, wid, tags=None, close=True):
        ids = []
        for la, lo in pts:
            nid[0] += 1
            nodes.append(f'<node id="{nid[0]}" version="1" lat="{la}" lon="{lo}"/>')
            ids.append(nid[0])
        if close:
            ids.append(ids[0])
        t = "".join(f'<tag k="{k}" v="{v}"/>' for k, v in (tags or {}).items())
        ways.append(f'<way id="{wid}" version="1">' + "".join(f'<nd ref="{i}"/>' for i in ids) + t + "</way>")

    def box(s, w, n, e):
        return [(s, w), (s, e), (n, e), (n, w)]

    def rel(rid, tags, outer, inner=()):
        m = "".join(f'<member type="way" ref="{w}" role="outer"/>' for w in outer)
        m += "".join(f'<member type="way" ref="{w}" role="inner"/>' for w in inner)
        t = "".join(f'<tag k="{k}" v="{v}"/>' for k, v in tags.items())
        rels.append(f'<relation id="{rid}" version="1">{m}{t}</relation>')

    ring(box(22.0, 114.0, 22.5, 114.5), 100)
    rel(1, {"type": "boundary", "boundary": "administrative", "admin_level": "4", "name": "测试省"}, [100])
    ring(box(22.25, 114.10, 22.35, 114.25), 101)
    rel(2, {"type": "boundary", "boundary": "administrative", "admin_level": "6", "name": "測試區",
            "name:zh": "测试区", "name:en": "Test District"}, [101])
    ring(box(22.299, 114.169, 22.301, 114.171), 102, {"leisure": "park", "name": "维园"})
    ring([(22.3015, 114.160), (22.3015, 114.180)], 103, {"highway": "primary", "name": "测试大道", "ref": "G1"}, close=False)
    ring(box(22.3200, 114.2000, 22.3202, 114.2002), 104, {"highway": "tertiary", "junction": "roundabout", "name": "环岛路"})
    ring(box(22.310, 114.180, 22.312, 114.182), 105)
    ring(box(22.3105, 114.1805, 22.3115, 114.1815), 106)
    rel(3, {"type": "multipolygon", "building": "yes", "name": "回字楼"}, [105], [106])
    if extra:
        ring(box(21.9, 113.9, 22.6, 114.6), 200, {"boundary": "administrative", "admin_level": "2", "name": "测试领海线"})
        ring([(22.2995, 114.165), (22.2995, 114.175)], 201, {"boundary": "administrative", "admin_level": "6", "name": "两区界线"}, close=False)
        rel(4, {"type": "boundary", "boundary": "administrative", "admin_level": "3", "name": "测试省"}, [100])
    for i, la, lo, tags in ((900, 22.3030, 114.1700, {"amenity": "school", "name": "测试小学"}),
                            (901, 22.40, 114.40, {"aeroway": "aerodrome", "name": "测试机场", "iata": "TST", "icao": "ZTST"}),
                            (902, 22.3001, 114.1701, {"name": "没有类别的点"}),
                            (903, 22.3002, 114.1702, {"amenity": "bench"})):
        t = "".join(f'<tag k="{k}" v="{v}"/>' for k, v in tags.items())
        nodes.append(f'<node id="{i}" version="1" lat="{la}" lon="{lo}">{t}</node>')
    return '<?xml version="1.0" encoding="UTF-8"?>\n<osm version="0.6" generator="t_geo">\n' + "\n".join(nodes + ways + rels) + "\n</osm>\n"


TMP = Path(tempfile.mkdtemp(prefix="t_geo_"))
try:
    if not ENVPY.exists():
        ck("tools/drone-env 存在（pyosmium）", False, ENVPY)
        raise SystemExit(1)
    (TMP / "mini.osm").write_text(osm_xml(), encoding="utf-8")
    gdir = TMP / "gn"
    gdir.mkdir()
    row = ["1819729", "Hong Kong", "Hong Kong", "HK,香港,Xianggang", "22.27832", "114.17469", "P", "PPLC", "HK", "",
           "00", "", "", "", "7491609", "", "30", "Asia/Hong_Kong", "2024-01-01"]
    with zipfile.ZipFile(gdir / "cities500.zip", "w") as z:
        z.writestr("cities500.txt", "\t".join(row) + "\n")
    (gdir / "admin1CodesASCII.txt").write_text("HK.00\tHong Kong (general)\tHong Kong (general)\t0\n", encoding="utf-8")
    (gdir / "countryInfo.txt").write_text("# comment\nHK\tHKG\t344\tHK\tHong Kong\tHong Kong\n", encoding="utf-8")
    dbp = TMP / "places.db"
    r = subprocess.run([str(ENVPY), "-I", "-X", "utf8", str(ROOT / "tools" / "geo_build.py"), str(TMP / "mini.osm"),
                        "--geonames", str(gdir), "-o", str(dbp), "--note", "t_geo 自造"],
                       capture_output=True, text=True, encoding="utf-8", errors="replace")
    ck("geo_build 跑完并生成库", r.returncode == 0 and dbp.exists(), r.stdout[-400:] + r.stderr[-400:])
    ck("没留下 .tmp", not (TMP / "places.db.tmp").exists())

    os.environ["GEO_DB"] = str(dbp)
    spec = importlib.util.spec_from_file_location("geo", ROOT / "tools" / "geo.py")
    geo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(geo)

    def run(*argv):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = geo.main(list(argv))
        return rc, buf.getvalue()

    m = geo.meta()
    ck("入库条数：没类别的点也收，没名字的不收（3 点 + 2 线 + 4 面）", m["features"] == "9", m["features"])
    ck("线 2 条（道路、环岛按线收）、面 4 个", (m["lines"], m["areas"], m["points"]) == ("2", "4", "3"), m)

    res = geo.lookup(22.3000, 114.1700, 300, 8)
    ck("行政区按级别从大到小", [a["name"] for a in res["admin"]] == ["测试省", "測試區"], [a["name"] for a in res["admin"]])
    ck("点在公园里", [r_["name"] for r_ in res["inside"]] == ["维园"], [r_["name"] for r_ in res["inside"]])
    near = {v[2]["name"]: v for v in res["near"]}
    ck("附近有小学，约 333 米，在北边", "测试小学" in near and 325 < near["测试小学"][0] < 340 and geo.wind(near["测试小学"][1]) == "北",
       {k: round(v[0]) for k, v in near.items()})
    roads = {v[2]["name"]: v for v in res["roads"]}
    ck("最近道路是测试大道，约 166 米", "测试大道" in roads and 160 < roads["测试大道"][0] < 172, {k: round(v[0]) for k, v in roads.items()})
    ck("小学不够 300 米时自动放大半径", res["r"] == 1000, res["r"])

    hole = geo.lookup(22.3110, 114.1810, 300, 8)
    ck("回字楼的天井不算在楼里", "回字楼" not in [r_["name"] for r_ in hole["inside"]], [r_["name"] for r_ in hole["inside"]])
    hn = {v[2]["name"]: v for v in hole["near"]}
    ck("天井里的点离楼约 51–56 米", "回字楼" in hn and 45 < hn["回字楼"][0] < 60, {k: round(v[0]) for k, v in hn.items()})
    wall = geo.lookup(22.3102, 114.1802, 300, 8)
    ck("楼体里的点算在楼里", "回字楼" in [r_["name"] for r_ in wall["inside"]], [r_["name"] for r_ in wall["inside"]])

    out = geo.lookup(23.0, 115.0, 300, 8)
    ck("库外的点没有行政区", out["admin"] == [])
    ap = geo.airports(22.30, 114.17)
    ck("最近机场和代码", ap and ap[0][2]["name"] == "测试机场" and geo._codes(ap[0][2]) == "（TST/ZTST）", ap and ap[0][2]["extra"])
    g = geo.geonames(22.30, 114.17)
    ck("GeoNames 兜底带中文名和国家", g and g[0][2] == "Hong Kong" and g[0][3] == "香港" and g[0][5] == "Hong Kong", g)

    one = geo.describe(22.3000, 114.1700)
    ck("describe 一行含行政区、范围、最近地标、道路", all(x in one for x in ("测试省 > 測試區", "在 维园 范围内", "距 没有类别的点 15 米", "测试大道 旁")), one)
    rc, txt = run("22.3000", "114.1700")
    ck("where 输出各段齐全", rc == 0 and all(x in txt for x in ("WGS-84", "GCJ-02", "BD-09", "行政区划：测试省 > 測試區（测试区） Test District",
                                                            "所在范围", "附近地标", "附近道路", "测试大道 [G1]", "最近机场", "口径：")), txt)
    rc, txt = run("where", "22.2972", "114.1749", "--crs", "gcj02")
    ck("--crs gcj02 先换回 WGS-84 再查（落回公园）", rc == 0 and "维园" in txt.split("所在范围")[-1].split("附近")[0], txt[:900])
    rc, txt = run("find", "测试区")
    ck("find 简体搜到繁体名", rc == 0 and "測試區" in txt, txt)
    rc, txt = run("find", "回字", "--near", "22.31,114.18")
    ck("find --near 带距离", rc == 0 and "回字楼" in txt and "米" in txt, txt)
    rc, txt = run("find", "不存在的地方")
    ck("find 没有时说明原因", rc == 1 and "没有" in txt, txt)
    rc, txt = run("22.3000", "114.1700", "--one")
    ck("--one 只打印一行", rc == 0 and txt.count("\n") == 1 and "测试省" in txt, txt)

    # 两份有重叠的 pbf（金门、马祖在大陆和台湾两份里都有）；闭合的国家级界线不是行政区
    (TMP / "mini2.osm").write_text(osm_xml(extra=True), encoding="utf-8")
    db2 = TMP / "places2.db"
    r = subprocess.run([str(ENVPY), "-I", "-X", "utf8", str(ROOT / "tools" / "geo_build.py"), str(TMP / "mini.osm"),
                        str(TMP / "mini2.osm"), "-o", str(db2)],
                       capture_output=True, text=True, encoding="utf-8", errors="replace")
    ck("两份 pbf 建库，重叠的 9 个对象去重", r.returncode == 0 and "去掉重复 9 条" in r.stdout, r.stdout[-400:] + r.stderr[-400:])
    os.environ["GEO_DB"] = str(db2)
    spec2 = importlib.util.spec_from_file_location("geo2", ROOT / "tools" / "geo.py")
    geo2 = importlib.util.module_from_spec(spec2)
    spec2.loader.exec_module(geo2)
    m2 = geo2.meta()
    ck("去重后 12 条（原 9 条 + 界线圈 + 区界线 + 3 级行政区）", (m2["features"], m2["points"], m2["lines"], m2["areas"]) == ("12", "3", "3", "6"), m2)
    res2 = geo2.lookup(22.3000, 114.1700, 300, 8)
    ck("闭合的国家级界线不进行政区划", [(a["level"], a["name"]) for a in res2["admin"]] == [(3, "测试省"), (4, "测试省"), (6, "測試區")],
       [(a["level"], a["name"]) for a in res2["admin"]])
    ck("行政区划一串里同名的上下级只写一次", geo2.admin_chain(res2["admin"]) == "测试省 > 測試區（测试区） Test District", geo2.admin_chain(res2["admin"]))
    ins2 = {r_["name"]: r_ for r_ in res2["inside"]}
    ck("界线圈算“所在范围”，并标明是边界线围成的", "测试领海线" in ins2 and geo2.row_kind(ins2["测试领海线"]).startswith("边界线围成的范围"),
       {k: geo2.row_kind(v) for k, v in ins2.items()})
    near2 = {v[2]["name"]: v for v in res2["near"]}
    ck("区界线标成行政区界线，约 55 米", "两区界线" in near2 and geo2.row_kind(near2["两区界线"][2]).startswith("行政区界线") and 50 < near2["两区界线"][0] < 60,
       {k: (round(v[0]), geo2.row_kind(v[2])) for k, v in near2.items()})
    # 行政区的边界段分在两份数据里（福建沿海各市）、或有一段哪份里都没有（西藏）：自己拼，缺口直线补并注明
    def mini(nodes, ways, rels):
        x = ['<?xml version="1.0" encoding="UTF-8"?>', '<osm version="0.6" generator="t_geo">']
        x += [f'<node id="{i}" version="1" lat="{la}" lon="{lo}"/>' for i, la, lo in sorted(nodes)]
        x += [f'<way id="{w}" version="1">' + "".join(f'<nd ref="{n}"/>' for n in nd) + "</way>" for w, nd in sorted(ways)]
        for rid, lv, name, mem in sorted(rels):
            x.append(f'<relation id="{rid}" version="1">' + "".join(f'<member type="way" ref="{w}" role="outer"/>' for w in mem)
                     + f'<tag k="type" v="boundary"/><tag k="boundary" v="administrative"/><tag k="admin_level" v="{lv}"/>'
                     + f'<tag k="name" v="{name}"/></relation>')
        return "\n".join(x + ["</osm>", ""])

    rels = [(5, 5, "拼合市", [300, 301]), (6, 6, "缺段区", [310, 311]), (7, 4, "Foreign Oblast", [320, 321]), (8, 8, "孤段镇", [330, 331]),
            (9, 8, "大口子乡", [340, 341]), (10, 6, "Veng 境外县", [350, 351])]
    (TMP / "a.osm").write_text(mini(
        [(950, 22.45, 114.05), (951, 22.45, 114.08), (952, 22.48, 114.08),
         (960, 22.40, 114.30), (961, 22.40, 114.34), (962, 22.44, 114.34), (963, 22.44, 114.30), (964, 22.41, 114.30),
         (970, 22.10, 114.10), (971, 22.10, 114.14), (972, 22.14, 114.14), (980, 22.20, 114.40), (981, 22.20, 114.45),
         (985, 22.60, 114.30), (986, 22.60, 114.34), (987, 22.64, 114.34), (988, 22.64, 114.30),
         (990, 22.70, 114.30), (991, 22.70, 114.34), (992, 22.74, 114.34), (993, 22.74, 114.30), (994, 22.71, 114.30)],
        [(300, [950, 951, 952]), (310, [960, 961, 962, 963, 964]), (320, [970, 971, 972]), (330, [980, 981]),
         (340, [985, 986, 987, 988]), (350, [990, 991, 992, 993, 994])], rels), encoding="utf-8")
    (TMP / "b.osm").write_text(mini(
        [(950, 22.45, 114.05), (952, 22.48, 114.08), (953, 22.48, 114.05)], [(301, [952, 953, 950])], rels[:1]), encoding="utf-8")
    db3 = TMP / "places3.db"
    r = subprocess.run([str(ENVPY), "-I", "-X", "utf8", str(ROOT / "tools" / "geo_build.py"), str(TMP / "a.osm"),
                        str(TMP / "b.osm"), "-o", str(db3)],
                       capture_output=True, text=True, encoding="utf-8", errors="replace")
    ck("拼不成面的行政区重拼：2 个，其中 1 个补了缺口", r.returncode == 0 and "重拼出 2 个，其中 1 个" in r.stdout, r.stdout[-500:] + r.stderr[-800:])
    os.environ["GEO_DB"] = str(db3)
    spec3 = importlib.util.spec_from_file_location("geo3", ROOT / "tools" / "geo.py")
    geo3 = importlib.util.module_from_spec(spec3)
    spec3.loader.exec_module(geo3)
    a3 = geo3.lookup(22.46, 114.07, 300, 8)["admin"]
    ck("边界段分在两份数据里的市拼出来了，不带“补全”说明", [(x["name"], x["level"]) for x in a3] == [("拼合市", 5)] and "边界补全" not in (a3[0]["extra"] or ""),
       [(x["name"], x["extra"]) for x in a3])
    a3 = geo3.lookup(22.42, 114.32, 300, 8)["admin"]
    ck("缺一小段的区用直线补上，extra 里写明补了约 1 公里", [x["name"] for x in a3] == ["缺段区"] and "边界补全=" in (a3[0]["extra"] or "") and "约 1 公里" in a3[0]["extra"],
       [(x["name"], x["extra"]) for x in a3])
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        geo3.main(["22.42", "114.32"])
    ck("where 输出里提醒这个区的边界是补的", "注：缺段区 的边界在这份数据里缺段" in buf.getvalue(), buf.getvalue()[:600])
    left = [x[0] for x in geo3.db().execute("SELECT name FROM feat WHERE name IN ('Foreign Oblast', '孤段镇', '大口子乡', 'Veng 境外县')")]
    ck("名字不是中文的、只剩一小段的、缺口超过两成的、境外带中文译名的都不补", left == [], left)
    ck("补的点不在补出来的范围外乱认", geo3.lookup(22.46, 114.20, 300, 8)["admin"] == [], geo3.lookup(22.46, 114.20, 300, 8)["admin"])
    if geo3._db is not None:
        geo3._db.close()
    if geo2._db is not None:
        geo2._db.close()
    if geo._db is not None:
        geo._db.close()
finally:
    shutil.rmtree(TMP, ignore_errors=True)

print("\n全部通过" if not bad else f"\n{bad} 项失败")
sys.exit(1 if bad else 0)
