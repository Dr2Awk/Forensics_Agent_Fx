#!/usr/bin/env python3
r"""geo = 离线地理工具：坐标反查地名、坐标系互转、度分秒换算、两点距离和方位、地名找坐标。只用标准库，不联网。

用法（pi 的 bash 里直接敲 geo，包装脚本是 tools/bin/geo；也可以 python tools/geo.py）：
  geo 22.3193 114.1694                  反查这个坐标在哪：行政区划、所在范围、附近地标和道路、最近机场，并列出三种坐标系
  geo "22°19'9.5\"N 114°10'9.8\"E"      度分秒、度分、带 N/S/E/W 的写法都认；exiftool 的 "22 deg 19' 9.48\" N" 也认
  geo where <纬度> <经度> [--crs gcj02|bd09] [-r 米] [-n 条数] [--one]
                                        输入不是 GPS 原始值时用 --crs 说明（高德/腾讯是 gcj02，百度是 bd09）；--one 只打印一行
  geo conv <纬度> <经度> [--crs …]       只换算坐标系和写法，不查地名
  geo dist <纬度1> <经度1> <纬度2> <经度2>   两点距离（米）和方位
  geo find <名字> [--near 纬度,经度] [-n 20] [--exact]   地名找坐标（简体、繁体一起搜）
  geo --selftest                         核对换算公式和地名库

默认"纬度在前、经度在后"。第一个数明显是经度（绝对值大于 90，或带 E/W）时自动调换并说明。
坐标系（很容易错）：
  WGS-84 = GPS 原始值：无人机飞行记录、照片/视频 EXIF、手机定位原始值、OSM。
  GCJ-02 = 国内地图用的加偏坐标：高德、腾讯、谷歌中国版；国内 App 存的位置多半是它。和 WGS-84 差 300–700 米。
  BD-09  = 百度地图在 GCJ-02 上再加偏。
  题目问"坐标"照检材原值答；问"在哪"先弄清原值是哪个坐标系，再反查。选项里两个地点相距几百米时，多半是在考坐标系。
口径：地名库是 OpenStreetMap 的离线快照（版本见输出最后一行）。检材里已经有地名的（飞行记录自带的 city/street、
App 界面、照片水印、聊天里说的地点）以检材为准。OSM 在内地的小地名、门牌不全："附近地标"只说明周边有什么。
数据来源见 tools/geo-data/SOURCES.md；重建用 tools/geo_build.py。
"""
import math
import os
import re
import sqlite3
import struct
import sys
import zlib
from array import array
from itertools import accumulate
from pathlib import Path

HERE = Path(__file__).resolve().parent
DB = Path(os.environ.get("GEO_DB") or HERE / "geo-data" / "places.db")     # GEO_DB：测试时换成临时库
FORMAT = 1

# ---------------------------------------------------------------- 坐标系
_A = 6378245.0
_EE = 0.00669342162296594323
_XPI = math.pi * 3000.0 / 180.0


def out_of_china(lat, lon):
    return lon < 72.004 or lon > 137.8347 or lat < 0.8293 or lat > 55.8271


def _dlat(x, y):
    r = -100 + 2 * x + 3 * y + 0.2 * y * y + 0.1 * x * y + 0.2 * math.sqrt(abs(x))
    r += (20 * math.sin(6 * x * math.pi) + 20 * math.sin(2 * x * math.pi)) * 2 / 3
    r += (20 * math.sin(y * math.pi) + 40 * math.sin(y / 3 * math.pi)) * 2 / 3
    r += (160 * math.sin(y / 12 * math.pi) + 320 * math.sin(y * math.pi / 30)) * 2 / 3
    return r


def _dlon(x, y):
    r = 300 + x + 2 * y + 0.1 * x * x + 0.1 * x * y + 0.1 * math.sqrt(abs(x))
    r += (20 * math.sin(6 * x * math.pi) + 20 * math.sin(2 * x * math.pi)) * 2 / 3
    r += (20 * math.sin(x * math.pi) + 40 * math.sin(x / 3 * math.pi)) * 2 / 3
    r += (150 * math.sin(x / 12 * math.pi) + 300 * math.sin(x / 30 * math.pi)) * 2 / 3
    return r


def wgs2gcj(lat, lon):
    if out_of_china(lat, lon):
        return lat, lon
    dlat, dlon = _dlat(lon - 105, lat - 35), _dlon(lon - 105, lat - 35)
    rad = lat / 180 * math.pi
    magic = 1 - _EE * math.sin(rad) ** 2
    sq = math.sqrt(magic)
    dlat = dlat * 180 / ((_A * (1 - _EE)) / (magic * sq) * math.pi)
    dlon = dlon * 180 / (_A / sq * math.cos(rad) * math.pi)
    return lat + dlat, lon + dlon


def gcj2wgs(lat, lon):
    """逐步逼近的反算，误差小于 1e-7 度。"""
    if out_of_china(lat, lon):
        return lat, lon
    wlat, wlon = lat, lon
    for _ in range(30):
        glat, glon = wgs2gcj(wlat, wlon)
        dlat, dlon = glat - lat, glon - lon
        wlat, wlon = wlat - dlat, wlon - dlon
        if abs(dlat) < 1e-9 and abs(dlon) < 1e-9:
            break
    return wlat, wlon


def gcj2bd(lat, lon):
    z = math.sqrt(lon * lon + lat * lat) + 0.00002 * math.sin(lat * _XPI)
    t = math.atan2(lat, lon) + 0.000003 * math.cos(lon * _XPI)
    return z * math.sin(t) + 0.006, z * math.cos(t) + 0.0065


def bd2gcj(lat, lon):
    x, y = lon - 0.0065, lat - 0.006
    z = math.sqrt(x * x + y * y) - 0.00002 * math.sin(y * _XPI)
    t = math.atan2(y, x) - 0.000003 * math.cos(x * _XPI)
    return z * math.sin(t), z * math.cos(t)


def to_wgs(lat, lon, crs):
    crs = (crs or "wgs84").lower().replace("-", "")
    if crs in ("wgs84", "wgs", "gps"):
        return lat, lon
    if crs in ("gcj02", "gcj", "amap", "gaode", "tencent"):
        return gcj2wgs(lat, lon)
    if crs in ("bd09", "bd", "baidu"):
        return gcj2wgs(*bd2gcj(lat, lon))
    raise ValueError(f"不认识的坐标系：{crs}（可用 wgs84、gcj02、bd09）")


# ---------------------------------------------------------------- 距离、方位、写法
def haversine(lat1, lon1, lat2, lon2):
    p1, p2 = math.radians(lat1), math.radians(lat2)
    a = math.sin((p2 - p1) / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(math.radians(lon2 - lon1) / 2) ** 2
    return 2 * 6371008.8 * math.asin(min(1.0, math.sqrt(a)))


def bearing(lat1, lon1, lat2, lon2):
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dl = math.radians(lon2 - lon1)
    y = math.sin(dl) * math.cos(p2)
    x = math.cos(p1) * math.sin(p2) - math.sin(p1) * math.cos(p2) * math.cos(dl)
    return (math.degrees(math.atan2(y, x)) + 360) % 360


_WIND = ("北", "东北", "东", "东南", "南", "西南", "西", "西北")


def wind(deg):
    return _WIND[int((deg + 22.5) // 45) % 8]


def dms(v, pos, neg, sec=2):
    h = pos if v >= 0 else neg
    v = abs(v)
    d = int(v)
    m = int((v - d) * 60)
    s = round((v - d - m / 60) * 3600, sec)
    if s >= 60:
        s -= 60
        m += 1
    if m >= 60:
        m -= 60
        d += 1
    return f"{d}°{m:02d}′{s:0{3 + sec}.{sec}f}″{h}"


def dm(v, pos, neg):
    h = pos if v >= 0 else neg
    v = abs(v)
    d = int(v)
    return f"{d}°{(v - d) * 60:07.4f}′{h}"


def fmt_dms(lat, lon):
    return f"{dms(lat, 'N', 'S')} {dms(lon, 'E', 'W')}"


def fmt_dm(lat, lon):
    return f"{dm(lat, 'N', 'S')} {dm(lon, 'E', 'W')}"


def fmt_m(m):
    return f"{m:.0f} 米" if m < 1000 else f"{m / 1000:.2f} 公里"


# ---------------------------------------------------------------- 认坐标
_NUM = re.compile(r"[-+]?\d+(?:\.\d+)?")
_HEMI = {"n": "N", "s": "S", "e": "E", "w": "W", "北": "N", "南": "S", "东": "E", "東": "E", "西": "W"}
_HEMI_RE = re.compile(r"(?<![A-Za-z])[NSEWnsew](?![A-Za-z])|北纬|北緯|南纬|南緯|东经|東經|西经|西經|[北南东東西]")


def parse_coords(text):
    """从一段文字里认出一对坐标 → (纬度, 经度, 说明)。认不出抛 ValueError。

    两个数 = 十进制度；四个数 = 度 分；六个数 = 度 分 秒。半球字母（N/S/E/W、北纬/东经）写在数字前后都行。
    """
    t = text.strip()
    t = re.sub(r"(?i)\b(latitude|longitude|lat|lon|lng|deg)\b", " ", t)
    t = t.replace("纬度", " ").replace("緯度", " ").replace("经度", " ").replace("經度", " ")
    nums = list(_NUM.finditer(t))
    # "22.3193-114.1694" 这种拿减号当分隔的不认；负号前面必须是开头、空白或分隔符
    k = len(nums)
    if k not in (2, 4, 6):
        raise ValueError(f"没认出一对坐标：{text!r}（写成 纬度 经度，如 22.3193 114.1694；度分秒两边要一样写全）")
    per = k // 2
    groups = [nums[:per], nums[per:]]
    split = groups[1][0].start()
    hemis = [(m.start(), _HEMI[m.group()[0].lower()]) for m in _HEMI_RE.finditer(t)]
    hs = [None, None]
    if len(hemis) == 2:
        hs = [hemis[0][1], hemis[1][1]]
    elif len(hemis) == 1:
        pos, h = hemis[0]
        # 一个字母：挨着哪个数就归哪个数（在第二组第一个数之后算第二组，除非它紧贴在第二组前面）
        idx = 1 if pos > groups[0][-1].end() and (pos >= split or t[pos + 1:split].strip() == "") else 0
        hs[idx] = h
    elif len(hemis) > 2:
        raise ValueError(f"半球字母多于两个：{text!r}")
    vals = []
    for g, h in zip(groups, hs):
        parts = [float(m.group()) for m in g]
        v = abs(parts[0]) + (abs(parts[1]) / 60 if per > 1 else 0) + (abs(parts[2]) / 3600 if per > 2 else 0)
        if g[0].group().startswith("-") or h in ("S", "W"):
            v = -v
        vals.append((v, h))
    (a, ha), (b, hb) = vals
    note = ""
    if ha in ("E", "W") or hb in ("N", "S"):
        a, b = b, a
        note = "输入是经度在前，已调换"
    elif ha is None and hb is None and abs(a) > 90 >= abs(b):
        a, b = b, a
        note = "第一个数大于 90，按经度在前理解，已调换"
    if abs(a) > 90 or abs(b) > 180:
        raise ValueError(f"坐标超出范围：纬度 {a}，经度 {b}")
    return a, b, note


# ---------------------------------------------------------------- 类别的中文说法
KIND_ZH = {
    "aeroway=aerodrome": "机场", "aeroway=heliport": "直升机场", "aeroway=helipad": "直升机停机坪", "aeroway=terminal": "航站楼",
    "aeroway=runway": "机场跑道", "aeroway=taxiway": "滑行道", "aeroway=apron": "停机坪", "aeroway=gate": "登机口",
    "boundary=administrative": "行政区", "boundary=national_park": "国家公园", "boundary=protected_area": "保护区",
    "place=country": "国家", "place=state": "省级", "place=province": "省", "place=region": "地区", "place=city": "城市",
    "place=county": "县", "place=district": "区", "place=town": "镇", "place=suburb": "片区", "place=quarter": "街区",
    "place=neighbourhood": "社区", "place=village": "村", "place=hamlet": "自然村", "place=island": "岛", "place=islet": "小岛",
    "place=locality": "地点", "place=square": "广场", "place=isolated_dwelling": "独立居民点",
    "railway=station": "火车站/地铁站", "railway=halt": "小站", "railway=subway_entrance": "地铁出入口",
    "railway=tram_stop": "电车站", "railway=rail": "铁路", "railway=subway": "地铁线", "railway=light_rail": "轻轨线",
    "railway=platform": "站台", "public_transport=station": "车站", "public_transport=platform": "站台",
    "public_transport=stop_position": "停靠点",
    "highway=motorway": "高速公路", "highway=trunk": "快速路/国道", "highway=primary": "主干道", "highway=secondary": "次干道",
    "highway=tertiary": "支路", "highway=residential": "居住区道路", "highway=unclassified": "一般道路", "highway=service": "内部道路",
    "highway=pedestrian": "步行街", "highway=footway": "人行道", "highway=path": "小路", "highway=track": "机耕路",
    "highway=cycleway": "自行车道", "highway=steps": "台阶", "highway=living_street": "生活街道", "highway=bus_stop": "公交站",
    "highway=motorway_link": "高速匝道", "highway=trunk_link": "快速路匝道", "highway=primary_link": "主干道匝道",
    "highway=motorway_junction": "高速出入口", "highway=services": "服务区", "highway=rest_area": "停车区",
    "highway=traffic_signals": "红绿灯路口", "highway=crossing": "过街处", "highway=platform": "站台",
    "amenity=school": "学校", "amenity=university": "大学", "amenity=college": "学院", "amenity=kindergarten": "幼儿园",
    "amenity=hospital": "医院", "amenity=clinic": "诊所", "amenity=pharmacy": "药店", "amenity=police": "警署/派出所",
    "amenity=fire_station": "消防站", "amenity=bank": "银行", "amenity=atm": "ATM", "amenity=restaurant": "餐厅",
    "amenity=cafe": "咖啡店", "amenity=fast_food": "快餐店", "amenity=bar": "酒吧", "amenity=pub": "酒吧", "amenity=fuel": "加油站",
    "amenity=parking": "停车场", "amenity=charging_station": "充电站", "amenity=bus_station": "汽车站", "amenity=ferry_terminal": "渡轮码头",
    "amenity=place_of_worship": "宗教场所", "amenity=townhall": "政府办公楼", "amenity=courthouse": "法院", "amenity=prison": "监狱",
    "amenity=post_office": "邮局", "amenity=library": "图书馆", "amenity=cinema": "电影院", "amenity=theatre": "剧院",
    "amenity=marketplace": "市场", "amenity=community_centre": "社区中心", "amenity=toilets": "公厕", "amenity=taxi": "的士站",
    "amenity=embassy": "使领馆", "amenity=public_building": "公共建筑", "amenity=social_facility": "社会服务设施",
    "amenity=shelter": "亭/避雨处", "amenity=bicycle_rental": "单车租赁点", "amenity=car_rental": "租车点",
    "amenity=parking_entrance": "停车场入口", "amenity=food_court": "美食广场", "amenity=nightclub": "夜店",
    "amenity=casino": "赌场", "amenity=arts_centre": "艺术中心", "amenity=exhibition_centre": "会展中心",
    "amenity=conference_centre": "会议中心", "amenity=crematorium": "火葬场", "amenity=grave_yard": "墓地",
    "tourism=hotel": "酒店", "tourism=hostel": "旅舍", "tourism=guest_house": "宾馆", "tourism=motel": "汽车旅馆",
    "tourism=attraction": "景点", "tourism=museum": "博物馆", "tourism=viewpoint": "观景点", "tourism=theme_park": "主题乐园",
    "tourism=zoo": "动物园", "tourism=information": "指示牌/咨询点", "tourism=camp_site": "营地", "tourism=artwork": "雕塑/艺术品",
    "tourism=gallery": "画廊", "tourism=picnic_site": "野餐点", "tourism=apartment": "公寓式酒店",
    "leisure=park": "公园", "leisure=garden": "花园", "leisure=playground": "游乐场", "leisure=pitch": "球场",
    "leisure=sports_centre": "体育中心", "leisure=stadium": "体育场", "leisure=golf_course": "高尔夫球场",
    "leisure=swimming_pool": "泳池", "leisure=marina": "游艇码头", "leisure=nature_reserve": "自然保护区",
    "leisure=track": "跑道", "leisure=fitness_centre": "健身房", "leisure=beach_resort": "海滨浴场", "leisure=resort": "度假村",
    "leisure=slipway": "下水坡道", "leisure=water_park": "水上乐园",
    "shop=mall": "商场", "shop=supermarket": "超市", "shop=convenience": "便利店", "shop=department_store": "百货公司",
    "office=government": "政府机构", "office=company": "公司",
    "historic=monument": "纪念碑", "historic=memorial": "纪念物", "historic=ruins": "遗址", "historic=castle": "城堡/古城",
    "historic=archaeological_site": "考古遗址", "historic=building": "历史建筑", "historic=tomb": "陵墓",
    "man_made=tower": "塔", "man_made=pier": "码头栈桥", "man_made=bridge": "桥", "man_made=lighthouse": "灯塔",
    "man_made=chimney": "烟囱", "man_made=water_tower": "水塔", "man_made=works": "工厂", "man_made=wastewater_plant": "污水厂",
    "man_made=communications_tower": "通信塔", "man_made=mast": "桅杆/基站", "man_made=reservoir_covered": "配水库",
    "natural=peak": "山峰", "natural=water": "水体", "natural=bay": "海湾", "natural=beach": "海滩", "natural=wood": "树林",
    "natural=cape": "岬角", "natural=ridge": "山脊", "natural=valley": "山谷", "natural=wetland": "湿地", "natural=strait": "海峡",
    "natural=volcano": "火山", "natural=spring": "泉", "natural=cliff": "悬崖", "natural=saddle": "山口", "natural=reef": "礁",
    "natural=coastline": "海岸线", "natural=scrub": "灌木", "natural=grassland": "草地", "natural=sand": "沙地",
    "natural=hill": "山丘", "natural=mountain_range": "山脉", "natural=rock": "岩石", "natural=cave_entrance": "洞口",
    "waterway=river": "河", "waterway=stream": "溪", "waterway=canal": "运河/渠", "waterway=drain": "排水渠",
    "waterway=dam": "坝", "waterway=ditch": "沟", "waterway=dock": "船坞", "waterway=riverbank": "河面",
    "water=lake": "湖", "water=reservoir": "水库", "water=river": "河面", "water=pond": "池塘",
    "landuse=residential": "居住区", "landuse=commercial": "商业区", "landuse=industrial": "工业区", "landuse=retail": "商业区",
    "landuse=military": "军事用地", "landuse=cemetery": "墓园", "landuse=forest": "林地", "landuse=farmland": "农田",
    "landuse=reservoir": "水库", "landuse=construction": "工地", "landuse=recreation_ground": "休憩用地", "landuse=grass": "草地",
    "landuse=railway": "铁路用地", "landuse=port": "港区", "landuse=quarry": "采石场", "landuse=religious": "宗教用地",
    "landuse=education": "教育用地", "landuse=village_green": "绿地", "landuse=farmyard": "农场院落", "landuse=basin": "蓄水池",
    "landuse=landfill": "垃圾填埋场", "landuse=allotments": "社区菜园", "landuse=orchard": "果园", "landuse=meadow": "草场",
    "building=yes": "建筑物", "building=residential": "住宅楼", "building=apartments": "公寓楼", "building=commercial": "商业楼",
    "building=office": "写字楼", "building=industrial": "厂房", "building=school": "教学楼", "building=university": "大学楼宇",
    "building=hospital": "医院楼", "building=retail": "商铺楼", "building=house": "独栋房屋", "building=hotel": "酒店楼",
    "building=public": "公共建筑", "building=train_station": "车站建筑", "building=dormitory": "宿舍楼", "building=warehouse": "仓库",
    "building=government": "政府楼", "building=church": "教堂", "building=temple": "寺庙", "building=stadium": "体育场馆",
    "building=transportation": "交通建筑", "building=college": "学院楼", "building=civic": "公共建筑", "building=terrace": "联排房",
    "building=detached": "独栋房屋", "building=roof": "棚顶", "building=service": "设备房", "building=garage": "车库",
    "military=airfield": "军用机场", "military=barracks": "营房", "military=base": "军事基地", "military=naval_base": "海军基地",
    "military=danger_area": "军事危险区", "military=range": "靶场", "military=checkpoint": "检查站",
    "power=plant": "发电厂", "power=substation": "变电站", "emergency=ambulance_station": "救护站",
    "bridge=yes": "桥", "tunnel=yes": "隧道", "barrier=gate": "大门", "barrier=toll_booth": "收费站", "barrier=border_control": "口岸",
    "other": "",
}
_KEY_ZH = {"aeroway": "航空设施", "military": "军事设施", "boundary": "边界", "place": "地名", "railway": "铁路设施",
           "public_transport": "公交设施", "highway": "道路", "amenity": "设施", "tourism": "旅游设施", "leisure": "休闲场所",
           "shop": "商店", "office": "办公机构", "healthcare": "医疗", "historic": "历史地物", "man_made": "人造设施",
           "natural": "自然地物", "waterway": "水道", "water": "水体", "landuse": "用地", "building": "建筑物", "craft": "作坊",
           "sport": "运动场所", "power": "电力设施", "emergency": "应急设施", "barrier": "关卡", "bridge": "桥", "tunnel": "隧道",
           "route": "线路", "club": "会所", "telecom": "通信设施"}
LEVEL_ZH = {2: "国家", 3: "特别行政区/大区", 4: "省级", 5: "地级", 6: "县区级", 7: "县区下一级", 8: "乡镇街道级", 9: "村社区级", 10: "村社区级"}
ROAD_OK = re.compile(r"^highway=(motorway|trunk|primary|secondary|tertiary|residential|unclassified|service|pedestrian|"
                     r"living_street|footway|path|track|cycleway|steps|road|motorway_link|trunk_link|primary_link|"
                     r"secondary_link|tertiary_link)$")


def kind_zh(kind):
    z = KIND_ZH.get(kind)
    if z is None:
        z = _KEY_ZH.get(kind.split("=", 1)[0], "")
    return f"{z} {kind}".strip() if kind != "other" else "有名字的地物"


def is_region(row):
    """是不是一块行政区（能进“行政区划”那一串）。
    boundary=administrative 的线是两个区之间的界线；国家、省一级的闭合路是领海界线、限制水域这类圈，都不算。"""
    if row["kind"] != "boundary=administrative" or row["gtype"] != 2:
        return False
    return not (row["osm"].startswith("w") and (row["level"] or 0) <= 4)


def row_kind(row):
    """地物类型的中文说明；行政边界按它是一块区域、一条界线还是一个圈分开写。"""
    if row["kind"] == "boundary=administrative" and not is_region(row):
        return ("行政区界线" if row["gtype"] != 2 else "边界线围成的范围") + " boundary=administrative"
    return kind_zh(row["kind"])


def label(row):
    """名字：主名 + 不重复的中文名、英文名。"""
    name, zh, en = row["name"], row["name_zh"], row["name_en"]
    out = name
    for x in (zh, en):
        if x and x not in out:
            out += f"（{x}）" if x is zh else f" {x}"
    return out


# ---------------------------------------------------------------- 地名库
class NoDB(Exception):
    pass


_db = None


def db():
    global _db
    if _db is None:
        if not DB.exists():
            raise NoDB(f"地名库还没建：{DB} 不存在（建法见 tools/geo_build.py 开头）")
        c = sqlite3.connect(f"file:{DB.as_posix()}?mode=ro&immutable=1", uri=True)
        c.row_factory = sqlite3.Row
        fmt = c.execute("SELECT value FROM meta WHERE key='format'").fetchone()
        if not fmt or int(fmt[0]) != FORMAT:
            raise NoDB(f"地名库格式是 {fmt[0] if fmt else '?'}，本工具要 {FORMAT}：用 tools/geo_build.py 重建")
        _db = c
    return _db


def meta():
    return {r[0]: r[1] for r in db().execute("SELECT key, value FROM meta")}


def version_line():
    try:
        m = meta()
    except NoDB as e:
        return f"离线地名库：无（{e}）"
    note = m.get("note") or ""
    return (f"离线地名库：OpenStreetMap 快照{'（' + note + '）' if note else ''}，建库 {m.get('built', '?')}，"
            f"{int(m.get('features', 0)):,} 条带名字的地物；GeoNames cities500 兜底 {int(m.get('geonames', 0)):,} 条")


def unpack_geom(blob):
    """→ [(lons, lats)]，单位 1e-7 度的整数序列。"""
    raw = zlib.decompress(blob[1:]) if blob[0] == 1 else blob[1:]
    n = struct.unpack_from("<I", raw, 0)[0]
    off = 4
    rings = []
    for _ in range(n):
        k = struct.unpack_from("<I", raw, off)[0]
        off += 4
        a = array("i")
        a.frombytes(raw[off:off + 8 * k])
        off += 8 * k
        rings.append((list(accumulate(a[0::2])), list(accumulate(a[1::2]))))
    return rings


def _inside(rings, x, y):
    """奇偶规则：点 (x, y) 在不在这些环围成的面里。"""
    c = False
    for xs, ys in rings:
        n = len(xs)
        if n < 3:
            continue
        j = n - 1
        for i in range(n):
            yi, yj = ys[i], ys[j]
            if (yi > y) != (yj > y) and x < (xs[j] - xs[i]) * (y - yi) / (yj - yi) + xs[i]:
                c = not c
            j = i
    return c


def _dist_rings(rings, lat, lon, closed):
    """点到折线（或多边形边）的最近距离（米）和最近点。局部按平面算，几公里内误差可以忽略。"""
    kx = math.cos(math.radians(lat)) * 111320.0 / 1e7
    ky = 110574.0 / 1e7
    px, py = lon * 1e7, lat * 1e7
    best = (float("inf"), lat, lon)
    for xs, ys in rings:
        n = len(xs)
        if n == 0:
            continue
        if n == 1:
            d = math.hypot((xs[0] - px) * kx, (ys[0] - py) * ky)
            if d < best[0]:
                best = (d, ys[0] / 1e7, xs[0] / 1e7)
            continue
        for i in range(n - 1 + (1 if closed else 0)):
            j = (i + 1) % n
            ax, ay = (xs[i] - px) * kx, (ys[i] - py) * ky
            bx, by = (xs[j] - px) * kx, (ys[j] - py) * ky
            dx, dy = bx - ax, by - ay
            L = dx * dx + dy * dy
            t = 0.0 if L == 0 else max(0.0, min(1.0, -(ax * dx + ay * dy) / L))
            qx, qy = ax + t * dx, ay + t * dy
            d = math.hypot(qx, qy)
            if d < best[0]:
                best = (d, lat + qy / 110574.0, lon + qx / (kx * 1e7))
    return best


def _candidates(lat, lon, r):
    dlat = r / 110574.0
    dlon = r / (111320.0 * max(0.05, math.cos(math.radians(lat))))
    return db().execute(
        "SELECT f.id, f.osm, f.name, f.name_zh, f.name_en, f.kind, f.level, f.gtype, f.lat, f.lon, f.npts, f.extra, f.geom,"
        " rt.minlon, rt.maxlon, rt.minlat, rt.maxlat FROM rt JOIN feat f ON f.id = rt.id"
        " WHERE rt.maxlon >= ? AND rt.minlon <= ? AND rt.maxlat >= ? AND rt.minlat <= ?",
        (lon - dlon, lon + dlon, lat - dlat, lat + dlat)).fetchall()


def lookup(lat, lon, r=300, want=8):
    """WGS-84 坐标 → {'admin': […], 'inside': […], 'near': […], 'roads': […], 'r': 实际用的半径}。"""
    x, y = int(round(lon * 1e7)), int(round(lat * 1e7))
    admin, inside = {}, {}
    near, roads = {}, {}
    used = r
    for step, radius in enumerate([r] + [x_ for x_ in (1000, 3000, 10000) if x_ > r]):
        used = radius
        near.clear()
        roads.clear()
        for row in _candidates(lat, lon, radius):
            g = row["gtype"]
            key = (row["name"], row["kind"])
            if g == 0:
                d = haversine(lat, lon, row["lat"], row["lon"])
                if d <= radius and (key not in near or d < near[key][0]):
                    near[key] = (d, bearing(lat, lon, row["lat"], row["lon"]), row)
                continue
            is_admin = is_region(row)
            span = max(row["maxlon"] - row["minlon"], row["maxlat"] - row["minlat"])
            if g == 2:
                box_in = row["minlon"] <= lon <= row["maxlon"] and row["minlat"] <= lat <= row["maxlat"]
                if (is_admin or span > 0.3) and not box_in:
                    continue
                if step and row["id"] in admin or row["id"] in inside:
                    continue
                rings = unpack_geom(row["geom"])
                if box_in and _inside(rings, x, y):
                    if is_admin:
                        admin[row["id"]] = row
                    else:
                        inside[row["id"]] = (span, row)
                    continue
                if is_admin or span > 0.3:
                    continue
                d, qlat, qlon = _dist_rings(rings, lat, lon, True)
                if d <= radius and (key not in near or d < near[key][0]):
                    near[key] = (d, bearing(lat, lon, qlat, qlon), row)
            else:
                d, qlat, qlon = _dist_rings(unpack_geom(row["geom"]), lat, lon, False)
                if d > radius:
                    continue
                tgt = roads if ROAD_OK.match(row["kind"]) else near
                if key[0] not in {k[0] for k in tgt} or d < min(v[0] for k, v in tgt.items() if k[0] == key[0]):
                    for k in [k for k in tgt if k[0] == key[0]]:
                        del tgt[k]
                    tgt[key] = (d, bearing(lat, lon, qlat, qlon), row)
        if len(near) + len(inside) >= 3 or radius >= 10000:
            break
    adm = sorted(admin.values(), key=lambda r_: (r_["level"] or 99,          # 同一级的（平潭：福州市和实验区）大的在前
                                                  -(r_["maxlon"] - r_["minlon"]) * (r_["maxlat"] - r_["minlat"])))
    return {"admin": adm, "inside": [v[1] for v in sorted(inside.values(), key=lambda v: v[0])],
            "near": sorted(near.values(), key=lambda v: v[0])[:want],
            "roads": sorted(roads.values(), key=lambda v: v[0])[:5], "r": used}


def airports(lat, lon, limit=2, maxkm=100):
    rows = db().execute("SELECT * FROM feat WHERE kind IN ('aeroway=aerodrome','military=airfield','aeroway=heliport')").fetchall()
    out = []
    for row in rows:
        d = haversine(lat, lon, row["lat"], row["lon"])
        if d <= maxkm * 1000:
            out.append((d, bearing(lat, lon, row["lat"], row["lon"]), row))
    out.sort(key=lambda v: v[0])
    seen, res = set(), []
    for v in out:
        if v[2]["name"] in seen:
            continue
        seen.add(v[2]["name"])
        res.append(v)
        if len(res) >= limit:
            break
    return res


def geonames(lat, lon, limit=3, maxkm=80):
    c = db()
    dlat = maxkm / 110.574
    dlon = maxkm / (111.32 * max(0.05, math.cos(math.radians(lat))))
    rows = c.execute("SELECT g.* FROM gnrt JOIN gn g ON g.id = gnrt.id WHERE gnrt.maxlon >= ? AND gnrt.minlon <= ?"
                     " AND gnrt.maxlat >= ? AND gnrt.minlat <= ?", (lon - dlon, lon + dlon, lat - dlat, lat + dlat)).fetchall()
    out = sorted(((haversine(lat, lon, r["lat"], r["lon"]), r) for r in rows), key=lambda v: v[0])[:limit]
    res = []
    for d, r in out:
        a1 = c.execute("SELECT name FROM gn_admin1 WHERE code=?", (r["admin1"],)).fetchone()
        cc = c.execute("SELECT name FROM gn_country WHERE cc=?", (r["cc"],)).fetchone()
        zh = next((a for a in (r["alt"] or "").split(",") if re.search(r"[一-鿿]", a)), "")
        res.append((d, bearing(lat, lon, r["lat"], r["lon"]), r["name"], zh, a1[0] if a1 else "", cc[0] if cc else r["cc"], r["pop"]))
    return res


def admin_chain(adm):
    """行政区划从大到小连成一串；同一级有几个（争议地区、飞地）都列。"""
    out = []
    for r in adm:
        s = label(r)
        if not out or out[-1] != s:               # 香港的 3 级、4 级同名，只写一次
            out.append(s)
    return " > ".join(out)


def describe(lat, lon, crs="wgs84"):
    """一行说清在哪（给 drone.py 等工具嵌进表里）。没有地名库时返回空串。"""
    try:
        wlat, wlon = to_wgs(lat, lon, crs)
        res = lookup(wlat, wlon, 300, 3)
    except (NoDB, sqlite3.Error):
        return ""
    parts = []
    if res["admin"]:
        parts.append(admin_chain(res["admin"]))
    else:
        g = geonames(wlat, wlon, 1)
        if g:
            d, b, name, zh, a1, cc, _pop = g[0]
            parts.append(f"{cc} {a1} {name}{'（' + zh + '）' if zh else ''} {wind(b)}方 {fmt_m(d)}〔GeoNames〕")
    if res["inside"]:
        parts.append("在 " + "、".join(label(r) for r in res["inside"][:2]) + " 范围内")
    if res["near"]:
        d, b, row = res["near"][0]
        parts.append(f"距 {label(row)} {fmt_m(d)}")
    if res["roads"]:
        d, b, row = res["roads"][0]
        parts.append(f"{label(row)} 旁 {fmt_m(d)}")
    return "；".join(parts)


# ---------------------------------------------------------------- 输出
def print_coords(lat, lon, crs, note=""):
    wlat, wlon = to_wgs(lat, lon, crs)
    glat, glon = wgs2gcj(wlat, wlon)
    blat, blon = gcj2bd(glat, glon)
    cn = {"wgs84": "WGS-84", "gcj02": "GCJ-02", "bd09": "BD-09"}
    c = (crs or "wgs84").lower().replace("-", "")
    c = "gcj02" if c in ("gcj02", "gcj", "amap", "gaode", "tencent") else "bd09" if c in ("bd09", "bd", "baidu") else "wgs84"
    print(f"坐标（输入按 {cn[c]} 理解{'；' + note if note else ''}）：{lat:.6f}, {lon:.6f}")
    print(f"  WGS-84  {wlat:.6f}, {wlon:.6f}   {fmt_dms(wlat, wlon)}   {fmt_dm(wlat, wlon)}   ← GPS 原始值（飞行记录、EXIF、OSM）")
    if out_of_china(wlat, wlon):
        print("  不在中国范围内：GCJ-02、BD-09 不适用，各家地图都用 WGS-84")
    else:
        off = haversine(wlat, wlon, glat, glon)
        print(f"  GCJ-02  {glat:.6f}, {glon:.6f}   ← 高德、腾讯、谷歌中国版地图上的同一地点（和 WGS-84 差 {off:.0f} 米）")
        print(f"  BD-09   {blat:.6f}, {blon:.6f}   ← 百度地图上的同一地点")
        if c == "wgs84":
            alat, alon = gcj2wgs(lat, lon)
            print(f"  （如果输入其实是 GCJ-02，真实位置是 WGS-84 {alat:.6f}, {alon:.6f}，要加 --crs gcj02 重查）")
    return wlat, wlon


def cmd_where(lat, lon, crs, r, n, note="", one=False):
    if one:
        wlat, wlon = to_wgs(lat, lon, crs)
        print(describe(wlat, wlon) or "（没有地名库）")
        return 0
    wlat, wlon = print_coords(lat, lon, crs, note)
    try:
        res = lookup(wlat, wlon, r, n)
    except NoDB as e:
        print(f"地名：{e}")
        return 2
    if res["admin"]:
        print("行政区划：" + admin_chain(res["admin"]))
        print("          " + " / ".join(f"{LEVEL_ZH.get(a['level'], '级别?')}(admin_level={a['level']}) {a['name']}" for a in res["admin"]))
        patched = [a["name"].split(" ")[0] for a in res["admin"] if "边界补全=" in (a["extra"] or "")]
        if patched:
            print(f"          注：{'、'.join(patched)} 的边界在这份数据里缺段（海上或国境上的部分），缺口是用直线补的；"
                  "离海岸、国境几十公里以内的点，以更小一级的行政区为准")
    else:
        print("行政区划：地名库里没有覆盖这个点的行政区（库只含中国大陆、港澳、台湾）")
    if res["inside"]:
        print("所在范围（点落在这些有名字的范围里，小的在前）：")
        for row in res["inside"][:8]:
            print(f"  - {label(row)}〔{row_kind(row)}〕{'  ' + row['extra'] if row['extra'] else ''}")
    if res["near"]:
        print(f"附近地标（{fmt_m(res['r'])}内，按距离）：")
        for d, b, row in res["near"]:
            print(f"  {fmt_m(d):>9}  {wind(b)}  {label(row)}〔{row_kind(row)}〕")
    else:
        print(f"附近地标：{fmt_m(res['r'])}内没有带名字的地物")
    if res["roads"]:
        print("附近道路：")
        for d, b, row in res["roads"]:
            ref = re.search(r"\bref=([^;]+)", row["extra"] or "")
            print(f"  {fmt_m(d):>9}  {wind(b)}  {label(row)}{' [' + ref.group(1) + ']' if ref else ''}〔{row_kind(row)}〕")
    ap = airports(wlat, wlon)
    if ap:
        print("最近机场：" + "；".join(
            f"{label(row)}{_codes(row)} {fmt_m(d)}，在{wind(b)}方〔{row_kind(row)}〕" for d, b, row in ap))
    gn = geonames(wlat, wlon, 3)
    if gn:
        print("GeoNames 最近城镇：" + "；".join(
            f"{name}{'（' + zh + '）' if zh else ''}, {a1}, {cc} {fmt_m(d)}" for d, b, name, zh, a1, cc, pop in gn))
    print("口径：" + version_line() + "。检材里已有的地名以检材为准。")
    return 0


def _codes(row):
    m = re.findall(r"\b(iata|icao)=([A-Za-z0-9]+)", row["extra"] or "")
    return "（" + "/".join(v for _k, v in m) + "）" if m else ""


def cmd_dist(a, b):
    d = haversine(a[0], a[1], b[0], b[1])
    br = bearing(a[0], a[1], b[0], b[1])
    print(f"A {a[0]:.6f}, {a[1]:.6f} → B {b[0]:.6f}, {b[1]:.6f}")
    print(f"距离 {d:.1f} 米（{d / 1000:.3f} 公里；球面大圆距离，地球半径 6371008.8 米）")
    print(f"方位 B 在 A 的{wind(br)}方，方位角 {br:.1f}°（正北为 0，顺时针）")
    return 0


def cmd_find(word, near, n, exact):
    try:
        c = db()
    except NoDB as e:
        print(e)
        return 2
    pat = None
    if not exact:
        try:
            sys.path.insert(0, str(HERE))
            import zhvar
            pat = zhvar.glob_pattern(word)
        except Exception:
            pat = None
    if pat:
        sql, args = "name GLOB ? OR name_zh GLOB ? OR name_en GLOB ? OR extra GLOB ?", [f"*{pat}*"] * 4
    else:
        sql, args = "name LIKE ? OR name_zh LIKE ? OR name_en LIKE ? OR extra LIKE ?", [f"%{word}%"] * 4
    rows = c.execute(f"SELECT id, osm, name, name_zh, name_en, kind, level, gtype, lat, lon, npts, extra FROM feat WHERE {sql} LIMIT 20000",
                     args).fetchall()
    if not rows:
        print(f"地名库里没有名字含「{word}」的地物（OSM 在内地的小地名不全；换个写法或只搜关键的两三个字）")
        return 1

    def rank(row):
        exactness = 0 if word in (row["name"], row["name_zh"], row["name_en"]) else 1
        if near:
            return (haversine(near[0], near[1], row["lat"], row["lon"]), exactness)
        big = 0 if is_region(row) else 1 if row["kind"].startswith("place=") else 2
        return (exactness, big, len(row["name"]))
    rows.sort(key=rank)
    print(f"名字含「{word}」的地物 {len(rows)}{'+' if len(rows) >= 20000 else ''} 条，列前 {min(n, len(rows))} 条"
          f"（{'按离 ' + format(near[0], '.5f') + ', ' + format(near[1], '.5f') + ' 的距离' if near else '完全同名、行政区和地名在前'}）：")
    for row in rows[:n]:
        try:
            adm = admin_chain(lookup(row["lat"], row["lon"], 1, 1)["admin"])
        except Exception:
            adm = ""
        extra = f"  {fmt_m(haversine(near[0], near[1], row['lat'], row['lon']))}" if near else ""
        print(f"  {row['lat']:.6f}, {row['lon']:.6f}  {label(row)}〔{row_kind(row)}〕{extra}  {adm}  osm:{row['osm']}")
    print("坐标是 WGS-84（面和线给的是代表点）。口径：" + version_line())
    return 0


def selftest():
    ok = True

    def check(name, cond, detail=""):
        nonlocal ok
        ok = ok and bool(cond)
        print(f"  [{'OK' if cond else '!!'}] {name}{' ' + detail if detail else ''}")
    # 天安门：WGS-84 39.907333,116.391083 → GCJ-02 约 39.908733,116.397323（各家公开实现的一致结果）
    g = wgs2gcj(39.907333, 116.391083)
    check("WGS-84 → GCJ-02", abs(g[0] - 39.908733) < 2e-5 and abs(g[1] - 116.397323) < 2e-5, f"{g[0]:.6f},{g[1]:.6f}")
    w = gcj2wgs(*g)
    check("GCJ-02 → WGS-84 反算回原值", abs(w[0] - 39.907333) < 1e-6 and abs(w[1] - 116.391083) < 1e-6)
    b = gcj2bd(*g)
    bb = bd2gcj(*b)
    check("GCJ-02 ↔ BD-09 往返", abs(bb[0] - g[0]) < 1e-5 and abs(bb[1] - g[1]) < 1e-5, f"BD {b[0]:.6f},{b[1]:.6f}")
    check("国外不加偏", wgs2gcj(28.7458, -81.5287) == (28.7458, -81.5287))
    d = haversine(39.9042, 116.4074, 31.2304, 121.4737)
    check("北京—上海距离约 1067 公里", 1060e3 < d < 1075e3, f"{d / 1000:.1f} km")
    p = parse_coords("22°19'9.48\"N 114°10'9.84\"E")
    check("认度分秒", abs(p[0] - 22.3193) < 1e-6 and abs(p[1] - 114.1694) < 1e-6)
    p = parse_coords("22 deg 19' 9.48\" N, 114 deg 10' 9.84\" E")
    check("认 exiftool 写法", abs(p[0] - 22.3193) < 1e-6 and abs(p[1] - 114.1694) < 1e-6)
    p = parse_coords("114.1694, 22.3193")
    check("经度在前自动调换", abs(p[0] - 22.3193) < 1e-9 and "调换" in p[2])
    p = parse_coords("E114.1694 S22.3193")
    check("带半球字母", abs(p[0] + 22.3193) < 1e-9 and abs(p[1] - 114.1694) < 1e-9)
    check("度分秒输出", fmt_dms(22.3193, 114.1694) == "22°19′09.48″N 114°10′09.84″E", fmt_dms(22.3193, 114.1694))
    try:
        m = meta()
        check("地名库能打开", True, f"{int(m.get('features', 0)):,} 条")
        for nm, la, lo, expect in (("香港中环", 22.2819, 114.1582, "香港"), ("北京天安门", 39.9087, 116.3975, "北京"),
                                   ("深圳南山", 22.5333, 113.9304, "深圳"), ("台北", 25.0340, 121.5645, "臺北")):
            ch = admin_chain(lookup(la, lo, 300, 3)["admin"])
            check(f"{nm} 的行政区含「{expect}」", expect in ch or expect.replace("臺", "台") in ch, ch[:80])
    except NoDB as e:
        print(f"  [--] 地名库：{e}")
    print("自检" + ("通过" if ok else "有失败项"))
    return 0 if ok else 1


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    if argv[0] == "--selftest":
        return selftest()
    opts = {"crs": "wgs84", "r": 300.0, "n": 8, "near": None, "exact": False, "one": False}
    rest = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--crs":
            opts["crs"] = argv[i + 1]
            i += 2
        elif a in ("-r", "--radius"):
            opts["r"] = float(argv[i + 1])
            i += 2
        elif a == "-n":
            opts["n"] = int(argv[i + 1])
            i += 2
        elif a == "--near":
            la, lo, _ = parse_coords(argv[i + 1])
            opts["near"] = (la, lo)
            i += 2
        elif a == "--exact":
            opts["exact"] = True
            i += 1
        elif a == "--one":
            opts["one"] = True
            i += 1
        else:
            rest.append(a)
            i += 1
    cmd = rest[0] if rest and rest[0] in ("where", "conv", "dist", "find") else "where"
    if rest and rest[0] == cmd:
        rest = rest[1:]
    try:
        if cmd == "find":
            if not rest:
                print("用法：geo find <名字> [--near 纬度,经度] [-n 20]")
                return 1
            return cmd_find(" ".join(rest), opts["near"], opts["n"] if opts["n"] != 8 else 20, opts["exact"])
        if cmd == "dist":
            if len(rest) == 4:
                a = parse_coords(f"{rest[0]} {rest[1]}")
                b = parse_coords(f"{rest[2]} {rest[3]}")
            elif len(rest) == 2:
                a, b = parse_coords(rest[0]), parse_coords(rest[1])
            else:
                print("用法：geo dist <纬度1> <经度1> <纬度2> <经度2>（或两对各加引号）")
                return 1
            return cmd_dist(a, b)
        lat, lon, note = parse_coords(" ".join(rest))
        if cmd == "conv":
            print_coords(lat, lon, opts["crs"], note)
            return 0
        return cmd_where(lat, lon, opts["crs"], opts["r"], opts["n"], note, opts["one"])
    except ValueError as e:
        print(e)
        return 1


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    sys.exit(main())
