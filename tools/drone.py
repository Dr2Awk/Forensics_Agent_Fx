#!/usr/bin/env python3
r"""drone.py — 无人机痕迹一次看全：大疆飞行记录、航拍照片/视频的元数据、视频 SRT 字幕里的遥测、DAT 黑匣子、
ArduPilot/PX4 日志、轨迹文件（KML/GPX/CSV）、大疆航线任务（KMZ/WPML：航点、设定高度、创建时间）。只读，不联网，标准库 + 本工作区自带的 dji-log、exiftool。

用法（工作区根目录）：
  python tools/drone.py <文件或目录…> [--name 编号]        认类型并解析；给了 --name 结果写 case/<编号>/drone/（cs 能搜；那里已有
                                                           auto 的结果时另放 case/<编号>/drone_<名>/），否则 tmp/drone/
  python tools/drone.py auto <检材编号>                    从 case/<编号>/files.tsv 找无人机痕迹，拷出来解析（prep 已自动跑过）
  python tools/drone.py auto <检材编号> --src <zip|tar|目录>  没有 files.tsv 的检材（手机提取包、火眼挂载的分区）：直接按名字扫
  python tools/drone.py scan <检材编号>                    只列 files.tsv 里有哪些无人机痕迹（含 App 目录），不拷不解
  python tools/drone.py <DJIFlightRecord_x.txt> --frames [--every 5]      打印轨迹（默认每秒一行，最多 400 行）
  python tools/drone.py <DJIFlightRecord_x.txt> --at "2021-10-18 15:10:30"  这个时刻（北京时间）飞机在哪、多高、多快
  选项：--tz 8 显示时区（默认北京时间）；--no-geo 不反查地名；--max-mb 300 单个媒体文件上限

先记住的几件事（答题口径）：
  1. 飞行记录里的时间是 UTC，本工具换成北京时间并同时列出 UTC；文件名 DJIFlightRecord_日期_[时-分-秒] 是手机当时的本地时间，
     两者之差就是手机的时区。照片 EXIF、SRT 字幕里的时间是设备本地时间，没有时区。
  2. 坐标都是 WGS-84（GPS 原始值）。题目给的选项如果是高德/百度地图上量的，要先换算：geo conv <纬度> <经度>。
  3. 高度有三种：相对起飞点的高度（height / RelativeAltitude / SRT 的 H、rel_alt）、海拔（AbsoluteAltitude / abs_alt / GPSAltitude）、
     离地（vpsHeight，超声波/视觉）。题目问"飞行高度"一般指相对起飞点。
  4. 同一个量有两个出处时都列：记录头（App 自己写的汇总，取证软件的"飞行概要"多半显示它）和逐帧算出来的。差一点是正常的。
  5. 格式版本 13 以上（2020 年后的 DJI Fly 等）逐帧记录用 AES 加密，密钥在大疆服务器上，离线解不了：只能读出记录头
     （时间、起飞点、最高、里程、机型、各种 SN、App 版本）。逐帧要联网和大疆开发者 App Key（--api-key，先问用户）。
     同一次飞行的轨迹还可以从视频 SRT、照片 EXIF、飞机端/App 端 DAT 里找。
  6. 地名：记录头自带的 area/city/street 是 App 当时联网查到的（检材自带，优先）；"离线地名"是本机 OSM 地名库反查的。
"""
import argparse
import contextlib
import csv
import datetime as dt
import json
import math
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOLS = ROOT / "tools"
DJILOG = TOOLS / "dji-log" / "dji-log.exe"
EXIFTOOL = TOOLS / "exiftool" / "exiftool.exe"
ENVPY = TOOLS / "drone-env" / "Scripts" / "python.exe"
DXPY = TOOLS / "dissect-env" / "Scripts" / "python.exe"
CASE = ROOT / "case"

sys.path.insert(0, str(TOOLS))
try:
    import geo
except Exception:  # noqa: BLE001  没有 geo.py 也能跑，只是不反查地名
    geo = None

TZ_H = 8.0
USE_GEO = True
_geo_cache = {}


def place(lat, lon):
    """离线地名，一行。没有库、关了、坐标无效时返回空串。"""
    if not USE_GEO or geo is None or lat is None or lon is None or not ok_pos(lat, lon):
        return ""
    key = (round(lat, 5), round(lon, 5))
    if key not in _geo_cache:
        try:
            _geo_cache[key] = geo.describe(lat, lon)
        except Exception:  # noqa: BLE001
            _geo_cache[key] = ""
    return _geo_cache[key]


def ok_pos(lat, lon):
    return (lat is not None and lon is not None and -90 <= lat <= 90 and -180 <= lon <= 180
            and (abs(lat) > 1e-6 or abs(lon) > 1e-6) and not (math.isnan(lat) or math.isnan(lon)))


def dist(a, b, c, d):
    p1, p2 = math.radians(a), math.radians(c)
    h = math.sin((p2 - p1) / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(math.radians(d - b) / 2) ** 2
    return 2 * 6371008.8 * math.asin(min(1.0, math.sqrt(h)))


def tzname():
    return "北京时间" if TZ_H == 8 else f"UTC{TZ_H:+g}"


def local(t):
    """UTC 的 datetime → 显示时区的字符串。"""
    if t is None:
        return ""
    return (t + dt.timedelta(hours=TZ_H)).strftime("%Y-%m-%d %H:%M:%S")


def utc_s(t):
    return t.strftime("%Y-%m-%d %H:%M:%S") if t else ""


def dur(sec):
    if sec is None:
        return ""
    sec = float(sec)
    m, s = divmod(int(round(sec)), 60)
    return f"{sec:.1f} 秒（{m} 分 {s:02d} 秒）" if m else f"{sec:.1f} 秒"


def pos_s(lat, lon):
    return f"{lat:.6f}, {lon:.6f}" if ok_pos(lat, lon) else "（无有效定位）"


def num(v, nd=1, unit=""):
    return "" if v is None else f"{v:.{nd}f}{unit}"


# ================================================================ 大疆飞行记录（DJIFlightRecord_*.txt）
# 格式参考 lvauvillier/dji-log-parser（MIT）的 layout/prefix.rs、details.rs、auxiliary.rs、decoder.rs。
PRODUCT = {0: "None", 1: "Inspire 1", 2: "Phantom 3 Standard", 3: "Phantom 3 Advanced", 4: "Phantom 3 Pro", 5: "OSMO",
           6: "Matrice 100", 7: "Phantom 4", 8: "LB2", 9: "Inspire 1 Pro", 10: "A3", 11: "Matrice 600", 12: "Phantom 3 4K",
           13: "Mavic Pro", 14: "Zenmuse XT", 15: "Inspire 1 RAW", 16: "A2", 17: "Inspire 2", 18: "OSMO Pro", 19: "OSMO Raw",
           20: "OSMO+", 21: "Mavic", 22: "OSMO Mobile", 23: "OrangeCV600", 24: "Phantom 4 Pro", 25: "N3 FC", 26: "Spark",
           27: "Matrice 600 Pro", 28: "Phantom 4 Advanced", 29: "Phantom 3 SE", 30: "AG405", 31: "Matrice 200", 33: "Matrice 210",
           34: "Matrice 210 RTK", 38: "Mavic Air", 42: "Mavic 2", 44: "Phantom 4 Pro V2", 46: "Phantom 4 RTK",
           57: "Phantom 4 Multispectral", 58: "Mavic 2 Enterprise", 59: "Mavic Mini", 60: "Matrice 200 V2", 61: "Matrice 210 V2",
           62: "Matrice 210 RTK V2", 67: "Mavic Air 2", 70: "Matrice 300 RTK", 73: "FPV", 75: "Air 2S", 76: "Mini 2", 77: "Mavic 3",
           96: "Mini SE", 103: "Mini 3 Pro", 111: "Mavic 3 Pro", 113: "Mini 2 SE", 116: "Matrice 30", 118: "Mavic 3 Enterprise",
           121: "Avata", 126: "Mini 4 Pro", 152: "Avata 2", 170: "Matrice 350 RTK"}
PLATFORM = {1: "iOS", 2: "Android", 6: "DJI Fly", 10: "Windows", 11: "Mac", 12: "Linux"}
DEPARTMENT = {1: "SDK", 2: "DJI GO", 3: "DJI Fly", 4: "农机", 5: "Terra", 6: "DJI Glasses", 7: "DJI Pilot", 8: "GS Pro"}


def _crc_table():
    t = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ (0x95AC9329AC4BC9B5 if c & 1 else 0)
        t.append(c)
    return t


_CRC = _crc_table()


def crc64(crc, data):
    """CRC-64/Jones（Redis 用的那种），和 Rust crc64 crate 一致。crc64(0, b"123456789") == 0xe9c6d914c4b8d9ca。"""
    for b in data:
        crc = _CRC[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc


def xor_decode(buf, rtype):
    """大疆记录的 XOR 层：第一个字节是种子，后面的字节和 8 字节密钥循环异或。"""
    if not buf:
        return b""
    fb = buf[0]
    key = struct.pack("<Q", crc64((fb + rtype) & 0xFF, struct.pack("<Q", (0x123456789ABCDEF0 * fb) & 0xFFFFFFFFFFFFFFFF)))
    return bytes(b ^ key[i % 8] for i, b in enumerate(buf[1:]))


def is_dji_txt(head, size):
    """按文件头认：8 字节偏移 + 2 字节长度 + 版本号（1–20），偏移不超过文件大小。"""
    if len(head) < 12:
        return False
    off, dlen, ver = struct.unpack_from("<QHB", head, 0)
    return 1 <= ver <= 20 and off <= size and (dlen in (0, 400, 436) or 300 <= dlen <= 600) and (off >= 100 or ver < 6 or off == 0)


def _s(d, o, n):
    return d[o:o + n].split(b"\0")[0].decode("utf-8", "replace").strip()


def dji_details(b):
    """读记录头（Prefix + Details）。所有版本都不需要密钥。返回 dict；不是飞行记录返回 None。"""
    if not is_dji_txt(b[:12], len(b)):
        return None
    off, dlen, ver = struct.unpack_from("<QHB", b, 0)
    info = {"version": ver, "department": "", "encrypted": ver >= 13}
    if ver < 12:
        d = b[off:off + 400]
    elif ver == 12:
        d = b[100:536]
    else:
        if len(b) < 104 or b[100] != 0:
            return None
        sz = struct.unpack_from("<H", b, 101)[0]
        dec = xor_decode(b[103:103 + sz], 0)
        if len(dec) < 3:
            return None
        il = struct.unpack_from("<H", dec, 1)[0]
        d = dec[3:3 + il]
        p = 103 + sz                                    # 第二个辅助块：版本和出品部门（哪个 App 写的）
        if len(b) >= p + 6 and b[p] == 1:
            info["department"] = DEPARTMENT.get(b[p + 5], f"未知({b[p + 5]})")
    if len(d) < 135:
        return None
    d = d.ljust(480, b"\0")
    st = struct.unpack_from("<q", d, 91)[0]
    lon, lat = struct.unpack_from("<dd", d, 99)
    info.update({
        "sub_street": _s(d, 0, 20), "street": _s(d, 20, 20), "city": _s(d, 40, 20), "area": _s(d, 60, 20),
        "start": dt.datetime(1970, 1, 1) + dt.timedelta(milliseconds=st) if 0 < st < 4102444800000 else None,
        "lat": lat if ok_pos(lat, lon) else None, "lon": lon if ok_pos(lat, lon) else None,
        "total_distance": struct.unpack_from("<f", d, 115)[0], "total_time": struct.unpack_from("<i", d, 119)[0] / 1000.0,
        "max_height": struct.unpack_from("<f", d, 123)[0], "max_hspeed": struct.unpack_from("<f", d, 127)[0],
        "max_vspeed": struct.unpack_from("<f", d, 131)[0], "photos": struct.unpack_from("<i", d, 135)[0],
        "video_time": struct.unpack_from("<q", d, 139)[0],
    })
    if ver <= 5:
        info.update({"product": d[277], "aircraft_name": _s(d, 278, 24), "aircraft_sn": _s(d, 267, 10), "camera_sn": _s(d, 318, 10),
                     "rc_sn": _s(d, 328, 10), "battery_sn": _s(d, 338, 10), "platform": d[348],
                     "app_version": ".".join(str(x) for x in d[349:352]), "user_id": "", "activation": None})
    else:
        uid = d[251:267]
        act = struct.unpack_from("<q", d, 272)[0]
        info.update({"product": d[271], "aircraft_name": _s(d, 280, 32), "aircraft_sn": _s(d, 312, 16), "camera_sn": _s(d, 328, 16),
                     "rc_sn": _s(d, 344, 16), "battery_sn": _s(d, 360, 16), "platform": d[376],
                     "app_version": ".".join(str(x) for x in d[377:380]),
                     "user_id": (uid.decode("ascii") if all(32 < c < 127 for c in uid) else (uid.hex() if any(uid) else "")),
                     "activation": dt.datetime(1970, 1, 1) + dt.timedelta(milliseconds=act) if 1e12 < act < 4.1e12 else None})
    for k in ("aircraft_sn", "camera_sn", "rc_sn", "battery_sn"):
        if info[k] and set(info[k]) <= {"0"}:
            info[k] = ""
    info["product_name"] = PRODUCT.get(info["product"], f"未知型号代码 {info['product']}")
    info["platform_name"] = PLATFORM.get(info["platform"], f"未知({info['platform']})")
    return info


_FN_TIME = re.compile(r"(\d{4})-(\d\d)-(\d\d)_\[(\d\d)-(\d\d)-(\d\d)\]")


def filename_time(name):
    m = _FN_TIME.search(name)
    if not m:
        return None
    try:
        return dt.datetime(*[int(x) for x in m.groups()])
    except ValueError:
        return None


def run_dji_log(path, outdir, stem, api_key=None):
    """调 dji-log 解逐帧。返回 (frames 或 None, 说明)。同时在 outdir 里留 JSON/KML/GeoJSON/CSV。"""
    if not DJILOG.exists():
        return None, f"没有 {DJILOG}"
    outdir.mkdir(parents=True, exist_ok=True)
    js = outdir / f"{stem}.json"
    cmd = [str(DJILOG), str(path), "-o", str(js), "-k", str(outdir / f"{stem}.kml"),
           "-g", str(outdir / f"{stem}.geojson"), "-c", str(outdir / f"{stem}.csv")]
    if api_key:
        cmd += ["--api-key", api_key]
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=300)
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, f"dji-log 没跑成（{type(e).__name__}）"
    if r.returncode != 0 or not js.exists():
        err = (r.stderr.decode("utf-8", "replace").strip().splitlines() or ["?"])
        msg = next((x for x in err if "panicked" not in x and "RUST_BACKTRACE" not in x and x.strip()), err[-1])
        return None, f"dji-log 失败：{msg.strip()[:160]}"
    try:
        frames = json.loads(js.read_text(encoding="utf-8")).get("frames") or []
    except (ValueError, OSError) as e:
        return None, f"dji-log 输出读不了（{e}）"
    return frames, ""


def _ft(s):
    try:
        return dt.datetime.strptime(s[:26].rstrip("Z"), "%Y-%m-%dT%H:%M:%S.%f" if "." in s else "%Y-%m-%dT%H:%M:%S")
    except (ValueError, TypeError):
        return None


def frame_rows(frames):
    """把 dji-log 的帧压成轻量行：(t, lat, lon, height, vps, hs, vs, batt, mode, sats, ground, motor, photo, video, home, tip, warn, yaw, gimbal_pitch)。"""
    rows = []
    for f in frames:
        o = f.get("osd") or {}
        t = _ft((f.get("custom") or {}).get("dateTime") or "")
        lat, lon = o.get("latitude"), o.get("longitude")
        h = f.get("home") or {}
        hl, hn = h.get("latitude"), h.get("longitude")
        cam = f.get("camera") or {}
        app = f.get("app") or {}
        xs, ys = o.get("xSpeed") or 0.0, o.get("ySpeed") or 0.0
        rows.append({
            "t": t, "lat": lat if ok_pos(lat, lon) else None, "lon": lon if ok_pos(lat, lon) else None,
            "h": o.get("height"), "vps": o.get("vpsHeight"), "alt": o.get("altitude"),
            "hs": math.hypot(xs, ys), "vs": o.get("zSpeed"), "batt": (f.get("battery") or {}).get("chargeLevel"),
            "mode": o.get("flycState"), "sats": o.get("gpsNum"), "ground": o.get("isOnGround"), "motor": o.get("isMotorOn"),
            "photo": bool(cam.get("isPhoto")), "video": bool(cam.get("isVideo")),
            "home": (hl, hn) if ok_pos(hl, hn) else None, "tip": (app.get("tip") or "").strip(), "warn": (app.get("warn") or "").strip(),
            "yaw": o.get("yaw"), "gp": (f.get("gimbal") or {}).get("pitch"), "fly": o.get("flyTime"),
            "dtype": o.get("droneType"), "hd": None,
        })
    cur = None                                             # 每一帧到"当时生效的 Home 点"的距离
    for r in rows:
        if r["home"]:
            cur = r["home"]
        if cur and r["lat"] is not None:
            r["hd"] = dist(cur[0], cur[1], r["lat"], r["lon"])
    if cur is None:                                        # 整个记录没有 Home 点：退到首个定位
        first = next((r for r in rows if r["lat"] is not None), None)
        for r in rows:
            if first and r["lat"] is not None:
                r["hd"] = dist(first["lat"], first["lon"], r["lat"], r["lon"])
    return rows


def frames_summary(rows):
    s = {"n": len(rows)}
    ts = [r["t"] for r in rows if r["t"]]
    s["first"], s["last"] = (ts[0], ts[-1]) if ts else (None, None)
    s["span"] = (ts[-1] - ts[0]).total_seconds() if ts else None
    s["hz"] = round((len(ts) - 1) / s["span"]) if ts and s["span"] else None
    gps = [r for r in rows if r["lat"] is not None]
    s["gps_n"] = len(gps)
    s["first_pos"] = gps[0] if gps else None
    s["last_pos"] = gps[-1] if gps else None
    air = [r for r in rows if r["motor"] and r["ground"] is False]
    if not air:
        air = [r for r in rows if (r["h"] or 0) > 0.5]
    s["takeoff"] = air[0] if air else None
    s["landing"] = air[-1] if air else None
    s["air_time"] = (air[-1]["t"] - air[0]["t"]).total_seconds() if air and air[0]["t"] and air[-1]["t"] else None
    homes = []
    for r in rows:
        if r["home"] and (not homes or dist(*homes[-1][1], *r["home"]) > 1.0):
            homes.append((r["t"], r["home"]))
    s["homes"] = homes
    # 起飞时的 Home 点：大疆在离地那一下刷新 Home 点，帧里常晚零点几秒到一两秒才变，所以离地后 5 秒内刷新的也算（没离地就取最后一个）
    t_up = s["takeoff"]["t"] + dt.timedelta(seconds=5) if s["takeoff"] and s["takeoff"]["t"] else None
    s["home_k"] = max((k for k, (t, _h) in enumerate(homes) if t_up is None or t is None or t <= t_up), default=0) if homes else None
    far = None
    total = 0.0
    prev = None
    for r in gps:
        if r["hd"] is not None and (far is None or r["hd"] > far[0]):
            far = (r["hd"], r)
        if prev is not None:
            seg = dist(prev["lat"], prev["lon"], r["lat"], r["lon"])
            if seg < 200:                                  # 跳点（GPS 刚锁定、丢星）不计入里程
                total += seg
        prev = r
    s["far"], s["path"] = far, total
    hs = [r for r in rows if r["h"] is not None]
    s["max_h"] = max(hs, key=lambda r: r["h"]) if hs else None
    s["max_hs"] = max(rows, key=lambda r: r["hs"]) if rows else None
    vs = [r for r in rows if r["vs"] is not None]
    s["max_vs"] = max(vs, key=lambda r: abs(r["vs"])) if vs else None
    bt = [r["batt"] for r in rows if r["batt"]]
    s["batt"] = (bt[0], bt[-1], min(bt)) if bt else None
    s["photos"] = sum(1 for a, b in zip(rows, rows[1:]) if b["photo"] and not a["photo"]) + (1 if rows and rows[0]["photo"] else 0)
    vids, cur = [], None
    for r in rows:
        if r["video"] and cur is None:
            cur = r["t"]
        elif not r["video"] and cur is not None:
            vids.append((cur, r["t"]))
            cur = None
    if cur is not None and rows:
        vids.append((cur, rows[-1]["t"]))
    s["videos"] = vids
    s["modes"] = list(dict.fromkeys(r["mode"] for r in rows if r["mode"]))
    s["dtypes"] = list(dict.fromkeys(r["dtype"] for r in rows if r["dtype"] and r["dtype"] != "None"))
    msgs, seen = [], set()
    for r in rows:
        for kind, txt in (("提示", r["tip"]), ("告警", r["warn"])):
            if txt and (kind, txt) not in seen:
                seen.add((kind, txt))
                msgs.append((r["t"], kind, txt))
    s["msgs"] = msgs
    return s


def track_1hz(rows, every=1):
    out, last = [], None
    for r in rows:
        if not r["t"]:
            continue
        k = int((r["t"] - dt.datetime(1970, 1, 1)).total_seconds()) // every  # 逐帧时间是 naive UTC；Windows 上 1970 年前后的 .timestamp() 会报 Errno 22
        if k != last:
            out.append(r)
            last = k
    return out


TRACK_COLS = ["时间(" + "本地" + ")", "UTC", "纬度", "经度", "相对高度m", "离地高度m", "水平速度m/s", "垂直速度m/s",
              "离Home距离m", "电量%", "飞行模式", "卫星数", "在地面", "拍照", "录像", "机头朝向", "云台俯仰", "提示"]


def track_line(r):
    d = r["hd"]
    return [local(r["t"]), utc_s(r["t"]), "" if r["lat"] is None else f"{r['lat']:.7f}", "" if r["lon"] is None else f"{r['lon']:.7f}",
            num(r["h"]), num(r["vps"]), num(r["hs"], 2), num(r["vs"], 2), num(d), "" if r["batt"] is None else str(r["batt"]),
            r["mode"] or "", "" if r["sats"] is None else str(r["sats"]), {True: "是", False: "否"}.get(r["ground"], ""),
            "是" if r["photo"] else "", "是" if r["video"] else "", num(r["yaw"]), num(r["gp"]), r["tip"] or r["warn"]]


def do_dji_txt(path, orig, outdir, api_key=None, want_frames=True):
    b = Path(path).read_bytes()
    info = dji_details(b)
    if info is None:
        return None
    name = Path(orig).name
    rec = {"type": "dji_txt", "file": orig, "name": name, "size": len(b), "info": info, "rows": None, "sum": None, "why": ""}
    ft = filename_time(name)
    rec["fn_time"] = ft
    if ft and info["start"]:
        off = round((ft - info["start"]).total_seconds() / 900) / 4.0
        if abs(off) <= 14:
            rec["fn_offset"] = off
    if want_frames:
        if info["encrypted"] and not api_key:
            rec["why"] = "格式版本 13 以上，逐帧记录 AES 加密，离线只能读记录头"
        else:
            stem = re.sub(r"[^\w.\-]+", "_", Path(name).stem)
            frames, why = run_dji_log(path, outdir / "data", stem, api_key)
            if frames:
                rec["rows"] = frame_rows(frames)
                rec["sum"] = frames_summary(rec["rows"])
                rec["data_stem"] = stem
            else:
                rec["why"] = why or "dji-log 没有解出任何帧"
    return rec


def flight_lines(i, rec):
    """一次飞行的详细说明（Markdown 行）。"""
    f, s = rec["info"], rec["sum"]
    L = [f"### 飞行 {i}：{rec['name']}", f"- 文件：{rec['file']}（{rec['size']:,} 字节，格式版本 {f['version']}"
         + (f"，{f['department']} 写的" if f["department"] else "") + ("，逐帧记录加密" if f["encrypted"] else "") + "）"]
    if rec.get("local") and rec["rows"]:
        L.append(f"- 本地副本（--at、--frames 用它）：{rec['local']}")
    L.append(f"- 机型：{f['product_name']}（代码 {f['product']}）；飞机名：{f['aircraft_name'] or '（空）'}；"
             f"App：{f['platform_name']} {f['app_version']}")
    L.append(f"- 序列号：飞机 {f['aircraft_sn'] or '（空）'}；相机 {f['camera_sn'] or '（空）'}；遥控器 {f['rc_sn'] or '（空）'}；"
             f"电池 {f['battery_sn'] or '（空）'}")
    if f.get("user_id"):
        L.append(f"- 账号标识（记录头 userApiCenterId 字段，和登录的大疆账号对应）：{f['user_id']}")
    if f.get("activation"):
        L.append(f"- 记录头里的激活时间字段：{local(f['activation'])}（{tzname()}；UTC {utc_s(f['activation'])}；字段含义未经官方确认，只作线索）")
    L.append("- 记录头（App 写的汇总，取证软件的飞行概要多半显示这些）：")
    L.append(f"  - 开始时间：{local(f['start'])}（{tzname()}）= UTC {utc_s(f['start'])}" if f["start"] else "  - 开始时间：（空）")
    if rec.get("fn_time"):
        off = rec.get("fn_offset")
        L.append(f"  - 文件名里的时间：{rec['fn_time']:%Y-%m-%d %H:%M:%S}（手机本地时间"
                 + (f"；减去记录里的 UTC 得 {off:+g} 小时，即手机当时设的时区是 UTC{off:+g}" if off is not None else "") + "）")
    L.append(f"  - 起飞点：{pos_s(f['lat'], f['lon'])}（WGS-84）" + (f"  离线地名：{place(f['lat'], f['lon'])}" if place(f["lat"], f["lon"]) else ""))
    own = [f"{k}={v}" for k, v in (("area", f["area"]), ("city", f["city"]), ("street", f["street"]), ("subStreet", f["sub_street"]))
           if v and v != "Map Loading"]
    L.append("  - 记录自带的地名：" + ("；".join(own) if own else "（空或 Map Loading：App 当时没联网查到地名）"))
    L.append(f"  - 飞行时长 {dur(f['total_time'])}；总里程 {f['total_distance']:.1f} 米；最大高度 {f['max_height']:.1f} 米；"
             f"最大水平速度 {f['max_hspeed']:.2f} 米/秒；最大垂直速度 {f['max_vspeed']:.2f} 米/秒；"
             f"拍照 {f['photos']} 张；录像 {f['video_time']} 秒")
    if not s:
        L.append(f"- 逐帧：没有（{rec['why']}）")
        return L
    L.append(f"- 逐帧（{s['n']} 帧" + (f"，约 {s['hz']} 帧/秒" if s["hz"] else "") + f"，其中有定位的 {s['gps_n']} 帧）：")
    L.append(f"  - 记录起止：{local(s['first'])} — {local(s['last'])}（{tzname()}；UTC {utc_s(s['first'])} — {utc_s(s['last'])}），共 {dur(s['span'])}")
    if s["takeoff"]:
        a, z = s["takeoff"], s["landing"]
        L.append(f"  - 离地：{local(a['t'])}，位置 {pos_s(a['lat'], a['lon'])}；最后在空中：{local(z['t'])}，位置 {pos_s(z['lat'], z['lon'])}；"
                 f"空中时长 {dur(s['air_time'])}")
    if s["first_pos"]:
        a, z = s["first_pos"], s["last_pos"]
        L.append(f"  - 首个定位：{pos_s(a['lat'], a['lon'])}（{local(a['t'])}）  {place(a['lat'], a['lon'])}")
        L.append(f"  - 末个定位：{pos_s(z['lat'], z['lon'])}（{local(z['t'])}）  {place(z['lat'], z['lon'])}")
    for k, (t, h) in enumerate(s["homes"][:5]):
        L.append(f"  - Home 点{'' if len(s['homes']) == 1 else f' {k + 1}'}：{pos_s(*h)}（{local(t)} 起）"
                 f"{'【起飞时的 Home 点】' if len(s['homes']) > 1 and k == s['home_k'] else ''}  {place(*h)}")
    if len(s["homes"]) > 1:
        L.append("    （Home 点变过：开机时可能还留着上一次的 Home 点，电机启动、GPS 锁定后刷新；问“返航点”一般指起飞时的那个）")
    if len(s["homes"]) > 5:
        L.append(f"  - Home 点一共变过 {len(s['homes'])} 次（只列前 5 个，全部见轨迹表）")
    if s["max_h"]:
        r = s["max_h"]
        L.append(f"  - 最大相对高度：{r['h']:.1f} 米（{local(r['t'])}，位置 {pos_s(r['lat'], r['lon'])}）")
    if s["far"]:
        d, r = s["far"]
        L.append(f"  - 离 {'Home 点（当时生效的那个）' if s['homes'] else '首个定位'}最远：{d:.1f} 米（{local(r['t'])}，位置 {pos_s(r['lat'], r['lon'])}）  {place(r['lat'], r['lon'])}")
    L.append(f"  - 轨迹总长（相邻定位点累加）：{s['path']:.1f} 米")
    if s["max_hs"]:
        L.append(f"  - 最大水平速度：{s['max_hs']['hs']:.2f} 米/秒（{local(s['max_hs']['t'])}）"
                 + (f"；最大垂直速度：{abs(s['max_vs']['vs']):.2f} 米/秒" if s["max_vs"] else ""))
    if s["batt"]:
        L.append(f"  - 电量：开始 {s['batt'][0]}%，结束 {s['batt'][1]}%，最低 {s['batt'][2]}%")
    if s["photos"] or s["videos"]:
        L.append(f"  - 逐帧里的相机标记：拍照 {s['photos']} 次；录像 {len(s['videos'])} 段"
                 + ("（" + "；".join(f"{local(a)} — {local(b)[11:]}" for a, b in s["videos"][:6]) + "）" if s["videos"] else ""))
    else:
        L.append("  - 逐帧里没有拍照/录像标记（老版本记录不带，拍照数、录像时长以记录头为准）")
    if s["modes"]:
        L.append("  - 飞行模式（按出现顺序）：" + "、".join(str(m) for m in s["modes"][:12]))  # dji-log 不认识的模式给的是数字代码
    if s["dtypes"] and s["dtypes"] != [f["product_name"].replace(" ", "")]:
        L.append("  - 逐帧 OSD 里的机型字段：" + "、".join(s["dtypes"][:4]) + "（和记录头不一样时以记录头为准，这个字段在老机型上不准）")
    if s["msgs"]:
        L.append(f"  - App 提示和告警（共 {len(s['msgs'])} 种，按首次出现）：")
        for t, kind, txt in s["msgs"][:25]:
            L.append(f"    - {local(t)[11:]} {kind}：{txt[:140]}")
    return L


# ================================================================ DAT（飞机端 FLYxxx.DAT、App 端 MCDatFlightRecords）
def dat_info(head, size):
    """认大疆 DAT：文件头 256 字节里有 BUILD 和日期。返回说明或 None。"""
    m = re.search(rb"BUILD\s*([\x20-\x7e]{0,40})", head[:400])
    v3 = b"DJI_LOG_V" in head
    if not m and not v3:
        return None
    s = m.group(1).decode("ascii", "replace").strip() if m else ""
    d = re.search(r"\d{4}-\d\d-\d\d(?: \d\d:\d\d:\d\d)?|[A-Z][a-z]{2} +\d{1,2} \d{4}(?: \d\d:\d\d:\d\d)?", s)
    return (d.group(0) if d else s[:24]) + ("（DJI_LOG_V3 格式：精灵 4、御 Pro、悟 2、晓这一代）" if v3 else "")


# ================================================================ 视频 SRT 字幕里的遥测
_SRT_DT = re.compile(r"(\d{4})[-./](\d{1,2})[-./](\d{1,2})\s+(\d{1,2}):(\d\d):(\d\d)(?:[,.:](\d{1,3}))?")
_SRT_KV = re.compile(r"\[\s*([A-Za-z_ ]+?)\s*:\s*([^\[\]]*?)\s*\]")
_SRT_GPS = re.compile(r"\bGPS\s*\(\s*([-\d.]+)\s*,\s*([-\d.]+)\s*(?:,\s*([-\d.]+)\s*([Mm])?)?\s*\)")
_SRT_HOME = re.compile(r"\bHOME\s*\(\s*([-\d.]+)\s*,\s*([-\d.]+)")
_SRT_NUM = {"baro": re.compile(r"\bBAROMETER\s*:\s*([-\d.]+)"), "H": re.compile(r"\bH\s+([-\d.]+)m"), "D": re.compile(r"\bD\s+([-\d.]+)m"),
            "Hb": re.compile(r"\bHb\s*:\s*([-\d.]+)"), "HS": re.compile(r"\bH\.S\s+([-\d.]+)m/s"), "VS": re.compile(r"\bV\.S\s+([-\d.]+)m/s")}


def _fl(x):
    try:
        v = float(x)
        return v if not math.isnan(v) else None
    except (TypeError, ValueError):
        return None


def parse_srt(text):
    """→ (点列表, 说明列表)。点：{t(本地时间 datetime 或 None), vt(视频内时间), lat, lon, rel, abs, d, hs, home}。"""
    notes = set()
    pts = []
    for blk in re.split(r"\r?\n\s*\r?\n", text.lstrip("\ufeff")):
        if not blk.strip():
            continue
        p = {"t": None, "vt": "", "lat": None, "lon": None, "rel": None, "abs": None, "alt": None, "d": None, "hs": None, "home": None}
        m = re.search(r"(\d\d:\d\d:\d\d[,.]\d{3})\s*-->", blk)
        if m:
            p["vt"] = m.group(1)
        m = _SRT_DT.search(blk)
        if m:
            y, mo, d_, hh, mm, ss, ms = m.groups()
            try:
                p["t"] = dt.datetime(int(y), int(mo), int(d_), int(hh), int(mm), int(ss), int((ms or "0").ljust(3, "0")) * 1000)
            except ValueError:
                pass
        kv = {k.strip().lower(): v for k, v in _SRT_KV.findall(blk)}
        for k, v in list(kv.items()):                     # "[rel_alt: 1.2 abs_alt: 50.3]" 一对括号里两个量
            for k2, v2 in re.findall(r"([a-z_]+)\s*:\s*([-\d.]+)", f"{k}: {v}"):
                kv[k2] = v2
        lat = _fl(kv.get("latitude"))
        lon = _fl(kv.get("longitude", kv.get("longtitude")))
        if lat is not None and lon is not None:
            p["lat"], p["lon"] = lat, lon
            if "longtitude" in kv:
                notes.add("字段名写成 longtitude（大疆固件的拼写，正常）")
        g = _SRT_GPS.search(blk)
        if g and p["lat"] is None:
            a, b_, c, unit = _fl(g.group(1)), _fl(g.group(2)), _fl(g.group(3)), g.group(4)
            if unit:                                      # GPS(纬度,经度,高度M)：M300 等行业机
                p["lat"], p["lon"], p["abs"] = a, b_, c
                notes.add("GPS(…) 第三项带 M：按 纬度,经度,高度 读（行业机的写法）")
            else:                                         # GPS(经度,纬度,卫星数)：精灵、御等
                p["lat"], p["lon"] = b_, a
                notes.add("GPS(…) 按 经度,纬度,卫星数 读（精灵/御系列的写法）；若纬度超过 90 说明顺序相反")
                if b_ is not None and abs(b_) > 90 and a is not None and abs(a) <= 90:
                    p["lat"], p["lon"] = a, b_
        h = _SRT_HOME.search(blk)
        if h:
            a, b_ = _fl(h.group(1)), _fl(h.group(2))
            if a is not None and b_ is not None:
                p["home"] = (b_, a) if abs(b_) <= 90 else (a, b_)
        p["rel"] = next((v for v in (_fl(kv.get("rel_alt")), _fl((_SRT_NUM["H"].search(blk) or [None, None])[1]),
                                     _fl((_SRT_NUM["baro"].search(blk) or [None, None])[1]),
                                     _fl((_SRT_NUM["Hb"].search(blk) or [None, None])[1])) if v is not None), None)
        if p["abs"] is None:
            p["abs"] = _fl(kv.get("abs_alt"))
        p["alt"] = _fl(kv.get("altitude"))
        p["d"] = _fl((_SRT_NUM["D"].search(blk) or [None, None])[1])
        p["hs"] = _fl((_SRT_NUM["HS"].search(blk) or [None, None])[1])
        if p["lat"] is not None and not ok_pos(p["lat"], p["lon"]):
            p["lat"] = p["lon"] = None
        if p["t"] or p["lat"] is not None or p["vt"]:
            pts.append(p)
    if any(p["alt"] is not None for p in pts):
        notes.add("[altitude] 这一项大疆没有说明是相对起飞点还是海拔，不同机型、固件不一样：起飞前那几条接近 0 就是相对高度，"
                  "接近当地海拔就是海拔；也可以和同一时刻的照片 XMP（RelativeAltitude/AbsoluteAltitude）或飞行记录对照")
    return pts, sorted(notes)


def do_srt(path, orig):
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    if "-->" not in text[:4000] and not _SRT_DT.search(text[:4000]):
        return None
    pts, notes = parse_srt(text)
    if not pts:
        return None
    gps = [p for p in pts if p["lat"] is not None]
    ts = [p["t"] for p in pts if p["t"]]
    rec = {"type": "srt", "file": orig, "name": Path(orig).name, "n": len(pts), "gps_n": len(gps), "notes": notes, "pts": pts,
           "first_t": ts[0] if ts else None, "last_t": ts[-1] if ts else None,
           "first": gps[0] if gps else None, "last": gps[-1] if gps else None,
           "max_rel": max((p["rel"] for p in pts if p["rel"] is not None), default=None),
           "max_abs": max((p["abs"] for p in pts if p["abs"] is not None), default=None),
           "max_alt": max((p["alt"] for p in pts if p["alt"] is not None), default=None),
           "first_alt": next((p["alt"] for p in pts if p["alt"] is not None), None),
           "max_d": max((p["d"] for p in pts if p["d"] is not None), default=None),
           "home": next((p["home"] for p in pts if p["home"]), None), "vt_last": pts[-1]["vt"]}
    return rec


# ================================================================ 照片、视频的元数据（exiftool）
MEDIA_EXT = {".jpg", ".jpeg", ".dng", ".tif", ".tiff", ".png", ".heic", ".mp4", ".mov", ".m4v", ".insv", ".lrf", ".raw"}
DRONE_MAKE = re.compile(r"(?i)\b(dji|hasselblad|autel|parrot|yuneec|skydio|fimi|xiaomi fimi|hubsan|powervision|ehang|zerotech|xag)\b")


def exif_batch(paths):
    """→ {本地路径: {组:标签 → 值}}。数值不带单位（-n）。"""
    if not paths or not EXIFTOOL.exists():
        return {}
    out = {}
    for i in range(0, len(paths), 400):
        chunk = paths[i:i + 400]
        with tempfile.NamedTemporaryFile("w", suffix=".args", delete=False, encoding="utf-8") as fh:
            fh.write("\n".join(str(p) for p in chunk) + "\n")
            arg = fh.name
        try:
            r = subprocess.run([str(EXIFTOOL), "-j", "-n", "-a", "-G1", "-api", "largefilesupport=1", "-charset", "filename=utf8",
                                "-@", arg], capture_output=True, timeout=900)
            data = json.loads(r.stdout.decode("utf-8", "replace") or "[]")
        except (OSError, subprocess.TimeoutExpired, ValueError):
            data = []
        finally:
            try:
                os.unlink(arg)
            except OSError:
                pass
        for d in data:
            out[os.path.normcase(os.path.abspath(d.get("SourceFile", "")))] = d
    return out


def _tag(d, *names):
    """按标签名（不管组）取第一个非空值；names 里可以带组前缀 'XMP-drone-dji:AbsoluteAltitude'。"""
    for n in names:
        if ":" in n:
            if d.get(n) not in (None, ""):
                return d[n]
            continue
        for k, v in d.items():
            if k.split(":")[-1] == n and v not in (None, ""):
                return v
    return None


def _exdt(v):
    """exiftool 的 2024:05:03 14:22:31 → 2024-05-03 14:22:31（后面的小数秒、时区照留）。"""
    s = str(v or "")
    m = re.match(r"(\d{4}):(\d\d):(\d\d)([ T].*)?$", s)
    return f"{m.group(1)}-{m.group(2)}-{m.group(3)}{m.group(4) or ''}" if m else s


class _CI(dict):
    """键不分大小写的 dict：exiftool 把大疆 XMP 的 GpsLatitude 显示成 GPSLatitude，认识的和不认识的标签写法不一。"""

    def get(self, k, default=None):
        k = k.lower()
        return next((v for kk, v in self.items() if kk.lower() == k), default)


def media_row(d, orig):
    make, model = str(_tag(d, "Make") or ""), str(_tag(d, "Model") or "")
    dj = _CI({k.split(":", 1)[1]: v for k, v in d.items() if k.startswith("XMP-drone-dji:")})
    mk = {k.split(":", 1)[1]: v for k, v in d.items() if k.split(":")[0] == "DJI"}
    is_drone = bool(dj or mk or DRONE_MAKE.search(make) or DRONE_MAKE.search(model)
                    or re.search(r"(?i)\bdji", str(_tag(d, "Software", "Encoder", "CompressorName", "HandlerDescription") or "")))
    lat, lon = _fl(_tag(d, "GPSLatitude")), _fl(_tag(d, "GPSLongitude"))
    if lat is None:
        lat, lon = _fl(dj.get("GpsLatitude")), _fl(dj.get("GpsLongitude", dj.get("GpsLongtitude")))
    if not ok_pos(lat, lon):
        lat = lon = None
    return {
        "type": "media", "file": orig, "name": Path(orig).name, "drone": is_drone, "make": make, "model": model,
        "kind": str(_tag(d, "MIMEType") or _tag(d, "FileType") or ""),
        "shot": _exdt(_tag(d, "DateTimeOriginal", "CreateDate", "MediaCreateDate")),
        "offset": str(_tag(d, "OffsetTimeOriginal", "OffsetTime") or ""),
        "gps_time": _exdt(_tag(d, "GPSDateTime") or (f"{_tag(d, 'GPSDateStamp')} {_tag(d, 'GPSTimeStamp')}" if _tag(d, "GPSDateStamp") else "")),
        "fs_mtime": _exdt(_tag(d, "FileModifyDate")),
        "lat": lat, "lon": lon, "gps_alt": _fl(_tag(d, "GPSAltitude")),
        "abs_alt": _fl(dj.get("AbsoluteAltitude")), "rel_alt": _fl(dj.get("RelativeAltitude")),
        "gimbal": tuple(_fl(dj.get(k)) for k in ("GimbalPitchDegree", "GimbalRollDegree", "GimbalYawDegree")),
        "flight": tuple(_fl(dj.get(k)) for k in ("FlightPitchDegree", "FlightRollDegree", "FlightYawDegree")),
        "drone_sn": str(dj.get("DroneSerialNumber") or ""), "cam_sn": str(dj.get("CameraSerialNumber") or _tag(d, "SerialNumber", "InternalSerialNumber") or ""),
        "drone_model": str(dj.get("DroneModel") or ""), "software": str(_tag(d, "Software") or ""),
        "size": f"{_tag(d, 'ImageWidth') or ''}x{_tag(d, 'ImageHeight') or ''}".strip("x"),
        "duration": _fl(_tag(d, "Duration")), "dj": dj, "mk": mk,
    }


# ================================================================ ArduPilot / PX4 日志（要 pymavlink、pyulog：tools/drone-env）
def do_mav(path, orig, outdir=None):
    helper = TOOLS / "drone_mav.py"
    if not ENVPY.exists() or not helper.exists():
        return {"type": "mav", "file": orig, "name": Path(orig).name, "error": "没有 tools/drone-env 或 tools/drone_mav.py"}
    try:
        cmd = [str(ENVPY), "-I", "-X", "utf8", str(helper), str(path)]
        if outdir is not None:
            outdir.mkdir(parents=True, exist_ok=True)
            cmd += ["--track", str(outdir / ("mavtrack_" + re.sub(r"[^\w.\-]+", "_", Path(orig).name) + ".tsv"))]
        r = subprocess.run(cmd, capture_output=True, timeout=600)
        d = json.loads(r.stdout.decode("utf-8", "replace"))
    except (OSError, subprocess.TimeoutExpired, ValueError) as e:
        return {"type": "mav", "file": orig, "name": Path(orig).name, "error": f"解析失败（{type(e).__name__}）"}
    d.update({"type": "mav", "file": orig, "name": Path(orig).name})
    return d


# ================================================================ 轨迹文件：KML / GPX / 带经纬度列的 CSV
WPML_META = (("wpml:author", "作者"), ("wpml:createTime", "创建时间"), ("wpml:updateTime", "修改时间"), ("wpml:templateType", "航线类型"),
             ("wpml:droneEnumValue", "机型代码"), ("wpml:finishAction", "结束动作"), ("wpml:exitOnRCLost", "失控动作"),
             ("wpml:takeOffSecurityHeight", "安全起飞高度米"), ("wpml:globalHeight", "全局航线高度米"), ("wpml:executeHeightMode", "高度基准"),
             ("wpml:autoFlightSpeed", "航线速度米/秒"), ("wpml:distance", "航线长度米"), ("wpml:duration", "预计时长秒"))


def _kml_pts(texts):
    """[(成员名, 文本)] → (点 [(纬度, 经度, 高度, 时间或航点号)], 说明)。普通 KML 取 gx:coord / coordinates；
    大疆航线任务（WPML：Pilot 2、DJI Fly 航点飞行、司空的 .kmz）每个 Placemark 一个航点，高度取 executeHeight / height。"""
    allt = "\n".join(t for _n, t in texts)
    if "<wpml:" in allt:
        pts = []
        for name, text in sorted(texts, key=lambda q: 0 if q[0].lower().endswith(".wpml") else 1):   # 执行文件 waylines.wpml 优先
            for pm in re.findall(r"<Placemark\b.*?</Placemark>", text, re.S):
                c = re.search(r"<coordinates>\s*([-\d.]+)\s*,\s*([-\d.]+)", pm)
                if not c:
                    continue
                h = re.search(r"<wpml:(?:executeHeight|height|ellipsoidHeight)>\s*([-\d.]+)", pm)
                k = re.search(r"<wpml:index>\s*(\d+)", pm)
                pts.append((_fl(c.group(2)), _fl(c.group(1)), _fl(h.group(1)) if h else None, f"航点 {k.group(1)}" if k else ""))
            if pts:
                break
        meta = []
        for tag, label in WPML_META:
            m = re.search(rf"<{tag}>\s*([^<]+?)\s*</{tag}>", allt)
            if not m:
                continue
            v = m.group(1)
            if tag.endswith("Time") and v.isdigit() and len(v) >= 12:      # 毫秒时间戳
                t = dt.datetime.fromtimestamp(int(v) / 1000, dt.timezone.utc).replace(tzinfo=None)
                v = f"{local(t)}（{tzname()}；原值 {v} 毫秒）"
            meta.append(f"{label} {v}")
        return pts, (f"大疆航线任务（WPML）：航点 {len(pts)} 个，是规划的航线、不是实际飞过的轨迹；高度是航线设定值；" + "；".join(meta))
    pts = []
    whens = re.findall(r"<when>([^<]+)</when>", allt)
    gx = re.findall(r"<gx:coord>\s*([-\d.]+)\s+([-\d.]+)(?:\s+([-\d.]+))?\s*</gx:coord>", allt)
    for k, (lo, la, al) in enumerate(gx):
        pts.append((_fl(la), _fl(lo), _fl(al), whens[k] if k < len(whens) else ""))
    for blk in re.findall(r"<coordinates>(.*?)</coordinates>", allt, re.S):
        for tup in blk.split():
            q = tup.split(",")
            if len(q) >= 2:
                pts.append((_fl(q[1]), _fl(q[0]), _fl(q[2]) if len(q) > 2 else None, ""))
    return pts, "KML：coordinates 是 经度,纬度,高度"


def do_track_file(path, orig):
    p = Path(path)
    ext = Path(orig).suffix.lower()
    pts, cols, note = [], {}, ""
    try:
        if ext == ".kmz":
            import zipfile
            try:
                with zipfile.ZipFile(p) as z:
                    names = [n for n in z.namelist() if n.lower().endswith((".kml", ".wpml"))][:6]
                    texts = [(n, z.read(n).decode("utf-8", "replace")) for n in names if z.getinfo(n).file_size < 50 * 2 ** 20]
            except (zipfile.BadZipFile, RuntimeError, KeyError):
                return None
            pts, note = _kml_pts(texts)
            note = f"KMZ（里面是 {'、'.join(names)}）。" + note
        elif ext in (".kml", ".gpx"):
            text = p.read_text(encoding="utf-8", errors="replace")
            if ext == ".gpx":
                for m in re.finditer(r"<(trkpt|wpt|rtept)\b([^>]*?)(?:/>|>(.*?)</\1>)", text, re.S):
                    la = re.search(r'\blat\s*=\s*"([-\d.]+)"', m.group(2))
                    lo = re.search(r'\blon\s*=\s*"([-\d.]+)"', m.group(2))
                    if not la or not lo:
                        continue
                    body = m.group(3) or ""
                    ele = re.search(r"<ele>\s*([-\d.]+)\s*</ele>", body)
                    tm = re.search(r"<time>\s*([^<]+?)\s*</time>", body)
                    pts.append((_fl(la.group(1)), _fl(lo.group(1)), _fl(ele.group(1)) if ele else None, tm.group(1) if tm else ""))
                note = "GPX：time 一般是 UTC（带 Z）"
            else:
                pts, note = _kml_pts([(p.name, text)])
        else:
            with open(p, newline="", encoding="utf-8-sig", errors="replace") as fh:
                head = fh.read(4096)
                fh.seek(0)
                try:
                    dialect = csv.Sniffer().sniff(head, delimiters=",;\t")
                except csv.Error:
                    dialect = csv.excel
                rd = csv.reader(fh, dialect)
                hdr = next(rd, [])
                low = [h.strip().lower() for h in hdr]

                def find(pats, bad=()):
                    for pat in pats:
                        for i, h in enumerate(low):
                            if re.search(pat, h) and not any(re.search(b, h) for b in bad):
                                return i
                    return None
                bad = [r"home", r"gimbal", r"^hp[:._]", r"^rtk", r"^imu"]     # DatCon：HP: 是 Home 点，IMU_ATTI 是融合位置，优先 GPS: 列
                ila = find([r"^(osd\.)?lat(itude)?$", r"^gps(\(\d\))?:lat", r"(^|[.:_ ])lat(itude)?($|[^a-z])"], bad)
                ilo = find([r"^(osd\.)?(lon|lng|long|longitude)$", r"^gps(\(\d\))?:long?", r"(^|[.:_ ])(lon|lng|long|longitude)($|[^a-z])"], bad)
                if ila is None or ilo is None:                               # 只有融合位置列的表也收
                    ila = find([r"(^|[.:_ ])lat(itude)?($|[^a-z])"], [r"home", r"^hp[:._]"])
                    ilo = find([r"(^|[.:_ ])(lon|lng|long|longitude)($|[^a-z])"], [r"home", r"^hp[:._]"])
                if ila is None or ilo is None:
                    return None
                it = find([r"datetime", r"date.*time", r"^time", r"timestamp", r"\btime\b"])
                ih = find([r"relative.?height", r"height_above_takeoff", r"^(osd\.)?height", r"rel.?alt", r"altitude", r"baro"])
                cols = {"纬度": hdr[ila], "经度": hdr[ilo], "时间": hdr[it] if it is not None else "", "高度": hdr[ih] if ih is not None else ""}
                for row in rd:
                    if len(row) <= max(ila, ilo):
                        continue
                    pts.append((_fl(row[ila]), _fl(row[ilo]), _fl(row[ih]) if ih is not None and ih < len(row) else None,
                                row[it] if it is not None and it < len(row) else ""))
                note = "CSV：列的含义和单位以表头为准（有的导出是英尺）"
    except OSError:
        return None
    good = [q for q in pts if ok_pos(q[0], q[1])]
    if not good:
        return None
    hs = [q[2] for q in good if q[2] is not None]
    far = max(good, key=lambda q: dist(good[0][0], good[0][1], q[0], q[1]))
    return {"type": "track", "file": orig, "name": Path(orig).name, "n": len(pts), "gps_n": len(good), "first": good[0], "last": good[-1],
            "max_h": max(hs) if hs else None, "min_h": min(hs) if hs else None, "far": far,
            "far_d": dist(good[0][0], good[0][1], far[0], far[1]), "cols": cols, "note": note,
            "path": sum(dist(a[0], a[1], b[0], b[1]) for a, b in zip(good, good[1:]) if dist(a[0], a[1], b[0], b[1]) < 500)}


# ================================================================ 认类型
PAT_TXT = re.compile(r"(?i)(^|/)DJIFlightRecord_[^/]*\.txt$|/FlightRecords?/[^/]+\.txt$")
PAT_DAT = re.compile(r"(?i)(^|/)FLY\d+\.DAT$|/MCDatFlightRecords/[^/]+\.DAT$|(^|/)\d{4}-\d\d-\d\d_\d\d-\d\d-\d\d_FLY\d+\.DAT$|/FlightRecord/[^/]*\.DAT$")
PAT_SRT = re.compile(r"(?i)\.srt$")
PAT_MEDIA = re.compile(r"(?i)(^|/)(DJI|MAX|PANO|HYPERLAPSE|dji_fly|dji_mimo|dji_export)[_\-]?[^/]*\.(jpe?g|dng|mp4|mov|lrf)$|/DCIM/(\d{3}MEDIA|DJI_[^/]+|PANORAMA)/[^/]+\.(jpe?g|dng|mp4|mov)$")
PAT_MAV = re.compile(r"(?i)\.(tlog|ulg)$|/(APM/)?LOGS/[^/]+\.bin$|(^|/)\d{8}\.bin$|/log/\d{4}-\d\d-\d\d/[^/]+\.ulg$")
PAT_TRK = re.compile(r"(?i)\.(kml|kmz|gpx)$|/(DJI|FlightRecord|Litchi|airdata|datcon)[^/]*/[^/]+\.csv$|(^|/)(DJIFlightRecord|FLY\d+)[^/]*\.csv$")
APP_HINTS = (
    ("DJI GO 4（精灵 4、御 Pro/Air/2、悟 2 等）", re.compile(r"(?i)(^|/)dji\.go\.v4(/|$)|/DJI/dji\.go\.v4/")),
    ("DJI Fly（Mini、Air 2/2S/3、Mavic 3、Avata 等）", re.compile(r"(?i)(^|/)dji\.go\.v5(/|$)")),
    ("DJI GO（精灵 3、悟 1）", re.compile(r"(?i)(^|/)dji\.pilot(/|$)|/DJI/dji\.pilot/")),
    ("DJI Pilot / Pilot 2（行业机）", re.compile(r"(?i)(^|/)(dji\.pilot\.pad|com\.dji\.industry\.pilot|dji\.pilot2)(/|$)")),
    ("iOS 上的大疆 App（包名 com.dji.*）", re.compile(r"(?i)com\.dji\.(go|golite|fly|pilot)\b")),
    ("Litchi（第三方飞控 App）", re.compile(r"(?i)com\.aryuthere\.visionplus|/LitchiApp/")),
    ("Autel Explorer（道通）", re.compile(r"(?i)com\.autelrobotics\.explorer|/Autel ?Explorer/")),
    ("QGroundControl / Mission Planner（开源飞控地面站）", re.compile(r"(?i)org\.mavlink\.qgroundcontrol|/QGroundControl/|/Mission Planner/")),
)


def classify_name(path):
    """只看路径名（files.tsv 的一行）→ 类型或 None。"""
    p = path.replace("\\", "/")
    if PAT_TXT.search(p):
        return "dji_txt"
    if PAT_DAT.search(p):
        return "dat"
    if PAT_SRT.search(p):
        return "srt"
    if PAT_MAV.search(p):
        return "mav"
    if PAT_MEDIA.search(p):
        return "media"
    if PAT_TRK.search(p):
        return "track"
    return None


def classify_file(path):
    """看内容认本地文件 → 类型或 None。"""
    p = Path(path)
    ext = p.suffix.lower()
    try:
        size = p.stat().st_size
        with open(p, "rb") as fh:
            head = fh.read(512)
    except OSError:
        return None
    if ext == ".txt" and is_dji_txt(head, size) and (PAT_TXT.search(p.as_posix()) or size > 500):
        return "dji_txt"
    if ext == ".dat" and dat_info(head, size) is not None:
        return "dat"
    if ext == ".srt":
        return "srt"
    if ext in (".tlog", ".ulg") or (ext == ".bin" and head[:2] == b"\xa3\x95") or head[:7] == b"ULog\x01\x12\x35":
        return "mav"
    if ext in MEDIA_EXT:
        return "media"
    if ext in (".kml", ".kmz", ".gpx", ".csv"):
        return "track"
    if is_dji_txt(head, size) and PAT_TXT.search(p.as_posix()):
        return "dji_txt"
    return None


# ================================================================ 汇总输出
def tsv_write(path, header, rows):
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write("\t".join(header) + "\n")
        for r in rows:
            fh.write("\t".join("" if v is None else str(v).replace("\t", " ").replace("\n", " ") for v in r) + "\n")


def render(recs, outdir, title, sources, app_notes=(), skipped=()):
    """写 summary.md 和各张 TSV，返回 summary 的文本。"""
    outdir.mkdir(parents=True, exist_ok=True)
    for old in [*outdir.glob("track_*.tsv"), *outdir.glob("srt_*.tsv"), outdir / "flights.tsv", outdir / "media.tsv", outdir / "srt.tsv"]:
        with contextlib.suppress(OSError):                 # 上一次跑留下的表先清掉，免得 cs 搜到过时的行
            old.unlink()
    flights = sorted([r for r in recs if r["type"] == "dji_txt"], key=lambda r: (r["info"]["start"] or dt.datetime.max, r["name"]))
    media = sorted([r for r in recs if r["type"] == "media"], key=lambda r: (r["shot"], r["name"]))
    srts = sorted([r for r in recs if r["type"] == "srt"], key=lambda r: (str(r["first_t"] or ""), r["name"]))
    dats = [r for r in recs if r["type"] == "dat"]
    mavs = [r for r in recs if r["type"] == "mav"]
    trks = [r for r in recs if r["type"] == "track"]
    dmedia = [m for m in media if m["drone"]]
    gmedia = [m for m in media if not m["drone"] and m["lat"] is not None]
    now = (dt.datetime.now(dt.timezone.utc).replace(tzinfo=None) + dt.timedelta(hours=8)).strftime("%Y-%m-%d %H:%M")
    L = [f"# 无人机痕迹：{title}（drone.py，{now} 北京时间）", ""]
    L.append("来源：" + "；".join(sources))
    enc = sum(1 for f in flights if not f["sum"])
    L.append(f"一共：大疆飞行记录 {len(flights)} 个" + (f"（其中 {enc} 个只有记录头）" if enc else "")
             + f"；航拍照片/视频 {len(dmedia)} 个；SRT 字幕 {len(srts)} 个；DAT {len(dats)} 个；ArduPilot/PX4 日志 {len(mavs)} 个；"
             f"轨迹文件 {len(trks)} 个" + (f"；另有带 GPS 的普通照片/视频 {len(gmedia)} 个（见 media.tsv）" if gmedia else ""))
    L.append(f"时间：除特别说明外都是{tzname()}。坐标：WGS-84。口径和容易错的地方见 `python tools/drone.py -h` 开头的六条。")
    if geo is not None and USE_GEO:
        L.append("离线地名：" + geo.version_line())
    L.append("")
    if app_notes:
        L.append("## 检材里和无人机有关的 App、目录")
        L += [f"- {x}" for x in app_notes]
        L.append("")
    if flights:
        L.append("## 大疆飞行记录一览（按开始时间）")
        L.append("")
        L.append(f"| # | 文件 | 版本 | 开始（{tzname()}） | 时长 | 起飞点（WGS-84） | 最大高度 | 里程 | 机型 | 飞机 SN | 逐帧 |")
        L.append("|---|---|---|---|---|---|---|---|---|---|---|")
        rows = []
        for i, r in enumerate(flights, 1):
            f, s = r["info"], r["sum"]
            L.append(f"| {i} | {r['name']} | {f['version']} | {local(f['start'])} | {f['total_time']:.1f} 秒 | {pos_s(f['lat'], f['lon'])} | "
                     f"{f['max_height']:.1f} 米 | {f['total_distance']:.1f} 米 | {f['product_name']} | {f['aircraft_sn']} | "
                     f"{'有' if s else '无'} |")
            far = s["far"] if s else None
            rows.append([i, r["name"], r["file"], f["version"], f["department"], local(f["start"]), utc_s(f["start"]),
                         f"{r['fn_time']:%Y-%m-%d %H:%M:%S}" if r.get("fn_time") else "", r.get("fn_offset", ""),
                         f"{f['total_time']:.1f}", "" if f["lat"] is None else f"{f['lat']:.7f}", "" if f["lon"] is None else f"{f['lon']:.7f}",
                         place(f["lat"], f["lon"]), "；".join(x for x in (f["area"], f["city"], f["street"], f["sub_street"]) if x and x != "Map Loading"),
                         f"{f['max_height']:.1f}", f"{f['total_distance']:.1f}", f"{f['max_hspeed']:.2f}", f["photos"], f["video_time"],
                         f["product_name"], f["aircraft_name"], f["aircraft_sn"], f["camera_sn"], f["rc_sn"], f["battery_sn"],
                         f["platform_name"], f["app_version"], f.get("user_id", ""),
                         s["n"] if s else 0, local(s["first"]) if s else "", local(s["last"]) if s else "",
                         f"{s['max_h']['h']:.1f}" if s and s["max_h"] else "", f"{far[0]:.1f}" if far else "",
                         f"{s['path']:.1f}" if s else "", pos_s(*s["homes"][s["home_k"]][1]) if s and s["homes"] else "", r["why"]])
        tsv_write(outdir / "flights.tsv",
                  ["序号", "文件名", "原路径", "格式版本", "写入的App", f"开始时间({tzname()})", "开始时间(UTC)", "文件名时间(手机本地)",
                   "手机时区(UTC+)", "记录头_时长秒", "记录头_起飞纬度", "记录头_起飞经度", "起飞点离线地名", "记录自带地名", "记录头_最大高度米",
                   "记录头_里程米", "记录头_最大水平速度", "记录头_拍照数", "记录头_录像秒", "机型", "飞机名", "飞机SN", "相机SN", "遥控器SN",
                   "电池SN", "App平台", "App版本", "账号标识", "逐帧_帧数", f"逐帧_首帧({tzname()})", f"逐帧_末帧({tzname()})",
                   "逐帧_最大相对高度米", "逐帧_离Home最远米", "逐帧_轨迹总长米", "逐帧_Home点(起飞时)", "没有逐帧的原因"], rows)
        L.append("")
        L.append("整表（列更全）：flights.tsv；每次飞行每秒一行的轨迹：track_<序号>.tsv；dji-log 的完整逐帧 JSON/CSV 和 KML/GeoJSON 在 data/。")
        sns = sorted({f["info"]["aircraft_sn"] for f in flights if f["info"]["aircraft_sn"]})
        if sns:
            L.append(f"飞机 SN 一共 {len(sns)} 个：" + "、".join(sns))
        L.append("")
        for i, r in enumerate(flights, 1):
            L += flight_lines(i, r)
            L.append("")
            if r["rows"]:
                hdr = TRACK_COLS[:]
                hdr[0] = f"时间({tzname()})"
                tsv_write(outdir / f"track_{i}.tsv", hdr, [track_line(x) for x in track_1hz(r["rows"])])
    if dmedia or gmedia:
        L.append("## 航拍照片和视频（exiftool）")
        L.append("")
        hdr = ["文件名", "原路径", "是否无人机拍摄", "厂商", "型号", "类型", "拍摄时间(设备本地)", "时区偏移", "GPS时间(UTC)", "纬度", "经度",
               "离线地名", "GPS海拔米", "绝对高度米(XMP)", "相对高度米(XMP)", "云台俯仰", "云台横滚", "云台偏航", "机身俯仰", "机身横滚", "机身偏航",
               "飞机SN", "相机SN", "机型(XMP)", "固件/软件", "尺寸", "时长秒", "文件修改时间", "其余大疆标签"]
        rows = []
        for m in dmedia + gmedia:
            rest = {k: v for k, v in list(m["dj"].items()) + list(m["mk"].items())
                    if k.lower() not in ("absolutealtitude", "relativealtitude", "gimbalpitchdegree", "gimbalrolldegree", "gimbalyawdegree",
                                         "flightpitchdegree", "flightrolldegree", "flightyawdegree", "droneserialnumber",
                                         "cameraserialnumber", "dronemodel", "gpslatitude", "gpslongitude", "gpslongtitude")}
            rows.append([m["name"], m["file"], "是" if m["drone"] else "否", m["make"], m["model"], m["kind"], m["shot"], m["offset"], m["gps_time"],
                         "" if m["lat"] is None else f"{m['lat']:.7f}", "" if m["lon"] is None else f"{m['lon']:.7f}", place(m["lat"], m["lon"]),
                         num(m["gps_alt"], 2), num(m["abs_alt"], 2), num(m["rel_alt"], 2), *[num(x) for x in m["gimbal"]],
                         *[num(x) for x in m["flight"]], m["drone_sn"], m["cam_sn"], m["drone_model"], m["software"], m["size"],
                         num(m["duration"], 2), m["fs_mtime"], json.dumps(rest, ensure_ascii=False) if rest else ""])
        tsv_write(outdir / "media.tsv", hdr, rows)
        L.append(f"无人机拍的 {len(dmedia)} 个" + (f"，另有带 GPS 的普通照片/视频 {len(gmedia)} 个" if gmedia else "") + "，整表 media.tsv。"
                 "拍摄时间是设备本地时间（没有时区，按机主所在时区理解）；相对高度 = 相对起飞点，绝对高度 = 海拔。")
        L.append("")
        if dmedia:
            L.append("| 文件 | 型号 | 拍摄时间（设备本地） | 坐标（WGS-84） | 相对/绝对高度 | 云台俯仰 | 离线地名 |")
            L.append("|---|---|---|---|---|---|---|")
            for m in dmedia[:60]:
                L.append(f"| {m['name']} | {(m['make'] + ' ' + m['model']).strip()} | {m['shot']}{' ' + m['offset'] if m['offset'] else ''} | "
                         f"{pos_s(m['lat'], m['lon']) if m['lat'] is not None else '无'} | {num(m['rel_alt'], 1) or '?'} / {num(m['abs_alt'], 1) or num(m['gps_alt'], 1) or '?'} 米 | "
                         f"{num(m['gimbal'][0]) or '?'} | {place(m['lat'], m['lon'])} |")
            if len(dmedia) > 60:
                L.append(f"（只列前 60 个，共 {len(dmedia)} 个，其余见 media.tsv）")
            sn = sorted({m["drone_sn"] for m in dmedia if m["drone_sn"]})
            cs_ = sorted({m["cam_sn"] for m in dmedia if m["cam_sn"]})
            if sn or cs_:
                L.append("")
                L.append("照片里的序列号：" + (f"飞机 {'、'.join(sn)}" if sn else "") + ("；" if sn and cs_ else "") + (f"相机 {'、'.join(cs_)}" if cs_ else ""))
            L.append("")
    if srts:
        L.append("## 视频 SRT 字幕里的遥测")
        L.append("")
        rows = []
        for i, r in enumerate(srts, 1):
            a, z = r["first"], r["last"]
            L.append(f"### SRT {i}：{r['name']}")
            L.append(f"- 文件：{r['file']}；{r['n']} 条字幕，其中有定位的 {r['gps_n']} 条；视频内时间到 {r['vt_last'] or '?'}")
            if r["first_t"]:
                L.append(f"- 字幕里的时间（设备本地时间，没有时区）：{r['first_t']:%Y-%m-%d %H:%M:%S} — {r['last_t']:%Y-%m-%d %H:%M:%S}")
            else:
                L.append("- 字幕里没有日期时间（这种写法只有视频内的相对时间）")
            if a:
                L.append(f"- 首个定位：{pos_s(a['lat'], a['lon'])}  {place(a['lat'], a['lon'])}")
                L.append(f"- 末个定位：{pos_s(z['lat'], z['lon'])}  {place(z['lat'], z['lon'])}")
            if r["home"]:
                L.append(f"- Home 点：{pos_s(*r['home'])}  {place(*r['home'])}")
            L.append(f"- 最大相对高度 {num(r['max_rel'], 1, ' 米') or '（没有这一项）'}；最大海拔/绝对高度 {num(r['max_abs'], 1, ' 米') or '（没有这一项）'}；"
                     f"离 Home 最远 {num(r['max_d'], 1, ' 米') or '（没有这一项）'}")
            if r["max_alt"] is not None:
                L.append(f"- [altitude] 字段：第一条 {r['first_alt']:.1f}，最大 {r['max_alt']:.1f}（含义见下面的注意）")
            for n_ in r["notes"]:
                L.append(f"- 注意：{n_}")
            L.append("")
            rows.append([i, r["name"], r["file"], r["n"], r["gps_n"], f"{r['first_t']:%Y-%m-%d %H:%M:%S}" if r["first_t"] else "",
                         f"{r['last_t']:%Y-%m-%d %H:%M:%S}" if r["last_t"] else "", "" if not a else f"{a['lat']:.7f}", "" if not a else f"{a['lon']:.7f}",
                         place(a["lat"], a["lon"]) if a else "", "" if not z else f"{z['lat']:.7f}", "" if not z else f"{z['lon']:.7f}",
                         num(r["max_rel"]), num(r["max_abs"]), num(r["max_alt"]), num(r["max_d"]), pos_s(*r["home"]) if r["home"] else "",
                         "；".join(r["notes"])])
            step = max(1, len(r["pts"]) // 3600)
            tsv_write(outdir / f"srt_{i}.tsv", ["视频内时间", "字幕时间(设备本地)", "纬度", "经度", "相对高度米", "海拔米", "altitude字段", "离Home米", "水平速度m/s"],
                      [[p["vt"], f"{p['t']:%Y-%m-%d %H:%M:%S.%f}"[:-3] if p["t"] else "", "" if p["lat"] is None else f"{p['lat']:.7f}",
                        "" if p["lon"] is None else f"{p['lon']:.7f}", num(p["rel"], 2), num(p["abs"], 2), num(p["alt"], 2), num(p["d"], 2), num(p["hs"], 2)]
                       for p in r["pts"][::step]])
        tsv_write(outdir / "srt.tsv", ["序号", "文件名", "原路径", "字幕条数", "有定位条数", "首条时间(设备本地)", "末条时间(设备本地)", "首点纬度",
                                       "首点经度", "首点离线地名", "末点纬度", "末点经度", "最大相对高度米", "最大海拔米", "altitude字段最大",
                                       "离Home最远米", "Home点", "注意"], rows)
        L.append("每个 SRT 的逐条轨迹：srt_<序号>.tsv（很长的按间隔抽到约 3600 行以内）。")
        L.append("")
    if dats:
        L.append("## DAT 黑匣子日志（飞机端 FLYxxx.DAT / App 端 MCDatFlightRecords）")
        L.append("")
        for r in dats:
            L.append(f"- {r['file']}（{r['size']:,} 字节，文件头 BUILD：{r['build'] or '?'}）")
        L.append("")
        L.append("DAT 里是飞控的高频原始数据（比 txt 飞行记录更细：电机、IMU、指南针、事件日志）。本工具不解它：")
        L.append("请用户用 DatCon 转成 CSV（双击 tools/datcon/DatCon.cmd，图形界面，选 DAT → GO），把 CSV 放回来后：`python tools/drone.py <那个.csv>`。")
        L.append("御 2、Air 2、Mini 系列以后的飞机端 DAT 是加密的，DatCon 一般转不了（会报错或只出表头），这时以 txt 飞行记录、SRT、照片为准。")
        L.append("等人转的时候先登记：python tools/wp.py hold --q <题号> --obj \"<检材:路径>\" --kind DAT --need \"用 DatCon 转成 CSV\"。")
        L.append("")
    if mavs:
        L.append("## ArduPilot / PX4 日志")
        L.append("")
        for r in mavs:
            L.append(f"### {r['name']}")
            if r.get("error"):
                L.append(f"- 文件：{r['file']}；{r['error']}")
                L.append("")
                continue
            L.append(f"- 文件：{r['file']}；格式 {r.get('format', '?')}；{r.get('messages', 0):,} 条消息；飞控 {r.get('autopilot', '?')}；机型 {r.get('vehicle', '?')}")
            if r.get("t0"):
                a, z = (dt.datetime(1970, 1, 1) + dt.timedelta(seconds=r[k]) for k in ("t0", "t1"))
                L.append(f"- 时间：{local(a)} — {local(z)}（{tzname()}；UTC {utc_s(a)} — {utc_s(z)}；来源 {r.get('time_src', '?')}）")
            else:
                L.append("- 时间：日志里没有绝对时间（没有 GPS 时间），只有开机后的相对时间")
            if r.get("first"):
                a, z = r["first"], r["last"]
                L.append(f"- 首个定位：{pos_s(a[0], a[1])}  {place(a[0], a[1])}")
                L.append(f"- 末个定位：{pos_s(z[0], z[1])}  {place(z[0], z[1])}")
            if r.get("home"):
                L.append(f"- Home 点：{pos_s(r['home'][0], r['home'][1])}  {place(r['home'][0], r['home'][1])}")
            if r.get("track_rows"):
                L.append(f"- 每秒一个点的轨迹：mavtrack_{re.sub(r'[^\w.\-]+', '_', r['name'])}.tsv（{r['track_rows']} 行）")
            L.append(f"- 定位点 {r.get('gps_n', 0)} 个；最大相对高度 {num(r.get('max_rel'), 1, ' 米') or '?'}；最大海拔 {num(r.get('max_alt'), 1, ' 米') or '?'}；"
                     f"轨迹总长 {num(r.get('path'), 1, ' 米') or '?'}")
            for k, v in list((r.get("info") or {}).items())[:14]:
                L.append(f"- {k}：{v}")
            if r.get("texts"):
                L.append("- 状态文字（前 20 条）：")
                L += [f"  - {x}" for x in r["texts"][:20]]
            L.append("")
    if trks:
        L.append("## 轨迹文件和航线任务（KML / KMZ / GPX / CSV）")
        L.append("")
        for r in trks:
            a, z = r["first"], r["last"]
            L.append(f"### {r['name']}")
            L.append(f"- 文件：{r['file']}；{r['n']} 行/点，其中有效定位 {r['gps_n']} 个；{r['note']}")
            if r["cols"]:
                L.append("- 用到的列：" + "；".join(f"{k}=「{v}」" for k, v in r["cols"].items() if v))
            lab = (lambda v: "" if not v else "  " + v if v.startswith("航点") else "  时间列 " + v)
            L.append(f"- 首点：{pos_s(a[0], a[1])}{lab(a[3])}  {place(a[0], a[1])}")
            L.append(f"- 末点：{pos_s(z[0], z[1])}{lab(z[3])}  {place(z[0], z[1])}")
            L.append(f"- 离首点最远 {r['far_d']:.1f} 米（{pos_s(r['far'][0], r['far'][1])}）；轨迹总长 {r['path']:.1f} 米；"
                     f"高度列最大 {num(r['max_h'], 1) or '?'}、最小 {num(r['min_h'], 1) or '?'}（单位看表头）")
            L.append("")
    if skipped:
        L.append("## 没处理的")
        L += [f"- {x}" for x in skipped[:40]]
        L.append("")
    text = "\n".join(L).rstrip() + "\n"
    (outdir / "summary.md").write_text(text, encoding="utf-8")
    return text


# ================================================================ 收文件
def process(items, outdir, api_key=None, max_mb=300):
    """items：[(本地路径, 原路径, 类型或 None)] → (recs, skipped)。"""
    recs, skipped, media = [], [], []
    for local_p, orig, kind in items:
        kind = kind or classify_file(local_p)
        p = Path(local_p)
        try:
            size = p.stat().st_size
        except OSError:
            skipped.append(f"{orig}：读不到")
            continue
        if kind == "dji_txt":
            r = do_dji_txt(p, orig, outdir, api_key)
            if r:
                if ":" in str(orig)[:6] and str(orig)[:1] in "fs":       # 原路径是 fsN:/… 或 src:/…：解析用的是拷出来的副本
                    try:
                        r["local"] = p.resolve().relative_to(ROOT).as_posix()
                    except ValueError:
                        r["local"] = str(p)
                recs.append(r)
            else:
                skipped.append(f"{orig}：名字像飞行记录，但文件头不对（可能被改过、截断，或是别的 txt）")
        elif kind == "dat":
            with open(p, "rb") as fh:
                b = dat_info(fh.read(512), size)
            if b is not None:
                recs.append({"type": "dat", "file": orig, "name": Path(orig).name, "size": size, "build": b})
            else:
                skipped.append(f"{orig}：扩展名是 DAT，但文件头没有 BUILD 标记（不是大疆飞控日志，或是加密的新格式）")
        elif kind == "srt":
            r = do_srt(p, orig)
            if r:
                recs.append(r)
        elif kind == "mav":
            recs.append(do_mav(p, orig, outdir))
        elif kind == "media":
            if size > max_mb * 2 ** 20:
                skipped.append(f"{orig}：{size / 2 ** 20:.0f} MB，超过 --max-mb {max_mb}，没读元数据")
            else:
                media.append((p, orig))
        elif kind == "track":
            r = do_track_file(p, orig)
            if r:
                recs.append(r)
    if media:
        ex = exif_batch([m[0] for m in media])
        for p, orig in media:
            d = ex.get(os.path.normcase(os.path.abspath(str(p))))
            if d:
                recs.append(media_row(d, orig))
    return recs, skipped


def walk_inputs(paths):
    items = []
    for a in paths:
        p = Path(a)
        if p.is_dir():
            for dp, dns, fns in os.walk(p):
                dns[:] = [d for d in dns if d not in ("__pycache__", ".git", "node_modules")]
                for fn in fns:
                    fp = Path(dp) / fn
                    if classify_file(fp):
                        items.append((fp, str(fp), None))
        elif p.is_file():
            items.append((p, str(p), classify_file(p) or (classify_name(p.as_posix()))))
        else:
            print(f"找不到：{a}", file=sys.stderr)
    return items


def read_files_tsv(eid):
    """→ (来源路径, [(fs, 路径, 大小)])。"""
    ft = CASE / eid / "files.tsv"
    if not ft.is_file():
        return None, []
    src, rows = None, []
    with open(ft, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if line.startswith("#"):
                m = re.search(r"来源：(.+?)\s*$", line)
                if m and src is None:
                    src = m.group(1).strip()
                continue
            p = line.rstrip("\n").split("\t")
            if len(p) >= 4 and p[2] != "d":
                try:
                    rows.append((p[0], p[1], int(p[3] or 0)))
                except ValueError:
                    rows.append((p[0], p[1], 0))
    return src, rows


def scan_case(eid):
    src, rows = read_files_tsv(eid)
    hits, apps = [], {}
    for fs, path, size in rows:
        k = classify_name(path)
        if k:
            hits.append((k, fs, path, size))
        _note_app(apps, fs, path)
    return src, rows, hits, apps


def app_note_lines(apps):
    out = []
    for label, d in apps.items():
        dirs = sorted(d["dirs"].items(), key=lambda kv: -kv[1])[:4]
        out.append(f"{label}：{d['n']} 个文件，目录 " + "；".join(f"{k}（{v} 个）" for k, v in dirs))
    if out:
        out.append("App 数据怎么查：飞行记录在 …/FlightRecord/（txt）和 …/MCDatFlightRecords/（DAT）；账号、设备、缓存用 "
                   "`cs dji -e <编号>` 搜 shared_prefs 和小文本，SQLite 库用 `python tools/sqlq.py <库> --dump`。详见 /skill:drone-exam。")
    return out


def cmd_scan(eid):
    src, rows, hits, apps = scan_case(eid)
    if src is None:
        print(f"case/{eid}/files.tsv 不存在：先跑 prep（或 dx tools/fslist.py <检材> --name {eid}）")
        return 2
    print(f"检材 {eid}（{src}），files.tsv 共 {len(rows):,} 个文件")
    if not hits and not apps:
        print("没有发现无人机痕迹（按文件名：DJIFlightRecord_*.txt、FLY*.DAT、*.SRT、DJI_*.JPG/MP4、*.tlog/*.ulg、KML/KMZ/GPX，以及大疆等 App 的目录）")
        return 1
    names = {"dji_txt": "大疆飞行记录 txt", "dat": "DAT 黑匣子", "srt": "视频 SRT 字幕", "media": "航拍照片/视频（按文件名）",
             "mav": "ArduPilot/PX4 日志", "track": "轨迹文件/航线任务 KML/KMZ/GPX/CSV"}
    for k, label in names.items():
        sub = [h for h in hits if h[0] == k]
        if not sub:
            continue
        print(f"\n{label}：{len(sub)} 个，共 {sum(h[3] for h in sub) / 2 ** 20:.1f} MB")
        for _k, fs, path, size in sub[:12]:
            print(f"  {fs}:{path}\t{size:,}")
        if len(sub) > 12:
            print(f"  … 还有 {len(sub) - 12} 个")
    if apps:
        print("\n和无人机有关的 App、目录：")
        for x in app_note_lines(apps):
            print(f"  - {x}")
    print(f"\n解析：python tools/drone.py auto {eid}")
    return 0


def _note_app(apps, tag, path):
    for label, rx in APP_HINTS:
        m = rx.search(path)
        if m:
            d = apps.setdefault(label, {"n": 0, "dirs": {}})
            d["n"] += 1
            top = f"{tag}:{path[:m.end()].rstrip('/')}"
            d["dirs"][top] = d["dirs"].get(top, 0) + 1


def _safe_name(path):
    return re.sub(r'[<>:"|?*\x00-\x1f]', "_", path.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]) or "x"


def gather_src(eid, srcs, max_mb=300, secs=600, limit=3000):
    """没有 files.tsv 的检材（手机 zip/tar 提取包、火眼挂载的分区）：直接按名字扫，命中的拷到 tmp/drone/<编号>/src/。
    → (items, apps, skipped, 来源说明, 扫过的文件数)。只读；zip 读目录表，tar 顺着流读一遍，文件夹只看名字不读内容。"""
    import tarfile
    import time
    import zipfile
    items, apps, skipped, notes = [], {}, [], []
    cap = max_mb * 2 ** 20
    stage = ROOT / "tmp" / "drone" / eid / "src"
    seen = 0
    t_end = time.time() + secs

    def put(tag, i, path, kind, reader):
        d2 = stage / f"{tag}_{i}"
        d2.mkdir(parents=True, exist_ok=True)
        dst = d2 / _safe_name(path)
        try:
            with reader() as fi, open(dst, "wb") as fo:
                while True:
                    b = fi.read(1 << 20)
                    if not b:
                        break
                    fo.write(b)
        except Exception as e:  # noqa: BLE001  坏成员、加密成员：记下接着来
            skipped.append(f"{tag}:{path}：没取出来（{type(e).__name__}: {str(e)[:80]}）")
            return
        items.append((dst, f"{tag}:{path}", kind))

    for n, src in enumerate(srcs):
        sp = Path(src)
        tag = f"src{n}" if len(srcs) > 1 else "src"
        if sp.is_dir():
            cnt = 0
            for dp, dns, fns in os.walk(sp):
                if time.time() > t_end:
                    skipped.append(f"{src}：到 {secs} 秒没扫完，只扫了 {cnt:,} 个文件（--secs 调大再跑）")
                    break
                rel = Path(dp).relative_to(sp).as_posix()
                rel_d = "" if rel == "." else "/" + rel
                for fn in fns:
                    cnt += 1
                    path = rel_d + "/" + fn
                    _note_app(apps, tag, path)
                    k = classify_name(path)
                    if not k or len(items) >= limit:
                        continue
                    fp = Path(dp) / fn
                    try:
                        size = fp.stat().st_size
                    except OSError:
                        continue
                    if size > cap:
                        skipped.append(f"{tag}:{path}：{size / 2 ** 20:.0f} MB，超过 {max_mb} MB 没读（视频的遥测先看同名 .SRT）")
                    else:
                        items.append((fp, f"{tag}:{path}", k))
            seen += cnt
            notes.append(f"{tag} = {src}（文件夹，按文件名找，{cnt:,} 个文件）")
        elif zipfile.is_zipfile(sp):
            with zipfile.ZipFile(sp) as z:
                infos = [i for i in z.infolist() if not i.is_dir()]
                seen += len(infos)
                for i, info in enumerate(infos):
                    path = "/" + info.filename.lstrip("/")
                    _note_app(apps, tag, path)
                    k = classify_name(path)
                    if not k or len(items) >= limit:
                        continue
                    if info.flag_bits & 1:
                        skipped.append(f"{tag}:{path}：压缩包里这个成员加密了，没取")
                    elif info.file_size > cap:
                        skipped.append(f"{tag}:{path}：{info.file_size / 2 ** 20:.0f} MB，超过 {max_mb} MB 没取")
                    else:
                        put(tag, i, path, k, lambda info=info: z.open(info))
            notes.append(f"{tag} = {src}（zip，按成员名找，{len(infos):,} 个成员）")
        elif sp.is_file() and tarfile.is_tarfile(sp):
            cnt = 0
            with tarfile.open(sp, "r|*") as t:
                for i, m in enumerate(t):
                    if time.time() > t_end:
                        skipped.append(f"{src}：到 {secs} 秒没读完，只读了 {cnt:,} 个成员（--secs 调大再跑）")
                        break
                    if not m.isfile():
                        continue
                    cnt += 1
                    path = "/" + re.sub(r"^(\./|/)+", "", m.name)
                    _note_app(apps, tag, path)
                    k = classify_name(path)
                    if not k or len(items) >= limit:
                        continue
                    if m.size > cap:
                        skipped.append(f"{tag}:{path}：{m.size / 2 ** 20:.0f} MB，超过 {max_mb} MB 没取")
                    else:
                        put(tag, i, path, k, lambda m=m: contextlib.closing(t.extractfile(m)))
            seen += cnt
            notes.append(f"{tag} = {src}（tar，顺着读一遍按成员名找，{cnt:,} 个成员）")
        else:
            skipped.append(f"{src}：不是文件夹、zip 或 tar，没扫（镜像先让 prep/fslist 列出 files.tsv，再 drone auto <编号>）")
    if len(items) >= limit:
        skipped.append(f"命中达到 {limit} 个上限，后面的没处理")
    return items, apps, skipped, notes, seen


def stage_from_files_tsv(eid, src, hits, max_mb):
    """files.tsv 里命中的文件 → [(本地路径, 原路径, 类型)]。文件夹检材直接指过去；镜像用 fslist cpmany 拷到 tmp/drone/<编号>/src/。"""
    srcp = Path(src)
    skipped, items = [], []
    small = [h for h in hits if h[3] <= max_mb * 2 ** 20]
    cap = small[:3000]
    skipped += [f"{fs}:{path}：{size / 2 ** 20:.0f} MB，超过 {max_mb} MB 没拷（视频的遥测先看同名 .SRT）" for _k, fs, path, size in hits
                if size > max_mb * 2 ** 20][:30]
    if len(small) > 3000:
        skipped.append(f"命中 {len(small)} 个文件，只处理前 3000 个")
    if srcp.is_dir():
        return [(srcp / path.lstrip("/"), f"{fs}:{path}", k) for k, fs, path, _s in cap], skipped
    if not cap:
        return items, skipped
    stage = ROOT / "tmp" / "drone" / eid / "src"
    stage.mkdir(parents=True, exist_ok=True)
    lst = stage / "_list.txt"
    lst.write_text("\n".join(f"{fs}:{path}" for _k, fs, path, _s in cap) + "\n", encoding="utf-8")
    try:
        r = subprocess.run([str(DXPY), "tools/fslist.py", "cpmany", src, "--list", str(lst), "-o", str(stage), "--max-mb", str(max_mb)],
                           cwd=str(ROOT), capture_output=True, timeout=3000,
                           env=dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8"))
        lines = r.stdout.decode("utf-8", "replace").splitlines()
    except (OSError, subprocess.TimeoutExpired) as e:
        return items, skipped + [f"从镜像拷文件失败（{type(e).__name__}），一个都没解析"]
    got = {}
    for line in lines:
        q = line.split("\t")
        if len(q) >= 5 and q[0].isdigit():
            got[int(q[0])] = (q[2], q[4])
    for i, (k, fs, path, _s) in enumerate(cap):
        dst, err = got.get(i, ("", "没有输出"))
        if not dst:
            skipped.append(f"{fs}:{path}：没拷出来（{err}）")
            continue
        # 拷出来的名字是序号，按原名放进各自的子目录，解析时文件名（含时间）才对
        d2 = stage / str(i)
        d2.mkdir(exist_ok=True)
        got_p = Path(dst) if os.path.isabs(dst) else ROOT / dst
        named = d2 / _safe_name(path)
        try:
            os.replace(got_p, named)
        except OSError:
            named = got_p
        items.append((named, f"{fs}:{path}", k))
    return items, skipped


def cmd_auto(eid, api_key=None, max_mb=300, quiet=False, srcs=None, secs=600):
    if srcs:
        items, apps, skipped, notes, seen = gather_src(eid, srcs, max_mb, secs)
        sources = notes or [str(s) for s in srcs]
        nothing = not items and not apps
        if nothing and skipped:
            print(f"无人机：{eid} 没扫成：" + "；".join(skipped[:3]))
            return 2
    else:
        src, rows, hits, apps = scan_case(eid)
        if src is None:
            print(f"无人机：case/{eid}/files.tsv 不存在，没扫（手机 zip/tar 提取包、挂载目录：drone auto {eid} --src <路径>）")
            return 2
        nothing = not hits and not apps
        if not nothing:
            items, skipped = stage_from_files_tsv(eid, src, hits, max_mb)
        sources = [f"{eid}（{src}），按 case/{eid}/files.tsv 里的文件名找"]
    if nothing:
        print(f"无人机：{eid} 里没有发现无人机痕迹")
        return 1
    outdir = CASE / eid / "drone"
    recs, sk2 = process(items, outdir, api_key, max_mb)
    text = render(recs, outdir, eid, sources, app_note_lines(apps), skipped + sk2)
    one = next((x for x in text.splitlines() if x.startswith("一共：")), "")
    print(f"无人机：{one[3:]} → case/{eid}/drone/summary.md" if quiet else text)
    return 0


def cmd_frames(rec, every, limit):
    if not rec["rows"]:
        print(f"没有逐帧数据：{rec['why']}")
        return 1
    rows = track_1hz(rec["rows"], every)
    hdr = TRACK_COLS[:]
    hdr[0] = f"时间({tzname()})"
    print("\t".join(hdr))
    for r in rows[:limit]:
        print("\t".join(track_line(r)))
    if len(rows) > limit:
        print(f"… 共 {len(rows)} 行，只打印前 {limit} 行（--max 改上限，--every 调间隔秒数）")
    return 0


def cmd_at(rec, when):
    if not rec["rows"]:
        print(f"没有逐帧数据：{rec['why']}")
        return 1
    try:
        t = dt.datetime.strptime(when.strip().replace("T", " ").replace("/", "-"), "%Y-%m-%d %H:%M:%S") - dt.timedelta(hours=TZ_H)
    except ValueError:
        print('时间写成 "2021-10-18 15:10:30"（按 --tz 的时区，默认北京时间）')
        return 1
    rows = [r for r in rec["rows"] if r["t"]]
    best = min(rows, key=lambda r: abs((r["t"] - t).total_seconds()))
    gap = (best["t"] - t).total_seconds()
    s = rec["sum"]
    if not (s["first"] - dt.timedelta(seconds=2) <= t <= s["last"] + dt.timedelta(seconds=2)):
        print(f"这个时刻不在记录范围内：记录是 {local(s['first'])} — {local(s['last'])}（{tzname()}）。最近的一帧：")
    hdr = TRACK_COLS[:]
    hdr[0] = f"时间({tzname()})"
    for k, v in zip(hdr, track_line(best)):
        print(f"{k}\t{v}")
    print(f"帧的精确时间(UTC)\t{best['t']:%Y-%m-%d %H:%M:%S.%f}"[:-3] + f"\t和所问时刻差 {gap:+.3f} 秒")
    if best["lat"] is not None:
        print(f"离线地名\t{place(best['lat'], best['lon'])}")
    return 0


def main(argv=None):
    global TZ_H, USE_GEO
    argv = list(sys.argv[1:] if argv is None else argv)
    ap = argparse.ArgumentParser(description="无人机痕迹一次看全（说明见文件开头）", add_help=False)
    ap.add_argument("paths", nargs="*")
    ap.add_argument("-h", "--help", action="store_true")
    ap.add_argument("--name")
    ap.add_argument("--out")
    ap.add_argument("--tz", type=float, default=8.0)
    ap.add_argument("--no-geo", action="store_true")
    ap.add_argument("--api-key")
    ap.add_argument("--max-mb", type=int, default=300)
    ap.add_argument("--frames", action="store_true")
    ap.add_argument("--every", type=int, default=1)
    ap.add_argument("--max", type=int, default=400)
    ap.add_argument("--at")
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("--src", action="append")
    ap.add_argument("--secs", type=int, default=600)
    a = ap.parse_args(argv)
    if a.help or not a.paths:
        print(__doc__)
        return 0
    TZ_H = a.tz
    USE_GEO = not a.no_geo
    key = a.api_key or os.environ.get("DJI_API_KEY") or None
    if a.paths[0] == "scan" and len(a.paths) == 2:
        return cmd_scan(a.paths[1])
    if a.paths[0] == "auto" and len(a.paths) == 2:
        return cmd_auto(a.paths[1], key, a.max_mb, a.quiet, a.src, a.secs)
    items = walk_inputs(a.paths)
    if not items:
        print("没有认出无人机相关的文件（认：DJIFlightRecord_*.txt、*.DAT、*.SRT、照片/视频、*.tlog/*.ulg/*.bin、KML/KMZ/GPX/CSV）")
        return 1
    title = a.name or (Path(a.paths[0]).stem if len(a.paths) == 1 else "手动指定的文件")
    slug = re.sub(r"[^\w.\-]+", "_", Path(a.paths[0]).stem if len(a.paths) == 1 else "手动指定的文件")[:48]
    if a.out:
        outdir = Path(a.out)
    elif a.frames or a.at:
        outdir = ROOT / "tmp" / "drone" / slug                 # 只是查一个时刻、看轨迹：不动 case/ 里的结果
    elif a.name:
        outdir = CASE / a.name / "drone"
        if (outdir / "summary.md").is_file():                  # auto 的结果已经在那里：手动补的另放，不覆盖
            outdir = CASE / a.name / f"drone_{slug}"
    else:
        outdir = ROOT / "tmp" / "drone" / slug
    if a.frames or a.at:
        recs, _sk = process(items, outdir, key, a.max_mb)
        fl = [r for r in recs if r["type"] == "dji_txt"]
        if len(fl) != 1:
            print(f"--frames / --at 一次只看一个飞行记录（现在认出 {len(fl)} 个）")
            return 1
        return cmd_at(fl[0], a.at) if a.at else cmd_frames(fl[0], max(1, a.every), a.max)
    recs, skipped = process(items, outdir, key, a.max_mb)
    if not recs:
        print("认出了文件，但没有解析出内容：" + "；".join(skipped[:5]))
        return 1
    text = render(recs, outdir, title, [str(Path(p)) for p in a.paths], (), skipped)
    print(text)
    try:
        shown = outdir.relative_to(ROOT).as_posix()
    except ValueError:
        shown = str(outdir)
    print(f"结果目录：{shown}/（summary.md、flights.tsv、track_N.tsv、media.tsv、srt.tsv；data/ 里是完整逐帧和 KML）")
    return 0


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        pass
    sys.exit(main())
