#!/usr/bin/env python3
"""drone_mav.py — ArduPilot（.bin 数据闪存日志、.tlog 地面站遥测）和 PX4（.ulg）日志的摘要，输出一段 JSON 给 drone.py。
要 pymavlink / pyulog，所以由 tools/drone-env 的 Python 跑：tools/drone-env/Scripts/python.exe -I tools/drone_mav.py <日志> [--track 轨迹.tsv]
时间都按 UTC 的 epoch 秒给出，换北京时间由 drone.py 做。只读。"""
import datetime as dt
import json
import math
import sys


def hav(a, b, c, d):
    p1, p2 = math.radians(a), math.radians(c)
    h = math.sin((p2 - p1) / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(math.radians(d - b) / 2) ** 2
    return 2 * 6371008.8 * math.asin(min(1.0, math.sqrt(h)))


def ok(lat, lon):
    return lat is not None and lon is not None and -90 <= lat <= 90 and -180 <= lon <= 180 and (abs(lat) > 1e-6 or abs(lon) > 1e-6)


class Acc:
    """攒定位点：首末、最高、里程、每秒一个点的轨迹。"""

    def __init__(self):
        self.n = 0
        self.first = self.last = None
        self.max_rel = self.max_alt = None
        self.path = 0.0
        self.track = []
        self._sec = None

    def add(self, t, lat, lon, alt=None, rel=None):
        if rel is not None and (self.max_rel is None or rel > self.max_rel):
            self.max_rel = rel
        if alt is not None and (self.max_alt is None or alt > self.max_alt):
            self.max_alt = alt
        if not ok(lat, lon):
            return
        self.n += 1
        if self.first is None:
            self.first = [lat, lon, t]
        elif self.last:
            seg = hav(self.last[0], self.last[1], lat, lon)
            if seg < 500:
                self.path += seg
        self.last = [lat, lon, t]
        sec = int(t) if t else self.n // 5
        if sec != self._sec and len(self.track) < 20000:
            self._sec = sec
            self.track.append((t, lat, lon, alt, rel))


def do_ulg(path):
    from pyulog import ULog
    u = ULog(path)
    out = {"format": "PX4 ULog", "autopilot": "PX4", "info": {}, "texts": []}
    for k, v in sorted(u.msg_info_dict.items()):
        if isinstance(v, (str, int, float)) and len(str(v)) < 200:
            out["info"][k] = v
    out["vehicle"] = str(u.msg_info_dict.get("sys_name", "")) + " " + str(u.msg_info_dict.get("ver_hw", ""))
    out["messages"] = sum(len(d.data.get("timestamp", [])) for d in u.data_list)
    # 绝对时间：GPS 的 time_utc_usec 和日志时间戳的差
    off = None
    acc = Acc()
    home = None
    for d in u.data_list:
        if d.name in ("vehicle_gps_position", "sensor_gps") and "time_utc_usec" in d.data and off is None:
            for ts, tu in zip(d.data["timestamp"], d.data["time_utc_usec"]):
                if tu > 1e15:
                    off = (int(tu) - int(ts)) / 1e6
                    break
    for d in u.data_list:
        if d.name == "vehicle_global_position":
            lat, lon = d.data.get("lat"), d.data.get("lon")
            alt = d.data.get("alt")
            if lat is None:
                continue
            for i, ts in enumerate(d.data["timestamp"]):
                t = ts / 1e6 + off if off is not None else None
                acc.add(t if t else ts / 1e6, float(lat[i]), float(lon[i]), float(alt[i]) if alt is not None else None)
            break
    if acc.n == 0:
        for d in u.data_list:
            if d.name in ("vehicle_gps_position", "sensor_gps"):
                lat, lon, alt = d.data.get("lat"), d.data.get("lon"), d.data.get("alt")
                if lat is None:
                    lat, lon, alt = d.data.get("latitude_deg"), d.data.get("longitude_deg"), d.data.get("altitude_msl_m")
                    sc, sa = 1.0, 1.0
                else:
                    sc, sa = 1e-7, 1e-3
                if lat is None:
                    continue
                for i, ts in enumerate(d.data["timestamp"]):
                    t = ts / 1e6 + off if off is not None else ts / 1e6
                    acc.add(t, float(lat[i]) * sc, float(lon[i]) * sc, float(alt[i]) * sa if alt is not None else None)
                break
    for d in u.data_list:
        if d.name == "home_position":
            la, lo = d.data.get("lat"), d.data.get("lon")
            if la is not None and len(la):
                home = [float(la[0]), float(lo[0])]
        if d.name == "vehicle_local_position" and "z" in d.data and len(d.data["z"]):
            m = float(-min(d.data["z"]))
            acc.max_rel = m if acc.max_rel is None else max(acc.max_rel, m)
    for m in u.logged_messages[:400]:
        t = m.timestamp / 1e6
        out["texts"].append(f"{t:9.1f}s [{m.log_level_str()}] {m.message}")
    if off is not None:
        out["t0"], out["t1"] = u.start_timestamp / 1e6 + off, u.last_timestamp / 1e6 + off
        out["time_src"] = "GPS 的 time_utc_usec"
    out["duration"] = (u.last_timestamp - u.start_timestamp) / 1e6
    out["home"] = home
    return out, acc


def do_mavlink(path):
    from pymavlink import mavutil
    m = mavutil.mavlink_connection(path, robust_parsing=True)
    is_tlog = path.lower().endswith(".tlog")
    out = {"format": "MAVLink 遥测 tlog" if is_tlog else "ArduPilot DataFlash", "info": {}, "texts": [], "autopilot": "", "vehicle": ""}
    acc = Acc()
    n = 0
    home = None
    t0 = t1 = None
    types = {}
    while True:
        try:
            msg = m.recv_match(blocking=False)
        except Exception:  # noqa: BLE001  坏帧跳过
            continue
        if msg is None:
            break
        n += 1
        ty = msg.get_type()
        if ty == "BAD_DATA":
            continue
        types[ty] = types.get(ty, 0) + 1
        ts = getattr(msg, "_timestamp", None)
        if ts and ts > 1e9:
            t0 = ts if t0 is None else min(t0, ts)
            t1 = ts if t1 is None else max(t1, ts)
        if ty == "GLOBAL_POSITION_INT":
            acc.add(ts, msg.lat / 1e7, msg.lon / 1e7, msg.alt / 1000.0, msg.relative_alt / 1000.0)
        elif ty == "GPS" and hasattr(msg, "Lat"):
            acc.add(ts, msg.Lat, msg.Lng, getattr(msg, "Alt", None), None)
        elif ty == "POS" and hasattr(msg, "Lat"):
            rel = getattr(msg, "RelHomeAlt", None)
            if rel is not None and (acc.max_rel is None or rel > acc.max_rel):
                acc.max_rel = rel
            if "GPS" not in types and "GLOBAL_POSITION_INT" not in types:
                acc.add(ts, msg.Lat, msg.Lng, getattr(msg, "Alt", None), rel)
        elif ty == "HOME_POSITION":
            home = [msg.latitude / 1e7, msg.longitude / 1e7]
        elif ty == "ORGN" and hasattr(msg, "Lat") and getattr(msg, "Type", 1) == 1:
            home = [msg.Lat, msg.Lng]
        elif ty == "HEARTBEAT" and not out["vehicle"] and getattr(msg, "type", 6) != 6:
            try:
                out["vehicle"] = mavutil.mavlink.enums["MAV_TYPE"][msg.type].name.replace("MAV_TYPE_", "")
                out["autopilot"] = mavutil.mavlink.enums["MAV_AUTOPILOT"][msg.autopilot].name.replace("MAV_AUTOPILOT_", "")
            except Exception:  # noqa: BLE001
                pass
        elif ty == "STATUSTEXT" and len(out["texts"]) < 400:
            out["texts"].append(str(getattr(msg, "text", "")).strip())
        elif ty == "MSG" and len(out["texts"]) < 400:
            out["texts"].append(str(getattr(msg, "Message", "")).strip())
        elif ty == "VER" and not out["info"].get("固件"):
            out["info"]["固件"] = str(getattr(msg, "FWS", "")) or str(msg.to_dict())[:160]
        elif ty == "AUTOPILOT_VERSION" and not out["info"].get("飞控 UID"):
            out["info"]["飞控 UID"] = str(getattr(msg, "uid", ""))
    out["messages"] = n
    if not out["autopilot"] and not is_tlog:
        out["autopilot"] = "ArduPilot"
    fw = next((x for x in out["texts"] if any(k in x for k in ("ArduCopter", "ArduPlane", "ArduRover", "APM:", "PX4", "ChibiOS"))), "")
    if fw:
        out["info"].setdefault("固件（状态文字里）", fw)
    out["info"]["消息类型（前 12 种）"] = "、".join(f"{k}×{v}" for k, v in sorted(types.items(), key=lambda kv: -kv[1])[:12])
    if t0:
        out["t0"], out["t1"] = t0, t1
        out["time_src"] = "tlog 每条消息前的接收时间戳（地面站电脑的时钟）" if is_tlog else "GPS 周和周内秒"
    out["home"] = home
    return out, acc


def main():
    path = sys.argv[1]
    track = sys.argv[sys.argv.index("--track") + 1] if "--track" in sys.argv else None
    with open(path, "rb") as fh:
        head = fh.read(8)
    try:
        out, acc = do_ulg(path) if head[:7] == b"ULog\x01\x12\x35" else do_mavlink(path)
    except Exception as e:  # noqa: BLE001
        print(json.dumps({"error": f"解析失败：{type(e).__name__}: {str(e)[:200]}"}, ensure_ascii=False))
        return 0
    out.update({"gps_n": acc.n, "first": acc.first, "last": acc.last, "max_rel": acc.max_rel, "max_alt": acc.max_alt, "path": acc.path})
    if track and acc.track:
        with open(track, "w", encoding="utf-8", newline="") as fh:
            fh.write("时间(北京时间)\t时间(UTC)\t日志内秒\t纬度\t经度\t海拔米\t相对高度米\n")
            for t, la, lo, al, re_ in acc.track:
                if t is not None and t > 1e9:                      # 有绝对时间
                    u = dt.datetime(1970, 1, 1) + dt.timedelta(seconds=t)
                    ts = f"{u + dt.timedelta(hours=8):%Y-%m-%d %H:%M:%S}\t{u:%Y-%m-%d %H:%M:%S}\t"
                else:                                              # 只有开机后的相对秒数
                    ts = f"\t\t{'' if t is None else round(t, 2)}"
                fh.write(f"{ts}\t{la:.7f}\t{lo:.7f}\t{'' if al is None else round(al, 2)}\t{'' if re_ is None else round(re_, 2)}\n")
        out["track_rows"] = len(acc.track)
    sys.stdout.reconfigure(encoding="utf-8")
    print(json.dumps(out, ensure_ascii=False, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
