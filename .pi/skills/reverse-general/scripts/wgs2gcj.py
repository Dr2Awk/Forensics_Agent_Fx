#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""wgs2gcj.py — WGS-84 → GCJ-02 坐标纠偏（中国火星坐标偏移），纯标准库。

  python wgs2gcj.py conv  <lat> <lon>            单点转换 + 偏移量
  python wgs2gcj.py batch <in.json> <out.json>   批量 [{lat,lon,...}, ...] → 加 gcj_lat/gcj_lon
  python wgs2gcj.py js                            打印可嵌入 HTML 的 JS 版

安卓原始 GPS 是 WGS-84，直接画在高德/腾讯（GCJ-02）瓦片上会偏移约 300–500 米。
可视化前必须转换，并提供"纠偏/原始"切换开关让用户核对对齐。
"""
import sys
import json
import math

PI = 3.1415926535897932384626
A = 6378245.0
EE = 0.00669342162296594323


def out_of_china(lng, lat):
    return lng < 72.004 or lng > 137.8347 or lat < 0.8293 or lat > 55.8271


def _tlat(x, y):
    r = -100 + 2 * x + 3 * y + 0.2 * y * y + 0.1 * x * y + 2 * math.sqrt(abs(x))
    r += (20 * math.sin(6 * x * PI) + 20 * math.sin(2 * x * PI)) * 2 / 3
    r += (20 * math.sin(y * PI) + 40 * math.sin(y / 3 * PI)) * 2 / 3
    r += (160 * math.sin(y / 12 * PI) + 320 * math.sin(y * PI / 30)) * 2 / 3
    return r


def _tlng(x, y):
    r = 300 + x + 2 * y + 0.1 * x * x + 0.1 * x * y + 0.1 * math.sqrt(abs(x))
    r += (20 * math.sin(6 * x * PI) + 20 * math.sin(2 * x * PI)) * 2 / 3
    r += (20 * math.sin(x * PI) + 40 * math.sin(x / 3 * PI)) * 2 / 3
    r += (150 * math.sin(x / 12 * PI) + 300 * math.sin(x / 30 * PI)) * 2 / 3
    return r


def wgs2gcj(lng, lat):
    if out_of_china(lng, lat):
        return lng, lat
    d_lat = _tlat(lng - 105, lat - 35)
    d_lng = _tlng(lng - 105, lat - 35)
    rad = lat * PI / 180
    magic = 1 - EE * math.sin(rad) ** 2
    sq = math.sqrt(magic)
    d_lat = (d_lat * 180) / ((A * (1 - EE)) / (magic * sq) * PI)
    d_lng = (d_lng * 180) / (A / sq * math.cos(rad) * PI)
    return lng + d_lng, lat + d_lat


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    cmd = sys.argv[1]
    if cmd == "conv" and len(sys.argv) == 4:
        lat, lon = float(sys.argv[2]), float(sys.argv[3])
        glng, glat = wgs2gcj(lon, lat)
        print(f"WGS-84: lat={lat}, lon={lon}")
        print(f"GCJ-02: lat={glat:.6f}, lon={glng:.6f}")
        print(f"偏移  : dlat={glat - lat:.6f}, dlng={glng - lon:.6f}")
    elif cmd == "batch" and len(sys.argv) == 4:
        with open(sys.argv[2], "r", encoding="utf-8") as f:
            data = json.load(f)
        for it in data:
            if "lat" in it and "lon" in it:
                glng, glat = wgs2gcj(it["lon"], it["lat"])
                it["gcj_lat"], it["gcj_lon"] = glat, glng
        with open(sys.argv[3], "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        print(f"转换 {len(data)} 点 → {sys.argv[3]}")
    elif cmd == "js" and len(sys.argv) == 2:
        print(
            "const PI=3.1415926535897932384626,A=6378245.0,EE=0.00669342162296594323;\n"
            "function oc(lng,lat){return lng<72.004||lng>137.8347||lat<0.8293||lat>55.8271;}\n"
            "function tLat(x,y){let r=-100+2*x+3*y+0.2*y*y+0.1*x*y+2*Math.sqrt(Math.abs(x));"
            "r+=(20*Math.sin(6*x*PI)+20*Math.sin(2*x*PI))*2/3;"
            "r+=(20*Math.sin(y*PI)+40*Math.sin(y/3*PI))*2/3;"
            "r+=(160*Math.sin(y/12*PI)+320*Math.sin(y*PI/30))*2/3;return r;}\n"
            "function tLng(x,y){let r=300+x+2*y+0.1*x*x+0.1*x*y+0.1*Math.sqrt(Math.abs(x));"
            "r+=(20*Math.sin(6*x*PI)+20*Math.sin(2*x*PI))*2/3;"
            "r+=(20*Math.sin(x*PI)+40*Math.sin(x/3*PI))*2/3;"
            "r+=(150*Math.sin(x/12*PI)+300*Math.sin(x/30*PI))*2/3;return r;}\n"
            "function wgs2gcj(lng,lat){if(oc(lng,lat))return[lng,lat];"
            "let dLat=tLat(lng-105,lat-35),dLng=tLng(lng-105,lat-35);"
            "const rLat=lat*PI/180;let m=1-EE*Math.sin(rLat)**2,sq=Math.sqrt(m);"
            "dLat=(dLat*180)/((A*(1-EE))/(m*sq)*PI);dLng=(dLng*180)/(A/sq*Math.cos(rLat)*PI);"
            "return[lng+dLng,lat+dLat];}"
        )
    else:
        print(__doc__)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
