"""tools/drone.py：大疆飞行记录（各版本的记录头、v13 前的逐帧）、SRT 字幕（6 种写法）、照片 XMP、DAT 识别、
ArduPilot tlog / PX4 ulg、GPX/KML/CSV、auto/scan（文件夹检材；有 WSL 时再做一块 ext4 小镜像走 fslist cpmany）。
样本在 harness/tests/data/drone/（公开样本：dji-log-parser、dji-srt-parser、pyulog 仓库里的测试文件；
没有时退到 D:/pkg/drone-tools-20261121/samples）。全程 --no-geo，地名库另由 t_geo.py 和 geo --selftest 管。
用法：python harness/tests/t_drone.py"""
import base64
import contextlib
import datetime as dt
import importlib.util
import io
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ENVPY = ROOT / "tools" / "drone-env" / "Scripts" / "python.exe"
DX = ROOT / "tools" / "dissect-env" / "Scripts" / "python.exe"
EXIFTOOL = ROOT / "tools" / "exiftool" / "exiftool.exe"
DATA = ROOT / "harness" / "tests" / "data" / "drone"
if not (DATA / "air2s.srt").is_file():
    alt = Path("D:/pkg/drone-tools-20261121/samples")
    DATA = Path(tempfile.mkdtemp(prefix="t_drone_data_"))
    for sub in ("txt", "srt", "ulg"):
        for f in (alt / sub).glob("*"):
            shutil.copy(f, DATA / f.name)
bad = 0


def ck(label, ok, detail=""):
    global bad
    bad += not ok
    print(("✓ " if ok else "✗ ") + label + ("" if ok else f"  ← {str(detail)[:700]}"))


spec = importlib.util.spec_from_file_location("drone", ROOT / "tools" / "drone.py")
drone = importlib.util.module_from_spec(spec)
spec.loader.exec_module(drone)
drone.USE_GEO = False


def run(*argv):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = drone.main([str(a) for a in argv])
    return rc, buf.getvalue()


JPEG = base64.b64decode(
    "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDABsSFBcUERsXFhceHBsgKEIrKCUlKFE6PTBCYFVlZF9VXVtqeJmBanGQc1tdhbWGkJ6jq62rZ4C8ybqmx5moq6T/"
    "wAALCAAIAAgBAREA/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEI"
    "I0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ip"
    "qrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/9oACAEBAAA/ACv/2Q==")
XMP = """<?xpacket begin="\ufeff" id="W5M0MpCehiHzreSzNTczkc9d"?>
<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
<rdf:Description rdf:about="DJI Meta Data" xmlns:tiff="http://ns.adobe.com/tiff/1.0/" xmlns:drone-dji="http://www.dji.com/drone-dji/1.0/"
 tiff:Make="DJI" tiff:Model="FC3582" drone-dji:GpsLatitude="+22.2819000" drone-dji:GpsLongtitude="+114.1589000"
 drone-dji:AbsoluteAltitude="+132.51" drone-dji:RelativeAltitude="+98.70" drone-dji:GimbalPitchDegree="-45.30"
 drone-dji:GimbalYawDegree="+12.10" drone-dji:GimbalRollDegree="+0.00" drone-dji:FlightYawDegree="+10.50"
 drone-dji:DroneModel="Mini 3 Pro" drone-dji:DroneSerialNumber="1581F4XF000000000001" drone-dji:CameraSerialNumber="4LXCK00000000A"/>
</rdf:RDF></x:xmpmeta>
<?xpacket end="w"?>"""
TLOG_GEN = r"""
import struct, sys
from pymavlink.dialects.v20 import ardupilotmega as m
mav = m.MAVLink(None, srcSystem=1, srcComponent=1)
out = open(sys.argv[1], "wb")
t0 = 1714717351.0        # 2024-05-03 06:22:31 UTC
def w(msg, t):
    out.write(struct.pack(">Q", int(t * 1e6)) + msg.pack(mav))
w(m.MAVLink_heartbeat_message(m.MAV_TYPE_QUADROTOR, m.MAV_AUTOPILOT_ARDUPILOTMEGA, 0, 0, 0, 3), t0)
w(m.MAVLink_statustext_message(6, b"ArduCopter V4.3.6 (0c5e999c)"), t0)
w(m.MAVLink_home_position_message(222819000, 1141589000, 10000, 0, 0, 0, [1, 0, 0, 0], 0, 0, 0), t0 + 1)
for i in range(61):
    w(m.MAVLink_global_position_int_message(i * 1000, 222819000 + i * 1000, 1141589000 + i * 1000, 10000 + i * 1000, i * 1000, 0, 0, 0, 0), t0 + 2 + i)
out.close()
"""

TMP = Path(tempfile.mkdtemp(prefix="t_drone_", dir=str(ROOT / "tmp")))
CASES = []
try:
    # ---------------------------------------------------------------- 1. 记录头（纯 Python，所有版本）
    ck("CRC-64/Jones 校验值", drone.crc64(0, b"123456789") == 0xE9C6D914C4B8D9CA, hex(drone.crc64(0, b"123456789")))
    d3 = drone.dji_details((DATA / "DJIFlightRecord_2015-06-10_[12-38-57].txt").read_bytes())
    ck("v3 记录头：时间、起飞点、里程、飞机名、SN、机型",
       d3 and d3["version"] == 3 and d3["start"] == dt.datetime(2015, 6, 10, 16, 38, 57, 100000)
       and abs(d3["lat"] - 28.745827) < 1e-5 and abs(d3["lon"] + 81.528705) < 1e-5 and abs(d3["total_distance"] - 165.9) < 0.1
       and abs(d3["total_time"] - 244.8) < 0.1 and abs(d3["max_height"] - 5.9) < 0.05 and d3["aircraft_name"] == "DeVore Design P3P 1"
       and d3["aircraft_sn"] == "03Z0055908" and d3["product_name"] == "Phantom 3 Pro" and d3["platform_name"] == "Android"
       and d3["app_version"] == "1.1.0" and d3["area"] == "Florida" and d3["city"] == "Orange County", d3)
    d8 = drone.dji_details((DATA / "DJIFlightRecord_2017-09-21_[15-37-52].txt").read_bytes())
    ck("v8 记录头：16 位 SN、电池 SN、账号标识、iOS",
       d8 and d8["version"] == 8 and d8["aircraft_sn"] == "07JDDBJ001003X" and d8["battery_sn"] == "082AD5L03101LH"
       and d8["user_id"] == "2a01846f08b5726f" and d8["platform_name"] == "iOS" and d8["product_name"] == "Phantom 4 Pro"
       and d8["activation"] == dt.datetime(2017, 5, 13, 16, 52, 33), d8)
    d14 = drone.dji_details((DATA / "DJIFlightRecord_2024-09-01_[14-55-49].txt").read_bytes())
    ck("v14（逐帧加密）记录头照样读出：时间、坐标、四个 SN、机型、App",
       d14 and d14["version"] == 14 and d14["encrypted"] and d14["start"].replace(microsecond=0) == dt.datetime(2024, 9, 1, 12, 55, 49)
       and abs(d14["lat"] - 45.471867) < 1e-5 and abs(d14["lon"] - 16.385342) < 1e-5 and d14["aircraft_sn"] == "1581F6Z9C23CP003"
       and d14["camera_sn"] == "6TVQLBJ0M209BS" and d14["rc_sn"] == "6ZDZLBG007008Z" and d14["battery_sn"] == "7BVPLBVDA104J3"
       and d14["product_name"] == "Mini 4 Pro" and d14["department"] == "DJI Fly" and d14["app_version"] == "1.13.10"
       and abs(d14["max_height"] - 55.0) < 0.05, d14)
    ck("普通文本不当成飞行记录", drone.dji_details(b"hello world, this is a readme\n" * 40) is None)
    ck("文件名时间", drone.filename_time("DJIFlightRecord_2024-09-01_[14-55-49].txt") == dt.datetime(2024, 9, 1, 14, 55, 49))

    # ---------------------------------------------------------------- 2. 整体跑一遍飞行记录
    out1 = TMP / "o1"
    rc, txt = run(DATA / "DJIFlightRecord_2015-06-10_[12-38-57].txt", DATA / "DJIFlightRecord_2017-09-21_[15-37-52].txt",
                  DATA / "DJIFlightRecord_2024-09-01_[14-55-49].txt", "--no-geo", "--out", out1)
    ck("三个记录都认出，v14 标只有记录头", rc == 0 and "大疆飞行记录 3 个（其中 1 个只有记录头）" in txt, txt[:500])
    ck("北京时间和 UTC 都写", "2015-06-11 00:38:57（北京时间）= UTC 2015-06-10 16:38:57" in txt, txt[1500:2600])
    ck("文件名时间差出手机时区（UTC-4、UTC+2）", "手机当时设的时区是 UTC-4" in txt and "手机当时设的时区是 UTC+2" in txt)
    ck("记录自带地名照列", "area=Florida；city=Orange County" in txt)
    ck("v3 逐帧：帧数、最大高度、电量", "逐帧（2246 帧" in txt and "最大相对高度：5.9 米" in txt and "电量：开始 85%，结束 71%" in txt)
    ck("Home 点变过时两个都列并说明", "Home 点 1：28.745934, -81.528368" in txt and "Home 点 2：28.745827, -81.528705" in txt and "返航点" in txt)
    ck("v14 说明为什么没有逐帧", "逐帧：没有（格式版本 13 以上" in txt)
    ck("flights.tsv 三行 + 表头，track_1/2 有、track_3 没有",
       len((out1 / "flights.tsv").read_text(encoding="utf-8").splitlines()) == 4 and (out1 / "track_1.tsv").is_file()
       and (out1 / "track_2.tsv").is_file() and not (out1 / "track_3.tsv").exists(), sorted(x.name for x in out1.iterdir()))
    tr = (out1 / "track_1.tsv").read_text(encoding="utf-8").splitlines()
    ck("track 每秒一行（245 秒左右）", 240 <= len(tr) - 1 <= 250 and tr[0].startswith("时间(北京时间)\tUTC\t纬度"), (len(tr), tr[:2]))
    ck("完整逐帧和 KML 在 data/（cs 不索引这个目录名）", any((out1 / "data").glob("*.json")) and any((out1 / "data").glob("*.kml")))
    rc, txt = run(DATA / "DJIFlightRecord_2015-06-10_[12-38-57].txt", "--no-geo", "--out", TMP / "o1b", "--at", "2015-06-11 00:41:24")
    ck("--at 北京时间查那一刻：高度、坐标、和所问时刻差多少", rc == 0 and "相对高度m\t5.7" in txt and "纬度\t28.7460681" in txt
       and "和所问时刻差 +0.020 秒" in txt, txt)
    rc, txt = run(DATA / "DJIFlightRecord_2015-06-10_[12-38-57].txt", "--no-geo", "--out", TMP / "o1b", "--at", "2020-01-01 00:00:00")
    ck("--at 不在范围内时说明", "不在记录范围内" in txt, txt[:300])
    rc, txt = run(DATA / "DJIFlightRecord_2015-06-10_[12-38-57].txt", "--no-geo", "--out", TMP / "o1b", "--frames", "--every", "30")
    ck("--frames --every 30 约 9 行", rc == 0 and 8 <= len(txt.strip().splitlines()) - 1 <= 10, txt[:400])
    rc, txt = run(DATA / "DJIFlightRecord_2024-09-01_[14-55-49].txt", "--no-geo", "--out", TMP / "o1b", "--frames")
    ck("加密记录 --frames 说明原因而不是报错", rc == 1 and "没有逐帧数据" in txt, txt)
    rc, txt = run(DATA / "DJIFlightRecord_2015-06-10_[12-38-57].txt", "--no-geo", "--out", TMP / "o1c", "--tz", "-4")
    ck("--tz -4 换显示时区", "2015-06-10 12:38:57（UTC-4）" in txt, txt[1200:2200])

    # ---------------------------------------------------------------- 3. SRT 的几种写法
    def srt(name):
        return drone.do_srt(DATA / name, name)

    r = srt("air2s.srt")
    ck("Air 2S：[latitude: ] [longitude: ] [altitude: ]，带日期", r and abs(r["first"]["lat"] - 41.424724) < 1e-6
       and abs(r["first"]["lon"] - 2.234156) < 1e-6 and r["first_t"] == dt.datetime(2022, 8, 7, 13, 40, 40, 774000)
       and r["max_alt"] is not None and r["max_abs"] is None, r and (r["first"], r["first_t"]))
    r = srt("mavic_2_style.SRT")
    ck("御 2：longtitude 拼写照认并注明", r and abs(r["first"]["lat"] + 20.2533) < 1e-6 and abs(r["first"]["lon"] - 149.0251) < 1e-6
       and any("longtitude" in n for n in r["notes"]), r and r["first"])
    r = srt("mavic_pro.SRT")
    ck("御 Pro：GPS(经度,纬度,卫星数) + HOME + BAROMETER", r and abs(r["first"]["lat"] + 20.2533) < 1e-6
       and abs(r["first"]["lon"] - 149.0251) < 1e-6 and r["home"] and abs(r["home"][0] + 20.2532) < 1e-6
       and abs(r["max_rel"] - 118.7) < 0.05 and r["first_t"] == dt.datetime(2017, 8, 5, 14, 11, 51), r and (r["first"], r["home"]))
    r = srt("old_format.SRT")
    ck("老写法：Hb/Hs、日期 2017.8.5", r and r["first_t"] == dt.datetime(2017, 8, 5, 14, 11, 51) and abs(r["max_rel"] - 118.7) < 0.05,
       r and (r["first_t"], r["max_rel"]))
    r = srt("mavic_mini.SRT")
    ck("Mini：F/2.8 … GPS (经度, 纬度, 卫星数), D, H", r and abs(r["first"]["lat"] - 48.0771) < 1e-6 and abs(r["first"]["lon"] + 121.7458) < 1e-6
       and abs(r["max_rel"] - 201.0) < 0.5 and abs(r["max_d"] - 305.7) < 0.5 and r["first_t"] is None, r and r["first"])
    r = srt("matrice_300.srt")
    ck("M300：GPS(纬度,经度,高度M) 顺序相反", r and abs(r["first"]["lat"] - 36.6146) < 1e-6 and abs(r["first"]["lon"] + 6.1120) < 1e-6
       and any("纬度,经度,高度" in n for n in r["notes"]), r and r["first"])
    r = srt("p4_rtk.SRT")
    ck("P4 RTK：HOME (经度, 纬度, 高度m)", r and r["home"] and abs(r["home"][0] + 34.232707) < 1e-6 and abs(r["home"][1] + 58.847509) < 1e-6,
       r and r["home"])
    r = srt("mavic_air.SRT")
    ck("御 Air：没有定位的 SRT 也收，定位数 0", r and r["gps_n"] == 0 and r["first_t"] is not None, r and r["gps_n"])
    pts, _ = drone.parse_srt("1\n00:00:00,000 --> 00:00:00,033\n<font size=\"28\">FrameCnt: 1, DiffTime: 33ms\n2023-07-08 10:11:12.345\n"
                             "[iso: 100] [latitude: 22.281900] [longitude: 114.158900] [rel_alt: 98.700 abs_alt: 132.510] </font>\n")
    ck("Mavic 3 / Mini 3：[rel_alt: abs_alt:] 一对括号两个量", len(pts) == 1 and pts[0]["rel"] == 98.7 and pts[0]["abs"] == 132.51
       and pts[0]["t"] == dt.datetime(2023, 7, 8, 10, 11, 12, 345000), pts)

    # ---------------------------------------------------------------- 4. 照片、轨迹文件、DAT、日志
    ev = TMP / "ev"
    dcim = ev / "DCIM" / "100MEDIA"
    dcim.mkdir(parents=True)
    (dcim / "DJI_0001.JPG").write_bytes(JPEG)
    (ev / "IMG_phone.jpg").write_bytes(JPEG)
    (ev / "nogps.jpg").write_bytes(JPEG)
    (TMP / "dji.xmp").write_text(XMP, encoding="utf-8")
    subprocess.run([str(EXIFTOOL), "-q", "-overwrite_original", "-Make=DJI", "-Model=FC3582", "-DateTimeOriginal=2024:05:03 14:22:31",
                    "-GPSLatitude=22.2819", "-GPSLatitudeRef=N", "-GPSLongitude=114.1589", "-GPSLongitudeRef=E", "-GPSAltitude=132.5",
                    f"-xmp<={TMP / 'dji.xmp'}", str(dcim / "DJI_0001.JPG")], capture_output=True)
    subprocess.run([str(EXIFTOOL), "-q", "-overwrite_original", "-Make=Apple", "-Model=iPhone 13", "-GPSLatitude=22.30", "-GPSLatitudeRef=N",
                    "-GPSLongitude=114.17", "-GPSLongitudeRef=E", str(ev / "IMG_phone.jpg")], capture_output=True)
    (ev / "track.gpx").write_text('<?xml version="1.0"?><gpx><trk><trkseg>'
                                  '<trkpt lon="114.1589" lat="22.2819"><ele>10.0</ele><time>2024-05-03T06:22:31Z</time></trkpt>'
                                  '<trkpt lat="22.2829" lon="114.1599"><ele>60.5</ele><time>2024-05-03T06:23:31Z</time></trkpt>'
                                  '</trkseg></trk></gpx>', encoding="utf-8")
    (ev / "flight.kml").write_text("<kml><Placemark><LineString><coordinates>\n114.1589,22.2819,10 114.1599,22.2829,60.5\n"
                                   "</coordinates></LineString></Placemark></kml>", encoding="utf-8")
    fr = ev / "DJI" / "dji.go.v4" / "FlightRecord"
    fr.mkdir(parents=True)
    shutil.copy(DATA / "DJIFlightRecord_2017-09-21_[15-37-52].txt", fr)
    shutil.copy(DATA / "DJIFlightRecord_2024-09-01_[14-55-49].txt", fr)
    (fr / "readme.txt").write_text("not a flight record\n" * 40, encoding="utf-8")
    mc = fr / "MCDatFlightRecords"
    mc.mkdir()
    (mc / "2017-09-21_15-37-50_FLY012.DAT").write_bytes(b"\0" * 16 + b"BUILD 2017-06-14 10:35:04" + b"\0" * 300)
    shutil.copy(DATA / "mavic_pro.SRT", dcim / "DJI_0002.SRT")
    subprocess.run([str(ENVPY), "-I", "-c", TLOG_GEN, str(ev / "flight.tlog")], capture_output=True)
    shutil.copy(DATA / "sample_log_small.ulg", ev / "log_small.ulg")
    out2 = TMP / "o2"
    rc, txt = run(ev, "--no-geo", "--out", out2)
    ck("目录里各类都认出", rc == 0 and "大疆飞行记录 2 个（其中 1 个只有记录头）；航拍照片/视频 1 个；SRT 字幕 1 个；DAT 1 个；"
       "ArduPilot/PX4 日志 2 个；轨迹文件 2 个；另有带 GPS 的普通照片/视频 1 个" in txt, txt[:600])
    ck("readme.txt 不当成飞行记录", "readme.txt" not in txt)
    med = (out2 / "media.tsv").read_text(encoding="utf-8").splitlines()
    row = dict(zip(med[0].split("\t"), med[1].split("\t")))
    ck("照片 XMP：相对/绝对高度、云台、飞机 SN、相机 SN、机型", row.get("文件名") == "DJI_0001.JPG" and row.get("是否无人机拍摄") == "是"
       and row.get("相对高度米(XMP)") == "98.70" and row.get("绝对高度米(XMP)") == "132.51" and row.get("云台俯仰") == "-45.3"
       and row.get("飞机SN") == "1581F4XF000000000001" and row.get("相机SN") == "4LXCK00000000A" and row.get("机型(XMP)") == "Mini 3 Pro"
       and row.get("拍摄时间(设备本地)") == "2024-05-03 14:22:31" and row.get("纬度") == "22.2819000", row)
    ck("普通手机照片列在后面并标“否”，没 GPS 的不列", len(med) == 3 and "IMG_phone.jpg\t" in med[2] and "\t否\t" in med[2], med[2:])
    ck("DAT 认出并指到 DatCon", "FLY012.DAT" in txt and "BUILD：2017-06-14 10:35:04" in txt and "DatCon" in txt)
    ck("GPX 属性顺序不限，ele 读到", "### track.gpx" in txt and "高度列最大 60.5" in txt.split("### track.gpx")[1][:600], txt.split("### track.gpx")[-1][:500])
    ck("KML 经度在前", "### flight.kml" in txt and "首点：22.281900, 114.158900" in txt.split("### flight.kml")[1][:400])
    seg = txt.split("### flight.tlog")[-1][:1200]
    ck("tlog：时间（北京时间）、Home、相对高度 60、机型和固件", "2024-05-03 14:22:31 — 2024-05-03 14:23:33（北京时间" in seg
       and "Home 点：22.281900, 114.158900" in seg and "最大相对高度 60.0 米" in seg and "QUADROTOR" in seg and "ArduCopter V4.3.6" in seg, seg)
    ck("tlog 轨迹表（每秒一点，北京时间）", (out2 / "mavtrack_flight.tlog.tsv").is_file()
       and "2024-05-03 14:22:33\t2024-05-03 06:22:33" in (out2 / "mavtrack_flight.tlog.tsv").read_text(encoding="utf-8"),
       sorted(x.name for x in out2.iterdir()))
    seg = txt.split("### log_small.ulg")[-1][:900]
    ck("PX4 ulg：时间来自 GPS、定位、硬件", "PX4 ULog" in seg and "2021-04-21 14:30:58" in seg and "63.417062, 10.408215" in seg
       and "CUBEPILOT_CUBEORANGE" in seg, seg)

    # ---------------------------------------------------------------- 5. scan / auto（文件夹检材）
    eid = "_t_drone"
    cdir = drone.CASE / eid
    CASES.append(cdir)
    cdir.mkdir(parents=True, exist_ok=True)
    lines = [f"# 文件清单（fslist.py，测试）来源：{ev}", "# fs0 = 文件夹", "fs\t路径\t类型\t大小\t修改\t访问\t变更\t创建"]
    for p in sorted(ev.rglob("*")):
        rel = "/" + p.relative_to(ev).as_posix()
        lines.append(f"fs0\t{rel}\t{'d' if p.is_dir() else 'f'}\t{0 if p.is_dir() else p.stat().st_size}\t\t\t\t")
    lines.append("fs0\t/data/data/dji.go.v5/shared_prefs/x.xml\tf\t10\t\t\t\t")
    (cdir / "files.tsv").write_text("\n".join(lines) + "\n", encoding="utf-8")
    rc, txt = run("scan", eid)
    ck("scan：各类计数和 App 目录（按文件名，FlightRecord 目录下的 txt 都先算上）", rc == 0 and "大疆飞行记录 txt：3 个" in txt
       and "DAT 黑匣子：1 个" in txt and "视频 SRT 字幕：1 个" in txt and "DJI GO 4" in txt and "DJI Fly" in txt, txt)
    rc, txt = run("auto", eid, "--no-geo", "--quiet")
    summ = (cdir / "drone" / "summary.md").read_text(encoding="utf-8") if (cdir / "drone" / "summary.md").is_file() else ""
    ck("auto：一行摘要 + case/<编号>/drone/summary.md", rc == 0 and txt.startswith("无人机：大疆飞行记录 2 个") and "summary.md" in txt
       and "## 检材里和无人机有关的 App、目录" in summ and "fs0:/DJI/dji.go.v4/FlightRecord/DJIFlightRecord_2017-09-21_[15-37-52].txt" in summ, txt)
    ck("auto：原路径写 fsN:/…（cs 搜到后能直接拿去 fslist）", "fs0:/DCIM/100MEDIA/DJI_0001.JPG" in (cdir / "drone" / "media.tsv").read_text(encoding="utf-8"))
    rc, txt = run("auto", "_t_drone_nope", "--quiet")
    ck("auto：没有 files.tsv 时说明", rc == 2 and "files.tsv 不存在" in txt, txt)
    cdir2 = drone.CASE / "_t_drone_empty"
    CASES.append(cdir2)
    cdir2.mkdir(parents=True, exist_ok=True)
    (cdir2 / "files.tsv").write_text(f"# 文件清单 来源：{ev}\nfs\t路径\t类型\t大小\nfs0\t/a/b.txt\tf\t3\nfs0\t/note.srt.bak\tf\t3\n", encoding="utf-8")
    rc, txt = run("auto", "_t_drone_empty", "--quiet")
    ck("auto：没有无人机痕迹时一行说明、不建目录", rc == 1 and "没有发现无人机痕迹" in txt and not (cdir2 / "drone").exists(), txt)

    # ---------------------------------------------------------------- 5b. auto --src：没有 files.tsv 的检材（手机 zip/tar 包、挂载目录）
    import tarfile
    import zipfile
    zp, tp = TMP / "phone.zip", TMP / "phone.tar.gz"
    with zipfile.ZipFile(zp, "w", zipfile.ZIP_DEFLATED) as z, tarfile.open(tp, "w:gz") as t:
        for p in sorted(ev.rglob("*")):
            if p.is_file():
                z.write(p, "Dump/sdcard/" + p.relative_to(ev).as_posix())
                t.add(p, "./data/media/0/" + p.relative_to(ev).as_posix())
        z.writestr("Dump/data/data/dji.go.v5/shared_prefs/x.xml", "<map/>")
    for eid_s, src, pre, tag in (("_t_drone_zip", zp, "src:/Dump/sdcard", "zip，按成员名找"),
                                 ("_t_drone_tar", tp, "src:/data/media/0", "tar，顺着读一遍"),
                                 ("_t_drone_dir", ev, "src:", "文件夹，按文件名找")):
        cd = drone.CASE / eid_s
        CASES.append(cd)
        rc, txt = run("auto", eid_s, "--src", src, "--no-geo", "--quiet")
        summ = (cd / "drone" / "summary.md").read_text(encoding="utf-8") if (cd / "drone" / "summary.md").is_file() else ""
        med = (cd / "drone" / "media.tsv").read_text(encoding="utf-8") if (cd / "drone" / "media.tsv").is_file() else ""
        ck(f"auto --src（{tag}）：不用 files.tsv 也找全，原路径带包里的路径", rc == 0 and "大疆飞行记录 2 个" in txt and "SRT 字幕 1 个" in txt
           and "航拍照片/视频 1 个" in txt and f"{pre}/DCIM/100MEDIA/DJI_0001.JPG" in med and tag in summ and "DJI GO 4" in summ
           and "手机当时设的时区是 UTC-4" in summ, txt + summ[:400])
    zsum = drone.CASE / "_t_drone_zip" / "drone" / "summary.md"
    ck("auto --src（zip）：包里别的 App 目录也提示", "DJI Fly" in zsum.read_text(encoding="utf-8"))
    import re as _re
    mloc = _re.search(r"本地副本（--at、--frames 用它）：(tmp/drone/_t_drone_zip/src/\S+2017-09-21\S+\.txt)", zsum.read_text(encoding="utf-8"))
    rc, txt = (run(ROOT / mloc.group(1), "--at", "2017-09-22 03:38:05", "--no-geo") if mloc else (9, ""))
    ck("包/镜像里的飞行记录：summary 给出拷出来的本地副本，--at 直接能用", mloc is not None and rc == 0 and "28.92340" in txt, (mloc, txt[:300]))
    m0 = zsum.stat().st_mtime_ns
    rc, txt = run(DATA / "mavic_pro.SRT", "--name", "_t_drone_zip", "--no-geo")
    ck("手动补一个文件 --name：auto 的结果不覆盖，另放 drone_<名>/", rc == 0 and zsum.stat().st_mtime_ns == m0
       and (drone.CASE / "_t_drone_zip" / "drone_mavic_pro" / "summary.md").is_file() and "case/_t_drone_zip/drone_mavic_pro/" in txt, txt[-300:])
    cd = drone.CASE / "_t_drone_two"
    CASES.append(cd)
    rc, txt = run("auto", "_t_drone_two", "--src", zp, "--src", tp, "--no-geo", "--quiet")
    fl = (cd / "drone" / "flights.tsv").read_text(encoding="utf-8") if (cd / "drone" / "flights.tsv").is_file() else ""
    ck("auto --src 给两个来源：分别标 src0、src1", rc == 0 and "大疆飞行记录 4 个" in txt and "src0:/Dump/sdcard/DJI/" in fl and "src1:/data/media/0/DJI/" in fl, txt)
    rc, txt = run("auto", "_t_drone_bad", "--src", TMP / "nope.bin", "--quiet")
    ck("auto --src 给了不认识的东西：说明、退出码 2、不建目录", rc == 2 and "没扫成" in txt and not (drone.CASE / "_t_drone_bad").exists(), txt)
    (TMP / "empty").mkdir()
    (TMP / "empty" / "a.txt").write_text("x", encoding="utf-8")
    rc, txt = run("auto", "_t_drone_none", "--src", TMP / "empty", "--quiet")
    ck("auto --src 扫过但没有无人机痕迹：退出码 1、不建目录", rc == 1 and "没有发现无人机痕迹" in txt and not (drone.CASE / "_t_drone_none").exists(), txt)

    # ---------------------------------------------------------------- 5b2. casemap：火眼挂载的分区自动找，结果进案件地图
    spec2 = importlib.util.spec_from_file_location("casemap", ROOT / "tools" / "casemap.py")
    casemap = importlib.util.module_from_spec(spec2)
    spec2.loader.exec_module(casemap)
    cm = drone.CASE / "_t_drone_cm"
    CASES.append(cm)
    mark = drone.CASE / "火眼" / "drone__t_drone_cm.log"
    had_hy = mark.parent.is_dir()
    mark.parent.mkdir(parents=True, exist_ok=True)
    cwd0 = os.getcwd()
    os.chdir(ROOT)
    try:
        notes = []
        casemap.harvest_drone([("E9", "_t_drone_cm", str(ev)), ("E9", "_t_drone_cm", str(TMP / "empty"))], notes)
        ck("casemap.harvest_drone：挂载的几个分区一起扫，结果进 case/<检材>/drone/", (cm / "drone" / "summary.md").is_file() and mark.is_file()
           and any(n.startswith("无人机：大疆飞行记录 2 个") for n in notes), notes)
        t_first = (cm / "drone" / "summary.md").stat().st_mtime_ns
        notes = []
        casemap.harvest_drone([("E9", "_t_drone_cm", str(ev))], notes)
        ck("casemap.harvest_drone：找过的不再找", not notes and (cm / "drone" / "summary.md").stat().st_mtime_ns == t_first, notes)
        blk = "\n".join(casemap.evidence_block(cm, {}))
        ck("案件地图里有无人机一行（指到 summary.md 和技能）", "- 无人机：case/_t_drone_cm/drone/summary.md（大疆飞行记录 2 个" in blk and "/skill:drone-exam" in blk, blk)
    finally:
        os.chdir(cwd0)
        mark.unlink(missing_ok=True)
        if not had_hy:
            with contextlib.suppress(OSError):
                mark.parent.rmdir()

    # ---------------------------------------------------------------- 5b3. prep：后台任务（有 files.tsv 按它找；没有时扫提取包）
    spec3 = importlib.util.spec_from_file_location("prep", ROOT / "tools" / "prep.py")
    prep = importlib.util.module_from_spec(spec3)
    spec3.loader.exec_module(prep)
    logs = []
    pz = drone.CASE / "_t_drone_prep"
    CASES.append(pz)
    pz.mkdir(parents=True, exist_ok=True)
    prep.drone_auto("_t_drone_prep", pz, logs.append, src=zp)          # 没有 files.tsv → --src zip
    prep.drone_auto("_t_drone", cdir, logs.append)                     # 有 files.tsv
    prep.drone_auto("_t_drone_empty", cdir2, logs.append, src=None)    # 有 files.tsv 但没有无人机痕迹
    rcs = {}
    for eid_j, pj, fhj in prep.DRONE_JOBS:
        try:
            pj.wait(timeout=300)
        except subprocess.TimeoutExpired:
            pj.kill()
        fhj.close()
        rcs[eid_j] = pj.returncode
    lg = {e: (drone.CASE / e / "drone.log").read_text(encoding="utf-8", errors="replace") for e in rcs}
    ck("prep.drone_auto：三块检材各起一个后台任务，日志在 case/<编号>/drone.log", rcs == {"_t_drone_prep": 0, "_t_drone": 0, "_t_drone_empty": 1}
       and len(logs) == 3, (rcs, logs, lg))
    ck("prep.drone_auto：zip 提取包（没有 files.tsv）也找到", "无人机：大疆飞行记录 2 个" in lg.get("_t_drone_prep", "")
       and (pz / "drone" / "flights.tsv").is_file(), lg.get("_t_drone_prep"))
    ck("prep.drone_auto：没有无人机痕迹的只留一行日志", lg.get("_t_drone_empty", "").strip() == "无人机：_t_drone_empty 里没有发现无人机痕迹"
       and not (cdir2 / "drone").exists(), lg.get("_t_drone_empty"))

    # ---------------------------------------------------------------- 5c. DatCon 转出来的 CSV、Home 点
    dc = TMP / "dc"
    dc.mkdir()
    (dc / "FLY012.csv").write_text(
        "Tick#,offsetTime,IMU_ATTI(0):Longitude,IMU_ATTI(0):Latitude,GPS:Long,GPS:Lat,GPS:dateTimeStamp,GPS:heightMSL,General:relativeHeight,"
        "HP:Longitude,HP:Latitude\n"
        "1,0.0,114.15891,22.28191,114.1589,22.2819,2024-05-03T06:22:31Z,10.0,0.0,114.1500,22.2800\n"
        "2,1.0,114.15991,22.28291,114.1599,22.2829,2024-05-03T06:22:32Z,70.5,60.5,114.1500,22.2800\n", encoding="utf-8")
    rc, txt = run(dc / "FLY012.csv", "--no-geo", "--out", TMP / "o3")
    ck("DatCon CSV：取 GPS: 列（不取 HP: Home 点、IMU 融合位置），高度取 relativeHeight", rc == 0 and "轨迹文件 1 个" in txt
       and "首点：22.281900, 114.158900" in txt and "高度列最大 60.5" in txt and "GPS:Lat" in txt, txt[-900:])
    head = ('<?xml version="1.0" encoding="UTF-8"?><kml xmlns="http://www.opengis.net/kml/2.2" xmlns:wpml="http://www.dji.com/wpmz/1.0.2"><Document>'
            "<wpml:author>fly</wpml:author><wpml:createTime>1714717351000</wpml:createTime><wpml:updateTime>1714717411000</wpml:updateTime>"
            "<wpml:missionConfig><wpml:finishAction>goHome</wpml:finishAction><wpml:droneInfo><wpml:droneEnumValue>77</wpml:droneEnumValue>"
            "</wpml:droneInfo></wpml:missionConfig><Folder>")
    pm = "<Placemark><Point><coordinates>\n{},{}\n</coordinates></Point><wpml:index>{}</wpml:index><wpml:{}>{}</wpml:{}></Placemark>"
    with zipfile.ZipFile(dc / "mission.kmz", "w") as z:
        z.writestr("wpmz/template.kml", head + pm.format(114.1589, 22.2819, 0, "height", 50, "height")
                   + pm.format(114.1599, 22.2829, 1, "height", 50, "height") + "</Folder></Document></kml>")
        z.writestr("wpmz/waylines.wpml", head.replace("<Folder>", "<Folder><wpml:executeHeightMode>relativeToStartPoint</wpml:executeHeightMode>")
                   + pm.format(114.1589, 22.2819, 0, "executeHeight", 80.5, "executeHeight")
                   + pm.format(114.1599, 22.2829, 1, "executeHeight", 80.5, "executeHeight") + "</Folder></Document></kml>")
    rc, txt = run(dc / "mission.kmz", "--no-geo", "--out", TMP / "o5")
    ck("大疆航线任务 KMZ（WPML）：航点不重复算、设定高度、创建时间换北京时间、结束动作", rc == 0 and "航点 2 个" in txt and "创建时间 2024-05-03 14:22:31" in txt
       and "首点：22.281900, 114.158900  航点 0" in txt and "高度列最大 80.5" in txt and "结束动作 goHome" in txt
       and "高度基准 relativeToStartPoint" in txt and "不是实际飞过的轨迹" in txt, txt[-1200:])
    ck("KMZ 按名字也认（files.tsv 里的一行）", drone.classify_name("/sdcard/Android/data/dji.go.v5/files/waypoint/A1/A1.kmz") == "track")
    rc, txt = run(DATA / "DJIFlightRecord_2017-09-21_[15-37-52].txt", "--no-geo", "--out", TMP / "o4")
    ck("Home 点变过时标出起飞时的那个，flights.tsv 也用它", "Home 点 2：28.923397, -81.936847（2017-09-22 03:37:59 起）【起飞时的 Home 点】" in txt
       and "28.923397, -81.936847" in (TMP / "o4" / "flights.tsv").read_text(encoding="utf-8").splitlines()[1], txt[2000:3200])

    # ---------------------------------------------------------------- 6. 镜像检材（WSL 做一块 ext4，小镜像走 fslist cpmany）
    img = TMP / "ev.raw"
    try:
        wsl_src = "/mnt/" + str(ev)[0].lower() + str(ev)[2:].replace("\\", "/")
        wsl_img = "/mnt/" + str(img)[0].lower() + str(img)[2:].replace("\\", "/")
        r = subprocess.run(["wsl", "-u", "root", "-e", "/usr/sbin/mkfs.ext4", "-q", "-F", "-d", wsl_src, wsl_img, "24M"],
                           capture_output=True, timeout=120)
        have_img = r.returncode == 0 and img.is_file()
    except (OSError, subprocess.TimeoutExpired):
        have_img = False
    if not have_img:
        print("· 跳过镜像检材这一段（没有 WSL 或 mkfs.ext4 -d 不成）")
    else:
        eid3 = "_t_drone_img"
        cdir3 = drone.CASE / eid3
        CASES.append(cdir3)
        r = subprocess.run([str(DX), "tools/fslist.py", str(img), "--name", eid3], cwd=str(ROOT), capture_output=True, timeout=300,
                           env=dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8"))
        ck("fslist 给小镜像列了清单", (cdir3 / "files.tsv").is_file(), r.stdout.decode("utf-8", "replace")[-400:] + r.stderr.decode("utf-8", "replace")[-400:])
        rc, txt = run("auto", eid3, "--no-geo", "--quiet")
        summ = (cdir3 / "drone" / "summary.md").read_text(encoding="utf-8") if (cdir3 / "drone" / "summary.md").is_file() else ""
        ck("镜像里的痕迹拷出来解析（文件名带时间的照样认）", rc == 0 and "大疆飞行记录 2 个" in txt and "航拍照片/视频 1 个" in txt
           and "SRT 字幕 1 个" in txt and "手机当时设的时区是 UTC-4" in summ and "1581F4XF000000000001" in summ, txt + summ[:300])
finally:
    shutil.rmtree(TMP, ignore_errors=True)
    for c in CASES:
        shutil.rmtree(c, ignore_errors=True)
        shutil.rmtree(ROOT / "tmp" / "drone" / c.name, ignore_errors=True)
    shutil.rmtree(ROOT / "tmp" / "drone" / "DJIFlightRecord_2017-09-21__15-37-52_", ignore_errors=True)   # --at 的临时结果

print("\n全部通过" if not bad else f"\n{bad} 项失败")
sys.exit(1 if bad else 0)
