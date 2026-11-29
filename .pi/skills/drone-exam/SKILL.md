---
name: drone-exam
description: 无人机取证答题：大疆飞行记录（DJIFlightRecord_*.txt）、航拍照片的 EXIF/XMP、视频 SRT 字幕里的遥测、DAT 黑匣子、航线任务 KMZ、ArduPilot/PX4 日志。题目问"飞了几次""起飞时间/起飞点/返航点/降落点坐标""最大高度、最远距离、里程、时长""机型、飞机/电池/遥控器序列号、App 版本、账号""某一刻飞机在哪""照片在哪拍的、多高拍的""在什么地方飞的（地名）"时使用。也管坐标反查地名、WGS-84/GCJ-02/BD-09 换算（geo）。
---

# 无人机取证

工具：`python tools/drone.py`（一次看全，只读、不联网）、`geo`（离线地名和坐标系换算）、`tools/datcon/DatCon.cmd`（DAT 转 CSV，图形界面，只能人点）。

## 开局三步

```bash
cs DJIFlightRecord 飞行记录 无人机            # 先搜：prep/casemap 已自动跑过 drone auto，结果在 case/<编号>/drone/
cat case/<编号>/drone/summary.md             # 每次飞行一段：时间、起飞点、Home 点、最远最高、机型和各个 SN、告警；照片、字幕、DAT 各一节
python tools/drone.py scan <编号>            # 地图里没有“无人机”一行时：只列 files.tsv 里有什么（1–3 秒），确认是不是真没有
```
- 没跑过或检材是后来加的：`python tools/drone.py auto <编号>`（按 files.tsv 找，镜像里的命中文件自动拷出来）。没有 files.tsv 的检材（手机 zip/tar 提取包、火眼挂载的分区）：`python tools/drone.py auto <编号> --src <包或目录>`。
- 手里是拷出来的单个文件或目录：`python tools/drone.py <文件或目录…> --name <编号>`（不会覆盖 auto 的结果）。
- 结果表（cs 都能搜）：`flights.tsv` 每次飞行一行；`track_<序号>.tsv` 每秒一行的轨迹；`media.tsv` 每张照片/视频一行；`srt.tsv`、`srt_<序号>.tsv` 字幕遥测；`data/` 里是完整逐帧 JSON/CSV 和 KML（很大，cs 不搜，要用时自己 grep）。

## 痕迹在哪（按名字搜最稳，实际路径以 files.tsv 为准）

| 载体 | 典型位置 | 是什么 |
|---|---|---|
| 安卓手机 · DJI GO 4（`dji.go.v4`） | `/sdcard/DJI/dji.go.v4/FlightRecord/DJIFlightRecord_*.txt`，同目录 `MCDatFlightRecords/*.DAT` | 飞行记录（主证据）；App 端 DAT |
| 安卓手机 · DJI Fly（`dji.go.v5`） | `/sdcard/Android/data/dji.go.v5/files/FlightRecord/`（老版本在 `/sdcard/DJI/dji.go.v5/`） | 同上；多半是 v13 以上，逐帧加密 |
| 安卓 · DJI GO（`dji.pilot`）、Pilot（`dji.pilot.pad`）、Pilot 2 | 各自目录下的 `FlightRecord/` | 同上 |
| iPhone | 大疆 App 沙盒的 `Documents/FlightRecords/`（包名 `com.dji.*`，看 `case/<编号>/ios_apps.txt`） | 同上 |
| 飞机的 SD 卡 | `DCIM/100MEDIA/DJI_0001.JPG / .MP4 / .SRT / .DNG`、`DCIM/PANORAMA/`、`MISC/` | 照片（EXIF + XMP）、视频、字幕遥测 |
| 飞机机身存储 | DJI Assistant 2 导出的 `DJI_ASSISTANT_EXPORT_FILE_*.DAT`，拆开是 `FLYxxx.DAT` | 黑匣子 |
| 航线任务 | `…/waypoint/<id>/<id>.kmz`（里面 `wpmz/template.kml`、`waylines.wpml`） | 规划的航点、设定高度、创建/修改时间（不是实际轨迹） |
| 电脑 | 上面这些的备份；DatCon、Airdata、PhantomHelp 导出的 CSV/KML | |
| 开源飞控 | `*.tlog`（地面站电脑/平板）、`APM/LOGS/*.BIN`（飞控 SD 卡）、`*.ulg`（PX4）；`*.plan`（JSON）、`*.waypoints`、`*.param` 是文本，直接读 | |

账号、绑定设备、登录邮箱在 App 私有目录（`data/data/dji.go.v4|v5/` 的 databases、shared_prefs）：火眼解析了就用 `case/火眼`，否则 `python tools/sqlq.py --scan <目录> --find <SN 或邮箱片段>`。

## 题型 → 看哪里

| 题目问 | 看 summary.md 的哪一行 | 口径 |
|---|---|---|
| 飞了几次、第一次/最后一次、某天有没有飞 | “大疆飞行记录一览”表（按开始时间排） | 一个 txt = App 记的一次飞行（连上飞机到断开）。问“起降几次”看逐帧里离地/落地 |
| 起飞时间 | 记录头“开始时间”；逐帧“离地” | 记录里是 UTC，已换北京时间。开始时间 = App 开始记录，离地时间晚几秒到几十秒，题干问哪个答哪个，另一个写口径 |
| 起飞点 / 返航点 / 降落点 | 记录头“起飞点”；“Home 点”（标【起飞时的 Home 点】的那个）；“末个定位” | WGS-84。Home 点变过时两个都列 |
| 最大高度、最远距离、里程、时长、最大速度 | 记录头一行 + 逐帧各一行 | 两个出处都列，答案行用题干点名的那个；没点名用记录头（取证软件的飞行概要显示的就是它） |
| 机型、飞机 SN、相机/遥控器/电池 SN、App 版本、账号 | “机型”“序列号”“账号标识”行；照片 `media.tsv` 的 飞机SN、相机SN 列 | 机型以记录头为准（逐帧里的机型代码有时对不上）。飞机 SN 和照片 XMP 的 DroneSerialNumber 对得上就是同一架 |
| 某一刻飞机在哪、多高、多快 | `grep "2024-05-03 14:22:31" case/<编号>/drone/track_1.tsv`，或 `python tools/drone.py <本地副本> --at "2024-05-03 14:22:31"` | 输入是北京时间；summary 里“本地副本”一行给了拷出来的路径 |
| 照片在哪拍的、多高、镜头朝哪 | `media.tsv`：纬度/经度、相对高度(XMP)、绝对高度(XMP)、云台俯仰/朝向 | EXIF 的 GPSAltitude 是海拔；“飞行高度”用 XMP 的 RelativeAltitude |
| 视频第几分几秒时在哪 | `srt_<序号>.tsv`（视频内时间 → 坐标、高度） | 视频本身没有逐帧 GPS，遥测在同名 .SRT 里 |
| 在什么地方飞的 | 各坐标后面的离线地名；`geo <纬度> <经度>` 看更细 | 记录自带的地名（city/street）是检材里的，优先；离线地名口径写“OSM 离线库” |
| 飞行模式、告警、为什么返航 | “飞行模式”“App 提示和告警” | 原文是 App 的英文提示，照抄 |
| 航线规划了几个航点、设定高度、什么时候建的 | “轨迹文件和航线任务”一节的 KMZ | 是规划值，不是实际飞到的 |

## 容易错的地方

1. **时间**：飞行记录内部是 UTC；文件名 `DJIFlightRecord_2024-05-03_[14-22-31]` 是**手机当时的本地时间**，两者之差就是手机时区（summary 里算好了）。照片 EXIF、SRT 字幕里的时间是设备本地时间、不带时区，口径里写“设备本地时间”。答题统一北京时间。
2. **坐标系**：飞行记录、照片 EXIF/XMP、SRT 都是 WGS-84。题目的选项或截图如果来自高德/腾讯（GCJ-02）或百度（BD-09），差 300–700 米：`geo conv <纬度> <经度>` 一次列出三种。问“坐标”照检材原值答；问“在哪”再反查。
3. **高度有三种**：相对起飞点（height、RelativeAltitude、SRT 的 H / rel_alt）、海拔（AbsoluteAltitude、abs_alt、GPSAltitude）、离地（vpsHeight，视觉/超声波，只在低空有）。“飞行高度”一般指相对起飞点。SRT 里只写 `[altitude: x]` 的机型含义不统一，summary 单列，不当成相对高度。
4. **经纬度顺序**：SRT 的 `GPS(…)` 多数机型是“经度, 纬度”，M300 等是“纬度, 经度”，工具已按写法分清并在备注里说明；KML 的 coordinates 是“经度,纬度,高度”。自己读原文时别想当然。
5. **格式版本 13 以上**（2020 年后的 DJI Fly 等）：逐帧记录 AES 加密，密钥在大疆服务器，离线解不了。只能读记录头（开始时间、起飞点、最大高度、里程、时长、机型、各 SN、App 版本），够答大部分题。问逐帧的（某一刻位置、最远点）改从同一次飞行的视频 SRT、照片 EXIF、DAT 里找；都没有就答记录头能给的，口径写“逐帧加密，未解”。**不要联网、不要找 API Key**（`--api-key` 只有用户明确给了才用）。
6. **Home 点会变**：开机时可能还是上一次的，离地那一下才刷新。“离 Home 最远”是按当时生效的 Home 点算的。
7. **坐标格式**：答案的小数位、度分秒写法照题干示例。`geo conv` 给出十进制度、度分、度分秒三种写法。

## 手动核对一次（复核一次就够）

```bash
python tools/drone.py <DJIFlightRecord_x.txt> --frames --every 5      # 每 5 秒一行的轨迹
python tools/drone.py <DJIFlightRecord_x.txt> --at "2024-05-03 14:22:31"
exiftool -a -G1 -s <DJI_0001.JPG> | grep -iE "gps|altitude|gimbal|serial|model|date"
geo 22.2819 114.1589            # 反查地名：行政区划、附近地标和道路
geo dist 22.2819 114.1589 22.2829 114.1599   # 两点距离和方位（题目问“离起飞点多远”时自己核一下）
geo find 维多利亚港 --near 22.28,114.16       # 地名找坐标
```
镜像里的文件先拷出来：`dx tools/fslist.py cp <镜像> "fsN:/路径" -o tmp/`（路径照抄 summary 里的原路径）。

## DAT 黑匣子（要人来转）

summary 的“DAT”一节列出了每个 DAT 和 BUILD 日期。DatCon 是图形界面，pi 不能点：
```bash
python tools/wp.py hold --q <题号> --obj "<检材>:<DAT 路径>" --kind DAT --clue "summary.md 里的 BUILD 日期和文件名时间" --need "用 tools/datcon/DatCon.cmd 转成 CSV 放到 tmp/"
```
人转完后：`python tools/drone.py tmp/FLYxxx.csv` 给首末点、最远、最高、里程（`GPS:dateTimeStamp` 是 UTC）。御 2、Air 2、Mini 以后的飞机端 DAT 内容加密，DatCon 转不了，别在这上面耗时间。

## ArduPilot / PX4

`python tools/drone.py <x.tlog | x.BIN | x.ulg>`：时间范围（北京时间）、Home 点、首末点、最大高度、飞控和机型、固件版本、状态文字，轨迹表 `mavtrack_<名>.tsv`。tlog 的时间来自地面站电脑的时钟，BIN/ulg 的绝对时间来自 GPS（没锁星的日志只有相对时间）。
