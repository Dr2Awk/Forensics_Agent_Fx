# DatCon 4.3.0（大疆 DAT 黑匣子日志，人工用）

- `DatCon.cmd`：双击打开。选 `.DAT` 文件 → 选输出目录 → 勾 CSV（需要时也勾 KML、Event Log）→ **GO!**
- `ExtractDJI.cmd`：DJI Assistant 2 从机身导出的 `DJI_ASSISTANT_EXPORT_FILE_*.DAT` 是个大包，先用它拆成一个个 `FLYxxx.DAT`，再交给 DatCon。
- 自带便携 JRE（Temurin 8u512，`jre/`），不用装 Java。离线可用。

## 哪些 DAT 能转

| 来源 | 位置 | 能不能转 |
|---|---|---|
| 飞机端（机身/SD 卡），精灵 3、悟 1、M100、精灵 4/4P、御 Pro、晓 Spark、悟 2、M600 | `FLYxxx.DAT` | 能 |
| 手机 App 端（DJI GO 4 / DJI Fly） | `…/FlightRecord/MCDatFlightRecords/*.DAT` | 能（有电机、遥控杆量、事件日志；没有 txt 飞行记录全） |
| 飞机端，御 2、御 Air 2、Mini 系列、Mavic 3 以后 | `FLYxxx.DAT` | **一般不能**，内容加密，DatCon 会报错或转出空表。以 txt 飞行记录、视频 SRT、照片 EXIF/XMP 为准 |

转不转得了以 DatCon 自己的提示为准：选了文件后日志窗里报 “not a valid .DAT” 或转出来只有表头，就是不支持。

## 转出来以后

- CSV 很宽（上百列）。放回工作区后 `python tools/drone.py <那个.csv>` 给出首末点、最远点、最高、里程（经纬度列按表头认）。
- 常用列：`GPS:Long`、`GPS:Lat`、`GPS:dateTimeStamp`（UTC）、`GPS:heightMSL`、`General:relativeHeight`、`offsetTime`（开机后秒数）、
  `flyCState`、`MotorCmnd`、`RC:*`（遥控杆量）、`Battery:*`。时间戳是 **UTC**，答题换北京时间。
- Event Log（`*.log.txt`）里有固件版本、SN、告警文字。

## 注意

- DatCon 第一次启动会在用户目录建 `.datCon`（设置）、`.DatConLog`、`.DatConDir`；联网时会查一下有没有新版本（`.datCon` 里 `showNewVerAvail`），离线时没影响。
- 这是图形界面工具：pi 不能替人点。pi 看到 DAT 时会在 `case/<编号>/drone/summary.md` 里列出来并提醒用户来转。
- 来源：https://datfile.net/DatCon/downloads.html （DatCon.4.3.0.zip）；JRE：Eclipse Temurin 8u512-b09（adoptium.net）。安装包留在 `D:\pkg\drone-tools-20261121\`。
