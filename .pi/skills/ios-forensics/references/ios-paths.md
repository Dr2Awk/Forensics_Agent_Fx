# iOS 提取包路径/字段详表

提取包典型顶层结构：
```
iDevice_info.txt                               设备标识与基带（最快命中）
Manifest.plist / Manifest.db                   备份清单（app/文件路径映射）；加密 BackupKeyBag → itunes-backup-password
var/
  preferences/  com.apple.wifi.known-networks.plist  SystemConfiguration/com.apple.wifi.plist
  keychains/    keychain-backup.plist          钥匙串（口令、token）
  mobile/
    Applications/<BundleID>/                    各 App 沙盒
      group.net.whatsapp.WhatsApp.shared/       WhatsApp(ChatStorage.sqlite)
      com.tencent.xin/                          微信
      com.estmob.paprika/                       Send Anywhere
      com.lenovo.anyshare/                      SHAREit
      systemgroup.com.apple.bluetooth/          蓝牙库
    Library/AddressBook/                        通讯录
    Library/CallHistoryDB/CallHistory.storedata 通话
    Library/Safari/Bookmarks.db, History.db     Safari
    Media/PhotoData/Photos.sqlite               相册
```

## 1. 设备与身份
| 要素 | 来源 |
|---|---|
| iOS 版本 | `iDevice_info.txt` → `HumanReadableProductVersionString` |
| IMEI（可能多组） | `InternationalMobileEquipmentIdentity*`（双卡/eSIM；问几组=数字段数） |
| ICCID | `IntegratedCircuitCardIdentity` |
| 蓝牙地址 | `BluetoothAddress` |
| 个人热点名 | `DeviceName`；或 `com.apple.mobilehotspot.plist` |
| Apple ID | 钥匙串 `keychain-backup.plist` 搜 `@` 邮箱/`appleid`（多为加密残留，复核） |

## 2. 无线（Wi-Fi / 蓝牙）
- 已知网络：`com.apple.wifi.known-networks.plist`，顶层 key 形如 `wifi.network.ssid.<SSID>`。"没连过的 SSID"= 选项里不在该列表的那个。
- 首次连接时间/密钥：`com.apple.wifi.plist` 或 known-networks 的时间/密钥字段；明文密码解钥匙串后可能出现。
- 蓝牙：`systemgroup.com.apple.bluetooth/Library/Database/`（或提取包 `Images/DB/`）
  - `com.apple.MobileBluetooth.ledevices.paired.db` → 表 `PairedDevices`（Uuid/Name/Address），常空。
  - `com.apple.MobileBluetooth.ledevices.other.db` → 表 `OtherDevices`，**设备名→UUID 题多命中这里**。
  - `python tools\sqlq.py <库> "SELECT Uuid,Name,Address FROM OtherDevices WHERE Name LIKE '%ELK-BLEDOM%'"`
  - 别先去 MApps.mfs / Platform.mfs 找这些。

## 3. WhatsApp（`group.net.whatsapp.WhatsApp.shared/ChatStorage.sqlite`）
先 `python tools\sqlq.py ChatStorage.sqlite --tables`。iOS 17 实测 schema（旧版可能是 ZWCHAT/ZWMESSAGE 等）：

| 要素 | 表 / 字段 |
|---|---|
| 会话/群名 | `ZWACHATSESSION`: `Z_PK`, `ZCONTACTJID`(群 @g.us 或联系人), `ZPARTNERNAME` |
| 消息/方向/时间 | `ZWAMESSAGE`: `ZFROMJID`,`ZTOJID`,`ZISFROMME`(1=发),`ZTEXT`,`ZMESSAGEDATE`(NSDate),`ZCHATSESSION` |
| 群成员/管理员 | `ZWAGROUPMEMBER`: `ZMEMBERJID`,`ZISADMIN`(1=管理员),`ZCHATSESSION` |
| 群元数据/创建者 | `ZWAGROUPINFO`: `ZCHATSESSION`,`ZCREATIONDATE`(NSDate),`ZCREATORJID`,`ZOWNERJID` |
| 联系人推送名 | `ZWAPROFILEPUSHNAME`: `ZJID`,`ZPUSHNAME` |
| 投票 | 随版本（如 `ZWAPOLLITEM`），先 `SELECT name FROM sqlite_master WHERE name LIKE '%POLL%'` |

示例（"Investors"群管理员 / 群号与建群时间）：
```sql
SELECT m.ZMEMBERJID FROM ZWAGROUPMEMBER m JOIN ZWACHATSESSION s ON m.ZCHATSESSION=s.Z_PK
WHERE s.ZPARTNERNAME LIKE '%Investors%' AND m.ZISADMIN=1;

SELECT s.ZCONTACTJID, datetime(i.ZCREATIONDATE+978307200,'unixepoch','+8 hours')
FROM ZWAGROUPINFO i JOIN ZWACHATSESSION s ON i.ZCHATSESSION=s.Z_PK
WHERE s.ZPARTNERNAME LIKE '%Investors%';
```
- WhatsApp ID：个人 `号码@s.whatsapp.net`，群 `xxxx@g.us`。
- 本号 ID：交叉 "You" 联系人 `ZCONTACTJID` 与建群最多者 `ZCREATORJID`；单看收件频率会被群消息带偏。
- 退群/已离开群：看 `ZWACHATSESSION`/成员表剩余成员。
- 社群图标 SHA256：导出图标 `bash -c 'sha256sum 图标'` 比对选项。

## 4. 文件传输（AirDrop / Send Anywhere / SHAREit）
| App | Bundle ID | 关键位置 |
|---|---|---|
| AirDrop | `com.apple.Sharing.AirDropUI` | 系统日志 / `com.apple.sharingd` 库 |
| Send Anywhere | `com.estmob.paprika` | `Library/com.estmob.sendanywhere.sdk.database.realm`、`audio.realm` |
| SHAREit | `com.lenovo.anyshare` | `Documents/.shareit/*.db`（`adcs.db`,`beyla.db`） |

要点：是否收发=传输/历史记录；设备 **ID**≠设备**名**（题问哪个交哪个，原文照抄）；方向=发/收；模式如 `SEND_DIRECTLY`/`SEND_BYCLOUD`/`SEND_BLUETOOTH`；类型看扩展名。realm 库不是 SQLite，`sqlq.py` 打不开 → 用 `python tools\strs.py <realm> --grep "deviceId|deviceName"` 粗取，或平台结果。

## 5. 相册（`var/mobile/Media/PhotoData/Photos.sqlite`，可能有 -wal）
```
python tools\sqlq.py Photos.sqlite --tables
python tools\sqlq.py Photos.sqlite "SELECT ZFILENAME,ZDATECREATED,ZLATITUDE,ZLONGITUDE FROM ZASSET LIMIT 20"
```
- 截图：`ZASSET.ZKINDSUBTYPE=10`。其它值：0 普通照片、1 全景、2 实况、100 视频、101 慢动作、102 延时、103 录屏（与 iLEAPP 的参考查询一致）。`ZKIND` 只分 0 图、1 视频。
- GIF 来源 App：`ZADDITIONALASSETATTRIBUTES` → `ZORIGINATINGAPP`。
- 跨 App 同一媒体：Photos 与 Files(`com.apple.DocumentsApp`) 按文件名比对（两边都有的同名文件，再用大小或哈希确认是同一个）。
- 原始文件名：相机类 App 可能保留原名后被改成 `IMG_xxxx`，查 `ZADDITIONALASSETATTRIBUTES`。
- GPS(WGS84)：`ZLATITUDE`/`ZLONGITUDE`；`-180` 表示无坐标，过滤掉。

## 6. Safari
- 书签数：`Bookmarks.db` `SELECT COUNT(*) FROM bookmarks WHERE type=0`（type=1 是文件夹）。
- 搜索词：`History.db` 的 `history_items.url` 里 `?q=`/`&q=` 参数（URL 解码）。
- 访问时间线：`python tools\sqlq.py History.db "SELECT datetime(v.visit_time+978307200,'unixepoch','+8 hours') AS t, i.url, v.title FROM history_visits v JOIN history_items i ON i.id=v.history_item ORDER BY v.visit_time DESC LIMIT 50"`
- "访问次数"两种口径都报：`history_items.visit_count` 和 history_visits 的行数。
- History.db 里没有不等于没访问过（无痕浏览不写这个库）：再查 Safari 容器下的 WebKit 网站数据、缓存和 Cookies。

## 7. AI 聊天（POE 等）
`ls var/mobile/Applications/ | grep -i poe`（如 `com.quora.poe`）。沙盒 `Documents/*.sqlite` 或 realm，取完整 prompt、bot（如 `gpt4_1_mini`）、用户名、时间；按时间排最早/相关记录。

## 8. 通讯录 / 备忘录 / 日历 / 应用使用
先在 leapp 的索引里找现成的表：`grep -iE "address ?book|notes|calendar|knowledgec|biome|in ?focus|app ?usage|application ?state" "<报告>/index.tsv"`。没有再回源（表名和列名是经验判断，查之前先 `--schema`）：

| 内容 | 文件 | 表和要点 |
|---|---|---|
| 通讯录 | `AddressBook.sqlitedb` | `ABPerson`(First,Last,Organization) + `ABMultiValue`(record_id, property：3 电话、4 邮箱, value) |
| 备忘录 | `NoteStore.sqlite`（新系统在 AppGroup `group.com.apple.notes` 下） | `ZICCLOUDSYNCINGOBJECT`(ZTITLE1,ZSNIPPET，修改时间列可能是 ZMODIFICATIONDATE1)；正文 `ZICNOTEDATA.ZDATA` 是 gzip 压缩的 protobuf，用 python `gzip.decompress` |
| 日历 | `Calendar.sqlitedb` | `CalendarItem`(summary,start_date,end_date,location_id，地点在 `Location` 表) |
| 应用使用 | `knowledgeC.db`（CoreDuet/Knowledge/） | `ZOBJECT`：`ZSTREAMNAME` 为 `/app/usage` 或 `/app/inFocus`，`ZVALUESTRING` 是 Bundle ID，时间用 ZSTARTDATE、ZENDDATE；只留约 4 周 |
| 已装应用 | `applicationState.db`（FrontBoard/） | `SELECT application_identifier FROM application_identifier_tab` |

时间都是 2001 纪元的秒：`datetime(x+978307200,'unixepoch','+8 hours')`。

## NSDate → GMT+8（备查）
```python
from datetime import datetime, timezone, timedelta
def nsdate_to_gmt8(ns):
    base = datetime(2001,1,1,tzinfo=timezone.utc)
    return (base + timedelta(seconds=float(ns)) + timedelta(hours=8)).strftime("%Y-%m-%d %H:%M:%S")
```
或直接 `python tools\ts.py <值>` 看"Mac/iOS 绝对时间 秒(2001)"那一行。
