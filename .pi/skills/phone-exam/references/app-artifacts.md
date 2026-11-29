# App 与系统痕迹经验库（原始回源）

沉淀手机题常见数据位置与字段，不保存具体答案。平台无答案、App 专项题、需要回源时用。原始 `.db` 用 `python tools\sqlq.py`（不知道在哪个库先 `--scan <目录> --find 值`，陌生库先 `--dump`）；加密库走 android-sqlcipher。本机**没有** QikoAgent 的 `fl_search`/结果树/`getMMKV*`，美亚手机模块也没授权，对应动作换成：平台结果用 `cs` 搜 `case/火眼/`（火眼解析结果）和 ALEAPP 报告；MMKV 二进制无专用解析，用 `python tools\strs.py <mmkv> --grep "key"` 粗取或看平台结果，**别把 MMKV 二进制当明文 strings 当唯一解**。

## 通用回源路由
- **设备标识符**：系统配置、设备信息库、备份清单、telephony/subscriber；区分 IMEI/IMEI2/MEID/ICCID/IMSI/序列号/Android ID/广告 ID/MAC/UUID。
- **App 版本**：package metadata、AndroidManifest、Info.plist；区分显示版本/内部版本、versionName/versionCode、BundleShortVersionString/BundleVersion。
- **统计题**：回原始记录表，先定时间范围、方向、对象、去重规则、是否含缓存/删除/缩略图/重复，再计数。
- **时间题**：回原始时间戳，记单位、时区、字段含义；区分创建/修改/发送/接收/导入/服务器拉取/后台访问。
- **媒体题**：原图 EXIF、媒体库、路径、hash、尺寸、asset id、缩略图关系；区分截图/缓存图/导出图/云同步图/原图。
- **聊天题**：消息表、会话表、联系人表、附件表、方向字段、WAL/SHM；用 wxid/JID/手机号/会话 id 交叉验证。
- **删除题**：删除标记、recovered 表、旧库、WAL/SHM、freelist、残留附件；说明是逻辑删除/恢复残留/缓存。

## 未知 App 通用六步
1. 确认包名/Bundle ID/版本/数据根目录，区分主容器、App Group、外部存储、导出目录。
2. 枚举 `databases`/`shared_prefs`/`files`/`cache`/`Documents`/`Library`/`Preferences`。
3. 先看 SQLite schema/表名/索引/字段，再按题干关键词、账号、时间、文件名、URL、坐标、金额搜。
4. 识别时间/方向/对象/删除标记/附件路径/状态字段，必要时查 WAL/SHM、旧库、备份副本。
5. 加密/压缩/Protobuf/MMKV/LevelDB/JSON 内嵌先做结构识别再抽字段。
6. 用文件内容、截图、通知、缓存、EXIF、系统库或其它 App 记录交叉验证，最短证据链后停。

## 备份与系统结构
- **iOS 备份**：先看 `Manifest.db`，用 `domain`/`relativePath`/`fileID` 定位真实文件；常见域 `AppDomain-<bundle>`、`AppDomainGroup-*`、`CameraRollDomain`、`HomeDomain`、`SysContainerDomain-*`。加密备份口令走 itunes-backup-password。细路径走 ios-forensics。
  - 设备信息在备份根目录的 **Info.plist**（`Device Name`、`Product Type`、`Product Version`、`Serial Number`、`IMEI`、`ICCID`、`Phone Number`、`Last Backup Date`、`Installed Applications`）；`Manifest.plist` 里是 `IsEncrypted`、`Lockdown`、`Applications`（经验判断，以实际键名为准）。plist 的日期是 UTC，+8。
  - 找文件：`python tools/sqlq.py Manifest.db "SELECT fileID,domain,relativePath FROM Files WHERE relativePath LIKE '%sms.db'"`，实际文件是 `<备份目录>/<fileID 前 2 位>/<fileID 全 40 位>`。
  - "备份里有几个 App"：`SELECT COUNT(DISTINCT domain) FROM Files WHERE domain LIKE 'AppDomain-%'`（AppDomainGroup-、AppDomainPlugin- 另算，写明口径）。
- **iOS App 容器**：主容器 `Documents`/`Library`/`Library/Preferences`/`Library/Caches`；共享数据在 App Group。
- **Android 镜像/备份**：`/data/data/<包>/`、`/data/user/<id>/<包>/`、`/sdcard/Android/data/<包>/`、`/sdcard/Android/media/<包>/`、`obb`、多用户目录；别把外部缓存当唯一原始证据。
- **跨容器映射**：同一图片/附件/库副本可能同存于私有目录、外部存储、系统媒体库、平台导出目录，按 hash/大小/时间/asset id/源路径去重。

## Android 系统库（ALEAPP 没出表时回源）
路径随版本变，文件名用 `fd` 找；表里的版本界线、表名和列名多是经验判断，先 `--schema` 或看文件头核对。

| 内容 | 路径 | 要点 |
|---|---|---|
| 版本、机型 | `system/build.prop`（vendor/、product/ 下也有） | `ro.build.version.release` 安卓版本，`.sdk` API 级别，`ro.product.model`/`brand`/`manufacturer`，`ro.build.display.id` 编译号，`ro.build.date.utc` 编译时间（Unix 秒）；`ro.serialno=unknown` 不是答案；安卓 10+ 多半没有 IMEI，只有 android_id |
| 设置、标识 | 安卓 6+：`data/system/users/0/settings_secure.xml`（android_id、bluetooth_address、bluetooth_name）、`settings_global.xml`、`settings_system.xml`；更老的系统才是 `settings.db` | 安卓 12+ 这些 XML 和 `packages.xml` 是二进制 ABX（`xxd -l4` 看到 `ABX`），grep 不出来，看 ALEAPP 的表 |
| 时区 | 属性 `persist.sys.timezone`（`data/property/persistent_properties` 或 `data/property/persist.sys.timezone`） | |
| 应用清单 | `data/system/packages.list`（纯文本：包名 uid …）、`data/system/packages.xml` | 匹配 `<package name=`，不要直接 grep `name=`（会带出权限名） |
| 短信、通话、联系人 | `com.android.providers.telephony/databases/mmssms.db`（`sms`：type 1 收 2 发）、`com.android.providers.contacts/databases/calllog.db`（`calls`：type 1 来电 2 去电 3 未接 4 语音信箱 5 拒接 6 拦截，`duration` 秒）、`contacts2.db`（`raw_contacts` + `data` + `mimetypes`） | 时间是毫秒；彩信 `pdu.date` 是秒 |
| Wi-Fi | 安卓 11+：`data/misc/apexdata/com.android.wifi/WifiConfigStore.xml`；8–10：`data/misc/wifi/WifiConfigStore.xml`；7 及以前：`data/misc/wifi/wpa_supplicant.conf` | `SSID`、`RandomizedMacAddress`（和 Pi 的租约对）、`HasEverConnected`（存过不等于连上过）、`CreationTime`（没有年份，设备本地时间）；BSSID 常为空；`WifiConfigStoreSoftAp.xml` 是本机开的热点，不是连过的网络 |
| 账号 | 安卓 7+：`data/system_ce/0/accounts_ce.db`、`data/system_de/0/accounts_de.db`；更老：`data/system/users/0/accounts.db` | `accounts`(name,type) |
| WhatsApp | `com.whatsapp/databases/msgstore.db`（应用目录里的是明文，直接 sqlq.py）、`wa.db` 的 `wa_contacts` | 外部存储上的 `.crypt14`、`.crypt15` 是加密备份 |

## 应用使用痕迹与时间线
- **Android**：`usagestats`、`packages.xml`（安装 `ft`/`it` 十六进制毫秒）、`notification`、launcher、`appops`、最近任务、系统日志，区分主动打开/后台拉取/安装升级/取证后访问。
- **iOS**：`KnowledgeC.db`、Biome、Screen Time、SpringBoard、通知、容器修改时间。KnowledgeC/Screen Time 证明使用行为，不直接等于业务事件。
- 平台无"最后使用/最近访问"答案时，按系统使用痕迹、App 原始事件、文件时间、通知时间、媒体时间交叉排序，优先交业务表或系统库共同支持的时间。

## WebView 与网页缓存
- **Android WebView**：`app_webview/Default`、`databases`、`Local Storage`、`IndexedDB`、`Session Storage`、`Service Worker/CacheStorage`、`Cookies`、`Network/Cookies`。
- **iOS WebKit**：App 容器/App Group 下 WebKit、Cookies、LocalStorage、IndexedDB、Cache、`Library/Safari`。
- Cookies/Local Storage 证明登录/状态，History/Cache 证明访问，IndexedDB/SW Cache 可能存页面业务数据；按题干区分"浏览过/登录过/下载过/内容是什么"。

## 位置与地图
- **坐标系**：WGS84/GCJ-02/BD-09；国内地图 App 常 GCJ-02/BD-09，照片 EXIF 偏 WGS84。选项接近不闭合时考虑坐标系转换。
- 地图缓存位置、搜索地点、路线点、Wi-Fi 地理位置、照片 GPS、聊天位置消息、设备实际到达不是同一概念。保留经纬字段名、坐标系判断、时间、地点名、来源。

## 私有格式与降级
- 常见：SQLCipher、MMKV、Protobuf、Realm、Binary Plist、LevelDB、压缩 JSON、Base64、轻量混淆。
- 先看文件头/magic/扩展名/字符串/schema 识别，能解就解，不能解不硬猜字段。SQLCipher/WCDB 走 android-sqlcipher。
- 拿不到 key：查平台摘要、缓存、通知、截图、附件、搜索索引、WebView 存储、导出副本、WAL/SHM、旧库、系统时间线，记录"主库不可解 + 已用降级证据"。

## iOS 专项（细节走 ios-forensics）
- Wi-Fi：`/var/preferences/com.apple.wifi.known-networks.plist` 含 SSID/BSSID/首连时间 `AddedAt`/地理位置。
- 照片：`Photos.sqlite` 看 `ZASSET`；Live Photo `ZUNIFORMTYPEIDENTIFIER='public.heic'` 且 `ZVIDEOCPDURATIONVALUE!=0`。
- Safari：History/Bookmarks/Downloads；搜索词在 URL query/title/keyword。

## WhatsApp
- 账号常是手机号/JID；版本题区分显示版本/内部版本。
- iOS 群组/消息：`group.net.whatsapp.WhatsApp.shared/ChatStorage.sqlite`；封存群 `ZWACHATSESSION.ARCHIVED=1`；已登录设备 `DeviceAgents.sqlite` 的 `ZWASMBDEVICEAGENT`；旧格式群 JID `<建群人号>-<建群Unix>@g.us`（群主≠创建者）；头像在 `Media/Profile/`（文件名含群 ID 和上传时间戳）。
- Android：`msgstore.db` 的 `message_type` 判消息类型；`ZMESSAGEDATE`(iOS, Cocoa 时间)、`ZISFROMME=1`(机主发)。

## WeChat / 微信
- 账号：`com.tencent.mm_preferences.xml`、账号库、登录缓存。
- 消息：`EnMicroMsg.db`(加密, 走 android-sqlcipher)、`MM.sqlite`、消息表、联系人表、附件目录；用 wxid/手机号/talker/会话 id 交叉确认。
- 视频号：`finder_main.db` 的 `finderContactTable3.followState=1`（平台缓存量≠关注量）。
- 删除/撤回：平台删除项、WAL/SHM、旧库、删除标记、附件残留。

## Telegram / Line / 其它 IM
- Telegram 验证码：`Contents.db`、SMS/MMS、通知，验证发送方/应用名/接收时间。
- 案情人物可能同时在 WhatsApp/Line/Telegram；题干出现别名/人名/地点时跨 App 搜。

## Facebook
- 群组可能写作 Community。Android 上传历史 `/data/com.facebook.katana/app_uploads/`；`databases/local_media_db` 辅助统计；上传目录/hash 去重/数据库记录数量可能冲突，要标口径。

## Foodpanda / 外卖
- 包名如 `com.global.foodpanda.android`；订单/购物车 `databases/` 下 `cart-db`、`order-db`；`pandora.db.perseus` 可能含服务器获取时间戳；db 修改时间可能只是后台访问/取证后联网。付款方式以购物车/订单详情为准。

## Xiaomi Home / 米家
- 账号/家庭/房间：`/data/com.xiaomi.smarthome/shared_prefs/home_room_manager_sp_.xml`，`home_room_content` 需反转义 + JSON 美化看 `homelist`/`roomlist`/`dids`。
- 设备 did：全局搜 did，常在 MMKV/JSON；事件统计 `databases/onetrack` + 通知 + 日志，标口径；插件目录 `files/plugin/install/rn/<plugin-id>/data/<did>/files/`。

## 健康 / 运动 · 机主账号
- 先平台"运动健康/健康/*运动"结果里的"机主账号/账户/USER"类节点；回源进目标包 `shared_prefs`/MMKV（MMKV 用 `strs.py` 粗取或看平台，别当明文 strings 当唯一解）。
- 旁路同账号体系 App（画报/云服务/桌面）只作交叉印证，平台已有机主账号节点时不当唯一出处。
- 加密 iTunes 备份口令走 itunes-backup-password，别现场另写校验脚本。

## MetaMask / 钱包
- 状态文件 `persist-root`、Redux/engine state。账户数按唯一地址计，不把 token/链当账户。交易时间常毫秒，换题面时区再答。失败原因读原始 `status/error`（gas/手续费不足等），不按选项近似猜。

## Send Anywhere / AirDrop / 文件传输
- 查平台传输记录、App 库、设备 ID、方向、模式、文件名。题问装置 ID 交 ID 字段原文，问名称交名称，别拿兄弟字段填答案槽。跨机异形 ID 只作交叉印证。同一文件可能同存 Files 和 Photos，比文件名/hash/大小/时间/路径。

## APK / Android RAT（静态走 jadx MCP）
- 入口：`AndroidManifest.xml`、resources、layout XML、`smali/` 或 `classes.dex`。无 `classes.dex` 时检查是否已反编译为 smali。
- 权限与能力围绕录音、截图、文件读取、C2 通信、服务/广播接收器。C2/网络在 smali/字符串/配置里搜 host/port/URL/socket/sendReq。加固先 `python tools\apkpack.py`。
