# 高频坑复核 + 题型路由

做手机题易丢分的经验。门禁失败、高风险、冲突、统计、时间、多选、删除、平台无答案、答案接近选项、WebView 缓存、私有格式降级、备份结构误识别时读；低风险快答题别为读完整坑点库拖慢节奏。

## 平台候选常见误导（出现即把平台答案降级为线索，回原始字段闭合）
- **字段误导**：平台展示字段≠题干字段（设备名/昵称/账号/MAC/UUID/IMEI/ICCID/versionName/versionCode/BundleVersion 混用）。
- **对象误导**：平台给相似对象/最后一条/第一条/同名联系人/历史账号/缓存对象，题干限定了特定人/App/文件/日期/账号/设备。
- **口径误导**：平台数量可能是缓存数/摘要数/去重前数/访问次数/记录行数/附件副本数/恢复残留数；统计题先定口径再数。
- **时间误导**：平台时间可能来自创建/修改/发送/接收/服务器拉取/导入/后台访问/取证后联网；确认原始时间戳、单位、时区。
- **路径误导**：导出路径/检材原路径/沙盒路径/外部存储/附件缓存/文件系统真实路径别混用。
- **媒体误导**：截图/缩略图/缓存图/导出图/云同步图/原图/Live Photo 主图与伴随视频可能同列。
- **删除误导**：平台"删除"可能来自逻辑删除/恢复残留/freelist/WAL-SHM/缓存/附件残留，含义不同。
- **方向误导**：发/收、呼入/呼出、收/发、入/出、传送/接收必须回源方向字段。
- **选项误导**：候选接近某选项但单位/格式/对象/时间边界/选项字母没闭合，不直接提交。
- **无源误导**：只有自然语言摘要、无库/表/字段/文件/记录 ID，只当线索。

## 时间题
- 同时记：原始值 | 字段名 | 单位 | epoch 类型 | 是否 UTC | 换算时区 | 边界是否包含 | 平台显示值。
- 常见类型：Unix 秒/毫秒/微秒、WebKit/Chrome(1601)、Windows FILETIME、Cocoa(2001)、EXIF 本地、文件系统时间。用 `python tools\ts.py` 换算。
- UTC+0/UTC+8/GMT+8 别混；"最后使用"区分主动操作/服务器拉取/数据库修改/后台运行/取证后联网。
- 范围统计明确起止边界是否包含，避免平台本地时区显示、SQL 按 UTC 过滤错一日。

## 统计题
- 先定口径：时间边界、方向、联系人、群组、是否含删除/缓存/重复、按行数还是访问次数。
- 导出图/原生相册图/缓存图可能重复，照片数先去重或说明是否含副本。平台"缓存数"≠真实关注/收发数。
- 至少备注里保留 `WHERE`/`DISTINCT` 键/是否含删除缓存缩略图副本/时间边界/对象范围/方向/记录类型。不许心算。

## 联系人与聊天
- 昵称/群名/头像不能单独证明对象，用 wxid/JID/手机号/会话 id/群 id/消息字段交叉。
- 群主≠创建者；创建者可能藏在旧格式群 ID 或原始表里。
- 多选题真值表：选项字母 | 原文 | 证据 | 判定(真/假/无证据/题干歧义)；必须同时验"选中为真"和"未选为假或无证据"。注意否定问法（不正确的/未发生的/不属于的）：先给每项真值，再按问法反选。
- 解释型单选（"哪个陈述正确解释…"）同样逐项列真值表。每项的证据要来自**直接记录这件事的字段**，帧率、大小、时长、编号间隔这类旁证只能辅助。"改名/删除/上传/隐藏/编辑后另存"类选项要有正面记录（旧文件名字段、删除表、传输日志、编辑记录）才判真；没找到就判"无证据"，不能因为其他项被排除就默认选它。
- "当时用的是哪个 X"：取那条消息或事件记录**自己引用**的对象（消息的 bot/author/device 字段），不取会话、账号、App 的当前设置；同一条记录里的"推荐操作/followup/对比"按钮引用的对象不是当时用的。

## 媒体与截图
- 截图/缓存图/通知栏常是关键证据，不能只查数据库；截图通常无真实拍摄 EXIF，不能回答真实拍摄设备/GPS。
- Live Photo 看主图 + 伴随视频字段，不只看 `.HEIC`。导出图/缩略图/原图按 hash/尺寸/EXIF/asset id/路径区分。
- 视频类型（普通/慢动作/延时/录屏）直接看 iOS `ZASSET.ZKINDSUBTYPE`（100/101/102/103）。帧率判断不了：延时摄影成片按 30fps 播放，慢动作常 120/240fps 但也可能被导出改过。相册文件编号断号时，先查 ZASSET 里断号前后几条的类型（ZKINDSUBTYPE）、ZFILENAME、原始文件名（ZADDITIONALASSETATTRIBUTES.ZORIGINALFILENAME）和最近删除记录，再判断是"拍摄方式不同""删了"还是"改名"。
- `DCIM/.thumbnails` 里有缩略图而原图不在，只能证明"曾经有过这张图"，写进口径。镜像里的已删图片先用 TSK 的 `fls -r -d -p` 加 `icat`（见 e01-image，能带出文件名和时间）；文件记录也没了才雕刻：`kali foremost -t jpg,png -i <raw镜像> -o tmp/fm` 或 `kali photorec`（E01 先 `kali --ewf x.E01` 只读挂成 raw）。雕出来的没有原文件名和时间，写进口径。

## 容器与备份识别
- 压缩包/`.bin`/`.zip` 不等于固定取证模式，先判目录结构和系统痕迹。
- 被识别为 iTunes 备份且要求密码时，仍检查是否其实是 iPhone 文件集合，必要时按文件夹检材处理。
- 加密备份口令走 itunes-backup-password：只拿材料里找到的或用户给的口令按标准 BackupKeyBag 核对（`verify`），不猜、不爆破，**禁止**手写伪校验后交"备选猜密码"。Office/ZIP/PDF 同理，走 office-password。找不到口令就答"需要口令，未解"，用 `python tools/wp.py hold` 登记给人处理，转下一题。

## 账号出处
- 健康/运动机主账号：先平台"运动健康/*运动/机主账号"节点，再回源目标包 prefs/MMKV。旁路同源账号 App 只交叉印证，平台已解析时不当唯一出处。
- 不得把未解出的 MMKV 二进制或空 `shared_prefs` 当成"该 App 无账号"。

## 设备标识
- App 层 `deviceId`/pushId/androidId ≠ 硬件 IMEI。IMEI 应 15 位数字，可 Luhn 校验排伪值。ICCID/IMEI/MEID/序列号按题面输出纯数字或完整串。

## Wi-Fi / 热点 / 位置
- APN、蜂窝网络、个人热点、Wi-Fi 接入点不是同一概念。热点名/密码来自系统热点配置；连接过的 Wi-Fi 来自 Wi-Fi 配置。Wi-Fi 地理位置可能只在原始 plist/配置，不在平台 Wi-Fi 列表。

## 智能家居 / IoT
- 平台易漏房间/设备/did/事件，回源 XML/MMKV/JSON。XML 内可能嵌转义 JSON，先反转义再结构化。事件数区分 App 日志/设备事件/通知/平台统计口径。

## 钱包与交易
- 账户数按唯一地址；token/网络/链/联系人不是账户。失败原因优先原始错误字段。交易时间戳可能毫秒，换算后再匹配选项。

## 删除与残缺数据
- 先查平台删除项，再 WAL/SHM、旧库、freelist、残留附件、缓存。"残缺数据"可能在附件传输/字幕/缓存/导出目录/其它检材，跨检材验证。输出说明删除标记/恢复来源/消息类型/是否缓存残留。

---

# 题型路由表
平台无答案、App 专项、问法不熟时，先按此表选高概率证据路径，再回检材验证。**只用于选路径和防错，不得凭经验/旧题回忆具体答案。** 方法来源为公开的美亚杯手机题解（XD Forensics Wiki，离线环境不可访问，仅作方法出处）。

| 题型 | 典型问法 | 首选证据 | 备用证据 | 关键字段/表 | 防错点 |
|---|---|---|---|---|---|
| 设备系统/型号 | OS、Model、Build | 平台设备信息 | Android `build.prop`、iOS 设备库、`Contents.db` | `ro.build.*`、Model、ProductType | 型号代号≠显示型号；build.prop 路径随版本 |
| IMEI/ICCID/SIM | IMEI 数量、IMEI1、ICCID | 平台设备/SIM | telephony/subscriber、`Contents.db` | IMEI、ICCID、subscriber id | App `deviceId`≠硬件 IMEI；IMEI 15 位可 Luhn |
| Apple ID/iCloud | 最后登录 Apple ID、iCloud 邮箱 | 平台账号/iCloud | iOS Accounts、Preferences、iCloud 配置 | account id、email | 区分 Apple ID/iCloud 邮箱/邮件账号/浏览器账号 |
| 手机号/热点 | 最后用号码、热点名/密码 | 平台 SIM/热点 | 系统配置、Wi-Fi/热点 plist | phone、SSID、password | 热点 SSID≠连过的 Wi-Fi；密码按格式输出 |
| Wi-Fi 位置 | 哪个 Wi-Fi 有地理位置、BSSID、首连时间 | 平台 Wi-Fi | iOS `com.apple.wifi.known-networks.plist`、Android Wi-Fi 配置 | SSID、BSSID、AddedAt、lat/long | APN/热点≠Wi-Fi；`AddedAt` 需转时区 |
| WhatsApp 账号/版本/设备 | WhatsApp ID、版本、已登录设备 | 平台 WhatsApp/应用列表 | App 元数据、`DeviceAgents.sqlite` | versionName、jid、`ZWASMBDEVICEAGENT` | 账号常手机号；版本区分显示/内部 |
| WhatsApp 消息/群 | 类型、方向、时间、封存群、群创建者 | `case/<编号>/whatsapp.txt`（wa.py）、平台消息/群组 | `msgstore.db`、`ChatStorage.sqlite` | `message_type`、`ZMESSAGEDATE`、`ZISFROMME`、`ARCHIVED=1`、群 JID | 安卓/iOS 字段不同；群主≠创建者；iOS 需 Cocoa 换算 |
| WhatsApp 建群/进退群/投票/位置 | 建群时间、谁退群/被移出、几个投票、发的位置坐标 | `case/<编号>/whatsapp.txt` | ChatStorage 的群事件、ZWAGROUPMEMBERSCHANGE、ZRECEIPTINFO、ZWAMEDIAITEM | 群事件 12 的消息时间；变动 4 移出 5 退出；protobuf 8.x；ZMESSAGETYPE=5 的经纬度 | ZCREATIONDATE 可能早 1 秒；退群聊天里没提示；投票数先定口径（全部/有票/本机投/本机发起）；媒体消息的经纬度列是高宽 |
| App 安装时间/版本 | 某 App 何时安装、版本号 | `case/<编号>/ios_apps.txt`（iosapps.py）、火眼应用列表 | App 配置 plist、组容器 plist、`KeyChain.json`、安装日志；安卓 packages.xml | `ds-app-install-date`、`FBSDKSettingsInstallTimestamp`、`mc_freshinstall_time`；安卓 ft/it/ut | 目录时间=提取时间；钥匙串卸载后保留=更早一次安装、共享访问组；包名先认准（barcelona=Threads）；安卓 it 为 2009-01-01 是占位值 |
| 照片拍摄方向 | 以哪种方向拍摄、要转多少度 | 图片 EXIF | `exiftool -Orientation -n` | Orientation 1/3/6/8 | 该值是显示时要转多少，不是手机转了多少：后置摄像头竖着正拿 = 6，横拿顶端朝左 = 1、朝右 = 3，倒拿 = 8（前置可能不同）；原值、exiftool 说法、手机朝向都写进口径 |
| WeChat 账号/消息/视频号 | 微信 ID、聊天、发图、删除、关注视频号 | 平台微信 | `com.tencent.mm_preferences.xml`、`MM.sqlite`、`finder_main.db` | wxid、talker、type、`followState=1` | 昵称不单独证明；删除区分标记/残留/缓存；EnMicroMsg 加密走 android-sqlcipher |
| Telegram 验证码 | Telegram 短信、UserID | 平台短信/账号 | `Contents.db`、SMS/MMS、通知 | sender、body、code、user id | 验证发送方/应用名/接收时间 |
| 浏览器 | 搜索词、书签数、下载 | 平台浏览器 | History、Downloads、Bookmarks、WebView | title、URL query、keyword、download path | title≠URL；统计先定 URL 行数/访问次数/唯一域名 |
| Facebook 群/发图 | 建的群、发图数、上传媒体 | 平台 Facebook/社交 | `app_uploads/`、`local_media_db` | upload folders、media hash | Community；上传目录与数据库数量冲突要标口径 |
| 外卖/订单 | 餐厅、付款方式、最后使用 | 平台 App/订单 | `cart-db`、`order-db`、`pandora.db.perseus` | cart/order/payment、server fetch ts、db mtime | 最后使用≠db 修改时间 |
| 照片数量/截图/EXIF | 某日照片数、截图、坐标、相机型号 | 平台媒体 | iOS `Photos.sqlite`、Android `MediaStore`、原图 EXIF | asset id、media type、DateTimeOriginal、GPS | 拍摄≠导入≠修改时间；截图无真实拍摄信息 |
| Live Photo | 哪些是实况 | 平台媒体类型 | iOS `Photos.sqlite` | `ZUNIFORMTYPEIDENTIFIER='public.heic'`、`ZVIDEOCPDURATIONVALUE!=0` | 需主图+伴随视频共同证明 |
| 文件传输 | 传/收文件、对端设备 ID、模式 | 平台传输 | iOS Sharing/AirDrop、Send Anywhere/SHAREit 库 | device id、direction、file name、mode | 发/收/接收设备分清；问 ID 别交名称 |
| APK/RAT | 组成、权限、C2、录音/截图 | jadx 静态分析 | `AndroidManifest.xml`、`smali/`、resources | permissions、service、C2 host、MediaRecorder | 可能来自电脑检材但属移动端；无 classes.dex 查 smali；加固先 apkpack.py |
| 智能家居/米家 | 家庭、房间、设备、did、事件、清扫图 | 平台米家 | `home_room_manager_sp_.xml`、MMKV、`onetrack`、插件目录 | `home_room_content`、roomlist、dids | 平台漏房间/设备；XML 内嵌 JSON 需反转义 |
| 健康/运动机主账号 | 机主账号、UID、小米账号 ID | 平台"运动健康/*运动/机主账号"节点 | 目标包 `shared_prefs`/MMKV | ACCOUNT_ID、userId、uid | 先树后源；旁路 App 只印证；MMKV 别当明文 strings |
| 加密 iTunes/Finder 备份口令 | 备份密码、Manifest 加密、BackupKeyBag | 材料里找到的口令，用 itunes-backup-password 的 `verify` 核对 | 找不到就答"需要口令，未解"，`wp.py hold` 登记给人处理 | IsEncrypted、BackupKeyBag、WPKY | 禁自写伪校验；不猜、不爆破；失败禁交"备选猜密码" |
| 通知/OCR/缓存 | OCR 次数、通知、缓存证据 | 平台通知/OCR/缓存 | 通知库、OCR 记录、截图/缓存图 | app、version、timestamp、source file | 截图/通知栏/缓存常是关键证据 |
| 钱包账户/交易 | 账户数、交易时间、失败原因 | 平台钱包 | MetaMask `persist-root`、Redux state | account address、status/error、timestamp | token 不是账户；时间戳可能毫秒；失败原因取原始字段 |
| 删除/残缺 | 删除消息类型、残缺数据、恢复 | 平台删除/恢复项 | WAL/SHM、旧库、freelist、附件目录 | deleted flag、message type、media path | 区分已删/缓存/恢复残留；统计说明过滤条件 |
