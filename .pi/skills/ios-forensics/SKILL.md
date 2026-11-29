---
name: ios-forensics
description: iPhone 文件系统级提取包（含 var/、Manifest.plist 等的 .zip/.tar）的取证答题。用于取设备标识（iOS 版本、IMEI 可能多组、ICCID、蓝牙地址、序列号、热点名）、Apple ID、Wi-Fi 历史、即时通讯（WhatsApp 账号/群组/管理员、微信 ID/视频号、QQ）、文件传输（AirDrop、Send Anywhere、SHAREit）、相册与 GPS/截图、Safari 书签与搜索词。先 cs 搜已解析的结果（火眼/iLEAPP），没有再按本技能的路径图回源原始库。整检材还没解析时优先整检材流程；加密 iTunes 备份口令走 itunes-backup-password。
---

# iOS 手机取证路径图

对 iPhone 文件系统级提取包做结构化取证。路径已在真实 iOS 17 提取包上验证；不同版本 schema 会漂移，**查库前先列表名**。

## 节奏
1. 先 `cs 关键词` 搜 `case/`：火眼解析结果（`case/火眼/`）和 iLEAPP 报告能答就答、记来源表字段。（本机美亚手机模块没授权，别调 `query_phone_*`。）不知道在哪个库：`python tools/sqlq.py --scan <目录> --find 值`。
2. 平台没有/要回源：按下方路径图只打开**题干点名模块**对应的那个文件，别一上来把每个模块都跑一遍。
3. 整检材未解析：先走整检材/平台解析，再回本技能。

## 本机工具对应（`exiftool` 已有；`sqlite3` 也有，但读库优先用 sqlq.py，它会连 -wal 一起拷）
- 整个提取包先跑 `python tools/leapp.py <检材> --name <编号>`（iLEAPP，时区已设北京时间），打印重点表；需要原始库再按下面单独取。
- 加密的 iTunes/Finder 备份（Manifest.plist 里 `IsEncrypted` 为真）：口令按 `/skill:itunes-backup-password` 在材料里找、核对，通过后 `mvt-ios decrypt-backup -p "<口令>" -d tmp/ios_dec <备份目录>` 解出明文副本，再交给 leapp.py。没有口令就 `wp.py hold` 登记。
- 解压单文件：`bash -c 'unzip -o 检材.zip "var/.../X.sqlite" -d tmp/ios'`（提取包常 200MB+，按需解单文件，别全解）。
- 查 SQLite（.sqlite/.db/.storedata 都行，自动带 -wal）：`python tools\sqlq.py <库> --dump`（每张表行数和样例，苹果时间自动换算）/ `--find 值` / `--cols` / `"SELECT ..."`。Photos.sqlite、ChatStorage.sqlite 的字段和常用 SQL 见 `phone-exam/references/sqlite-playbook.md`。
- 解析 plist、NSKeyedArchiver 归档、protobuf、gzip 套娃、库里的 BLOB 列：`python tools/blob.py <文件>`，或 `python tools/blob.py <库> <表> <列> --show 名字列 [--where "条件"] [--grep 词]`。自动一层层展开，数字像时间戳的标北京时间。别自己写解析脚本。
- 时间戳换算：`python tools\ts.py <值>`（iOS 用 Mac 绝对时间，2001 纪元）。
- 相册题（数量、截屏、实况、慢动作/延时/录屏、编辑过、隐藏、最近删除、哪个 App 存进来的、原始文件名、相机、GPS、编号断号）：先看 `case/<编号>/ios_photos.txt` 和 `ios_photos.tsv`；没有就跑 `python tools\iosphotos.py <提取目录或 Photos.sqlite>`，单条全部字段用 `--name IMG_0001`。
- WhatsApp 题（本机账号、群/社群/频道、建群时间、创建者/群主/管理员、谁被拉进来/被移出/退群、投票、通话、位置坐标、文件和哈希、封存、联系人和 LID）：先看 `case/<编号>/whatsapp.txt`，逐条在 `whatsapp_messages.tsv`、群成员在 `whatsapp_members.tsv`；没有就跑 `python tools\wa.py <提取目录>`（安卓 msgstore.db 也认）。读一个群/会话全部消息 `--chat 群名或JID片段`，一个号在哪些群、在不在 `--jid 号码片段`，全文搜 `--grep 词`。
- App 名称/版本/安装时间/最近使用：先看 `case/<编号>/ios_apps.txt`；没有就跑 `python tools\iosapps.py <提取目录> [--app 关键词]`。每个候选值都带出处（哪个 plist 的哪个键、钥匙串、安装日志），按下面“口径要点”挑。
- 图片 EXIF/GPS：`exiftool -a -G1 -s <图片>`（HEIC 也行），或优先用 Photos.sqlite 里的 ZLATITUDE/ZLONGITUDE。
- 一把梭：`python scripts\auto_answer.py <检材.zip>`（见文末）。

## 第一步永远先读 iDevice_info.txt
设备标识题（IMEI、ICCID、蓝牙、iOS 版本、热点名）约 90% 直接命中这个文件，不用开库：
```
bash -c 'unzip -p 检材.zip iDevice_info.txt'
```
关键字段：`HumanReadableProductVersionString`(iOS版本)、`InternationalMobileEquipmentIdentity*`(IMEI，**多字段=双卡/eSIM，问几组就数几个**)、`IntegratedCircuitCardIdentity`(ICCID)、`BluetoothAddress`、`DeviceName`(个人热点名常等于设备名)、`ModelNumber`、`MLBSerialNumber`。

## 模块路径图（题干点名哪个就开哪个）
详细表/字段/SQL 见 `references/ios-paths.md`。速查：

| 问法 | 先看 |
|---|---|
| iOS 版本 / IMEI 组数 / ICCID / 蓝牙 / 热点名 | `iDevice_info.txt` |
| Apple ID | `var/keychains/keychain-backup.plist`（扫明文邮箱；多为加密残留，需复核） |
| 没连过的 Wi-Fi | `var/preferences/com.apple.wifi.known-networks.plist`（选项里不在已知列表的那个） |
| Wi-Fi 首次连接时间/密钥 | `com.apple.wifi.plist` / known-networks 的时间/密钥字段；密码可能在钥匙串 |
| 蓝牙设备名→UUID | `systemgroup.com.apple.bluetooth/.../ledevices.other.db` 的 `OtherDevices`（不是 paired，也不是 MApps.mfs） |
| WhatsApp 账号/群组/管理员/建群时间/进退群/投票/位置 | `case/<编号>/whatsapp.txt`（`tools\wa.py`）；原库 `group.net.whatsapp.WhatsApp.shared/ChatStorage.sqlite`（iOS17: ZWA* 体系），字段含义见 sqlite-playbook.md |
| App 版本 / 安装时间 / 最近使用 | `case/<编号>/ios_apps.txt`（`tools\iosapps.py`）；原始：`Applications/<包名>/Library/Preferences/*.plist`、组容器 plist、`KeyChain.json`、`Manifest.plist`/`Info.plist` 的 iTunesMetadata |
| 微信 ID / 视频号 | `com.tencent.xin` 沙盒 SQLite（wxid_*） |
| 文件传输 设备ID/方向/模式 | `com.estmob.paprika`(Send Anywhere, realm) / `com.lenovo.anyshare`(SHAREit, .shareit/*.db) |
| 相册数量/截图/GPS/视频类型 | `var/mobile/Media/PhotoData/Photos.sqlite`（ZASSET）→ `python tools\iosphotos.py` |
| Safari 书签/搜索词 | `var/mobile/Library/Safari/Bookmarks.db`、`History.db` |

## 时间基准（最重要）
iOS / WhatsApp 用 **NSDate（2001-01-01 UTC 起的秒）**。换 Unix：`+978307200`。统一报 **GMT+8**，格式 `yyyy-MM-dd HH:MM:SS`。用 `python tools\ts.py <值>`（它有"Mac/iOS 绝对时间 秒(2001)"一档）；别和 Unix 秒/毫秒混。

## 口径要点（真题里栽过的，按道理记，别背值）
- **App 安装时间**：App 自己配置里的安装键（`ds-app-install-date`、`com.facebook.sdk:FBSDKSettingsInstallTimestamp`、`mc_freshinstall_time`、组容器里的 `com.<app>.app-install-date`）= 当前这次安装，卸载重装会刷新，题问“安装时间”一般取它。钥匙串条目卸载后还在，反映更早的一次安装，而且共享访问组（`<TEAMID>.platformFamily` 一类）可能是同一开发商别的 App 写的；解压出来的目录时间是提取时间，不能用。几个安装键互相不一致时（升级会刷新其中一些），看 version_history 有几个构建号，按题意取、都写进口径。
- **包名先认准**再取值：`com.burbn.instagram`=Instagram，`com.burbn.barcelona`=Threads；组容器里会混着同开发商别的 App 的键（iosapps 会标“不是本 App”）。
- **建群时间**：取建群系统提示（群事件 12）那条消息的时间；ZWAGROUPINFO.ZCREATIONDATE 可能差 1 秒。两个都写进口径。
- **位置坐标**：位置消息（ZMESSAGETYPE=5）对应 ZWAMEDIAITEM 的 ZLATITUDE/ZLONGITUDE，原值照抄（库里是 float 精度，别自己四舍五入）；图片/视频/链接等媒体消息的这两列是高/宽，不是坐标。
- **投票数**：先定口径——全部投票消息 / 有人投过的 / 本机投过的 / 本机发起的，群和频道分开数；wa.py 的投票一节都列了，口径写清楚。
- **退群**：WhatsApp 退群只通知管理员，聊天里常常没有提示；看 ZWAGROUPMEMBERSCHANGE（4 被移出、5 退出）和不再活跃的成员。
- **照片拍摄方向**：EXIF Orientation 记的是存下来的像素要怎么转才能正着看（exiftool：1 Horizontal、3 Rotate 180、6 Rotate 90 CW、8 Rotate 270 CW），不是手机转了多少。手机后置摄像头的传感器是横着装的：竖着正拿（最常见）存成 6；横拿、手机顶端朝左 = 1；横拿、顶端朝右 = 3；倒着拿 = 8（前置摄像头可能不同）。题问“以哪种方向拍摄/手机怎么拿”按这张对照表换算（6 = 竖拍、手机没转），问“要转多少度才能正常显示”才答 exiftool 的说法。选项措辞含糊时，Orientation 原值、exiftool 的说法、手机实际朝向都写进口径，按题干动词选。

## 答案保真
填空/简答必须一字不差抄检材原文：大小写、空格、符号（如 `wxid_ab12cd34ef5612` 这种下划线和数字、`someone.demo@gmail.com` 的点和全小写）。
文件传输题：设备 **ID** 和设备 **名称** 是不同字段，题问哪个交哪个，别拿兄弟字段顶替；跨机看到的异形 ID 只作交叉印证。

## 自动作答脚本
```
python scripts\auto_answer.py <检材.zip> [--out answers.json] [--md report.md]
```
纯标准库，按需解单文件（200MB+ 友好）。覆盖：设备标识（含 IMEI 组数）、Wi-Fi 已知 SSID、钥匙串 Apple ID 候选、蓝牙配对、WhatsApp（本人 ID 交叉、群组/群号/建群时间/创建者/管理员/投票数）、相册（总数/截图 ZKINDSUBTYPE=10/GPS 样本）、Safari 书签数。
- **单值确定题**（IMEI/ICCID/蓝牙/版本/书签数）直接给答案；**需比对选项的多选题**（没连过的 Wi-Fi 等）只输出事实，由你映射到选项。
- 已知弱点：钥匙串 Apple ID 常加密需进一步解；WhatsApp 本人 ID 在"You 联系人"和"建群最多者"冲突时要人工定夺（优先取两者交集）。

答完每题交 WP：`python tools\wp.py add ...`（答案/依据/口径三行）。
