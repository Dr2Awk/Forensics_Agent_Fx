# 手机 SQLite 解题手册

坑与题型路由见 `pitfalls.md`，App 路径见 `app-artifacts.md`，iOS 路径见 ios-forensics 的 `ios-paths.md`，恢复删除行走 sqlite-deep。
**加密库：用火眼的解析结果（case/火眼/），不要自己解。**

## 1. 七步流程
1. 判平台：`data/data/<包名>` = 安卓；`var/mobile/`、`Applications/<BundleID>`、`AppDomain*` = iOS。表名 Z 开头 = iOS Core Data。
2. 找库：`python tools/sqlq.py --scan <App目录>`（认文件头，不看扩展名）；不知道哪个 App：`--scan <data目录> --find <值>`。镜像里的用 `dx tools/fslist.py cp <镜像> "fs1:/…/X.db" -o tmp/`，-wal、-shm 也拷到同目录（sqlq 提示 -wal "不是普通文件"时必须补拷，否则缺最新记录）。
3. 认表：`python tools/sqlq.py <库> --tables`；Z_PRIMARYKEY/Z_METADATA/Z_MODELCACHE 是 Core Data 通用表（干扰项），0 行 = 没用过。
4. 认列：`--dump`（列+样例+时间猜测）、`--cols`（时间列的最小/最大值）、`--cols 'lat|lon'`；列名查到再写。
5. 定位：`--find <值>`（BLOB 也搜）→ 改它给的现成 SQL；题干时刻用 `python tools/ts.py --to "YYYY-MM-DD HH:MM:SS"` 换成库里的数。
6. 交叉验证：`cs <值>` 对火眼/ALEAPP；主表对附表、记录对磁盘文件；冲突以原始库为准。
7. 记依据：`库 | 表.列 | WHERE | 原始值→换算值`；留结果加 `--csv tmp/x.csv`。

## 2. 时间戳判定表
量级按 2020–2026 年；拿不准 `python tools/ts.py <值>`。

| 位数/量级 | 类型 | SQL（北京时间） |
|---|---|---|
| 9 位 6.0e8–8.2e8，常带小数 | Cocoa 秒，2001 起（iOS 的 ZDATE 等） | `datetime(x+978307200,'unixepoch','+8 hours')` |
| 10 位 1.5e9–1.8e9 | Unix 秒 | `datetime(x,'unixepoch','+8 hours')` |
| 13 位 | Unix 毫秒（安卓常见） | `datetime(x/1000,'unixepoch','+8 hours')` |
| 16 位 | Unix 微秒 | `datetime(x/1000000,'unixepoch','+8 hours')` |
| 17 位 13 开头 | WebKit/Chrome 微秒，1601 起 | `datetime(x/1000000-11644473600,'unixepoch','+8 hours')` |
| 18 位 63 开头 | .NET ticks，0001 起 | `datetime(x/10000000-62135596800,'unixepoch','+8 hours')` |
| 18 位 6–8 开头 | Cocoa 纳秒（iOS sms.db，需核实；撞 ticks 时按它） | `datetime(x/1000000000+978307200,'unixepoch','+8 hours')` |

- 反向：`strftime('%s','YYYY-MM-DD HH:MM:SS','-8 hours')` = Unix 秒，再 `-978307200` = Cocoa（strftime 当输入是 UTC，漏 `-8 hours` 差 8 小时）。
- 占位值：NULL → `x IS NOT NULL`；0 = 没设置 → `x > 0`；经纬度 -180、0 → `NOT IN (-180,0)`；Cocoa 负数 = 2001 年前的真值。
- 只写 `'+8 hours'`，不用 `'localtime'`；库里已是本地时间别再 +8（拿一条已知记录验）；题干要 UTC+0 不加，答案注明时区。
## 3. SQL 套路
- 枚举反推（类型/状态/方向/来源，不背表）：`SELECT ZMESSAGETYPE,COUNT(*) n,MAX(substr(ZTEXT,1,40)) 样本 FROM ZWAMESSAGE GROUP BY 1 ORDER BY n DESC;` 稀有值多半是考点；或看一条已知消息的值。
- 计数：COUNT(列) 不数 NULL；"多少人/群/号码"用 COUNT(DISTINCT 列)。
- 联表：安卓 `xxx_row_id` → `xxx._id`；iOS 列名即表名（ZCHATSESSION、ZMEDIAITEM…）→ 该表 Z_PK。JOIN 必写 ON（漏了 = 笛卡尔积）；列带别名前缀；右表可能缺用 LEFT JOIN；一次加一张表。跨库分两次查、手工接。
- 时间范围：换算后比串 `WHERE datetime(x+978307200,'unixepoch','+8 hours') BETWEEN '<起>' AND '<止>'`（安卓毫秒用 x/1000）；边界含不含写进口径。
- LIKE 不分大小写（仅英文），`_` 是单字符通配（`wxid_` 也中招）；精确用 `instr(列,'串')>0`。号码用 `CAST(列 AS TEXT) LIKE '%后8位%'`（躲 +852/+86，BLOB 也行）。`--find` 会搜 BLOB（UTF-8/UTF-16 字节）；手写用 `instr(列,CAST('串' AS BLOB))>0`。
- BLOB 列（iOS 的 ZMETADATA/ZPROPERTIES 等 plist、NSKeyedArchiver 归档，安卓的 protobuf、压缩 JSON）：`python tools/blob.py <库> <表> <列> --show Z_PK,ZTITLE [--where "条件"] [--grep 词]` 逐层展开，像时间戳的数字自动标北京时间；单个文件（`.plist`、无后缀缓存）`python tools/blob.py <文件>`。不要自己写 plist/protobuf 解析。
- 只看 WAL 新增：主库单独拷到 `tmp/mainonly/` 再查，与默认（含 WAL）比 COUNT(*)、MAX(主键)，多出的只在 WAL。
- 删除：`--dump` 会标空闲页、"可能删过记录"。主键自增，断号 = 中间删过：`SELECT Z_PK FROM ZWAMESSAGE WHERE Z_PK>1 AND Z_PK-1 NOT IN (SELECT Z_PK FROM ZWAMESSAGE);`（列出断号后第一条）；`Z_PRIMARYKEY.Z_MAX` > MAX(Z_PK) = 末尾删过（线索）。
- 语法题：ORDER BY 列号超列数、UNION 列数不等会报错；`'1'=1` 恒真不报错；`sys.tables` 是 SQL Server 的。正确 SQL = 列带表前缀 + 时间已换算 + IS NOT NULL。

## 4. 按 APP 速查（列名先 --cols 确认）

### iOS 相册 Photos.sqlite（`var/mobile/Media/PhotoData/`）
- ZASSET：Z_PK、ZUUID（跨库钥匙）、ZDIRECTORY/ZFILENAME（文件在 `Media/<ZDIRECTORY>/`）、ZUNIFORMTYPEIDENTIFIER（真实类型）、ZKIND（0 图 1 视频）、ZKINDSUBTYPE、ZDATECREATED、ZADDEDDATE。
- ZEXTENDEDATTRIBUTES（EXIF，= ZASSET.ZEXTENDEDATTRIBUTES 指的 Z_PK）：ZCAMERAMODEL（对本机型号）、ZLENSMODEL（含 back/front）、ZLATITUDE/ZLONGITUDE。
- ZADDITIONALASSETATTRIBUTES（ZASSET 列 = ZASSET.Z_PK，需核实）：ZIMPORTEDBYBUNDLEIDENTIFIER、ZIMPORTEDBYDISPLAYNAME、ZORIGINALFILENAME、ZIMPORTSESSIONID（同批导入同值）。相簿名 ZGENERICALBUM.ZTITLE。
- 来源 BundleID：含 `sharingd` = 隔空投送，`springboard` = 截屏，`safari` = 网页下载，`mobileslideshow` = 相册自身，其它换成 App 名。问"栏目标题"即列名，`--cols` 逐个查。
- ZADDEDDATE = 存入相册；ZDATECREATED = 拍摄。收来的图创建早、加入晚。
- ZKINDSUBTYPE：0 普通照片、1 全景、2 实况、10 截屏、100 视频、101 慢动作、102 延时、103 录屏（与 iLEAPP 的参考查询一致）。先 GROUP BY 看分布。
- 省事的做法：`python tools/iosphotos.py <Photos.sqlite 或提取目录>` 已把上面这些字段、附加属性（原始文件名、导入 App、编辑 App、查看/分享次数）、扩展属性（相机、帧率、编码）、相册和最近删除连好，prep 的结果在 `case/<编号>/ios_photos.tsv`。只有它没覆盖的字段才自己写 SQL。
- 实况：`SELECT ZFILENAME FROM ZASSET WHERE ZFILENAME LIKE '%.HEIC' AND ZUNIFORMTYPEIDENTIFIER='public.heic' AND ZVIDEOCPDURATIONVALUE<>0;` 有记录 ≠ 文件在，回 DCIM 核对。
- 经纬度两套：ZASSET（无坐标 -180）、ZEXTENDEDATTRIBUTES（无坐标 NULL）。不一致：比同时段邻近照片哪组连贯，再用原图 EXIF 印证；火眼与库不同以库为准。
- 删除：ZTRASHEDSTATE=1 在"最近删除"（ZTRASHEDDATE 删除时间）；ZHIDDEN=1 隐藏。

### WhatsApp iOS：ChatStorage.sqlite（`group.net.whatsapp.WhatsApp.shared/`）
- 省事的做法：`python tools/wa.py <提取目录>` 已把下面这些连好（prep 的结果在 `case/<编号>/whatsapp.txt` 和两张 TSV），只有它没覆盖的才自己写 SQL。
- 列见 ios-paths.md。ZISFROMME 1 发 0 收；ZMESSAGEDATE 是 Cocoa；ZGROUPMEMBER → ZWAGROUPMEMBER 是群内发送者。
- ZMESSAGETYPE（真实库核对过）：0 文本、1 图片、2 视频、3 语音、4 名片、5 位置、6 群事件、7 链接、8 文件、10 系统提示、11 GIF、15 贴纸、46 投票、59 通话；38/39 疑似一次性图片/视频，12/14/55 是无内容的系统/已删除类，GROUP BY 看分布再定。
- 群事件（ZMESSAGETYPE=6 的 ZGROUPEVENTTYPE）：1 改群名、2 加入/被拉入（ZGROUPMEMBER=被拉的人，ZTEXT=操作者）、4 改群头像、7 被移出（同上）、12 建群、17 改群描述、26 限时消息（ZTEXT=秒）、50 拉人（ZTEXT=“操作者;被拉入者,…”）、31/51 社群关联群组、60 群挂到社群下（ZTEXT 是 JSON）。建群时间取事件 12 的消息时间，ZWAGROUPINFO.ZCREATIONDATE 可能差 1 秒。
- 进退群：ZWAGROUPMEMBERSCHANGE 的 ZCHANGETYPE 4 被移出、5 退出（退群只通知管理员，聊天里常没有提示）；有的号只在这张表里、已不在 ZWAGROUPMEMBER。
- 投票详情在 ZWAMESSAGEINFO.ZRECEIPTINFO（Protobuf 是编码不是加密）：字段 8.2 问题、8.3 选项、8.5 别人的投票、8.6 本机的投票、8.9 频道汇总（选项文本 sha256 → 票数）。群投票有投票记录，频道投票只有汇总。
- 位置：位置消息（ZMESSAGETYPE=5）的 ZMEDIAITEM → ZWAMEDIAITEM 的 ZLATITUDE/ZLONGITUDE（精确值只在这，原值照抄），ZVCARDNAME 是地名和地址；**图片/视频/GIF/贴纸/链接的这两列是高/宽（像素）**，别当坐标。文件 ZMEDIALOCALPATH，语音 `LIKE '%.opus'`（说了什么用 `asr <文件或目录>` 转写）。
- 存档（"封存"/Archive）：ZWACHATSESSION.ZARCHIVED=1。群主 ZWAGROUPINFO.ZOWNERJID ≠ 创建者 ZCREATORJID（可能为空）= 转让过。
- 老格式群 ID（格式见 app-artifacts.md）用下面第 3 句拆出建群者号和建群时间，与 ZCREATIONDATE 互验；新格式长数字拆不出。
```sql
SELECT m.Z_PK,datetime(m.ZMESSAGEDATE+978307200,'unixepoch','+8 hours') t,m.ZISFROMME,m.ZFROMJID,m.ZTEXT,i.ZLATITUDE,i.ZLONGITUDE,i.ZMEDIALOCALPATH
FROM ZWAMESSAGE m JOIN ZWACHATSESSION s ON m.ZCHATSESSION=s.Z_PK LEFT JOIN ZWAMEDIAITEM i ON m.ZMEDIAITEM=i.Z_PK WHERE s.ZCONTACTJID LIKE '%<号码或群ID>%' ORDER BY m.ZMESSAGEDATE;
SELECT m.Z_PK,m.ZTEXT,CAST(f.ZRECEIPTINFO AS TEXT) FROM ZWAMESSAGE m LEFT JOIN ZWAMESSAGEINFO f ON m.ZMESSAGEINFO=f.Z_PK WHERE m.ZMESSAGETYPE=46;
SELECT ZPARTNERNAME,substr(ZCONTACTJID,1,instr(ZCONTACTJID,'-')-1) 建群者,datetime(CAST(substr(ZCONTACTJID,instr(ZCONTACTJID,'-')+1) AS INTEGER),'unixepoch','+8 hours') 建群时间 FROM ZWACHATSESSION WHERE ZCONTACTJID LIKE '%-%@g.us';
```

### WhatsApp 安卓：msgstore.db（`data/data/com.whatsapp/databases/`，明文）
- 省事的做法：`python tools/wa.py <提取目录或 databases 目录>` 安卓也认（账号取 shared_prefs，群成员含 group_past_participant_user，投票、通话、位置、文件哈希都连好）。
- 链：`message.chat_row_id → chat._id`，`chat.jid_row_id → jid._id`，`jid.raw_string` = 号码@…；联系人在 wa.db 的 wa_contacts。chat.subject 群名、message.timestamp 毫秒、from_me、sender_jid_row_id 群内发送者（这四列需核实）。
- message_type=20 贴纸（实证），其它 GROUP BY 反推（公开资料：0 文本、1 图片、2 音频、3 视频、4 名片、5 位置、7 系统、9 文件、13 GIF、15 已删除、16 实时位置、42/43 一次性图片/视频）。
- 版本：`shared_prefs/startup_prefs.xml` 的 version（显示版本号）和 packages.xml 里 com.whatsapp 的 versionCode（内部数字）要对得上；题问“版本”交显示版本号原文。
- 编辑前原文：message_edit_info.message_row_id 指向改过的 message._id；text_data 是改后的，原文在 message_ftsv2_content（docid = message._id）。

```sql
SELECT m._id,j.raw_string,c.subject,m.from_me,datetime(m.timestamp/1000,'unixepoch','+8 hours') t,m.message_type,m.text_data FROM message m JOIN chat c ON m.chat_row_id=c._id JOIN jid j ON c.jid_row_id=j._id ORDER BY m.timestamp;
SELECT m._id,m.text_data 改后,f.* FROM message_edit_info e JOIN message m ON e.message_row_id=m._id LEFT JOIN message_ftsv2_content f ON f.docid=m._id;
```

### 微信
- iOS：`com.tencent.xin/Documents/<32位哈希>/` 下 message_N.sqlite 分库都查，`--scan <该目录> --find <关键词>` 定位表。
- 图片消息 XML：filekey `<wxid>_<编号>_<时间戳>`（编号对应磁盘 `<编号>.pic`，时间戳可换算收图时间）、md5（.pic 的）、originsourcemd5（原图的）、`m_assetUrlForSystem` 的 `<GUID>/L0/001`：GUID = Photos 的 ZASSET.ZUUID（拿坐标、原文件名）。aeskey 不碰。
- 视频号：finder_main.db 的 finderContactTable3，followState=1 已关注（见 app-artifacts.md）。
- 安卓最后登录的微信号：`shared_prefs/com.tencent.mm_preferences.xml`（明文，`cs` 能搜到；键名含 login/username，需核实）。

```sql
SELECT substr(<列>,instr(<列>,'m_assetUrlForSystem'),90) FROM <表> WHERE instr(<列>,'m_assetUrlForSystem')>0;
SELECT ZFILENAME,ZLATITUDE,ZLONGITUDE FROM ZASSET WHERE ZUUID='<GUID>';
```

## 5. K01–K15 考点路由
| 考点 | 先查 | 示例 |
|---|---|---|
| K01 找库/包名 | `data/<包名>/`、`Applications/<BundleID>`、`AppDomainGroup-*` | `python tools/sqlq.py --scan <目录> --find <值>` |
| K02 非 SQLite/加密 | --scan 里"文件头不是 SQLite"的 → 火眼；Realm/plist 见 app-artifacts.md | `python tools/sqlq.py --scan <App目录>` |
| K03 相册主表/文件 | ZASSET | `SELECT Z_PK,ZDIRECTORY,ZFILENAME,ZUUID FROM ZASSET ORDER BY Z_PK;` |
| K04 来源/原名 | ZADDITIONALASSETATTRIBUTES | `SELECT a.ZFILENAME,x.ZIMPORTEDBYBUNDLEIDENTIFIER,x.ZORIGINALFILENAME FROM ZASSET a JOIN ZADDITIONALASSETATTRIBUTES x ON x.ZASSET=a.Z_PK;` |
| K05 入库 vs 拍摄 | ZADDEDDATE / ZDATECREATED | `SELECT ZFILENAME,datetime(ZADDEDDATE+978307200,'unixepoch','+8 hours') FROM ZASSET ORDER BY ZADDEDDATE;` |
| K06 属性/类型 | ZKINDSUBTYPE、UTI、ZHIDDEN；机型镜头在 EXIF 表 | `SELECT ZKINDSUBTYPE,ZUNIFORMTYPEIDENTIFIER,COUNT(*),MAX(ZFILENAME) FROM ZASSET GROUP BY 1,2;` |
| K07 坐标 | 相册两套；WhatsApp ZWAMEDIAITEM；微信 XML→ZUUID | `SELECT a.ZFILENAME,a.ZLATITUDE,a.ZLONGITUDE,e.ZLATITUDE,e.ZLONGITUDE FROM ZASSET a LEFT JOIN ZEXTENDEDATTRIBUTES e ON a.ZEXTENDEDATTRIBUTES=e.Z_PK;` |
| K08 消息定位 | ChatStorage、msgstore+wa.db、message_N；按时间/关键词 | `SELECT Z_PK,ZFROMJID,ZTEXT FROM ZWAMESSAGE WHERE datetime(ZMESSAGEDATE+978307200,'unixepoch','+8 hours') BETWEEN '<起>' AND '<止>';` |
| K09 联系人与群 | ZWACHATSESSION、ZWAGROUPINFO、ZWAGROUPMEMBER | `SELECT ZPARTNERNAME,ZCONTACTJID FROM ZWACHATSESSION WHERE ZARCHIVED=1;` |
| K10 类型/媒体 | 类型列反推；ZWAMEDIAITEM | `SELECT COUNT(*) FROM ZWAMEDIAITEM WHERE ZMEDIALOCALPATH LIKE '%.opus';` |
| K11 时间戳 | 第 2 节 | `SELECT strftime('%s','<北京时间>','-8 hours')-978307200;` |
| K12 联表/语法 | 第 3 节 | `SELECT m._id,j.raw_string FROM message m JOIN chat c ON m.chat_row_id=c._id JOIN jid j ON c.jid_row_id=j._id;` |
| K13 哈希/编码 | 对磁盘文件算，不是对记录；GBK/UTF-8 重复命中去重；条数 ≠ 实存文件数 | `md5sum "<文件>"`（sha256sum 同理） |
| K14 系统库 | 通话 ZCALLRECORD（CallHistory.storedata）；短信 sms.db 按 guid | `SELECT COUNT(*) FROM ZCALLRECORD WHERE CAST(ZADDRESS AS TEXT) LIKE '%<号码后8位>%' AND ZDATE>=<Cocoa起点>;`（拨出看 ZORIGINATED，需核实） |
| K15 第三方业务库 | 包名目录 --scan → --dump → --cols 找时间/金额列；1 行小库也可能是答案 | `python tools/sqlq.py <库> --dump` |
