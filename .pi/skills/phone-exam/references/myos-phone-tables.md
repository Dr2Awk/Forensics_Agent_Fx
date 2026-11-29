# MYOS 手机结果库（.mfs）表/字段/SQL 速查

MYOS 把解析结果存在案件目录的 `.mfs`（美亚私有加密 SQLite），**只能用 myos-forensics 的 `sqlite_query` 读**（只读 SELECT，`PRAGMA` 被禁用，用 `SELECT * FROM 表 LIMIT 1` 探列名）。参数用 `dbPath`（camelCase）、Windows 路径双反斜杠；`.mfs` 本地 `tools\sqlq.py` 打不开。

数据源位置（由 `query_phone_forensics_results_overview` 返回，别写死）：系统级在 `data/Platform.mfs`、文件系统在 `data/FSData.mfs`、各 App 在 `data/MApps/<App名>{GUID}.mfs`（微信 `Wechat{GUID}.mfs`、钉钉 `DingDing{GUID}.mfs`、QQ `QQ{GUID}.mfs` …，同一 App 可能多实例）。查前先：
```sql
SELECT name FROM sqlite_master WHERE type='table' ORDER BY name;
```

## 系统平台表（Platform.mfs）
| 表 | 内容 | 时间字段 | 格式 |
|---|---|---|---|
| `TBL_PR_BCP_DIALOG_INFO` | 通话 | `START_TIME` | `YYYY-MM-DD HH:MM:SS` |
| `TBL_PR_BCP_SMS_INFO` | 短信 | `MAIL_SEND_TIME` | `YYYY-MM-DD HH:MM:SS` |
| `TBL_PR_BCP_WIFI_INFO` | WiFi 信息 | `VISIT_TIME` | `YYYY-MM-DD HH:MM:SS` |
| `TBL_PR_WIFI_LINK_NET_INFO` | WiFi 连接 | `strJoinTime` | ` MM-DD HH:MM:SS.SSS `（**无年份、前后带空格**，须 LIKE） |
| `TBL_PR_GPS_INFO` | GPS | `strTime` | `YYYY-MM-DD HH:MM:SS` |
| `TBL_PR_SCREENLOCKRECORD_INFO` | 屏幕锁 | `strTime` | `YYYY-MM-DD HH:MM:SS` |
| `TBL_PR_APP_USED_LOG_INFO` | 应用使用 | `strLastRunTime` | 可能为空 |
| `TBL_PR_BCP_CONTACT_INFO` | 通讯录 | — | — |

## 关键列名（易填错）
- 通话 `TBL_PR_BCP_DIALOG_INFO`：`START_TIME`/`END_TIME`、`RELATIONSHIP_ACCOUNT`(对方号)、`RELATIONSHIP_NAME`、`DUAL_TIME`(时长秒)、`CALL_STATUS`、`LOCAL_ACTION`(0呼入/1呼出/3未接)。**不是** PHONE_NUMBER/CONTACT_NAME/DURATION。
- 短信 `TBL_PR_BCP_SMS_INFO`：`MAIL_SEND_TIME`、`RELATIONSHIP_ACCOUNT`、`RELATIONSHIP_NAME`、`CONTENT`、`LOCAL_ACTION`(01接收/02发送)。
- GPS `TBL_PR_GPS_INFO`：`strTime`、`strLongtitude`/`strLatitude`(**拼写是 Longtitude**)、`strType`、`strSource`。
- 屏幕锁 `TBL_PR_SCREENLOCKRECORD_INFO`：`strTime`、`strState`。
- 应用使用 `TBL_PR_APP_USED_LOG_INFO`：`strPackage`、`strLastRunTime`、`strInstallTime`、`strIsDeleted`。

## 微信（Wechat{GUID}.mfs）
| 表 | 内容 | 时间字段 |
|---|---|---|
| `TBL_PR_WEIXIN_IM_CONTACTMSG` | 私聊消息 | `MAIL_SEND_TIME` |
| `TBL_PR_WEIXIN_IM_GROUPMSG` | 群聊消息 | `MAIL_SEND_TIME` |
| `TBL_PR_WEIXIN_ECOM_DEAL` | 微信支付 | `MAIL_SEND_TIME` |
| `TBL_PR_WEIXIN_CONTACT` / `TBL_PR_WEIXIN_IM_CONTACT` | 联系人 | — |

私聊列：`MAIL_SEND_TIME`、`LOCAL_ACTION`、`FRIEND_NICKNAME`、`FRIEND_REMARK`、`ACCOUNT`、`CONTENT`、`MEDIA_TYPE`、`FILE_PATH`、`DELETE_STATUS`。群聊多 `GROUP_NAME`。
> 涉赌账号挖掘（联系人备注台账）走 gambling-account-mining；全案资金/人物链走 chat-relation-fund-chain。表名以 sqlite_master 实见为准（不同版本 ACCOUNT 表可能是 `TBL_PR_WEIXIN_ACCOUNT` 或 `TBL_PR_WEIXIN_IM_ACCOUNT`）。

## 钉钉（DingDing{GUID}.mfs）
`TBL_PR_DINGDING_IM_CONTACTMSG`（私聊）、`TBL_PR_DINGDING_IM_GROUPMSG`（群聊），时间字段 `MAIL_SEND_TIME`。

## 文件系统（FSData.mfs）
`TBL_FS_ENTRY_{HASH}`（表名含设备哈希，先 `SELECT name FROM sqlite_master WHERE name LIKE 'TBL_FS_ENTRY_%'`）。列：`filename`/`extendname`/`createtime`/`updatetime`/`accesstime`/`filesize`/`isdelete`/`dokanname`。时间是 **Unix 秒**，但**可能全为 0**（镜像未保留）：先 `SELECT COUNT(*) FROM ... WHERE updatetime>0` 确认。

## SQL 模板
```sql
-- 通话（某日）
SELECT START_TIME,END_TIME,RELATIONSHIP_ACCOUNT,RELATIONSHIP_NAME,DUAL_TIME,CALL_STATUS,LOCAL_ACTION
FROM TBL_PR_BCP_DIALOG_INFO
WHERE START_TIME>='2026-08-02' AND START_TIME<'2026-08-03' ORDER BY START_TIME;

-- 短信（某日）
SELECT MAIL_SEND_TIME,RELATIONSHIP_ACCOUNT,RELATIONSHIP_NAME,CONTENT,LOCAL_ACTION
FROM TBL_PR_BCP_SMS_INFO
WHERE MAIL_SEND_TIME>='2026-08-02' AND MAIL_SEND_TIME<'2026-08-03' ORDER BY MAIL_SEND_TIME;

-- 微信群聊（内容预览，避免返回过大）
SELECT MAIL_SEND_TIME,LOCAL_ACTION,FRIEND_NICKNAME,GROUP_NAME,substr(CONTENT,1,80) AS CONTENT_PREVIEW,MEDIA_TYPE,DELETE_STATUS
FROM TBL_PR_WEIXIN_IM_GROUPMSG
WHERE MAIL_SEND_TIME>='2026-08-02' AND MAIL_SEND_TIME<'2026-08-03' ORDER BY MAIL_SEND_TIME;

-- GPS（注意 strLongtitude 拼写）
SELECT strTime,strLongtitude,strLatitude,strType,strSource FROM TBL_PR_GPS_INFO
WHERE strTime>='2026-08-02' AND strTime<'2026-08-03' ORDER BY strTime;

-- WiFi 连接（strJoinTime 无年份、前后带空格 → LIKE）
SELECT strJoinTime,strName,strMAC,strIpAddress,strEncAlgorithm,strLinkType
FROM TBL_PR_WIFI_LINK_NET_INFO WHERE strJoinTime LIKE '%08-02%' ORDER BY strJoinTime;

-- 文件系统（Unix 秒范围；先用 tools\ts.py --to 换算边界）
SELECT filename,extendname,createtime,updatetime,filesize,isdelete FROM TBL_FS_ENTRY_{HASH}
WHERE updatetime>=1785600000 AND updatetime<1785686400 ORDER BY updatetime DESC LIMIT 200;
```

## 查 0 条时排查
1. 时间字段名对不对（各表不同）；2. 时间格式对不对（BCP 字符串比较；WiFi 连接用 LIKE；FSData Unix 秒且可能全 0；`strLastRunTime` 可能全空）；3. 时间范围/时区；4. 大表先 `COUNT(*)`、群聊用 `substr(CONTENT,1,80)` 截断、设 `maxRows`（默认 1000，`truncated=true` 时加条件/分页）。时间边界换算用 `python tools\ts.py`，不手算。
