# 浏览器库 SQL 模板与表结构差异

所有查询用 `python tools/sqlq.py <库> "<SQL>"`（自动连 -wal/-shm 一起拷到 tmp 再读；不拷 -wal 会少算记录）。

## 先看表结构（厂商差异大）
```bash
python tools/sqlq.py browser2.db --tables
python tools/sqlq.py browser2.db --schema urls
python tools/sqlq.py browser2.db --schema visits
```

## Chrome / Edge（History）
WebKit 时间戳：17 位微秒，从 1601-01-01 起。
```sql
SELECT url, title, datetime(last_visit_time/1000000-11644473600,'unixepoch','+8 hours') AS t
FROM urls WHERE url LIKE '%关键词%' ORDER BY last_visit_time DESC;
-- 下载记录
SELECT target_path, tab_url, datetime(start_time/1000000-11644473600,'unixepoch','+8 hours')
FROM downloads ORDER BY start_time DESC;
-- 关键词搜索历史
SELECT term FROM keyword_search_terms;
```
路径：
- Chrome 桌面 `Users\<用户>\AppData\Local\Google\Chrome\User Data\Default\History`
- Edge 桌面 `Users\<用户>\AppData\Local\Microsoft\Edge\User Data\Default\History`
- 手机 Chrome `data/data/com.android.chrome/app_chrome/Default/History`
- 除了 `Default` 还要看 `Profile 1`、`Profile 2`…（多个配置 = 多个人或多个身份）。同目录还有 `Web Data`（自动填充）、`Bookmarks` 和 `Preferences`（JSON）、`Local Storage`/`IndexedDB`（LevelDB）；Chrome 96 起 Cookies 在 `Default\Network\Cookies`。

### 每一次访问（问"第几次访问""某时刻在看什么"用这个）
`urls.last_visit_time` 只是最后一次；每次访问的时间在 `visits` 表。
```sql
SELECT u.url, u.title,
       datetime(v.visit_time/1000000-11644473600,'unixepoch','+8 hours') AS t,
       v.transition & 0xFF AS core, u.visit_count, u.typed_count
FROM visits v JOIN urls u ON v.url = u.id ORDER BY v.visit_time;
```
`transition & 0xFF`：0 点链接、1 地址栏手输、2 书签打开、3/4 子框架、5 地址栏搜索建议、6 自动顶层、7 表单提交、8 刷新、9 关键字搜索、10 关键字生成。重定向是高位标志：`transition & 0x40000000` 客户端重定向，`& 0x80000000` 服务器重定向。

### 下载：真实下载地址和状态
```sql
SELECT d.id, d.target_path, d.total_bytes, d.state, d.danger_type, d.mime_type, d.tab_url, d.referrer,
       datetime(d.start_time/1000000-11644473600,'unixepoch','+8 hours') AS t, c.url AS final_url
FROM downloads d LEFT JOIN downloads_url_chains c ON c.id = d.id
 AND c.chain_index = (SELECT MAX(chain_index) FROM downloads_url_chains WHERE id = d.id);
```
`state`：1 完成、2 取消、4 中断。`downloads_url_chains` 里同一 id 的最后一条（chain_index 最大）是最终文件地址，前面是跳转经过的地址。

### 搜索词和是谁搜的
```sql
SELECT k.term, u.url, datetime(u.last_visit_time/1000000-11644473600,'unixepoch','+8 hours')
FROM keyword_search_terms k JOIN urls u ON k.url_id = u.id;
```

### Cookies（Chrome `cookies` 表）
`host_key, name, path, creation_utc, expires_utc, last_access_utc, is_secure, is_httponly, is_persistent`，时间都是 WebKit 17 位。值在 `encrypted_value` 里是加密的，题目一般只问域名和时间。

## Firefox（`places.sqlite`，时间是 16 位 Unix 微秒）
```sql
SELECT p.url, p.title, datetime(v.visit_date/1000000,'unixepoch','+8 hours') AS t, p.visit_count, v.visit_type
FROM moz_historyvisits v JOIN moz_places p ON p.id = v.place_id ORDER BY v.visit_date;
-- 书签（type=1 才是书签，2 是文件夹）
SELECT b.title, p.url, datetime(b.dateAdded/1000000,'unixepoch','+8 hours')
FROM moz_bookmarks b JOIN moz_places p ON b.fk = p.id WHERE b.type = 1;
```
`visit_type`：1 点链接、2 手输、3 书签、4 嵌入、5 永久重定向、6 临时重定向、7 下载、8 框架、9 刷新。
表单历史在 `formhistory.sqlite` 的 `moz_formhistory`（fieldname、value、timesUsed、firstUsed、lastUsed）；Cookies 在 `cookies.sqlite` 的 `moz_cookies`（expiry 新版本可能是毫秒，按位数判断）；会话恢复在 `sessionstore.jsonlz4`（mozLz4 压缩的 JSON）。
路径：`Users\<用户>\AppData\Roaming\Mozilla\Firefox\Profiles\*.default-release\`。

## Safari（`History.db`，时间是 Cocoa 秒）
```sql
SELECT i.url, v.title, datetime(v.visit_time+978307200,'unixepoch','+8 hours') AS t, i.visit_count
FROM history_visits v JOIN history_items i ON i.id = v.history_item ORDER BY v.visit_time;
```
iPhone 上位置随 iOS 版本变（`mobile/Library/Safari/` 或 Safari 的应用容器里），按文件名 `History.db` 找；书签在同目录的 `Bookmarks.db`。

## 不想手写 SQL 时
整机镜像：`target-query -f browser.history,browser.downloads "<镜像>"`（dissect 认 Chrome/Edge/Firefox/IE，时间是 UTC）。

## vivo / OPPO 自带浏览器（browser2.db）
时间戳多为微秒（`visit_time/1000000`）；表结构因版本而异，务必先 `--schema`。
```sql
SELECT u.url, u.title, datetime(v.visit_time/1000000,'unixepoch','+8 hours') AS t
FROM visits v JOIN urls u ON v.url_id = u.id
WHERE u.url LIKE '%imgml%' OR u.url LIKE '%wechat%' OR u.url LIKE '%balance%'
ORDER BY v.visit_time DESC;
```
小米浏览器包名 `com.android.browser`（MIUI 内置），数据库也常在 `data/<包名>/databases/`。

## 聊天记录
```sql
-- 通用：找带链接的消息
SELECT content FROM messages WHERE content LIKE '%http%';
-- 投资/理财诈骗关键词
SELECT content FROM messages WHERE content LIKE '%http%' AND (content LIKE '%投资%' OR content LIKE '%理财%' OR content LIKE '%充值%');
```
微信 `EnMicroMsg.db` 是加密库，本地打不开 → 走火眼解析结果（`cs` 搜 `case/火眼/`；本机美亚手机模块没授权）。

## 常见错误处置
| 现象 | 原因 | 处置 |
|---|---|---|
| 电脑 Edge 找到 URL 但答案错 | 那是涉诈主站，题目要子页面 | 回步骤 1 确认类型，去手机浏览器搜子页面 |
| browser2.db 表结构不同 | 厂商/版本差异 | 先 `--schema` 看字段再写 SQL |
| 搜不到任何记录 | URL 在下载记录或聊天里 | 同时搜 `downloads` 表、聊天库、流量 HTTP URI |
| 多个相似 URL | 同页面不同参数版本 | 优先不含查询参数的根路径；必要时保留候选 |
| 时间对不上 | 本地时间 vs UTC vs 手机时区混用 | 统一北京时间，保留原始时间戳（`tools/ts.py`） |
