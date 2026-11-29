---
name: sqlite-deep
description: SQLite 深挖：文件头和 WAL 概况、WAL 逐提交回放（找被删、被改前的旧值）、从 freelist/页内空闲块/未分配区/回滚日志里雕刻已删除记录。题目问"被删除的短信/聊天/联系人/浏览记录""撤回的消息""记录数和软件显示的对不上""-wal 里有什么"时使用；普通查询用 tools/sqlq.py 就够。
---

# SQLite 深挖（已删除记录、WAL）

普通查询：`python tools/sqlq.py <库> --dump | --find 值 | --cols | "SELECT ..."`（自动把库和 `-wal`、`-shm` 一起拷到 `tmp/` 再读；`--dump` 会报 freelist 页数，自增号比现存行数多时提示"可能删过记录"）。不知道是哪个库：`--scan <目录> --find 值`。手机库的固定套路和时间戳表见 `phone-exam/references/sqlite-playbook.md`。下面是这些不够用的时候。

## 先判断数据在哪

```bash
S=.pi/skills/sqlite-deep/scripts
python $S/sqlite_carve.py info <库>            # 页大小、freelist 页数、WAL/journal 概况、各表行数
```
- `freelist` 页数 > 0，或表里行数比预期少 → 有删除痕迹，值得雕刻。
- 有 `-wal` 文件且帧数不少 → 最新的增删改可能还没合并进主库。**主库和 WAL 的行数不一样是正常的**，题目问"现在有多少条"以含 WAL 的结果为准。
- 打不开（"file is not a database"）→ 多半是加密库（微信 EnMicroMsg.db、SQLCipher）：改用取证软件的解析结果，或看 `/skill:android-sqlcipher`。

## WAL：找"曾经存在、最后没有"的行

```bash
python $S/sqlite_carve.py wal    <库> --max 100               # 逐帧：页号、提交点、是否有效、属于哪张表
python $S/sqlite_carve.py replay <库> --table message          # 逐提交点回放：列出被删的行和被改之前的旧值
python $S/sqlite_carve.py replay <库> --sql "SELECT rowid,* FROM message WHERE address LIKE '%1380%'"
```

## 雕刻已删除记录

```bash
python $S/sqlite_carve.py carve <库> --table message --csv tmp/carve.csv   # 按该表列数过滤，标出"现存 / 仅残留"
python $S/sqlite_carve.py carve <库> --strings                             # 结构化恢复不出来时，退一步抓字符串
```
结果分级（写进"口径"）：
| 标记 | 含义 | 可信度 |
|---|---|---|
| active | 现在还在表里 | 不是删除记录 |
| wal_only / wal_stale | 只在 WAL 的旧版本里 | 高：能看到完整的行 |
| freelist | 整页被释放 | 高 |
| freeblock | 页内空闲块；记录开头 4 字节被覆盖，rowid 或第一列可能丢失（标 partial） | 中 |
| unalloc / journal | 页内未分配区 / 回滚日志 | 中 |
| strings | 只有字符串，没有结构 | 低：只能说明这段文字存在过 |

## 另一条路：sqlite3 自带的 .recover

```bash
cp <库> tmp/x.db; cp <库>-wal tmp/x.db-wal 2>/dev/null       # 只在副本上做
wsl -e sqlite3 /mnt/d/Forensics/tmp/x.db ".recover" > tmp/recovered.sql
grep -a -c "lost_and_found" tmp/recovered.sql                  # 孤儿页里捞回来的行
```
两种方法的条数不一样时都报，并说明各自的口径。

## 坑

- 以只读方式打开：`file:<库>?mode=ro`。加了 `immutable=1` 会**忽略 WAL**，条数会偏少；想看含 WAL 的结果就不要加。
- 不要在原库上执行 `PRAGMA wal_checkpoint`、`VACUUM`，也不要用可写方式打开：会改动证据并抹掉残留。
- 时间字段是 0 表示没设置，不是 1970 年。
- 计数题说清楚：现存多少条、WAL 里多出多少条、恢复出的已删除多少条（按哪一级）。
- 聊天类库同名表可能有多份（`message_1.sqlite`…`message_N.sqlite`），每个库都要看。
- BLOB 列（plist、protobuf、压缩数据）用 `python tools/blob.py <库> <表> <列> --show 名字列` 逐层展开，别自己写解析。
- 文件头偏移、页结构、WAL 帧头、时间戳按位数判断的表：`references/sqlite-internals.md`。
