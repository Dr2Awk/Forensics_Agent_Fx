# 时间线与删除文件恢复

部分整理自 mukul975/Anthropic-Cybersecurity-Skills（Apache-2.0）的 Plaso、PhotoRec 技能。本机**没装 plaso、photorec**，下面先给本机能做的办法，最后附这两个工具的要点（理论题、或者用户装了之后用）。

## 时间线（不用 plaso）

1. 只取和题目相关的来源，别一上来全盘 MFT（几百万行）：
   ```bash
   target-query -f evtx,prefetch,lnk,recyclebin,userassist,bam,browser.history,browser.downloads "<镜像>" | rdump -C > tmp/tl.csv
   ```
   确实需要文件系统时间再加 `mft` 或 `usnjrnl`，并先按时间段过滤：`rdump -C` 出来后用 Python 筛 `ts` 列在题目时间段内的行。
2. dissect 输出的时间是 **UTC**；本机脚本（regview/evtx_query/winart）默认北京时间。合并前统一成北京时间，列成"时间、来源、事件、依据"四列再排序。
3. 找异常时段：按小时统计事件数，明显高出平时（比如平均值的 3 倍）的小时重点看。
4. 文件的四个时间（MACB：修改、访问、元数据变更、创建）。NTFS 上 `$STANDARD_INFORMATION` 的时间能被工具改（timestomp），`$FILE_NAME` 的一般改不了；两者差很多、或创建时间晚于修改时间且不是复制来的，都值得一提。
5. Linux 时间线按 `/skill:server-exam` 的"拼时间线"。

## 删除文件恢复的顺序

1. **还在文件系统元数据里**（最好，文件名和时间都在）：
   - NTFS：`dx tools/mft_carve.py`（整块镜像里找 MFT 记录，含已删除和格式化前的旧记录）；或 WSL 的 TSK：`wsl-e01.sh deleted` 列出已删除 inode，再 `icat` 取内容（见上文"WSL2 + ewfmount"）。
   - exFAT/FAT（U 盘、SD 卡）：TSK `fls -r -d` + `icat`；回收站 `$I`/`$R` 用 `winart.py rb`。
   - 手机/SQLite 里的已删除记录：`/skill:sqlite-deep`。
2. **元数据没了，按文件头尾切**（文件名、时间、目录都丢，只能按内容命名）。在未分配空间或整块镜像上找特征：

   | 类型 | 开头 | 结尾 / 长度 |
   |---|---|---|
   | JPEG | `FF D8 FF` | `FF D9` |
   | PNG | `89 50 4E 47 0D 0A 1A 0A` | `49 45 4E 44 AE 42 60 82`（IEND） |
   | GIF | `GIF87a` / `GIF89a` | `00 3B` |
   | PDF | `%PDF` | 最后一个 `%%EOF` |
   | ZIP / docx / xlsx / apk | `50 4B 03 04` | 结尾记录 `50 4B 05 06` 的起点 + 22 + 注释长度（该记录最后 2 字节） |
   | SQLite | `SQLite format 3\0` | 长度 = 偏移 16 的页大小 × 偏移 28 的页数 |
   | MP4 / MOV / HEIC | 偏移 4 处 `ftyp` | 按 box 长度逐个累加 |

   ```python
   import mmap, re
   f = open(r'tmp/unalloc.bin', 'rb'); mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
   for m in re.finditer(rb'\xff\xd8\xff[\xe0-\xef]', mm):      # JPEG 起点
       end = mm.find(b'\xff\xd9', m.start())
       if 0 < end - m.start() < 30_000_000:
           open(rf'tmp/carve/{m.start():012x}.jpg', 'wb').write(mm[m.start():end + 2])
   ```
   切出来的文件用 `python tools/blob.py <文件>` 认类型，算哈希和题目给的比对。碎片化的文件切不完整；SSD 做过 TRIM 后基本恢复不了。

## 附：plaso（本机未装）

- 生成：`log2timeline.py --storage-file out.plaso image.E01`，可加 `--parsers "winevtx,prefetch,mft,usnjrnl,lnk,recycle_bin,winreg,webhist"`、`--filter-file 路径清单.txt`。浏览器用 `webhist` 预设（原文写的 chrome_history/firefox_history 不是有效名字）。
- 导出：`psort.py -o l2tcsv -w out.csv out.plaso "date > '2024-01-15 00:00:00' AND date < '2024-01-20 23:59:59'"`；psort 默认输出 UTC，`--output_time_zone Asia/Shanghai` 改成北京时间。
- 输出可能是镜像大小的好几倍，要 8–16GB 内存。

## 附：PhotoRec（本机未装）

- 交互：选镜像 → 分区表类型（[Intel] = MBR、[EFI GPT]）→ 分区或 No partition → 文件系统（[ext2/3/4] 或 [Other]）→ 扫描范围（[Free] 只扫未分配、[Whole] 全分区）→ 输出目录。
- 结果在 `recup_dir.1`、`recup_dir.2`…，文件名 `f<起始扇区号>.<扩展名>`，原文件名和时间都没有。Whole 模式误报多；输出可能比源镜像还大。
