---
name: myos-mcp
description: 超级取证大师（美亚 MYOS）：电脑类检材的美亚取证结果已导成 TSV（case/美亚/，cs 能搜）；tools/myos.py 看进度、补导出；MCP 工具的调用链、参数要点和常见坑。需要美亚的解析结果、镜像内文件检索、结果库（.mfs）查询，或 MCP 报错、返回空时使用。
---

# 超级取证大师（美亚）

## 先用导出好的结果（最快）

prep.cmd 会把电脑类镜像（Windows、Linux/树莓派、U 盘）自动交给超级取证大师做计算机取证（每轮自动建一个新案件），
map.cmd / casemap.py 再把取证完成的结果导成 TSV：

- `case/美亚/<编号>/_概览.md`：系统信息（计算机名、系统版本、安装时间、检材时区）、分区、各类结果数量、表清单
- `case/美亚/<编号>/<插件>__<表名>.tsv`：一张结果表一个文件，表头和枚举值是美亚界面上的中文
- `cs 关键词` 会一起搜到；`cs 词 -e 美亚` 只搜美亚的
- 时间列表头标了时区：标（北京时间）的直接用；标（美亚显示时间，不是北京时间）的不能直接作答，告诉用户
  "重启超级取证大师、对这块检材重新取证、再运行 map.cmd"
- 账号密码、密钥、证书、Cookie 值按工作区规则不导出

进度和补导出（pi 可以自己跑）：
```
python tools/myos.py status     这一轮的美亚案件、每块检材的取证状态
python tools/myos.py harvest    把新跑完的检材导出来（已导出过的跳过）
```
建案、加检材、提交取证由 prep.cmd 自动做，不要自己调 🔒 工具（在 pi 里隐藏）。

例外：美亚仿真 `start_computer_image_emulation_task`（`tool_search "仿真"` 加载）。电脑镜像已在美亚案件里（`python tools/myos.py status` 能看到）时，可以对它发起仿真，只有一个分区、没有引导分区的卷镜像也能用：
1. `query_open_cases` / `query_materials` 查 caseId 和这块检材在美亚里登记的镜像路径。
2. 先问用户：说清案件、`imagePath`、仿真目录（默认 `workdir` 是 `D:/MYEmulatorCase`），问“可以吗？”，结束这一轮。
3. 用户同意后调一次（守卫核对同意，一次同意只放行一次调用），返回的任务用 `query_task_status` 查进度。
4. 美亚默认对系统账户绕过登录密码（`users` 参数）。仿真开过机，时间类、“最后一次…”类答案仍以静态结果为准。

**本机美亚的仿真模块目前没有授权**（2026-11-13 实测）：调用返回 `AddVM failed: code=65535 (无效授权)`，什么都不会建。遇到这个不要重试，告诉用户（要在美亚里补授权），或者改走火眼仿真（`/skill:nested-image`）。

**本机美亚的手机取证模块没有授权**：手机检材不在美亚里，下面 D 链用不上；手机用火眼和 ALEAPP/iLEAPP 的结果。

## 导出里没有的，再调 MCP

每个工具的完整说明在 `references/tools.md`（按工具名搜索读那一节，不要整篇读入）。
默认直接可用：`health_check_dbus`、`query_open_cases`、`query_materials`、`load_case`、`query_device_info`、
两个结果概览、`quick_search_files`、`quick_search_content`、`sqlite_query`；其他只读查询先 `tool_search` 加载。

**A. 起步**
```
health_check_dbus → query_open_cases（拿 caseId）→ query_materials({caseId, statusOnly:true})（materialId、取证状态）
```

**B. 镜像里的原始文件**
```
query_device_mount_path({materialId})            挂载路径（tool_search 加载）
  或 load_case({caseId, materialId}) → query_device_info({materialId})
  → quick_search_files({deviceGuid, nodeId, keyword, searchMode:"filename"}) 按名字找文件
  → quick_search_content(...) 按内容找
```

**C. 计算机取证结果库（.mfs，加密 SQLite）**
```
query_computer_forensics_results_overview({caseId}) → integrateForensicsDatabases[]（{插件}.mfs 路径）
  → sqlite_query({dbPath, sql:"SELECT name FROM sqlite_master WHERE type='table'"})
  → sqlite_query({dbPath, sql:'SELECT * FROM "表" LIMIT 1'}) 看列名
```
表/字段的中文名在 `D:\MYOS\MYAppPlugins\Computer\{插件}\{插件}.xml`（导出的 TSV 已经换好了）。

**D. 手机取证结果库**（本机没授权，用不上）
```
query_phone_forensics_results_overview({caseMaterialId}) → 照 hints 执行 sqlite_query
```

## 必须记住的坑

1. **ID 一律是字符串**：nodeId、deviceGuid 原样传，不要转成数字。
2. **materialId ≠ deviceGuid**：materialId 来自 query_materials，deviceGuid 来自 load_case / query_device_info。多检材必须带 materialId。
3. **sqlite_query 只收 SELECT**（PRAGMA 不行）；`maxRows` 默认 1000，truncated=true 时加条件或分页。
4. **时间**：美亚按它启动时的系统时区显示（系统已改成 UTC+8）。直接查 .mfs 拿到的时间，以 _概览.md 里的核对结论为准。
5. **空结果 = 换路，不是重试**：多半是检材还没取证完（myos.py status 看）。
6. **返回超过 20KB 会截断**，完整内容在结果给出的临时文件里，用 python 过滤，不要整段读进上下文。
7. **连接失败**：先 `health_check_dbus`；ready=false 请用户打开超级取证大师，然后 `/mcp` 重连。
