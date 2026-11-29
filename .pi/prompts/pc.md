---
description: 计算机取证开局：先看清镜像，再按活儿挑 WSL 挂盘符或 dissect
argument-hint: "<镜像路径> [要做的事或题目]"
---
这是一份计算机检材：$1
要做的事：${@:2}

按 AGENTS.md 的「计算机取证开局」流程执行：
1. 有题目关键词时先 `python tools/wp.py find <关键词>` 查旧报告。
2. 用 `target-info "$1"` 看清检材：系统、主机名、版本、用户、分区、有没有 BitLocker 分区。
   **没有操作系统、只有 FAT/exFAT 数据分区（U 盘、SD 卡）→ 不碰 dissect 的 FAT 内部接口**，直接按 `/skill:e01-image` 的「U 盘 / SD 卡」一节做：
   TSK 直接读 E01（`wsl -e mmls|fsstat|fls|icat /mnt/<盘符小写>/...`）+ `dx tools/mft_carve.py "$1"`（格式化前的旧 NTFS 残留、回收站原路径）。
3. 按要做的事挑工具，并用一句话说明选了哪条路、为什么：
   - 要挂成盘符给超级取证大师、Autopsy 这类图形化工具，或者在资源管理器里翻 → `powershell -ExecutionPolicy Bypass -File tools/mount-e01.ps1 -Image "$1"`（只支持 E01 和 dd/raw），报出盘符；
   - 要快速取系统信息、批量提取注册表和日志、反复分析 → dissect：`target-query -f <插件>`、`target-fs`、`dx .pi/skills/e01-image/scripts/*.py`；
   - 两种都需要就都用：盘符给图形化工具，深挖交给 dissect。
4. 把检材概况和选择写进 `handoff/当前任务.md`，然后开始做；答题按"答案/依据/口径"，每题交 WP。
