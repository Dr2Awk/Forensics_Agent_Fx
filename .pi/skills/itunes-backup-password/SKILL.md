---
name: itunes-backup-password
description: 加密的 iTunes/Finder iOS 备份（Manifest.plist 里 IsEncrypted / BackupKeyBag）：确认是真加密备份，用材料里找到的或用户给的口令按标准 BackupKeyBag 算法核对，不猜、不爆破；找不到口令就用 wp.py hold 登记给人处理。题目问"备份密码""加密 Manifest""BackupKeyBag""解锁 iTunes/Finder 备份"，或进一步 iOS 分析前要解开加密备份时用。不用于 Office/ZIP/PDF 文档口令。禁止在会话里现写 KeyBag 校验脚本（容易把对的口令判成错的），一律用本技能的脚本。
---

# iTunes / Finder 备份口令：核对已知口令，打不开交给人

规则（AGENTS.md 第四节）：只用材料里现成找到的口令或用户给的口令，**不猜、不爆破**。

> 来源/许可：Apache-2.0，原作者 qikoclaw（脚本移植自 QikoAgent 同名技能）。2026-11-13 按本工作区规则删改：去掉了口令恢复部分（`references/algorithm.md` 和脚本的 brute），原文件存档在 `D:\LocalLLM\归档\skills-口令爆破部分-20261113\`。

## 何时用
- `Manifest.plist` 里 `IsEncrypted=True` 或含 `BackupKeyBag`。
- 题目问 iTunes/Finder 备份密码、备份口令，或进一步分析前要先解开加密备份。
- 发现自己正要手写 KeyBag 校验脚本 —— 停，用本脚本。

## 何时不用
- Office/ZIP/RAR/7z/PDF 文档口令 —— 走 `office-password`。
- 只是长得像备份、其实没有真 BackupKeyBag 的文件系统提取包 —— 当文件夹检材处理（走 `ios-forensics`）。

## 脚本
纯标准库（自带纯 Python AES），`python` 直接能跑。**不改原始证据**：把 Manifest.plist 拷到 `tmp\` 再跑。
```
python .pi\skills\itunes-backup-password\scripts\verify_itunes_backup_password.py self-test                    # 自检，不需要检材
python .pi\skills\itunes-backup-password\scripts\verify_itunes_backup_password.py info   <Manifest.plist>      # 看 KeyBag，确认是真加密备份
python .pi\skills\itunes-backup-password\scripts\verify_itunes_backup_password.py verify <Manifest.plist> <口令>  # 核对一个口令
```

## 流程
1. `info` 确认是真加密备份（能看到 `BackupKeyBag` 和它的参数）。
2. 在材料里找口令：`cs` 搜一轮（备份、iTunes、密码、口令、password、提示），看便签、聊天、电脑上的笔记和文档、别的检材里已经出现过的口令；题面写明的或用户给的口令也算。
3. 每个找到的口令用 `verify` 核对。出现 `OK` 就报告口令和出处（检材、路径），方法写 `verify_itunes_backup_password.py verify`。
   要看备份里的内容（短信、通讯录、照片、App 数据）时，用核对通过的口令解出一份明文副本再解析：`mvt-ios decrypt-backup -p "<口令>" -d tmp/ios_dec <备份目录>`，然后 `python tools/leapp.py tmp/ios_dec --name <编号>`。一次一个口令，不写循环（守卫会拦）。
4. 都不对或没找到：答"需要口令，未解"和已核对过的口令出处，登记后转下一题：
   ```
   python tools/wp.py hold --q <题号[,题号…]> --obj "<检材:Manifest.plist 路径>" --kind "加密 iTunes 备份" --clue "<线索和出处>"
   ```
   交卷前人会用火眼/美亚的备份解密功能处理或给出口令。**不要**拿常见口令去试，也不要交一个"备选猜测"当答案。

## 硬规矩
- **禁止**：本脚本之外另写 KeyBag 校验脚本。
- **禁止**：核对不通过时交"猜的"备份口令。
- **允许**：用户给的口令；材料里找到、经 `verify` 核对通过的口令。
- 取证软件里"等待输入密码"的手机取证交互（messageNeeded），通过 myos-forensics 的 `reply_phone_forensics_message` 回填。它属于改动类工具，先问用户。

## 相关
- iOS 路径图：`ios-forensics`（`Manifest.plist` 的 BackupKeyBag 定位）。
