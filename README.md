# Forensics Agent：电子数据取证比赛的答题智能体

线下取证比赛用的一套 agent 配置：**fx 编排层**把整卷题目分给多个 **pi** 会话去解，pi 在本机用取证工具和 MCP 查检材，**守卫扩展**管住它的行为。本地模型和云端模型都能跑。

> 这里只有配置和脚本。检材、提取结果、答题记录、模型权重、第三方二进制（Git、tshark、Volatility、IDA、Hashcat 等）、API 密钥都不在仓库里。

## 架构

```
            题目文件 + 检材
                  │
  ┌───────────────▼────────────────────────────────────┐
  │ fx 编排层（harness/，纯 Python 标准库）              │
  │  plan   按题干里的检材编号分题、成批                  │
  │  run    并发起无界面 pi worker（pi -p --mode json）   │
  │  verify 格式修正 → 复读 → 盲做 → 第三会话裁决         │
  │  clue / wake  线索板：口令、解开的加密卷回填给卡住的题 │
  │  approve      人工批准后再做脱壳/运行样本/仿真        │
  │  board / grade / export / submit                    │
  │  黑板：每次运行一个只追加的 events.jsonl              │
  └───────────────┬────────────────────────────────────┘
                  │ worker.run(会话, 提示, 超时…)  ← 唯一接口，引擎可替换
  ┌───────────────▼────────────────────────────────────┐
  │ pi（agent 引擎：对话循环、工具调用、技能、MCP）        │
  │  AGENTS.md               规矩：查找顺序、答题格式、不猜不爆破 │
  │  .pi/skills/             28 个取证技能（电脑/手机/内存/流量…）│
  │  .pi/extensions/forensics-guard.ts  守卫：限时、截断、       │
  │       拦爆破、要人工批准的操作、答案自动记账、上下文压缩     │
  │  harness/ext/fx-blind.ts 盲做时屏蔽旧答案                │
  │  .pi/mcp.json            美亚 MYOS、JADX、IDA、OCR、SSH… │
  └───────────────┬────────────────────────────────────┘
                  │ bash / powershell / MCP
  ┌───────────────▼────────────────────────────────────┐
  │ 工具层（tools/）                                     │
  │  prep.py   开赛一键分流、并行提取检材 → case/<编号>/   │
  │  cs        一秒搜遍所有提取结果                       │
  │  *_facts.py / leapp.py / mem.py / pst.py / wa.py …  │
  │  appcrypt / officecrypt / arccrypt / volkey：         │
  │     只用检材里现成的口令和密钥解加密对象               │
  │  wp.py     答题报告、等人工登记                       │
  └────────────────────────────────────────────────────┘
       模型后端：本地 Strata（Qwen3.8，单推理槽）/ 云端 OpenAI 兼容接口
```

**fx 包含 pi 吗？** 不包含，是在 pi 之上。pi 是单个答题会话的引擎，fx 是调度它的脚本：一次开几个 pi 进程，每个进程答一批题，再把答案收回黑板。pi 也可以不经过 fx，直接用 `start-pi.cmd` 开窗口手动答题。

## 目录

| 路径 | 内容 |
|---|---|
| `harness/` | fx 编排层：`fx.py`、`fxlib/`、`profiles/default.toml`（后端、并发、预算）、`tests/` |
| `fx.cmd` | fx 入口 |
| `AGENTS.md` | pi 的工作区规矩 |
| `.pi/` | pi 项目配置：`settings.json`、`mcp.json`、守卫扩展、技能、提示词 |
| `start-pi*.ps1/.cmd` | 本地 / 云端窗口启动脚本 |
| `tools/` | 取证脚本和命令包装（不含它们依赖的第三方程序） |
| `docs/architecture.html` | 架构图（浏览器打开） |
| `docs/工作区说明.md` | 原工作区说明：配置清单、MCP 接入、调优记录、排障 |
| `开赛与发题手册.md`、`比赛发题手册.md` | 比赛当天的操作步骤 |

## 依赖（不在仓库里，要自己装）

- [pi](https://www.npmjs.com/package/@earendil-works/pi-coding-agent) 和 Node 22
- 本地模型服务（OpenAI 兼容，默认 `127.0.0.1:8080`），或云端模型的 key（写在 `%USERPROFILE%\.pi\agent\models.json` / `auth.json`，不进工作区）
- Python 3.13（Miniconda）、dissect 环境（`tools/dissect-env`）、便携 Git Bash（`tools/PortableGit`）、WSL（Ubuntu + Kali）
- 可选：美亚「超级取证大师」、弘连火眼 / 雷电、IDA Pro 9.x、Wireshark、Volatility 3、ALEAPP/iLEAPP、PaddleOCR、SenseVoice 等

脚本里的路径按 `D:\Forensics` 写死，换位置要改 `.pi/settings.json`、`.pi/mcp.json` 和几个启动脚本。
部分测试用到的样例数据（大疆飞行记录等）体积大，没有放进来。

## 常用命令

```powershell
.\prep.cmd E:\检材            # 开赛预处理全部检材
.\fx plan                     # 分题
.\fx go --backend cloud -j 4  # 解题 → 线索回填 → 复核 → 看板
.\fx board                    # 全卷进度
.\start-pi.cmd                # 手动开一个本地 pi 窗口
```
