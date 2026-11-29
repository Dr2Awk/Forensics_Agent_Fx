---
name: gambling-account-mining
description: 涉赌类案件手机检材的账号体系挖掘与研判。把"账号"挖全——本机 App 登录账号 + 涉赌平台自身账号（藏在联系人备注台账里）+ 关联失联渠道账号 + 对应口令 + 服务器资产，并产出含"组织架构"（角色/销售通道/产品报价）与"人物关系"（上下线真人落地，禁止伪介绍）的研判报告。遇到网络赌博/六合彩/私彩/代理推广类案件、需要挖全账号与上下线人员时使用。读取 MYOS 涉赌 App 结果库（微信/QQ/诚信/蝙蝠等 .mfs）用 myos-forensics 的 sqlite_query。全案资金链/人物画像的综合研判走 chat-relation-fund-chain。
---

# 涉赌销售 · 账号体系挖掘与研判

## 最关键认知（否则必漏）
"账号"分三层，缺任何一层都不算挖全：
1. **本机 App 登录账号** —— 在 App 的 Account 登录表里。
2. **涉赌平台账号** —— **不在登录表**，藏在联系人（尤其「诚信 ChengXin」）的 **备注台账** 里。**本案最大发现点、最易忽略。**
3. **关联联系账号** —— 署名/个性签名里的蝙蝠号、飞机(TG)号、备用 QQ/手机号，是"防封号"失联渠道，本机往往无登录态。

## 数据位置与读法
目录：`<检材根>/data/MApps/<App名>{GUID}.mfs`，每 App 一个加密库，**同一 App 可能多实例**（不同登录态/残留），必须逐个读。
- `.mfs` 是美亚加密库：**只能用 myos-forensics 的 `sqlite_query`（内置解密，只读 SELECT）**，禁止用 `tools\sqlq.py` / bash 直查 `.mfs`。原始 `.db` 才用 `tools\sqlq.py`。
- 枚举实例：优先用 overview 返回的库路径；补枚举用 `bash -c 'ls "<检材>/data/MApps"'` 逐层看，禁止递归 `find` 全盘盲扫。
- 不确定表名先 `SELECT name FROM sqlite_master WHERE type='table'`。

### 核心表（表名以 sqlite_master 实见为准，不同版本 ACCOUNT 可能带/不带 IM_）
| 用途 | App | 表 | 关键字段 |
|---|---|---|---|
| 登录账号 | 微信 | `TBL_PR_WEIXIN_[IM_]ACCOUNT` | ACCOUNT / ALIAS / REGIS_NICKNAME / RELID / MSISDN |
| 登录账号 | QQ | `TBL_PR_MOBILEQQ_[IM_]ACCOUNT` | ACCOUNT / REGIS_NICKNAME / SIGN_NAME |
| 登录账号 | 诚信 | `TBL_PR_CHENGXIN_*_ACCOUNT` | ACCOUNT_ID |
| 登录账号 | 蝙蝠 | `TBL_PR_BATCHAT_*_ACCOUNT` | ACCOUNT |
| 联系人/备注 | 诚信 | `TBL_PR_CHENGXIN_IM_CONTACT` | FRIEND_ACCOUNT、FRIEND_NICKNAME、**FRIEND_REMARK** |
| 联系人/备注 | 微信 | `TBL_PR_WEIXIN_IM_CONTACT` | FRIEND_ACCOUNT、FRIEND_REMARK、PERSONAL_DESC(签名) |
| 联系人/备注 | QQ | `TBL_PR_MOBILEQQ_IM_CONTACT` | FRIEND_ACCOUNT、FRIEND_REMARK |
| 消息 | 微信/QQ/诚信 | `TBL_PR_<APP>_IM_CONTACTMSG` | CONTENT、FRIEND_NICKNAME、MAIL_SEND_TIME |

通用规律：`TBL_PR_<APP>_[IM_]ACCOUNT / CONTACT / CONTACTMSG`。

## 交付硬约定（最高优先级）
- **用人类可读标识，禁止裸露实例 GUID**：账号一律写「账号 — 昵称」或「昵称（账号）」。GUID→账号/昵称 的做法 = 读该实例的登录账号表取 ACCOUNT + 昵称。登录表为空 = 空壳/残留库，标注「空白微信库/空白QQ库」，不得回退用 GUID 指代。完整 GUID 只允许出现在附录/证据出处。
- **本轮必答**：以用户当前这条消息为准，别拿上一轮答案顶替；历史已有依据且未要求重查则不重复取证。
- **报告含可视化**：研判报告不得是纯文字长文，须含 KPI 卡、**组织架构 SVG**、**人物关系爆炸图 SVG**、覆盖矩阵、统计条、类型色块。单文件 HTML、自包含（CSS/图形内联、无 CDN/外链）、离线可开、自适应 + `@media print`。
- 两个硬门禁专章、SVG/表格硬约束、上下线落地清单、伪介绍禁令等**详见 `references/deliverable-contract.md`**（写盘前逐条自检）。
- 页脚注明生成工具与版本、数据来源（检材）、生成时间（本机无 Qiko 品牌要求，写清即可）。
- **技能文档/报告模板里禁止写入真实检材数据**（真实账号/手机号/口令/公网 IP/人名备注原文）；示例一律用 `{占位符}`。

## 执行流程（10 步）
1. **枚举实例**：按 overview 列的库路径或 `ls MApps/*.mfs`，统计每 App 实例数。
2. **取登录账号**：每个 Account 表 `SELECT *`；空表也记录（空壳实例）。
3. **挖平台账号（核心）**：读诚信/微信/QQ 的 CONTACT 表，重点 `FRIEND_REMARK`。备注命名规律 =「(人名) + 平台品牌 + 账号 + (服务器IP/上级介绍人)」，示意 `{品牌}{plat_xxx}服{ip}`、`{人名}{品牌} {plat_xxx}`、`{品牌}{plat_a}介绍{plat_b}`，按品牌归类（以备注实见品牌为准）。行多时分页 `LIMIT 27 OFFSET n`。**同步拆上下线**（见下），禁止只收平台号字符串、丢掉备注前缀人名。
4. **提口令**：消息表关键词 `WHERE CONTENT LIKE '%密码%' OR '%账号%' OR '%网址%' OR '%后台%' OR '%上线%' OR '%下家%' OR '%代理%' OR '%介绍%' OR '%报账%' OR '%交款%'`。另查 QQ 收藏、系统备忘录。弱口令以检材原文为准写入，勿在文档固化样例。语音(.amr/.silk/.slk)常口头报口令：`asr <语音目录>` 离线转写后再搜这些关键词。
5. **归集服务器资产**：正则提全部 IP 按网段聚类；备注 `…服<IP>` 直接给服务器；聊天"服务器登录/搭建/租服"补口令用途。
6. **抽关联账号与销售通道**：签名/备注里的蝙蝠号/飞机@/QQ/手机号 → 失联备用；统计群聊与群发助手公告 → 组织架构"销售通道"。
7. **识别枢纽人与角色**：同绑手机号跨 App = 同一操作人；给本机号打角色（主销售/客服发货/业务QQ/飞单/引流），判定线索见 deliverable-contract.md。
8. **组装组织架构图数据**：邻接表 `from | to | 边标签 | 出处`，行数 = SVG 连线数；节点带角色；正文补产品报价 + 品牌密度 + 销售通道。禁止 GUID / 袋装聚合。
9. **组装人物关系**：先填「上下线人员落地清单」，再画爆炸图（优先真人节点）；校验无「操作人→平台号」伪介绍；图边 ⊆ 证据明细。
10. **出报告前跑 deliverable-contract.md 的写盘前自检**。

## 上下线落地（人物关系核心 · 缺则不合格）
备注台账常见 `{人名}{品牌}{平台号}` / `{品牌}{plat_a}介绍{plat_b}` / 带"主管/代理/飞单"词。步骤：
1. 从 FRIEND_REMARK 正则拆出 人名片段/品牌/平台账号/服IP/介绍目标。
2. 用人名片段**反查**同库 CONTACT 的 `FRIEND_NICKNAME`/`FRIEND_REMARK`/`FRIEND_ACCOUNT` 模糊匹配，得真实微信号/QQ 号。
3. 匹配失败仍保留「备注人名片段 + 关联平台号」，角色标「待核验下线」，不得丢弃。
4. 输出强制表「上下线人员落地清单」（角色 | 账号—昵称 | 关联平台账号 | 品牌 | 证据原文/消息摘要）。
5. 图上「介绍」边**至少一端**是落地清单里的真人。禁止「操作人/主号 → 平台账号」冒充介绍（那是组织架构的"台账"边）。

## 易错点
- 微信/QQ 多实例正常，必须逐个读，只看一个会漏号。
- **平台账号不在登录表、在联系人备注** —— 最关键最易忽略。
- 组织架构 ≠ 账号清单（只列表无 SVG/无角色/无报价通道 = 不合格）；人物关系 ≠ 再画一遍组织架构（必须真人上下线，介绍边禁伪介绍）。
- 控制台 GBK：别 print emoji；**SVG 内禁止 emoji**。检材只读；报告写宿主指定路径或工作区输出目录。
- 本机无 `huashu-design` 技能：HTML 由本技能直接自包含落盘，按 deliverable-contract.md 的约束自检。交互式人物爆炸图附件默认不做。

## 参考
- `references/deliverable-contract.md` — 组织架构/人物关系两章硬门禁、SVG/表格硬约束、角色判定、写盘前自检清单。
