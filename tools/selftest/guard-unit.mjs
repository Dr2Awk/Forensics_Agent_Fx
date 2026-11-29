// forensics-guard 单元测试：用 pi 自带的 jiti 加载扩展，伪造 pi/ctx，逐个触发事件。
// 运行：node tools/selftest/guard-unit.mjs（哪台机器都行，不用改路径）
// - pi 的库自动找：环境变量 PI_NODE_MODULES > pi 自管安装的当前版本（~/.pi/agent/install/current-version）
//   > PATH 上 pi 旁边的 node_modules > releases 里最新的版本 > 队友机器的老路径。开头会打印用的是哪一份。
// - 扩展取本脚本所在工作区的 .pi/extensions/forensics-guard.ts。
// - T7 用一份练习会话记录（最后一条回复混进了 <tool_call> 原文）。本机没有就换同样形状的替身，结果里注明；
//   设 GUARD_UNIT_Q5=<会话 .jsonl> 可换成别的记录。
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

const fwd = (p) => p.replace(/\\/g, "/");
const PKG_NAME = "@earendil-works/pi-coding-agent";
const HERE = path.dirname(fileURLToPath(import.meta.url));
const WS = fwd(path.resolve(HERE, "..", ".."));
const EXT = WS + "/.pi/extensions/forensics-guard.ts";
const Q5 = process.env.GUARD_UNIT_Q5 || "<practice-session>.jsonl";
const ROOT = path.join(HERE, "guard-unit-root");

function findPiModules() {
	const has = (nm) => fs.existsSync(path.join(nm, PKG_NAME, "dist", "index.js"));
	const env = process.env.PI_NODE_MODULES;
	if (env) return has(env) ? { nm: env, why: "环境变量 PI_NODE_MODULES" } : { bad: `PI_NODE_MODULES=${env} 里没有 ${PKG_NAME}/dist/index.js` };
	const inst = path.join(os.homedir(), ".pi", "agent", "install");
	const cands = [];
	try {
		const v = fs.readFileSync(path.join(inst, "current-version"), "utf8").trim();
		if (v) cands.push([path.join(inst, "releases", v, "node_modules"), "pi 自管安装的当前版本"]);
	} catch {}
	for (const dir of (process.env.PATH ?? "").split(path.delimiter)) {
		if (dir && ["pi", "pi.cmd"].some((f) => fs.existsSync(path.join(dir, f)))) cands.push([path.join(dir, "node_modules"), `PATH 上的 pi（${dir}）`]);
	}
	const verKey = (v) => v.split(/[.-]/).map((x) => x.padStart(8, "0")).join(".");
	try {
		const vs = fs.readdirSync(path.join(inst, "releases")).sort((a, b) => verKey(b).localeCompare(verKey(a)));
		for (const v of vs) cands.push([path.join(inst, "releases", v, "node_modules"), "releases 里最新的版本"]);
	} catch {}
	cands.push(["C:/Users/Administrator/.pi/agent/install/releases/1.5.0/node_modules", "队友机器的老路径"]);
	for (const [nm, why] of cands) if (has(nm)) return { nm, why };
	return { bad: `找不到 pi 的库（要有 ${PKG_NAME}）：设 PI_NODE_MODULES=<…/node_modules>` };
}
const found = findPiModules();
if (found.bad) {
	console.error(found.bad);
	process.exit(2);
}
const PKG = fwd(path.join(found.nm, PKG_NAME));
console.log(`pi 库：${PKG}（${JSON.parse(fs.readFileSync(path.join(PKG, "package.json"), "utf8")).version}，${found.why}）`);

fs.rmSync(ROOT, { recursive: true, force: true });
fs.mkdirSync(path.join(ROOT, "handoff"), { recursive: true });
fs.writeFileSync(path.join(ROOT, "handoff", "当前任务.md"), "# 当前任务\n- 已确认：U 盘 FAT32\n", "utf8");

// jiti 可能挂在 pi 包自己的 node_modules 里（npm 全局装），也可能提到上一层（pi 自管安装），从 pi 包往上找都能找到
const require = createRequire(PKG + "/package.json");
const { createJiti } = require("jiti");
const jiti = createJiti(import.meta.url, {
	alias: { [PKG_NAME]: PKG + "/dist/index.js" },
});
const mod = await jiti.import(EXT);
const factory = mod.default ?? mod;

// 可控时钟
let now = Date.now();
const realNow = Date.now;
Date.now = () => now;
const advance = (min) => { now += min * 60000; };

const H = {};
let thinking = "medium";
const thinkLog = [];
factory({
	on: (ev, fn) => (H[ev] ??= []).push(fn),
	getThinkingLevel: () => thinking,
	setThinkingLevel: (l) => { thinking = l; thinkLog.push(l); },
});
const fire = async (ev, event, ctx) => {
	let r;
	for (const fn of H[ev] ?? []) r = await fn(event, ctx);
	return r;
};

let tokens = 12000;
let aborted = 0;
let completeImpl = null;
const notes = [];
const ctx = {
	cwd: ROOT,
	getContextUsage: () => ({ tokens }),
	ui: { notify: (m) => notes.push(m) },
	abort: () => aborted++,
	model: { provider: "fake", id: "fake" },
	modelRegistry: { find: () => ({}), complete: (...a) => completeImpl(...a) },
};

let pass = 0, fail = 0;
const ok = (cond, label, extra = "") => {
	if (cond) { pass++; console.log("  PASS", label); }
	else { fail++; console.log("  FAIL", label, extra); }
};
const textOf = (content) => (content ?? []).filter((c) => c?.type === "text").map((c) => c.text).join("\n");

console.log("T1 限时标签");
let r = await fire("before_agent_start", { messageType: "user", prompt: "[限时10] 题目一" }, ctx);
ok(r?.message?.content?.includes("6 分钟后只收尾") && r.message.content.includes("10 分钟后取证工具会被禁用"), "预算消息 6/10", JSON.stringify(r));

console.log("T2 bash 超长输出截断");
const big = Array.from({ length: 4000 }, (_, i) => `line ${i + 1} ${"x".repeat(5)}`).join("\n");
r = await fire("tool_result", { toolName: "bash", input: { command: "seq" }, content: [{ type: "text", text: big }] }, ctx);
let t = textOf(r?.content);
ok(t.length < 6000 + 400, `截断后长度 ${t.length}`);
ok(t.includes("guard 截断") && t.includes("line 1 ") && t.includes("line 4000 "), "保留头尾 + 截断提示");
const m = t.match(/已存到 (\S+?)；/);
ok(m && fs.existsSync(m[1]) && fs.readFileSync(m[1], "utf8") === big, "全文已存盘且一致", m?.[1]);
ok(/\[guard\] 已用 0\.0\/10 分钟 · 上下文约 12K$/.test(t), "页脚格式", t.slice(-80));

console.log("T3 读文档放宽、读普通文件按 16000");
r = await fire("tool_result", { toolName: "read", input: { path: "D:/Forensics/.pi/skills/x/SKILL.md" }, content: [{ type: "text", text: "a".repeat(20000) }] }, ctx);
ok(!textOf(r.content).includes("guard 截断"), "SKILL.md 20000 字不截");
r = await fire("tool_result", { toolName: "read", input: { path: "D:/Forensics/case/a.txt" }, content: [{ type: "text", text: "a".repeat(20000) }] }, ctx);
ok(textOf(r.content).includes("guard 截断"), "普通文件 20000 字截断");
r = await fire("tool_result", { toolName: "bash", input: { command: "ls" }, content: [{ type: "image", data: "x" }] }, ctx);
ok(r.content.length === 2 && r.content[1].type === "text" && r.content[1].text.startsWith("[guard]"), "无文本结果也加页脚");

console.log("T4 软限");
advance(6.2);
r = await fire("tool_result", { toolName: "bash", input: {}, content: [{ type: "text", text: "ok" }] }, ctx);
ok(textOf(r.content).includes("已过软限时"), "6.2 分钟提示软限");
tokens = 50000;
r = await fire("tool_result", { toolName: "bash", input: {}, content: [{ type: "text", text: "ok" }] }, ctx);
ok(!textOf(r.content).includes("上下文偏大"), "50K 还不提示（压缩线 80K）");
tokens = 66000;
r = await fire("tool_result", { toolName: "bash", input: {}, content: [{ type: "text", text: "ok" }] }, ctx);
ok(textOf(r.content).includes("上下文偏大") && textOf(r.content).includes("handoff"), "66K 提示上下文偏大（详答提到 handoff）");
tokens = 12000;

console.log("T5 硬限：只放行 wp.py / handoff");
advance(4);
r = await fire("tool_call", { toolName: "bash", input: { command: "dx tools/linux_facts.py x.img" } }, ctx);
ok(r?.block === true && r.terminate === false && r.reason.includes("硬限时"), "取证命令被拦");
ok((await fire("tool_call", { toolName: "bash", input: { command: "python tools/wp.py add --q 1" } }, ctx)) === undefined, "wp.py 放行");
ok((await fire("tool_call", { toolName: "write", input: { path: "D:/Forensics/handoff/当前任务.md" } }, ctx)) === undefined, "写 handoff 放行");
ok((await fire("tool_call", { toolName: "read", input: { path: "D:/Forensics/wp/WP-0001.md" } }, ctx)) === undefined, "读 wp 放行");
await fire("tool_call", { toolName: "grep", input: { pattern: "x" } }, ctx);
await fire("tool_call", { toolName: "bash", input: { command: "ls" } }, ctx);
r = await fire("tool_call", { toolName: "bash", input: { command: "ls" } }, ctx);
ok(r?.terminate === true, "第 4 次拦截时 terminate=true");

console.log("T6 硬限 + 8 分钟强制中止");
advance(8.1);
r = await fire("tool_call", { toolName: "bash", input: { command: "ls" } }, ctx);
ok(r?.block === true && aborted === 1, "tool_call 时中止一次");
await fire("turn_start", {}, ctx);
ok(aborted === 1, "turn_start 不重复中止");

console.log("T7 收尾检查（Q5 真实最后一条回复）");
let lastAsst, q5label = "Q5 回复触发提醒", standIns = 0;
if (fs.existsSync(Q5)) {
	const lines = fs.readFileSync(Q5, "utf8").split("\n").filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
	lastAsst = [...lines].reverse().find((e) => e.message?.role === "assistant")?.message;
	console.log("  Q5 最后一条回复:", JSON.stringify(textOf(lastAsst?.content)).slice(0, 160));
} else {
	// 那份记录在队友机器上。替身照它的毛病做：模型把工具调用当正文吐出来，回复里没有可读的答案
	standIns++;
	q5label = "替身：混进 <tool_call> 原文的回复触发提醒";
	console.log(`  SKIP 真实记录不在本机（${Q5}），改用替身；设 GUARD_UNIT_Q5=<会话 .jsonl> 可测真实记录`);
	lastAsst = { role: "assistant", content: [{ type: "text", text: "先看分区表。\n<tool_call>\n<function=bash>\n<parameter=command>\nmmls x.E01\n</parameter>\n</function>\n</tool_call>" }] };
}
// 和 pi 1.5.0 一样：钩子拿到的上下文最后一条是助手的回答，所以 canContinue 是 false；追加提醒消息之后 pi 自己再算一遍才变成 true。
// 以前这里写死 true，掩盖了守卫入口要求 canContinue 为 true、实机从来提醒不出去的问题（第 4i 轮实测）
const settleEv = (msg) => ({ outcome: "completed", entries: [{ type: "x" }], continue: false, context: { canContinue: false, contextMessages: [{ role: "user", content: "q" }, msg] } });
await fire("before_agent_start", { messageType: "user", prompt: "第二题" }, ctx);
r = await fire("agent_before_settle", settleEv(lastAsst), ctx);
ok(r?.continue === true && r.entries.length === 2 && r.entries[1].customType === "forensics-guard", q5label, JSON.stringify(r)?.slice(0, 200));
r = await fire("agent_before_settle", settleEv(lastAsst), ctx);
ok(r === undefined, "同一题只提醒一次");
await fire("before_agent_start", { messageType: "user", prompt: "第三题" }, ctx);
r = await fire("agent_before_settle", settleEv({ role: "assistant", content: [{ type: "thinking", thinking: "..." }] }), ctx);
ok(r?.continue === true, "空回复触发提醒");
await fire("before_agent_start", { messageType: "user", prompt: "第四题" }, ctx);
r = await fire("agent_before_settle", settleEv({ role: "assistant", content: [{ type: "text", text: "答案：FAT32。依据：BPB。置信度：高" }] }), ctx);
ok(r === undefined, "正常回复不提醒");
r = await fire("agent_before_settle", { ...settleEv({ role: "assistant", content: [] }), outcome: "aborted" }, ctx);
ok(r === undefined, "中止的回合不提醒");

console.log("T8 [不限时] 与追问沿用");
r = await fire("before_agent_start", { messageType: "user", prompt: "[不限时] 第五题" }, ctx);
ok(r === undefined, "不限时不注入预算消息");
advance(100);
ok((await fire("tool_call", { toolName: "bash", input: { command: "ls" } }, ctx)) === undefined, "不限时 100 分钟后仍放行");
r = await fire("before_agent_start", { messageType: "user", prompt: "继续" }, ctx);
ok(r === undefined, "追问“继续”沿用不限时");
r = await fire("before_agent_start", { messageType: "user", prompt: "[限时4] 第六题" }, ctx);
ok(r?.message?.content?.includes("2 分钟后只收尾"), "新标签生效 2/4");
r = await fire("before_agent_start", { messageType: "user", prompt: "再查一下" }, ctx);
ok(r?.message?.content?.includes("4 分钟后取证工具"), "追问沿用 4 分钟");
ok((await fire("before_agent_start", { messageType: "steer", prompt: "x" }, ctx)) === undefined, "非 user 消息忽略");

console.log("T9 接管压缩：模型摘要");
const msgs = [];
for (let i = 0; i < 40; i++) {
	msgs.push({ role: "user", content: [{ type: "text", text: i === 0 ? "题目：U 盘文件系统？" : "继续" }], timestamp: 1 });
	msgs.push({ role: "assistant", content: [{ type: "text", text: `第 ${i} 步` }, { type: "toolCall", id: `c${i}`, name: "bash", arguments: { command: `dx script${i}.py` } }], timestamp: 1, api: "openai-completions", provider: "x", model: "x", usage: { input: 1, output: 1, cacheRead: 0, cacheWrite: 0, totalTokens: 2, cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 } }, stopReason: "toolUse" });
	msgs.push({ role: "toolResult", toolCallId: `c${i}`, toolName: "bash", content: [{ type: "text", text: "R".repeat(3000) + "\n[guard] 已用 1/15 分钟" }], isError: false, timestamp: 1 });
}
let seenReq = null;
completeImpl = async (model, c, opts) => {
	seenReq = { c, opts };
	return { role: "assistant", content: [{ type: "text", text: "1. 已确认：FAT32\n2. 已排除：无\n3. 候选：FAT32 高\n4. 下一步：写 WP" }], stopReason: "stop", usage: { input: 100, output: 20 } };
};
const prep = { firstKeptEntryId: "e42", messagesToSummarize: msgs, turnPrefixMessages: [], isSplitTurn: false, tokensBefore: 60000, previousSummary: undefined, fileOps: {}, settings: {} };
r = await fire("session_before_compact", { preparation: prep, signal: new AbortController().signal, reason: "threshold" }, ctx);
const s = r?.compaction?.summary ?? "";
ok(s.includes("## 原始任务（原文）") && s.includes("## 进度摘要") && s.includes("已确认：FAT32") && s.includes("## 计时"), "摘要结构");
ok(s.includes("## handoff/当前任务.md（节选）") && s.includes("U 盘 FAT32"), "带上 handoff");
ok(s.includes("题目：U 盘文件系统？") && s.includes("（追问）再查一下") && s.includes("[限时10] 题目一"), "原题 + 追问都在", JSON.stringify(s.slice(0, 300)));
ok(r.compaction.firstKeptEntryId === "e42" && r.compaction.tokensBefore === 60000, "保留 firstKeptEntryId/tokensBefore");
ok(seenReq?.opts?.maxTokens === 2500 && seenReq.opts.cacheRetention === "none" && !("reasoning" in seenReq.opts), "请求参数：2500 上限、无思考");
const reqText = seenReq.c.messages[0].content[0].text;
ok(!reqText.includes("[guard]"), "记录里去掉了 [guard] 页脚");
ok(reqText.length < 52000, `记录长度 ${reqText.length} < 52000`);
console.log("  summary 前 200 字:", JSON.stringify(s.slice(0, 200)));

console.log("T10 接管压缩：模型失败 → 机械摘录");
completeImpl = async () => { throw new Error("boom"); };
r = await fire("session_before_compact", { preparation: { ...prep, previousSummary: "## 原始任务（原文）\n题目：U 盘文件系统？\n## 进度摘要\n旧摘要" }, signal: new AbortController().signal }, ctx);
const s2 = r?.compaction?.summary ?? "";
ok(s2.includes("机械摘录") && s2.includes("### 最近的操作") && s2.includes("旧摘要"), "兜底摘要");
completeImpl = async () => ({ content: [{ type: "text", text: "很长的摘要" }], stopReason: "length" });
r = await fire("session_before_compact", { preparation: prep, signal: new AbortController().signal }, ctx);
ok(r.compaction.summary.includes("被截断"), "length 截断仍保存");
const acUser = new AbortController();
completeImpl = async () => { acUser.abort(); throw new Error("aborted"); };
r = await fire("session_before_compact", { preparation: prep, signal: acUser.signal }, ctx);
ok(r?.cancel === true, "用户中止 → cancel");

console.log("T11 新会话实例：默认计时、原题在前追问在后");
const H2 = {};
factory({ on: (ev, fn) => (H2[ev] ??= []).push(fn) });
const fire2 = async (ev, event) => { let x; for (const fn of H2[ev] ?? []) x = await fn(event, ctx); return x; };
r = await fire2("before_agent_start", { messageType: "user", prompt: "原题X：分区类型？" });
ok(r?.message?.content?.includes("8 分钟后只收尾") && r.message.content.includes("15 分钟后"), "新实例回到默认 8/15");
await fire2("before_agent_start", { messageType: "user", prompt: "继续" });
completeImpl = async () => ({ content: [{ type: "text", text: "摘要" }], stopReason: "stop" });
const msgs2 = [{ role: "user", content: [{ type: "text", text: "原题X：分区类型？" }], timestamp: 1 }, ...msgs.slice(1, 6)];
r = await fire2("session_before_compact", { preparation: { ...prep, messagesToSummarize: msgs2 }, signal: new AbortController().signal });
const s3 = r.compaction.summary;
ok(/## 原始任务（原文）\n原题X：分区类型？\n（追问）继续\n\n## 进度摘要/.test(s3), "原题 + 追问、不重复", JSON.stringify(s3.slice(0, 120)));

console.log("T12 快答模式");
const ansMd = path.join(ROOT, "wp", "answers.md");
const ansJl = path.join(ROOT, "wp", "answers.jsonl");
const readJl = () => (fs.existsSync(ansJl) ? fs.readFileSync(ansJl, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)) : []);
const before = readJl().length;
thinking = "medium"; thinkLog.length = 0;
r = await fire("before_agent_start", { messageType: "user", prompt: "[快答] VTM-1 的系统版本？" }, ctx);
ok(r?.message?.content?.includes("快答模式，限时 2/4 分钟") && r.message.content.includes("每道题只回三行") && r.message.content.includes("不写 WP"), "快答预算消息 2/4", JSON.stringify(r)?.slice(0, 200));
ok(thinking === "low" && thinkLog.join() === "low", "思考档位降到 low", thinkLog.join());
advance(2.1);
r = await fire("tool_result", { toolName: "bash", input: {}, content: [{ type: "text", text: "ok" }] }, ctx);
ok(textOf(r.content).includes("/4 分钟") && textOf(r.content).includes("已过软限时"), "快答 2.1 分钟过软限", textOf(r.content).slice(-80));
ok(!textOf(r.content).includes("写 WP"), "快答软限页脚不让写 WP", textOf(r.content).slice(-80));
const tkSave = tokens;
tokens = 70000;
r = await fire("tool_result", { toolName: "bash", input: {}, content: [{ type: "text", text: "ok" }] }, ctx);
ok(textOf(r.content).includes("上下文偏大") && !textOf(r.content).includes("handoff"), "快答上下文偏大页脚不让写 handoff", textOf(r.content).slice(-80));
tokens = tkSave;
advance(2);
r = await fire("tool_call", { toolName: "bash", input: { command: "grep x case/VTM-1/facts.md" } }, ctx);
ok(r?.block === true && r.reason.includes("每道题三行") && !r.reason.includes("wp.py"), "快答硬限提示不提 WP", r?.reason);
await fire("agent_end", { messages: [{ role: "user", content: "q" }, { role: "assistant", content: [{ type: "text", text: "答案：17.5\n依据：case/VTM-1\n口径：ProductVersion" }] }] }, ctx);
await fire("agent_settled", { aborted: false }, ctx);
await fire("agent_settled", { aborted: false }, ctx);
let jl = readJl();
ok(jl.length === before + 1 && jl.at(-1).mode === "快答" && jl.at(-1).a.includes("答案：17.5") && jl.at(-1).q.includes("VTM-1 的系统版本"), "答案自动记录一次（快答）", JSON.stringify(jl.at(-1)));
ok(fs.readFileSync(ansMd, "utf8").includes("答案：17.5") && fs.readFileSync(ansMd)[0] === 0xef, "answers.md 有内容且带 BOM");
r = await fire("before_agent_start", { messageType: "user", prompt: "第二问：IMEI？" }, ctx);
ok(r?.message?.content?.includes("快答模式，限时 2/4 分钟") && thinkLog.length === 1, "追问沿用快答，不重复切档位");
await fire("agent_end", { messages: [{ role: "assistant", content: [{ type: "toolCall", id: "x", name: "bash", arguments: {} }] }] }, ctx);
await fire("agent_settled", { aborted: true }, ctx);
jl = readJl();
ok(jl.length === before + 2 && jl.at(-1).aborted === true && jl.at(-1).a.includes("被中止"), "中止的题也记一条", JSON.stringify(jl.at(-1)));
r = await fire("before_agent_start", { messageType: "user", prompt: "[详答] 画出 WiFi 证据链" }, ctx);
ok(r?.message?.content?.includes("8 分钟后只收尾") && thinking === "medium", "[详答] 回到 8/15 并恢复思考档位", thinking);
await fire("agent_end", { messages: [{ role: "assistant", content: [{ type: "text", text: "详细答案" }] }] }, ctx);
await fire("agent_settled", { aborted: false }, ctx);
ok(readJl().at(-1).mode === "详答", "普通模式也记录");
r = await fire("before_agent_start", { messageType: "user", prompt: "[快答][限时6] 三道题" }, ctx);
ok(r?.message?.content?.includes("快答模式，限时 3/6 分钟"), "快答 + 限时6 → 3/6");
r = await fire("before_agent_start", { messageType: "user", prompt: "[限时10] 深挖" }, ctx);
ok(r?.message?.content?.includes("6 分钟后只收尾") && !r.message.content.includes("快答"), "[限时10] 单独出现 → 普通模式");

console.log("T13 命令超时 + 案件地图");
fs.mkdirSync(path.join(ROOT, "case"), { recursive: true });
const mapP = path.join(ROOT, "case", "MAP.md");
fs.writeFileSync(mapP, "# 案件地图\n- PC：Windows 10", "utf8");
r = await fire("before_agent_start", { messageType: "user", prompt: "[快答] 两道题" }, ctx);
ok(r?.message?.content?.includes("<案件地图 case/MAP.md>") && r.message.content.includes("Windows 10") && r.message.content.includes("cs 关键词"), "快答消息带案件地图和 cs 提示", r?.message?.content?.slice(-120));
r = await fire("before_agent_start", { messageType: "user", prompt: "[快答] 第二批" }, ctx);
ok(r?.message?.content && !r.message.content.includes("<案件地图"), "同一会话地图只发一次");
let inp = { command: "cs 微信" };
await fire("tool_call", { toolName: "bash", input: inp }, ctx);
ok(inp.timeout === 120, "快答 bash 默认补 120 秒", String(inp.timeout));
inp = { command: "grep -r x /", timeout: 9999 };
await fire("tool_call", { toolName: "powershell", input: inp }, ctx);
ok(inp.timeout === 300, "快答显式超时封顶 300", String(inp.timeout));
inp = { command: "dx tools/leapp.py a.img --name P" };
await fire("tool_call", { toolName: "bash", input: inp }, ctx);
ok(inp.timeout === 600, "快答长任务放宽到 600", String(inp.timeout));
inp = { command: "dx tools/fslist.py cat a.img \"fs1:/x\"" };
await fire("tool_call", { toolName: "bash", input: inp }, ctx);
ok(inp.timeout === 120, "fslist cat 不算长任务", String(inp.timeout));
inp = { command: "dx tools/fslist.py ls a.img \"fs1:/data\"" };
await fire("tool_call", { toolName: "bash", input: inp }, ctx);
ok(inp.timeout === 120, "fslist ls 不算长任务", String(inp.timeout));
inp = { command: "python tools/mem.py a.vmem --name M --run windows.filescan" };
await fire("tool_call", { toolName: "bash", input: inp }, ctx);
ok(inp.timeout === 600, "mem.py 算长任务", String(inp.timeout));
inp = { command: "vol -f a.vmem windows.pslist" };
await fire("tool_call", { toolName: "bash", input: inp }, ctx);
ok(inp.timeout === 600, "vol 算长任务", String(inp.timeout));
inp = { command: "grep -i vol tmp/volumes.txt" };
await fire("tool_call", { toolName: "bash", input: inp }, ctx);
ok(inp.timeout === 120, "含 vol 字样的普通命令不算长任务", String(inp.timeout));
inp = { path: "a.txt" };
await fire("tool_call", { toolName: "read", input: inp }, ctx);
ok(inp.timeout === undefined, "read 不加超时");
r = await fire("before_agent_start", { messageType: "user", prompt: "[详答] 深挖" }, ctx);
inp = { command: "ls" };
await fire("tool_call", { toolName: "bash", input: inp }, ctx);
ok(inp.timeout === 900, "详答默认 900", String(inp.timeout));
inp = { command: "x", timeout: 30 };
await fire("tool_call", { toolName: "bash", input: inp }, ctx);
ok(inp.timeout === 30, "显式小超时保留", String(inp.timeout));
fs.writeFileSync(mapP, "# 案件地图\n- PC：Windows 11", "utf8");
const later = new Date(realNow() + 5000);
fs.utimesSync(mapP, later, later);
r = await fire("before_agent_start", { messageType: "user", prompt: "[快答] 第三批" }, ctx);
ok(r?.message?.content?.includes("Windows 11"), "地图更新后再发一次");
r = await fire("before_agent_start", { messageType: "user", prompt: "[不限时] 慢慢查" }, ctx);
ok(r === undefined || !r.message?.content?.includes("<案件地图"), "不限时且地图没变 → 不重复发");

console.log("T14 拦截火眼语义搜索（抢显存）");
for (const c of ['ges search "转账"', "ges --cid 1 search 红包", "ges --no-daemon index create", '"/d/GoldenEyesV4/skills/ges-case-analysis/bin/ges.exe" search x', "cd case && ges.exe search 微信"]) {
	r = await fire("tool_call", { toolName: "bash", input: { command: c } }, ctx);
	ok(r?.block === true && r.reason.includes("cs 关键词"), `拦截：${c}`);
}
for (const c of ['ges grep "search" --syntax keyword --path /case/', "ges ls /case/", "ges copy /case/x --dest tmp/", "cs search", "ges read /case/index.csv"]) {
	r = await fire("tool_call", { toolName: "bash", input: { command: c } }, ctx);
	ok(r === undefined, `放行：${c}`);
}
process.env.PI_ALLOW_GES_SEARCH = "1";
r = await fire("tool_call", { toolName: "bash", input: { command: "ges search x" } }, ctx);
ok(r === undefined, "PI_ALLOW_GES_SEARCH=1 时放行");
delete process.env.PI_ALLOW_GES_SEARCH;

console.log("T14b 拦截火眼挂载里的递归 grep（实测整个分区超过 120 秒）");
for (const c of [
	'grep -ran "李宁" "C:/hlnet/1-1794325809/手机-data.img/分区3" 2>/dev/null | head -20',
	"grep -r -l 好处费 /c/hlnet/1-1/分区3",
	'cd "C:/hlnet/1-1/分区3" && grep -R "x" .',
	"timeout 60 grep --recursive -a foo C:/hlnet/x",
	'D="C:/hlnet/1-1/分区3"; egrep -rl "a|b" "$D"',
	'grep -E "a|b" -r C:/hlnet/x | head',
]) {
	r = await fire("tool_call", { toolName: "bash", input: { command: c } }, ctx);
	ok(r?.block === true && r.reason.includes("cs 词 --raw") && r.reason.includes("rg -a -n -F"), `拦截：${c}`);
}
for (const c of [
	'grep -c 李宁 "C:/hlnet/1-1/分区3/data/x.db"',
	"grep -rn 李宁 case/",
	'rg -a -n -F 李宁 "C:/hlnet/1-1/分区3"',
	"grep -n x C:/hlnet/a/b.txt | sort -rn | head",
	'grep -n " -r" C:/hlnet/a/b.txt',
	"cs 李宁 --raw",
	'find "C:/hlnet/1-1/分区3" -maxdepth 3 -name "*.db" | head',
]) {
	r = await fire("tool_call", { toolName: "bash", input: { command: c } }, ctx);
	ok(r === undefined, `放行：${c}`);
}
// 单个文件上的 grep -r 不慢，放行（4e 轮误拦过一次）；目录照样拦
const HL = (ROOT + "/hlnet/1-1/分区3/data/im.x/www").replace(/\\/g, "/");
fs.mkdirSync(HL, { recursive: true });
fs.writeFileSync(HL + "/app-service.js", "测试IM", "utf8");
const HLd = "/" + HL[0].toLowerCase() + HL.slice(2);
for (const c of [
	`grep -rhoE "测试IM" "${HL}/app-service.js" | sort | uniq -c`,
	`M="${HL}"; grep -rhoE "测试IM[^\\"',]{0,6}" "$M/app-service.js" 2>/dev/null | sort | uniq -c | head`,
	`grep -rn 测试IM ${HLd}/app-service.js`,
]) {
	r = await fire("tool_call", { toolName: "bash", input: { command: c } }, ctx);
	ok(r === undefined, `放行（目标是文件）：${c.slice(0, 70)}`);
}
for (const c of [`grep -r x "${HL}"`, `M="${HL}"; grep -rl x "$M"`, `grep -r x "${HL}/app-service.js" "${HL}"`, `grep -r x "${HL}/没有这个.js"`]) {
	r = await fire("tool_call", { toolName: "bash", input: { command: c } }, ctx);
	ok(r?.block === true, `拦截（目录或不存在）：${c.slice(0, 70)}`);
}
process.env.PI_ALLOW_GREP_R = "1";
r = await fire("tool_call", { toolName: "bash", input: { command: "grep -r x C:/hlnet/a" } }, ctx);
ok(r === undefined, "PI_ALLOW_GREP_R=1 时放行");
delete process.env.PI_ALLOW_GREP_R;

console.log("T15 快答规则：格式示例不是答案、不写 handoff");
r = await fire("before_agent_start", { messageType: "user", prompt: "[快答] 第四批" }, ctx);
ok(r?.message?.content?.includes("8. 【答案格式】里的示例只表示格式"), "快答规则含第 8 条（格式示例不是答案）", r?.message?.content?.slice(-200));
ok(r?.message?.content?.includes("答案行写 6.3.2") && r?.message?.content?.includes("多出来的部分写进口径"), "快答规则第 8 条：段数照示例，多出来的写口径（第 4g 轮又写成四段）");
// 复盘教训只写方法、不写练习题的答案：写了答案，再拿同一套题练就量不出真实水平（第 4d–4g 轮吃过这个亏）
// 词表用 base64 存：写成明文的话，这个文件本身就在工作区里，pi 一 grep 就翻到练习题答案。这个文件里其余用例的数值都是编的。
const LEAK = JSON.parse(Buffer.from("WyI5LjEuMCIsICIxMzQ1NCIsICLlupTkuLogMTQiLCAiS0dFQURRRiIsICIyMTE4MDU0MDA2MTYiLCAiNTM2NzY2IiwgImltLnRpYW5zaGl1LmNvbSIsICIxMzEuNDIiLCAiMTU6MjM6NTMiLCAiMTAw5LiHIiwgIuWkqeWkqUlNIiwgIumHjueBq0lNIiwgIuW9lemfs+acuiIsICJ2b2ljZXJlY29yZGVyIiwgInZyZWNvcmRlciIsICLliarmmKDkuJPkuJrniYgiLCAiODk4NTIxMjIyMDYwMjA5OTg0MTkiLCAid2hvaXNob2dhbkBnbWFpbC5jb20iLCAiZjg6Mzg6ODA6YmI6ZjU6MjgiLCAiNzMxNjQ3NzAyLjAiLCAiNTQwMjMxMzU5MzQzOSIsICJTYW1zdW5nIFNNLUc5MzBGIiwgIjM4MzY0MDM2MjYxNDIiLCAiMjAyNS0wNC0xNSAxOToyOToyMyIsICJJTUdfMDA4My5IRUlDIiwgIjIwMjUtMDQtMTcgMDk6MTA6MDMiLCAiSU1HXzAwMTAuTU9WIiwgIkRpc2NyZWV0IiwgIkRpc2NyZWV0Q2FtZXJhQXBwXzE3NDQ3OTA5NTkzNTIucG5nIiwgIjIwMjUtMDQtMTYgMTY6MDk6MTkiLCAiV2hhdOKAmXMgdGhhdCBtZWFuIiwgIjIwMjUtMDQtMTYgMTM6NTA6MDYiLCAiQ2xhdWRlLTMtSGFpa3UiLCAid3hpZF9jOXh5c3BnbHViNzUxMiIsICI4NTI1NDk3NDQwNkBzLndoYXRzYXBwLm5ldCIsICIxMjAzNjM0MTcyMDQ3NTMxOTJAZy51cyIsICJXZSBhcmUgMyIsICJTcG9ydHNtZW4iLCAiODUyNTQ5NzQ0MDZAcy53aGF0c2FwcC5uZXQiLCAiMjAyNS0wNC0yNSAxNjo1Nzo1NSIsICIyMi4zMzc2NTUsIDExNC4xMzk0NDEiLCAiMjAyNS0wNS0xNiAxMTozMzoxNSIsICIyMi4yNzg4NDg3MjY4MTk5ODQsIDExNC4yOTA2MjE5NjI3MTc4MSIsICJGYWkgS2VlIFNlYWZvb2QgUmVzdGF1cmFudCIsICIweGUzNkQ0YkNmMDEzMkI4RGM3MzE3QzJGYjliZmExODQ1NjI5RjY2MzgiLCAiMjAyNS0wNC0yNiAxMTo1MDo0NyIsICJkdWVfZGlsaWdlbmNlIiwgIkFFUyhUd29maXNoKSIsICIweDU0OGRhZkRlNEIxN2Q3ZDNDOTQ4NUU3OUIzQjUwMTg4MDFDNzg1NUUiLCAiMHg2MTQ0QUNmZGY4NGJiRUM2YmNjQjMxMDUxNkE4OUQ0YjNlZTQ4YzFBIiwgIjE4M2I4ZTBjNjM2NWZlZTgzNDQ3OTI2OTE0MWEzZjkxIl0=", "base64").toString("utf8"));
const leakFiles = [];
const walkLeak = (d, re) => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name); if (e.isDirectory()) walkLeak(p, re); else if (re.test(e.name)) leakFiles.push(p); } };
walkLeak(WS + "/.pi/skills", /\.(md|py)$/);
for (const e of fs.readdirSync(WS + "/tools")) if (e.endsWith(".py")) leakFiles.push(path.join(WS, "tools", e));
const leakText = leakFiles.map((p) => `@@${p}\n` + fs.readFileSync(p, "utf8")).join("\n");
for (const [name, txt] of [["快答规则", r?.message?.content ?? ""], ["AGENTS.md", fs.readFileSync(WS + "/AGENTS.md", "utf8")], ["README.md", fs.readFileSync(WS + "/README.md", "utf8")], ["守卫源码", fs.readFileSync(EXT, "utf8")], [`技能和 tools/*.py（${leakFiles.length} 个文件）`, leakText], ["这个自测文件", fs.readFileSync(new URL(import.meta.url), "utf8")]]) {
	const hit = LEAK.filter((s) => txt.includes(s));
	ok(hit.length === 0, `${name} 里没有练习题的答案（教训只写方法，不写数）`, hit.join(","));
}
ok(r?.message?.content?.includes("不写也不更新 handoff"), "快答规则第 5 条写明不写 handoff");
ok(r?.message?.content?.includes("9. APP 题") && r?.message?.content?.includes("tools/apkpack.py <包名>"), "快答规则第 9 条（APP 题先跑 apkpack）");
ok(/7\. 要口令[^\n]*不要爆破[^\n]*wp\.py hold --q 题号/.test(r?.message?.content ?? ""), "快答规则第 7 条：找不到口令就 wp.py hold 登记给人处理，不猜不爆破");
ok(r?.message?.content?.includes("fslist.py ls|cat"), "快答规则第 3 条提到 fslist ls");
ok(r?.message?.content?.includes("答案行只填真实条目数") && r?.message?.content?.includes("Bookmarks 根目录"), "快答规则第 6 条：计数不算文件夹/根节点（第 4f 轮答成 15）");

console.log("T16 快答答完后的阈值压缩：不调模型");
let called = 0;
completeImpl = async () => { called++; return { content: [{ type: "text", text: "模型摘要X" }], stopReason: "stop" }; };
const uMsg = (text) => ({ role: "user", content: [{ type: "text", text }], timestamp: 1 });
const aMsg = (text, call) => ({ role: "assistant", content: [{ type: "text", text }, ...(call ? [{ type: "toolCall", id: call, name: "bash", arguments: { command: `cs ${call}` } }] : [])], timestamp: 1, api: "openai-completions", provider: "x", model: "x", usage: { input: 1, output: 1, cacheRead: 0, cacheWrite: 0, totalTokens: 2, cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 } }, stopReason: call ? "toolUse" : "stop" });
// 本批的题也在要压缩的消息里（做到一半）
const withCur = (p) => ({ ...prep, messagesToSummarize: [...msgs, uMsg(p), uMsg("[guard] 快答模式\n1. 第一步用 cs 搜")] });
// 要压缩的全是前几批（本批的题在保留区）：第四批题、守卫注入的规则、一轮工具、最终回答
const earlierPrep = { ...prep, messagesToSummarize: [
	uMsg("[快答] 第四批 11. 书签几条？"), uMsg("[guard] 快答模式，限时 8/12 分钟\n1. 第一步用 cs 搜"),
	aMsg("先搜", "书签"), { role: "toolResult", toolCallId: "书签", toolName: "bash", content: [{ type: "text", text: "28 行" }], isError: false, timestamp: 1 },
	aMsg("11.\n答案：27"),
] };
await fire("before_agent_start", { messageType: "user", prompt: "[快答] 第五批" }, ctx);
r = await fire("session_before_compact", { preparation: withCur("[快答] 第五批"), signal: new AbortController().signal, reason: "threshold" }, ctx);
ok(called === 1 && r?.compaction?.summary?.includes("模型摘要X"), "快答做题途中（本批的题也要压缩）照常调模型");
r = await fire("session_before_compact", { preparation: earlierPrep, signal: new AbortController().signal, reason: "threshold" }, ctx);
const s4 = r?.compaction?.summary ?? "";
ok(called === 1 && s4.includes("要压缩的都是前几批") && s4.includes("### 前几批的最终回答") && s4.includes("【题】[快答] 第四批 11. 书签几条？") && s4.includes("答案：27"), "要压缩的都是前几批（本批的题在保留区）→ 不调模型，留下前几批的最终回答", s4.slice(0, 400));
const s4ans = s4.split("### 前几批的最终回答")[1]?.split("### 最近的操作")[0] ?? "";
ok(s4ans.includes("答案：27") && !s4ans.includes("[guard]") && !s4ans.includes("先搜"), "守卫注入的规则不当题目、中间轮的文字不当最终回答", s4ans);
await fire("agent_end", { messages: [{ role: "assistant", content: [{ type: "text", text: "17. 答案：5" }] }], willRetry: false }, ctx);
r = await fire("session_before_compact", { preparation: prep, signal: new AbortController().signal, reason: "threshold" }, ctx);
const s5 = r?.compaction?.summary ?? "";
ok(called === 1 && s5.includes("快答答完后机械摘录") && s5.includes("17. 答案：5") && s5.includes("### 最近的操作") && r.compaction.firstKeptEntryId === "e42", "快答答完后不调模型，摘要带最终回答", s5.slice(0, 200));
r = await fire("session_before_compact", { preparation: prep, signal: new AbortController().signal, reason: "overflow" }, ctx);
ok(called === 2, "超出上下文窗口（overflow）仍调模型");
await fire("turn_start", {}, ctx);
r = await fire("session_before_compact", { preparation: withCur("[快答] 第五批"), signal: new AbortController().signal, reason: "threshold" }, ctx);
ok(called === 3, "答完后又开始新一轮（重试）→ 照常调模型");
await fire("agent_end", { messages: [{ role: "assistant", content: [{ type: "text", text: "17. 答案：5" }] }] }, ctx);
await fire("before_agent_start", { messageType: "user", prompt: "[快答] 第六批" }, ctx);
r = await fire("session_before_compact", { preparation: withCur("[快答] 第六批"), signal: new AbortController().signal, reason: "threshold" }, ctx);
ok(called === 4, "下一批做到一半（本批的题也要压缩）又按正常压缩");
r = await fire("session_before_compact", { preparation: earlierPrep, signal: new AbortController().signal, reason: "threshold" }, ctx);
ok(called === 4 && r?.compaction?.summary?.includes("要压缩的都是前几批"), "下一批开头一两轮就过线、要压缩的都是前几批 → 不调模型");
r = await fire("session_before_compact", { preparation: earlierPrep, signal: new AbortController().signal, reason: "overflow" }, ctx);
ok(called === 5, "同样情况但是超出上下文窗口（overflow）→ 仍调模型");
await fire("before_agent_start", { messageType: "user", prompt: "[详答] 深挖" }, ctx);
await fire("agent_end", { messages: [{ role: "assistant", content: [{ type: "text", text: "详答完" }] }] }, ctx);
r = await fire("session_before_compact", { preparation: prep, signal: new AbortController().signal, reason: "threshold" }, ctx);
ok(called === 6, "详答答完后的压缩仍调模型");
await fire("before_agent_start", { messageType: "user", prompt: "[详答] 再深挖" }, ctx);
r = await fire("session_before_compact", { preparation: earlierPrep, signal: new AbortController().signal, reason: "threshold" }, ctx);
ok(called === 7, "详答下一批开头、要压缩的都是前几批 → 仍调模型（只有快答走机械摘录）");

console.log("T17 答案格式自检（答完后比对【答案格式】示例，只提醒一次）");
const pcPrompt = ["[快答][限时10] 检材 PC。下面 4 道题：",
	"1. [填空题] 主机名是什么?【答案格式:DESEIOD-QAZWSXD】 (4分)",
	"2. [填空题] 接入电脑的移动设备的序列号是?【答案格式:125654765431】 (4分)",
	"3. [填空题] 视频编辑软件的本号是多少?【答案格式:1.1.1】 (5分)",
	"4. [填空题] 压缩包文件的提取取码是多少?【答案格式:123456】 (6分)"].join("\n");
// 照第 4g 轮回答的样子编的（数值都是假的）：第 3 题又写成四段
const pcAns = ["1.", "答案：DESKTOP-TEST001", "依据：case/PC/win/facts.md", "口径：取当前有效计算机名", "",
	"2.", "答案：300512889104", "依据：case/PC/win/usb.tsv", "口径：UTC 01:02:03.456 = 北京时间 09:02:03.456", "",
	"3.", "答案：6.3.2.20871", "依据：software.tsv 某剪辑软件 6.3.2.20871", "口径：版本号写完整四段 6.3.2.20871；若答题系统只收三段则为 6.3.2。", "",
	"4.", "答案：482915", "依据：browser.downloads.tsv", "口径：提取码取自 URL 参数 p=482915，6 位数字"].join("\n");
const fix3 = "3.\n答案：6.3.2\n依据：同上\n口径：完整版本 6.3.2.20871";
await fire("before_agent_start", { messageType: "user", prompt: pcPrompt }, ctx);
await fire("agent_end", { messages: [aMsg(pcAns)], willRetry: false }, ctx);
r = await fire("agent_before_settle", settleEv(aMsg(pcAns)), ctx);
const fm = r?.entries?.[1]?.content ?? "";
ok(r?.continue === true && fm.includes("第 3 题") && fm.includes("4 段") && fm.includes("3 段") && !/第 [124] 题/.test(fm), "第 3 题四段被查出来，其他三题不误报", fm);
await fire("turn_start", {}, ctx);
await fire("agent_end", { messages: [aMsg(fix3)], willRetry: false }, ctx);
r = await fire("agent_before_settle", settleEv(aMsg(fix3)), ctx);
ok(r === undefined, "同一批只核对一次");
await fire("agent_settled", { aborted: false }, ctx);
const lastRec = readJl().pop();
ok(lastRec?.a?.includes("答案：6.3.2.20871") && lastRec.a.includes("以这里为准") && lastRec.a.endsWith(fix3), "记答案时原回答和更正拼在一起", lastRec?.a?.slice(-160));

const phPrompt = ["[快答] 手机。下面 5 道题：",
	"11. [填空题] 小米浏览器书签有多少条数据?【答案格式:123】 (4分)",
	"12. [填空题] 使用时间为36秒的app应用是什么?【答案格式:微信】 (4分)",
	"13. [填空题] 这个应用是否做了加固处理?【答案格式:是或否】 (3分)",
	"15. [填空题] 第三方应用安装的日期是多少?【答案格式:1900年01月01日01:01:10】 (4分)",
	"16. [填空题] 录制文件的大小是多少KB?【答案格式:123.11KB】 (5分)"].join("\n");
const phAns = (a12, a15, a16) => ["**11.**", "答案：28", "依据：bookmarks 表", "口径：若按书签链接口径则为 27。", "",
	"**12.**", `答案：${a12}`, "依据：Usage Stats", "", "**13.**", "答案：是", "", "**15.**", `答案：${a15}`, "", "**16.**", `答案：${a16}`].join("\n");
const fmtCheck = async (prompt, ans) => {
	await fire("before_agent_start", { messageType: "user", prompt }, ctx);
	const rr = await fire("agent_before_settle", settleEv(aMsg(ans)), ctx);
	return rr?.entries?.[1]?.content ?? "";
};
let fc = await fmtCheck(phPrompt, phAns("计算器（包名 com.example.calc）", "2020年03月08日09:41:27", "245.67KB"));
ok(fc.includes("第 12 题") && fc.includes("括号") && !/第 1[1356] 题/.test(fc), "第 12 题答案行带括号被查出来（第 4f 轮）；计数、是否、日期、大小不误报", fc);
fc = await fmtCheck(phPrompt, phAns("计算器", "2020年03月08日09:41:27", "245.67KB"));
ok(fc === "", "格式都对时不提醒", fc);
fc = await fmtCheck(phPrompt, phAns("计算器", "2020-03-08 09:41:27", "245.6KB"));
ok(fc.includes("第 15 题") && fc.includes("写法") && fc.includes("第 16 题") && fc.includes("1 位小数"), "日期写法、小数位不对被查出来", fc);
fc = await fmtCheck(phPrompt, phAns("计算器", "未查到", "245.67"));
ok(!fc.includes("第 15 题") && fc.includes("第 16 题") && fc.includes("单位“KB”"), "“未查到”跳过；缺单位被查出来", fc);

const svPrompt = ["[快答] 服务器",
	"31. [填空题] 总利润率是多少?四舍五入【答案格式:10.19%保留小数点后两位】 (9分)",
	"32. [填空题] 分区sda3的PARTUUID的后8位是?【答案格式:字母大写】 (8分)",
	"60. [填空题] 解密密文时使用的算法是什么？(字母大写，示例:AAA) (9分)",
	"27. [填空题] 汇率最高的是哪一天?【2000年1月11日】 (9分)",
	"33. [填空题] docker容器版本是?【答案格式:10.0.0】 (8分)"].join("\n");
const svAns = (a31, a32, a60, a27) => [`31. 答案：${a31}`, `32. 答案：${a32}`, `60. 答案：${a60}`, `27. 答案：${a27}`, "33. 答案：20.10.7"].join("\n");
fc = await fmtCheck(svPrompt, svAns("21.5%", "1a2b3c4d", "rc4", "2021年3月5日"));
ok(fc.includes("第 31 题") && fc.includes("1 位小数") && fc.includes("第 32 题") && fc.includes("大写") && fc.includes("第 60 题") && !/第 (27|33) 题/.test(fc),
	"百分比小数位、要求大写（含括号里的示例）被查出来；日期不补零、三段版本不误报", fc);
fc = await fmtCheck(svPrompt, svAns("21.50%", "1A2B3C4D", "RC4", "2021年10月15日"));
ok(fc === "", "都对时不提醒", fc);
fc = await fmtCheck("[快答] VTM-1 的系统版本？", "答案：Windows 10（19045）");
ok(fc === "", "题目里没有【答案格式】时不核对", fc);
fc = await fmtCheck(pcPrompt.replace(/\n/g, "\r\n"), pcAns.replace(/\n/g, "\r\n"));
ok(fc.includes("第 3 题") && fc.includes("4 段"), "题目和回答是 Windows 换行（\\r\\n）也照样核对", fc);
// 比赛题里公司名、文件名常带括号，昵称里常有“若”：这些不能误报，否则 pi 可能把对的答案改错
const nmPrompt = ["[快答] 手机。下面 5 道题：",
	"41. [填空题] 该APP的开发公司是?【答案格式:XX科技有限公司】 (4分)",
	"42. [填空题] 嫌疑人发送的图片文件名是?【答案格式:abc.jpg】 (4分)",
	"43. [填空题] 嫌疑人的微信昵称是?【答案格式:张三】 (4分)",
	"44. [填空题] 通讯录共有多少个联系人?【答案格式:123】 (4分)",
	"45. [填空题] 主程序的版本号是?【答案格式:1.1.1】【注意：以关于页面为准】 (4分)"].join("\n");
const nmAns = (...a) => a.map((x, i) => `${41 + i}. 答案：${x}`).join("\n");
fc = await fmtCheck(nmPrompt, nmAns("腾讯科技（深圳）有限公司", "IMG_2021(1).jpg", "林若溪", "37", "2.3.1"));
ok(fc === "", "括号是名字的一部分、名字里带“若”、一行两个【】：都不误报", fc);
fc = await fmtCheck(nmPrompt, nmAns("腾讯科技（深圳）有限公司（Tencent）", "IMG_2021(1).jpg（相册里）", "林若溪 → 写作 linruoxi", "37 个", "2.3.1.88"));
ok(/第 41 题/.test(fc) && /第 42 题/.test(fc) && /第 43 题/.test(fc) && /第 44 题[^\n]*单位“个”/.test(fc) && /第 45 题[^\n]*4 段/.test(fc),
	"末尾的说明括号、“→ 写作”、纯数字示例带了单位、两个【】时取答案格式那个：都查出来", fc);
fc = await fmtCheck(phPrompt, phAns("计算器", "2020年03月08日09:41:27", "245.67KB").replace("答案：是", "答案：是（检测到壳特征）"));
ok(fc.includes("第 13 题") && !/第 1[1256] 题/.test(fc), "示例“是或否”里的“或”不挡住括号检查", fc);
// 第 4i 轮实测：只贴一道题时 pi 没写题号，答案行对不上题，整个核对被跳过
const oneQ = "[快答][限时6] 检材 PC。下面 1 道题：\n1. [填空题] 计算机的主机名是什么?【答案格式:DESEIOD-QAZWSXD】 (4分)";
fc = await fmtCheck(oneQ, "答案：DESKTOP-ABC1234（取自 SYSTEM 注册表）\n依据：facts.md\n口径：原样大写");
ok(fc.includes("第 1 题") && fc.includes("括号"), "只贴一道题、回答没写题号：答案行照样核对", fc);
fc = await fmtCheck(oneQ, "答案：DESKTOP-ABC1234\n依据：facts.md（SYSTEM 注册表）\n口径：原样大写");
ok(fc === "", "只贴一道题、答案行干净：依据里的括号不算", fc);
const mixPrompt = "[快答] 下面 2 道题：\n5. [简答题] 简述嫌疑人的作案过程 (6分)\n6. [填空题] 软件版本号是?【答案格式:1.1.1】 (4分)";
fc = await fmtCheck(mixPrompt, "**5.**\n答案：先下载再解压（见浏览器记录）\n\n**6.**\n答案：2.3.1");
ok(fc === "", "两道题只有一道有示例：没有示例那道的答案行不会算到另一道头上", fc);
fc = await fmtCheck(pcPrompt, pcAns.replace(/^([1-4])\.$/gm, "### 第 $1 题"));
ok(fc.includes("第 3 题") && fc.includes("4 段") && !/第 [124] 题/.test(fc), "回答用“第 N 题”当标题也能对上", fc);
// 选择题没有【答案格式】也要核对：答案行必须是选项（2025 资格赛复测里写成了“待确认（…→ 选 B）”）
const chPrompt = ["[快答] U 盘。下面 5 道题：",
	"71. [单选题] 嫌疑人用哪个工具加密? (3分)", "   A. 甲", "   B. 乙", "   C. 丙", "   D. 以上都不对",
	"72. [多选题] 哪些说法正确? (3分)", "   A. i", "   B. ii", "   C. iii",
	"73. [判断题] 容器里有文件。 (1分)", "   A. 正确", "   B. 错误",
	"74. 【单选题】哪个盘符? (2分)",
	"75. [填空题] 容器的加密算法是?【答案格式:AES】 (3分)"].join("\n");
const chAns = (...a) => a.map((x, i) => `${71 + i}.\n答案：${x}\n依据：x\n口径：y`).join("\n\n");
fc = await fmtCheck(chPrompt, chAns("B（乙）", "AC", "A", "C. X:\\", "需要口令，未解"));
ok(fc === "", "选择题答案行是选项（带括号说明、多选、判断、“C. X:\\”）、填空题“需要口令，未解”：都不提醒", fc);
fc = await fmtCheck(chPrompt, chAns("待确认（ii 真、i 假 → 选 B）", "需要口令，未解", "无法判断", "C", "AES"));
ok(/第 71 题是单选题/.test(fc) && /第 72 题是多选题/.test(fc) && /第 73 题是判断题/.test(fc) && !/第 7[45] 题/.test(fc),
	"选择/判断题答案行写“待确认”“需要口令，未解”“无法判断”都被查出来；对的和填空题不误报", fc);
// 2026 精武杯式题目：题号带小数点、题干在题号下一行、示例写在“（答案格式：以实际为准，如…）”里。原来整个核对不触发。
// 题干是编的，答案全是假的
const jwPrompt = ["#### 3.41（填空题　1 分）", "", "接上题，某工具部署的模型ID是什么？（答案格式：以实际为准，如123abc）", "",
	"#### 3.26（填空题　1 分）", "", "某移动硬盘分配为D盘，盘符名称为？（答案格式：以实际为准，如Tuo_Jie）", "",
	"#### 2.21（填空题　1 分）", "", "电池的激活时间（UTC+8）是什么时候？（答案格式：2022-01-23 15:02:53）", "",
	"#### 3.33（填空题　1 分）", "", "部署的模型叫什么？（答案格式：以实际为准）", "",
	"注意：要求大写的题按大写写"].join("\n");
const jwAns = (a41, a26, a21, a33) => ["**3.41**", `答案：${a41}`, "依据：x", "", "### 3.26", `答案：${a26}`, "", "2.21.", `答案：${a21}`, "", "3.33", `答案：${a33}`].join("\n");
fc = await fmtCheck(jwPrompt, jwAns("llama:13b", "Kingston DT 64G", "2022/01/23 15:02", "deepseek-r1"));
ok(/第 3\.41 题[^\n]*符号/.test(fc) && /第 3\.26 题[^\n]*符号/.test(fc) && /第 2\.21 题[^\n]*写法/.test(fc) && !/第 3\.33 题/.test(fc) && !/第 3 题/.test(fc),
	"精武杯式题号：ID/卷标类示例答成带空格、冒号的名字，日期写法不对，都查出来；“以实际为准”没有例子、题目后面的说明不算进最后一题", fc);
fc = await fmtCheck(jwPrompt, jwAns("9f3c2a7b11de", "BACKUP_X1", "2022-01-23 15:02:53", "deepseek-r1"));
ok(fc === "", "精武杯式题号、格式都对时不提醒", fc);
fc = await fmtCheck("3.41 某工具部署的模型ID是什么？（答案格式：以实际为准，如123abc）\n3.42 版本号？【答案格式:1.1.1】", "3.41 答案：llama:13b\n3.42 答案：2.3.1.4");
ok(/第 3\.41 题/.test(fc) && /第 3\.42 题[^\n]*4 段/.test(fc), "题号和题干在同一行的小数点题号也能核对", fc);

console.log("T18 不看题解、考试模式不联网");
await fire("before_agent_start", { messageType: "user", prompt: "[快答][限时30] 检材 手机。下面 1 道题：\n1. [填空题] 测试?" }, ctx);
const tc = (toolName, input) => fire("tool_call", { toolName, input }, ctx);
const isExam = (r) => r?.block === true && /题解|不是检材|不联网/.test(String(r?.reason));
for (const [tool, inp, label] of [
	["read", { path: "D:\\2024某杯初赛题解_某战队.pdf" }, "读题解 PDF"],
	["bash", { command: 'pdftotext "/d/2024某杯个人赛（全）.pdf" - | head' }, "读盘符根目录的 PDF"],
	["bash", { command: "ls /d/*.pdf; cat /e/资料/某杯-Wiki.mhtml | head" }, "读网页存档"],
	["powershell", { command: "Get-Content 'E:\\参考答案.txt'" }, "读参考答案"],
]) ok(isExam(await tc(tool, inp)), `拦截：${label}`);
for (const [tool, inp, label] of [
	["bash", { command: 'pdftotext "B:/x/private/var/mobile/Containers/Data/Application/A1/Documents/合同.pdf" - | head' }, "检材深处的 PDF"],
	["bash", { command: 'cs "https://example.com/api" -n 20' }, "搜检材里的网址"],
	["bash", { command: "curl -s https://example.com/x" }, "平时（没开考试模式）可以联网"],
	["read", { path: "D:/Forensics/case/MAP.md" }, "读案件地图"],
]) ok(!isExam(await tc(tool, inp)), `放行：${label}`);
process.env.PI_EXAM_LOCK = "1";
for (const [tool, inp, label] of [
	["bash", { command: "curl -s 'https://www.bing.com/search?q=x'" }, "考试模式 curl 外网"],
	["bash", { command: 'python - <<EOF\nimport urllib.request\nprint(urllib.request.urlopen("https://x.org").read())\nEOF' }, "考试模式 python 联网"],
	["powershell", { command: "iwr https://x.org -OutFile a.html" }, "考试模式 iwr"],
	["bash", { command: "cat /d/LocalLLM/logs/x/grade.txt" }, "考试模式读练习记录"],
	["read", { path: "C:\\Users\\Administrator\\.claude\\projects\\p\\memory\\a.md" }, "考试模式读 Claude 记忆"],
]) ok(isExam(await tc(tool, inp)), `拦截：${label}`);
for (const [tool, inp, label] of [
	["bash", { command: "curl -s http://127.0.0.1:8652/mcp" }, "考试模式访问本机服务"],
	["bash", { command: 'cs "https://example.com/api"' }, "考试模式搜网址（不联网）"],
]) ok(!isExam(await tc(tool, inp)), `放行：${label}`);
delete process.env.PI_EXAM_LOCK;

console.log("T19 仿真：emu.py 改状态的子命令要用户先同意；直接调 bootmagix-cli create、vmrun 开机拦下");
const isEmu = (r) => r?.block === true && /仿真/.test(String(r?.reason));
const sh = (command) => tc("bash", { command });
const say = (text) => fire("agent_end", { messages: [{ role: "assistant", content: [{ type: "text", text }] }] }, ctx);
const user = (p) => fire("before_agent_start", { messageType: "user", prompt: p }, ctx);
const CREATE = "python tools/emu.py create --image tmp/nested/a/a.vhdx --user-approved";
const START = 'python tools/emu.py start "tmp/nested/a/x.vmx" --snapshot s1 --user-approved';
const ASK_CREATE = "要用火眼仿真把副本 tmp/nested/a/a.vhdx 建成虚拟机（两张仅主机网卡，建完开机），可以吗？";
const ASK_START = "要用 VMware 打开副本 tmp/nested/a/x.vmx，先回到快照 s1，可以吗？";
await user("检材里的虚拟机能不能开起来看看运行状态");
ok(isEmu(await sh(CREATE)), "没问过用户：emu.py create --user-approved 拦下");
ok(isEmu(await sh("python tools/emu.py create --image tmp/nested/a/a.vhdx \\\n  --user-approved")), "续行把 --user-approved 挪到下一行也拦");
ok(isEmu(await sh("F=--user-approved; python tools/emu.py create --image tmp/nested/a/a.vhdx $F")), "参数用变量传也拦");
ok(!isEmu(await sh("python tools/emu.py create --image tmp/nested/a/a.vhdx")), "不带 --user-approved（只打印计划）放行");
ok(!isEmu(await sh('python tools/emu.py vmx "E:/x.E01" "fs0:/VM/x.vmx"')), "只读子命令 vmx 放行");
const cpInp = { command: 'python tools/emu.py copy E:/x.E01 "fs0:/VM/" --dir --name a' };
ok(!isEmu(await tc("bash", cpInp)) && cpInp.timeout >= 600, "不带参数的 copy 放行，而且给长超时", JSON.stringify(cpInp));
await say(ASK_CREATE);
await user("可以");
ok(!isEmu(await sh(CREATE)), "上一条回答问了“可以吗？”、用户答“可以”：放行");
ok(!isEmu(await sh(CREATE)), "同一条命令原样重跑（续传 / 重试）放行");
ok(isEmu(await sh(START)), "这次同意只算建虚拟机：换成开机（另一个操作）要再问");
await say(ASK_CREATE);
await user("好的，建吧");
ok(!isEmu(await sh(CREATE)), "“好的，建吧”算同意");
await say(ASK_START);
await user("不要，先静态分析");
ok(isEmu(await sh(START)), "用户拒绝：拦下");
await say(ASK_START);
await user("4. [单选题] 该虚拟机的防火墙是否允许远程桌面连接？A. 是 B. 否");
ok(isEmu(await sh(START)), "题目里的“是否允许远程桌面”不算同意");
await say("答案：3 个用户。依据：SAM 里有 3 个账户。");
await user("可以");
ok(isEmu(await sh(START)), "上一条回答没问仿真的事，“可以”不算同意");
await say("第 5 题：该虚拟机的快照叫什么？答案：x");
await user("继续");
ok(isEmu(await sh(START)), "上一条回答只是提到虚拟机、快照，没有征求同意：“继续”不算");
await say("火眼仿真认出了账户 u1 的明文密码：keep（保留原密码）、reset（清空）还是 skip（绕过）？");
await user("保留");
ok(!isEmu(await sh(CREATE.replace("--user-approved", "--account-action keep --user-approved"))), "问 keep/reset/skip、用户答“保留”：放行");
await user("同意用火眼仿真把 tmp/nested/a/a.vhdx 建成虚拟机");
ok(!isEmu(await sh(CREATE)), "用户直接说“同意用火眼仿真…”：放行");
ok(isEmu(await sh('"D:/BootMagixV4/skills/create-vm/bootmagix-cli.exe" create --image tmp/nested/a/a.vhdx')), "同意了也不许直接调 bootmagix-cli create（改走 emu.py）");
ok(!isEmu(await sh('"D:/BootMagixV4/skills/create-vm/bootmagix-cli.exe" get-ip --vm-id 3')), "bootmagix-cli get-ip 放行");
ok(!isEmu(await sh("bootmagix-cli create --help")), "bootmagix-cli create --help 放行");
ok(isEmu(await sh('"D:/VMware/VMware Workstation/vmrun.exe" -T ws start "tmp/nested/a/x.vmx" gui')), "vmrun start 拦下（改走 emu.py start）");
ok(isEmu(await sh("vmrun -T ws revertToSnapshot x.vmx s1")), "vmrun revertToSnapshot 拦下");
ok(!isEmu(await sh("vmrun -T ws list")) && !isEmu(await sh("vmrun -T ws listSnapshots tmp/nested/a/x.vmx")), "vmrun list / listSnapshots 放行");
ok(!isEmu(await sh('vmrun -T ws -gu u -gp "p w" runProgramInGuest x.vmx C:/Windows/System32/cmd.exe')), "用户同意过：vmrun runProgramInGuest 放行");
await user("看看虚拟机里有哪些进程");
ok(isEmu(await sh("vmrun -T ws -gu u -gp p runProgramInGuest x.vmx cmd.exe")), "没同意：vmrun runProgramInGuest 拦下");
ok(!isEmu(await sh("vmrun -T ws -gu u -gp p listProcessesInGuest x.vmx")), "vmrun listProcessesInGuest 放行");
process.env.PI_ALLOW_EMU = "1";
ok(!isEmu(await sh(CREATE)) && !isEmu(await sh("vmrun -T ws start x.vmx")), "PI_ALLOW_EMU=1 全部放行");
delete process.env.PI_ALLOW_EMU;

console.log("T20 美亚仿真：MCP start_computer_image_emulation_task 要用户先同意，一次同意只调一次");
// pi 1.5.0 的 createMcpToolName 在 dist/extensions/mcp/tools.js；1.5.2 挪进了单独的 @earendil-works/pi-mcp 包（实现一样）
let { createMcpToolName } = await jiti.import(PKG + "/dist/extensions/mcp/tools.js").catch(() => ({}));
if (typeof createMcpToolName !== "function") {
	const mcpPkg = [path.join(PKG, "node_modules", "@earendil-works", "pi-mcp"), path.join(found.nm, "@earendil-works", "pi-mcp")]
		.map(fwd).find((d) => fs.existsSync(d + "/dist/index.js"));
	if (mcpPkg) ({ createMcpToolName } = await jiti.import(mcpPkg + "/dist/index.js"));
}
ok(typeof createMcpToolName === "function", "从 pi 的库里找到 createMcpToolName（MCP 工具改名规则）");
const MYEMU = createMcpToolName("myos-forensics", "myos-forensics.start_computer_image_emulation_task"); // pi 实际注册的名字（超 64 字符，截短加哈希）
const myArgs = { caseId: "c1", imagePath: "E:/x.E01" };
await user("把这块 E01 仿真起来看看");
ok(isEmu(await tc(MYEMU, myArgs)), `没问过用户：美亚仿真拦下（工具名 ${MYEMU}）`);
ok(isEmu(await tc("mcp__myos_forensics__myos_forensics_start_computer_image_emulation_task", myArgs)), "没截短的名字也认");
ok(!isEmu(await tc(createMcpToolName("myos-forensics", "myos-forensics.query_task_status"), { taskId: "t1" })), "美亚 query_task_status 放行");
await say("要在美亚案件 c1 里对 E:/x.E01 发起仿真（仿真目录 D:/MYEmulatorCase），可以吗？");
await user("可以");
ok(!isEmu(await tc(MYEMU, myArgs)), "问过“可以吗？”、用户答“可以”：放行");
ok(isEmu(await tc(MYEMU, myArgs)), "同一次同意再调一次（会多建一个仿真任务）拦下");
await user("同意用美亚仿真把案件 c1 里的 E:/x.E01 起起来");
ok(!isEmu(await tc(MYEMU, myArgs)), "用户直接说“同意用美亚仿真…”：放行");
await user("不要仿真，先静态分析");
ok(isEmu(await tc(MYEMU, myArgs)), "用户拒绝：拦下");
process.env.PI_ALLOW_EMU = "1";
ok(!isEmu(await tc(MYEMU, myArgs)), "PI_ALLOW_EMU=1 放行");
delete process.env.PI_ALLOW_EMU;

console.log("T21 云端窗口：交接文件、心跳、上下文提醒线、答题记录标模型");
{
	const H3 = {};
	factory({ on: (ev, fn) => (H3[ev] ??= []).push(fn), getThinkingLevel: () => "medium", setThinkingLevel: () => {} });
	const fire3 = async (ev, event, c) => { let x; for (const fn of H3[ev] ?? []) x = await fn(event, c); return x; };
	// provider contest 就算云端（模拟中转站也在 127.0.0.1 上）
	const cctx = { ...ctx, model: { provider: "contest", id: "deepseek-v4.1-flash-1114", contextWindow: 524288, baseUrl: "http://127.0.0.1:18931/v1" } };
	const actDir = path.join(ROOT, "tmp", "pi-active");
	fs.rmSync(actDir, { recursive: true, force: true });
	fs.mkdirSync(actDir, { recursive: true });
	const other = process.ppid; // 冒充另一个活着的 pi
	const beatOf = (pid, local) => fs.writeFileSync(path.join(actDir, `${pid}.json`), JSON.stringify({ pid, t: Date.now(), local }));
	beatOf(other, true);
	process.env.PI_HANDOFF = "handoff/当前任务-云端.md";
	fs.writeFileSync(path.join(ROOT, "handoff", "当前任务-云端.md"), "# 云端\n- 已确认：VTM-2 是 Win10\n", "utf8");
	notes.length = 0;
	tokens = 40000;
	r = await fire3("before_agent_start", { messageType: "user", prompt: "题目：VTM-2 的系统版本？" }, cctx);
	const c1 = r?.message?.content ?? "";
	ok(c1.includes("本窗口的交接文件是 handoff/当前任务-云端.md") && c1.includes("8 分钟后只收尾"), "云端窗口：开局告诉模型本窗口的交接文件", c1.slice(0, 200));
	ok(!notes.some((n) => n.includes("另一个 pi")), "云端窗口不提醒“另一个 pi 在用本地模型”", notes.join(" | "));
	ok(!notes.some((n) => n.includes("/new")), "云端 40K 不建议 /new（本地 30K 就建议）", notes.join(" | "));
	const mine = JSON.parse(fs.readFileSync(path.join(actDir, `${process.pid}.json`), "utf8"));
	ok(mine.local === false && mine.pid === process.pid, "本窗口心跳记为云端", JSON.stringify(mine));
	tokens = 66000;
	r = await fire3("tool_result", { toolName: "bash", input: {}, content: [{ type: "text", text: "ok" }] }, cctx);
	ok(!textOf(r.content).includes("上下文偏大"), "云端 66K 不提示上下文偏大", textOf(r.content).slice(-80));
	tokens = 210000;
	r = await fire3("tool_result", { toolName: "bash", input: {}, content: [{ type: "text", text: "ok" }] }, cctx);
	ok(textOf(r.content).includes("上下文偏大") && textOf(r.content).includes("handoff/当前任务-云端.md"), "云端 210K 提示，且让写本窗口的交接文件", textOf(r.content).slice(-80));
	completeImpl = async () => ({ content: [{ type: "text", text: "摘要" }], stopReason: "stop" });
	r = await fire3("session_before_compact", { preparation: { ...prep, messagesToSummarize: msgs.slice(0, 6) }, signal: new AbortController().signal, reason: "threshold" }, cctx);
	const s4 = r?.compaction?.summary ?? "";
	ok(s4.includes("## handoff/当前任务-云端.md（节选）") && s4.includes("VTM-2 是 Win10") && !s4.includes("U 盘 FAT32"), "压缩摘要带的是本窗口的交接文件", s4.slice(-200));
	tokens = 130000;
	r = await fire3("before_agent_start", { messageType: "user", prompt: "继续" }, cctx);
	ok(r?.message?.content?.includes("本窗口的交接文件是"), "压缩后再说一次交接文件");
	ok(notes.some((n) => n.includes("/new")), "云端 130K 建议 /new");
	r = await fire3("before_agent_start", { messageType: "user", prompt: "再看一下" }, cctx);
	ok(!r?.message?.content?.includes("本窗口的交接文件是"), "同一会话不重复说");
	await fire3("agent_end", { messages: [{ role: "assistant", content: [{ type: "text", text: "答案：Windows 10 专业版" }] }] }, cctx);
	await fire3("agent_settled", { aborted: false }, cctx);
	const last = readJl().at(-1);
	ok(last.model === "云端 deepseek-v4.1-flash-1114" && last.a.includes("Windows 10"), "答题记录标明云端模型", JSON.stringify(last));
	ok(fs.readFileSync(ansMd, "utf8").includes("· 云端 deepseek-v4.1-flash-1114\n"), "answers.md 标题行带模型");

	// 本地窗口：另一个是云端 pi 不提醒，是本地 pi 才提醒；已退出进程的心跳文件顺手删掉
	delete process.env.PI_HANDOFF;
	const H4 = {};
	factory({ on: (ev, fn) => (H4[ev] ??= []).push(fn) });
	const fire4 = async (ev, event, c) => { let x; for (const fn of H4[ev] ?? []) x = await fn(event, c); return x; };
	const lctx = { ...ctx, model: { provider: "strata", id: "qwen3.8-flash-next-iq3_s", contextWindow: 131072, baseUrl: "http://127.0.0.1:8080/v1" } };
	beatOf(other, false);
	beatOf(2147483640, true);
	notes.length = 0;
	tokens = 12000;
	r = await fire4("before_agent_start", { messageType: "user", prompt: "题目：本地窗口" }, lctx);
	ok(!notes.some((n) => n.includes("另一个 pi")), "本地窗口：另一个是云端 pi，不提醒", notes.join(" | "));
	ok(!fs.existsSync(path.join(actDir, "2147483640.json")), "已退出进程的心跳文件顺手删掉");
	ok(!r?.message?.content?.includes("本窗口的交接文件是"), "本地窗口（没设 PI_HANDOFF）不说交接文件");
	beatOf(other, true);
	await fire4("before_agent_start", { messageType: "user", prompt: "第二题" }, lctx);
	ok(notes.some((n) => n.includes(`另一个 pi（进程 ${other}）`)), "本地窗口：另一个本地 pi 在干活，提醒", notes.join(" | "));
	process.env.PI_HANDOFF = "../x.md";
	tokens = 66000;
	r = await fire4("tool_result", { toolName: "bash", input: {}, content: [{ type: "text", text: "ok" }] }, lctx);
	ok(textOf(r.content).includes("上下文偏大") && textOf(r.content).includes("handoff/当前任务.md"), "本地 66K 照旧提示；PI_HANDOFF 不在 handoff/ 下就不认", textOf(r.content).slice(-80));
	await fire4("agent_end", { messages: [{ role: "assistant", content: [{ type: "text", text: "答案：x" }] }] }, lctx);
	await fire4("agent_settled", { aborted: false }, lctx);
	ok(readJl().at(-1).model === "本地 qwen3.8-flash-next-iq3_s", "答题记录标明本地模型", JSON.stringify(readJl().at(-1)));
	delete process.env.PI_HANDOFF;
	fs.rmSync(path.join(actDir, `${other}.json`), { force: true });
	tokens = 12000;
}

Date.now = realNow;
console.log(`\n结果：${pass} 通过，${fail} 失败` + (standIns ? `（其中 ${standIns} 项本机没有真实记录，用的替身，见上面 SKIP）` : ""));
console.log("guard.log:\n" + fs.readFileSync(path.join(ROOT, "tmp", "guard.log"), "utf8").split("\n").slice(-12).join("\n"));
process.exit(fail ? 1 : 0);
