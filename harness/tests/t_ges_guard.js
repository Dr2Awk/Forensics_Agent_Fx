// 守卫的火眼规则（gesApproved / gesCheck）：pi 建案、导入检材、打开案件、建任务要先问用户。
// 从 forensics-guard.ts 里原样抠出正则和两个函数来跑（不复制，免得和源文件漂移）。用法：node harness/tests/t_ges_guard.js
const fs = require("fs");
const src = fs.readFileSync(require("path").resolve(__dirname, "../../.pi/extensions/forensics-guard.ts"), "utf8");
const pick = (name) => eval(src.match(new RegExp(`const ${name} = (/.*/[a-z]*);`))[1]);
const EMU_NO_RE = pick("EMU_NO_RE"), EMU_ASK_RE = pick("EMU_ASK_RE"), EMU_YES_RE = pick("EMU_YES_RE");
const m = src.match(/const GES_MUT_RE =[\s\S]*?return \{ why: "", use: key \};\n\}\n/);
if (!m) { console.error("没抠到 GES_MUT_RE … gesCheck 块"); process.exit(2); }
const block = m[0]
	.replace("function gesApproved(p: string, prev: string): boolean", "function gesApproved(p, prev)")
	.replace("function gesCheck(cmd: string, ok: boolean, bound: string): { why: string; use?: string }", "function gesCheck(cmd, ok, bound)");
eval(block.replace(/^const (\w+) =/gm, "globalThis.$1 =").replace(/^function (\w+)/gm, "globalThis.$1 = function $1"));

let bad = 0;
const ck = (label, want, got) => {
	const ok = want === got;
	if (!ok) bad++;
	console.log(`${ok ? "✓" : "✗"} ${label}${ok ? "" : `  ← 应为 ${JSON.stringify(want)}，实际 ${JSON.stringify(got)}`}`);
};
const blocks = (cmd, ok = false, bound = "") => gesCheck(cmd, ok, bound).why.length > 0;

console.log("== 没同意：改状态的拦");
for (const c of [
	'D:/GoldenEyesV4/skills/ges-case-analysis/bin/ges.exe evidence create --evidences-path "D:\\x\\手机" --no-bootstrap',
	'ges evidence create --evidences-path "D:\\x\\手机" --case-name 本轮',
	"ges --cid 1 --ges-url http://127.0.0.1:9000 evidence create --evidences-path X",
	"ges case open 20261114130629Q",
	'ges task bitlocker --eid 1 --partition "分区8" --password K --json',
	"ges task create --eid 1 --plugin x",
	'python tools/huoyan.py add "D:\\x\\手机检材" --as 手机检材',
	"cd /d/Forensics && python tools\\huoyan.py add X --case-number 7",
	'& "D:\\GoldenEyesV4\\skills\\ges-case-analysis\\bin\\ges.exe" case open 123',
	"ges evidence create \\\n  --evidences-path X",
	"ges status && ges evidence create --evidences-path X",
]) ck(`拦  ${c.replace(/\n/g, "⏎")}`, true, blocks(c));

console.log("\n== 只读 / 帮助：放");
for (const c of [
	"ges status",
	"ges case ls --json --limit 0",
	'ges evidence ls --path "D:\\x\\手机"',
	"ges evidence partitions --eid 1 --json",
	"ges task ls --eid 1 --keyword bitlockanalyzer --json",
	'ges grep "evidence create" --syntax keyword --path /case/',
	"ges evidence create --help",
	"python tools/huoyan.py status",
	"python tools/huoyan.py add --help",
	"python tools/myos.py add D:/x.E01 --as 电脑",
	'cs 火眼 导入',
]) ck(`放  ${c}`, false, blocks(c));

console.log("\n== 同意的认法");
const ask = "手机检材还不在火眼里。导入要在火眼里新建案件，命令是 python tools/huoyan.py add …，可以吗？";
ck("直接说“同意导入火眼”", true, gesApproved("同意导入火眼", ""));
ck("“同意你在火眼里建案”", true, gesApproved("同意你在火眼里建案", ""));
ck("问了“可以吗？”后短回“可以”", true, gesApproved("可以", ask));
ck("短回“好的，导吧”", true, gesApproved("好的，导吧", ask));
ck("短回带问号不算", false, gesApproved("可以吗？", ask));
ck("“不要导入”不算", false, gesApproved("不要导入", ask));
ck("“先别”不算", false, gesApproved("先别", ask));
ck("没问过就回“可以”不算", false, gesApproved("可以", "手机检材在火眼里，结果已收。"));
ck("问的是别的事（只提到检材）不算", false, gesApproved("可以", "检材里没找到这个文件，要不要再搜一下压缩包？"));
ck("长消息里顺嘴“可以”不算", false, gesApproved("可以" + "，".repeat(90), ask));

console.log("\n== 同意之后：一次放一条");
const cmd1 = 'python tools/huoyan.py add "D:\\x\\手机检材" --as 手机检材';
const r1 = gesCheck(cmd1, true, "");
ck("同意后第一条放行", "", r1.why);
ck("记下这条", true, typeof r1.use === "string" && r1.use.includes("huoyan.py add"));
ck("原样重跑放行", false, blocks(cmd1 + " 2>&1", true, r1.use));
ck("换成另一个操作拦", true, blocks("ges case open 123", true, r1.use));
ck("参数变了拦", true, blocks('python tools/huoyan.py add "D:\\x\\别的" --as 别的', true, r1.use));
ck("命令里有变量拦", true, blocks('python tools/huoyan.py add "$P" --as 手机', true, ""));
ck("同意后只读的照样放", false, blocks("ges case ls --json", true, r1.use));

console.log(bad ? `\n${bad} 条不对` : "\n全部通过");
process.exit(bad ? 1 : 0);
