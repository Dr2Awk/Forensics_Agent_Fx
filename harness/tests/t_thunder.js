// 守卫的雷电APP智能分析规则（thunderCheck）：pi 在 bash / powershell 里直接调 thunder-app-cli 时，
// 改设备 / 任务状态的要先问用户（fx approve 的会话放行），切案件 / 导证据的一律拦，只读的放。
// 从 forensics-guard.ts 里原样抠出正则和函数来跑（不复制，免得和源文件漂移）。用法：node harness/tests/t_thunder.js
const fs = require("fs");
const src = fs.readFileSync(require("path").resolve(__dirname, "../../.pi/extensions/forensics-guard.ts"), "utf8");
const m = src.match(/const THUNDER_CLI_RE =[\s\S]*?\nfunction thunderCheck\(cmd: string, approved: boolean\): string \{[\s\S]*?\n\}\n/);
if (!m) { console.error("没抠到 THUNDER_CLI_RE … thunderCheck 块"); process.exit(2); }
const block = m[0].replace("function thunderCheck(cmd: string, approved: boolean): string", "function thunderCheck(cmd, approved)");
eval(block.replace(/^const (\w+) =/gm, "globalThis.$1 =").replace(/^function (\w+)/gm, "globalThis.$1 = function $1"));

let bad = 0;
const ck = (label, want, got) => {
	const ok = want === got;
	if (!ok) bad++;
	console.log(`${ok ? "✓" : "✗"} ${label}${ok ? "" : `  ← 应为 ${JSON.stringify(want)}，实际 ${JSON.stringify(got)}`}`);
};
const blocks = (cmd, approved = false) => thunderCheck(cmd, approved).length > 0;
const PS_EXE = '& "D:\\Honglian\\APPAnalysis\\skills\\bin\\thunder-app-cli.exe"';

const DYN = [
	"thunder-app-cli unpack start --cid 3 --aid 7",
	"D:/Honglian/APPAnalysis/skills/bin/thunder-app-cli.exe dynamic start --cid 3 --aid 7",
	`${PS_EXE} unpack start --cid 3 --aid 7`,
	'$cli = "D:\\Honglian\\APPAnalysis\\skills\\bin\\thunder-app-cli.exe"; & $cli unpack start --cid 3 --aid 7',
	'CLI=/d/Honglian/APPAnalysis/skills/bin/thunder-app-cli.exe; "$CLI" capture start --cid 3 --aid 7',
	"thunder-app-cli frida start --cid 3 --aid 7 --capability ssl",
	"thunder-app-cli frida add --path tmp/hook.js",
	"thunder-app-cli unpack stop --tid 12",
	"thunder-app-cli dynamic stop --cid 3 --aid 7",
	"thunder-app-cli device select --id emulator-5554",
	"thunder-app-cli device disconnect",
	"thunder-app-cli source decompile --cid 3 --aid 7",
	"thunder-app-cli health && thunder-app-cli unpack start --cid 3 --aid 7",
	"thunder-app-cli unpack \\\n  start --cid 3 --aid 7",
	"thunder-app-cli --timeout 5m unpack start --cid 3 --aid 7",
];
const CASE = [
	"thunder-app-cli case create --name x --case-path D:/x",
	"thunder-app-cli case open --cid 3",
	"thunder-app-cli case quit",
	'thunder-app-cli evidence add --cid 3 --path "D:\\x\\a.apk"',
	`${PS_EXE} case open --cid 3`,
];
const READ = [
	"thunder-app-cli health",
	"thunder-app-cli device list",
	"thunder-app-cli device info",
	"thunder-app-cli case list",
	"thunder-app-cli case current",
	"thunder-app-cli evidence list --cid 3",
	"thunder-app-cli evidence by-hash --cid 3 --algorithm md5 --hash abc",
	"thunder-app-cli analysis detail --cid 3 --aid 7",
	"thunder-app-cli unpack files --cid 3 --aid 7",
	"thunder-app-cli dynamic overview --cid 3 --aid 7",
	"thunder-app-cli capture results --cid 3 --aid 7",
	"thunder-app-cli frida catalog --goal ssl",
	"thunder-app-cli frida status",
	"thunder-app-cli unpack start --help",
	"thunder-app-cli case open -h",
	`${PS_EXE} device list`,
	// 不调 thunder-app-cli 的命令里出现同样的词不算
	"cs 脱壳 unpack start",
	'grep -n "unpack start" tools/thunder_mcp.py',
	"python tools/apkpack.py com.x.y",
];

console.log("== 没批准：改设备 / 任务状态的拦");
for (const c of DYN) ck(`拦  ${c.replace(/\n/g, "⏎")}`, true, blocks(c));
console.log("\n== fx approve 的会话（已批准）：放");
for (const c of DYN) ck(`放  ${c.replace(/\n/g, "⏎")}`, false, blocks(c, true));
console.log("\n== 切案件 / 导证据：批没批准都拦");
for (const c of CASE) {
	ck(`拦  ${c}`, true, blocks(c));
	ck(`拦（已批准）${c}`, true, blocks(c, true));
}
console.log("\n== 只读 / 帮助 / 别的命令：放");
for (const c of READ) ck(`放  ${c}`, false, blocks(c));

console.log("\n== 理由里给出路");
ck("动态操作的理由指向 MCP run + user_approved", true, /user_approved:true/.test(thunderCheck(DYN[0], false)));
ck("理由里带出命中的子命令", true, thunderCheck(DYN[2], false).includes("unpack start"));
ck("反编译的理由指向 apk_report decompile", true, /apk_report（decompile:true/.test(thunderCheck("thunder-app-cli source decompile --cid 3 --aid 7", false)));
ck("切案件的理由指向 apk_report", true, /apk_report/.test(thunderCheck(CASE[1], false)));

console.log(bad ? `\n${bad} 项不对` : "\n全部通过");
process.exit(bad ? 1 : 0);
