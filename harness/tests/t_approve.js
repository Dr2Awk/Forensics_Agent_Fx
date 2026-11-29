// 从 forensics-guard.ts 抠出 emu 块（BMX/VMRUN/EMU 正则 + emuApproved + fxDynopApproved + emuCheck），原样 eval，
// 验证 fx approve 设的 FX_DYNOP_APPROVED 能放行 emu 动态操作（题干带“？”会误触 EMU_NO_RE，所以不能靠措辞匹配）。
const fs = require("fs");
const path = require("path");
const src = fs.readFileSync(path.resolve(__dirname, "../../.pi/extensions/forensics-guard.ts"), "utf8");
const m = src.match(/const BMX_MUT_RE[\s\S]*?\n\}\n\/\/ 火眼（ges）建案/);
if (!m) { console.error("没抠到 emu 块"); process.exit(2); }
let block = m[0].replace(/\n\/\/ 火眼（ges）建案$/, "");
block = block
	.replace("function emuApproved(p: string, prev: string): boolean", "function emuApproved(p, prev)")
	.replace("function fxDynopApproved(): boolean", "function fxDynopApproved()")
	.replace("function emuCheck(cmd: string, ok: boolean, bound: string): { why: string; use?: string }", "function emuCheck(cmd, ok, bound)");
eval(block);

let fail = 0;
function ck(cond, label) {
	if (!cond) { fail++; console.log(`✗ ${label}`); } else { console.log(`✓ ${label}`); }
}

// fx 的批量消息（含题干的“？”）
const fullMsg = "用户已同意用火眼仿真、雷电APP智能分析做动态操作。\n#### 35\napk第二界面的8位授权码是什么？";
const emuStart = "python tools/emu.py start tmp/nested/vm/x.vmx --user-approved";
const emuCreate = "python tools/emu.py create --image tmp/nested/disk.e01 --name vm1 --user-approved";

// 1) 题干里的“？”会让 emuApproved 误判为“不同意” → 不能只靠措辞
delete process.env.FX_DYNOP_APPROVED;
ck(emuApproved(fullMsg, "") === false, "带“？”的整条消息，emuApproved 认成不同意（所以要环境变量兜底）");
ck(fxDynopApproved() === false, "没设环境变量时 fxDynopApproved=false");

// 2) 设了 FX_DYNOP_APPROVED：emuOk = emuApproved || fxDynopApproved 为真，emu.py --user-approved 放行
process.env.FX_DYNOP_APPROVED = "1";
ck(fxDynopApproved() === true, "设了环境变量 → fxDynopApproved=true");
const emuOk = emuApproved(fullMsg, "") || fxDynopApproved();
ck(emuOk === true, "fx approve 会话里 emuOk 为真");
ck(emuCheck(emuStart, emuOk, "").why === "", "放行 emu.py start --user-approved");

// 3) 一条会话里多个不同 emu 操作（建虚拟机→开机）都放行（bound 不再一条一批）
ck(emuCheck(emuStart, true, "create --image tmp/nested/disk.e01 --name vm1 --user-approved").why === "",
	"环境变量下，和上一条不同的 emu 操作也放行（建→开机）");

// 4) 结构性保护照旧：直接 bootmagix-cli create 仍拦，哪怕设了环境变量
ck(emuCheck("bootmagix-cli create --image x.e01", true, "").why !== "", "bootmagix-cli create 仍被拦（要走 emu.py）");
// vmrun 开机仍拦
ck(emuCheck("vmrun start x.vmx", true, "").why !== "", "vmrun start 仍被拦（要走 emu.py）");

// 5) 没设环境变量、又没措辞同意：emu.py --user-approved 被拦
delete process.env.FX_DYNOP_APPROVED;
ck(emuCheck(emuStart, false, "").why !== "", "没批准时 emu.py --user-approved 被拦");
// 没设环境变量时，两个不同 emu 操作仍按一条一批（bound 不同 → 拦）
ck(emuCheck(emuStart, true, "create --image tmp/nested/disk.e01 --name vm1 --user-approved").why !== "",
	"没环境变量时，不同的 emu 操作仍一条一批（拦）");

if (fail) { console.log(`\n${fail} 条没过`); process.exit(1); }
console.log("\n全部通过");
