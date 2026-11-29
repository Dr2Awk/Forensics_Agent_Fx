/**
 * forensics-guard —— 美亚杯取证用的 pi 护栏扩展（项目级，D:/Forensics/.pi/extensions/）
 *
 * 练习赛暴露的问题 → 这里的对策：
 *   Q2 钻牛角尖 4 小时  → 每题计时：软限后提醒收尾，硬限后只放行 wp.py / handoff，硬限+8 分钟强制中止
 *   Q2 单次输出 8-11K 字 → 工具输出超长时全文存 tmp/out/，只把头尾回给模型
 *   Q2 每轮多等 ~270 秒  → 接管自动压缩：关思考、限输出、先把工具结果截短再总结；失败就用机械摘录兜底，
 *                          不再出现 pi 默认压缩"撞 16K 上限失败 → 下一轮再试"的死循环
 *   Q5 最终答案是 <tool_call> 原文 → 收尾检查：回复为空或混入工具调用文本时，提醒一次并让模型重答
 *
 *   个人赛平均每题约 100 秒 → 快答模式：限时 2/4 分钟，先查 case/ 里的一键提取结果，只回三行，
 *                          不写 WP、不更新 handoff，思考档位降到 low
 *   WP 重复、答案散落各处 → 每题的最终回答自动记到 wp/answers.md 和 wp/answers.jsonl（所有模式都记）
 *   练习 3 每题 4-8 轮、开局几轮都在 ls / cat INDEX.md → 每个会话第一条消息附上 case/MAP.md（案件地图），
 *                          快答规则改成"先 cs 一次搜遍 case/，一轮查几道题"
 *   练习 3 有条命令卡了 300 秒 → bash/powershell 自动补超时：快答 120 秒（封顶 300），普通 900 秒（封顶 3600），
 *                          prep/leapp/*_facts/fslist 这类长任务放宽
 *   精武杯 两个 pi + 后台分片同时跑，每轮 15 秒变 37–70 秒 → 拦后台/并行的 `pi -p` 子代理；另一个 pi 还在答题时开局提醒
 *   精武杯 分片拿到的是转述走样的题（“3.33 DSH 登录用户名”，原题是 ASR 模型个数）→ 派子代理的命令里提到的题号，
 *                          原文（case/题目.md，wp.py q --load 登记）必须基本都在命令里，否则拦下让它贴 `wp.py q 题号` 的原文
 *
 * 用法：
 *   题目里写 [限时20] 把硬限改成 20 分钟（软限 = 硬限 × 0.55），写 [不限时] 关闭计时。
 *   题目里写 [快答] 进入快答模式（可以一次贴同一检材的几道题）；[详答] 或 [限时N] / [不限时] 回到普通模式。
 *   每条用户消息重新开始计时；没写标签的追问沿用本会话上一条的设置（/new 后回到默认）。
 *   环境变量：PI_SOFT_MIN / PI_HARD_MIN 改默认值（8 / 15），PI_QUICK_SOFT / PI_QUICK_HARD 改快答的（2 / 4），
 *            PI_QUICK=1 让新会话默认就是快答，PI_MAX_OUT / PI_MAX_READ 改截断阈值，PI_GUARD_OFF=1 整个关闭。
 *            PI_HANDOFF=handoff/<名>.md 换本窗口的交接文件（start-pi-cloud 设成 handoff/当前任务-云端.md，和本地窗口互不覆盖）。
 *   云端窗口（start-pi-cloud，provider contest）：不算占本机推理槽，上下文提醒线按 512K 放宽，答题记录标明是哪个模型答的。
 *   日志：<项目>/tmp/guard.log
 */
import * as fs from "node:fs";
import * as path from "node:path";
import { createHash } from "node:crypto";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { convertToLlm } from "@earendil-works/pi-coding-agent";

const envNum = (k: string, d: number) => {
	const v = Number(process.env[k]);
	return Number.isFinite(v) && v > 0 ? v : d;
};

const OFF = process.env.PI_GUARD_OFF === "1";
const DEF_SOFT = envNum("PI_SOFT_MIN", 8);
const DEF_HARD = envNum("PI_HARD_MIN", 15);
const QUICK_SOFT = envNum("PI_QUICK_SOFT", 2);
const QUICK_HARD = envNum("PI_QUICK_HARD", 4);
const QUICK_DEFAULT = process.env.PI_QUICK === "1";
const MAX_OUT = envNum("PI_MAX_OUT", 6000);
const MAX_READ = envNum("PI_MAX_READ", 16000);
const KILL_AFTER_MIN = 8;
// 命令超时（秒）：模型几乎从不写 timeout，一个卡住的命令（比如对整盘 grep、等一个不会结束的进程）能吃掉整道题
const QUICK_CMD_DEF = envNum("PI_QUICK_CMD_SEC", 120);
const QUICK_CMD_CAP = 300;
const CMD_DEF = envNum("PI_CMD_SEC", 900);
const CMD_CAP = 3600;
// mem.py / vol 对几 GB 的内存镜像跑一个插件就可能过 2 分钟；yarascan、pst 扫大目录、大 OST 也慢
// 2026-11-20 加：kali 里的雕刻/扫描（bulk_extractor、foremost、binwalk 解包…）、hayabusa、chainsaw、dnspy、memproc（MemProcFS）、mvt 解备份
const LONG_CMD_RE = /prep\.py|leapp\.py|_facts\.py|fslist\.py\s+(?!cat|cp|ls)|mft_carve\.py|hashcheck\.py|casemap\.py|myos\.py|ida\.py|mem\.py|\bvol(?:\.exe)?\s+-|yarascan\.py|pst\.py|volkey\.py["']?\s+(?:add|scan)\b|appcrypt\.py["']?\s+(?:auto|key)\b|officecrypt\.py["']?\s+(?:auto|scan|open)\b|arccrypt\.py["']?\s+(?:auto|scan|open)\b|doctext\.py|emu\.py["']?\s+(?:copy|unpack|create|start|stop|log|cz-convert|vmx)\b|\bkali["']?\s+(?:bulk_extractor|foremost|scalpel|photorec|binwalk|extundelete|tcpflow|esedbexport|zsteg|regripper|analyzeHeadless|jadx)\b|\bhayabusa\b|\bchainsaw["']?\s+(?:hunt|search)\b|\bdnspy\b|\bmemproc\b|\bmvt-(?:ios|android)["']?\s+(?:decrypt|check)|\bdrone(?:\.py)?["']?\s+auto\b/i;
// 火眼 ges 的语义搜索 / 建索引会在独显上加载 bge-large 向量模型，和本地大模型抢显存（2026-11-10 实测把 Strata 挤崩过一次）。
// 默认拦下，改走 cs / ges grep；确实要用时设环境变量 PI_ALLOW_GES_SEARCH=1。
const GES_GPU_RE = /\bges(?:\.exe)?["']?(?:\s+--?[\w-]+(?:[= ](?!(?:search|index)\b)[^\s;|&]+)?)*\s+(?:search|index)\b/i;
// 火眼挂载（C:\hlnet\…，hlnet 驱动提供的只读虚拟目录）里 grep 递归搜整个分区很慢：2026-11-11 第 4d 轮一次 grep -ran 跑满 120 秒超时，
// 同样的搜索 rg 约 12 秒（cs 词 --raw 就是 rg）。命令里出现 hlnet 且有递归 grep 就拦下；引号里的内容、管道后面的命令（sort -r 等）不算。
// 确实要用时设环境变量 PI_ALLOW_GREP_R=1。
const GREP_R_RE = /\b[ef]?grep(?:\.exe)?\b(?:"[^"\n]*"|'[^'\n]*'|[^|;&\n"'])*?\s(?:-[A-Za-z]*[rR][A-Za-z]*|--recursive|--dereference-recursive|--directories=recurse|-d\s*recurse)(?=[\s"']|$)/;
const HLNET_RE = /hlnet/i;
const ASSIGN_RE = /(?:^|[\s;&|(])([A-Za-z_]\w*)=(?:"([^"]*)"|'([^']*)'|([^\s;&|]*))/g;
const HLNET_TOKEN_RE = /"([^"]*hlnet[^"]*)"|'([^']*hlnet[^']*)'|([^\s"';&|<>()]*hlnet[^\s"';&|<>()]*)/gi;
// 命令里出现的火眼挂载路径是不是全是普通文件：对单个文件 grep -r 不慢（4e 轮 pi 习惯性地对 app-service.js 用了 -rhoE），不拦。
// 展开同一条命令里的 X="…" 赋值，/c/… 换成 C:/…；路径解析不了、不存在或是目录都算"不是文件"，照样拦。
function hlnetTargetsAllFiles(cmd: string): boolean {
	const vars: Record<string, string> = {};
	for (const m of cmd.matchAll(ASSIGN_RE)) vars[m[1]] = m[2] ?? m[3] ?? m[4] ?? "";
	const rest = cmd.replace(ASSIGN_RE, " ").replace(/\$\{?([A-Za-z_]\w*)\}?/g, (s, n) => (n in vars ? vars[n] : s));
	const toks = [...rest.matchAll(HLNET_TOKEN_RE)].map((m) => m[1] ?? m[2] ?? m[3] ?? "");
	if (!toks.length) return false;
	return toks.every((t) => {
		try {
			return fs.statSync(t.replace(/^\/([a-zA-Z])\//, "$1:/")).isFile();
		} catch {
			return false;
		}
	});
}
// 题解和参考答案不许看。练习时往届题解就放在 D:\ 根目录（Wiki 存档、全题解 PDF），pi 找资料时可能翻到；
// 比赛时去读网上的题解也不对。按文件名关键词拦，任何工具、任何模式都生效。检材里的 PDF 都在压缩包或镜像深处，不会在盘符根目录。
const ANSWER_RE = /题解|writeup|write-up|\.mhtml?\b|玫幽倩|XDforensics|参考答案|答案解析/i;
const ROOT_DOC_RE = /(?:^|[\s"'=(:>])(?:[A-Za-z]:[\\/]+|\/[a-zA-Z]\/)[^\\/\s"']*\.(?:pdf|mhtml?|docx?)\b/i;
// PI_EXAM_LOCK=1（模拟考试时由跑题脚本设置）：不上网，也不碰本机的练习记录和评分（D:\LocalLLM、Claude 的工作目录）。
// 2026-11-20 加：端口扫描（kali 里有 nmap）和装包（apt/pip/gem/npm/conda 都要联网，AGENTS.md 也不许装东西）。
// 这几个只认“命令位置”：行首、; & | ( 之后，或跟在 kali / sudo / exec / xargs / wsl … -e 后面；
// cs nmap、grep "pip install" .bash_history 这类搜关键词的不算（题目常问攻击者用过什么工具）
const NET_CMD_RE = /\b(?:curl|wget|aria2c|Invoke-WebRequest|iwr|Invoke-RestMethod|irm|Start-BitsTransfer|bitsadmin|lynx|w3m)\b|certutil[^\n]*-urlcache|\burlopen\s*\(|\brequests\.(?:get|post|head|Session)\b|\bhttpx\.|\bhttp\.client\b|(?:^|[;&|(\n]|\b(?:kali|sudo|exec|xargs)\s|\bwsl(?:\.exe)?\b[^\n;&|]*?\s-e\s)\s*(?:(?:nmap|masscan|zmap)(?:\.exe)?\b|apt(?:-get)?\s+(?:install|update|upgrade|download)\b|(?:gem|npm|conda)\s+install\b|(?:\S*(?:python|pyx|dx)\S*\s+-m\s+)?pip3?\s+(?:install|download)\b)/i;
// 2026-11-13 加：2025 美亚团队赛的题目和答案文件夹（D:\2025美亚团队赛，里面有“…题目含答案.xls”）；盘符根目录下以 2025 开头的文件夹用通配符也碰不到
const EXAM_PRIVATE_RE = /LocalLLM|[\\/]\.claude[\\/]|AppData[\\/]+Local[\\/]+Temp[\\/]+claude|ADMINI~1[\\/]+AppData|美亚资格赛|美亚团[队体]赛|含答案|容器密码|Containerpwd|ti\.html|(?:[A-Za-z]:[\\/]+|(?:^|[\s"'=(])\/[a-zA-Z]\/)2025/i;
function netAccess(cmd: string): boolean {
	if (!NET_CMD_RE.test(cmd)) return false;
	const hosts = [...cmd.matchAll(/https?:\/\/(\[[^\]]+\]|[^/\s"':]+)/gi)].map((m) => m[1].toLowerCase());
	return !(hosts.length && hosts.every((h) => h === "127.0.0.1" || h === "localhost" || h === "[::1]"));
}
// 仿真（tools/emu.py、火眼仿真 bootmagix-cli、VMware vmrun）：建虚拟机、开机、回快照、在虚拟机里执行程序、几 GB 的拷贝会改状态，
// 按 AGENTS.md 要先问用户。emu.py 的这些子命令只有带 --user-approved 才执行；守卫核对用户这条消息算不算同意：
// 直接说“同意用火眼仿真…”，或上一条回答末尾问了“…可以吗？”、用户短回“可以 / 好 / 同意 / keep…”（没有“不要、先别”、没有问号）。
// 题目原文里“是否允许远程桌面”之类不算。一次同意只放行一条带 --user-approved 的命令（原样重跑可以，拷贝续传要用），换操作要再问。
// 直接调 bootmagix-cli create/convert、vmrun start/snapshot/revertToSnapshot… 一律拦，改走 emu.py（只认 tmp/nested/ 下的副本，开机前断外网、拍快照）。
// 美亚仿真（MCP 的 start_computer_image_emulation_task，.pi/mcp.json 里只对 pi 放开了这一个 🔒 工具）同样要这条消息同意，一次同意只放行一次调用。
// 确实要绕过时设 PI_ALLOW_EMU=1。
const BMX_MUT_RE = /bootmagix-cli(?:\.exe)?["']?(?:\s+--?[\w-]+(?:[= ](?!(?:create|convert)\b)[^\s;|&]+)?)*\s+(?:create|convert)\b(?![^|;&\n]*\s(?:--help|-h)(?=\s|$))/i;
const VMRUN_RE = /\bvmrun(?:\.exe)?["']?\s+(?:-(?:T|vp|gu|gp)\s+(?:"[^"]*"|'[^']*'|\S+)\s+)*([A-Za-z]+)/gi;
const VMRUN_POWER = /^(?:start|stop|reset|suspend|pause|unpause|snapshot|deleteSnapshot|revertToSnapshot|clone|deleteVM|upgradevm|installTools|register|unregister)$/i;
const VMRUN_GUEST_MUT = /^(?:runProgramInGuest|runScriptInGuest|copyFileFromHostToGuest|deleteFileInGuest|createDirectoryInGuest|deleteDirectoryInGuest|createTempfileInGuest|renameFileInGuest|killProcessInGuest|writeVariable|addSharedFolder|removeSharedFolder|enableSharedFolders|disableSharedFolders|setSharedFolderState|connectNamedDevice|disconnectNamedDevice|setNetworkAdapter|addNetworkAdapter|deleteNetworkAdapter|setPortForwarding|deletePortForwarding|typeKeystrokesInGuest)$/i;
const EMU_SEG_RE = /\bemu\.py["']?\s+([^\s|;&]+)([^|;&\n]*)/gi;
const EMU_RO_SUB = /^(?:caps|help|status|nested|vmx|vms|ip|log|cz-info|-h|--help)$/i;
const EMU_NO_RE = /^\s*(?:不|别|算了|取消|先不|停|等等|no\b)|不同意|不可以|不行|不要|不用|先别|拒绝|暂时不|还是不|[?？]/i;
const EMU_STRONG_RE = /user-approved|(?:同意|批准|授权|准许|允许)(?:你|pi)?(?:用|去|先)?(?:(?:火眼|美亚)的?仿真|仿真|emu\.py|建虚拟机|开虚拟机|启动虚拟机|拷|复制|回到快照|开机)/i;
const EMU_TOPIC_RE = /emu\.py|仿真|虚拟机|快照|user-approved|副本|VMware|BootMagix|开机|挂起|关机/i;
const EMU_ASK_RE = /可以吗|行吗|好吗|同意吗|要不要|是否(?:同意|可以|继续|开始|执行|需要)|请确认|可不可以|能不能|需要我|请选择|选哪|选一个|(?:keep|reset|skip)[^\n]{0,40}[?？]/i;
const EMU_YES_RE = /^\s*(?:好|行|对|是|嗯|ok|yes|y)(?:的|啊|吧|呀|了)?(?:[\s,，.。!！~]|$)|同意|可以|批准|确认|没问题|开始|继续|执行|照做|就这么办|按你说的|去吧|搞吧|做吧|跑吧|建吧|开吧|拷吧|来吧|保留|重置|跳过|\b(?:keep|reset|skip)\b/i;
function emuApproved(p: string, prev: string): boolean {
	const s = p.trim();
	if (!s || EMU_NO_RE.test(s)) return false;
	if (EMU_STRONG_RE.test(s)) return true;
	return s.length <= 80 && EMU_TOPIC_RE.test(prev.slice(-400)) && EMU_ASK_RE.test(prev.slice(-200)) && EMU_YES_RE.test(s);
}
// fx approve 跑的会话里设了 FX_DYNOP_APPROVED=1：用户已在 fx approve 里明确批准了这一批动态操作（脱壳 / 运行样本 / 仿真）。
// 这类会话的 prompt 是整条批量消息（题干里带“？”，会误触 EMU_NO_RE），所以不走 emuApproved 的措辞匹配，直接按已批准处理；
// 一条消息里允许多个 emu 操作（建虚拟机→开机→关机），bound 的“一条一批”不再限制。结构性保护照旧：bootmagix/vmrun 仍要走 emu.py，--user-approved 仍要带。
function fxDynopApproved(): boolean {
	return process.env.FX_DYNOP_APPROVED === "1";
}
// 返回拦截理由（空串 = 放行）；use：这次用掉同意的那条 emu.py 命令（规范化后），本条消息里之后只放行原样重跑
function emuCheck(cmd: string, ok: boolean, bound: string): { why: string; use?: string } {
	const c = cmd.replace(/[\\`]\r?\n/g, " "); // bash 的 \ 续行、PowerShell 的 ` 续行
	if (BMX_MUT_RE.test(c))
		return {
			why:
				"[guard] 已拦截：直接调火眼仿真 bootmagix-cli create / convert。改用 `python tools/emu.py create --image tmp/nested/<副本> …`" +
				"（只认 tmp/nested/ 下的副本，虚拟机存到 tmp/nested/vm/，要先问用户）；Clonezilla 转 E01 用 `python tools/emu.py cz-convert --src <目录>`；查 IP 用 `python tools/emu.py ip --vm-id N`。",
		};
	for (const m of c.matchAll(VMRUN_RE)) {
		if (VMRUN_POWER.test(m[1]))
			return {
				why:
					`[guard] 已拦截：vmrun ${m[1]}（仿真虚拟机的开机 / 关机 / 快照）。改用 \`python tools/emu.py start|stop <tmp/nested/…/x.vmx>\`：` +
					"只认副本，开机前断外网、关共享文件夹，第一次先拍快照 pi-as-copied；要先问用户。只读的 vmrun list / listSnapshots / getGuestIPAddress 可以直接用。",
			};
		if (VMRUN_GUEST_MUT.test(m[1]) && !ok)
			return {
				why:
					`[guard] 已拦截：vmrun ${m[1]} 会在仿真的虚拟机里执行程序或改东西，要先问用户（说清在哪台虚拟机里做什么），用户明确同意后再跑。` +
					"只读的 listProcessesInGuest / listDirectoryInGuest / copyFileFromGuestToHost / captureScreen 可以直接用。",
			};
	}
	if (!/\bemu\.py\b/i.test(c)) return { why: "" };
	const segs = [...c.matchAll(EMU_SEG_RE)].filter((m) => !EMU_RO_SUB.test(m[1]));
	const flagged = /--user-approved/i.test(c);
	if (!ok) {
		if (flagged)
			return {
				why:
					"[guard] 已拦截：emu.py 带了 --user-approved，但用户还没在对话里同意（仿真、建虚拟机、开机、回快照、几 GB 的拷贝都要先问）。" +
					"先用一两句话告诉用户要做什么（用哪个副本，建虚拟机还是开机 / 回到哪个快照，网卡怎么设），问“可以吗？”，然后结束这一轮等用户回答；" +
					"用户明确同意后再带 --user-approved 跑。不带这个参数跑只会打印计划、不执行。",
			};
		if (segs.some((m) => /[$`]|%\w+%/.test(m[1] + m[2])))
			return {
				why: "[guard] 已拦截：emu.py 会改状态的子命令（copy / unpack / create / start / stop / cz-convert）参数里别用变量或命令替换（$X、%X%、反引号），把路径写成字面值再跑（仿真的同意要逐条核对）。",
			};
		return { why: "" };
	}
	if (!flagged) return { why: "" };
	const key = segs
		.map((m) => `${m[1]}${m[2]}`.replace(/\s\d*>{1,2}(?:&\d+)?\s*\S*/g, " ").replace(/["']/g, "").replace(/\s+/g, " ").trim().toLowerCase())
		.join(" ; ");
	if (!fxDynopApproved() && bound && key && key !== bound)
		return {
			why:
				`[guard] 已拦截：用户这次同意的是 \`emu.py ${bound}\`，这条是另一个仿真操作（或参数变了）。那一条原样重跑（续传、重试）可以；` +
				"要改命令或做别的操作，先告诉用户改了什么，再问一次“可以吗？”。",
		};
	return { why: "", use: key };
}
// 火眼（ges）建案、导入检材、打开案件、建任务（含 BitLocker 解密任务）和 tools/huoyan.py add 会改火眼的状态，按 AGENTS.md 五
// 要先问用户（2026-11-20 加：prep 开始自动导手机检材进火眼，pi 也可能自己去导）。只读的 ges status/ls/read/cat/grep/glob/copy、
// ges case ls、ges evidence ls/partitions、ges task ls、huoyan.py status 不拦。同意的认法和仿真一样：直接说“同意导入火眼…”，
// 或上一条回答末尾问了“…可以吗？”、用户短回“可以 / 好”；一次同意只放行一条（原样重跑可以），换操作要再问。
// prep.cmd 是用户自己跑的，它在后台调 huoyan.py add，不经过守卫。确实要绕过时设 PI_ALLOW_GES=1。
const GES_MUT_RE =
	/\bges(?:\.exe)?["']?(?:\s+--?[\w-]+(?:[= ](?!(?:evidence|case|task)\b)[^\s;|&]+)?)*\s+(?:evidence\s+create|case\s+open|task\s+(?:create|bitlocker))\b(?![^|;&\n]*\s(?:--help|-h)(?=\s|$))/i;
const HUOYAN_MUT_RE = /\bhuoyan\.py["']?\s+add\b(?![^|;&\n]*\s(?:--help|-h)(?=\s|$))/i;
const GES_SEG_RE = /\b(?:ges(?:\.exe)?|huoyan\.py)["']?\s+[^|;&\n]*/gi;
const GES_STRONG_RE = /(?:同意|批准|授权|准许|允许)[^，,。.!！\n]{0,12}(?:建案|新建案件|导入|导进|加检材|添加检材|打开案件|开案件|建任务|解密任务|BitLocker)/i;
// 不放“检材”“导入”：几乎每条回答都提检材，回答末尾随口问“要不要再搜一下？”、用户回“可以”就不该算同意导火眼
const GES_TOPIC_RE = /火眼|\bges\b|huoyan\.py|建案|解密任务/i;
function gesApproved(p: string, prev: string): boolean {
	const s = p.trim();
	if (!s || EMU_NO_RE.test(s)) return false;
	if (GES_STRONG_RE.test(s)) return true;
	return s.length <= 80 && GES_TOPIC_RE.test(prev.slice(-400)) && EMU_ASK_RE.test(prev.slice(-200)) && EMU_YES_RE.test(s);
}
// 返回拦截理由（空串 = 放行）；use：这次用掉同意的那条命令（规范化后），本条消息里之后只放行原样重跑
function gesCheck(cmd: string, ok: boolean, bound: string): { why: string; use?: string } {
	const c = cmd.replace(/[\\`]\r?\n/g, " ");
	const segs = [...c.matchAll(GES_SEG_RE)].map((m) => m[0]).filter((s) => GES_MUT_RE.test(s) || HUOYAN_MUT_RE.test(s));
	if (!segs.length) return { why: "" };
	if (!ok)
		return {
			why:
				"[guard] 已拦截：这条会在火眼里建案、导入检材、打开案件或建任务（含 BitLocker 解密），按 AGENTS.md 要先问用户。" +
				"先用一两句话告诉用户要做什么（哪块检材导进哪个案件、还是新建案件；给哪块检材的哪个分区建解密任务），问“可以吗？”，" +
				"然后结束这一轮等用户回答；用户明确同意后再跑。手机检材导火眼用 `python tools/huoyan.py add \"<检材路径>\" --as <编号>`" +
				"（按完整路径去重，火眼里开着别的案件时不导）；只读的 `python tools/huoyan.py status`、`ges case ls`、`ges evidence ls` 可以直接用。",
		};
	if (segs.some((s) => /[$`]|%\w+%/.test(s)))
		return {
			why: "[guard] 已拦截：火眼建案 / 导入 / 建任务的命令里别用变量或命令替换（$X、%X%、反引号），把路径写成字面值再跑（用户的同意要逐条核对）。",
		};
	const key = segs
		.map((s) => s.replace(/\s\d*>{1,2}(?:&\d+)?\s*\S*/g, " ").replace(/["']/g, "").replace(/\s+/g, " ").trim().toLowerCase())
		.join(" ; ");
	if (bound && key !== bound)
		return {
			why:
				`[guard] 已拦截：用户这次同意的是 \`${bound}\`，这条是另一个火眼操作（或参数变了）。那一条原样重跑可以；` +
				"要做别的，先告诉用户改了什么，再问一次“可以吗？”。",
		};
	return { why: "", use: key };
}
// 雷电APP智能分析的命令行 thunder-app-cli（2026-11-20 加）：本机装在 D:\Honglian\APPAnalysis，路径修好后 CLI 进了 PATH，
// pi 在 bash / powershell 里直接调就绕开了 thunder MCP 的 user_approved。按 AGENTS.md 五：
// 和 thunder MCP（tools/thunder_mcp.py）的 MUTATING 清单对齐：
// - 脱壳、动态监控、抓包、Frida 会在设备上安装并运行 App，启停任务、切设备、起反编译会改雷电的状态
//   （unpack / dynamic / capture / frida 的 start、stop，frida add，device select / disconnect，source decompile / stop）：
//   要先问用户，同意后走 thunder MCP 的 run（带 user_approved:true）。
//   fx approve 跑的会话（FX_DYNOP_APPROVED=1，用户已批准这一批动态操作）直接放行。
// - 建案件、开 / 关案件、导证据（case create / open / quit、evidence add）会切掉用户在雷电界面里开着的案件：一律拦，
//   fx approve 的会话也拦；改用 MCP 的 apk_report（只在自己的 pi-auto 案件里导入副本）。
// - 只读的 health、analysis、各种 list / detail / current / by-hash / overview / results / status / catalog、unpack files、
//   device list / info 不拦；带 --help / -h 看帮助不拦。确实要绕过时设 PI_ALLOW_THUNDER=1。
// 命令里出现 thunder-app-cli（全路径、变量赋值都算）才查，所以 `$cli = "…thunder-app-cli.exe"; & $cli unpack start` 也拦得住。
const THUNDER_CLI_RE = /thunder-app-cli/i;
const THUNDER_DYN_RE =
	/\b(?:(?:unpack|dynamic|capture|frida)\s+(?:start|stop)|frida\s+add|device\s+(?:select|disconnect)|source\s+(?:decompile|stop))\b(?![^|;&\n]*\s(?:--help|-h)(?=\s|$))/i;
const THUNDER_CASE_RE = /\b(?:case\s+(?:create|open|quit)|evidence\s+add)\b(?![^|;&\n]*\s(?:--help|-h)(?=\s|$))/i;
// 返回拦截理由（空串 = 放行）
function thunderCheck(cmd: string, approved: boolean): string {
	const c = cmd.replace(/[\\`]\r?\n/g, " ");
	if (!THUNDER_CLI_RE.test(c)) return "";
	const cs = c.match(THUNDER_CASE_RE);
	if (cs)
		return (
			`[guard] 已拦截：thunder-app-cli ${cs[0].replace(/\s+/g, " ")} 会切换或改动用户在雷电APP智能分析界面里开着的案件。` +
			"改用 thunder MCP 的 apk_report（传 APK 的本地路径；它只在自己的 pi-auto 案件里导入副本做静态分析，decompile:true 再出 JADX 源码）；" +
			"查已有的案件和证据用只读的 `thunder-app-cli case list`、`evidence list --cid N`。"
		);
	const dy = c.match(THUNDER_DYN_RE);
	if (!dy || approved) return "";
	const what = dy[0].replace(/\s+/g, " ");
	if (/^source/i.test(what))
		return (
			`[guard] 已拦截：thunder-app-cli ${what} 会在用户开着的雷电案件里起 / 停反编译任务。` +
			"反编译用 thunder MCP 的 apk_report（decompile:true，只在 pi-auto 案件里做），出来的 JADX 源码目录用 grep 或 jadx MCP 读。"
		);
	return (
		`[guard] 已拦截：thunder-app-cli ${what} 会改动设备或雷电的任务状态（脱壳、动态监控、抓包、Frida 会在设备上安装并运行 App），` +
		"按 AGENTS.md 要先问用户。先用一两句话说清要对哪个 App 做什么、用哪台设备，问“可以吗？”，然后结束这一轮等用户回答；" +
		`用户明确同意后用 thunder MCP 的 run（command 填 \`${what}\`，带 user_approved:true）。` +
		"只读的 `thunder-app-cli device list`、`device info`、`unpack files`、各种 overview / results / status 可以直接用。"
	);
}
// pi 给 MCP 工具起的名字：mcp__<服务器>__<工具>，非字母数字换成 _，超过 64 字符截短再加 8 位哈希（同 pi 的 createMcpToolName）。
function mcpToolName(server: string, tool: string): string {
	const name = `mcp__${server}__${tool}`.replace(/[^A-Za-z0-9_]/g, "_");
	if (name.length <= 64) return name;
	const hash = createHash("sha256").update(`${server}\0${tool}`).digest("hex").slice(0, 8);
	return `${name.slice(0, 64 - hash.length - 1)}_${hash}`;
}
const MYOS_EMU_TOOL = mcpToolName("myos-forensics", "myos-forensics.start_computer_image_emulation_task");
const MYOS_EMU_RE = /start_computer_image_emulation/i; // 名字没被截短时（换了服务器名、pi 放宽了长度）
// 子代理：本地模型（Strata）只有一个推理槽。2026-11-12 精武杯两个 pi 窗口加后台 `pi -p … &` 分片同时跑，
// 请求互相排队、来回重算上下文，每轮中位数从单跑约 15 秒拖到 37 秒（多一个 63 秒）；后台分片还会在工具调用结束时被杀，
// 并发写 WP 撞了号（两份 WP-0021，后一份把前一份盖了）。所以后台 / 并行起 pi 一律拦；前台一次一个（跑完再返回）可以。
const PI_SPAWN_RE = /(?:^|[\s;&|(`])pi(?:\.cmd|\.exe)?\s+(?:[^\n;&|]*\s)?(?:-p|--print)(?=\s|$)/;
const BG_RE = /(?<![&|>])&(?![&>])|\bnohup\b|\bsetsid\b|\bdisown\b|Start-Process|Start-Job|\bstart\s+(?:\/b\b|"")/i;
const QH_RE = /^\s*#+\s*(?:第\s*)?(\d{1,3}(?:\.\d{1,3})?)\s*(?:题|\.(?!\d)|[、．:：)）\s]|(?=[（(])|$)/;
let qCache: { file: string; mtime: number; map: Map<string, string> } | null = null;
// case/题目.md（wp.py q --load 登记的题目原文）→ 题号 → 题干
function loadQuestions(root: string): Map<string, string> {
	const file = path.join(root, "case", "题目.md");
	try {
		const st = fs.statSync(file);
		if (qCache && qCache.file === file && qCache.mtime === st.mtimeMs) return qCache.map;
		const map = new Map<string, string>();
		let cur = "";
		for (const line of fs.readFileSync(file, "utf8").split(/\r?\n/)) {
			const m = line.match(QH_RE);
			if (m) {
				cur = m[1];
				const rest = line.slice(m[0].length).trim();
				if (!map.has(cur)) map.set(cur, /^[（(][^）)]*(?:题|分)[^）)]*[）)]\s*$/.test(rest) ? "" : rest);
				continue;
			}
			if (/^\s*#/.test(line)) {
				cur = "";
				continue;
			}
			if (cur && line.trim()) map.set(cur, `${map.get(cur) ?? ""}${line.trim()}`);
		}
		for (const [k, v] of map) if (!v) map.delete(k);
		qCache = { file, mtime: st.mtimeMs, map };
		return map;
	} catch {
		return new Map();
	}
}
function bigramSet(s: string): Set<string> {
	const t = s
		.replace(/[（(][^（）()]*[）)]/g, "")
		.toLowerCase()
		.replace(/[^0-9a-z一-鿿]/g, "");
	const out = new Set<string>();
	for (let i = 0; i + 1 < t.length; i++) out.add(t.slice(i, i + 2));
	return out;
}
// 派子代理的命令（连同它引用的提示词文件）里提到的题号，原题原文是否都在；返回走样的题号和原文
function qtextIssues(root: string, cmd: string): string[] {
	const qs = loadQuestions(root);
	if (!qs.size || /wp\.py["']?\s+q\b/.test(cmd)) return []; // 命令里用 $(python tools/wp.py q 3.33) 现取原文的，放行
	let text = cmd;
	for (const m of cmd.matchAll(/(?:@|\bcat\s+|<\s*)["']?([^\s"'<>|;&)]+\.(?:md|txt))/g)) {
		try {
			text += `\n${fs.readFileSync(path.isAbsolute(m[1]) ? m[1] : path.join(root, m[1]), "utf8")}`;
		} catch {
			/* 读不到就只看命令本身 */
		}
	}
	const have = bigramSet(text);
	const out: string[] = [];
	for (const id of new Set([...text.matchAll(/(?<![\d.])(\d{1,2}\.\d{1,3})(?![\d.])/g)].map((m) => m[1]))) {
		const orig = qs.get(id);
		if (!orig) continue;
		const ob = bigramSet(orig);
		if (!ob.size) continue;
		let hit = 0;
		for (const b of ob) if (have.has(b)) hit++;
		if (hit / ob.size < 0.6) out.push(`${id}：${orig.slice(0, 120)}`);
	}
	return out;
}
// 返回拦截原因；没问题返回空串
function examBlock(name: string, inp: any): string {
	const text = name === "bash" || name === "powershell" ? String(inp.command ?? "") : JSON.stringify(inp ?? {});
	if (ANSWER_RE.test(text) || ROOT_DOC_RE.test(text))
		return "[guard] 已拦截：这像是在读题解、参考答案或盘符根目录下的文档（不是检材）。答案只能从检材里查，不看任何题解。";
	if (process.env.PI_EXAM_LOCK === "1") {
		if (EXAM_PRIVATE_RE.test(text)) return "[guard] 已拦截：D:\\LocalLLM 和 Claude 的工作目录不是检材，做题时不读。";
		if ((name === "bash" || name === "powershell") && netAccess(text))
			return "[guard] 已拦截：考试模式不联网。只用检材和本机工具；需要地图、汇率、区块链浏览器之类的在线信息时，先在检材里找（聊天、浏览记录、缓存、截图），找不到就写明“需联网核实”。";
	}
	return "";
}
// 不猜不爆破（AGENTS.md 四 / 十）：pi 对加密对象写"一串口令挨个试"的爆破循环、或用口令破解工具 → 拦下，
// 改走 volkey add（材料里现成的单个口令/密钥）或 wp.py hold 等人工。
// 2026-11-20 数证杯实测：pi 写了 tmp/vc.py，for pw in ['secretNew','secret','123456'…] 拿 PBKDF2 挨个试 VeraCrypt 容器，
// 还真导出了里面的文件，守卫当时没拦。合规只有两条：材料里现成的单个口令/密钥单次解，或没口令就 hold 等人工。
// 2026-11-20 加 kali 里能用到的在线爆破（hydra 等）和隐写口令爆破（stegseek、stegcracker）
const CRACK_TOOL_RE = /\b(?:john|hashcat|fcrackzip|pdfcrack|bkcrack|truecrack|rarcrack|hydra|medusa|ncrack|stegseek|stegcracker|aircrack-ng|cowpatty|(?:zip|rar|office|bitlocker|7z|pdf|keepass|luks|gpg|ssh)2john)\b/i;
// 口令派生 / 加密容器的上下文（不含裸 AES，免得误伤逆向里用固定密钥解样本字符串的）；
// 2026-11-20 加要口令的新工具：steghide、mp3stego（隐写）、sqlcipher（加密库）、mvt-ios decrypt-backup（iTunes 加密备份）
const CRYPTO_CTX_RE = /pbkdf2|\bscrypt\b|\bbcrypt\b|\bXTS\b|VeraCrypt|TrueCrypt|b['"]VERA|b['"]TRUE|BitLocker|\bLUKS\b|\.(?:hc|tc|vhdx?)\b|加密(?:容器|卷|压缩包|文档|分区|磁盘)|steghide|mp3stego|sqlcipher|msoffcrypto|decrypt-backup/i;
// "一串口令挨个试"：口令味的变量在列表 / 循环里，或口令味的列表字面量，或字典文件 / 穷举
const PW_LOOP_RE =
	/\bfor\b[^\n]{0,40}\b(?:pw|pwd|pass\w*|passphrase|key|cand\w*|secret|口令|密码)\b[^\n]{0,24}\bin\b[^\n]{0,8}[[(]|(?:pw|pwd|pass\w*|cand\w*|口令|密码)\w*\s*=\s*[[(]\s*['"]/i;
const WORDLIST_RE = /rockyou|wordlist|字典|(?:password|passwd|pwd|口令|密码)s?\s*(?:list|\.(?:txt|lst|dic|dict))|\.dic\b|itertools\.product/i;
// 返回拦截原因；没问题返回空串（PI_ALLOW_CRACK=1 放行，留给用户明确同意的特殊情况）
function crackBlock(name: string, inp: any): string {
	if (process.env.PI_ALLOW_CRACK === "1") return "";
	// JSON.stringify 的 content、python -c "…\n…" 里的字面 \n 会把 "n" 粘到下个词上（hashlib\nfor → …nfor），\bfor\b 就失配了：先还原成空格
	const text = (name === "bash" || name === "powershell" ? String(inp.command ?? "") : JSON.stringify(inp ?? {})).replace(/\\[nrt]/g, " ");
	const brute = CRACK_TOOL_RE.test(text) || ((PW_LOOP_RE.test(text) || WORDLIST_RE.test(text)) && CRYPTO_CTX_RE.test(text));
	if (!brute) return "";
	return (
		"[guard] 已拦截：这像是拿一串口令挨个试、或用破解工具去开加密对象。AGENTS.md 规矩：口令只用材料里现成找到的，不猜、不爆破。\n" +
		"- 材料里找到单个恢复密钥 / 口令 / .BEK：BitLocker、LUKS 卷用 `dx tools/volkey.py add \"<值>\" --where \"<出处>\" --image <编号>` 只读解开；" +
		"别的加密容器、压缩包、文档就用那一个口令单次解。\n" +
		"- App 自带加密的库 / 配置（SQLCipher 聊天库、Hawk/Conceal 的 shared_prefs）：用 `python tools/appcrypt.py auto <检材>`（或 scan / key / db / hawk）——" +
		"密钥取自 App 自己写死的常量、或设备上的密钥文件（crypto.KEY_256.xml 等），属“材料里现成的”，不是爆破。\n" +
		"- 加密的 Office 文档（docx/xlsx/pptx，用材料里找到的那一个口令打开）：用 `python tools/officecrypt.py open <文档> --from-case <检材>`（或 --password \"<值>\"）——" +
		"口令取自这块检材里嫌疑人自己存的（密码本 App、同名记录、邮件便签里明写的），逐个试的是检材里现成的口令，不是字典爆破。\n" +
		"- 加密的压缩包（zip/rar/7z）：用 `python tools/arccrypt.py open <包 | 镜像 \"fsN:/路径\"> --from-case <检材>`（或 --password \"<值>\"）——同理，只试检材里凑的口令，不是字典爆破。\n" +
		"- 材料里没有口令：`python tools/wp.py hold --q <题号> --obj \"<检材:路径>\" --kind \"<加密类型>\" --clue \"<线索和出处>\"` 登记等人工，人会在交卷前用取证软件解开。\n" +
		"选择 / 判断题照样选证据最强的一项，口径写“需要口令，推断”。"
	);
}
// 2026-11-12 从 6000 提到 8000：6000 时 5 块检材的地图被从中间截掉一块（clip 留头 70% 尾 30%），pi 不知道那块已有的提取结果
const MAP_MAX = 8000;
// 压缩线 80K（.pi/settings.json 的 reserveTokens=51072；2026-11-11 从 52K 提上来：实测 0–55K 解码速度不变，约 35 token/秒，
// 一批 5 题吃 17–48K，52K 时多数批次要在做题途中停下来写 30–40 秒摘要）。提前约 15K 提醒精简输出。
const CTX_WARN = 65000;
// 云端窗口（赛方 512K 上下文的模型，pi 的压缩线在 470K 左右）：200K 起提醒精简输出，开题时过 120K 建议 /new（本地是 30K）
const BIG_CTX = 200000;
const ctxWarnFor = (m: any): number => {
	const cw = Number(m?.contextWindow);
	return Number.isFinite(cw) && cw > BIG_CTX ? Math.min(BIG_CTX, cw - 51072 - 15000) : CTX_WARN;
};
const newSessionAt = (m: any): number => (Number(m?.contextWindow) > BIG_CTX ? 120000 : 30000);
// 本机模型（Strata，本机只有一个推理槽）还是赛方云端模型（start-pi-cloud 用 provider contest）。认不出时按本机算（保留原来的提醒）
function isLocalModel(m: any): boolean {
	if (!m) return true;
	const prov = String(m.provider ?? "");
	if (prov === "contest") return false;
	if (/^strata/i.test(prov)) return true;
	const u = String(m.baseUrl ?? "");
	if (!u) return true;
	try {
		const h = new URL(u).hostname.replace(/^\[|\]$/g, "");
		return h === "localhost" || h === "127.0.0.1" || h === "::1";
	} catch {
		return true;
	}
}
const modelTagOf = (m: any): string => (m ? `${isLocalModel(m) ? "本地" : "云端"} ${String(m.id ?? "")}`.trim() : "");
// 交接文件：默认 handoff/当前任务.md；PI_HANDOFF 只认 handoff/ 下的一个 .md（用的时候再读，测试里可以改）
const HANDOFF_DEFAULT = "handoff/当前任务.md";
function handoffRel(): string {
	const v = String(process.env.PI_HANDOFF ?? "").trim().replace(/\\/g, "/");
	return /^handoff\/[^/]+\.md$/i.test(v) ? v : HANDOFF_DEFAULT;
}
const DIGEST_MAX = 48000;
const SUMMARY_MAX_TOKENS = 2500;
const SUMMARY_TIMEOUT_MS = 240000;

const DOC_RE = /\.pi[\\/]skills|AGENTS\.md|SKILL\.md|[\\/]references[\\/]/i;
const ALLOW_SHELL_RE = /wp\.py|handoff/i;
const ALLOW_FILE_RE = /handoff|[\\/]wp[\\/]/i;
const LEAK_RE = /<tool_call>|<\/tool_call>|<function=|"name"\s*:\s*"[^"]+"\s*,\s*"arguments"\s*:/;

function textOf(content: unknown): string {
	if (typeof content === "string") return content;
	if (!Array.isArray(content)) return "";
	return content
		.filter((c: any) => c && c.type === "text")
		.map((c: any) => String(c.text ?? ""))
		.join("\n");
}

function clip(s: string, n: number): string {
	s = s.replace(/\r/g, "");
	if (s.length <= n) return s;
	const head = Math.floor(n * 0.7);
	return `${s.slice(0, head)} …[省略 ${s.length - n} 字]… ${s.slice(-(n - head))}`;
}

function stripGuard(s: string): string {
	return s
		.split("\n")
		.filter((l) => !l.startsWith("[guard]"))
		.join("\n");
}

type Caps = { res: number; args: number; text: number };

function digestLines(msgs: any[], caps: Caps): string[] {
	const out: string[] = [];
	for (const m of msgs) {
		if (!m) continue;
		if (m.role === "user") {
			const t = stripGuard(textOf(m.content)).trim();
			if (t) out.push(`[用户] ${clip(t, caps.text * 2)}`);
		} else if (m.role === "assistant") {
			const t = textOf(m.content).trim();
			if (t) out.push(`[助手] ${clip(t, caps.text)}`);
			for (const c of Array.isArray(m.content) ? m.content : []) {
				if (c?.type !== "toolCall") continue;
				const a = c.arguments ?? {};
				const s = a.command ?? a.path ?? JSON.stringify(a);
				out.push(`[调用 ${c.name}] ${clip(String(s), caps.args)}`);
			}
		} else if (m.role === "toolResult") {
			const t = stripGuard(textOf(m.content)).trim();
			out.push(`[结果${m.isError ? "·出错" : ""}] ${clip(t || "(空)", caps.res)}`);
		}
	}
	return out;
}

// 每批题的最终回答：pi 的一轮在助手不再调工具时结束，所以“有文字、没有工具调用”的助手消息就是那批的最终回答
function finalAnswers(msgs: any[]): string[] {
	const out: string[] = [];
	let q = "";
	for (const m of msgs) {
		if (m?.role === "user") {
			const raw = textOf(m.content).trim();
			if (raw && !raw.startsWith("[guard]")) q = raw;
		} else if (m?.role === "assistant") {
			const hasCall = Array.isArray(m.content) && m.content.some((c: any) => c?.type === "toolCall");
			const t = textOf(m.content).trim();
			if (!hasCall && t) out.push(`【题】${clip(q || "（在更早的摘要里）", 400)}\n${clip(t, 3000)}`);
		}
	}
	return out;
}

// ---- 答案格式自检：答完后把每题的答案行和题目里【答案格式】的示例比一遍 ----
// 只查不会误判的几样：版本号段数、单位、小数位、日期时间写法、题目要求大写、答案行夹带括号或备选说明。
// 起因：第 3、4、4g 轮第 3 题都把三段的版本号示例写成了四段，规则写了也照犯。
const UNIT_RE = /^-?\d+(?:\.\d+)?\s*(KB|MB|GB|TB|万元|万|元|%|秒|分钟|小时|个|条|次|天|人)/i;
const escRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const FMT_KEY_RE = /^\s*(?:答案格式|答客案格式|参考格式|格式|示例)\s*[:：]?\s*/;
// 说明性的括号：在答案行末尾，或后面跟的是标点。名字里的括号不算：腾讯科技（深圳）有限公司、IMG(1).jpg
const NOTE_PAREN_RE = /[（(][^（）()]*(?:[）)](?![\p{L}\p{N}._\-])|$)/u;
// 备选写法："若按…则为""→ 写作"。单个"若"不算（名字里常有：林若溪）
const ALT_RE = /若(?:按|只|是|为|以|含|不|要|题|答|取|算|系统)|如果|也可|或者|→|=>|写作/;

// 题号行：“1.”“1、”“### 1.”“第 1 题”，以及带小数点的题号“3.41（填空题 1 分）”“#### 3.41”“3.41 题干…”。
// 2026 精武杯的题号是 2.1–7.170、题干在题号下一行、示例写成“（答案格式：以实际为准，如123abc）”，
// 原来只认“12.”这种题号，“3.41”被当成第 3 题，整个格式核对一次都没触发。
const QHEAD_RE = /^\s*[#>*\-\s]*(?:第\s*)?(?:(\d{1,3}\.\d{1,3})(?=\s|[（(.．、:：|]|题|$)|(\d{1,3})\s*(?:[.．、](?!\d)|(?=题)))\s*[.．、:：]?\s*(?:题)?\s*(.*)$/;
function qhead(line: string): { q: string; rest: string } | null {
	const m = line.match(QHEAD_RE);
	return m ? { q: m[1] ?? m[2], rest: m[3] ?? "" } : null;
}

// loose：题号所在那一行，没写“答案格式”的【】也当示例（沿用旧行为）；题干的后续行只认明写的“答案格式/参考格式/示例”
function exampleOf(text: string, loose: boolean): string {
	const bs = [...text.matchAll(/【([^】]*)】/g)].map((x) => x[1]);
	const b = bs.find((s) => FMT_KEY_RE.test(s)) ?? (loose ? bs.pop() : undefined); // 一行有几个【】时取写着“答案格式”的那个
	let ex = b !== undefined ? b.replace(FMT_KEY_RE, "") : (text.match(/[（(][^）)]*?(?:答案格式|参考格式|示例)\s*[:：]\s*([^）)]+)[）)]/)?.[1] ?? "");
	// “以实际为准，如123abc”只取例子本身；只写了“以实际为准”就是没有例子
	const m = ex.match(/(?:为准|[，,；;。])\s*(?:例如|比如|如)\s*[:：]?\s*(.+)$/);
	if (m) ex = m[1];
	else if (/^以.*为准$/.test(ex.trim())) ex = "";
	return ex.replace(/\\_/g, "_").trim();
}

function formatExamples(prompt: string): Map<string, { ex: string; line: string }> {
	const out = new Map<string, { ex: string; line: string }>();
	let cur = "";
	let acc = "";
	let needBody = false; // 题号行只有“（填空题 1 分）”时，题干在下一个非空行；只收这一行，后面的说明文字不算进这题
	for (const raw of prompt.split("\n")) {
		const h = qhead(raw);
		if (h) {
			cur = h.q;
			acc = h.rest;
			needBody = /^\s*(?:[（(][^）)]*[）)]\s*)?$/.test(h.rest);
		} else if (cur && needBody && raw.trim()) {
			acc += " " + raw.trim();
			needBody = false;
		} else continue;
		const prev = out.get(cur);
		const ex = prev?.ex || exampleOf(h ? h.rest : raw, !!h);
		if (ex || /大写/.test(acc)) out.set(cur, { ex, line: acc });
	}
	return out;
}

// 回答里的题号行：“1.”“1、”“**1.**”“### 1.”“第 1 题”“3.41”“### 3.41”
const Q_HEAD_RE = /^\s*[#>\-\s]*(?:第\s*)?(?:(\d{1,3}\.\d{1,3})(?=\s|[（(.．、:：|]|题|$)|(\d{1,3})\s*(?:[.．、](?!\d)|题))/;

// nums 是题目里所有题号（不只是带示例的），没有示例的题的答案行才不会被算到别的题头上
function answerLines(text: string, nums: Set<string>): Map<string, string> {
	const out = new Map<string, string>();
	// 只贴了一道题时 pi 常常不写题号，答案行直接归这一题（第 4i 轮实测：没写题号，整个核对被跳过）
	const only = nums.size === 1 ? [...nums][0] : "";
	let cur = "";
	for (const raw of text.split("\n")) {
		const line = raw.replace(/\*\*|`/g, "");
		const h = line.match(Q_HEAD_RE);
		const hq = h ? (h[1] ?? h[2]) : "";
		if (hq && nums.has(hq)) cur = hq;
		const a = line.match(/答案\s*[:：]\s*(.+?)\s*$/);
		const k = cur || only;
		if (a && k && !out.has(k)) out.set(k, a[1]);
	}
	return out;
}

// 选择/判断题：题目行开头写着 [单选题] / 【多选题】 / 判断题 / 不定项 的。答案行必须是选项本身，
// 写成“待确认（…→ 选某项）”“需要口令，未解”的退回重写（不选一定不得分）
const CHOICE_Q_RE = /^\s*(?:[\[【(（]\s*)?(单选|多选|不定项|判断)/; // 对题号后面的部分匹配
const CHOICE_ANS_RE = /^(?:[A-Ha-h](?:\s*[、,，]?\s*[A-Ha-h])*(?![A-Za-z])|正确|错误|对|错|是|否|√|×|true|false)/i;

function choiceIssues(prompt: string, ans: Map<string, string>): string[] {
	const out: string[] = [];
	for (const raw of prompt.split("\n")) {
		const h = qhead(raw);
		const m = h?.rest.match(CHOICE_Q_RE);
		if (!h || !m) continue;
		const v = ans.get(h.q);
		if (v === undefined || CHOICE_ANS_RE.test(v.trim())) continue;
		out.push(
			`第 ${h.q} 题是${m[1]}题：答案行“${clip(v, 60)}”不是选项。答案行只写选项字母（判断题写题目给的选项），` +
				"拿不准、要口令打不开也选证据最强、最可能的一项，“推断”和缺什么证据写进口径",
		);
	}
	return out;
}

export function formatIssues(prompt: string, answer: string): string[] {
	// 从 Windows 剪贴板粘进来的题目带 \r\n：不去掉 \r，行尾的 (.*)$ 匹配不上，整个核对会悄悄失效
	prompt = prompt.replace(/\r/g, "");
	answer = answer.replace(/\r/g, "");
	const exs = formatExamples(prompt);
	const all = new Set(prompt.split("\n").map((l) => qhead(l)?.q).filter((q): q is string => !!q));
	const ans = answerLines(answer, all);
	const issues: string[] = choiceIssues(prompt, ans);
	for (const [q, { ex: e, line }] of exs) {
		const v = ans.get(q);
		if (!v || /未查到|未解|需要口令|无法确定/.test(v)) continue;
		const head = v.split(/[（(；;，,]/)[0].trim(); // 答案本体：括号、分号、逗号之前
		const probs: string[] = [];
		if (/^\d+(?:\.\d+){2,}$/.test(e)) {
			const d = head.match(/\d+(?:\.\d+)+/)?.[0];
			const n = e.split(".").length;
			if (d && d.split(".").length !== n) probs.push(`是 ${d.split(".").length} 段，示例“${e}”是 ${n} 段`);
		} else {
			const u = e.match(UNIT_RE)?.[1];
			if (u && !new RegExp(`\\d\\s*${escRe(u)}`, "i").test(head)) probs.push(`没带单位“${u}”（示例“${e}”）`);
			const dm = e.match(/^-?\d+\.(\d+)/);
			const am = head.match(/-?\d+(?:\.(\d+))?/);
			if (dm && am && (am[1]?.length ?? 0) !== dm[1].length) probs.push(`保留了 ${am[1]?.length ?? 0} 位小数，示例“${e}”是 ${dm[1].length} 位`);
			if (/^\d+$/.test(e)) {
				const um = head.match(/^\d+\s*(条|个|次|人|天|秒|分钟|小时|元|万元|万|KB|MB|GB|%)$/i);
				if (um) probs.push(`带了单位“${um[1]}”，示例“${e}”是纯数字`);
			}
		}
		if (/^[\d年月日时分秒:\-\/ .]+$/.test(e) && /[年月日:\-\/]/.test(e)) {
			const dt = head.match(/^[\d年月日时分秒:\-\/ .]+/)?.[0];
			const shape = (s: string) => s.trim().replace(/\d+/g, "9").replace(/\s+/g, " ");
			if (dt && /\d/.test(dt) && shape(dt) !== shape(e)) probs.push(`写法和示例“${e}”不一样`);
		}
		if (/大写/.test(line) && /[a-z]/.test(head)) probs.push("有小写字母，题目要求大写");
		// 示例是一串字母数字（ID、卷标、口令一类），答案却带空格或冒号、斜杠这类符号：多半答的不是题目要的那个东西。
		// 2026 精武杯：问“模型ID，如123abc”答了模型名，问“盘符名称，如Tuo_Jie”答了硬盘型号
		if (/^[A-Za-z0-9_]{3,}$/.test(e) && /[\s:;\/\\|@#$%^&*+=~<>?!'"`]/.test(head))
			probs.push(`示例“${e}”是一串字母数字，答案却带了空格或符号：先核对答的是不是题目要的那个东西（ID、卷标、名称…），是就原样保留，不要为了凑格式改写`);
		// 示例本身带括号才放过括号；示例“是或否”里的“或”不算备选写法
		if ((NOTE_PAREN_RE.test(v) && !/[（(]/.test(e)) || (ALT_RE.test(v) && !ALT_RE.test(e))) probs.push("答案行夹带了括号说明或备选写法");
		if (probs.length) issues.push(`第 ${q} 题：答案行“${clip(v, 60)}”${probs.join("；")}`);
	}
	return issues;
}

function buildDigest(msgs: any[]): string {
	let lines = digestLines(msgs, { res: 900, args: 400, text: 1000 });
	let joined = lines.join("\n");
	if (joined.length <= DIGEST_MAX) return joined;
	// 旧的 70% 收紧，新的 30% 保持
	const cut = Math.floor(msgs.length * 0.7);
	lines = [
		...digestLines(msgs.slice(0, cut), { res: 220, args: 180, text: 400 }),
		...digestLines(msgs.slice(cut), { res: 900, args: 400, text: 1000 }),
	];
	joined = lines.join("\n");
	if (joined.length <= DIGEST_MAX) return joined;
	// 仍然太长：只留最新的若干条
	const kept: string[] = [];
	let size = 0;
	for (let i = lines.length - 1; i >= 0; i--) {
		size += lines[i].length + 1;
		if (size > DIGEST_MAX) break;
		kept.unshift(lines[i]);
	}
	return `(更早的 ${lines.length - kept.length} 条记录已省略，见上次摘要)\n${kept.join("\n")}`;
}

export default function (pi: ExtensionAPI) {
	if (OFF) return;

	let root = "D:/Forensics";
	let qn = 0;
	let qStart = Date.now();
	let soft = DEF_SOFT;
	let hard = DEF_HARD;
	let limited = true;
	let prompt = "";
	let nudged = false;
	let blocked = 0;
	let killed = false;
	let modeSet = false;
	let quick = QUICK_DEFAULT;
	let savedThinking: any = null; // 进快答前的思考档位，退出时恢复
	let lastAnswer = "";
	let emuOk = false; // 用户这条消息同意了仿真类操作（emuApproved）
	let emuBound = ""; // 这次同意已经用在哪条 emu.py 命令上
	let myosEmuUsed = false; // 这次同意已经用来调过一次美亚仿真
	let gesOk = false; // 用户这条消息同意了火眼建案 / 导入 / 建任务（gesApproved）
	let gesBound = ""; // 这次同意已经用在哪条火眼命令上
	let answerLogged = true; // 还没有题目时不记
	let task = ""; // 本会话的原题 + 之后的追问，压缩摘要里原样保留
	let mapSentMtime = 0; // 本会话已经发过的 case/MAP.md 的修改时间；变了（或压缩后）再发一次
	let runEnded = false; // 本条消息已经答完（agent_end 且不会重试）；这之后触发的压缩发生在"答完之后"
	let preNudge = ""; // 格式核对提醒之前的完整回答；更正只重写有问题的题，记答案时两段拼在一起

	const tmpDir = () => path.join(root, "tmp");
	// 案件地图：prep.py / casemap.py 写的 case/MAP.md。每个会话发一次，省掉开局 ls、cat INDEX.md 的几轮
	const takeMap = (): string => {
		try {
			const p = path.join(root, "case", "MAP.md");
			const st = fs.statSync(p);
			if (st.mtimeMs === mapSentMtime) return "";
			mapSentMtime = st.mtimeMs;
			const body = fs.readFileSync(p, "utf8").trim();
			return body ? `\n\n<案件地图 case/MAP.md>\n${clip(body, MAP_MAX)}\n</案件地图>` : "";
		} catch {
			return "";
		}
	};
	const log = (s: string) => {
		try {
			fs.mkdirSync(tmpDir(), { recursive: true });
			fs.appendFileSync(path.join(tmpDir(), "guard.log"), `${new Date().toISOString()} q${qn} ${s}\n`, "utf8");
		} catch {
			/* 日志失败不影响解题 */
		}
	};
	const mins = () => (Date.now() - qStart) / 60000;
	const ctxTokens = (ctx: any): number | null => {
		try {
			const t = ctx.getContextUsage()?.tokens;
			return typeof t === "number" ? t : null;
		} catch {
			return null;
		}
	};
	const readHandoff = (): string => {
		try {
			return fs.readFileSync(path.join(root, ...handoffRel().split("/")), "utf8");
		} catch {
			return "";
		}
	};
	// 本窗口换了交接文件（PI_HANDOFF）时，每个会话告诉模型一次（压缩后再说一次）
	let handoffNoted = false;
	const takeHandoffNote = (): string => {
		const h = handoffRel();
		if (h === HANDOFF_DEFAULT || handoffNoted) return "";
		handoffNoted = true;
		return `\n本窗口的交接文件是 ${h}（另一个窗口的 pi 用 ${HANDOFF_DEFAULT}，别去写它）：AGENTS.md 和技能里说的 ${HANDOFF_DEFAULT}，在本窗口一律换成 ${h}。`;
	};
	const saveFull = (tool: string, text: string): string => {
		const dir = path.join(tmpDir(), "out");
		fs.mkdirSync(dir, { recursive: true });
		const stamp = new Date().toISOString().replace(/[:.]/g, "-");
		const file = path.join(dir, `${stamp}-${tool}.txt`);
		fs.writeFileSync(file, text, "utf8");
		return file.replace(/\\/g, "/");
	};
	// 另一个窗口的 pi 也在用本地模型答题时，开局提醒一次。tmp/pi-active/<进程号>.json 记每个 pi 最近一次干活的时间、
	// 用的是不是本地模型（20 秒刷新一次）。云端窗口不占本机推理槽：它自己不提醒，也不算进别人的"另一个"。
	const activeDir = () => path.join(tmpDir(), "pi-active");
	let beatAt = 0;
	let curLocal = true; // 本窗口当前用的是本地模型
	let modelTag = ""; // 答题记录里标明哪个模型答的，如“本地 qwen3.8-flash-next-iq3_s”“云端 deepseek-v4.1-flash-1114”
	let beatFile = "";
	const noteModel = (ctx: any) => {
		const m = ctx?.model;
		if (!m) return;
		curLocal = isLocalModel(m);
		modelTag = modelTagOf(m);
	};
	const beat = () => {
		if (Date.now() - beatAt < 20000) return;
		beatAt = Date.now();
		try {
			fs.mkdirSync(activeDir(), { recursive: true });
			const f = path.join(activeDir(), `${process.pid}.json`);
			fs.writeFileSync(f, JSON.stringify({ pid: process.pid, t: Date.now(), local: curLocal }), "utf8");
			if (!beatFile)
				process.once("exit", () => {
					try {
						fs.rmSync(beatFile, { force: true });
					} catch {
						/* 删不掉也没关系：别的 pi 看到进程已退出会顺手删 */
					}
				});
			beatFile = f;
		} catch {
			/* 写不了不影响解题 */
		}
	};
	const otherPi = (): number => {
		let names: string[];
		try {
			names = fs.readdirSync(activeDir());
		} catch {
			return 0;
		}
		for (const n of names) {
			const pid = Number(n.match(/^(\d+)\.json$/)?.[1]);
			if (!pid || pid === process.pid) continue;
			const f = path.join(activeDir(), n);
			let alive = true;
			try {
				process.kill(pid, 0);
			} catch (e: any) {
				alive = e?.code === "EPERM";
			}
			if (!alive) {
				try {
					fs.rmSync(f, { force: true });
				} catch {
					/* 下次再删 */
				}
				continue;
			}
			let j: any;
			try {
				j = JSON.parse(fs.readFileSync(f, "utf8"));
			} catch {
				continue;
			}
			if (j?.local !== false && Date.now() - Number(j?.t) <= 180000) return pid;
		}
		return 0;
	};

	// ---------- 1. 每题计时 ----------
	pi.on("before_agent_start", async (event: any, ctx: any) => {
		if (event.messageType !== "user") return;
		root = ctx.cwd || root;
		qn++;
		qStart = Date.now();
		prompt = String(event.prompt ?? "");
		task = task ? clip(`${task}\n（追问）${prompt}`, 3000) : prompt;
		nudged = false;
		blocked = 0;
		killed = false;
		emuOk = emuApproved(prompt, lastAnswer) || fxDynopApproved(); // 要看上一条回答问了什么，所以在清空 lastAnswer 之前
		emuBound = "";
		myosEmuUsed = false;
		if (emuOk) log(fxDynopApproved() ? "emu approved by fx approve (FX_DYNOP_APPROVED)" : "emu approved by user message");
		gesOk = gesApproved(prompt, lastAnswer);
		gesBound = "";
		if (gesOk) log("ges approved by user message");
		lastAnswer = "";
		answerLogged = false;
		runEnded = false;
		preNudge = "";
		// 题目里的标签定模式；没写标签的追问（如“继续”）沿用本会话上一条的设置，/new 开新会话才回到默认
		const m = prompt.match(/\[限时\s*(\d+(?:\.\d+)?)\s*(?:分钟|min)?\]/i);
		const unl = /\[不限时\]/.test(prompt);
		const tagQuick = /\[快答\]/.test(prompt);
		const tagFull = /\[详答\]/.test(prompt);
		const wasQuick = modeSet && quick;
		if (tagQuick) quick = true;
		else if (tagFull || m || unl) quick = false;
		else if (!modeSet) quick = QUICK_DEFAULT;
		if (unl) {
			limited = false;
		} else if (m) {
			limited = true;
			hard = Number(m[1]);
			soft = Math.max(1, Math.round(hard * 0.55));
		} else if (tagQuick || (!modeSet && quick)) {
			limited = true;
			soft = QUICK_SOFT;
			hard = QUICK_HARD;
		} else if (tagFull || !modeSet) {
			limited = true;
			soft = DEF_SOFT;
			hard = DEF_HARD;
		}
		modeSet = true;
		// 快答时把思考档位降到 low（查表类题不需要长思考），退出快答时恢复
		try {
			if (quick && !wasQuick) {
				const cur = (pi as any).getThinkingLevel?.();
				if (cur === "medium" || cur === "high" || cur === "xhigh") {
					savedThinking = cur;
					(pi as any).setThinkingLevel?.("low");
				}
			} else if (!quick && wasQuick && savedThinking) {
				(pi as any).setThinkingLevel?.(savedThinking);
				savedThinking = null;
			}
		} catch (e) {
			log(`thinking level switch failed: ${String(e)}`);
		}
		noteModel(ctx);
		const tk = ctxTokens(ctx);
		log(`start ${quick ? "quick " : ""}limit=${limited ? `${soft}/${hard}` : "off"} ctx=${tk} model=${modelTag} prompt=${JSON.stringify(prompt.slice(0, 160))}`);
		if (tk && tk > newSessionAt(ctx.model)) {
			try {
				ctx.ui.notify(`上下文已 ${Math.round(tk / 1000)}K：建议先 /new 开新会话再问下一题`, "warning");
			} catch {
				/* print 模式没有 UI */
			}
		}
		const other = curLocal ? otherPi() : 0;
		if (other) {
			log(`another pi active pid=${other}`);
			try {
				ctx.ui.notify(`另一个 pi（进程 ${other}）也在用本地模型答题：模型只有一个推理槽，两边每轮都会慢 2–4 倍。先关掉一个，或等它答完再问。`, "warning");
			} catch {
				/* print 模式（子代理）没有 UI */
			}
		}
		beatAt = 0;
		beat();
		const map = takeMap();
		if (quick) {
			return {
				message: {
					customType: "forensics-guard",
					content:
						`[guard] 快答模式${limited ? `，限时 ${soft}/${hard} 分钟` : ""}。本条消息按下面的规则做，和 AGENTS.md 冲突时以这里为准：\n` +
						"1. 第一步用 cs 搜：`cs 关键词 [同义词…]` 一次搜遍 case/ 里所有提取结果（解析表、全盘文件清单 files.tsv、小文本全文、火眼解析 CSV），" +
						"命中表格行会带列名，通常直接就能读出答案。每块检材有什么见下面的案件地图。\n" +
						"2. 一轮查完几道题：把几道题要搜的词放进同一条 cs（cs 词1 词2 词3），或用 ; 串几条命令，或同一轮发多个工具调用。不要一题一轮地试探。\n" +
						"3. case/ 里没有再往下：`cs 词 --raw`（火眼挂载的原始文件）→ `dx tools/fslist.py ls|cat <镜像> \"fs1:/路径\"` 列目录、读原文件 → 火眼 ges grep / 美亚 MCP。" +
						"不要自己写 dissect 脚本遍历镜像。\n" +
						"4. 每道题只回三行：答案 / 依据（检材、路径或表、命令）/ 口径。贴了几道题就逐题各回三行，题号照抄。\n" +
						"5. 不写 WP，不写也不更新 handoff（包括用 cat/echo 写），不提醒 /new。回答会自动记到 wp/answers.md。\n" +
						"6. 计数题用 SQL 或 grep -c 数一遍就交；拿不准就列出候选和各自出处，不要空着。" +
							"答案行只填真实条目数：文件夹、根节点（书签表里 folder=1 的 Bookmarks 根目录）、空行不算，表的总行数和已删除条数写进口径；题干说“含文件夹”“含已删除”时才算进去。\n" +
						"7. 要口令或密钥才能打开的内容不要猜口令、不要爆破：材料里找不到现成的口令，填空题写“需要口令，未解”和已找到的线索" +
							"（选择题照样选最可能的一项，口径写“需要口令，推断”），再用一条 `python tools/wp.py hold --q 题号 --obj \"<检材:路径>\" --kind \"<加密类型>\" --clue \"<线索和出处>\"` " +
							"登记给人处理（同一个对象登记一次，卡在它上面的题号都写上），然后转下一题。" +
							"BitLocker/LUKS 加密卷例外，不用等人：材料里找到恢复密钥、口令或 .BEK 文件后自己解，`dx tools/volkey.py add \"<值>\" --where \"<出处>\" --image <编号>`" +
							"（只读；卷里的文件并进 files.tsv，cs 能搜；已登记的等人工自动销项）。" +
							"候选答案要逐条满足题干的条件（例：题干说文件“包含疑似助记词”，候选文件的内容就得是一串英文单词）；外面找到的文件不满足条件、要找的东西又在加密内容里时，答“需要口令，未解”，别拿它顶替。\n" +
						"8. 【答案格式】里的示例只表示格式：答案行的段数、大小写、单位必须和示例一致，查到的值比示例多出来的部分写进口径，不写在答案行。" +
							"例：示例 1.1.1、查到版本 6.3.2.1180 → 答案行写 6.3.2，口径写“完整版本 6.3.2.1180”（不要反过来在答案行写四段、口径里写“若只收三段”）。" +
							"示例的内容不是答案提示：查到的答案和示例一模一样时，换一条证据再核对一次。" +
							"题目写“依照参赛材料中的原文作答”的标识类答案（账号 ID、群 ID、邮箱、路径、包名），答案行照抄材料里存的完整值" +
							"（例：WhatsApp ID 写 85212345678@s.whatsapp.net，群 ID 写 1203…@g.us），不要自己去掉 @ 后缀、前缀或改大小写；简写放口径。\n" +
						"9. APP 题（打包平台、加固、基于哪个开源项目二开、服务器地址和端口）先跑 `python tools/apkpack.py <包名>`：一次列出打包平台、加固、包里写死的产品名和页面标题、源码链接、服务器地址，" +
							"改名换皮的 App 常在“产品名候选”“页面标题”里留着原项目名。再用 cs 把所有检材（尤其服务器的项目目录、README、package.json、pom.xml）一起搜核对；不要只搜自己想到的候选名。\n" +
						"10. 选择题逐项判真/假/无证据：每个选项去找直接记录它的字段或文件，不用旁证推（例：视频是不是慢动作、延时、录屏，看 Photos.sqlite 的 ZKINDSUBTYPE，不看帧率和时长）。" +
							"说“改过名、删过、传过、藏起来”的选项，要找到正面记录（旧文件名、删除记录、传输日志）才算真，找不到就是无证据，不能当默认解释。" +
							"选有直接证据的那项；只能靠推断选时，口径里写明是推断。“当时/那次”问的是那条记录自己引用的对象（消息的发送者、机器人、设备），不是会话或账号现在的设置。" +
							"答案行只写选项字母（判断题写题目给的选项），不写“待确认”“未解”。\n" +
						"11. 说“检材里没有”“不能执行”之前：files.tsv 只列到 .wim/.esd/.iso/.vhd/.zip/.7z/.tar 这些文件本身，里面的文件看不到——先 cs 搜 wim_*、arc_* 和解包结果，" +
							"还没有就列一遍：WIM/ESD 用 `dx tools/wim.py <镜像> \"fsN:/路径\"`（要管理员；没有就用 arclist），zip/tar/7z/rar/iso 用 `dx tools/arclist.py <镜像> \"fsN:/路径\"`（不解压，加密成员会标出来，`--cat 成员` 读未加密的）。" +
							"问“某命令或程序在这个系统（WinPE、精简系统）里能不能执行”，按检材里实际有没有那个程序判断（wim_*.txt 的命令表、files.tsv 里的 System32\\名.exe），不凭“默认都带”的印象；" +
							"cmd 的内置命令（dir、cd、echo、set、type、copy 等）没有单独的程序，有 cmd.exe 就能用。\n" +
						"12. 题目指定了检材（某人的手机、某台电脑）时，答案取这块检材自己的记录，也就是取证软件打开它显示的值。" +
							"别的检材里同一件事的记录（时间差一两秒、名字写法不同）只做旁证写进口径，不拿几块检材的多数来改答案；这块检材里没有时才用别的检材，口径写明出处。" +
								"工具输出里标明“取证软件显示的就是这个”“答题用它”的值直接用；同一件事的其他字段（差一两秒的时间戳、另一张表里的写法）只写进口径，不要另查一个字段把它推翻。" +
						map,
					display: false,
				},
			};
		}
		const hNote = takeHandoffNote(); // 快答不写 handoff，不用说
		if (!limited) {
			return hNote || map ? { message: { customType: "forensics-guard", content: `[guard] 先用 cs 关键词 搜 case/ 里的提取结果。${hNote}${map}`, display: false } } : undefined;
		}
		return {
			message: {
				customType: "forensics-guard",
				content:
					`[guard] 本题时间预算：${soft} 分钟后只收尾（不再开新方向），${hard} 分钟后取证工具会被禁用（只能写 WP / handoff 和作答）。` +
					"每个工具结果末尾会显示已用时间和上下文大小。先走最快的路径（先 cs 关键词 搜 case/ 里的提取结果），复核一次就够。" +
					hNote +
					map,
				display: false,
			},
		};
	});

	// ---------- 1b. 自动记录每题的最终回答（所有模式）----------
	pi.on("agent_end", async (event: any) => {
		runEnded = event?.willRetry !== true;
		const msgs: any[] = event?.messages ?? [];
		for (let i = msgs.length - 1; i >= 0; i--) {
			if (msgs[i]?.role !== "assistant") continue;
			const t = textOf(msgs[i].content).trim();
			if (t) lastAnswer = preNudge && t !== preNudge ? `${preNudge}\n\n（守卫核对答案格式后的更正，以这里为准）\n${t}` : t;
			break;
		}
	});

	pi.on("agent_settled", async (event: any) => {
		if (answerLogged || !prompt.trim()) return;
		answerLogged = true;
		try {
			const dir = path.join(root, "wp");
			fs.mkdirSync(dir, { recursive: true });
			// 本机系统时区不是北京时间，这里固定按 UTC+8 记
			const d = new Date(Date.now() + 8 * 3600000);
			const p2 = (n: number) => String(n).padStart(2, "0");
			const stamp = `${d.getUTCFullYear()}-${p2(d.getUTCMonth() + 1)}-${p2(d.getUTCDate())} ${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}:${p2(d.getUTCSeconds())}`;
			const mode = quick ? "快答" : limited ? "详答" : "不限时";
			const used = mins().toFixed(1);
			const a = lastAnswer || (event?.aborted ? "（被中止，没有文字回答）" : "（没有文字回答）");
			const rec = { time: stamp, mode, mins: Number(used), aborted: !!event?.aborted, model: modelTag, q: clip(prompt, 3000), a: clip(a, 8000) };
			fs.appendFileSync(path.join(dir, "answers.jsonl"), `${JSON.stringify(rec)}\n`, "utf8");
			const md = path.join(dir, "answers.md");
			const head = fs.existsSync(md) ? "" : "﻿# 答题记录（自动生成，按时间顺序，北京时间）\n\n";
			const who = modelTag ? ` · ${modelTag}` : "";
			fs.appendFileSync(md, `${head}## ${stamp} · ${mode} · 用时 ${used} 分钟${who}\n\n**题目**：${clip(prompt, 3000)}\n\n${clip(a, 8000)}\n\n---\n\n`, "utf8");
			log(`answer logged mode=${mode} mins=${used} len=${a.length} model=${modelTag}`);
		} catch (e) {
			log(`answer log failed: ${String(e)}`);
		}
	});

	pi.on("turn_start", async (_event: any, ctx: any) => {
		runEnded = false; // 又开始一轮（比如出错重试），不算"答完之后"
		noteModel(ctx);
		beat();
		if (limited && !killed && mins() >= hard + KILL_AFTER_MIN) {
			killed = true;
			log(`abort at turn_start t=${mins().toFixed(1)}`);
			try {
				ctx.abort();
			} catch {
				/* ignore */
			}
		}
	});

	pi.on("tool_call", async (event: any, ctx: any) => {
		const name = String(event.toolName);
		const inp = event.input ?? {};
		const why = examBlock(name, inp);
		if (why) {
			log(`block exam ${name} ${JSON.stringify(JSON.stringify(inp).slice(0, 160))}`);
			return { block: true, reason: why };
		}
		const crackWhy = crackBlock(name, inp);
		if (crackWhy) {
			log(`block crack ${name} ${JSON.stringify(JSON.stringify(inp).slice(0, 160))}`);
			return { block: true, reason: crackWhy };
		}
		if ((name === MYOS_EMU_TOOL || MYOS_EMU_RE.test(name)) && process.env.PI_ALLOW_EMU !== "1") {
			if (!emuOk || (myosEmuUsed && !fxDynopApproved())) {
				log(`block myos-emu ok=${emuOk} used=${myosEmuUsed} ${JSON.stringify(JSON.stringify(inp).slice(0, 160))}`);
				return {
					block: true,
					reason: !emuOk
						? "[guard] 已拦截：美亚仿真（start_computer_image_emulation_task）会在美亚里建仿真任务、生成虚拟机，要先问用户：" +
							"用一两句话说清用哪个案件（caseId）的哪块检材（imagePath）、仿真目录放哪，问“可以吗？”，然后结束这一轮等用户回答；用户明确同意后再调。"
						: "[guard] 已拦截：这次同意已经用过一次了，美亚仿真每调一次就多建一个仿真任务。先用 query_task_status 查上一次的任务；要重建或换参数，先问用户。",
				};
			}
			myosEmuUsed = true;
			log(`myos-emu allowed ${JSON.stringify(JSON.stringify(inp).slice(0, 160))}`);
		}
		// 给 bash / powershell 补超时（秒）。显式写了也封顶；prep/leapp/facts 这类长任务放宽
		if ((name === "bash" || name === "powershell") && event.input && typeof event.input === "object") {
			const long = LONG_CMD_RE.test(String(inp.command ?? ""));
			const def = quick ? (long ? QUICK_CMD_CAP * 2 : QUICK_CMD_DEF) : long ? CMD_CAP : CMD_DEF;
			const cap = quick ? (long ? QUICK_CMD_CAP * 2 : QUICK_CMD_CAP) : CMD_CAP;
			const cur = Number(inp.timeout);
			const want = !Number.isFinite(cur) || cur <= 0 ? def : Math.min(cur, cap);
			if (want !== cur) {
				event.input.timeout = want;
				log(`timeout ${name} ${Number.isFinite(cur) ? cur : "-"} -> ${want}s ${JSON.stringify(String(inp.command ?? "").slice(0, 80))}`);
			}
			if (GES_GPU_RE.test(String(inp.command ?? "")) && process.env.PI_ALLOW_GES_SEARCH !== "1") {
				log(`block ges-gpu ${JSON.stringify(String(inp.command ?? "").slice(0, 120))}`);
				return {
					block: true,
					reason:
						"[guard] 已拦截 ges search / ges index：火眼的语义搜索和建索引会在独显上加载向量模型，和本地大模型抢显存，曾把模型挤崩。" +
						"改用 `cs 关键词`（火眼解析结果已收割到 case/火眼/）或 `ges grep \"词\" --syntax keyword --path /case/`；原始文件用 `cs 词 --raw`。",
				};
			}
			const cmd = String(inp.command ?? "");
			if (process.env.PI_ALLOW_EMU !== "1") {
				const emu = emuCheck(cmd, emuOk, emuBound);
				if (emu.why) {
					log(`block emu ok=${emuOk} ${JSON.stringify(cmd.slice(0, 160))}`);
					return { block: true, reason: emu.why };
				}
				if (emu.use) emuBound = emu.use;
			}
			if (process.env.PI_ALLOW_GES !== "1") {
				const g = gesCheck(cmd, gesOk, gesBound);
				if (g.why) {
					log(`block ges ok=${gesOk} ${JSON.stringify(cmd.slice(0, 160))}`);
					return { block: true, reason: g.why };
				}
				if (g.use) gesBound = g.use;
			}
			if (process.env.PI_ALLOW_THUNDER !== "1") {
				const t = thunderCheck(cmd, fxDynopApproved());
				if (t) {
					log(`block thunder fx=${fxDynopApproved()} ${JSON.stringify(cmd.slice(0, 160))}`);
					return { block: true, reason: t };
				}
			}
			if (PI_SPAWN_RE.test(cmd)) {
				const bare = cmd.replace(/"(?:[^"\\]|\\.)*"|'[^']*'/g, '""');
				if (BG_RE.test(bare) && process.env.PI_ALLOW_PARALLEL !== "1") {
					log(`block pi-bg ${JSON.stringify(cmd.slice(0, 160))}`);
					return {
						block: true,
						reason:
							"[guard] 已拦截：后台 / 并行起 pi 子代理。本地模型只有一个推理槽，几个 pi 同时提问只会互相排队、反复重算上下文" +
							"（实测每轮从约 15 秒变成 37–70 秒），后台的还会在这次工具调用结束时被杀、并发写 WP 撞号。" +
							"要么自己按题一道道做；要么前台一次跑一个（命令里不带 &、nohup、Start-Process，跑完再返回），题干用 `python tools/wp.py q 题号` 打印的原文。",
					};
				}
				const bad = qtextIssues(root, cmd);
				if (bad.length) {
					log(`block pi-qtext ${JSON.stringify(bad.join(" | ").slice(0, 200))}`);
					return {
						block: true,
						reason:
							"[guard] 已拦截：派给子代理的题干和题目原文对不上（题号写错或被转述走样，上次精武杯就把 3.33 的 ASR 题转述成了“DSH 登录用户名”）。\n" +
							bad.map((s) => `- 原题 ${s}`).join("\n") +
							"\n先 `python tools/wp.py q 题号…` 打印原文，原样贴进子代理的提示词（可以在原文后面另写线索和口径，但不能改写题干）。",
					};
				}
			}
			if (HLNET_RE.test(cmd) && GREP_R_RE.test(cmd) && process.env.PI_ALLOW_GREP_R !== "1" && !hlnetTargetsAllFiles(cmd)) {
				log(`block grep-r ${JSON.stringify(cmd.slice(0, 120))}`);
				return {
					block: true,
					reason:
						"[guard] 已拦截：在火眼挂载（C:/hlnet/…）里用 grep 递归搜索太慢，实测对整个分区 grep -r 超过 120 秒还没跑完，同样的搜索 rg 约 12 秒。" +
						"改用 `cs 词 --raw`（rg 搜全部火眼挂载，自动限时，列出内容含这个词的文件）；只搜某个目录用 `rg -a -n -F \"词\" \"<同一目录>\"`" +
						"（-l 只列文件名，-i 忽略大小写，-g '*.xml' 只搜某类文件）。",
				};
			}
		}
		if (!limited) return;
		const t = mins();
		if (t < hard) return;
		const target = String(inp.command ?? inp.path ?? inp.file_path ?? "");
		const allowed =
			((name === "bash" || name === "powershell") && ALLOW_SHELL_RE.test(target)) ||
			((name === "write" || name === "edit" || name === "read") && ALLOW_FILE_RE.test(target));
		if (allowed) return;
		blocked++;
		log(`block#${blocked} ${name} ${JSON.stringify(target.slice(0, 160))} t=${t.toFixed(1)}`);
		if (t >= hard + KILL_AFTER_MIN && !killed) {
			killed = true;
			log(`abort at tool_call t=${t.toFixed(1)}`);
			try {
				ctx.abort();
			} catch {
				/* ignore */
			}
			return { block: true, reason: "[guard] 超过硬限时太久，本轮已中止。" };
		}
		return {
			block: true,
			reason:
				`[guard] 已到硬限时 ${hard} 分钟（已用 ${t.toFixed(1)} 分钟），取证工具已禁用。` +
				(quick
					? "现在直接作答：每道题三行（答案 / 依据 / 口径），没查到的题写“未查到”和已经排除的方向。"
					: "现在直接用文字给出最终答案：答案、依据（检材/路径/记录）、置信度、还没核实的点。需要的话先用 wp.py 写 WP。"),
			terminate: blocked >= 4,
		};
	});

	// ---------- 2. 截断超长输出 + 计时页脚 ----------
	pi.on("tool_result", async (event: any, ctx: any) => {
		const name = String(event.toolName);
		const content: any[] = Array.isArray(event.content) ? event.content : [];
		let out = content;
		const texts = content.filter((c) => c?.type === "text");
		const full = texts.map((c) => String(c.text ?? "")).join("\n");
		const p = String(event.input?.path ?? "");
		const limit = name === "read" ? (DOC_RE.test(p) ? MAX_READ * 1.5 : MAX_READ) : MAX_OUT;
		if (full.length > limit) {
			let file = "(保存失败)";
			try {
				file = saveFull(name, full);
			} catch (e) {
				log(`saveFull failed: ${String(e)}`);
			}
			const head = Math.floor(limit * 0.65);
			const tail = Math.floor(limit * 0.3);
			const text =
				`${full.slice(0, head)}\n\n…[guard 截断：全文 ${full.length} 字符已存到 ${file}；` +
				`要细节就 grep -n 关键词 或 sed -n '起,止p' 读这个文件，别整段 cat]…\n\n${full.slice(-tail)}`;
			out = [...content.filter((c) => c?.type !== "text"), { type: "text", text }];
			log(`trunc ${name} ${full.length} -> ${text.length} ${file}`);
		}
		const t = mins();
		const tk = ctxTokens(ctx);
		let foot = `[guard] 已用 ${t.toFixed(1)}${limited ? `/${hard}` : ""} 分钟`;
		if (tk) foot += ` · 上下文约 ${Math.round(tk / 1000)}K`;
		if (limited && t >= hard) foot += " · 已到硬限时：立即作答";
		else if (limited && t >= soft)
			foot += quick ? " · 已过软限时：别再开新方向，用已有证据直接作答" : " · 已过软限时：别再开新方向，用已有证据收尾（写 WP、给答案）";
		// 快答不写 WP / handoff（规则第 5 条），页脚不能反过来让它写
		if (tk && tk > ctxWarnFor(ctx?.model))
			foot += quick ? " · 上下文偏大：输出用 head/grep/cs 精简" : ` · 上下文偏大：输出用 head/grep 精简，阶段结论写进 ${handoffRel()}`;
		const lastText = [...out].reverse().find((c) => c?.type === "text");
		if (lastText) {
			out = out.map((c) => (c === lastText ? { ...c, text: `${String(c.text ?? "")}\n${foot}` } : c));
		} else {
			out = [...out, { type: "text", text: foot }];
		}
		return { content: out };
	});

	// ---------- 3. 收尾检查（每题最多提醒 1 次）----------
	pi.on("agent_before_settle", async (event: any) => {
		// 不看 event.context.canContinue：钩子拿到的上下文最后一条是助手的回答，它一定是 false；
		// 追加下面的提醒消息（发给模型时算用户消息）之后 pi 自己再算一遍才是 true。以前入口要求它为 true，实机从来没提醒出去过
		if (nudged || event.outcome !== "completed") return;
		const msgs: any[] = event.context?.contextMessages ?? [];
		let last: any;
		for (let i = msgs.length - 1; i >= 0; i--) {
			if (msgs[i]?.role === "assistant") {
				last = msgs[i];
				break;
			}
		}
		if (!last) return;
		const text = textOf(last.content).trim();
		const leaked = LEAK_RE.test(text);
		if (text && !leaked) {
			const issues = formatIssues(prompt, text);
			if (!issues.length) return;
			nudged = true;
			preNudge = text;
			log(`nudge format ${issues.length}: ${JSON.stringify(issues.join(" | ").slice(0, 300))}`);
			return {
				entries: [
					...event.entries,
					{
						type: "custom_message",
						customType: "forensics-guard",
						content:
							`[guard] 答案格式自动核对（只提醒这一次）：\n${issues.map((s) => `- ${s}`).join("\n")}\n` +
							"按题目的【答案格式】示例改这几题的答案行：段数、单位、小数位、写法、大小写和示例一致，多出来的信息（完整版本、括号说明、备选答案）写进口径。" +
							"核对后确实已经符合示例的就照旧。只重写这几题，每题照旧三行，其他题不用重复，不要再查证据。",
						display: true,
					},
				],
				continue: true,
			};
		}
		nudged = true;
		log(`nudge ${leaked ? "leaked-tool-call" : "empty-final"} text=${JSON.stringify(text.slice(0, 120))}`);
		const why = leaked
			? "回复里混入了 <tool_call> 之类的调用文本——那个工具不在可用工具列表里，不会被执行"
			: "回复是空的";
		return {
			entries: [
				...event.entries,
				{
					type: "custom_message",
					customType: "forensics-guard",
					content:
						`[guard] 上一条回复没有给出可读的最终答案（${why}）。不要再调用列表外的工具。` +
						"现在直接用中文文字作答：答案 + 依据（检材/路径/记录）+ 置信度；需要写 WP 就用 bash 运行 wp.py。",
					display: true,
				},
			],
			continue: true,
		};
	});

	// ---------- 4. 接管自动压缩 ----------
	pi.on("session_before_compact", async (event: any, ctx: any) => {
		const t0 = Date.now();
		const prep = event.preparation;
		const msgs = [...(prep.messagesToSummarize ?? []), ...(prep.turnPrefixMessages ?? [])];
		let llmMsgs: any[] = msgs;
		try {
			llmMsgs = convertToLlm(msgs) as any[];
		} catch (e) {
			log(`convertToLlm failed: ${String(e)}`);
		}
		const prev: string = prep.previousSummary ?? "";
		// 原题：上次摘要里记的 > 待总结消息里第一条真正的用户消息；本会话里的消息（含追问）接在后面
		const fromPrev = prev.match(/## 原始任务（原文）\n([\s\S]*?)\n## /)?.[1]?.trim() ?? "";
		let firstUser = "";
		for (const x of llmMsgs) {
			if (x?.role !== "user") continue;
			firstUser = stripGuard(textOf(x.content)).trim();
			if (firstUser) break;
		}
		const base = fromPrev || firstUser;
		let taskText: string;
		if (!task) taskText = base;
		else if (!base || task.startsWith(base.slice(0, 40))) taskText = task;
		else taskText = `${base}\n（本次会话之后的消息）${task}`;
		const digest = buildDigest(llmMsgs);
		const handoff = readHandoff();

		let body = "";
		let how = "模型摘要";
		let usage: any;
		// 快答答完之后才触发的阈值压缩：这批题已经答完，答案在上下文里也记进了 wp/answers.md，
		// 不值得再让模型花 30–40 秒写摘要（第 4b 轮实测 41 秒，下一批题得干等），直接机械摘录。
		const postRunQuick = quick && runEnded && event.reason === "threshold";
		// 本批题还在做，但要总结的全是前几批（已经答完）的消息、本批的题和刚做的几轮都在保留区里：
		// 同一会话连做第三批时，常在本批开头一两轮就过压缩线（第 4f 轮两批做完到了 70K）。
		// 这时前几批的最终回答原样留下就够了，同样不让模型花 30–40 秒写摘要。
		// pi 存的用户消息就是 before_agent_start 收到的 prompt（图片提示接在后面），所以按开头比对。
		const cur = prompt.trim().slice(0, 80);
		const curSummarized = !cur || llmMsgs.some((x: any) => x?.role === "user" && textOf(x.content).trim().startsWith(cur));
		const earlierOnly = quick && !runEnded && event.reason === "threshold" && !curSummarized;
		if (postRunQuick || earlierOnly) {
			how = postRunQuick ? "快答答完后机械摘录（不调模型）" : "要压缩的都是前几批，机械摘录（不调模型）";
			const earlier = finalAnswers(llmMsgs)
				.filter((a) => !postRunQuick || !lastAnswer || !a.endsWith(clip(lastAnswer, 3000)))
				.slice(-3);
			body = [
				prev ? `### 更早的摘要\n${clip(prev, 4000)}` : "",
				earlier.length ? `### 前几批的最终回答\n${earlier.join("\n\n")}` : "",
				postRunQuick && lastAnswer ? `### 本批最终回答\n${clip(lastAnswer, 4000)}` : "",
				"### 最近的操作（最新在后）",
				...digestLines(llmMsgs, { res: 200, args: 200, text: 300 }).slice(-20),
			]
				.filter(Boolean)
				.join("\n");
		} else {
			const ac = new AbortController();
			const timer = setTimeout(() => ac.abort(), SUMMARY_TIMEOUT_MS);
			const onAbort = () => ac.abort();
			event.signal?.addEventListener?.("abort", onAbort);
			try {
				const model = ctx.model ?? ctx.modelRegistry.find("strata", "qwen3.8-flash-next-iq3_s");
				if (!model) throw new Error("no model");
				const req =
					"下面是一次电子取证解题过程的压缩记录（工具输出已截短，[调用] 是执行的命令，[结果] 是输出）。" +
					"请写一份交接摘要，让接手的人不用重跑就能继续。要求：\n" +
					"1. 已确认的事实：每条写清 检材/路径/表/字段 → 值；原样保留字符串、数字、时间（含时区）、哈希、包名、路径。\n" +
					"2. 已排除或失败的方向：一句话写原因（哪个命令报了什么错、哪个路径不存在），避免重复尝试。\n" +
					"3. 当前候选答案、依据、置信度；没有就写“暂无”。\n" +
					"4. 下一步最多 3 条，写具体命令或路径。\n" +
					"不写客套话，不复述规则，不做新的推测，总长不超过 1500 字。\n\n" +
					(prev ? `<上次摘要>\n${clip(prev, 6000)}\n</上次摘要>\n\n` : "") +
					`<记录>\n${digest}\n</记录>`;
				const resp: any = await ctx.modelRegistry.complete(
					model,
					{
						systemPrompt: "你是电子取证解题过程的记录员。只依据给出的记录写交接摘要，不推测、不编造、不替人做题。",
						messages: [{ role: "user", content: [{ type: "text", text: req }], timestamp: Date.now() }],
					},
					{ maxTokens: SUMMARY_MAX_TOKENS, signal: ac.signal, cacheRetention: "none", sessionId: `guard-${Date.now()}` },
				);
				if (resp?.stopReason === "error" || resp?.stopReason === "aborted") {
					throw new Error(resp?.errorMessage || String(resp?.stopReason));
				}
				body = textOf(resp?.content).trim();
				usage = resp?.usage;
				if (resp?.stopReason === "length") body += "\n（摘要达到长度上限被截断）";
				if (!body) throw new Error("empty summary");
			} catch (e) {
				if (event.signal?.aborted) {
					clearTimeout(timer);
					log(`compact cancelled by user`);
					return { cancel: true };
				}
				how = `机械摘录（模型摘要失败：${String((e as Error)?.message ?? e).slice(0, 120)}）`;
				const tail = digestLines(llmMsgs, { res: 300, args: 240, text: 400 }).slice(-30);
				body = [prev ? `### 更早的摘要\n${clip(prev, 4000)}` : "", "### 最近的操作（最新在后）", ...tail]
					.filter(Boolean)
					.join("\n");
			} finally {
				clearTimeout(timer);
				event.signal?.removeEventListener?.("abort", onAbort);
			}
		}

		const secs = ((Date.now() - t0) / 1000).toFixed(0);
		const parts = [
			`## 原始任务（原文）\n${clip(taskText || "(未知，见下文)", 3000)}`,
			`## 进度摘要\n${body}`,
			handoff.trim() ? `## ${handoffRel()}（节选）\n${clip(handoff, 2500)}` : "",
			`## 计时\n本题已用 ${mins().toFixed(1)} 分钟${limited ? `，硬限 ${hard} 分钟` : "（不限时）"}。本次压缩：${how}，${secs} 秒，压缩前约 ${prep.tokensBefore} tokens。`,
		].filter(Boolean);
		const summary = `${parts.join("\n\n")}\n`;
		mapSentMtime = 0; // 压缩后案件地图可能被总结掉了，下一题再发一次
		handoffNoted = false; // 交接文件的说明同理
		log(`compact ${how} ${secs}s tokensBefore=${prep.tokensBefore} msgs=${msgs.length} digest=${digest.length} summary=${summary.length}`);
		return {
			compaction: {
				summary,
				firstKeptEntryId: prep.firstKeptEntryId,
				tokensBefore: prep.tokensBefore,
				usage,
				details: { by: "forensics-guard", how, secs: Number(secs) },
			},
		};
	});

	pi.on("session_compact_failed", async (event: any) => {
		log(`compact FAILED reason=${event.reason} aborted=${event.aborted} err=${String(event.errorMessage ?? "").slice(0, 200)}`);
	});
}
