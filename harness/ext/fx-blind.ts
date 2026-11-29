/**
 * fx 的"独立作答"挡板。只由 fx 用 `pi -e` 加载（重做、裁定的会话，以及 fx run --blind 的回放测试），平时开的 pi 不受影响。
 *
 * 为什么要有：守卫把每次的最终回答都记进 wp/answers.md，AGENTS.md 又要求开题先 `wp.py find` 查旧报告。
 * 第二遍重做的会话照规矩一查，就把第一遍的答案搜出来"沿用"了——两遍一样，却什么也没验证
 * （2026-11-19 用 GLM 实测：每个会话都跑了 wp.py find，其中一个直接读 wp/answers.md 沿用了 11-14 的答案）。
 * 所以这类会话里：查旧报告的命令、工作区 wp/ 目录里的文件、harness/runs/ 里的运行记录，一律拦掉。
 * 放行：wp.py q（打印原题）、wp.py hold（登记等人工）。
 */
import * as path from "node:path";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const WP_CMD_RE = /wp\.py["']?\s+(find|list|show|board)\b/i;
// 相对路径 wp/…（前面是空白、引号、等号这类分隔符；/var/www/wp/ 这种别处的同名目录不算）
const WP_REL_RE = /(^|[\s"'=(<>|;&`])(\.[\\/]+)?wp[\\/]+[^\s"']/i;
// 绝对路径 …/<工作区目录名>/wp/…
const WP_ABS_RE = new RegExp(esc(path.basename(process.cwd())) + "[\\\\/]+wp([\\\\/]|$|[\\s\"'])", "i");
// 命令行里单独一个 wp 当参数（cd wp、grep -r 词 wp）
const WP_ARG_RE = /(^|[\s"'=])(\.[\\/]+)?wp(?=$|[\s"';&|)])/i;
const RUNS_RE = /harness[\\/]+runs([\\/]|$|[\s"'])/i;
const REASON =
	"[fx] 已拦截：这是独立作答的会话，不能查旧报告、答题记录和别的运行记录（wp.py find/list/show/board、wp/ 目录、harness/runs/）。" +
	"直接从检材和 case/ 里的提取结果查（cs、sqlq.py、fslist.py 等），查不到就照格式写“未查到”。";

export default function (pi: ExtensionAPI) {
	pi.on("tool_call", async (event: any) => {
		const name = String(event.toolName);
		const inp = event.input ?? {};
		const shell = name === "bash" || name === "powershell";
		const text = (shell ? String(inp.command ?? "") : JSON.stringify(inp)).replace(/\\\\/g, "\\");
		if (WP_CMD_RE.test(text) || WP_REL_RE.test(text) || WP_ABS_RE.test(text) || RUNS_RE.test(text) || (shell && WP_ARG_RE.test(text))) {
			return { block: true, reason: REASON };
		}
	});
}
