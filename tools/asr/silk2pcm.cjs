// 微信 / QQ 语音（SILK v3）批量解成 16 bit 单声道 PCM，给 tools/asr.py 调用。
// 用法：node silk2pcm.cjs <jobs.json> [采样率，默认 16000]
//   jobs.json = [{"in": "源文件", "out": "输出 .pcm"}, ...]；每个任务在 stdout 打一行 JSON 结果。
// 认两种文件头："#!SILK_V3" 开头（QQ .slk/.amr），或前面多一个字节（微信 0x02）。
// 解码器是 silk-wasm 3.7.1（MIT，https://github.com/idranme/silk-wasm，从本机 QikoAgent 复制），
// 跑在 WebAssembly 沙箱里，不联网。它只认带 0x02 前缀的写法，所以统一补成 0x02 + "#!SILK_V3..."。
"use strict";
const fs = require("node:fs");
const path = require("node:path");
const silk = require(path.join(__dirname, "silk-wasm", "lib", "index.cjs"));

const MAGIC = Buffer.from("#!SILK_V3", "latin1");

(async () => {
	const jobs = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
	const rate = Number(process.argv[3] || 16000);
	for (const job of jobs) {
		const res = { in: job.in };
		try {
			const buf = fs.readFileSync(job.in);
			const off = buf.subarray(0, 16).indexOf(MAGIC);
			if (off < 0) throw new Error("文件头里没有 #!SILK_V3");
			const norm = Buffer.concat([Buffer.from([0x02]), buf.subarray(off)]);
			const r = await silk.decode(norm, rate);
			fs.writeFileSync(job.out, Buffer.from(r.data.buffer, r.data.byteOffset, r.data.byteLength));
			res.ok = true;
			res.offset = off;
			res.ms = r.duration;
			res.bytes = r.data.byteLength;
		} catch (e) {
			res.ok = false;
			res.error = String((e && e.message) || e);
		}
		process.stdout.write(JSON.stringify(res) + "\n");
	}
})().catch((e) => {
	process.stderr.write(String((e && e.stack) || e) + "\n");
	process.exit(1);
});
