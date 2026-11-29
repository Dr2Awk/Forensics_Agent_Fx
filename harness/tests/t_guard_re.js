// 守卫的 LONG_CMD_RE（长任务放宽超时）和 NET_CMD_RE（考试锁下不联网）抽出来跑样例命令；2026-11-20 接入 kali 等新工具时加。
// 用法：node harness/tests/t_guard_re.js（exit 0 = 全对）
const fs = require("fs");
const src = fs.readFileSync(require("path").resolve(__dirname, "../../.pi/extensions/forensics-guard.ts"), "utf8");
const pick = (name) => eval(src.match(new RegExp(`const ${name} = (/.*/[a-z]*);`))[1]);
const LONG = pick("LONG_CMD_RE"), NET = pick("NET_CMD_RE");
let bad = 0;
const ck = (re, label, want, cmd) => {
	const got = re.test(cmd);
	if (got !== want) bad++;
	console.log(`${got === want ? "✓" : "✗"} ${label} ${want ? "命中" : "不中"}: ${cmd}`);
};
for (const c of [
	"kali bulk_extractor -o tmp/be x.raw",
	"kali binwalk -e -C tmp/bw x.bin",
	"hayabusa dfir-timeline -d tmp/evtx -o tmp/hb.csv",
	"chainsaw hunt tmp/evtx --csv -o tmp/cs",
	"dnspy x.exe -o tmp/dn",
	"memproc D:/x.mem --name 内存",
	"kali jadx -d tmp/jx x.apk",
	"mvt-ios decrypt-backup -p pw -d tmp/dec tmp/bk",
	"python tools/prep.py D:/检材",
	"python tools/drone.py auto SD卡",
	"drone auto 手机1 --src D:/检材/手机1.tar",
]) ck(LONG, "LONG", true, c);
for (const c of ["kali file x.bin", "kali steghide info x.jpg", "cs 关键词", "python tools/wp.py find x", "chainsaw --help",
	'python tools/drone.py tmp/x.txt --at "2024-05-03 14:22:31"', "geo 22.2819,114.1589"]) ck(LONG, "LONG", false, c);
for (const c of [
	"kali nmap -sV 10.0.0.5",
	"kali apt-get install exiv2",
	"pip install pandas",
	"kali gem install zsteg",
	"curl http://example.com",
	"nmap -p- 10.0.0.5",
	"cd tmp && pip3 download x",
	"/c/ProgramData/miniconda3/python.exe -m pip install pandas",
	"wsl -d kali-linux -e nmap -sV 1.2.3.4",
	"sudo apt install nmap",
	"x=1\nmasscan 10.0.0.0/8",
]) ck(NET, "NET", true, c);
for (const c of [
	"kali steghide info x.jpg",
	"grep -n 'apt' tmp/history.txt",
	'grep -n "pip install" tmp/.bash_history',
	"cs nmap masscan",
	"cs apt-get install",
	"kali strings x.bin | grep -i nmap",
	"python tools/sqlq.py x.db --find pip",
]) ck(NET, "NET", false, c);
console.log(bad ? `${bad} 条不对` : "全部对");
process.exit(bad ? 1 : 0);
