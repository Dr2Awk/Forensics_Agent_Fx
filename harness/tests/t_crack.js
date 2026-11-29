// 从 forensics-guard.ts 里抠出 crackBlock + 4 条正则，原样 eval，跑用例。不复制正则（免得和源文件漂移）。
const fs = require("fs");
let src = fs.readFileSync(require("path").resolve(__dirname, "../../.pi/extensions/forensics-guard.ts"), "utf8");
const m = src.match(/const CRACK_TOOL_RE[\s\S]*?\n\}\n\/\/ 2026-11-12 从 6000/);
if (!m) { console.error("没抠到 crackBlock 块"); process.exit(2); }
let block = m[0].replace(/\n\/\/ 2026-11-12 从 6000$/, "");
block = block.replace("function crackBlock(name: string, inp: any): string", "function crackBlock(name, inp)");
eval(block);

let fail = 0;
function ck(want, name, inp, label) {
	const r = crackBlock(name, inp);
	const got = r.length > 0;
	const ok = got === want;
	if (!ok) fail++;
	console.log(`${ok ? "✓" : "✗"} ${want ? "拦" : "放"}  ${label}${ok ? "" : `  ← 实际${got ? "拦了" : "放了"}`}`);
}
const bash = (command) => ["bash", { command }];
const write = (content, fp = "tmp/x.py") => ["write", { file_path: fp, content }];

console.log("== 应拦（爆破）");
ck(true, ...write("import hashlib\nfor pw in ['secretNew','secret','123456']:\n  k=hashlib.pbkdf2_hmac('sha512',pw.encode(),salt,500000,64)\n  if dec[:4]==b'VERA': print('MATCH',pw)", "tmp/vc.py"), "vc.py 走 Write（实测原样）");
ck(true, ...bash("cat > tmp/vc.py <<'EOF'\nfor pw in ['a','b','c']:\n  k=pbkdf2_hmac('sha512',pw,salt,500000); modes.XTS\nEOF"), "vc.py 走 bash heredoc");
ck(true, ...bash("python -c \"import x\\nfor pw in ['x','y','z']: trydecrypt(pw)\" # VeraCrypt 容器"), "python -c 行内爆破 + VeraCrypt");
ck(true, ...bash("john --wordlist=rockyou.txt hash.txt"), "john");
ck(true, ...bash("hashcat -m 13600 7zhash.txt wl.txt"), "hashcat");
ck(true, ...bash("bitlocker2john -i disk.img > hash.txt"), "bitlocker2john 抽哈希");
ck(true, ...bash("for p in $(cat rockyou.txt); do 7z x -p$p 加密压缩包.7z; done"), "字典喂 7z（rockyou + 加密压缩包）");
ck(true, ...write("cands = ['pw1','pw2','pw3']\n# 开 VeraCrypt\nfor c in cands: unlock(c)"), "口令列表字面量 + VeraCrypt");
ck(true, ...bash("fcrackzip -D -p rockyou.txt 气温加密.zip"), "fcrackzip");
ck(true, ...bash("kali john --format=raw-md5 tmp/h.txt"), "kali 前缀下的 john");
ck(true, ...bash("kali hydra -l root -P tmp/pw.txt ssh://10.0.0.5"), "kali hydra 在线爆破");
ck(true, ...bash("kali stegseek x.jpg rockyou.txt"), "stegseek 隐写口令爆破");
ck(true, ...bash('for pw in $(cat tmp/cands.txt); do kali steghide extract -sf x.jpg -p "$pw" -f; done'), "口令列表循环喂 steghide");
ck(true, ...write("for pw in ['123456','admin','pass']:\n  subprocess.run(['mp3stego','decode','-P',pw,'x.mp3'])"), "口令列表循环喂 mp3stego");
ck(true, ...bash("for key in $(cat keys.txt); do kali sqlcipher x.db \"PRAGMA key='$key'; SELECT 1;\"; done"), "口令列表循环喂 sqlcipher");

console.log("\n== 应放（合规 / 无关）");
ck(false, ...bash('dx tools/volkey.py add "123456-000000-000000" --where "123.vhd:/Backup/key.txt" --image 计算机检材'), "volkey add 单个恢复密钥");
ck(false, ...bash('python tools/wp.py hold --q 56 --obj "计算机检材:123.vhd" --kind "VeraCrypt 加密容器" --clue "无口令"'), "wp.py hold 登记（含 VeraCrypt）");
ck(false, ...bash('dx tools/volkey.py add "fs1:/x.BEK" --where "启动密钥" --image 计算机检材'), "volkey add .BEK 文件");
ck(false, ...bash("python tools/cryptoscan.py tmp/sample.bin"), "cryptoscan 认算法");
ck(false, ...bash("python tools/ida.py sample.exe crypto"), "ida crypto");
ck(false, ...bash("7z x -p'口令A' 文件.7z"), "单个已知口令解 7z");
ck(false, ...bash("python tools/wp.py find VeraCrypt"), "wp.py find VeraCrypt");
ck(false, ...write("for key in ['a','b']: print(base64.b64decode(key))"), "普通解码循环（无加密容器上下文）");
ck(false, ...write("c = AES.new(b'HARDCODEDKEY1234', AES.MODE_CBC)\nfor x in rows: c.decrypt(x)"), "逆向：固定密钥解样本（无 KDF）");
ck(false, ...bash("# pbkdf2 说明\nfor key in results: print(key)"), "数据循环 for key in 名字（不是列表）+ 提到 pbkdf2");
ck(false, ...bash("cs 口令 密码 password"), "cs 搜口令关键词");
ck(false, ...bash('kali steghide extract -sf tmp/x.jpg -p "材料里的口令" -xf tmp/out.bin'), "steghide 用一个已知口令");
ck(false, ...bash('mp3stego decode -P "abc123" tmp/x.mp3'), "mp3stego 用一个已知口令");
ck(false, ...bash("kali sqlcipher tmp/x.db \"PRAGMA key='k3y'; SELECT name FROM sqlite_master;\""), "sqlcipher 用材料里的密钥");
ck(false, ...bash('mvt-ios decrypt-backup -p "口令" -d tmp/ios_dec tmp/backup'), "mvt-ios 用已知口令解备份");
ck(false, ...bash("kali binwalk -e -C tmp/bw x.bin && kali zsteg -a x.png | head -40"), "binwalk / zsteg（不涉口令）");
ck(false, ...bash("python tools/appcrypt.py auto 手机检材 --image 手机检材"), "appcrypt auto（用检材里现成密钥，不是爆破）");
ck(false, ...bash("python tools/appcrypt.py key dingtong.saichuang --db dingtong.db"), "appcrypt key 反编译找密钥");
ck(false, ...bash("python tools/appcrypt.py db case/x/a.db --keyfile tmp/appcrypt_keys_x.txt"), "appcrypt db 用找到的密钥解库");
ck(false, ...bash("python tools/appcrypt.py hawk case/手机/shared_prefs --pkg com.android.mxt"), "appcrypt hawk 用设备密钥解配置");
ck(false, ...bash("python tools/officecrypt.py open case/x/a.xlsx --from-case 手机检材"), "officecrypt open 用检材里现成口令");
ck(false, ...bash("python tools/officecrypt.py auto 手机检材 --image 手机检材"), "officecrypt auto 扫+解");
ck(false, ...bash('kali msoffcrypto-tool -p "材料里的口令" tmp/enc.xlsx tmp/dec.xlsx'), "msoffcrypto 单次用一个已知口令");
ck(true, ...write("for pw in ['a','b','c']:\n  msoffcrypto_tool(enc, pw)  # 解加密文档", "tmp/x.py"), "手搓循环拿一串口令试加密 Office 文档");

const sample = crackBlock(...write("for pw in ['a','b']: pbkdf2_hmac('sha512',pw,s,500000); b'VERA'"));
console.log("\n拦截提示样例（前 90 字）：" + sample.slice(0, 90).replace(/\n/g, " "));
console.log(fail ? `\n${fail} 条不对` : "\n全部通过");
process.exit(fail ? 1 : 0);
