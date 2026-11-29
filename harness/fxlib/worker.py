"""worker 适配层。调度器只认一个接口：

    worker.run(sid, prompt, timeout_s, tag, expect, blind=False) → {text, ok, error, mins, tools, tok_in, tok_out, …}

sid 相同就是同一个会话（追问漏答的题用），tag 是存原始记录的文件名。换执行引擎只用再写一个有这个方法的类。
blind=True 是"独立作答"：这个会话不许查旧报告和答题记录（重做、裁定、回放测试用）。

PiWorker：无界面的 pi（pi -p --mode json）。直接起 node + cli.js，不经 pi.cmd，免得 cmd.exe 把题目里的引号、
  百分号、换行改掉。项目里的守卫扩展、技能、MCP、AGENTS.md 照常加载（--approve），所以限时、截断、快答规则都还在。
  模型是本机还是云端由守卫自己按接口地址判断（不是 127.0.0.1 就算云端），这里不用管。
MockWorker：不调模型，按固定规律编答案（会漏答、会写"推断"），只用来试调度流程。
"""
import json
import os
import shutil
import subprocess
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PI_CLI_REL = os.path.join("node_modules", "@earendil-works", "pi-coding-agent", "dist", "bundle", "cli.js")
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
BLIND_EXT = os.path.join(ROOT, "harness", "ext", "fx-blind.ts")


def find_pi(pi_dir=""):
    cands = [pi_dir] if pi_dir else []
    for name in ("pi.cmd", "pi"):
        p = shutil.which(name)
        if p:
            cands.append(os.path.dirname(p))
    cands.append(os.path.join(os.environ.get("LOCALAPPDATA", ""), "pi-node", "current"))
    for d in cands:
        if d and os.path.exists(os.path.join(d, PI_CLI_REL)):
            node = os.path.join(d, "node.exe")
            return [node if os.path.exists(node) else "node", os.path.join(d, PI_CLI_REL)]
    return None


def pi_env(backend, tag):
    """和 start-pi.ps1 / start-pi-cloud.ps1 给 pi 的环境一样；每个 worker 用自己的交接文件，互不覆盖。"""
    env = dict(os.environ)
    t = os.path.join(ROOT, "tools")
    conda = r"C:\ProgramData\miniconda3"
    extra = [os.path.join(t, "PortableGit", "bin"), os.path.join(t, "bin"), t, os.path.join(t, "tshark"),
             os.path.join(t, "exiftool"), os.path.join(t, "aleapp"), os.path.join(t, "ileapp"),
             conda, os.path.join(conda, "Library", "bin"), os.path.join(conda, "Scripts"),
             os.path.join(t, "dissect-env", "Scripts"), r"D:\GoldenEyesV4\skills\ges-case-analysis\bin",
             r"D:\Honglian\APPAnalysis\skills\bin", r"D:\APPAnalysis\skills\bin",
             os.path.join(os.path.expanduser("~"), ".pi", "agent", "bin")]
    env["PATH"] = ";".join(p for p in extra if os.path.isdir(p)) + ";" + env.get("PATH", "")
    env.update(PYTHONUTF8="1", PYTHONIOENCODING="utf-8", PI_OFFLINE="1", PI_SKIP_VERSION_CHECK="1", PI_TELEMETRY="0")
    env["PI_HANDOFF"] = f"handoff/fx-{tag.split('-')[0]}.md"
    if backend.get("cloud"):  # 云端上下文大：工具输出截断放宽（和 start-pi-cloud 一样）
        env.setdefault("PI_MAX_OUT", "16000")
        env.setdefault("PI_MAX_READ", "32000")
    for k, v in (backend.get("env") or {}).items():
        env[str(k)] = str(v)
    return env


class PiWorker:
    def __init__(self, backend, run_dir):
        self.b = backend
        self.base = find_pi(backend.get("pi_dir", ""))
        if not self.base:
            raise SystemExit("找不到 pi（PATH 里没有 pi.cmd）。在配置的后端里写 pi_dir = \"…\\pi-node\\current\"")
        if not backend.get("provider") or not backend.get("model"):
            raise SystemExit("这个后端还没填 provider / model：先在 %USERPROFILE%\\.pi\\agent\\models.json 里配好模型，"
                             "再把 provider 名和模型 id 写进 harness/profiles/*.toml")
        self.sess = os.path.join(run_dir, "pi-sessions")
        self.raw = os.path.join(run_dir, "sessions")
        os.makedirs(self.sess, exist_ok=True)
        os.makedirs(self.raw, exist_ok=True)
        self.procs = set()
        self._lock = threading.Lock()

    @staticmethod
    def _kill(proc, res=None):
        if res is not None:
            res["timeout"] = True
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True, creationflags=NO_WINDOW)

    def kill_all(self):
        with self._lock:
            procs = list(self.procs)
        for p in procs:
            self._kill(p)

    @staticmethod
    def _on_event(ev, res):
        t = ev.get("type")
        if t == "message_end":
            m = ev.get("message") or {}
            if m.get("role") != "assistant":
                return
            c = m.get("content")
            text = c if isinstance(c, str) else "".join(
                x.get("text", "") for x in (c or []) if isinstance(x, dict) and x.get("type") == "text")
            if text.strip() and m.get("stopReason") != "toolUse":  # 边查边说的那几句不算回答
                res["text"] = text
            u = m.get("usage") or {}
            res["tok_in"] += int(u.get("input") or 0) + int(u.get("cacheRead") or 0)  # 输入合计（含缓存命中）
            res["tok_hit"] += int(u.get("cacheRead") or 0)  # 其中缓存命中的（云端按便宜很多的价算）
            res["tok_out"] += int(u.get("output") or 0)  # 输出（含思考）
            res["model"] = m.get("model") or res.get("model", "")
            if m.get("stopReason") == "error":
                res["error"] = str(m.get("errorMessage") or "模型接口报错")[:300]
        elif t == "tool_execution_end":
            res["tools"] += 1
            if ev.get("isError"):
                res["tool_errors"] += 1
        elif t == "compaction_start":
            res["compactions"] += 1
        elif t == "agent_settled":
            res["aborted"] = bool(ev.get("aborted"))

    def run(self, sid, prompt, timeout_s, tag, expect=None, blind=False):
        cmd = self.base + ["-p", "--mode", "json", "--approve", "--provider", self.b["provider"],
                           "--model", self.b["model"], "--session-dir", self.sess, "--session-id", sid]
        if blind:  # 独立作答：不许查旧报告和答题记录（harness/ext/fx-blind.ts）
            cmd += ["-e", BLIND_EXT]
        if self.b.get("thinking"):
            cmd += ["--thinking", str(self.b["thinking"])]
        cmd += [str(x) for x in self.b.get("args", [])] + ["--", prompt]
        res = {"text": "", "ok": False, "error": "", "tools": 0, "tool_errors": 0, "tok_in": 0, "tok_hit": 0, "tok_out": 0,
               "compactions": 0, "aborted": False, "timeout": False, "model": ""}
        raw_path = os.path.join(self.raw, tag + ".jsonl")
        err_path = os.path.join(self.raw, tag + ".err")
        t0 = time.time()
        with open(raw_path, "ab") as raw, open(err_path, "ab") as err:
            try:
                proc = subprocess.Popen(cmd, cwd=ROOT, env=pi_env(self.b, tag), stdin=subprocess.DEVNULL,
                                        stdout=subprocess.PIPE, stderr=err, creationflags=NO_WINDOW)
            except OSError as e:
                res["error"] = f"起不了 pi：{e}"
                res["mins"] = 0
                return res
            with self._lock:
                self.procs.add(proc)
            timer = threading.Timer(timeout_s, self._kill, [proc, res])
            timer.start()
            try:
                for line in proc.stdout:
                    raw.write(line)
                    try:
                        ev = json.loads(line.decode("utf-8", "replace"))
                    except ValueError:
                        continue
                    if isinstance(ev, dict):
                        self._on_event(ev, res)
                proc.wait()
            finally:
                timer.cancel()
                with self._lock:
                    self.procs.discard(proc)
        res["mins"] = round((time.time() - t0) / 60, 2)
        res["exit"] = proc.returncode
        res["ok"] = bool(res["text"].strip())
        if res["timeout"]:
            res["error"] = f"超过 {timeout_s / 60:g} 分钟，已强制结束"
        elif not res["ok"] and not res["error"]:
            res["error"] = f"pi 没有给出回答（退出码 {proc.returncode}，stderr 在 {os.path.relpath(err_path, ROOT)}）"
        return res


class MockWorker:
    """假 worker：第一次每 5 道漏 1 道，追问时补上；按位置轮流写"推断""若按…则为…"，用来试追问、风险标记和断点续跑。
    后端里写 answers = "某个.json"（{题号: 答案}）时照它回答，用来试判分。"""

    def __init__(self, backend, run_dir):
        self.delay = float(backend.get("delay", 0.3))
        self.canned = {}
        if backend.get("answers"):
            with open(backend["answers"], encoding="utf-8-sig") as f:
                self.canned = {str(k): str(v) for k, v in json.load(f).items()}
        self.clue = backend.get("mock_clue", "")  # 第一次回答末尾带一行"线索：…"，用来试线索板
        # 每次调用报的用量 [输入合计, 其中缓存命中, 输出]，配上 price / budget 用来试计费和预算上限
        self.tokens = [int(x) for x in (backend.get("mock_tokens") or [0, 0, 0])]
        self.seen = set()
        self._lock = threading.Lock()

    def kill_all(self):
        pass

    def run(self, sid, prompt, timeout_s, tag, expect=None, blind=False):
        time.sleep(self.delay)
        with self._lock:
            first = sid not in self.seen
            self.seen.add(sid)
        out = []
        phase = tag[:1]  # 批号开头：V = 盲测重做，J = 裁定，其余 = 解题
        for i, q in enumerate(expect or []):
            base = self.canned.get(q, "MOCK-" + q)
            n = sum(ord(c) for c in q)
            if phase == "V":  # 每 3 道给一个不同的答案，用来试"不一致 → 裁定"
                ans = "ALT-" + q if n % 3 == 0 else base
                out.append(f"### {q}\n答案：{ans}\n依据：case/x/另一张表\n口径：换了一条路核对。")
                continue
            if phase == "J":  # 裁定：多数维持原答案，个别给出第三个答案
                ans = "ALT-" + q if n % 11 == 0 else "THIRD-" + q if n % 2 == 0 else base
                out.append(f"### {q}\n答案：{ans}\n依据：case/x/原始文件\n口径：{'都不对' if ans.startswith('THIRD') else '选了和原始文件一致的那个'}。")
                continue
            if phase == "W":  # 重发卡住的题：消息里带了解开说明或口令，就算解开了
                opened = "已经由人解开" in prompt or "口令和密钥" in prompt
                out.append(f"### {q}\n答案：{'OPEN-' + q if opened else '未查到'}\n依据：case/x/解开后的文件\n"
                           f"口径：{'用带来的口令打开了容器。' if opened else '需要口令，未解。'}")
                continue
            if first and i % 5 == 4:
                continue
            cal = ["按文件清单计数，北京时间。", "没有直接证据，按安装时间推断。", "若按含已删除的算则为 13。", "取证软件显示值。"][i % 4]
            out.append(f"### {q}\n答案：{base}\n依据：case/x/files.tsv 第 {i + 1} 行\n口径：{cal}")
        if self.clue and phase not in ("V", "J", "W") and first:
            out.append(f"线索：{self.clue}")
        return {"text": "\n\n".join(out), "ok": True, "error": "", "tools": len(out), "tool_errors": 0, "tok_in": self.tokens[0],
                "tok_hit": self.tokens[1], "tok_out": self.tokens[2], "compactions": 0, "aborted": False, "timeout": False, "model": "mock",
                "mins": round(self.delay / 60, 3), "exit": 0}


def make(backend, run_dir):
    return MockWorker(backend, run_dir) if backend.get("kind") == "mock" else PiWorker(backend, run_dir)
