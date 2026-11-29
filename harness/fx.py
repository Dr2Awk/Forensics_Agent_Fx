#!/usr/bin/env python3
r"""fx = 取证答题编排：题目自动分到检材、分批，无界面地交给 pi 去答（本机模型一路，云端模型几路并行），
漏答的自动追问，每道题标出风险档位，高风险的题独立再做一遍并裁定，旧卷可以回放判分。

它替你做的是《比赛发题手册》里那套手工循环：ask → 粘贴 → 等 → 数题号 → 追问漏题 → /new → 下一批。
题目、检材地图、答题规则都用工作区现成的（case/题目.md、case/MAP.md、AGENTS.md、守卫扩展），fx 只管编排。

用法（工作区根目录，fx.cmd 包了一层；先 prep.cmd 处理检材、ask --load 登记题目）：
  fx plan                                  题目 → 检材 → 分批，存成一次运行（run）。认不出检材的题列出来等你定
  fx plan --assign 60-68=CL-02             这几道题问的是 CL-02（几块检材写 CL-02+LL-01）；可以写多次
  fx plan --alias Computer01=COM-01        题干里叫 Computer01 的就是 COM-01；可以写多次
  fx plan --paper <题目.md> --only 1-40    不用登记的题目文件 / 只排这些题
  fx check                                 开跑前看环境（只读）：模型、超级取证大师和火眼里有没有这一轮的检材、加密卷、检材原件；
                                           缺的写清会丢哪类题、怎么补（建案、导入、解密的命令由人自己跑）。fx run 开头也查一次，
                                           结果记进黑板，fx board 数出受影响的题
  fx run                                   按计划答题。中断了再跑一遍就接着做（答过的题不重发）
  fx run --backend cloud -j 6              用配置里的 cloud 后端，6 路并行（配置里 enabled = false 的后端会被拒绝，不发请求）
  fx run --only B03,B07 --redo             只跑这两批，答过的题也重发
  fx run --dry                             只看会发哪些批、第一条消息长什么样，不调模型
  fx verify                                验证高、中风险的题（四步，见下）；--backend 指定用哪个模型验证
  fx verify --risk 高 --only 12-40 --dry   只验高风险 / 只验这些题 / 只看会做什么
  fx verify --risk 低,中,高 --only 30-35 --all   这几道题不管有没有标记，全部独立重做一遍（用在分值高的题上；复核过的也再做，
                                           新做了工具、补了提取结果后拿已答的题再试也用它）
  fx clue                                  线索板：卡住的题、等人工的对象（按卡住的分值排）、到手的口令和密钥
  fx clue add --value "<口令>" --what "<是什么的>"   人查到的口令也记上去
  fx wake                                  人解开了等人工的对象（wp.py hold --done H-xx --note "…"）或有了新口令 → 重发卡住的题
  fx go                                    一条命令：答题 → 线索重发 → 验证 → 总表（加 --submit 再自动提交；--backend 名字 换后端）
  fx export                                导出答案，每行“题号.答案”（--fmt csv / json）
  fx submit --dry                          看会交哪些题；去掉 --dry 按配置里 [submit] 的命令逐题提交（交过的不重交）
  fx board                                 每题一行：答案、风险档位、标记、复核结论；最该人工复核的排在最后一节
  fx grade --key <标准答案>                 回放判分：总分、各风险档位和各种复核结论的正确率、各检材得分、用时
  fx runs                                  列出全部运行
  fx run --blind                           独立作答：不许查旧报告和答题记录（拿旧卷回放测试时用）
  （各命令不写 --run 就用最近一次运行；配置在 harness/profiles/default.toml）

fx verify 的四步（都只动风险档位在 --risk 里的题）：
  1 写法    题干要小写 / 大写、百分号编码没还原 → 照规则直接改，原样写法挪进口径。不调模型。
  2 复读    口径里写了另一种读法的题 → 不查资料，直接问一次模型"按题干字面该填哪个值"。只给建议，不改答案
            （--apply-reread 才改）。发题手册实测：这类题答案行只对三分之一，对的值常常就在口径里。
  3 重做    推断、限时没查完、未查到、另读法的题 → 开新会话独立再做一遍，不给它看第一遍的答案
            （重做、裁定的会话加载 harness/ext/fx-blind.ts，查旧报告、wp/ 目录、别的运行记录都会被拦）。
            两遍一样记"复核一致"；第一遍没答出、这一遍答出了，直接补上；不一样进第 4 步。
  4 裁定    两个答案都摆给第三个会话（甲乙顺序打乱），让它按两边写的出处实际核对后定。
            裁定选了另一个答案才改答案（--no-apply 不改）；三次都不同的不动，留给人。

一次运行的全部东西在 harness/runs/<运行号>/：plan.json（计划，可手改）、events.jsonl（黑板，只追加）、
msgs/（发出去的每条消息）、replies/（每批的回答原文）、sessions/（pi 的原始事件流）、answers.md（抄答案用）。

线索板（fx clue / fx wake）解决的是跨检材的卡点：A 检材的加密容器要 B 检材里的口令，或者要人用取证软件先解开。
  pi 卡住时照 AGENTS.md 用 wp.py hold 登记“等人工”；别的题答出的口令、回答末尾的“线索：”行、人用 fx clue add
  记的口令都算“到手的”。fx wake 把到手的带给卡住的题重发，同一条线索对同一道题只给一次。
  pi 常忘了登记（2026-11-20 数证杯 56/57 重跑：卡在 VeraCrypt 容器和带口令的分卷 RAR 上，等人工 0 项），所以每批答完，
  卡在加密上、等人工里又没有的题，fx 在同一会话里追问一句让它登记；它还是没登、回答里写出了具体加密文件的，fx 代登
  （fx clue / fx board 里标“fx 代登”）；说不出是哪个对象的不硬登，fx board 单列一行给人看。配置里 hold_nudge = false 关掉。
"""
import argparse
import concurrent.futures as cf
import json
import os
import re
import sys
import threading
import time
import tomllib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from fxlib import answers as A  # noqa: E402
from fxlib import board as B  # noqa: E402
from fxlib import clues as C  # noqa: E402
from fxlib import env as E  # noqa: E402
from fxlib import paper as P  # noqa: E402
from fxlib import worker as W  # noqa: E402

_print_lock = threading.Lock()
RISK_ORDER = {"高": 0, "中": 1, "低": 2}
MAIN_KINDS = ("agree", "disagree", "found", "judge", "blank")
BLIND_NOTE = ("这是独立作答：只从检材和 case/ 里的提取结果查，不查旧报告、答题记录和别的运行记录"
              "（wp.py find、wp/ 目录、harness/runs/ 都不用，会被拦）。")


def say(*a):
    with _print_lock:
        print(*a, flush=True)


def now():
    return time.strftime("%H:%M:%S")


def load_profile(name):
    path = name if name.lower().endswith(".toml") else os.path.join(HERE, "profiles", name + ".toml")
    if not os.path.exists(path):
        raise SystemExit(f"没有这个配置：{path}")
    with open(path, "rb") as f:
        return tomllib.load(f)


def pick_run(a):
    if getattr(a, "run", ""):
        if not os.path.exists(os.path.join(B.run_dir(a.run), "plan.json")):
            raise SystemExit(f"没有这次运行：{a.run}（fx runs 看有哪些）")
        return a.run
    runs = B.list_runs()
    if not runs:
        raise SystemExit("还没有任何运行：先 fx plan")
    return runs[-1]


def clip(s, n):
    s = " ".join(str(s).split())
    return s if len(s) <= n else s[:n - 1] + "…"


class BudgetStop(Exception):
    """这个后端在这次运行里的花费到了配置里的 budget：不再发新的一批。"""


def price_of(backend, tok_in, tok_hit, tok_out, when=None):
    """按后端配置里的 price = {in, hit, out, peak, peak_hours} 估花费（元 / 百万 token；in 是没命中缓存的输入价）。
    peak_hours 是北京时间工作日的高峰时段（如 "9-12,14-18"），高峰时价格 × peak。没配 price（本机模型）→ 0。"""
    pr = backend.get("price") or {}
    if not pr:
        return 0.0
    t = time.localtime(when or time.time())  # 本机时区就是北京时间（AGENTS.md 零节）
    mult = 1.0
    if pr.get("peak") and t.tm_wday < 5:
        for seg in str(pr.get("peak_hours", "")).split(","):
            lo, _, hi = seg.partition("-")
            if lo.strip().isdigit() and hi.strip().isdigit() and int(lo) <= t.tm_hour < int(hi):
                mult = float(pr["peak"])
    miss = max(0, tok_in - tok_hit)
    return mult * (miss * float(pr.get("in", 0)) + tok_hit * float(pr.get("hit", 0)) + tok_out * float(pr.get("out", 0))) / 1e6


USAGE_KINDS = ("batch_end", "llm_call")  # 记了用量的事件：一批 pi 会话（含追问）/ 直接问一次模型（复读）


def usage_of(events):
    """batch_end、llm_call 事件 → {后端: {n, tok_in, tok_hit, tok_out, cost}}，再加一项 "合计"。"""
    out = {}
    for e in events:
        if e.get("kind") not in USAGE_KINDS:
            continue
        for b in (e.get("backend") or "?", "合计"):
            u = out.setdefault(b, {"n": 0, "tok_in": 0, "tok_hit": 0, "tok_out": 0, "cost": 0.0})
            u["n"] += 1 + int(e.get("followups") or 0)
            for k in ("tok_in", "tok_hit", "tok_out"):
                u[k] += int(e.get(k) or 0)
            u["cost"] += float(e.get("cost") or 0)
    return out


def usage_line(u):
    hit = f"，缓存命中 {u['tok_hit'] / u['tok_in']:.0%}" if u["tok_in"] else ""
    cost = f"，估计花费 ¥{u['cost']:.2f}" if u["cost"] else ""
    return f"{u['n']} 次会话，输入 {u['tok_in'] / 1e6:.2f}M token{hit}，输出 {u['tok_out'] / 1e6:.2f}M{cost}"


# ---------------------------------------------------------------- 一次运行里发题、收答案的公共部分
class Runner:
    def __init__(self, run_id, prof, bname, jobs_n=0, full=False, blind=False):
        self.run_id = run_id
        self.plan = B.load_plan(run_id)
        self.rc = prof.get("run", {})
        self.bname = bname
        self.backend = (prof.get("backend") or {}).get(bname)
        if not self.backend:
            raise SystemExit(f"配置里没有后端 {bname}（有：{'、'.join(prof.get('backend') or {})}）")
        if self.backend.get("enabled") is False:
            raise SystemExit(f"后端 {bname} 在配置里关着（[backend.{bname}] 的 enabled = false），没有调用模型。\n"
                             f"要用它就把 harness/profiles 里这一项改成 true；不写 --backend 用的是默认后端 {self.rc.get('solver', 'local')}。")
        self.conc = max(1, jobs_n or int(self.backend.get("concurrency", 1)))
        self.qs = P.load_paper(self.plan.get("paper") or None)
        self.ev_src = P.evidence()
        self.board = B.Board(run_id)
        self.rdir = self.board.dir
        for d in ("msgs", "replies"):
            os.makedirs(os.path.join(self.rdir, d), exist_ok=True)
        self.full = full
        self.blind = blind
        self._worker = None
        self._sems = {}
        self._sem_lock = threading.Lock()

    def preflight(self):
        """真正发题之前（主线程里）：本机模型没在运行就停下。不然每一批都白等一次连接失败，还占掉重发次数。"""
        if self.backend.get("kind") == "mock":
            return
        from fxlib import llm
        url = llm.local_down(self.backend)
        if url:
            hint = self.backend.get("start_hint") or "双击 start-pi.cmd（它会先把本机模型启动起来）"
            raise SystemExit(f"本机模型没有在运行（{url} 连不上），一道题都没发。\n先启动它：{hint}\n启动好以后重跑这条命令。")

    def env_check(self):
        """开跑前查一次环境（只读，十几秒）：超级取证大师、火眼、加密卷、检材原件。结果记进黑板（fx board 据此数受影响的题）；
        要处理的几项打印出来，但不拦着发题——缺了只是相关的题少数据。配置里 env_check = false 关掉；mock 后端不查。
        2025 数证杯回放时美亚、火眼都没开，无界面的 pi 会话里没人看见守卫的提醒，手机加密库、BitLocker 卷的题事后才发现卡在这上面。"""
        if self.backend.get("kind") == "mock" or not self.rc.get("env_check", True):
            return []
        items = E.check()
        self.board.add("env", items=items)
        warn = [it for it in items if it["level"] == E.WARN]
        if not warn:
            say("环境检查：齐了")
        else:
            say(f"环境检查：{len(warn)} 项要处理（照样发题，相关的题会缺数据；怎么补：fx check）")
            for it in warn:
                say(f"  ⚠ {it['area']}：{it['msg']}")
        return items

    def spent(self):
        """这次运行里这个后端已经花了多少（按每批结束时记的估算）。"""
        return sum(float(e.get("cost") or 0) for e in self.board.events()
                   if e.get("kind") in USAGE_KINDS and e.get("backend") == self.bname)

    def check_budget(self):
        b = self.backend.get("budget")
        if b and self.spent() >= float(b):
            raise BudgetStop(f"后端 {self.bname} 这次运行已经花了约 ¥{self.spent():.2f}，到了配置里的 budget = {b}")

    @property
    def worker(self):
        if self._worker is None:
            self._worker = W.make(self.backend, self.rdir)
        return self._worker

    def _ev_sem(self, e):
        with self._sem_lock:
            return self._sems.setdefault(e, threading.Semaphore(max(1, int(self.rc.get("per_evidence", 2)))))

    def ask(self, job, phase, message=None, note=""):
        """发一批题，漏答的在同一会话里追问，→ (got, missing, res, text)。只记 batch_start / batch_end，不记答案。
        重做、裁定的会话（和 --blind）是独立作答：不许查旧报告。回答里的"线索："行摘出来记到线索板。"""
        bid, n_try = job["id"], job.get("try", 1)
        tag = f"{bid}-t{n_try}"
        sid = re.sub(r"[^a-z0-9._-]", "-", f"fx-{self.run_id}-{tag}".lower())
        blind = self.blind or phase in ("verify", "judge")
        notes = [note] if note else []
        if blind and not message:
            notes.append(BLIND_NOTE)
        if self.backend.get("clue_line") and phase in ("solve", "wake"):
            notes.append(C.CLUE_NOTE)
        msg = message or P.build_message(job, self.qs, self.ev_src, self.plan.get("aliases"), full=self.full, note="\n".join(notes))
        with open(os.path.join(self.rdir, "msgs", tag + ".txt"), "w", encoding="utf-8", newline="\n") as f:
            f.write(msg)
        locks = [self._ev_sem(e) for e in sorted(job["ev"])]
        for s in locks:
            s.acquire()
        try:
            self.check_budget()  # 排队等检材的时候别的批可能已经花到上限了
            self.board.add("batch_start", batch=bid, phase=phase, ev=job["ev"], qids=job["qids"], backend=self.bname, sid=sid, n=n_try)
            say(f"[{now()}] {bid} 开始  {'+'.join(job['ev'])}  {len(job['qids'])} 题  限时 {job['limit']}")
            t0 = time.time()
            res = self.worker.run(sid, msg, (job["limit"] + 8 + 3) * 60, tag, job["qids"], blind=blind)  # 守卫在限时 + 8 分钟强制收尾，再留 3 分钟
            text, found = C.split_clues(res["text"])
            got = A.parse_reply(text, job["qids"])
            missing = [q for q in job["qids"] if q not in got]
            asked = 0
            while missing and asked < int(self.rc.get("followups", 1)) and res["ok"] and not res["timeout"]:
                asked += 1
                say(f"[{now()}] {bid} 漏答 {'、'.join(missing)}，追问第 {asked} 次")
                r2 = self.worker.run(sid, P.followup_message(missing), (6 + 8 + 3) * 60, f"{tag}-f{asked}", missing, blind=blind)
                t2, f2 = C.split_clues(r2["text"])
                found += f2
                text += f"\n\n<!-- 追问 {asked} -->\n\n" + t2
                got.update(A.parse_reply(t2, missing))
                for k in ("tools", "tool_errors", "tok_in", "tok_hit", "tok_out", "compactions"):
                    res[k] = res.get(k, 0) + r2.get(k, 0)
                if not r2["ok"]:
                    res["error"] = res["error"] or r2["error"]
                    break
                missing = [q for q in missing if q not in got]
            for q, r in got.items():
                r["answer"], extra = A.tidy_choice(self.qs[q], r["answer"])
                if extra:  # 选择题字母后面跟的说明挪进口径，答案行只留字母
                    r["caliber"] = (extra + " " + r["caliber"]).strip()
            if phase in ("solve", "wake") and self.rc.get("hold_nudge", True):
                hold_reply = self.check_holds(job, phase, sid, tag, got, text, found, res, blind)
                if hold_reply:
                    text += "\n\n<!-- 补登等人工 -->\n\n" + hold_reply
            with open(os.path.join(self.rdir, "replies", tag + ".md"), "w", encoding="utf-8", newline="\n") as f:
                f.write(text + "".join(f"\n线索：{c['what']}｜{c['value']}｜{c['where']}" for c in found))
            for c in found:
                self.board.add("clue", src="回答", batch=bid, ev=job["ev"], **c)
            if found:
                say(f"[{now()}] {bid} 顺路记下 {len(found)} 条线索（fx clue 看）")
            mins = round((time.time() - t0) / 60, 2)
            hit = res.get("tok_hit", 0)
            cost = price_of(self.backend, res["tok_in"], hit, res["tok_out"])
            self.board.add("batch_end", batch=bid, phase=phase, ok=len(missing) < len(job["qids"]), mins=mins,
                           answered=len(job["qids"]) - len(missing), missing=missing, followups=asked, tools=res["tools"],
                           tool_errors=res["tool_errors"], tok_in=res["tok_in"], tok_hit=hit, tok_out=res["tok_out"],
                           cost=round(cost, 4), backend=self.bname,
                           compactions=res["compactions"], timeout=res["timeout"], error=res["error"])
            say(f"[{now()}] {bid} 结束  {mins:g} 分钟  答了 {len(job['qids']) - len(missing)}/{len(job['qids'])}"
                + (f"  ¥{cost:.2f}" if cost else "")
                + (f"  没答：{'、'.join(missing)}" if missing else "") + (f"  ⚠ {res['error']}" if res["error"] else ""))
            return got, missing, res, text
        finally:
            for s in locks:
                s.release()

    def check_holds(self, job, phase, sid, tag, got, text, found, res, blind):
        """卡在加密上、等人工里没有这题的：同一会话追问一句让 pi 用 wp.py hold 登记；还没登、回答里写出了具体加密文件的，
        fx 代登（clues.check_holds）。→ 追问的回复（写进 replies，不改答案）。"""
        replies = []

        def send(msg, qids):
            if not res["ok"] or res["timeout"]:
                return None  # 会话超时或出错了：不追问，直接按回答里写的代登
            r3 = self.worker.run(sid, msg, 6 * 60, f"{tag}-h", qids, blind=blind)
            for k in ("tools", "tool_errors", "tok_in", "tok_hit", "tok_out", "compactions"):
                res[k] = res.get(k, 0) + r3.get(k, 0)
            if not r3["ok"]:
                return None
            t3, f3 = C.split_clues(r3["text"])
            found.extend(f3)
            replies.append(t3)
            return t3

        hc = C.check_holds(got, self.qs, text, send, ev=job["ev"], run_id=self.run_id, batch=job["id"], clues=found)
        if hc["loose"]:
            self.board.add("hold_check", batch=job["id"], phase=phase, **hc)
            parts = []
            pi_ids = sorted({h for ids in hc["by_pi"].values() for h in ids})
            if pi_ids:
                parts.append(f"pi 补登 {'、'.join(pi_ids)}（第 {'、'.join(hc['by_pi'])} 题）")
            if hc["fx"]:
                parts.append(f"fx 代登 {'、'.join(hc['fx'])}")
            if hc["no_obj"]:
                parts.append(f"pi 说没有加密对象：{'、'.join(hc['no_obj'])}")
            if hc["left"]:
                parts.append(f"说不出是哪个对象、没登记：{'、'.join(hc['left'])}")
            say(f"[{now()}] {job['id']} 卡在加密上、没登记等人工 {'、'.join(hc['loose'])}"
                + ("，追问了一句" if hc["nudged"] else "") + "：" + ("；".join(parts) or "没有结果"))
        return "\n\n".join(replies)

    def record(self, q, batch_id, ev, r, text="", model="", via=""):
        """往黑板记一道题的答案（风险标记在这里算）。via 不空 = 验证阶段改的。"""
        fl, risk = A.flags_for(self.qs[q], r, text)
        kw = {"via": via} if via else {}
        return self.board.add("answer", qid=q, batch=batch_id, ev=ev, answer=r["answer"], basis=r.get("basis", "")[:800],
                              caliber=r.get("caliber", "")[:800], flags=fl, risk=risk, backend=self.bname, model=model, **kw)

    def pool(self, jobs, fn):
        """几路并行跑完 jobs；Ctrl+C 时杀掉正在跑的 pi，返回 False。花费到了 budget 的，没开始的批不发，最后说一次。"""
        stopped = []
        self.stopped = 0
        try:
            with cf.ThreadPoolExecutor(max_workers=self.conc) as ex:
                for f in cf.as_completed([ex.submit(fn, j) for j in jobs]):
                    err = f.exception()
                    if isinstance(err, BudgetStop):
                        stopped.append(err)
                    elif err:
                        say(f"⚠ 有一批出错没跑完：{type(err).__name__}: {err}")
        except KeyboardInterrupt:
            self.worker.kill_all()
            print("\n已中断，正在跑的批次作废。再跑一遍同样的命令接着做。")
            return False
        if stopped:
            self.stopped = len(stopped)
            say(f"⚠ {stopped[0]}，还有 {len(stopped)} 批没发。要继续：把 harness/profiles 里 [backend.{self.bname}] 的 budget 调高，"
                f"再跑同样的命令（答过的题不重发）。")
        return True

    def next_try(self, bid):
        return self.board.state()[1].get(bid, {}).get("tries", 0) + 1


# ---------------------------------------------------------------- plan
def cmd_plan(a):
    prof = load_profile(a.profile)
    rc = prof.get("run", {})
    run_id = a.run or time.strftime("%Y%m%d-%H%M%S")
    old = {}
    if os.path.exists(os.path.join(B.run_dir(run_id), "plan.json")):
        old = B.load_plan(run_id)  # 同一次运行再 plan：之前定过的别名、指定都留着，这次写的往上加
    paper_path = os.path.abspath(a.paper) if a.paper else old.get("paper", "")
    qs = P.load_paper(paper_path or None)
    if not qs:
        raise SystemExit("没有读到题目。先登记：ask --load <题目.md | 保存的网页.html | clip>，或者用 --paper <题目.md>")
    ev = P.evidence()
    if not ev:
        raise SystemExit("没有 case/MAP.md（案件地图）：先把检材文件夹拖到 prep.cmd 上")

    aliases = dict(old.get("aliases", {}))
    for s in a.alias or []:
        k, _, v = s.partition("=")
        if not k.strip() or v.strip() not in ev:
            raise SystemExit(f"--alias 写成 别名=检材编号，编号要是地图里有的（{'、'.join(ev)}）：{s}")
        aliases[k.strip()] = v.strip()
    assign = {k: list(v) for k, v in old.get("assign", {}).items()}
    for s in a.assign or []:
        k, _, v = s.partition("=")
        evs = [x.strip() for x in re.split(r"[+＋]", v) if x.strip()]
        bad = [e for e in evs if e not in ev and not P._is_path(e)]
        if not k.strip() or not evs or bad:
            raise SystemExit(f"--assign 写成 题号=检材编号（几块用 + 连），编号要是地图里有的（{'、'.join(ev)}）：{s}")
        for q in P.parse_ids(k, qs):
            assign[q] = evs
    only = set(P.parse_ids(a.only, qs)) if a.only else set(old.get("only") or [])
    use = {q: v for q, v in qs.items() if not only or q in only}

    routes = P.route(use, list(ev), aliases, assign)
    size = a.size or old.get("size") or rc.get("batch_size", 8)
    batches = P.make_batches(use, routes, size, rc.get("batch_size_multi", 6))
    plan = {"run": run_id, "created": time.strftime("%Y-%m-%d %H:%M:%S"), "paper": paper_path, "profile": a.profile,
            "aliases": aliases, "assign": assign, "only": sorted(only, key=P.qkey), "size": size,
            "routes": routes, "batches": batches}
    B.save_plan(run_id, plan)

    print(f"运行 {run_id}：{len(use)} 道题，{sum(v['score'] for v in use.values()):g} 分，检材 {len(ev)} 块（{'、'.join(ev)}）")
    for b in batches:
        print(f"  {b['id']}  {'+'.join(b['ev']):<14} {len(b['qids'])} 题 {b['score']:g} 分  限时 {b['limit']}  "
              f"题号 {b['qids'][0]}–{b['qids'][-1]}")
    lost = [q for q in use if not routes[q]["ev"]]
    if lost:
        print(f"\n⚠ {len(lost)} 道题没认出检材，不会发出去（不默认接着上一块检材，见发题手册第五节）：")
        for q in lost:
            print(f"  {q:>6}  {routes[q]['why']}：{clip(use[q]['text'], 60)}")
        print(f"  定下来以后（可以写多次，题号写法同 ask）：fx plan --run {run_id} --assign {lost[0]}=<检材编号> --assign <题号段>=<编号1>+<编号2>")
    print(f"\n下一步：fx run --run {run_id} --dry 看一眼消息，再 fx run --run {run_id}")


# ---------------------------------------------------------------- check
def cmd_check(a):
    """开跑前看环境，只读：模型在不在、超级取证大师和火眼里有没有这一轮的检材、加密卷解没解开、检材原件在不在。
    缺的写清会丢哪类题、怎么补；建案、导入、打开案件、解密都会改动取证软件，只把命令写出来，由人自己跑。"""
    prof = load_profile(a.profile or "default")
    rc, bes = prof.get("run", {}), prof.get("backend") or {}
    names = [(a.backend or rc.get("solver", "local"), "fx run")]
    if not a.backend and rc.get("verifier") and rc["verifier"] != names[0][0]:
        names.append((rc["verifier"], "fx verify"))
    t0 = time.time()
    items = []
    for n, step in names:
        if n not in bes:
            raise SystemExit(f"配置里没有后端 {n}（有：{'、'.join(bes)}）")
        if bes[n].get("kind") != "mock":
            items.append(E.model_item(bes[n], n, step))
    print("环境检查（只读：不建案、不导入、不解密、不打开案件；要连一下超级取证大师，十几秒）：", flush=True)
    items += E.check()
    print("\n".join(E.render(items)))
    print(f"\n{E.verdict(items)}（用时 {time.time() - t0:.0f} 秒）")


# ---------------------------------------------------------------- run
def cmd_run(a):
    run_id = pick_run(a)
    prof = load_profile(a.profile or B.load_plan(run_id).get("profile", "default"))
    R = Runner(run_id, prof, a.backend or prof.get("run", {}).get("solver", "local"), a.jobs, a.full, getattr(a, "blind", False))
    done, batches_state, _ = R.board.state()
    sent = R.board.sent_counts()
    only = {x.strip().upper() for x in a.only.split(",")} if a.only else None
    max_tries = int(R.rc.get("max_tries", 2))
    jobs, skipped = [], 0
    for b in R.plan["batches"]:
        if only and b["id"] not in only:
            continue
        if a.redo:
            rest = list(b["qids"])
        else:
            rest = [q for q in b["qids"] if q not in done and sent.get(q, 0) < max_tries]
            skipped += sum(1 for q in b["qids"] if q not in done and sent.get(q, 0) >= max_tries)
        if rest:
            jobs.append({**b, "qids": rest, "limit": P.limit_for(len(rest)), "try": batches_state.get(b["id"], {}).get("tries", 0) + 1})
    if not jobs:
        print(f"运行 {run_id}：没有要发的题了" + (f"（{skipped} 道已经发过 {max_tries} 次还没答出来，要再发用 --redo）" if skipped else "") + "。fx board 看结果。")
        return
    n_q = sum(len(j["qids"]) for j in jobs)
    print(f"运行 {run_id}：{len(jobs)} 批 {n_q} 道题，后端 {R.bname}（{R.backend.get('model') or R.backend.get('kind')}），{R.conc} 路并行")
    if a.dry:
        for j in jobs:
            print(f"  {j['id']}  {'+'.join(j['ev']):<14} {len(j['qids'])} 题  限时 {j['limit']}  {'、'.join(j['qids'])}")
        print("\n—— 第一条消息 ——\n" + P.build_message(jobs[0], R.qs, R.ev_src, R.plan.get("aliases"), full=a.full))
        return
    R.preflight()
    R.env_check()

    def solve(job):
        got, _missing, res, text = R.ask(job, "solve")
        for q, r in got.items():
            R.record(q, job["id"], job["ev"], r, text, res.get("model", ""))

    t_all = time.time()
    if not R.pool(jobs, solve):
        return False
    ran = len(jobs) - R.stopped
    print(f"\n{'全部 ' if ran == len(jobs) else f'跑了 {ran}/'}{len(jobs)} 批，用时 {(time.time() - t_all) / 60:.1f} 分钟。")
    if not getattr(a, "quiet", False):
        cmd_board(argparse.Namespace(run=run_id, all=False))


# ---------------------------------------------------------------- verify
def main_verdict(e, vs):
    """这道题当前答案对应的那条复核结论（重做 / 裁定），没有就 None。"""
    cur = e["answer"]
    for v in reversed(vs or []):
        if v["verdict"] in MAIN_KINDS and (v.get("cur") == cur or v.get("final") == cur):
            return v
    return None


def redo_list(t, ans, vd, all_=False, named=False):
    """fx verify 第 3 步要独立重做的题：推断、限时没查完、未解、另读法、选择题写法不对的（all_ 不看标记全做）；加密待解的重做也没用。
    当前答案已经复核过（有重做 / 裁定结论）的跳过，免得 fx go 每轮都重做同一题；named（人用 --all --only 点名）照做：
    新做了查找工具、补了提取结果以后，要拿这几道题再试一遍（2026-11-21 数证杯 46 题：上次两遍都答错、复核一致，点名重做被跳过）。"""
    def needs(e):
        fl = e["flags"]
        return "加密待解" not in fl and (all_ or any(f in fl for f in ("推断", "限时", "未解", "另读法"))
                                       or any(f.startswith("格式:应写选项") or f.startswith("格式:单选") for f in fl))
    return [q for q in t if needs(ans[q]) and (named or not main_verdict(ans[q], vd.get(q)))]


def review_status(e, vs):
    """→ (复核后的风险档位, [复核说明…])。依据：发题手册实测，两次独立作答一样的题对 83%，不一样的各只对四成；
    口径里有另一种读法的题，三遍一样也照错过，所以这类题复核一致也只降到"中"。"""
    cur, risk, notes = e["answer"], e["risk"], []
    if e.get("via") == "解开后重答":
        notes.append("解开后重答")
    for v in vs or []:
        if v["verdict"] == "format" and v.get("final") == cur:
            notes.append(f"写法已改（原 {clip(v['cur'], 30)}）")
        elif v["verdict"] == "reread" and v.get("cur") == cur and v.get("suggest"):
            notes.append(f"复读建议改为 {clip(v['suggest'], 30)}")
        elif v["verdict"] == "reread" and v.get("final") == cur and v.get("cur") != cur:
            notes.append(f"复读改答（原 {clip(v['cur'], 30)}）")
    m = main_verdict(e, vs)
    if m:
        k = m["verdict"]
        if k == "agree":
            notes.append("复核一致")
            risk = "中" if "另读法" in e["flags"] or any(f.startswith("格式") for f in e["flags"]) else "低"
        elif k == "disagree":
            notes.append(f"复核不一致，另一个答案 {clip(m['other'], 30)}")
            risk = "高"
        elif k == "found":
            notes.append("第一遍没答出，复核补答")
            risk = "中" if risk == "低" else risk
        elif k == "judge":
            if m["pick"] == "cur":
                notes.append(f"裁定维持（另一个答案 {clip(m['other'], 30)}）")
                risk = "中"
            elif m["pick"] == "other":
                if m.get("final") == cur:
                    notes.append(f"裁定改答（原 {clip(m['cur'], 30)}）")
                    risk = "中"
                else:
                    notes.append(f"裁定认为该改成 {clip(m.get('judged', m['other']), 30)}，没有自动改")
                    risk = "高"
            else:
                notes.append(f"三次答案都不同：另两个 {clip(m['other'], 24)} / {clip(m.get('judged', ''), 24)}")
                risk = "高"
    return risk, notes


def judge_pick(judged, cur, other):
    """裁定会话的回答对到哪一边 → "cur" / "other" / "third"。先严格比（A.same），两边都对不上才宽松比（A.near），
    宽松比只在恰好对上一边时才算：原答案 nginx、另一个 webdevops/php-nginx:7.4、裁定答 webdevops/php-nginx:7.4，
    宽松比两边都"像"，旧写法会先对上 cur，把裁定的意思弄反。"""
    c, o = A.same(judged, cur), A.same(judged, other)
    if c or o:
        return "cur" if c else "other"  # 两边都一样（本该不会出现）时维持原答案
    c, o = A.near(judged, cur), A.near(judged, other)
    return "cur" if c and not o else "other" if o and not c else "third"  # 宽松比两边都像：说不清，留给人


def cmd_verify(a):
    run_id = pick_run(a)
    prof = load_profile(a.profile or B.load_plan(run_id).get("profile", "default"))
    rc = prof.get("run", {})
    # 没指定就用配置里的 verifier；fx go --backend X 时（verifier 没配）跟着解题的 X，不悄悄换回本机
    R = Runner(run_id, prof, a.backend or rc.get("verifier") or getattr(a, "fallback", "") or rc.get("solver", "local"), a.jobs)
    qs, plan = R.qs, R.plan
    risks = {x.strip() for x in re.split(r"[,，]", a.risk) if x.strip()}
    only = set(P.parse_ids(a.only, qs)) if a.only else None
    is_mock = R.backend.get("kind") == "mock"

    def targets():
        ans, _, vd = R.board.state()
        t = [q for q in sorted(ans, key=P.qkey) if ans[q]["risk"] in risks and (not only or q in only)]
        return ans, vd, t

    ans, vd, t = targets()
    if not t:
        print(f"运行 {run_id}：没有风险档位在（{'、'.join(sorted(risks))}）里的题要验证。")
        return
    print(f"运行 {run_id}：{len(t)} 道题在验证范围里，用后端 {R.bname}（{R.backend.get('model') or R.backend.get('kind')}）")

    # 1 写法：照规则直接改
    fmt = [(q, A.fix_format(qs[q], ans[q]["answer"], ans[q]["flags"])) for q in t]
    fmt = [(q, new) for q, new in fmt if new != ans[q]["answer"]]
    # 2 复读：口径里有另一种读法，还没复读过
    rr = [q for q in t if "另读法" in ans[q]["flags"] and not A.is_none(ans[q]["answer"])
          and not any(v["verdict"] == "reread" and ans[q]["answer"] in (v.get("cur"), v.get("final")) for v in vd.get(q, []))]
    # 3 重做：这些标记说明第一遍证据不硬；加密待解的重做也没用。--all 加 --only 是人点名重做，复核过的也再做
    named = bool(a.all and only)
    redo = redo_list(t, ans, vd, a.all, named)
    if a.dry:
        print(f"  1 写法  {len(fmt)} 题：" + "、".join(f"{q}（{clip(ans[q]['answer'], 16)} → {clip(n, 16)}）" for q, n in fmt[:12]))
        print(f"  2 复读  {len(rr)} 题：{'、'.join(rr[:30])}")
        print(f"  3 重做  {len(redo)} 题：{'、'.join(redo[:40])}（写法改过的题按改后的答案比）")
        print("  4 裁定  第 3 步里两遍答案不一样的题")
        return
    if rr or redo:
        R.preflight()

    for q, new in fmt:
        e = ans[q]
        R.board.add("verdict", qid=q, verdict="format", cur=e["answer"], final=new)
        R.record(q, e["batch"], e["ev"], {"answer": new, "basis": e["basis"], "caliber": f"材料里的原样写法：{e['answer']}。{e['caliber']}"},
                 model=e.get("model", ""), via="写法修正")
        say(f"[{now()}] 写法  {q}：{clip(e['answer'], 30)} → {clip(new, 30)}")

    if rr and is_mock:
        say(f"[{now()}] 复读  假 worker 不做这一步（{len(rr)} 题）")
    elif rr:
        from fxlib import llm
        ans, vd, _ = targets()
        for i in range(0, len(rr), 6):
            chunk = rr[i:i + 6]
            try:
                R.check_budget()
            except BudgetStop as e:
                say(f"[{now()}] 复读  ⚠ {e}，还有 {len(rr) - i} 题没复读")
                break
            u = {}
            try:
                text = llm.chat(R.backend, P.reread_messages(chunk, qs, ans), usage=u)
            except llm.LlmError as e:
                say(f"[{now()}] 复读  {'、'.join(chunk)} 没做成：{e}")
                continue
            finally:
                if u:  # 直接问模型的这一次也记账（fx board 的用量、budget 都算它）
                    R.board.add("llm_call", phase="reread", qids=chunk, backend=R.bname, **u,
                                cost=round(price_of(R.backend, u["tok_in"], u["tok_hit"], u["tok_out"]), 4))
            got = A.parse_reply(text, chunk)
            for q in chunk:
                if q not in got:
                    continue
                cur = ans[q]["answer"]
                new, _ = A.tidy_choice(qs[q], got[q]["answer"])
                keep = A.same(new, cur) or A.is_none(new)
                if keep or not a.apply_reread:
                    R.board.add("verdict", qid=q, verdict="reread", cur=cur, suggest="" if keep else new,
                                note=clip(got[q]["basis"] + " " + got[q]["caliber"], 300), by=R.bname)
                else:
                    R.board.add("verdict", qid=q, verdict="reread", cur=cur, final=new,
                                note=clip(got[q]["basis"] + " " + got[q]["caliber"], 300), by=R.bname)
                    R.record(q, ans[q]["batch"], ans[q]["ev"], {"answer": new, "basis": ans[q]["basis"],
                             "caliber": f"按题干字面改用另一种读法（原答案 {cur}）。{ans[q]['caliber']}"}, model=R.backend.get("model", ""), via="复读改答")
                say(f"[{now()}] 复读  {q}：" + ("保持" if keep else f"建议改为 {clip(new, 30)}（现在是 {clip(cur, 30)}）"))

    # 3 重做（盲测）：新会话、同样的消息，不给它看第一遍的答案
    ans, vd, t = targets()
    redo = redo_list(t, ans, vd, a.all, named)
    if redo:
        vb = P.make_batches({q: qs[q] for q in redo}, plan["routes"], plan.get("size", 8), rc.get("batch_size_multi", 6))
        for i, b in enumerate(vb, 1):
            b["id"] = f"V{i:02d}"
            b["try"] = R.next_try(b["id"])
        print(f"重做 {len(redo)} 题，{len(vb)} 批，{R.conc} 路并行")

        def vjob(job):
            got, _missing, res, text = R.ask(job, "verify")
            for q in job["qids"]:
                if q not in got:
                    continue
                cur, v = ans[q], got[q]
                common = dict(qid=q, cur=cur["answer"], other=v["answer"], other_basis=v["basis"][:800],
                              other_caliber=v["caliber"][:800], by=R.bname)
                if A.is_none(v["answer"]):
                    R.board.add("verdict", verdict="blank", **common)       # 这一遍没答出来：没有新信息
                elif A.is_none(cur["answer"]):
                    R.board.add("verdict", verdict="found", final=v["answer"], **common)
                    R.record(q, job["id"], job["ev"], v, text, res.get("model", ""), via="复核补答")
                elif A.same(v["answer"], cur["answer"]):
                    R.board.add("verdict", verdict="agree", **common)
                else:
                    R.board.add("verdict", verdict="disagree", **common)

        if not R.pool(vb, vjob):
            return False

    # 4 裁定：两遍不一样的，两边的答案和出处都给第三个会话，让它实际核对
    ans, vd, t = targets()
    dis = {}
    for q in t:
        m = main_verdict(ans[q], vd.get(q))
        if m and m["verdict"] == "disagree":
            dis[q] = m
    if dis and not a.no_judge:
        jb = P.make_batches({q: qs[q] for q in dis}, plan["routes"], max(2, plan.get("size", 8) // 2), 4)
        msgs = {}
        for i, b in enumerate(jb, 1):
            b["id"] = f"J{i:02d}"
            b["try"] = R.next_try(b["id"])
            b["limit"] = P.limit_for(len(b["qids"])) + 2  # 要打开两边的出处，多给两分钟
            pairs = {}
            for q in b["qids"]:
                mine = {"answer": ans[q]["answer"], "basis": ans[q]["basis"], "caliber": ans[q]["caliber"]}
                other = {"answer": dis[q]["other"], "basis": dis[q].get("other_basis", ""), "caliber": dis[q].get("other_caliber", "")}
                swap = (sum(ord(c) for c in q) + len(mine["answer"])) % 2  # 甲乙顺序打乱，不让它猜哪个是原答案
                pairs[q] = (other, mine) if swap else (mine, other)
            msgs[b["id"]] = P.judge_message(b, qs, R.ev_src, pairs, plan.get("aliases"), note=BLIND_NOTE)
        print(f"裁定 {len(dis)} 题，{len(jb)} 批")

        def jjob(job):
            got, _missing, res, text = R.ask(job, "judge", message=msgs[job["id"]])
            for q in job["qids"]:
                if q not in got:
                    continue
                cur, d, j = ans[q], dis[q], got[q]
                pick = judge_pick(j["answer"], cur["answer"], d["other"])
                change = pick == "other" and not a.no_apply
                R.board.add("verdict", qid=q, verdict="judge", cur=cur["answer"], other=d["other"], judged=j["answer"], pick=pick,
                            final=j["answer"] if change else cur["answer"], note=clip(j["caliber"], 300), by=R.bname)
                if change:
                    R.record(q, job["id"], job["ev"], {"answer": j["answer"], "basis": j["basis"],
                             "caliber": f"{j['caliber']}（复核裁定；原答案 {cur['answer']}）"}, text, res.get("model", ""), via="裁定改答")

        if not R.pool(jb, jjob):
            return False
    if not getattr(a, "quiet", False):
        print()
        cmd_board(argparse.Namespace(run=run_id, all=False))


# ---------------------------------------------------------------- clue / wake
def cmd_clue(a):
    run_id = pick_run(a)
    plan = B.load_plan(run_id)
    qs = P.load_paper(plan.get("paper") or None)
    board = B.Board(run_id)
    if a.act == "add":
        if not a.value.strip():
            raise SystemExit('写成：fx clue add --value "<口令或密钥，照原样>" [--what "<是什么的口令>"] [--where "<出处>"]')
        board.add("clue", src="人工", what=a.what, value=a.value.strip(), where=a.where)
        print(f"已记下 {C.clue_id(a.value)}。fx wake 会把它带给卡在口令上的题。")
        return
    if a.act == "rm":
        if not a.target:
            raise SystemExit("写成：fx clue rm <线索号>（fx clue 列出来的 c 开头那一列）")
        board.add("clue_rm", id=a.target.strip())
        print(f"已去掉 {a.target}。")
        return
    ans, _, _ = board.state()
    nd, holds = C.needs(board, plan, qs, ans)
    hv = C.haves(board, qs, ans)
    wk = C.wake_plan(board, plan, qs, ans)
    sc = lambda ids: sum(qs[q]["score"] for q in ids if q in qs)  # noqa: E731
    print(f"运行 {run_id} 的线索板：卡住 {len(nd)} 题 {sc(nd):g} 分，到手的口令、密钥 {len(hv)} 条")
    op = [(h, [q for q in h.get("qids", []) if q in nd]) for h in holds if h.get("status") != "done"]
    live = sorted((x for x in op if x[1]), key=lambda x: -sc(x[1]))
    if live:
        print(f"\n等人工 {len(live)} 项（卡住分值高的在前）。解开一项就：python tools/wp.py hold --done H-xx --note \"<内容在哪 / 口令是什么>\"，再 fx wake")
        for h, bq in live:
            print(f"  {h['id']}［{h.get('kind') or '加密'}］{clip(h.get('obj', ''), 110)}" + ("  ← fx 代登" if h.get("by") == "fx" else ""))
            print(f"      卡住第 {'、'.join(bq)} 题（{len(bq)} 题 {sc(bq):g} 分）；线索：{clip(h.get('clue') or '（没找到）', 200)}")
    dn = [(h, [q for q in h.get("qids", []) if q in wk and h in wk[q]["done"]]) for h in holds if h.get("status") == "done"]
    dn = [x for x in dn if x[1]]
    if dn:
        print("\n已解开、还没重发：")
        for h, bq in dn:
            print(f"  {h['id']} → 第 {'、'.join(bq)} 题：{clip(h.get('note') or '（没写内容在哪）', 120)}")
    vv = {}
    for q in sorted(wk, key=P.qkey):
        for v in wk[q]["done"]:
            if v.get("src") == "vol":
                vv.setdefault(v["id"], (v, []))[1].append(q)
    if vv:
        print("\n加密卷解开了、答的时候它还锁着的题（还没重发）：")
        for vid, (v, bq) in vv.items():
            print(f"  {vid}  {clip(v['obj'], 90)} → 第 {'、'.join(bq)} 题")
    loose = [q for q in sorted(nd, key=P.qkey) if not nd[q]["holds"]]
    if loose:
        no_obj = C.no_obj_now(board, ans)
        print(f"\n卡在口令上、没登记等人工的题：{'、'.join(loose)}")
        for q in loose[:12]:
            e = ans.get(q) or {}
            print(f"  {q:>6}  {clip(e.get('answer', ''), 30)}｜{clip(e.get('caliber', ''), 90)}"
                  + (f"｜pi 说没有加密对象：{clip(no_obj[q], 50)}" if q in no_obj else ""))
    idle = [h for h, bq in op if not bq]
    if idle:
        print("\n登记过、但关联的题这次运行里已经有实在的答案（不用管）：" + "、".join(f"{h['id']}（第 {'、'.join(q for q in h.get('qids', []) if q in plan['routes'])} 题）" for h in idle))
    if hv:
        print(f"\n到手的口令、密钥 {len(hv)} 条（去掉某条：fx clue rm 线索号；加一条：fx clue add --value …）：")
        for c in hv:
            print(f"  {c['id']}  {clip(c['value'], 60)}  ← {c['what'] or '用途没写'}" + (f"（{clip(c['where'], 70)}）" if c["where"] else ""))
    if wk:
        print(f"\nfx wake 现在会重发 {len(wk)} 道题：{'、'.join(sorted(wk, key=P.qkey))}")
    elif nd:
        print("\n现在没有新线索可以带给卡住的题（同一条线索对同一道题只给一次）。")


def cmd_wake(a):
    run_id = pick_run(a)
    prof = load_profile(a.profile or B.load_plan(run_id).get("profile", "default"))
    rc = prof.get("run", {})
    R = Runner(run_id, prof, a.backend or rc.get("solver", "local"), a.jobs, blind=getattr(a, "blind", False))
    ans, _, _ = R.board.state()
    only = set(P.parse_ids(a.only, R.qs)) if a.only else set()
    wk = C.wake_plan(R.board, R.plan, R.qs, ans, only=only)
    if only:
        wk = {q: v for q, v in wk.items() if q in only}
        for q in sorted(only - set(wk), key=P.qkey):
            e = ans.get(q)
            redo = (f"fx approve --only {q}（答案运行起来才有：脱壳 / 跑样本 / 仿真）"
                    if C.RUNTIME_Q_RE.search(R.qs.get(q, {}).get("text", "")) else
                    f"fx verify --run {run_id} --risk 低,中,高 --only {q} --all（独立重做，和现在的答案不一样就裁定）")
            why = ("不在这次运行的路由里" if q not in R.plan["routes"] else
                   f"已经有答案（{clip(e['answer'], 30)}），wake 只重发没答出来的；要重做用 {redo}" if e else "没有回答记录")
            print(f"  第 {q} 题不发：{why}")
    if not wk:
        print(f"运行 {run_id}：没有可以重发的题（卡住的题没有新线索，也没有新解开的等人工项、加密卷）。fx clue 看线索板。")
        return True
    wb = P.make_batches({q: R.qs[q] for q in wk}, R.plan["routes"], R.plan.get("size", 8), rc.get("batch_size_multi", 6))
    notes = {}
    for i, b in enumerate(wb, 1):
        b["id"] = f"W{i:02d}"
        b["try"] = R.next_try(b["id"])
        b["limit"] = P.limit_for(len(b["qids"])) + 2  # 要先把解开的东西打开，多给两分钟
        notes[b["id"]] = C.wake_note(b["qids"], wk, ans)
    print(f"运行 {run_id}：重发 {len(wk)} 道卡住的题，{len(wb)} 批，后端 {R.bname}，{R.conc} 路并行")
    if a.dry:
        for b in wb:
            print(f"  {b['id']}  {'+'.join(b['ev']):<14} {'、'.join(b['qids'])}")
        print("\n—— 第一条消息 ——\n" + P.build_message(wb[0], R.qs, R.ev_src, R.plan.get("aliases"), note=notes[wb[0]["id"]]))
        return True
    R.preflight()

    def wjob(job):
        got, _missing, res, text = R.ask(job, "wake", note=notes[job["id"]])
        if not res["ok"]:
            return  # 没拿到回答：不算给过，下次 fx wake 还会发
        R.board.add("wake", batch=job["id"], qids=job["qids"],
                    offered={q: [h["id"] for h in wk[q]["done"]] + [c["id"] for c in wk[q]["clues"]] for q in job["qids"]})
        for q in job["qids"]:
            r = got.get(q)
            if not r:
                continue
            if ans.get(q) and (A.is_none(r["answer"]) or C.NEED_RE.search(r["answer"] + " " + r["caliber"])):
                say(f"[{now()}] {q} 还是没解开，原来的回答不动")
                continue
            R.record(q, job["id"], job["ev"], r, text, res.get("model", ""), via="解开后重答")
            say(f"[{now()}] {q} 解开后重答：{clip(r['answer'], 40)}")

    return R.pool(wb, wjob)


# ---------------------------------------------------------------- 动态操作审批
def cmd_approvals(a):
    """列出要人批准动态操作（脱壳 / 运行样本 / 仿真）才能接着做的题，按检材和操作分组。"""
    run_id = pick_run(a)
    plan = B.load_plan(run_id)
    qs = P.load_paper(plan.get("paper") or None)
    board = B.Board(run_id)
    ans, _, _ = board.state()
    ap = C.approvals(ans, qs, C.approved_before(board), C.prog_questions(plan["routes"], P.evidence()))
    if not ap:
        print(f"运行 {run_id}：没有要批准动态操作的题。")
        return
    from collections import defaultdict
    g = defaultdict(list)
    for q in sorted(ap, key=P.qkey):
        ev = "+".join(plan["routes"].get(q, {}).get("ev", []) or ["?"])
        g[(ev, ap[q])].append(q)
    tot = sum(qs.get(q, {}).get("score", 1) for q in ap)
    print(f"运行 {run_id}：{len(ap)} 题要人批准动态操作才能接着做（{tot:g} 分，pi 不会自己做）：")
    for (ev, kind), qq in g.items():
        sc = sum(qs.get(q, {}).get("score", 1) for q in qq)
        print(f"  [{kind}] {ev}：{'、'.join(qq)}（{sc:g} 分）")
    print("\n批准：`fx approve --only <题号…>`（或 `--all`）。先确认雷电APP智能分析（脱壳 / APK 动态）或火眼仿真 / VMware（exe / 虚拟机）开着；"
          "pi 会在批准的范围内脱壳 / 跑样本 / 仿真，再按结果作答。只在副本 / 沙箱里做，原件只读。")


def cmd_approve(a):
    """批准动态操作后重发这些题：消息里带用户的同意，pi 可以脱壳 / 跑样本 / 仿真（user_approved / --user-approved），再按结果作答。"""
    run_id = pick_run(a)
    prof = load_profile(a.profile or B.load_plan(run_id).get("profile", "default"))
    rc = prof.get("run", {})
    R = Runner(run_id, prof, a.backend or rc.get("solver", "local"), a.jobs, blind=getattr(a, "blind", False))
    ans, _, _ = R.board.state()
    ap = C.approvals(ans, R.qs, C.approved_before(R.board), C.prog_questions(R.plan["routes"], R.ev_src))
    if a.only:
        only = set(P.parse_ids(a.only, R.qs))
        extra = {q: C.runtime_kind(R.qs[q].get("text", "")) for q in sorted(only, key=P.qkey) if q not in ap and q in R.qs}
        ap = {q: k for q, k in ap.items() if q in only}
        if extra:  # 人点名批准的题，自动清单里没有（已经做过一次动态操作、或口径里没写）也照批
            ap.update(extra)
            print(f"  （{'、'.join(extra)} 不在自动清单里，按点名的题号一起批准）")
    if not ap:
        print(f"运行 {run_id}：没有要批准动态操作的题（approvals 为空；fx approvals 看）。")
        return True
    # 同一块检材上其它没答出来的题，这一次脱壳 / 跑样本也能顺带答（一次动态操作服务整块检材），一起带上
    routes = R.plan["routes"]
    kind_by_ev = {}
    for q, k in ap.items():
        for ev in routes.get(q, {}).get("ev", []):
            kind_by_ev.setdefault(ev, k)
    added = []
    for q, e in ans.items():
        if q in ap or not A.is_none(e.get("answer", "")):
            continue
        hit = [ev for ev in routes.get(q, {}).get("ev", []) if ev in kind_by_ev]
        if hit:
            ap[q] = kind_by_ev[hit[0]]
            added.append(q)
    print(f"运行 {run_id}：批准 {len(ap)} 题做动态操作：" + "、".join(f"{q}（{ap[q]}）" for q in sorted(ap, key=P.qkey)))
    if added:
        print(f"  （其中 {len(added)} 题是同检材顺带带上的：{'、'.join(sorted(added, key=P.qkey))}）")
    print("  先确认雷电APP智能分析（脱壳 / APK 动态）或火眼仿真 / VMware（exe / 虚拟机）已经打开，否则 pi 会卡在那一步。")
    wb = P.make_batches({q: R.qs[q] for q in ap}, R.plan["routes"], R.plan.get("size", 8), rc.get("batch_size_multi", 6))
    notes = {}
    for i, b in enumerate(wb, 1):
        b["id"] = f"A{i:02d}"
        b["try"] = R.next_try(b["id"])
        b["limit"] = P.limit_for(len(b["qids"])) + 6  # 动态操作慢（起虚拟机、脱壳），多给时间
        notes[b["id"]] = C.approve_note(b["qids"], ap, R.plan["routes"])
    print(f"重发 {len(ap)} 题，{len(wb)} 批，后端 {R.bname}，{R.conc} 路并行")
    if a.dry:
        for b in wb:
            print(f"  {b['id']}  {'+'.join(b['ev']):<14} {'、'.join(b['qids'])}  限时 {b['limit']:g}")
        print("\n—— 第一条消息 ——\n" + P.build_message(wb[0], R.qs, R.ev_src, R.plan.get("aliases"), note=notes[wb[0]["id"]]))
        return True
    # 守卫靠这个环境变量认出“这是 fx approve 批准过的会话”，放行 emu.py 的动态操作（题干带“？”会误触措辞匹配，所以用环境变量）
    os.environ["FX_DYNOP_APPROVED"] = "1"
    R.preflight()

    def ajob(job):
        got, _missing, res, text = R.ask(job, "approve", note=notes[job["id"]])
        if not res["ok"]:
            return
        R.board.add("approve", batch=job["id"], qids=job["qids"], kinds={q: ap[q] for q in job["qids"]})
        for q in job["qids"]:
            r = got.get(q)
            if not r:
                continue
            if ans.get(q) and (A.is_none(r["answer"]) or C.NEED_RE.search(r["answer"] + " " + r["caliber"])):
                say(f"[{now()}] {q} 动态操作后还是没答出来，原来的不动")
                continue
            R.record(q, job["id"], job["ev"], r, text, res.get("model", ""), via="批准后做")
            say(f"[{now()}] {q} 批准后做：{clip(r['answer'], 40)}")

    return R.pool(wb, ajob)


# ---------------------------------------------------------------- export / submit
def final_rows(run_id):
    """这次运行每道已答题的最终状态 → (plan, qs, board, [(题号, 答案事件, 复核后的档位, [复核说明…])…])。"""
    plan = B.load_plan(run_id)
    qs = P.load_paper(plan.get("paper") or None)
    board = B.Board(run_id)
    ans, _, vd = board.state()
    rows = []
    for q in sorted(plan["routes"], key=P.qkey):
        e = ans.get(q)
        if e:
            risk, notes = review_status(e, vd.get(q))
            rows.append((q, e, risk, notes))
    return plan, qs, board, rows


def cmd_export(a):
    run_id = pick_run(a)
    plan, qs, board, rows = final_rows(run_id)
    risks = {x.strip() for x in re.split(r"[,，]", a.risk) if x.strip()} if a.risk else None
    use = [r for r in rows if (not risks or r[2] in risks) and (a.blank or not A.is_none(r[1]["answer"]))]
    path = a.out or os.path.join(board.dir, "答案." + a.fmt)
    if a.fmt == "json":
        body = json.dumps({q: e["answer"] for q, e, _, _ in use}, ensure_ascii=False, indent=1) + "\n"
    elif a.fmt == "csv":
        import csv
        import io
        buf = io.StringIO()
        w = csv.writer(buf, lineterminator="\n")
        w.writerow(["题号", "答案", "档位", "检材", "复核", "口径"])
        for q, e, risk, notes in use:
            w.writerow([q, e["answer"], risk, "+".join(e["ev"]), "；".join(notes), " ".join(e["caliber"].split())])
        body = buf.getvalue()
    else:  # 每行"题号.答案"
        body = "".join(f"{q}.{' '.join(e['answer'].split())}\n" for q, e, _, _ in use)
    with open(path, "w", encoding="utf-8-sig" if a.fmt == "csv" else "utf-8", newline="\n") as f:
        f.write(body)
    left = [q for q in sorted(plan["routes"], key=P.qkey) if plan["routes"][q]["ev"] and q not in {r[0] for r in use}]
    print(f"运行 {run_id}：导出 {len(use)} 题 → {os.path.relpath(path, P.ROOT) if path.startswith(P.ROOT) else path}")
    if left:
        print(f"没导出的 {len(left)} 题（没答出、没发，或不在选的档位里）：{'、'.join(left[:40])}{'…' if len(left) > 40 else ''}")


def cmd_submit(a):
    """把答案交给比赛平台。平台各不相同，所以 fx 只管"交哪些、交没交过、结果记下来"，怎么交由配置里的一条命令决定。"""
    import subprocess
    run_id = pick_run(a)
    prof = load_profile(a.profile or B.load_plan(run_id).get("profile", "default"))
    sc = prof.get("submit") or {}
    plan, qs, board, rows = final_rows(run_id)
    risks = {x.strip() for x in re.split(r"[,，]", a.risk) if x.strip()} if a.risk else set(sc.get("risk") or ["低", "中"])
    only = set(P.parse_ids(a.only, qs)) if a.only else None
    last = {}
    for e in board.events():
        if e.get("kind") == "submit" and e.get("ok"):
            last[e["qid"]] = e
    resub = a.resubmit or bool(sc.get("resubmit"))
    todo, changed, held, blank = [], [], [], []
    for q, e, risk, _notes in rows:
        if only and q not in only:
            continue
        if q in last and last[q]["answer"] == e["answer"]:
            continue  # 这个答案已经交上了
        if A.is_none(e["answer"]):
            blank.append(q)
        elif risk not in risks:
            held.append(q)
        elif q not in last:
            todo.append((q, e, risk))
        else:
            (todo if resub else changed).append((q, e, risk))
    print(f"运行 {run_id}：要交 {len(todo)} 题（档位 {'、'.join(sorted(risks, key=RISK_ORDER.get))}），已经交过 {len(last)} 题")
    if held:
        print(f"  档位不在范围里、先不交 {len(held)} 题：{'、'.join(held[:30])}{'…' if len(held) > 30 else ''}（人看过以后：fx submit --risk 高 --only 题号）")
    if blank:
        print(f"  没答出来、不交 {len(blank)} 题：{'、'.join(blank[:30])}{'…' if len(blank) > 30 else ''}")
    if changed:
        print(f"  交过以后答案又变了 {len(changed)} 题：" + "、".join(f"{q}（{clip(last[q]['answer'], 16)} → {clip(e['answer'], 16)}）" for q, e, _ in changed[:12])
              + "。平台允许改答案才重交：fx submit --resubmit")
    cmd_t = sc.get("command")
    if a.dry or not todo or sc.get("kind") != "command" or not cmd_t:
        for q, e, risk in todo[:60]:
            print(f"  {q:>6} [{risk}] {clip(e['answer'], 70)}")
        if not a.dry and todo:
            print("\n还没配怎么交：在配置（harness/profiles/*.toml）里写 [submit] 一节，例子在 default.toml 末尾和 harness/submit_example.py。"
                  "\n没有提交接口的比赛：fx export 导出“题号.答案”，照着抄。")
        return
    fails = 0
    for q, e, risk in todo:
        vals = {"{qid}": q, "{answer}": e["answer"], "{run}": run_id, "{kind}": qs[q]["kind"], "{score}": f"{qs[q]['score']:g}"}
        cmd = []
        for x in cmd_t:
            x = str(x)
            for k, v in vals.items():
                x = x.replace(k, v)
            cmd.append(x)
        if cmd[0].lower() in ("python", "python3", "python.exe"):
            cmd[0] = sys.executable
        env = dict(os.environ, FX_QID=q, FX_ANSWER=e["answer"], FX_RUN=run_id, FX_KIND=qs[q]["kind"], PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
        try:
            r = subprocess.run(cmd, cwd=P.ROOT, env=env, capture_output=True, timeout=float(sc.get("timeout", 60)))
            out = (r.stdout + b"\n" + r.stderr).decode("utf-8", "replace").strip()
            ok, code = r.returncode == 0, r.returncode
        except (OSError, subprocess.TimeoutExpired) as err:
            out, ok, code = f"{type(err).__name__}: {err}", False, -1
        board.add("submit", qid=q, answer=e["answer"], risk=risk, ok=ok, code=code, out=clip(out, 300))
        say(f"[{now()}] 交 {q:>6} {'✓' if ok else '✗'}  {clip(e['answer'], 40)}" + (f"  ← {clip(out, 100)}" if out and (not ok or a.verbose) else ""))
        fails = 0 if ok else fails + 1
        if fails >= 3:
            print("连续 3 题没交上，先停下：看上面的报错，修好提交脚本再跑 fx submit（交成功的不会重交）。")
            break
        if sc.get("interval"):
            time.sleep(float(sc["interval"]))


# ---------------------------------------------------------------- go
def cmd_go(a):
    """一条命令走完：答题 → 把线索带给卡住的题 → 验证 →（要求了才）提交 → 总表。"""
    run_id = pick_run(a)
    ns = lambda **kw: argparse.Namespace(run=run_id, profile=a.profile, jobs=a.jobs, **kw)  # noqa: E731
    print(f"══ 1/3 答题（运行 {run_id}）")
    if cmd_run(ns(backend=a.backend, only="", redo=False, dry=False, full=False, blind=a.blind, quiet=True)) is False:
        return
    print("\n══ 2/3 把到手的线索带给卡住的题")
    if cmd_wake(ns(backend=a.backend, only="", dry=False, blind=a.blind)) is False:
        return
    if not a.no_verify:
        print("\n══ 3/3 验证高、中风险的题")
        if cmd_verify(ns(backend=a.verify_backend, fallback=a.backend, risk="高,中", only="", dry=False, all=False, apply_reread=False,
                         no_judge=False, no_apply=False, quiet=True)) is False:
            return
    if a.submit:
        print("\n══ 提交")
        cmd_submit(ns(risk="", only="", dry=False, resubmit=False, verbose=False))
    print()
    cmd_board(argparse.Namespace(run=run_id, all=False))


# ---------------------------------------------------------------- board
def cmd_board(a):
    run_id = pick_run(a)
    plan = B.load_plan(run_id)
    qs = P.load_paper(plan.get("paper") or None)
    board = B.Board(run_id)
    ans, _, vd = board.state()
    routes = plan["routes"]
    rows, md = [], [f"# 运行 {run_id} 的答案（{time.strftime('%Y-%m-%d %H:%M')}）", "",
                    "风险档位先按口径里的用词分（发题手册第六节实测：低 81% 对，中 63%，高 33%），复核过的按复核结论调整。高的先自己读一遍题干再抄。", "",
                    "| 题号 | 检材 | 答案 | 档位 | 标记 | 复核 | 口径 |", "|---|---|---|---|---|---|---|"]
    cnt = {"低": 0, "中": 0, "高": 0}
    todo, lost = [], []
    for q in sorted(routes, key=P.qkey):
        if not routes[q]["ev"]:
            lost.append(q)
            continue
        e = ans.get(q)
        if not e:
            todo.append(q)
            continue
        risk, notes = review_status(e, vd.get(q))
        cnt[risk] += 1
        rows.append((q, e, risk, notes))
        cell = lambda s: str(s).replace("|", "¦").replace("\n", " ")  # noqa: E731
        md.append(f"| {q} | {'+'.join(e['ev'])} | {cell(e['answer'])} | {risk} | {'、'.join(e['flags'])} | {cell('；'.join(notes))} | {cell(clip(e['caliber'], 200))} |")
    with open(os.path.join(board.dir, "answers.md"), "w", encoding="utf-8-sig", newline="\n") as f:
        f.write("\n".join(md) + "\n")

    if getattr(a, "all", False):
        for q, e, risk, notes in rows:
            print(f"{q:>6}  {risk}  {clip(e['answer'], 46):<46}  {'、'.join(e['flags'] + notes)}")
        print()
    n_rev = sum(1 for q, e, _, _ in rows if main_verdict(e, vd.get(q)))
    print(f"运行 {run_id}：共 {len(routes)} 题")
    print(f"├─ 已答 {len(rows)} 题：低风险 {cnt['低']}，中 {cnt['中']}，高 {cnt['高']}" + (f"（其中 {n_rev} 题重做复核过）" if n_rev else ""))
    print(f"├─ 发了没答出来 / 还没发 {len(todo)} 题" + (f"：{'、'.join(todo[:20])}{'…' if len(todo) > 20 else ''}" if todo else ""))
    print(f"└─ 没认出检材、没发 {len(lost)} 题" + (f"：{'、'.join(lost[:20])}{'…' if len(lost) > 20 else ''}" if lost else ""))
    evs = board.events()
    us = usage_of(evs)
    if us.get("合计", {}).get("n"):
        per = [f"{b}：{usage_line(u)}" for b, u in us.items() if b != "合计"]
        print("用量（含追问、验证）：" + (per[0] if len(per) == 1 else "；".join(per) + f"；合计 ¥{us['合计']['cost']:.2f}"))
    env = next((e for e in reversed(evs) if e.get("kind") == "env"), None)
    warn = [it for it in (env or {}).get("items") or [] if it.get("level") == E.WARN]
    if warn:
        hit = E.affected(warn, routes, ans, A.is_none)
        print(f"开跑时（{str(env.get('t', ''))[5:16]}）环境缺 {len(warn)} 项：" + "；".join(it.get("short") or clip(it.get("msg", ""), 24) for it in warn)
              + (f"。这些检材上没答出来的 {len(hit)} 题可能受影响：{'、'.join(hit[:20])}{'…' if len(hit) > 20 else ''}" if hit else "")
              + "（fx check 看现在的情况和怎么补）")
    nd, holds = C.needs(board, plan, qs, ans)
    wk = C.wake_plan(board, plan, qs, ans)
    if nd:
        live = [h for h in holds if h.get("status") != "done" and any(q in nd for q in h.get("qids", []))]
        n_fx = sum(1 for h in live if h.get("by") == "fx")
        wn = [q for q in wk if q in nd]
        print(f"卡住 {len(nd)} 题 {sum(qs[q]['score'] for q in nd if q in qs):g} 分（要口令、内容没打开；等人工 {len(live)} 项"
              + (f"，其中 fx 代登 {n_fx} 项" if n_fx else "") + "）：fx clue 看线索板"
              + (f"；其中 {len(wn)} 题有新线索，fx wake 重发" if wn else ""))
        no_obj = C.no_obj_now(board, ans)
        loose = [q for q in sorted(nd, key=P.qkey) if not nd[q]["holds"] and q not in no_obj]
        if loose:
            print(f"  ⚠ 卡在加密上、等人工里没有的 {len(loose)} 题：{'、'.join(loose)}（fx clue 看各题的回答，"
                  "确实卡在加密对象上的用 wp.py hold 登记）")
    vq = sorted((q for q in wk if q not in nd), key=P.qkey)
    if vq:
        print(f"没答出来、答的时候检材上的加密卷还锁着、现在解开了的 {len(vq)} 题 {sum(qs[q]['score'] for q in vq if q in qs):g} 分："
              f"{'、'.join(vq)}（fx wake 重发）")
    ap = C.approvals(ans, qs, C.approved_before(board), C.prog_questions(plan["routes"], P.evidence()))
    if ap:
        print(f"要人批准动态操作才能接着做 {len(ap)} 题 {sum(qs[q]['score'] for q in ap if q in qs):g} 分（pi 不会自己做，人来定做不做）："
              + "、".join(f"{q}（{ap[q]}）" for q in sorted(ap, key=P.qkey)))
    review = sorted((x for x in rows if x[2] != "低"),
                    key=lambda x: (RISK_ORDER[x[2]], -qs.get(x[0], {}).get("score", 1), P.qkey(x[0])))
    if review:
        print("\n最该人工复核的（高风险在前，分值高的在前）：")
        for q, e, risk, notes in review[:30]:
            why = "、".join(e["flags"] + notes) or "复核后仍需看一眼"
            print(f"  {q:>6} [{risk}] {qs.get(q, {}).get('score', 1):g} 分  {clip(e['answer'], 30)}  ← {why}：{clip(e['caliber'], 60)}")
        if len(review) > 30:
            print(f"  … 还有 {len(review) - 30} 道，全表在 answers.md")
    print(f"\n抄答案用的全表：{os.path.relpath(os.path.join(board.dir, 'answers.md'), P.ROOT)}（fx board --all 在这里打印）")


# ---------------------------------------------------------------- grade
def cmd_grade(a):
    run_id = pick_run(a)
    plan = B.load_plan(run_id)
    qs = P.load_paper(plan.get("paper") or None)
    key = A.load_key(a.key)
    board = B.Board(run_id)
    ans, batches, vd = board.state()
    in_plan = [q for q in sorted(plan["routes"], key=P.qkey) if q in key]
    if not in_plan:
        raise SystemExit(f"标准答案里的题号和这次运行对不上（标准答案 {len(key)} 题，认法：每行“题号 + 分隔符 + 答案”，或 JSON）")
    full = sum(qs[q]["score"] for q in in_plan)
    got = sent = form_sc = 0.0
    by_risk, by_ev, by_rev, wrong, form = {}, {}, {}, [], []
    names = {"agree": "复核一致", "disagree": "复核不一致、没裁定", "found": "复核补答", "blank": "复核没答出"}
    for q in in_plan:
        e = ans.get(q)
        if not e:
            continue
        sc = qs[q]["score"]
        verdict = A.correct(e["answer"], key[q])
        ok = verdict == "对"
        sent += sc
        got += sc if ok else 0
        r = by_risk.setdefault(e["risk"], [0, 0])
        r[0] += 1
        r[1] += ok
        v = by_ev.setdefault("+".join(e["ev"]), [0.0, 0.0])
        v[0] += sc
        v[1] += sc if ok else 0
        m = main_verdict(e, vd.get(q))
        if m:
            label = names.get(m["verdict"]) or {"cur": "裁定维持", "other": "裁定改答", "third": "三次都不同"}[m["pick"]]
            x = by_rev.setdefault(label, [0, 0])
            x[0] += 1
            x[1] += ok
        if verdict == "写法不同":
            form.append((q, e, key[q]))
            form_sc += sc
        elif not ok:
            wrong.append((q, e, key[q]))
    # 第一遍（解题时、没经过验证和重发）的答案 → 看验证、重发这几步到底改对了几题、改错了几题
    first = {}
    for ev in board.events():
        if ev.get("kind") == "answer" and not ev.get("via") and ev.get("qid") not in first:
            first[ev["qid"]] = ev["answer"]
    got1 = sum(qs[q]["score"] for q in in_plan if q in first and A.correct(first[q], key[q]) == "对")
    changed = [q for q in in_plan if q in ans and ans[q]["answer"] != first.get(q, ans[q]["answer"])]
    added = [q for q in in_plan if q in ans and q not in first]  # 第一遍没答出、后来补上的
    fixed = [q for q in changed if A.correct(first[q], key[q]) != "对" and A.correct(ans[q]["answer"], key[q]) == "对"]
    broke = [q for q in changed if A.correct(first[q], key[q]) == "对" and A.correct(ans[q]["answer"], key[q]) != "对"]
    ev_all = [e for e in board.events() if e.get("kind") in ("batch_start", "batch_end")]
    wall = 0.0
    if ev_all:
        t = [time.mktime(time.strptime(e["t"], "%Y-%m-%d %H:%M:%S")) for e in ev_all]
        wall = (max(t) - min(t)) / 60
    work = sum(b.get("mins", 0) for b in batches.values())
    n_ans = sum(1 for q in in_plan if q in ans)
    print(f"运行 {run_id} 判分（标准答案 {len(key)} 题，其中这次计划里有 {len(in_plan)} 题）")
    print(f"得分 {got:g} / 已答题的分值 {sent:g} / 计划内满分 {full:g}；已答 {n_ans} 题，没答 {len(in_plan) - n_ans} 题"
          + (f"\n另有 {len(form)} 题 {form_sc:g} 分值对了但写法和标准答案不同（没算进得分：平台按字面判多半是错）" if form else ""))
    if changed or added:
        add_ok = sum(1 for q in added if A.correct(ans[q]["answer"], key[q]) == "对")
        print(f"第一遍得分 {got1:g} → 最终 {got:g}：验证、重发改了 {len(changed)} 题的答案（改对 {len(fixed)}、改错 {len(broke)}、"
              f"错改成另一个错 {len(changed) - len(fixed) - len(broke)}）" + (f"，补答 {len(added)} 题（对 {add_ok}）" if added else "")
              + (f"\n  改对：{'、'.join(fixed)}" if fixed else "") + (f"\n  改错：{'、'.join(broke)}" if broke else ""))
    print(f"用时：墙上时间约 {wall:.1f} 分钟（含中断间隔），各批合计 {work:.1f} 分钟"
          + (f"，平均每题 {work / n_ans:.2f} 分钟" if n_ans else ""))
    us = usage_of(board.events())
    if us.get("合计", {}).get("n"):
        print("用量：" + "；".join(f"{b} {usage_line(u)}" for b, u in us.items() if b != "合计")
              + (f"；每得 1 分约 ¥{us['合计']['cost'] / got:.2f}" if us["合计"]["cost"] and got else ""))
    print("各风险档位（第一遍按口径用词分的；括号里是发题手册的实测参考）：")
    for r in ("低", "中", "高"):
        if r in by_risk:
            n, c = by_risk[r]
            print(f"  {r}：{n} 题，对 {c} 题，{c / n:.0%}（参考 {A.PRIOR[r]:.0%}）")
    if by_rev:
        print("各种复核结论（看验证这一步值不值）：")
        for label, (n, c) in sorted(by_rev.items()):
            print(f"  {label}：{n} 题，对 {c} 题，{c / n:.0%}")
    print("各检材：")
    for e, (s, g) in sorted(by_ev.items()):
        print(f"  {e}：{g:g} / {s:g}")
    if form:
        print(f"写法不同的 {len(form)} 题：")
        for q, e, k in form:
            print(f"  {q:>6} [{e['risk']}] 答 {clip(e['answer'], 34)} ｜ 标准 {clip(k, 34)}" + (f" ｜ {'、'.join(e['flags'])}" if e["flags"] else ""))
    if wrong:
        print(f"答错的 {len(wrong)} 题：")
        for q, e, k in wrong:
            print(f"  {q:>6} [{e['risk']}] 答 {clip(e['answer'], 34)} ｜ 标准 {clip(k, 34)}" + (f" ｜ {'、'.join(e['flags'])}" if e["flags"] else ""))
    with open(os.path.join(board.dir, "grade.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump({"key": os.path.abspath(a.key), "got": got, "got_first": got1, "fixed": fixed, "broke": broke,
                   "sent": sent, "full": full, "answered": n_ans,
                   "wall_min": round(wall, 1), "work_min": round(work, 1), "usage": us,
                   "by_risk": by_risk, "by_ev": by_ev, "by_review": by_rev,
                   "wrong": [q for q, _, _ in wrong], "form": [q for q, _, _ in form]}, f, ensure_ascii=False, indent=1)


def cmd_runs(_a):
    for r in B.list_runs():
        plan = B.load_plan(r)
        bd = B.Board(r)
        ans, _, vd = bd.state()
        cost = usage_of(bd.events()).get("合计", {}).get("cost", 0)
        print(f"{r}  题 {len(plan['routes'])}  批 {len(plan['batches'])}  已答 {len(ans)}  复核过 {len(vd)}"
              + (f"  花费约 ¥{cost:.2f}" if cost else "") + f"  题目 {plan.get('paper') or 'case/题目.md'}")


def main():
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    ap = argparse.ArgumentParser(prog="fx", description="取证答题编排（说明见 harness/fx.py 开头）")
    sub = ap.add_subparsers(dest="cmd")
    p = sub.add_parser("plan", help="题目 → 检材 → 分批")
    p.add_argument("--run", default="")
    p.add_argument("--paper", default="")
    p.add_argument("--profile", default="default")
    p.add_argument("--alias", action="append")
    p.add_argument("--assign", action="append")
    p.add_argument("--only", default="")
    p.add_argument("--size", type=int, default=0)
    p.set_defaults(fn=cmd_plan)
    p = sub.add_parser("check", help="开跑前看环境（只读）：模型、超级取证大师、火眼、加密卷、检材原件")
    p.add_argument("--profile", default="")
    p.add_argument("--backend", default="", help="查哪个后端（默认配置里的 solver 和 verifier）")
    p.set_defaults(fn=cmd_check)
    p = sub.add_parser("run", help="按计划答题")
    p.add_argument("--run", default="")
    p.add_argument("--profile", default="")
    p.add_argument("--backend", default="")
    p.add_argument("-j", "--jobs", type=int, default=0)
    p.add_argument("--only", default="")
    p.add_argument("--redo", action="store_true")
    p.add_argument("--dry", action="store_true")
    p.add_argument("--full", action="store_true", help="详答（写 WP），默认快答")
    p.add_argument("--blind", action="store_true", help="独立作答：不许查旧报告和答题记录（拿旧卷回放测试时用，免得把以前的答案搜出来）")
    p.set_defaults(fn=cmd_run)
    p = sub.add_parser("verify", help="验证高、中风险的题：写法、复读、重做、裁定")
    p.add_argument("--run", default="")
    p.add_argument("--profile", default="")
    p.add_argument("--backend", default="", help="用哪个后端验证（默认配置里的 verifier，没写就和解题用同一个）")
    p.add_argument("-j", "--jobs", type=int, default=0)
    p.add_argument("--risk", default="高,中", help="验证哪些档位（默认 高,中）")
    p.add_argument("--only", default="", help="只验这些题号")
    p.add_argument("--dry", action="store_true")
    p.add_argument("--all", action="store_true", help="范围里的题不看标记，全部独立重做一遍（配合 --risk、--only 用在分值高的题上；"
                                                       "和 --only 一起用时复核过的题也再做）")
    p.add_argument("--apply-reread", action="store_true", help="复读建议改的也直接改答案（默认只给建议）")
    p.add_argument("--no-judge", action="store_true", help="两遍不一样的不裁定，留给人")
    p.add_argument("--no-apply", action="store_true", help="裁定选了另一个答案也不改，只记结论")
    p.set_defaults(fn=cmd_verify)
    p = sub.add_parser("clue", help="线索板：卡住的题、等人工的对象、到手的口令和密钥")
    p.add_argument("act", nargs="?", default="list", choices=["list", "add", "rm"])
    p.add_argument("target", nargs="?", default="", help="rm 时写线索号")
    p.add_argument("--run", default="")
    p.add_argument("--value", default="", help="add：口令或密钥，照原样")
    p.add_argument("--what", default="", help="add：是什么的口令")
    p.add_argument("--where", default="", help="add：出处")
    p.set_defaults(fn=cmd_clue)
    p = sub.add_parser("wake", help="把新线索、人解开的内容、新解开的加密卷带给卡住的题，重发")
    p.add_argument("--run", default="")
    p.add_argument("--profile", default="")
    p.add_argument("--backend", default="")
    p.add_argument("-j", "--jobs", type=int, default=0)
    p.add_argument("--only", default="", help="只发这几题；点名的题只要没答出来就照发，不管有没有新线索")
    p.add_argument("--dry", action="store_true")
    p.add_argument("--blind", action="store_true", help="独立作答（回放测试用）")
    p.set_defaults(fn=cmd_wake)
    p = sub.add_parser("approvals", help="列出要人批准动态操作（脱壳 / 运行样本 / 仿真）的题")
    p.add_argument("--run", default="")
    p.set_defaults(fn=cmd_approvals)

    p = sub.add_parser("approve", help="批准动态操作后重发这些题（pi 可脱壳 / 跑样本 / 仿真，再按结果作答）")
    p.add_argument("--run", default="")
    p.add_argument("--profile", default="")
    p.add_argument("--backend", default="")
    p.add_argument("-j", "--jobs", type=int, default=0)
    p.add_argument("--only", default="", help="只批准这些题（不写 = 全部待批准的题，等于 --all）")
    p.add_argument("--all", action="store_true", help="批准全部待批准的题")
    p.add_argument("--dry", action="store_true", help="只看会怎么发、消息长什么样，不真发")
    p.add_argument("--blind", action="store_true", help="独立作答（回放测试用）")
    p.set_defaults(fn=cmd_approve)

    p = sub.add_parser("export", help="导出答案（默认每行“题号.答案”）")
    p.add_argument("--run", default="")
    p.add_argument("--fmt", default="txt", choices=["txt", "csv", "json"])
    p.add_argument("--risk", default="", help="只导出这些档位（默认全部）")
    p.add_argument("--blank", action="store_true", help="没答出来的题也导出（默认不导）")
    p.add_argument("-o", "--out", default="")
    p.set_defaults(fn=cmd_export)
    p = sub.add_parser("submit", help="按配置里 [submit] 的命令把答案交给比赛平台")
    p.add_argument("--run", default="")
    p.add_argument("--profile", default="")
    p.add_argument("--risk", default="", help="交哪些档位（默认配置里的，没配就是 低,中）")
    p.add_argument("--only", default="")
    p.add_argument("--dry", action="store_true", help="只看会交哪些，不交")
    p.add_argument("--resubmit", action="store_true", help="交过以后答案变了的重交（平台允许改答案才用）")
    p.add_argument("-v", "--verbose", action="store_true", help="交成功的也打印平台返回的内容")
    p.set_defaults(fn=cmd_submit)
    p = sub.add_parser("go", help="一条命令：答题 → 线索重发 → 验证 →（--submit）提交")
    p.add_argument("--run", default="")
    p.add_argument("--profile", default="")
    p.add_argument("--backend", default="", help="解题用哪个后端")
    p.add_argument("--verify-backend", default="", help="验证用哪个后端（默认配置里的 verifier；没配就和 --backend 一样）")
    p.add_argument("-j", "--jobs", type=int, default=0)
    p.add_argument("--no-verify", action="store_true")
    p.add_argument("--blind", action="store_true", help="独立作答：答题和重发也不许查旧报告和答题记录（拿旧卷回放测试时用）")
    p.add_argument("--submit", action="store_true", help="验证完按 [submit] 自动提交低、中风险的题")
    p.set_defaults(fn=cmd_go)
    p = sub.add_parser("board", help="每题的答案和风险")
    p.add_argument("--run", default="")
    p.add_argument("--all", action="store_true")
    p.set_defaults(fn=cmd_board)
    p = sub.add_parser("grade", help="回放判分")
    p.add_argument("--run", default="")
    p.add_argument("--key", required=True)
    p.set_defaults(fn=cmd_grade)
    p = sub.add_parser("runs", help="列出全部运行")
    p.set_defaults(fn=cmd_runs)
    a = ap.parse_args()
    if not a.cmd:
        raise SystemExit(__doc__)
    a.fn(a)


if __name__ == "__main__":
    main()
