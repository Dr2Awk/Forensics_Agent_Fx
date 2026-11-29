"""黑板：一次运行（run）的全部状态就是一个只追加的事件文件 events.jsonl。

只有调度器这一个进程往里写（worker 把结果交回调度器，由它落盘），所以不用加文件锁；
当前状态靠从头重放事件得到，所以中断后再跑 fx run 能接着做，也能事后回放每一步。
事件种类：batch_start / batch_end（带 phase：solve 解题、verify 盲测重做、judge 裁定）、answer（一道题的答案；
验证改答案时再追加一条，带 via）、verdict（验证结论）。后面的事实板、提交也往这里加种类，不改旧事件。
"""
import json
import os
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RUNS = os.path.join(ROOT, "harness", "runs")


def run_dir(run_id):
    return os.path.join(RUNS, run_id)


def list_runs():
    if not os.path.isdir(RUNS):
        return []
    ds = [d for d in os.listdir(RUNS) if os.path.exists(os.path.join(RUNS, d, "plan.json"))]
    return sorted(ds, key=lambda d: os.path.getmtime(os.path.join(RUNS, d, "plan.json")))


def load_plan(run_id):
    with open(os.path.join(run_dir(run_id), "plan.json"), encoding="utf-8") as f:
        return json.load(f)


def save_plan(run_id, plan):
    d = run_dir(run_id)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "plan.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(plan, f, ensure_ascii=False, indent=1)


class Board:
    def __init__(self, run_id):
        self.dir = run_dir(run_id)
        self.path = os.path.join(self.dir, "events.jsonl")
        self._lock = threading.Lock()

    def add(self, kind, **kw):
        rec = {"t": time.strftime("%Y-%m-%d %H:%M:%S"), "kind": kind, **kw}
        with self._lock, open(self.path, "a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        return rec

    def events(self):
        if not os.path.exists(self.path):
            return []
        out = []
        with open(self.path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        out.append(json.loads(line))
                    except ValueError:
                        pass  # 写到一半被杀掉的残行
        return out

    def state(self):
        """重放事件 → (answers, batches, verdicts)。
        answers[题号]  这道题最新的一条 answer 事件（验证改过答案的话就是改后的那条）；
        batches[批号]  {status: run|done|fail, tries: 起过几次, phase: solve|verify|judge, …最后一次 batch_end 的字段}；
        verdicts[题号] 这道题的全部 verdict 事件，按时间先后（format / reread / agree / disagree / found / judge）。"""
        answers, batches, verdicts = {}, {}, {}
        for e in self.events():
            k = e.get("kind")
            if k == "answer":
                answers[e["qid"]] = e
            elif k == "verdict":
                verdicts.setdefault(e["qid"], []).append(e)
            elif k == "batch_start":
                b = batches.setdefault(e["batch"], {"tries": 0})
                b.update(status="run", tries=b["tries"] + 1, sid=e.get("sid"), phase=e.get("phase", "solve"))
            elif k == "batch_end":
                b = batches.setdefault(e["batch"], {"tries": 1})
                b.update({x: e[x] for x in e if x not in ("kind", "batch")})
                b["status"] = "done" if e.get("ok") else "fail"
        return answers, batches, verdicts

    def sent_counts(self):
        """每道题在解题阶段发出去过几次（验证、裁定不算）。"""
        sent = {}
        for e in self.events():
            if e.get("kind") == "batch_start" and e.get("phase", "solve") == "solve":
                for q in e.get("qids", []):
                    sent[q] = sent.get(q, 0) + 1
        return sent
