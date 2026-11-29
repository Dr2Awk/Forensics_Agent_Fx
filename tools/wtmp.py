"""Linux 登录记录 wtmp / btmp / utmp / lastlog 解析（纯标准库，只读）。

为什么要它：记录结构随 CPU 位数变。x86、x86_64、32 位 ARM 是 384 字节一条（lastlog 292 字节）；
64 位 ARM（树莓派 64 位系统、aarch64 服务器）是 400 字节一条（lastlog 296 字节）。
dissect 的 wtmp/btmp/lastlog 插件只认前一种，遇到 aarch64 会解出乱码或漏记录。
本脚本把几种结构都试一遍，挑解出来最合理的那种，并在开头写明用了哪种、合理度多少。

用法：
  python tools/wtmp.py <wtmp|btmp|utmp 文件>…              逐条：时间、类型、用户、终端、来源主机、IP、PID、登出时间和时长
  python tools/wtmp.py <文件> --stats                       统计：按用户、按来源（btmp 就是失败登录统计）、开机记录
  python tools/wtmp.py <文件> --user root --grep 192.168 --type 7
  python tools/wtmp.py --lastlog <lastlog 文件> [--passwd <passwd 文件>]    每个 UID 最后一次登录
  选项：--tz 8（默认，北京时间；--tz 0 输出 UTC）  --layout 384|400|292|296（强制结构）  --max N（默认 2000 行）
文件先从镜像取出：target-fs "<镜像>" cp /var/log/wtmp -o tmp/x（linux_facts.py 已把 wtmp*、btmp* 拷到 case/<编号>/linux/files/var/log/）。
.gz 轮转文件直接给，自动解压。类型 7 是登录，8 是登出，2 是开机；btmp 里的记录（类型 6）是失败登录。
新发行版可能改用 SQLite：wtmpdb 在 /var/lib/wtmpdb/wtmp.db，lastlog2 在 /var/lib/lastlog/lastlog2.db，用 tools/sqlq.py 查。
"""
import argparse
import gzip
import ipaddress
import struct
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

TYPES = {0: "空", 1: "运行级别", 2: "开机", 3: "改时间后", 4: "改时间前", 5: "init", 6: "登录进程", 7: "登录", 8: "登出",
         9: "记账"}
LAYOUTS = []
for _e, _en in (("<", "小端"), (">", "大端")):
    LAYOUTS.append((f"384{_e}", f"384 字节/条（x86、x86_64、32 位 ARM，{_en}）",
                    struct.Struct(_e + "h2xi32s4s32s256shhiII16s20x")))
    LAYOUTS.append((f"400{_e}", f"400 字节/条（64 位 ARM，如树莓派 64 位系统，{_en}）",
                    struct.Struct(_e + "h2xi32s4s32s256shhqqq16s20x4x")))
LASTLOG = [("292", "292 字节/条（x86、x86_64、32 位 ARM）", struct.Struct("<I32s256s")),
           ("296", "296 字节/条（64 位 ARM）", struct.Struct("<q32s256s"))]
T_MIN, T_MAX = 946684800, 2208988800  # 2000-01-01 到 2040-01-01（UTC）


def read(p):
    data = Path(p).read_bytes()
    if data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)
    return data


def s(b):
    return b.split(b"\0", 1)[0].decode("utf-8", "replace")


def printable(b):
    return all(c >= 0x20 for c in b.split(b"\0", 1)[0])


def ip(a):
    if not any(a):
        return ""
    if not any(a[4:]):
        return str(ipaddress.IPv4Address(a[:4]))
    return str(ipaddress.IPv6Address(a))


def t(sec, tz):
    if not sec:
        return "-"
    if not T_MIN <= sec <= T_MAX:
        return f"异常值{sec}"
    return (datetime.fromtimestamp(sec, timezone.utc) + timedelta(hours=tz)).strftime("%Y-%m-%d %H:%M:%S")


def ok_rec(f):
    typ, pid, line, _id, user, host, _et, _ee, _sess, sec, usec, _addr = f
    if not 0 <= typ <= 9 or pid < 0 or not 0 <= usec < 1_000_000:
        return False
    if not (sec == 0 or T_MIN <= sec <= T_MAX):
        return False
    return printable(line) and printable(user) and printable(host)


def score(data, st):
    n = len(data) // st.size
    if n == 0:
        return -1.0
    idx = range(min(n, 500))
    sc = sum(ok_rec(st.unpack_from(data, i * st.size)) for i in idx) / len(idx)
    return sc - (0.25 if len(data) % st.size else 0)


def pair(rows):
    """给每条登录（类型 7）找结束：同一终端的登出记录，或之后的开机/关机。"""
    for k, r in enumerate(rows):
        if r["type"] != 7:
            continue
        r["out"] = "记录到此为止（采集时可能仍在线）"
        for r2 in rows[k + 1:]:
            if r2["type"] == 2:
                r["out"] = "之后重启或崩溃，没有登出记录"
                break
            if r2["type"] == 1 and r2["user"] == "shutdown":
                r["out"] = "关机时仍在线"
                break
            if r2["line"] == r["line"] and r2["type"] in (7, 8):
                r["out"] = r2 if r2["type"] == 8 else "同一终端又有新登录（没有登出记录）"
                break


def parse_utmp(data, force=None):
    """返回 (记录列表, 结构说明, 合理度)。force 可以是 384 或 400。"""
    cands = [L for L in LAYOUTS if not force or L[0].startswith(str(force))]
    sc, (_key, desc, st) = max(((score(data, L[2]), L) for L in cands), key=lambda x: x[0])
    rows = []
    for i in range(len(data) // st.size):
        typ, pid, line, id_, user, host, _et, _ee, _sess, sec, _usec, addr = st.unpack_from(data, i * st.size)
        if typ == 0 and not sec and not user.strip(b"\0"):
            continue
        rows.append({"i": i, "type": typ, "pid": pid, "line": s(line), "id": s(id_), "user": s(user),
                     "host": s(host), "sec": sec, "ip": ip(addr)})
    pair(rows)
    return rows, desc, sc


def end_text(r, tz):
    out = r.get("out", "")
    if isinstance(out, dict):
        d = out["sec"] - r["sec"]
        dur = f"（时长 {d // 3600}:{d % 3600 // 60:02d}:{d % 60:02d}）" if d >= 0 and r["sec"] else ""
        return t(out["sec"], tz) + dur
    return out


def line(r, tz):
    """一条记录的单行文字（linux_facts.py 也用它）。"""
    x = f"{t(r['sec'], tz)} {TYPES.get(r['type'], '?')}({r['type']}) user={r['user']} tty={r['line']}"
    if r["host"]:
        x += f" host={r['host']}"
    if r["ip"] and r["ip"] != r["host"]:
        x += f" ip={r['ip']}"
    x += f" pid={r['pid']}"
    if r["type"] == 7:
        x += f" 结束={end_text(r, tz)}"
    return x


def stats(rows, name, tz):
    fail = "btmp" in name or (rows and sum(r["type"] == 6 for r in rows) > len(rows) / 2)
    focus = [r for r in rows if r["type"] == (6 if fail else 7)]
    print(("失败登录（btmp 类型 6）" if fail else "成功登录（类型 7）") + f" {len(focus)} 次")
    for title, key in (("按用户", lambda r: r["user"]), ("按来源", lambda r: r["host"] or r["ip"] or "(本机)")):
        c = Counter(key(r) for r in focus)
        print(f"\n{title}（次数、首次 ~ 末次）：")
        for k, n in c.most_common(40):
            ts_ = [r["sec"] for r in focus if key(r) == k and r["sec"]]
            span = f"{t(min(ts_), tz)} ~ {t(max(ts_), tz)}" if ts_ else "-"
            print(f"  {n:>6}  {k}  {span}")
    if not fail:
        boots = [r for r in rows if r["type"] == 2]
        print(f"\n开机记录 {len(boots)} 次：" + "，".join(t(r["sec"], tz) for r in boots[:40]))


def show(path, a):
    data = read(path)
    rows, desc, sc = parse_utmp(data, a.layout)
    tzs = f"UTC+{a.tz:g}" if a.tz else "UTC"
    print(f"# {path}\n# 结构：{desc}；合理度 {sc:.0%}；{len(rows)} 条；时间 {tzs}")
    if sc < 0.8:
        print("# 注意：合理度低。可能不是 wtmp/btmp 文件、文件残缺，或结构没认对：用 --layout 384 和 --layout 400 各跑一次对比")
    sel = [r for r in rows
           if (a.user is None or r["user"] == a.user) and (a.type is None or r["type"] == a.type)
           and (not a.grep or a.grep.lower() in " ".join((r["line"], r["user"], r["host"], r["ip"])).lower())]
    if a.stats:
        stats(sel, Path(path).name.lower(), a.tz)
        return
    print("时间\t类型\t用户\t终端\t来源主机\tIP\tPID\t结束（登出时间和时长）")
    for r in sel[:a.max]:
        print(f"{t(r['sec'], a.tz)}\t{TYPES.get(r['type'], '?')}({r['type']})\t{r['user']}\t{r['line']}\t{r['host']}\t"
              f"{r['ip']}\t{r['pid']}\t{end_text(r, a.tz) if r['type'] == 7 else ''}")
    if len(sel) > a.max:
        print(f"…… 还有 {len(sel) - a.max} 条：调大 --max 或加过滤")


def ok_ll(f):
    sec, ln, host = f
    if sec == 0 and not ln.strip(b"\0") and not host.strip(b"\0"):
        return None  # 空槽：这个 UID 从没登录过
    # 真记录一定有时间和终端名；结构认错时终端名常常读成空串（读到了 8 字节时间的高半截）
    return T_MIN <= sec <= T_MAX and ln[:1] not in (b"\0", b"") and printable(ln) and printable(host)


def lastlog(path, a):
    p = Path(path)
    size = p.stat().st_size
    users = {}
    if a.passwd:
        for ln in Path(a.passwd).read_text("utf-8", "replace").splitlines():
            f = ln.split(":")
            if len(f) >= 7 and f[2].isdigit():
                users[int(f[2])] = f[0]
    best = None
    with open(p, "rb") as fh:
        head = fh.read(min(size, 70000 * 296))
        for key, desc, st in LASTLOG:
            if a.layout and str(a.layout) != key:
                continue
            uids = sorted(users) if users else range(len(head) // st.size)
            recs = []
            for uid in uids:
                off = uid * st.size
                if off + st.size > size:
                    continue
                if off + st.size <= len(head):
                    f = st.unpack_from(head, off)
                else:
                    fh.seek(off)
                    f = st.unpack(fh.read(st.size))
                v = ok_ll(f)
                if v is not None:
                    recs.append((uid, f, v))
            sc = sum(v for _, _, v in recs) / len(recs) if recs else 1.0
            if best is None or sc > best[0]:
                best = (sc, desc, recs)
    sc, desc, recs = best
    tzs = f"UTC+{a.tz:g}" if a.tz else "UTC"
    print(f"# {path}\n# 结构：{desc}；合理度 {sc:.0%}；有记录的 UID {len(recs)} 个；时间 {tzs}")
    print("UID\t用户\t最后登录\t终端\t来源")
    for uid, (sec, ln, host), _v in recs:
        print(f"{uid}\t{users.get(uid, '')}\t{t(sec, a.tz)}\t{s(ln)}\t{s(host)}")


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description="Linux wtmp/btmp/utmp/lastlog 解析，自动判断 384/400 字节结构")
    ap.add_argument("files", nargs="*")
    ap.add_argument("--lastlog")
    ap.add_argument("--passwd")
    ap.add_argument("--stats", action="store_true")
    ap.add_argument("--user")
    ap.add_argument("--grep")
    ap.add_argument("--type", type=int)
    ap.add_argument("--tz", type=float, default=8)
    ap.add_argument("--layout")
    ap.add_argument("--max", type=int, default=2000)
    a = ap.parse_args()
    if not a.files and not a.lastlog:
        ap.print_help()
        return 2
    for f in a.files:
        show(f, a)
        print()
    if a.lastlog:
        lastlog(a.lastlog, a)
    return 0


if __name__ == "__main__":
    sys.exit(main())
