"""memproc：MemProcFS 的取证模式（不装驱动、不挂盘符，只用它的 Python 接口），内存镜像一次导出 MemProcFS 自己的
结果：进程、网络、句柄、服务、计划任务、驱动、各类时间线（进程/网络/NTFS/注册表/网页……）、findevil 可疑项，
还有 /sys 下的系统信息文本。和 mem.py（Volatility 3）互为对照：mem.py 先跑；要文件时间线、findevil、
从内存里还原的 NTFS 文件清单、注册表时，再用这个。

用法（在工作区根目录；tools/bin/memproc 会用 tools/memprocfs-env 的 Python 跑本文件）：
  memproc <内存镜像> --name <编号>        导出到 case/<编号>/memprocfs/（cs 能搜到），打印摘要
  memproc <内存镜像> [--out 目录]         不给 --name 时导出到 tmp/memprocfs/<镜像名>/
  memproc <内存镜像> --ls /sys            列 MemProcFS 虚拟文件系统里的一个目录（不跑取证模式，快）
  memproc <内存镜像> --cat /sys/version.txt [-o 文件]   读一个虚拟文件；/forensic/ 下的会先跑取证模式
常用虚拟路径：/sys/proc/proc.txt（进程树）、/sys/net/netstat.txt、/name/<进程名>-<PID>/（进程的内存、模块、句柄）、
  /registry/、/forensic/ntfs/（从内存里还原的 NTFS 目录树和小文件）、/forensic/csv/、/forensic/findevil/。
时间：MemProcFS 导出的 CSV 时间是 UTC，答题换成北京时间（+8 小时）并在口径里写明。
符号：默认不连微软符号服务器（考场离线），只用自带的 info.db，5 GB 镜像载入约 1 秒、取证模式约 30 秒；
  --symbols-online 才允许下载 .pdb（联网时一次要几分钟）。
yara 两个文件（findevil/yara*.txt）要接受 Elastic 许可证才有内容，这里不接受，导出的是空文件。MemProcFS 故意不给 lsass 生成 minidump。
本地补丁（2026-11-20），不在队友包里。
"""
import argparse
import csv
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# 一次读 ≥16 MB 时 MemProcFS 的大 CSV 只回表头（实测 8 MB 正常），所以按 4 MB 一块读
CHUNK = 4 << 20
# timeline_all.csv = 其余 timeline_*.csv 合在一起（几十 MB），导出时跳过，免得 cs 每条命中出两遍
SKIP_CSV = {"timeline_all.csv"}


def die(msg, code=2):
    print(f"[memproc] {msg}", file=sys.stderr)
    sys.exit(code)


def vsize(vmm, path):
    """虚拟文件的大小（从父目录的列表里取）；取不到返回 None。"""
    parent, _, name = path.rstrip("/").rpartition("/")
    try:
        d = vmm.vfs.list(parent or "/")
    except Exception:  # noqa: BLE001
        return None
    e = next((x for x in d.values() if x["name"] == name), None)
    return e["size"] if e and not e["f_isdir"] else None


def read_iter(vmm, path, size=None):
    """逐块读虚拟文件。坑：MemProcFS 的大 CSV（timeline_all/timeline_registry，几十 MB）第一次读只返回表头，
    短读不代表读完；读到末尾时它不返回空，而是报 Vfs.read(): Failed。所以按列表里的大小读够为止。"""
    if size is None:
        size = vsize(vmm, path)
    off = 0
    while size is None or off < size:
        try:
            b = vmm.vfs.read(path, CHUNK if size is None else min(CHUNK, size - off), off)
        except RuntimeError:
            if off > 0:  # 已经读到东西，再读报错 = 到末尾了
                break
            raise
        if not b:
            break
        yield b
        off += len(b)
        if size is None and len(b) < CHUNK:  # 不知道大小时只能按短读收尾
            break


def read_all(vmm, path):
    return b"".join(read_iter(vmm, path))


SKIPPED = []  # 读不出来的虚拟文件（MemProcFS 个别文件会 Vfs.read() Failed），跳过并在摘要里列出


def copy_out(vmm, path, dest, size=None):
    dest.parent.mkdir(parents=True, exist_ok=True)
    off = 0
    try:
        with open(dest, "wb") as f:
            for b in read_iter(vmm, path, size):
                f.write(b)
                off += len(b)
    except RuntimeError as e:
        SKIPPED.append(f"{path}（{e}）")
        if off == 0:
            dest.unlink(missing_ok=True)
        return -1
    if size is not None and off < size:
        SKIPPED.append(f"{path}（只读到 {off}/{size} 字节）")
    return off


def ls(vmm, path, fatal=True):
    try:
        d = vmm.vfs.list(path)
    except Exception as e:  # noqa: BLE001
        if fatal:
            die(f"列不了 {path}：{e}")
        SKIPPED.append(f"{path}/（列不了：{e}）")
        return []
    return sorted(d.values(), key=lambda x: (not x["f_isdir"], x["name"].lower()))


def wait_forensic(vmm, timeout):
    t0, last = time.time(), None
    while time.time() - t0 < timeout:
        try:
            p = int(read_all(vmm, "/forensic/progress_percent.txt").strip() or b"0")
        except Exception:  # noqa: BLE001
            p = -1
        if p != last:
            print(f"  取证模式进度 {p}%（{time.time() - t0:.0f} 秒）", flush=True)
            last = p
        if p >= 100:
            return True
        time.sleep(3)
    return False


def open_vmm(image, forensic, online=False):
    import memprocfs  # noqa: PLC0415 只有 memprocfs-env 里有

    args = ["-device", str(image), "-waitinitialize"]
    # 默认不连微软符号服务器（考场离线；联网时它会下 ntkrnlmp.pdb 等，一次要几分钟）：靠自带的 info.db 和本地符号缓存
    if not online:
        args.append("-disable-symbolserver")
    if forensic:
        args += ["-forensic", "1"]
    t0 = time.time()
    try:
        vmm = memprocfs.Vmm(args)
    except Exception as e:  # noqa: BLE001
        die(f"MemProcFS 打不开 {image}：{e}（不是 Windows 内存镜像，或格式不认；Linux 内存用 mem.py）")
    print(f"  MemProcFS 已载入（{time.time() - t0:.0f} 秒）", flush=True)
    return vmm


def count_rows(p):
    try:
        with open(p, encoding="utf-8", errors="replace", newline="") as f:
            return max(sum(1 for _ in csv.reader(f)) - 1, 0)
    except OSError:
        return -1


def export(vmm, outdir, timeout):
    if not wait_forensic(vmm, timeout):
        print(f"  ⚠ 取证模式 {timeout} 秒内没跑完，先导出已有的结果（--timeout 加大再跑一次可补全）", flush=True)
    outdir.mkdir(parents=True, exist_ok=True)
    got = []
    for e in ls(vmm, "/forensic/csv"):
        if not e["f_isdir"] and e["name"] not in SKIP_CSV:
            n = copy_out(vmm, f"/forensic/csv/{e['name']}", outdir / e["name"], e["size"])
            if n >= 0:
                got.append((e["name"], n))
    for e in ls(vmm, "/forensic/findevil", fatal=False):
        if not e["f_isdir"] and e["name"].endswith(".txt"):
            copy_out(vmm, f"/forensic/findevil/{e['name']}", outdir / e["name"], e["size"])
    # /sys 下的小文本（系统版本、计算机名、进程树、网络、用户、服务……），两层深
    def walk(path, depth):
        for e in ls(vmm, path, fatal=False):
            p = f"{path.rstrip('/')}/{e['name']}"
            if e["f_isdir"] and depth < 2:
                walk(p, depth + 1)
            elif not e["f_isdir"] and e["name"].endswith(".txt") and 0 < e["size"] < 8 << 20:
                copy_out(vmm, p, outdir / "sys" / p[len("/sys/"):], e["size"])
    walk("/sys", 0)
    return got


def summary(outdir, got, image):
    lines = [f"# MemProcFS 取证模式导出（{time.strftime('%Y-%m-%d %H:%M:%S')} 北京时间）",
             f"来源：{image}", "CSV 里的时间是 UTC，答题换成北京时间（+8）。",
             "timeline_all.csv 没导（= 下面各 timeline_*.csv 合在一起）；要整条时间线："
             "memproc <镜像> --cat /forensic/csv/timeline_all.csv -o tmp/timeline_all.csv",
             "", "| 文件 | 行数 | 大小 |", "|---|---:|---:|"]
    for name, n in sorted(got):
        rows = count_rows(outdir / name) if name.endswith(".csv") else -1
        lines.append(f"| {name} | {rows if rows >= 0 else ''} | {n / 1048576:.1f} MB |")
    for t in ("version.txt", "version-build.txt", "computername.txt", "unique-tag.txt", "time-boot.txt", "time-current.txt"):
        p = outdir / "sys" / t
        if p.exists():
            lines.append(f"- /sys/{t}：{p.read_text('utf-8', 'replace').strip()[:200]}")
    fe = outdir / "findevil.txt"
    if fe.exists():
        lines += ["", "## findevil 前 30 行（可疑项，要人工核对）", "```"]
        lines += fe.read_text("utf-8", "replace").splitlines()[:30] + ["```"]
    if SKIPPED:
        lines += ["", f"## 读不出来、已跳过的虚拟文件（{len(SKIPPED)} 个）"] + [f"- {s}" for s in SKIPPED[:30]]
    (outdir / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(prog="memproc", description=__doc__.split("\n")[0])
    ap.add_argument("image")
    ap.add_argument("--name", help="检材编号：导出到 case/<编号>/memprocfs/")
    ap.add_argument("--out", help="导出目录（默认 tmp/memprocfs/<镜像名>/）")
    ap.add_argument("--ls", metavar="路径", help="列虚拟文件系统的目录")
    ap.add_argument("--cat", metavar="路径", help="读一个虚拟文件")
    ap.add_argument("-o", "--output", help="--cat 的内容存到这个文件（默认打印前 200 行）")
    ap.add_argument("--timeout", type=int, default=900, help="取证模式最多等多少秒（默认 900）")
    ap.add_argument("--symbols-online", action="store_true", help="允许连微软符号服务器下载 .pdb（默认不连；考场离线）")
    a = ap.parse_args()
    image = Path(a.image)
    if not image.exists():
        die(f"找不到 {image}")
    vpath = a.ls or a.cat
    if vpath and not vpath.startswith("/"):
        die(f"虚拟路径要以 / 开头，如 /sys/proc、/forensic/csv（收到 {vpath}；"
            "像 C:/…/forensic/csv 这样的是被 Git Bash 改写了，用 tools/bin/memproc 包装调用）")
    forensic = not vpath or vpath.startswith("/forensic")
    vmm = open_vmm(image, forensic, a.symbols_online)
    try:
        if a.ls:
            if forensic:
                wait_forensic(vmm, a.timeout)
            entries = ls(vmm, a.ls)
            if not entries:
                die(f"{a.ls} 是空的，或没有这个目录（先 --ls / 看根目录）", 1)
            for e in entries:
                print(f"{'<目录>' if e['f_isdir'] else e['size']:>12}  {e['name']}")
            return
        if a.cat:
            if forensic:
                wait_forensic(vmm, a.timeout)
            if a.output:
                n = copy_out(vmm, a.cat, Path(a.output))
                if n < 0:
                    die(f"读不出来 {a.cat}（{SKIPPED[-1]}）", 1)
                print(f"已存：{a.output}（{n} 字节）")
            else:
                try:
                    text = read_all(vmm, a.cat).decode("utf-8", "replace").splitlines()
                except RuntimeError as e:
                    die(f"读不出来 {a.cat}：{e}（没有这个文件，或 MemProcFS 读不了）", 1)
                print("\n".join(text[:200]) + (f"\n…（共 {len(text)} 行，加 -o 存成文件）" if len(text) > 200 else ""))
            return
        outdir = Path(a.out) if a.out else (ROOT / "case" / a.name / "memprocfs" if a.name else ROOT / "tmp" / "memprocfs" / image.stem)
        got = export(vmm, outdir, a.timeout)
        print(summary(outdir, got, image))
        print(f"\n导出到：{outdir}")
    finally:
        try:
            vmm.close()
        except Exception:  # noqa: BLE001
            pass


if __name__ == "__main__":
    main()
