#!/usr/bin/env python3
r"""把 DigiForensics-Wiki 导进 kb/（上游出了新版时用）。

  python tools/kb_wiki_import.py [--src <DigiForensics-Wiki 仓库目录>]

做的事：把上游 docs/ 复制到 kb/wiki/，去掉电子数据法律标准和取证程序/授权类页面（比赛用不上）；
过滤上游的 data/chunks.jsonl 写成 kb/chunks.jsonl（kb.py 搜的就是它）；重写 kb/INDEX.md。
kb/notes/（自己记的方法笔记）和 kb/ERRATA.md 不动。

上游：https://github.com/DigiForensics/DigiForensics-Wiki（CC-BY-SA-4.0）。先自己下载解压，再用 --src 指过去。
换版后看一眼 kb/ERRATA.md 里写的页面路径还在不在。
"""
import argparse
import json
import os
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KB = ROOT / "kb"
DST = KB / "wiki"
DROP_DIRS = ("docs/electronic-data-legal-standards/",)
DROP_FILES = {
    "docs/fundamentals/fundamentals-chain/fundamentals-chain-chain-of-custody-and-authorization.md",
    "docs/fundamentals/fundamentals-practice/fundamentals-practice-legal-authorization-and-boundaries.md",
    "docs/fundamentals/fundamentals-practice/fundamentals-practice-forensics-equipment-and-write-blockers.md",
    "docs/fundamentals/fundamentals-process/fundamentals-process-five-stage-forensics-process.md",
    "docs/fundamentals/fundamentals-process/fundamentals-process-forensics-learning-path.md",
    "docs/imaging/imaging-acquire/imaging-acquire-remote-evidence-collection.md",
}
INDEX_HEAD = [
    "# 知识库目录（DigiForensics-Wiki，CC-BY-SA-4.0，已去掉电子数据法律标准和取证程序/授权类页面）",
    "",
    "搜索：`python tools/kb.py 关键词 [词2…]`（同时搜 kb/wiki、kb/notes 和 .pi/skills/）。纠错见 kb/ERRATA.md，"
    "kb.py 命中相关页面时会自动提示。",
    "",
]


def keep(rel: str) -> bool:
    rel = rel.replace("\\", "/")
    return not rel.startswith(DROP_DIRS) and rel not in DROP_FILES


def jsonl(p: Path):
    with open(p, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description="把 DigiForensics-Wiki 导进 kb/")
    ap.add_argument("--src", default=r"D:\LocalLLM\downloads\DigiForensics\DigiForensics-Wiki")
    src = Path(ap.parse_args().src)
    need = [src / "docs", src / "data" / "chunks.jsonl", src / "data" / "knowledge-index.jsonl"]
    missing = [str(p) for p in need if not p.exists()]
    if missing:
        print("找不到：" + "；".join(missing) + "。--src 要指向 DigiForensics-Wiki 仓库的根目录。")
        return 1

    # 先把分段和目录算好写进临时文件，全部成功再替换，中途出错不会留下半个知识库
    chunks_tmp = KB / "chunks.jsonl.tmp"
    kept = 0
    with open(chunks_tmp, "w", encoding="utf-8") as fo:
        for r in jsonl(src / "data" / "chunks.jsonl"):
            if keep(r["path"]):
                fo.write(json.dumps({k: r[k] for k in ("chunk_id", "path", "title", "heading", "text")}, ensure_ascii=False) + "\n")
                kept += 1
    rows = sorted((r for r in jsonl(src / "data" / "knowledge-index.jsonl") if keep(r["path"])), key=lambda r: r["path"])
    lines, cur = list(INDEX_HEAD), ""
    for r in rows:
        sec = r["path"].split("/")[1]
        if sec != cur:
            lines += ["", f"## {sec}"]
            cur = sec
        cat = r.get("category") or ""
        lines.append(f"- {r['title']} — `kb/wiki/{r['path']}`" + (f"（{cat}）" if cat and cat != "None" else ""))

    if DST.exists():
        shutil.rmtree(DST)
    (DST / "docs").mkdir(parents=True)
    n = size = 0
    for p in sorted((src / "docs").rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(src).as_posix()
        if not keep(rel):
            continue
        out = DST / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(p, out)
        n += 1
        size += p.stat().st_size
    for f in ("LICENSE", "LICENSE.md", "NOTICE.md"):
        if (src / f).exists():
            shutil.copy2(src / f, DST / f)
    os.replace(chunks_tmp, KB / "chunks.jsonl")
    (KB / "INDEX.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"页面 {n} 个（{size / 2**20:.1f} MB）→ kb/wiki/；分段 {kept} 条 → kb/chunks.jsonl；目录 {len(rows)} 条 → kb/INDEX.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
