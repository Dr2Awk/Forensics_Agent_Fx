#!/usr/bin/env python3
r"""镜像概况（dissect，不挂载）：系统、主机名、版本、安装时间、IP、用户、分区和文件系统。
支持 E01/Ex01（分段镜像只给 .E01）、dd/raw/img、VMDK、VHD/VHDX 等。

用法： dx .pi/skills/e01-image/scripts/overview.py <镜像路径> [--json]
"""
import json
import sys
import time

from dissect.target import Target


def safe(fn):
    try:
        return fn()
    except Exception as e:  # noqa: BLE001
        return f"<不可用：{type(e).__name__}>"


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if not args:
        print(__doc__)
        return 1
    t0 = time.time()
    t = Target.open(args[0])
    info = {
        "镜像": args[0],
        "打开耗时(秒)": round(time.time() - t0, 1),
        "系统类型": safe(lambda: t.os),
        "主机名": safe(lambda: t.hostname),
        "系统版本": safe(lambda: t.version),
        "安装时间(UTC)": safe(lambda: str(t.install_date)),
        "IP": safe(lambda: t.ips),
        "域": safe(lambda: t.domain),
        "分区": safe(lambda: [{"名称": v.name, "起始字节": getattr(v, "offset", None), "大小(字节)": v.size}
                              for v in t.volumes]),
        "文件系统": safe(lambda: [fs.__type__ for fs in t.filesystems]),
        "用户": safe(lambda: [{"用户名": u.name,
                               "SID/UID": str(getattr(u, "sid", None) or getattr(u, "uid", "") or ""),
                               "主目录": str(getattr(u, "home", "") or "")} for u in t.users()]),
    }
    if "--json" in sys.argv:
        print(json.dumps(info, ensure_ascii=False, indent=1, default=str))
        return 0
    for k, v in info.items():
        if isinstance(v, list) and v and isinstance(v[0], dict):
            print(f"{k}：")
            for row in v:
                print("  - " + "，".join(f"{a}={b}" for a, b in row.items()))
        else:
            print(f"{k}：{v}")
    print("提示：时间是 UTC，题目要北京时间时用 python tools/ts.py 或加 8 小时（用代码算，不要心算）。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
