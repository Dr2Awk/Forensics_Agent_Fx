#!/usr/bin/env python3
"""fx submit 的提交脚本样例：fx 每交一道题调它一次。比赛平台各不相同，拿到平台的提交接口后照着改下面标了「改」的几处。

fx 怎么调它（配置 harness/profiles/*.toml 里的 [submit] 一节）：
    command = ["python", "harness/submit_example.py", "{qid}", "{answer}"]
  题号、答案也放在环境变量 FX_QID、FX_ANSWER 里（用 .cmd / .ps1 写提交脚本时从环境变量取，别走命令行参数，
  免得答案里的引号、百分号被命令行改掉）。
约定只有一条：退出码 0 = 平台收下了；非 0 = 没交上（fx 下次还会交这一题）。打印的内容 fx 会记到运行记录里。

地址和令牌从环境变量读，不写进文件：
    set FX_SUBMIT_URL=http://<比赛平台>/api/answer
    set FX_SUBMIT_TOKEN=<平台给的令牌>
"""
import json
import os
import sys
import urllib.error
import urllib.request


def main():
    qid = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("FX_QID", "")
    answer = sys.argv[2] if len(sys.argv) > 2 else os.environ.get("FX_ANSWER", "")
    url = os.environ.get("FX_SUBMIT_URL", "")
    token = os.environ.get("FX_SUBMIT_TOKEN", "")
    if not qid or not url:
        print("缺题号或 FX_SUBMIT_URL")
        return 2
    body = {"question_id": qid, "answer": answer}                      # 改：平台要的字段名
    headers = {"Content-Type": "application/json; charset=utf-8"}
    if token:
        headers["Authorization"] = "Bearer " + token                    # 改：平台的鉴权写法
    req = urllib.request.Request(url, data=json.dumps(body, ensure_ascii=False).encode("utf-8"), headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            text = r.read().decode("utf-8", "replace")
            status = r.status
    except urllib.error.HTTPError as e:
        print(f"HTTP {e.code}: {e.read().decode('utf-8', 'replace')[:300]}")
        return 1
    except (urllib.error.URLError, OSError) as e:
        print(f"连不上平台：{e}")
        return 1
    print(f"HTTP {status}: {text[:300]}")
    try:                                                                # 改：平台怎么表示"收下了"
        data = json.loads(text)
        if isinstance(data, dict) and (data.get("success") is False or data.get("code") not in (None, 0, 200)):
            return 1
    except ValueError:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
