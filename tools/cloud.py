#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""赛方云端模型（newapi 中转的 DeepSeek）接进 pi：填地址和密钥、测连通和速度、按测试结果调好 pi 的接口参数。只用标准库。

  python tools/cloud.py setup    填 API 地址和密钥、选模型，然后自动跑一遍 test
  python tools/cloud.py test     全面测一遍：模型列表、首字延迟和生成速度、思考开关、流式工具调用（两轮）、
                                 max_tokens 上限；按结果改好 pi 的配置（--no-apply 只测不改）
  python tools/cloud.py ping     快速探一下能不能用、首字要几秒（start-pi-cloud 每次开窗口前跑）
  python tools/cloud.py show     看当前配置（密钥只显示头尾几位）
  python tools/cloud.py off      从 pi 里删掉云端配置和密钥（赛后用）

存在哪里（都在 %USERPROFILE%\\.pi\\agent，不在工作区里，也不进队友包）：
  models.json  providers.contest：地址、接口参数、模型名（这里没有密钥）
  auth.json    contest：密钥（pi 自己存密钥的地方）
第一次改这两个文件前各留一份原样备份：models.json.bak-cloud、auth.json.bak-cloud。
"""
import argparse
import getpass
import http.client
import json
import os
import re
import shutil
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

PROVIDER = "contest"
DEFAULT_MODEL = "deepseek-v4.1-flash-1114"
DEFAULT_CTX = 524288      # 赛方通知：512K 上下文
SAFE_MAX_TOKENS = 8192    # 没测出上限时用这个（DeepSeek 官方接口不思考时的上限就是 8K）
CAP_MAX_TOKENS = 16384    # 测出的上限再大也只用到这里：newapi 按 max_tokens 预扣额度，一轮回答也用不了这么长
# pi 发请求时的接口参数（pi-ai 只在地址含 deepseek.com 时自动认 DeepSeek，走中转站要写明）
DEFAULT_COMPAT = {
    "supportsDeveloperRole": False,          # 系统提示用 system 角色，DeepSeek 不认 developer
    "supportsStore": False,
    "supportsReasoningEffort": False,        # 不发 reasoning_effort：中转站后端认不认不确定，发了被拒每轮都会失败
    "supportsUsageInStreaming": True,
    "maxTokensField": "max_tokens",
    "thinkingFormat": "deepseek",            # 思考开关：thinking: {type: enabled|disabled}
    "requiresReasoningContentOnAssistantMessages": True,  # 工具调用的多轮里把思考过程原样带回去（DeepSeek 要求）
}
MANAGED_COMPAT = set(DEFAULT_COMPAT) | {"chatTemplateKwargs", "requiresThinkingAsText"}
REASONING_FIELDS = ("reasoning_content", "reasoning", "reasoning_text")
UA = "cloud-check/1.0"
# 不走代理：赛场的中转站在内网，本机代理只会碍事（start-pi-cloud 也会把中转站加进 NO_PROXY）
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


# ---------------------------------------------------------------- 配置文件
def agent_dir():
    d = os.environ.get("PI_CODING_AGENT_DIR")
    return Path(d) if d else Path.home() / ".pi" / "agent"


def load_json(p):
    try:
        with open(p, encoding="utf-8-sig") as f:
            data = json.load(f)
    except FileNotFoundError:
        return {}
    if not isinstance(data, dict):
        raise SystemExit(f"{p} 不是 JSON 对象，先手工检查一下")
    return data


def save_json(p, data):
    p = Path(p)
    p.parent.mkdir(parents=True, exist_ok=True)
    bak = p.with_name(p.name + ".bak-cloud")
    if p.exists() and not bak.exists():
        shutil.copy2(p, bak)
    tmp = p.with_name(p.name + ".tmp")
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
        f.write("\n")
    os.replace(tmp, p)


def escape_key(k):
    """pi 读密钥时把 $NAME 当环境变量、开头的 ! 当命令；字面密钥要转义。"""
    k = k.replace("$", "$$")
    return "$" + k if k.startswith("!") else k


def resolve_key(raw):
    """按 pi 的规则还原密钥（$$ → $，$! → !，$NAME / ${NAME} → 环境变量）。不执行 ! 命令。"""
    if not isinstance(raw, str) or not raw:
        return None
    if raw.startswith("!"):
        raise SystemExit("auth.json 里云端密钥是命令形式（!…），本脚本不执行命令；运行 setup 重新填一次")
    out, i = [], 0
    while i < len(raw):
        c = raw[i]
        if c == "$" and i + 1 < len(raw):
            n = raw[i + 1]
            if n in "$!":
                out.append(n)
                i += 2
                continue
            if n == "{":
                j = raw.find("}", i + 2)
                name = raw[i + 2:j] if j > 0 else ""
                if re.fullmatch(r"[A-Za-z_]\w*", name):
                    v = os.environ.get(name)
                    if not v:
                        return None
                    out.append(v)
                    i = j + 1
                    continue
            m = re.match(r"[A-Za-z_]\w*", raw[i + 1:])
            if m:
                v = os.environ.get(m.group(0))
                if not v:
                    return None
                out.append(v)
                i += 1 + len(m.group(0))
                continue
        out.append(c)
        i += 1
    return "".join(out)


def mask(k):
    if not k:
        return "（未设置）"
    return f"{k[:3]}…{k[-4:]}" if len(k) > 12 else f"…{k[-2:]}"


def norm_url(s):
    """规范成 http(s)://主机:端口/v1：去掉多粘的 /chat/completions、/models 和结尾的 /，没写路径就补 /v1。"""
    s = (s or "").strip().strip("\"'").strip()
    if not s:
        raise ValueError("地址是空的")
    if not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", s):
        s = "http://" + s
    u = urllib.parse.urlsplit(s)
    if u.scheme.lower() not in ("http", "https") or not u.netloc:
        raise ValueError(f"看不懂这个地址：{s}（要 http:// 或 https:// 开头）")
    path = u.path.rstrip("/")
    for suf in ("/chat/completions", "/completions", "/models"):
        if path.endswith(suf):
            path = path[: -len(suf)].rstrip("/")
            break
    return urllib.parse.urlunsplit((u.scheme.lower(), u.netloc, path or "/v1", "", ""))


def model_entry(mid, ctx, max_tokens=SAFE_MAX_TOKENS, reasoning=True):
    return {
        "id": mid,
        "name": f"{mid}（赛方云端）",
        "reasoning": reasoning,
        "input": ["text"],
        "contextWindow": ctx,
        "maxTokens": max_tokens,
        "cost": {"input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0},
    }


class Cfg:
    def __init__(self):
        d = agent_dir()
        self.models_p, self.auth_p = d / "models.json", d / "auth.json"
        self.models = load_json(self.models_p)
        self.auth = load_json(self.auth_p)
        prov = (self.models.get("providers") or {}).get(PROVIDER)
        self.prov = prov if isinstance(prov, dict) else None
        cred = self.auth.get(PROVIDER) or {}
        self.key = resolve_key(cred.get("key")) if isinstance(cred, dict) and cred.get("type") == "api_key" else None

    @property
    def ok(self):
        return bool(self.prov and self.prov.get("baseUrl") and self.prov.get("models") and self.key)

    @property
    def base(self):
        return self.prov["baseUrl"].rstrip("/")

    @property
    def model(self):
        return self.prov["models"][0]

    @property
    def compat(self):
        return self.prov.get("compat") or {}

    def save(self):
        self.models.setdefault("providers", {})[PROVIDER] = self.prov
        save_json(self.models_p, self.models)


# ---------------------------------------------------------------- HTTP
class ApiError(Exception):
    def __init__(self, status, msg):
        super().__init__(msg)
        self.status, self.msg = status, msg

    def __str__(self):
        return (f"HTTP {self.status}：" if self.status else "") + self.msg


def err_text(raw):
    j = raw
    if not isinstance(raw, dict):
        try:
            j = json.loads(raw)
        except (TypeError, ValueError):
            return str(raw or "").strip()[:300]
    if isinstance(j, dict):
        e = j.get("error")
        if isinstance(e, dict):
            return str(e.get("message") or e)[:300]
        if isinstance(e, str):
            return e[:300]
        if j.get("message"):
            return str(j["message"])[:300]
    return json.dumps(j, ensure_ascii=False)[:300]


def explain(e):
    s = str(e)
    hint = {
        401: "密钥不对：用 start-pi-cloud.cmd -Setup 重新粘贴一次",
        403: "这个密钥没有权限用这个模型，或者额度用完了",
        404: "地址或模型名不对：地址要以 /v1 结尾",
        429: "中转站限流：用的人多，过一会儿再试",
    }.get(e.status)
    if not hint and e.status in (500, 502, 503, 504):
        hint = "中转站或上游模型出错、过载"
    return f"{s}（{hint}）" if hint else s


def request(method, url, key, body=None, timeout=60):
    data = None if body is None else json.dumps(body, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", "Bearer " + key)
    req.add_header("User-Agent", UA)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        return OPENER.open(req, timeout=timeout)
    except urllib.error.HTTPError as e:
        try:
            raw = e.read(4000).decode("utf-8", "replace")
        except Exception:
            raw = ""
        raise ApiError(e.code, err_text(raw) or str(e.reason)) from None
    except urllib.error.URLError as e:
        r = e.reason
        msg = f"{timeout:.0f} 秒内连不上" if isinstance(r, (socket.timeout, TimeoutError)) else f"连不上：{r}"
        raise ApiError(0, msg) from None
    except (socket.timeout, TimeoutError):
        raise ApiError(0, f"{timeout:.0f} 秒内没有响应（中转站排队？）") from None
    except (ConnectionError, http.client.HTTPException, OSError) as e:
        raise ApiError(0, f"连接出错：{e}") from None


def list_models(base, key, timeout=15):
    with request("GET", base + "/models", key, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", "replace")
    try:
        j = json.loads(raw or "{}")
    except ValueError:
        raise ApiError(0, f"模型列表不是 JSON：{raw[:200]}") from None
    data = j.get("data") if isinstance(j, dict) else j
    return [str(m["id"]) for m in data or [] if isinstance(m, dict) and m.get("id")]


def stream_chat(base, key, body, timeout):
    """按 pi 的方式发流式请求，收齐正文、思考过程、工具调用和用量，量首字时间。"""
    body = dict(body, stream=True)
    t0 = time.monotonic()
    resp = request("POST", base + "/chat/completions", key, body, timeout)
    r = {"ttft": None, "usage": None, "finish": None, "rfield": None}
    parts_c, parts_r, tools, other = [], [], {}, []
    n = 0
    try:
        with resp:
            for raw in resp:
                line = raw.decode("utf-8", "replace").strip()
                if not line:
                    continue
                if not line.startswith("data:"):
                    if len(other) < 40:
                        other.append(line)
                    continue
                data = line[5:].strip()
                if data == "[DONE]":
                    break
                try:
                    j = json.loads(data)
                except ValueError:
                    continue
                n += 1
                if not isinstance(j, dict):
                    continue
                if j.get("error"):
                    raise ApiError(0, "流里返回错误：" + err_text(j))
                if j.get("usage"):
                    r["usage"] = j["usage"]
                for ch in j.get("choices") or []:
                    d = ch.get("delta") or {}
                    got = False
                    for f in REASONING_FIELDS:
                        v = d.get(f)
                        if isinstance(v, str) and v:
                            parts_r.append(v)
                            r["rfield"] = r["rfield"] or f
                            got = True
                            break
                    v = d.get("content")
                    if isinstance(v, str) and v:
                        parts_c.append(v)
                        got = True
                    for tc in d.get("tool_calls") or []:
                        slot = tools.setdefault(tc.get("index", 0), {"id": "", "name": "", "args": ""})
                        slot["id"] = slot["id"] or tc.get("id") or ""
                        fn = tc.get("function") or {}
                        if fn.get("name") and fn["name"] != slot["name"]:
                            slot["name"] += fn["name"]
                        if fn.get("arguments"):
                            slot["args"] += fn["arguments"]
                        got = True
                    if ch.get("finish_reason"):
                        r["finish"] = ch["finish_reason"]
                    if got and r["ttft"] is None:
                        r["ttft"] = time.monotonic() - t0
    except (socket.timeout, TimeoutError):
        raise ApiError(0, f"{timeout:.0f} 秒内没有新数据（中转站排队或断流）") from None
    except (ConnectionError, http.client.HTTPException, OSError) as e:
        raise ApiError(0, f"读流时断开：{e}") from None
    if n == 0:
        hint = " ".join(other)[:300]
        raise ApiError(0, "返回的不是流式数据（SSE）" + (f"：{hint}" if hint else "") + "。pi 只用流式，这样用不了")
    r["total"] = time.monotonic() - t0
    r["content"] = "".join(parts_c)
    r["reasoning"] = "".join(parts_r)
    r["tools"] = [tools[k] for k in sorted(tools)]
    return r


def thinking_params(compat, reasoning, on, off_ok=True):
    """和 pi 一样按 thinkingFormat 生成思考开关参数。"""
    if not reasoning or (not on and not off_ok):
        return {}
    fmt = compat.get("thinkingFormat")
    if fmt == "deepseek":
        return {"thinking": {"type": "enabled" if on else "disabled"}}
    if fmt == "chat-template":
        kw = {}
        for k, v in (compat.get("chatTemplateKwargs") or {}).items():
            kw[k] = on if isinstance(v, dict) and v.get("$var") == "thinking.enabled" else v
        return {"chat_template_kwargs": kw} if kw else {}
    return {}


def body_for(compat, mid, messages, max_tokens, extra=None):
    b = {"model": mid, "messages": messages, compat.get("maxTokensField") or "max_tokens": max_tokens}
    if compat.get("supportsUsageInStreaming", True):
        b["stream_options"] = {"include_usage": True}
    if extra:
        b.update(extra)
    return b


def secs(x):
    return "—" if x is None else f"{x:.1f} 秒"


def rate(r):
    n = (r.get("usage") or {}).get("completion_tokens")
    if not n or r["ttft"] is None:
        return "（没返回用量，算不了速度）"
    gen = r["total"] - r["ttft"]
    return f"，约 {n / gen:.0f} token/秒" if gen > 0.3 else ""


def one(s, n=80):
    s = " ".join(str(s or "").split())
    return s if len(s) <= n else s[:n] + "…"


def ask(prompt, default=""):
    tip = f"（直接回车 = {default}）" if default else ""
    try:
        s = input(f"{prompt}{tip}：").strip()
    except EOFError:
        s = ""
    return s or default


def proxy_note(base):
    px = [k for k in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy") if os.environ.get(k)]
    if px:
        host = urllib.parse.urlsplit(base).hostname
        print(f"  注意：设了代理环境变量 {', '.join(px)}。本测试直连；pi 会走代理，除非 NO_PROXY 里有 {host}"
              "（start-pi-cloud 会自动加上）。")


# ---------------------------------------------------------------- 命令
def cmd_setup(a):
    c = Cfg()
    tty = sys.stdin.isatty()
    cur_url = (c.prov or {}).get("baseUrl", "")
    print("配置赛方云端模型（newapi 中转）。地址看靶场公告板；密钥在中转站网页 概览 → 创建 API 密钥。")
    url = a.url
    while True:
        if not url:
            if not tty:
                print("没给 --url，也没法交互输入。")
                return 2
            url = ask("API 地址（形如 http://10.x.x.x:3000/v1）", cur_url)
        try:
            url = norm_url(url)
            break
        except ValueError as e:
            print(f"  {e}")
            url = None
            if not tty:
                return 2
    if not url.endswith("/v1"):
        print(f"  注意：地址没有以 /v1 结尾（{url}）。赛方说明里的格式是 https://<地址>/v1，核对一下。")

    if a.key_env:
        key = os.environ.get(a.key_env, "")
    elif tty:
        tip = f"（直接回车 = 沿用 {mask(c.key)}）" if c.key else ""
        key = getpass.getpass(f"API 密钥{tip}，粘贴后回车（屏幕上不显示）：") or (c.key or "")
    else:
        key = c.key or ""
    key = key.strip()
    if key.lower().startswith("bearer "):
        key = key[7:].strip()
    if not key:
        print("没有密钥，什么都没保存。")
        return 2
    if re.search(r"\s", key) or len(key) < 8:
        print("密钥里有空格或太短，像是没粘贴完整。什么都没保存，再运行一次。")
        return 2
    if not key.startswith("sk-"):
        print("  注意：密钥不是 sk- 开头，确认一下是不是中转站发的 API 密钥。")

    old_ids = [m.get("id") for m in (c.prov or {}).get("models") or [] if isinstance(m, dict)]
    mid = a.model or (old_ids[0] if old_ids and old_ids[0] else DEFAULT_MODEL)
    ids = []
    try:
        ids = list_models(url, key)
    except ApiError as e:
        print(f"[!!] 取模型列表失败：{explain(e)}")
        if e.status == 401:
            print("     密钥被拒绝，什么都没保存。核对密钥后再运行一次。")
            return 1
        if e.status == 0 and tty and ask("     连不上。仍然保存这个地址和密钥吗？(y/N)", "N").lower() != "y":
            return 1
    if ids and mid not in ids:
        if a.model:
            print(f"  注意：--model {a.model} 不在中转站的模型列表里，照样保存。")
        else:
            cands = sorted(ids, key=lambda i: ("deepseek" not in i.lower(), "flash" not in i.lower(), i))
            print(f"中转站的模型列表里没有 {mid}，可选：")
            for n, i in enumerate(cands[:30], 1):
                print(f"  {n}. {i}")
            pick = ask("用哪个（填序号或名字）", "1") if tty else "1"
            if pick in ids:
                mid = pick
            else:
                try:
                    mid = cands[int(pick) - 1]
                except (ValueError, IndexError):
                    mid = cands[0]
    c.prov = {
        "name": "赛方云端（newapi 中转）",
        "baseUrl": url,
        "api": "openai-completions",
        "compat": dict(DEFAULT_COMPAT),
        "models": [model_entry(mid, a.ctx)],
    }
    c.save()
    c.auth[PROVIDER] = {"type": "api_key", "key": escape_key(key)}
    save_json(c.auth_p, c.auth)
    print(f"[OK] 已保存：地址 {url}，模型 {mid}，密钥 {mask(key)}")
    print(f"     地址和模型 → {c.models_p}（providers.{PROVIDER}）；密钥 → {c.auth_p}")
    print()
    return cmd_test(a)


def cmd_test(a):
    c = Cfg()
    if not c.ok:
        print("[..] 还没配置云端模型：运行 start-pi-cloud.cmd -Setup（或 python tools/cloud.py setup）")
        return 2
    base, key, m = c.base, c.key, dict(c.model)
    mid, to = m["id"], a.timeout
    compat = {k: v for k, v in c.compat.items() if k not in MANAGED_COMPAT}
    compat.update(DEFAULT_COMPAT)
    print(f"云端模型测试：地址 {base}，模型 {mid}，密钥 {mask(key)}（每步最多等 {to:.0f} 秒）")
    proxy_note(base)
    chat_ok = tool_ok = False
    reasoning, off_ok, think_ttft = True, True, None
    notes = []

    # 1 模型列表
    print("[1/6] 模型列表 …", flush=True)
    try:
        t = time.monotonic()
        ids = list_models(base, key)
        dt = time.monotonic() - t
        if mid in ids:
            print(f"  [OK] {len(ids)} 个模型，含 {mid}（{dt:.1f} 秒）")
        elif ids:
            print(f"  [!!] {len(ids)} 个模型，但没有 {mid}：{', '.join(ids[:12])}{' …' if len(ids) > 12 else ''}")
            print("       换模型名：python tools/cloud.py setup --model <上面的名字>（地址、密钥直接回车沿用）")
        else:
            print("  [..] 列表是空的（有的中转站不给列表），接着测对话")
    except ApiError as e:
        print(f"  [!!] {explain(e)}")
        if e.status in (0, 401):
            print("\n[!!] 结论：连不上或密钥不对，后面不用测了。")
            return 1

    # 2 普通对话（流式，不带思考参数），顺便试出 max_tokens 字段名和 stream_options 收不收
    print("[2/6] 对话（流式）…", flush=True)
    msgs = [{"role": "system", "content": "你是测试助手，回答尽量简短。"},
            {"role": "user", "content": "用一句话介绍电子数据取证。"}]
    r2, errs = None, []
    for field, so in (("max_tokens", True), ("max_tokens", False), ("max_completion_tokens", True), (None, False)):
        b = {"model": mid, "messages": msgs}
        if field:
            b[field] = 512
        if so:
            b["stream_options"] = {"include_usage": True}
        try:
            r2 = stream_chat(base, key, b, to)
            break
        except ApiError as e:
            errs.append(e)
            if e.status not in (400, 422):
                break
    if r2 is None:
        print(f"  [!!] {explain(errs[-1])}")
        print("\n[!!] 结论：对话都不通，pi 用不了。把上面整段输出发给 Claude 看。")
        return 1
    chat_ok = True
    compat["maxTokensField"] = field or "max_tokens"
    compat["supportsUsageInStreaming"] = so
    print(f"  [OK] 首字 {secs(r2['ttft'])}，共 {r2['total']:.1f} 秒{rate(r2)}；回答：{one(r2['content'], 60)}")
    if errs:
        print(f"       （前一种写法被拒：{errs[0]}；改用 {field or '不限长度'}，用量统计{'开' if so else '关'}）")
    if field is None:
        notes.append("中转站不收 max_tokens / max_completion_tokens 参数，pi 每次都会带：很可能出错")

    # 3 思考开关
    print("[3/6] 思考开关 …", flush=True)
    q = [{"role": "user", "content": "17 乘以 23 等于多少？只回答数字。"}]
    on = off = on_err = None
    try:
        on = stream_chat(base, key, body_for(compat, mid, q, 4096, {"thinking": {"type": "enabled"}}), to)
    except ApiError as e:
        on_err = e
        print(f"  [..] 开思考的请求出错：{explain(e)}")
    if on_err is not None and on_err.status not in (400, 422):
        # 超时、断线这类不是参数的问题：思考方式按默认（DeepSeek 写法）不动
        print("  [..] 不是参数被拒，思考方式先按默认（thinking.type）；过一会儿再跑一次 test")
    elif on is not None:
        try:
            off = stream_chat(base, key, body_for(compat, mid, q, 512, {"thinking": {"type": "disabled"}}), to)
        except ApiError as e:
            off_ok = False
            print(f"  [..] thinking.type=disabled 被拒：{explain(e)}（pi 改成关思考时不发参数）")
    if on_err is not None and on_err.status not in (400, 422):
        pass
    elif on is not None and on["reasoning"]:
        compat["thinkingFormat"] = "deepseek"
        think_ttft = on["ttft"]
        if off is not None and not off["reasoning"]:
            print(f"  [OK] thinking 开关有效：开 → 有思考过程（{len(on['reasoning'])} 字，首字 {secs(on['ttft'])}，共 {on['total']:.1f} 秒）；关 → 没有")
        else:
            print(f"  [OK] 一直带思考过程（{len(on['reasoning'])} 字，首字 {secs(on['ttft'])}）；关思考的参数不起作用")
    else:
        ct = None
        try:
            ct = stream_chat(base, key, body_for(compat, mid, q, 4096, {"chat_template_kwargs": {"thinking": True}}), to)
        except ApiError:
            pass
        if ct is not None and ct["reasoning"]:
            compat["thinkingFormat"] = "chat-template"
            compat["chatTemplateKwargs"] = {"thinking": {"$var": "thinking.enabled"}}
            think_ttft = ct["ttft"]
            print(f"  [OK] 用 chat_template_kwargs.thinking 开关思考（像是 vLLM 部署）；首字 {secs(ct['ttft'])}")
        elif r2["reasoning"]:
            compat["thinkingFormat"] = "openai"   # 不发任何思考参数，模型自己会想
            print("  [OK] 模型自己就带思考过程，不需要发参数")
        else:
            reasoning = False
            print("  [..] 没看到思考过程：按不思考的模型用（pi 里的思考档位对它不起作用）")

    # 4 max_tokens 上限（pi 每次请求都带 max_tokens = 模型的 maxTokens，超过上限会被拒）
    print("[4/6] max_tokens 上限 …", flush=True)
    ceiling = None
    qq = [{"role": "user", "content": "回复一个字：好"}]
    for mt in (32768, 16384, 8192, 4096):
        try:
            stream_chat(base, key, body_for(compat, mid, qq, mt, thinking_params(compat, reasoning, False, off_ok)), to)
            ceiling = mt
            break
        except ApiError as e:
            if e.status in (400, 422):
                continue
            print(f"  [..] 测不了：{explain(e)}")
            break
    max_tokens = min(ceiling, CAP_MAX_TOKENS) if ceiling else SAFE_MAX_TOKENS
    if ceiling:
        print(f"  [OK] 接受 {ceiling}{'（更大的没试）' if ceiling == 32768 else ''} → pi 每次请求 max_tokens={max_tokens}")
    else:
        print(f"  [..] 没测出上限，pi 用保守值 max_tokens={max_tokens}")

    # 5 工具调用：和 pi 一样的流式请求（同样的思考参数和 max_tokens），两轮（调工具 → 收结果再答）
    print("[5/6] 工具调用（流式，两轮）…", flush=True)
    tools = [{"type": "function", "function": {
        "name": "get_time", "description": "查询某个城市现在的当地时间",
        "parameters": {"type": "object", "properties": {"city": {"type": "string", "description": "城市名，例如 北京"}},
                       "required": ["city"]}}}]
    sysm = {"role": "system", "content": "你是取证助手。需要实时信息时必须调用工具，不能自己编。"}
    user = {"role": "user", "content": "北京现在几点？先调用 get_time 查询，再用一句话回答。"}
    think = thinking_params(compat, reasoning, True, off_ok)

    def tool_body(messages):
        return body_for(compat, mid, messages, max_tokens, dict(think, tools=tools))

    t1 = None
    try:
        t1 = stream_chat(base, key, tool_body([sysm, user]), to)
    except ApiError as e:
        print(f"  [!!] 第一轮出错：{explain(e)}")
    calls = [x for x in (t1 or {}).get("tools", []) if x["name"]]
    if t1 is not None and not calls:
        print(f"  [!!] 模型没有调用工具（回答：{one(t1['content'])}）。pi 全靠工具干活，这样不行")
    elif calls:
        tc = calls[0]
        try:
            args = json.loads(tc["args"] or "{}")
        except ValueError:
            args = None
        if args is None:
            print(f"  [!!] 工具参数不是合法 JSON：{tc['args'][:120]}")
        cid = tc["id"] or "call_0"
        asst = {"role": "assistant", "content": t1["content"] or None,
                "tool_calls": [{"id": cid, "type": "function",
                                "function": {"name": tc["name"], "arguments": tc["args"] or "{}"}}]}
        if reasoning and (t1["reasoning"] or compat.get("requiresReasoningContentOnAssistantMessages")):
            asst[t1["rfield"] or "reasoning_content"] = t1["reasoning"]
        res = {"role": "tool", "tool_call_id": cid, "content": "2026-11-14 09:30:00（北京时间）"}
        t2 = None
        try:
            t2 = stream_chat(base, key, tool_body([sysm, user, asst, res]), to)
        except ApiError as e:
            if e.status in (400, 422) and t1["reasoning"]:
                # 后端不收 assistant 消息里的思考字段：试 pi 的“思考过程转成正文”写法
                asst2 = {k: v for k, v in asst.items() if k not in REASONING_FIELDS}
                asst2["content"] = t1["reasoning"] + (("\n\n" + t1["content"]) if t1["content"] else "")
                try:
                    t2 = stream_chat(base, key, tool_body([sysm, user, asst2, res]), to)
                    compat["requiresThinkingAsText"] = True
                    compat["requiresReasoningContentOnAssistantMessages"] = False
                    print(f"  [..] 带思考字段被拒（{e}），改成把思考过程转成正文带回去")
                except ApiError as e2:
                    print(f"  [!!] 第二轮出错：{explain(e2)}")
            else:
                print(f"  [!!] 第二轮出错：{explain(e)}")
        if t2 is not None:
            tool_ok = args is not None
            shown = json.dumps(args, ensure_ascii=False) if args is not None else tc["args"][:60]
            if re.search(r"(0?9|九)\s*[:：点]\s*(30|三十|半)", t2["content"]):
                print(f"  [OK] 调了 {tc['name']}({shown})，拿到结果后答对了（第一轮首字 {secs(t1['ttft'])}）")
            else:
                print(f"  [..] 两轮都通了，但第二轮回答没用上工具结果：{one(t2['content'])}")

    # 6 写入 pi 配置
    print("[6/6] pi 配置 …", flush=True)
    m["reasoning"] = reasoning
    m["maxTokens"] = max_tokens
    if off_ok:
        m.pop("thinkingLevelMap", None)
    else:
        m["thinkingLevelMap"] = {"off": None}
    old_m, old_c = c.model, c.compat
    changed = [k for k in sorted(set(compat) | set(old_c)) if compat.get(k) != old_c.get(k)]
    changed += [f"模型.{k}" for k in ("reasoning", "maxTokens", "thinkingLevelMap") if m.get(k) != old_m.get(k)]
    if not changed:
        print("  [OK] 配置已经是这样，不用改")
    elif a.no_apply:
        print(f"  [..] 应该改：{', '.join(changed)}（--no-apply，没有改）")
    else:
        c.prov["compat"] = compat
        c.prov["models"][0] = m
        c.save()
        print(f"  [OK] 已更新 {c.models_p}（providers.{PROVIDER}）：{', '.join(changed)}")
    print(f"       思考方式 {compat['thinkingFormat'] if reasoning else '不思考'}，max_tokens {max_tokens}，上下文 {m.get('contextWindow')}")

    print()
    for n in notes:
        print(f"  注意：{n}")
    if chat_ok and tool_ok:
        print("[OK] 结论：云端模型可以给 pi 用。双击 start-pi-cloud.cmd 开云端窗口；本地窗口照常用 start-pi.cmd。")
    else:
        print("[!!] 结论：还不能放心给 pi 用（工具调用没通过）。把上面整段输出发给 Claude 看。")
    slow = max(r2["ttft"] or 0, think_ttft or 0)
    if slow > 10:
        print(f"     首字要 {slow:.0f} 秒，在排队。比赛时本地 pi 先开题，云端留给长日志、跨检材、要大上下文的题。")
    return 0 if chat_ok and tool_ok else 1


def cmd_ping(a):
    c = Cfg()
    if not c.ok:
        print("[..] 云端模型还没配置")
        return 2
    m, compat = c.model, c.compat
    off_ok = (m.get("thinkingLevelMap") or {}).get("off", "") is not None
    b = body_for(compat, m["id"], [{"role": "user", "content": "回复一个字：好"}], 64,
                 thinking_params(compat, m.get("reasoning", True), False, off_ok))
    try:
        r = stream_chat(c.base, c.key, b, a.timeout)
    except ApiError as e:
        print(f"[!!] 云端模型现在用不了：{explain(e)}")
        return 1
    print(f"[OK] 云端模型可用：首字 {secs(r['ttft'])}，共 {r['total']:.1f} 秒（{m['id']}，{c.base}）")
    if (r["ttft"] or r["total"]) > 15:
        print("     在排队：人多时云端会慢。查表类的题交给本地 pi，云端做长日志、跨检材的题。")
    return 0


def cmd_show(_a):
    c = Cfg()
    print(f"models.json：{c.models_p}")
    print(f"auth.json：  {c.auth_p}")
    if not c.prov:
        print(f"没有云端配置（providers.{PROVIDER}）。运行 python tools/cloud.py setup")
        return 2
    m = c.model if c.prov.get("models") else {}
    print(f"地址：{c.prov.get('baseUrl')}")
    print(f"模型：{m.get('id')}  上下文 {m.get('contextWindow')}  max_tokens {m.get('maxTokens')}  "
          f"思考 {'是' if m.get('reasoning') else '否'}")
    print(f"接口参数：{json.dumps(c.compat, ensure_ascii=False)}")
    print(f"密钥：{mask(c.key)}")
    return 0 if c.ok else 2


def cmd_off(_a):
    c = Cfg()
    changed = []
    if c.prov:
        del c.models["providers"][PROVIDER]
        save_json(c.models_p, c.models)
        changed.append(f"{c.models_p} 的 providers.{PROVIDER}")
    if PROVIDER in c.auth:
        del c.auth[PROVIDER]
        save_json(c.auth_p, c.auth)
        changed.append(f"{c.auth_p} 里的密钥")
    print("已删除：" + "；".join(changed) if changed else "本来就没有云端配置。")
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0], formatter_class=argparse.RawDescriptionHelpFormatter,
                                epilog="\n".join(__doc__.split("\n")[1:]))
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("setup", help="填地址和密钥，然后测试")
    s.add_argument("--url", help="API 地址（不给就交互输入）")
    s.add_argument("--model", help=f"模型名（默认 {DEFAULT_MODEL}，中转站列表里没有时让你选）")
    s.add_argument("--ctx", type=int, default=DEFAULT_CTX, help=f"上下文长度（默认 {DEFAULT_CTX}）")
    s.add_argument("--key-env", help=argparse.SUPPRESS)  # 自测用：从环境变量读密钥
    for sp in (s, sub.add_parser("test", help="全面测试并按结果改好 pi 的配置")):
        sp.add_argument("--timeout", type=float, default=180, help="每步最多等几秒（默认 180）")
        sp.add_argument("--no-apply", action="store_true", help="只测，不改 pi 的配置")
    pg = sub.add_parser("ping", help="快速探一下")
    pg.add_argument("--timeout", type=float, default=30)
    sub.add_parser("show", help="看当前配置")
    sub.add_parser("off", help="删掉云端配置和密钥")
    a = p.parse_args(argv)
    fn = {"setup": cmd_setup, "test": cmd_test, "ping": cmd_ping, "show": cmd_show, "off": cmd_off}[a.cmd]
    try:
        return fn(a)
    except KeyboardInterrupt:
        print("\n已取消。")
        return 130


if __name__ == "__main__":
    sys.exit(main())
