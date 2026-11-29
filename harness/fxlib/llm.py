"""不经过 pi、直接问一次模型（没有工具、没有工作区规则，几秒钟）。只用在不需要查证的判断上，比如"按题干字面该用哪种读法"。

地址和密钥读 pi 自己的配置（%USERPROFILE%\\.pi\\agent\\models.json 的 providers.<名>，密钥在同目录 auth.json），
读法用 tools/cloud.py 的函数，所以 pi 能用的模型这里都能用；密钥不落进工作区，也不打印。
后端里可以写 chat_extra = { reasoning_effort = "high" } 这类附加请求参数。
"""
import json
import urllib.error
import urllib.request

from . import paper  # noqa: F401  保证 tools/ 在 sys.path 里

import cloud  # noqa: E402


class LlmError(Exception):
    pass


def local_down(backend, timeout=3):
    """这个后端是本机模型（地址是 127.0.0.1 / localhost）而且连不上 → 返回它的地址；在运行、或者是云端地址 → None。
    云端地址不探：这里只管"本机模型忘了启动"这一种情况。"""
    prov = (cloud.load_json(cloud.agent_dir() / "models.json").get("providers") or {}).get(backend.get("provider"))
    url = str(prov.get("baseUrl") or "") if isinstance(prov, dict) else ""
    if not url.lower().startswith(("http://127.0.0.1", "http://localhost", "http://[::1]")):
        return None
    try:
        with urllib.request.urlopen(url.rstrip("/") + "/models", timeout=timeout):
            return None
    except urllib.error.HTTPError:
        return None  # 有服务在应答，只是这个路径不认
    except (urllib.error.URLError, OSError):
        return url


def chat(backend, messages, max_tokens=4000, timeout=180, usage=None):
    """→ 回答文字。给了 usage（一个 dict）就把用量填进去：tok_in（输入合计）、tok_hit（其中缓存命中）、tok_out（输出，含思考）。"""
    prov_name, model = backend.get("provider"), backend.get("model")
    d = cloud.agent_dir()
    prov = (cloud.load_json(d / "models.json").get("providers") or {}).get(prov_name)
    if not isinstance(prov, dict) or not prov.get("baseUrl"):
        raise LlmError(f"pi 的 models.json 里没有 provider {prov_name}")
    cred = cloud.load_json(d / "auth.json").get(prov_name) or {}
    key = cloud.resolve_key(cred.get("key")) if isinstance(cred, dict) and cred.get("type") == "api_key" else None
    key = key or prov.get("apiKey") or "none"  # 本机模型不用密钥
    body = {"model": model, "messages": messages, "max_tokens": max_tokens, "stream": False}
    body.update(backend.get("chat_extra") or {})
    req = urllib.request.Request(prov["baseUrl"].rstrip("/") + "/chat/completions", data=json.dumps(body).encode("utf-8"),
                                 headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        raise LlmError(f"HTTP {e.code}：{e.read().decode('utf-8', 'replace')[:300]}") from None
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise LlmError(f"{type(e).__name__}：{e}") from None
    if isinstance(usage, dict):
        u = data.get("usage") if isinstance(data, dict) and isinstance(data.get("usage"), dict) else {}
        hit = u.get("prompt_cache_hit_tokens")  # DeepSeek 的写法；OpenAI 式接口写在 prompt_tokens_details.cached_tokens
        if hit is None:
            hit = (u.get("prompt_tokens_details") or {}).get("cached_tokens") if isinstance(u.get("prompt_tokens_details"), dict) else 0
        usage.update(tok_in=int(u.get("prompt_tokens") or 0), tok_hit=int(hit or 0), tok_out=int(u.get("completion_tokens") or 0))
    try:
        return str(data["choices"][0]["message"].get("content") or "")
    except (KeyError, IndexError, TypeError, AttributeError):
        raise LlmError("接口返回里没有 choices[0].message.content：" + json.dumps(data, ensure_ascii=False)[:300]) from None
