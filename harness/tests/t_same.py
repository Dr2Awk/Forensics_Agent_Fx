"""answers.canon / same / correct 和 fx.judge_pick 的测试。用法：python harness/tests/t_same.py"""
import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from fxlib import answers as A  # noqa: E402

spec = importlib.util.spec_from_file_location("fxmain", ROOT / "fx.py")
fx = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fx)

bad = 0


def eq(name, got, want):
    global bad
    ok = got == want
    bad += not ok
    print(f"{'✓' if ok else '✗'} {name:<34} {got!r}" + ("" if ok else f"   ← 期望 {want!r}"))


eq("一字不差", A.correct("4780", "4780"), "对")
eq("大小写", A.correct("Nginx", "nginx"), "写法不同")
eq("全角括号补充", A.correct("redis（缓存）", "redis"), "写法不同")
eq("全角字母数字", A.correct("ＡＢＣ１２３", "abc123"), "写法不同")
eq("计数单位", A.correct("4780条", "4780"), "写法不同")
eq("路径末尾斜杠", A.correct("/tmp/.cache", "/tmp/.cache/"), "写法不同")
eq("只答了一部分", A.correct("nginx", "webdevops/php-nginx:7.4"), "错")
eq("多带了说明文字", A.correct("Docker安装于04月08日", "04月08日"), "错")
eq("备选写法｜", A.correct("2.0.5", "v2.0.5｜2.0.5"), "对")
eq("选择题字母集合", A.correct("C、A", "AC"), "对")
eq("根目录", A.canon("/"), "/")
eq("same 一部分不算一致", A.same("nginx", "webdevops/php-nginx:7.4"), False)
eq("same 大小写算一致", A.same("PRINTER-RD-01", "printer-rd-01"), True)
eq("near 一部分算像", A.near("nginx", "webdevops/php-nginx:7.4"), True)
J = fx.judge_pick
eq("裁定选另一个（旧写法会选反）", J("webdevops/php-nginx:7.4", "nginx", "webdevops/php-nginx:7.4"), "other")
eq("裁定维持", J("nginx", "nginx", "webdevops/php-nginx:7.4"), "cur")
eq("裁定写法略不同→对到另一个", J("Webdevops/PHP-nginx:7.4", "nginx", "webdevops/php-nginx:7.4"), "other")
eq("裁定两边都像→说不清", J("webdevops/php-nginx:7.4 镜像", "nginx", "webdevops/php-nginx:7.4"), "third")
eq("裁定第三个答案", J("apache", "nginx", "webdevops/php-nginx:7.4"), "third")
eq("裁定只像一边", J("用的是 apache2", "apache2", "nginx"), "cur")
print(f"\n{'全部通过' if not bad else f'{bad} 条不对'}")
sys.exit(1 if bad else 0)
