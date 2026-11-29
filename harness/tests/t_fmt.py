"""照示例改写法（answers.format_flags / fix_format）的测试：
1 合成题逐条核对；2 真卷子里认出来的示例；3（给了运行号和标准答案时）这次运行的答案套上规则会怎样。
用法：python harness/tests/t_fmt.py [运行号 标准答案文件]"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from fxlib import answers as A  # noqa: E402
from fxlib import paper as P  # noqa: E402

bad = 0


def q(text, kind="填空"):
    return {"text": text, "kind": kind}


def check(name, qq, ans, want_flag, want_new):
    global bad
    fl, risk = A.flags_for(qq, {"answer": ans, "caliber": ""})
    new = A.fix_format(qq, ans, fl)
    got_flag = next((f for f in fl if f.startswith("格式")), "")
    ok = (got_flag == want_flag) and (new == want_new)
    bad += not ok
    print(f"{'✓' if ok else '✗'} {name:<14} {ans!r:<24} → {new!r:<24} 标记={got_flag or '-'} 档位={risk}"
          + ("" if ok else f"   ← 期望 {want_flag or '-'} / {want_new!r}"))


T71 = "木马落地的目录是？（答案格式：/root/root/）（ ）"
T10 = "网站根目录是？（答案格式：/root/root）（ ）"
check("末尾补斜杠", q(T71), "/tmp/.cache", "格式:示例末尾有斜杠", "/tmp/.cache/")
check("已有斜杠", q(T71), "/tmp/.cache/", "", "/tmp/.cache/")
check("像文件名不补", q(T71), "/tmp/a.sh", "", "/tmp/a.sh")
check("去掉斜杠", q(T10), "/www/wwwroot/", "格式:示例末尾没有斜杠", "/www/wwwroot")
check("根目录不动", q(T10), "/", "", "/")
check("带空格不动", q(T71), "/tmp/x 和 /opt/y", "", "/tmp/x 和 /opt/y")
check("补0x", q("基址是？（答案格式：0x180000000）（ ）"), "140001000", "格式:示例带0x", "0x140001000")
check("已有0x", q("基址是？（答案格式：0x180000000）（ ）"), "0x140001000", "", "0x140001000")
check("MAC大写", q("网卡MAC地址是？（答案格式：AA-AA-AA-AA-AA-AA）（ ）"), "00-0c-29-ab-cd-ef", "格式:题干要大写", "00-0C-29-AB-CD-EF")
check("哈希大写", q("文件MD5值前6位是？（答案格式：AAAAAA）（ ）"), "a1b2c3", "格式:题干要大写", "A1B2C3")
check("口令不改大小写", q("压缩包的密码是？（答案格式：AAAAAA）（ ）"), "abc123", "", "abc123")
check("说不清不改", q("这个值是？（答案格式：AAAAAA）（ ）"), "abc123", "", "abc123")
check("日期两位数", q("哪天建的群？（答案格式：01月01日）（ ）"), "3月5日", "格式:示例是两位数", "03月05日")
check("时间两位数", q("几点登录？（答案格式：00:00:00）（ ）"), "9:05:07", "格式:示例是两位数", "09:05:07")
check("补百分号", q("占比是？（答案格式：11.11%）（ ）"), "33.33", "格式:示例带百分号", "33.33%")
check("比值不补", q("占比是？（答案格式：11.11%）（ ）"), "0.3333", "", "0.3333")
check("版本段数", q("软件版本号是？（答案格式：1.1.1）（ ）"), "6.3.2.1180", "格式:版本号照示例的段数", "6.3.2")
check("版本去v", q("软件版本号是？（答案格式：1.1.1）（ ）"), "v6.3.2", "格式:版本号照示例的段数", "6.3.2")
check("版本少段不动", q("软件版本号是？（答案格式：1.1.1）（ ）"), "6.3", "", "6.3")
check("按实际不算示例", q("服务器IP是？（答案格式：按照实际情况填写）（ ）"), "10.0.0.1", "", "10.0.0.1")
check("末尾说明不算", q("登录用户是？（不区分大小写）（ ）"), "Admin", "", "Admin")
check("小写要求", q("用户名是？（英文小写）（ ）"), "Admin", "格式:题干要小写", "admin")

# 选择题：没答出来时只标"未解"，重做照样会选它（needs_redo 认"未解"）
cq = q("下列哪项正确（ ）\nA. 甲\nB. 乙\nC. 丙", kind="单选")
fl, risk = A.flags_for(cq, {"answer": "未查到", "caliber": ""})
ok = fl == ["未解"] and risk == "高"
bad += not ok
print(f"{'✓' if ok else '✗'} 选择题未答出   标记={fl} 档位={risk}")
fl, risk = A.flags_for(cq, {"answer": "B（乙）", "caliber": ""})
ok = fl == ["格式:应写选项字母"]
bad += not ok
print(f"{'✓' if ok else '✗'} 选择题没写字母 标记={fl}")

print(f"\n合成题：{'全部通过' if not bad else f'{bad} 条不对'}")

# 2 真卷子（工作区当前登记的题目；没有登记题目就跳过）
try:
    qs = P.load_paper()
except Exception as e:  # noqa: BLE001
    qs = {}
    print(f"\n（没读到登记的题目，跳过真卷子部分：{e}）")
if qs:
    got = [(k, A.fmt_example(v["text"])) for k, v in sorted(qs.items(), key=lambda x: P.qkey(x[0]))]
    got = [(k, e) for k, e in got if e]
    print(f"\n卷子 {len(qs)} 题，认出示例 {len(got)} 题：")
    print("   ".join(f"{k}={e}" for k, e in got))

# 3 这次运行的答案套上规则
if len(sys.argv) >= 3 and qs:
    from fxlib import board as B  # noqa: E402
    key = A.load_key(sys.argv[2])
    ans, _, _ = B.Board(sys.argv[1]).state()
    rows = []
    for k in sorted(ans, key=P.qkey):
        a = ans[k]["answer"]
        fl = A.format_flags(qs[k], a)
        if not fl:
            continue
        new = A.fix_format(qs[k], a, fl)
        rows.append((k, a, new, fl, A.correct(a, key.get(k, "")), A.correct(new, key.get(k, ""))))
    print(f"\n运行 {sys.argv[1]}：{len(ans)} 题有答案，{len(rows)} 题会被标格式问题")
    for k, a, new, fl, c0, c1 in rows:
        print(f"  {k:>3} {a[:30]!r} → {new[:30]!r}  {c0} → {c1}  {'、'.join(fl)}")
sys.exit(1 if bad else 0)
