"""clues.is_lock / approvals 的测试：卡在口令上的才给口令线索；卡在脱壳、运行样本上的单独列出来。
最后（给了运行号时）把这次运行的卡题按新旧两种判法各算一遍。用法：python harness/tests/t_clues.py [运行号]"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from fxlib import clues as C  # noqa: E402

bad = 0


def lock(ans, cal, flags=(), hs=()):
    e = {"answer": ans, "caliber": cal, "flags": list(flags)}
    txt = " ".join([ans, cal] + [f"{h.get('kind', '')} {h.get('obj', '')}" for h in hs])
    return C.is_lock(e, list(hs), txt)


def old_lock(ans, cal, flags=(), hs=()):
    txt = " ".join([ans, cal] + [f"{h.get('kind', '')} {h.get('obj', '')}" for h in hs])
    return "加密待解" in flags or bool(C.NEED_RE.search(txt)) or (bool(hs) and bool(C.LOCK_RE.search(txt)))


CASES = [
    ("360加固（Q33 原话）", "未查到", "查过 manifest 全字符串；解密需 360 加固脱壳（设备/动态），本时限内未解", (), (), False),
    ("压缩包要密码", "未查到", "压缩包需要密码，材料里没找到，未解", (), (), True),
    ("BitLocker 未解锁", "未查到", "BitLocker 分区未解锁", (), (), True),
    ("加密 zip 未解", "未查到", "是加密的 zip，未解", (), (), True),
    ("加固但提到密钥", "未查到", "360加固，DEX 加密，需要密钥", (), (), True),
    ("hold 登记 VeraCrypt", "未查到", "等人工", (), ({"kind": "VeraCrypt", "obj": "D:/x.hc"},), True),
    ("加密待解标记", "未查到", "加密文件名，key 运行时生成", ("加密待解",), (), True),
    ("工具打不开", "未查到", "这个虚拟机磁盘打不开，格式不认识", (), (), False),
    ("只是没找到", "未查到", "全盘搜过，没有这个文件", (), (), False),
]
for name, a, cal, fl, hs, want in CASES:
    got = lock(a, cal, fl, hs)
    ok = got == want
    bad += not ok
    print(f"{'✓' if ok else '✗'} {name:<16} 新判法={'卡口令' if got else '不是'}  旧判法={'卡口令' if old_lock(a, cal, fl, hs) else '不是'}"
          + ("" if ok else f"   ← 期望 {want}"))

AP = {
    "33": {"answer": "未查到", "caliber": "解密需 360 加固脱壳（设备/动态），本时限内未解"},
    "35": {"answer": "未查到", "caliber": "需 360 加固脱壳才能拿到第二界面校验逻辑"},
    "37": {"answer": "未查到", "caliber": "key 应为运行时生成/内置在未解出的块中"},
    "36": {"answer": "v2rayN", "caliber": "题干要求安装运行该程序，未运行"},
    "50": {"answer": "未查到", "caliber": "需要在模拟器里仿真运行这个 APK 才能看到"},
    "51": {"answer": "未查到", "caliber": "全盘搜过，没有"},
    "52": {"answer": "未查到", "caliber": "要动态调试该程序拿到密钥"},
}
want = {"33": "脱壳", "35": "脱壳", "37": "运行样本", "50": "仿真、运行样本", "52": "运行样本"}
got = C.approvals(AP)
ok = got == want
bad += not ok
print(f"{'✓' if ok else '✗'} approvals {got}" + ("" if ok else f"   ← 期望 {want}"))
print(f"\n{'全部通过' if not bad else f'{bad} 条不对'}")

if len(sys.argv) >= 2:
    from fxlib import board as B  # noqa: E402
    from fxlib import paper as P  # noqa: E402
    bd = B.Board(sys.argv[1])
    plan = B.load_plan(sys.argv[1])
    qs = P.load_paper(plan.get("paper") or None)
    ans, _, _ = bd.state()
    nd, _ = C.needs(bd, plan, qs, ans)
    print(f"\n运行 {sys.argv[1]}：卡住 {len(nd)} 题，按新判法卡在口令上的 "
          f"{[q for q in sorted(nd, key=P.qkey) if nd[q]['lock']]}")
    for q in sorted(nd, key=P.qkey):
        e = ans.get(q) or {}
        print(f"  {q:>3} 旧={'卡口令' if old_lock(e.get('answer', ''), e.get('caliber', ''), e.get('flags', [])) else '不是'} "
              f"新={'卡口令' if nd[q]['lock'] else '不是'}  {' '.join(e.get('caliber', '').split())[:70]}")
    print("要人批准：", C.approvals(ans))
sys.exit(1 if bad else 0)
