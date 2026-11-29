#!/usr/bin/env python3
r"""简繁体互搜：把关键词里的每个汉字换成"这个字的简体、繁体、港台异体"字符组，再补上常见的港式说法，给 cs 等工具拼正则用。

为什么要有：美亚杯的检材是香港背景，聊天、短信、文件名多为繁体（銀行、驗證碼、陳立），题目和想到的关键词是简体，
按字面搜会整片漏掉（2026-11-13 用去年个人赛的手机实测：cs 银行 搜不到 WhatsApp 里的「銀行」）。
- 同一个字的不同写法：Windows 自带的 LCMapStringEx（一对一）加下面一张一对多和港式异体的补充表（_GROUPS）。
  拿不到系统表时只用补充表，不报错。
- 用词不同（短信/短訊、登录/登入、文件/檔案、账户/戶口）：下面的 _HK_WORDS，搜其中一个说法时把同组的也一起搜。
  表里没有的说法还得自己换词。

用它的工具：cs（默认就折叠）、sqlq.py --find、wa.py --grep / --chat、pst.py --find；都可以加 --exact 只搜原字。

  python tools/zhvar.py 银行 张三 干净 短信验证码      看每个词会被搜成什么
"""
import functools
import re
import sys

# 一对多和港台异体：一组里的字互相当成同一个字搜（宁可多搜到，不漏）
_GROUPS = """
发發髮 干幹乾榦 后後 里裡裏 面麵麪 系係繫 只隻祇衹 台臺檯颱枱 历歷曆 钟鐘鍾 复復複覆 汇匯彙滙 获獲穫 尽盡儘 脏臟髒
团團糰 须須鬚 饥飢饑 签簽籤 蒙矇濛懞 弥彌瀰 纤纖縴 苏蘇囌甦 坛壇罈 征徵 制製 准準 冲衝沖 采採 范範 姜薑 咸鹹 仆僕
朴樸 松鬆 斗鬥 谷穀 几幾 丑醜 云雲 余餘 划劃 卷捲 克剋 困睏 了瞭 霉黴 辟闢 舍捨 术術 涂塗 托託 万萬 吁籲 佣傭 游遊
于於 御禦 愿願 岳嶽 症癥 致緻 志誌 周週 朱硃 筑築 注註 庄莊 板闆 表錶 别別彆 卜蔔 才纔 虫蟲 党黨 淀澱 冬鼕 恶惡噁
丰豐 刮颳 柜櫃 合閤 回迴 伙夥 家傢 借藉 据據 夸誇 腊臘 蜡蠟 累纍 厘釐 帘簾 岭嶺 宁寧甯 苹蘋 千韆 秋鞦 确確 沈瀋
胜勝 适適 体體 挽輓 席蓆 向嚮 旋鏇 压壓 痒癢 样樣 药藥 涌湧 种種 布佈 当當噹 荡蕩盪 抵牴 雇僱 挂掛 胡鬍衚 奸姦
径徑逕 局侷 扑撲 栖棲 升昇陞 尸屍 叹嘆歎 炮砲 凶兇 熏燻 烟煙菸 欲慾 咽嚥 岩巖 占佔 赞贊讚 扎紮 迹跡蹟 并並併
呆獃 杯盃 它牠祂 你妳 账賬帐帳 线線綫 卫衛衞 群羣 启啟啓 床牀 峰峯 污汙汚 说說説 鸡雞鷄 钩鉤鈎 伪偽僞 为為爲
着著 厂廠厰 铺鋪舖 村邨 证證証 众眾衆 灶竈 妆妝粧 么麼麽 什甚 吃喫 够夠 强強 产產産 户戶戸 录錄録 绿綠緑 恒恆
咨諮 脱脫 税稅 悦悅 阅閱閲 锐銳鋭 兑兌 内內 没沒 温溫 吕呂 黄黃 查査 值値 真眞 教敎 青靑 清淸 静靜 净淨凈 争爭
出齣 皂皁 踪蹤 棱稜 杰傑 背揹 吊弔 扣釦 梁樑 炼煉鍊 链鏈 彩綵 蔑衊 秘祕 尝嘗嚐 馆館舘 凄淒悽 墙牆墻 却卻 绣繡綉
锈鏽銹 艳艷豔 杂雜襍 侄姪 钻鑽鉆 即卽 既旣 概槪 乡鄉鄕 脚腳 镇鎮鎭 颠顛顚 填塡 慎愼 奖獎奬 叙敘敍 彦彥 颜顏顔
晚晩 匀勻 毁毀 迭叠疊 愈癒瘉 卡咭
"""
_G = {}
for _grp in _GROUPS.split():
    for _c in _grp:
        _G[_c] = _G.get(_c, "") + _grp

# 用词不同：一行一组，同组的说法互相当同义词（用简体写，搜的时候简繁都认）。只收意思基本对等的，宁缺毋滥。
_HK_WORDS = """
短信 短讯 简讯
登录 登陆 登入
文件夹 资料夹
文件 档案
服务器 伺服器
程序 程式
账户 户口
视频 影片
照片 相片
上传 上载
链接 连结
屏幕 萤幕 荧幕
邮件 电邮
邮箱 电邮
消息 讯息
信息 讯息 资讯
打印 列印
保存 储存
硬盘 硬碟
U盘 USB手指 随身碟
数据库 资料库
网络 网路
转账 过数 转数快
取款 提款 提现
充值 增值
钱包 银包
出租车 的士 计程车
公交 巴士
地铁 港铁
快递 速递
骗子 骗徒
诈骗 骗案
报警 报案
客服 客户服务
设置 设定
默认 预设
回收站 资源回收筒
搜索 搜寻
记录 纪录
联系人 联络人
通讯录 电话簿
群聊 群组
蓝牙 蓝芽
笔记本电脑 手提电脑
计算机 电脑
手机号 电话号码
港币 港元
美元 美金
虚拟货币 加密货币 虚拟币
押金 按金
工资 薪金 薪水
合同 合约
卸载 解除安装
黑客 骇客
投资人 投资者
受害人 受害者 事主
嫌疑人 疑犯 嫌疑犯
"""

_S2T = 0x04000000  # LCMAP_TRADITIONAL_CHINESE
_T2S = 0x02000000  # LCMAP_SIMPLIFIED_CHINESE
_fn = None
_META = set("\\.+*?()|[]{}^$")


def _lcmap(s: str, flag: int) -> str:
    """Windows 自带的简繁转换（一对一）。别的系统、调用失败都原样返回。"""
    global _fn
    try:
        if _fn is None:
            import ctypes
            fn = ctypes.windll.kernel32.LCMapStringEx
            fn.restype = ctypes.c_int
            fn.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_wchar_p, ctypes.c_int,
                           ctypes.c_wchar_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
            _fn = (fn, ctypes)
        fn, ctypes = _fn
        buf = ctypes.create_unicode_buffer(len(s) * 2 + 8)
        n = fn("zh-CN", flag, s, -1, buf, len(buf), None, None, None)
        return buf.value if n > 0 and len(buf.value) == len(s) else s
    except Exception:  # noqa: BLE001
        return s


def to_trad(s: str) -> str:
    return _lcmap(s, _S2T)


def to_simp(s: str) -> str:
    return _lcmap(s, _T2S)


def is_han(ch: str) -> bool:
    return "㐀" <= ch <= "鿿" or "豈" <= ch <= "﫿"


@functools.lru_cache(maxsize=None)
def variants(ch: str) -> str:
    """一个字的全部写法（含它自己，自己排第一）。不是汉字就原样返回。"""
    if len(ch) != 1 or not is_han(ch):
        return ch
    out = [ch]
    for x in (_lcmap(ch, _S2T), _lcmap(ch, _T2S)):
        for y in x + _G.get(x, ""):
            if y not in out and is_han(y):
                out.append(y)
    for y in _G.get(ch, ""):
        if y not in out:
            out.append(y)
    return "".join(out)


def _esc(c: str) -> str:
    """只转义正则元字符：Python 的 re 和 rg（Rust 正则）都认，不用 re.escape 是因为老版 rg 不认 "\\ " 这类转义。"""
    return "\\" + c if c in _META else c


def fold_pattern(word: str) -> str:
    """按字面搜 word 的正则：有别的写法的汉字换成字符组，其余字符只转义元字符。"""
    return "".join(f"[{variants(c)}]" if len(variants(c)) > 1 else _esc(c) for c in word)


def folds(word: str) -> bool:
    """这个词里有没有带别的写法的汉字（没有就不用折叠）。"""
    return any(len(variants(c)) > 1 for c in word)


def whole(word: str) -> list:
    """整词的几种写法（原样、全繁、全简），给只能按字面搜的地方（SQL LIKE）用；一对多的字覆盖不全。"""
    out = [word]
    for x in (_lcmap(word, _S2T), _lcmap(word, _T2S)):
        if x not in out:
            out.append(x)
    return out


def _canon(s: str) -> str:
    """每个字换成它那组写法里编码最小的一个：两个词写法不同但是同一个词时，结果相同。"""
    return "".join(min(variants(c)) if is_han(c) else c.lower() for c in s)


@functools.lru_cache(maxsize=1)
def _hk_index():
    """[(这个说法的规范形, [同组其他说法（简体）…])]，长的说法排前面。"""
    idx = {}
    for ln in _HK_WORDS.strip().splitlines():
        grp = ln.split()
        for m in grp:
            idx.setdefault(_canon(m), [])
            idx[_canon(m)] += [o for o in grp if o != m and o not in idx[_canon(m)]]
    return sorted(idx.items(), key=lambda kv: -len(kv[0]))


def hk_alts(word: str, limit: int = 6) -> list:
    """word 里含有 _HK_WORDS 的说法时，返回换成同组其他说法后的词（简体）。
    从左到右每处取最长的说法，一次只换一处（转账记录 → 过数记录、转数快记录、转账纪录）。"""
    cw = _canon(word)
    index = _hk_index()
    sites, i = [], 0
    while i < len(cw):
        for key, others in index:  # 已按长度从长到短排
            if cw.startswith(key, i):
                sites.append((i, len(key), others))
                i += len(key) - 1
                break
        i += 1
    out = []
    for i, n, others in sites:
        for o in others:
            alt = word[:i] + o + word[i + n:]
            if _canon(alt) != cw and alt not in out:
                out.append(alt)
    return out[:limit]


def expand(words, vocab: bool = True):
    """给 cs 用。返回 (要搜的词列表（原词在前，补的港式说法在后）, 补进来的港式说法（繁体，给人看）, 有没有做简繁折叠)。"""
    out, seen, added, folded = [], set(), [], False
    for w in words:
        if w and fold_pattern(w) not in seen:
            seen.add(fold_pattern(w))
            out.append(w)
        folded = folded or folds(w)
    for w in list(out) if vocab else []:
        for alt in hk_alts(w):
            if fold_pattern(alt) not in seen:
                seen.add(fold_pattern(alt))
                out.append(alt)
                added.append(to_trad(alt))
    return out, added, folded


def _unit(c: str, icase: bool) -> str:
    """一个字符可以是哪几个字符：汉字是它的各种写法；不分大小写时，字母是大小写两个。"""
    v = variants(c)
    if len(v) == 1 and icase:
        lo, up = c.lower(), c.upper()
        if lo != up and len(lo) == 1 and len(up) == 1:
            v = c + (up if c == lo else lo)
    return v


def _cls(v: str) -> str:
    if len(v) == 1:
        return _esc(v)
    return "[" + "".join("\\" + x if x in "\\]^-[" else x for x in v) + "]"


def search_regex(words, icase: bool = True) -> str:
    """几个词（"或"的关系）拼成一条给 Python re 用的正则，不要再加 re.I（大小写已经写进字符组）。
    写成「[所有词的首字符](?:(?<=[词1首字符])词1其余|…)」：开头是单个字符组，re 才会先快速扫描首字符再匹配，
    直接写成 词1|词2 而每个词又以字符组开头时，re 每个位置都要试一遍，实测慢三倍多。rg 不支持 (?<=)，给 rg 用 fold_pattern。"""
    alts = [[_unit(c, icase) for c in w] for w in words if w]
    if not alts:
        return "(?!)"
    firsts = "".join(dict.fromkeys("".join(u[0] for u in alts)))
    branches = [f"(?<={_cls(u[0])})" + "".join(_cls(x) for x in u[1:]) for u in alts]
    return _cls(firsts) + "(?:" + "|".join(dict.fromkeys(branches)) + ")"


# ---------- 给按"包含"匹配的工具用：sqlq.py --find、wa.py --grep / --chat、pst.py --find ----------

def note_of(added, folded: bool) -> str:
    """给人看的一句说明；没有可折叠的字、也没补港式说法时是空串。"""
    if not (folded or added):
        return ""
    return "简繁体一起搜" + (f"，另加港式说法 {'、'.join(added)}" if added else "") + "，只搜原字加 --exact"


def searcher(words, vocab: bool = True):
    """返回 (search, note)。search(text) → (起点, 长度) 或 None：几个词任一命中，不分大小写，
    简体、繁体、港式写法一起认；vocab 时再补常见的港式说法。note 见 note_of。"""
    zwords, added, folded = expand([w for w in words if w], vocab)
    rx = re.compile(search_regex(zwords, True))

    def search(text):
        m = rx.search(text)
        return (m.start(), m.end() - m.start()) if m else None

    return search, note_of(added, folded)


def glob_pattern(word: str, icase: bool = True) -> str:
    """SQLite GLOB 的"包含 word"模式：汉字换成各种写法的字符组。GLOB 分大小写，不分大小写时字母写成大小写两个。
    GLOB 里 * ? [ 有特殊含义，包进字符组；% _ \\ 在 GLOB 里就是普通字符。"""
    out = []
    for c in word:
        v = _unit(c, icase)
        out.append("[" + v + "]" if len(v) > 1 else "[" + c + "]" if c in "*?[" else c)
    return "*" + "".join(out) + "*"


def _balt(forms) -> bytes:
    return re.escape(forms[0]) if len(forms) == 1 else b"(?:" + b"|".join(re.escape(x) for x in forms) + b")"


def bytes_regex(words, icase: bool = True, encs=("utf-8", "utf-16-le")) -> bytes:
    """在二进制里找这些词的字节正则：几个词任一命中，按 encs 里的编码，任何偏移。
    和 search_regex 一个写法：开头是单个字节的字符组，re 才会先快速扫首字节再细比。"""
    firsts, branches = [], []
    for enc in encs:
        for w in words:
            if not w:
                continue
            tail = b"".join(_balt([x.encode(enc) for x in _unit(c, icase)]) for c in w[1:])
            for x in _unit(w[0], icase):
                b = x.encode(enc)
                firsts.append(b[:1])
                branches.append(b"(?<=" + re.escape(b[:1]) + b")" + re.escape(b[1:]) + tail)
    if not branches:
        return b"(?!)"
    return (b"[" + b"".join(re.escape(x) for x in dict.fromkeys(firsts)) + b"](?:"
            + b"|".join(dict.fromkeys(branches)) + b")")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    print("系统转换表：" + ("可用" if _lcmap("银", _S2T) == "銀" else "不可用（只用补充表）"))
    for w in sys.argv[1:]:
        alts = hk_alts(w)
        print(f"{w}  →  正则 {fold_pattern(w)}" + (f"   另搜港式说法 {' / '.join(to_trad(a) for a in alts)}" if alts else ""))
