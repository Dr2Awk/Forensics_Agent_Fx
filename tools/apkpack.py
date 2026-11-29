#!/usr/bin/env python3
r"""APK 一次看全：打包平台、加固、包里写死的产品名/项目名、源码链接、服务器地址。只读，不解包到磁盘，不运行样本。

  python tools/apkpack.py <包名 | app.apk | 目录> [更多…] [--all] [--list]
    包名      例如 com.example.chat：自动在火眼挂载的分区（case/火眼/mounts.tsv）里找
              app/<包名>-*/base.apk 和数据目录 data/<包名>/，两边一起看
    app.apk   任何 APK / XAPK（火眼挂载里的、fslist cp 拷出来的都行）
    目录      解包目录，或火眼挂载里的 /data/<包名> 数据目录
    --all     每类结果全部列出（默认每类前 12 条）
    --list    另外列出全部 .so

输出：
  打包平台    DCloud（开发框架 uni-app/5+App）、Flutter、React Native、Cordova、Capacitor、APICloud、AppCan、易安卓、Unity、Cocos、Xamarin、Qt、Weex
  加固        360、腾讯乐固、梆梆、爱加密、阿里、百度、网易易盾等（按 .so 名）
  应用标识    uni-app 的 manifest.json（name、appid、版本）、页面标题 titleText / appname
  产品名候选  包里写死的"××IM"、"您已成为××的用户"、"欢迎使用××"、"××商业版/开源版/付费说明"、Copyright 行
  源码链接    gitee / github / gitlab / gitcode 地址
  服务器      http(s)/ws(s) 地址按主机汇总（附路径例）、IP:端口、baseUrl/wsUrl 之类的接口配置
"产品名候选"和"标题"是包里写死的字符串，改名换皮的 App 常在这里留下原项目名。问"基于哪个开源项目二开"先看这里，
再用 cs 到所有检材（服务器的项目目录、README、package.json、pom.xml）核对；不要只搜自己想到的候选名。
加固只看 .so 名，结论要结合 dex 数量/大小核对。
"""
import json
import os
import re
import sys
import time
import zipfile
from collections import Counter, defaultdict
from io import BytesIO
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CASE = ROOT / "case"
TOP = 12
TIME_CAP = 90          # 秒：超过就停止扫内容，已有结果照常输出
TEXT_BUDGET = 300 << 20

SIGS = [
    ("360 加固", r"libjiagu|libprotectClass|\.appkey$|jiagu"),
    ("腾讯乐固 / 御安全", r"libshell[ax]?-|libshell\w*\.so|libtup\.so|tencent_stub|libmix\.so"),
    ("梆梆加固", r"libsecexe|libsecmain|libSecShell|libsecpreload|bangcle"),
    ("梆梆企业版", r"libDexHelper"),
    ("爱加密", r"libexec\.so|libexecmain|ijiami|ijm_lib"),
    ("阿里聚安全", r"libmobisec|aliprotector|libsgmain"),
    ("百度加固", r"libbaiduprotect|baiduprotect"),
    ("网易易盾", r"libnesec|nis_"),
    ("娜迦", r"libchaosvmp|libddog|libfdog"),
    ("顶象", r"libx3g|dx_protect"),
    ("几维安全", r"libkwscmm|kiwi"),
    ("通付盾", r"libegis|libNSaferOnly"),
    ("海云安", r"libitsec"),
    ("UPX/通用压缩壳", r"upx"),
]

# 打包平台：(名称, 文件路径特征, dex 里的类名前缀)
PLATFORMS = [
    ("DCloud（数字天堂，HBuilderX 云打包）", r"(^|/)apps/__UNI__\w+/|dcloud_control\.xml$|(^|/)dcloud_\w+\.(xml|json)$", b"Lio/dcloud/"),
    ("Flutter", r"(^|/)flutter_assets/|libflutter\.so$", b"Lio/flutter/"),
    ("React Native", r"index\.android\.bundle$|libreactnativejni\.so$", b"Lcom/facebook/react/"),
    ("Cordova / PhoneGap", r"(^|/)www/cordova(_plugins)?\.js$", b"Lorg/apache/cordova/"),
    ("Ionic Capacitor", r"capacitor\.config\.json$", b"Lcom/getcapacitor/"),
    ("APICloud", r"^assets/widget/", b"Lcom/uzmap/"),
    ("AppCan", r"^assets/widget/config\.xml$", b"Lorg/zywx/wbpalmstar/"),
    ("易安卓（E4A）", None, b"Lcom/e4a/runtime/"),
    ("Unity", r"libunity\.so$|^assets/bin/Data/", b"Lcom/unity3d/"),
    ("Cocos", r"libcocos\w*\.so$", b"Lorg/cocos2dx/"),
    ("Xamarin / .NET", r"libmonodroid\.so$|libmonosgen|^assemblies/", b"Lmono/android/"),
    ("Qt", r"libQt[56]Core", b"Lorg/qtproject/"),
    ("Weex", None, b"Lcom/taobao/weex/"),
]

H5_RE = re.compile(r"(^|/)(apps/__UNI__\w+/www/|www/|widget/|public/|flutter_assets/)|index\.android\.bundle$", re.I)
TEXT_EXT = re.compile(r"\.(js|mjs|json|html?|xml|properties|txt|conf|ini|ya?ml|vue|nvue|bundle|config|env)$", re.I)
MANIFEST_RE = re.compile(r"(^|/)apps/__UNI__\w+/www/manifest\.json$")
UNI_ROOT = re.compile(r"(^|/)apps/__UNI__\w+/www/")
UESC = re.compile(r"\\u([0-9a-fA-F]{4})")

CN_IM = re.compile(r"([\u4e00-\u9fa5]{2,8})IM(?![A-Za-z])")
NAME_PATS = [
    re.compile(r"(?<![A-Za-z])[A-Z][a-z][A-Za-z]{0,10}IM(?![A-Za-z])"),
    re.compile(r"(?<![\w\-/.])[a-z][a-z0-9]{1,11}-im(?![\w\-])"),
    re.compile(r"(?:您已成为|欢迎使用|欢迎来到|欢迎登录|欢迎加入|感谢使用)[^\s\"'<>，。,.!！:：;；()（）]{2,16}"),
    re.compile(r"[\u4e00-\u9fa5A-Za-z0-9\-]{2,16}?(?:商业版|开源版|社区版|专业版|企业版|付费说明|授权说明)"),
]
COPY_PAT = re.compile(r"(?:Copyright|版权所有)\s*(?:©|\(c\)|&copy;)?\s*[^\n\"'<>\\*]{3,50}")
TITLE_PAT = re.compile(r"(titleText|navigationBarTitleText|appname|appName|app_name|appTitle)\\?[\"']?\s*[:=]\s*\\?[\"']([^\"'\\<>\n]{1,30})\\?[\"']")
LINK_PAT = re.compile(r"https?://(?:www\.)?(?:gitee\.com|github\.com|gitlab\.com|gitcode\.(?:com|net)|coding\.net|bitbucket\.org)/[A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-]+)?")
LINK_HOST = re.compile(r"(^|\.)(gitee\.com|github\.com|gitlab\.com|gitcode\.(com|net)|coding\.net|bitbucket\.org)$")
URL_PAT = re.compile(r"(?<![A-Za-z0-9])(https?|wss?)://([A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*(?::\d{2,5})?)(/[A-Za-z0-9._~\-/%]*)?")
IP_PAT = re.compile(r"(?<![\d.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?::(\d{2,5}))?(?![\d.])")
IP_SKIP = {"0.0.0.0", "127.0.0.1", "255.255.255.255", "255.255.255.0"}
CONF_PAT = re.compile(r"(baseUrl|baseURL|BASE_URL|apiUrl|apiURL|API_URL|serverUrl|serverURL|wsUrl|wsURL|WS_URL|socketUrl|socketURL|imUrl|imURL|baseApi|BASE_API|uploadUrl|fileUrl)\\?[\"']?\s*[:=]\s*\\?[\"']((?:https?|wss?)://[^\"'\\\s]{3,80}|/[A-Za-z0-9_./\-]{1,80})\\?[\"']")
NOISE_HOST = re.compile(
    r"(^|\.)(w3\.org|schemas\.android\.com|android\.com|apache\.org|xmlpull\.org|ns\.adobe\.com|adobe\.com|schemas\.microsoft\.com|"
    r"xmlsoap\.org|purl\.org|json-schema\.org|mozilla\.org|example\.(com|org|net)|xml\.org|openxmlformats\.org|googleapis\.com|"
    r"gstatic\.com|google\.com|googlesource\.com|goo\.gl|jquery\.com|reactjs\.org|fb\.me|npmjs\.(com|org)|vuejs\.org|github\.io|"
    r"creativecommons\.org|feross\.org|bit\.ly|ietf\.org|unicode\.org|ecma-international\.org|opensource\.org|spdx\.org|"
    r"jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com|momentjs\.com|lodash\.com|babeljs\.io|webpack\.js\.org|quilljs\.com|"
    r"whatwg\.org|tc39\.es|nodejs\.org|highlightjs\.org)$", re.I)
SDK_HOST = re.compile(
    r"(^|\.)(dcloud\.net\.cn|dcloud\.io|flutter\.dev|reactnative\.dev|apicloud\.com|appcan\.cn|unity3d\.com|cocos\.com|"
    r"umeng\.com|umengcloud\.com|jpush\.cn|jiguang\.cn|getui\.com|igexin\.com|qq\.com|tencent\.com|weixin\.qq\.com|alipay\.com|"
    r"alipayobjects\.com|aliyuncs\.com|baidu\.com|bdimg\.com|amap\.com|autonavi\.com|bytedance\.com|pangle\.cn|taobao\.com|"
    r"tmall\.com|huawei\.com|hicloud\.com|xiaomi\.com|mi\.com|vivo\.com\.cn|oppo\.com|heytapmobi\.com|meizu\.com|apple\.com|"
    r"facebook\.com|twitter\.com|sina\.com\.cn|weibo\.com|bugly\.qq\.com|qcloud\.com|myqcloud\.com)$", re.I)


class Rep:
    def __init__(self):
        self.t0 = time.time()
        self.cnt = defaultdict(Counter)
        self.src = defaultdict(set)
        self.paths = defaultdict(Counter)
        self.cn = Counter()
        self.cn_src = defaultdict(set)
        self.platform = defaultdict(list)
        self.packer = []
        self.dexinfo = []
        self.manifest = []
        self.h5 = []
        self.sos = []
        self.budget = 0
        self.truncated = False

    def late(self):
        if time.time() - self.t0 > TIME_CAP:
            self.truncated = True
            return True
        return False

    def add(self, cat, val, src):
        val = val.strip()
        if val:
            self.cnt[cat][val] += 1
            self.src[(cat, val)].add(src)


def scan_text(rep, text, src, binary=False):
    if "\\u" in text:
        text = UESC.sub(lambda m: chr(int(m.group(1), 16)), text)
    for m in CN_IM.finditer(text):
        run = m.group(1)
        for k in range(2, len(run) + 1):
            s = run[-k:] + "IM"
            rep.cn[s] += 1
            rep.cn_src[s].add(src)
    for i, pat in enumerate(NAME_PATS):
        for m in pat.finditer(text):
            s = m.group(0)
            if i == 0 and sum(ch.islower() for ch in s) < 3:  # UpIM、ZxIM 这类混淆类名不要
                continue
            rep.add("产品名", s, src)
    if not binary:  # dex 里的字符串首尾相连，Copyright 会连上无关字符串
        for m in COPY_PAT.finditer(text):
            rep.add("版权", m.group(0), src)
    for m in TITLE_PAT.finditer(text):
        rep.add("标题", f"{m.group(1)} = {m.group(2)}", src)
    for m in LINK_PAT.finditer(text):
        rep.add("源码链接", m.group(0).rstrip("./"), src)
    for m in URL_PAT.finditer(text):
        scheme, host, path = m.group(1).lower(), m.group(2).lower(), m.group(3) or ""
        hn = host.split(":")[0]
        if ("." not in hn and hn != "localhost") or NOISE_HOST.search(hn) or LINK_HOST.search(hn):
            continue
        key = f"{scheme}://{host}"
        rep.add("服务器", key, src)
        if len(path) > 1:
            rep.paths[key][path[:60]] += 1
    for m in IP_PAT.finditer(text):
        ip, port = m.group(1), m.group(2)
        if ip in IP_SKIP or ip.startswith("0.") or (binary and not port):
            continue
        rep.add("IP", f"{ip}:{port}" if port else ip, src)
    for m in CONF_PAT.finditer(text):
        rep.add("接口配置", f"{m.group(1)} = {m.group(2)}", src)


def detect_platform(names, label, rep):
    for name, fre, _cls in PLATFORMS:
        if fre:
            hit = next((n for n in names if re.search(fre, n)), None)
            if hit:
                rep.platform[name].append(f"{label} 里有 {hit}")
    roots = []
    for n in names:
        m = UNI_ROOT.search(n)
        if m and n[: m.end()] not in roots:
            roots.append(n[: m.end()])
    rep.h5 += [f"{label}：{r}" for r in roots]


def parse_manifest(data, src, rep):
    try:
        j = json.loads(data.decode("utf-8", "ignore"))
    except ValueError:
        return
    ver = j.get("version") or {}
    ver_s = f"{ver.get('name')}（{ver.get('code')}）" if isinstance(ver, dict) else str(ver)
    raw = data.decode("utf-8", "ignore")
    kind = "uni-app" if ('"uni-app"' in raw or "uni-v3" in raw or "uniStatistics" in raw) else "5+App"
    rep.manifest.append(f"{kind} manifest（{src}）：name={j.get('name')}，appid={j.get('id') or j.get('appid')}，版本 {ver_s}"
                        + (f"，描述 {j.get('description')}" if j.get("description") else ""))


def scan_zip(z, label, rep, depth=0):
    names = z.namelist()
    detect_platform(names, label, rep)
    dex = [(n, z.getinfo(n).file_size) for n in names if re.fullmatch(r"classes\d*\.dex", n)]
    rep.dexinfo.append(f"{label}：{len(names)} 个文件，dex：{', '.join(f'{n}({s // 1024}KB)' for n, s in dex) or '无'}")
    hits = []
    for vendor, pat in SIGS:
        m = [n for n in names if re.search(pat, n, re.I)]
        if m:
            hits.append(f"{vendor}：{', '.join(m[:6])}")
    rep.packer += [f"{label} 命中 {h}" for h in hits]
    if len(dex) == 1 and dex[0][1] < 200 * 1024 and hits:
        rep.packer.append(f"{label} 只有一个很小的 classes.dex，符合加固后壳 dex 的特征")
    rep.sos += [f"{label}: {n}" for n in names if n.endswith(".so")]
    for n in names:
        zi = z.getinfo(n)
        if zi.is_dir() or rep.late():
            continue
        low = n.lower()
        try:
            if re.fullmatch(r"classes\d*\.dex", n):
                if zi.file_size > (80 << 20):
                    continue
                data = z.read(n)
                for name, _fre, cls in PLATFORMS:
                    if cls and cls in data:
                        rep.platform[name].append(f"{label} 的 {n} 里有 {cls.decode()}")
                scan_text(rep, data.decode("utf-8", "ignore"), f"{label}:dex", binary=True)
            elif n == "resources.arsc" and zi.file_size < (40 << 20):
                data = z.read(n)
                scan_text(rep, data.decode("utf-8", "ignore"), f"{label}:资源", binary=True)
                scan_text(rep, data.decode("utf-16-le", "ignore"), f"{label}:资源", binary=True)
            elif low.endswith(".apk") and depth == 0 and zi.file_size < (400 << 20):
                with zipfile.ZipFile(BytesIO(z.read(n))) as z2:
                    scan_zip(z2, f"{label}!{n}", rep, depth + 1)
            elif ((low.startswith(("assets/", "res/raw/")) and TEXT_EXT.search(low))
                  or low.endswith(("index.android.bundle", "/libapp.so"))):
                if zi.file_size > (40 << 20) or rep.budget > TEXT_BUDGET:
                    continue
                data = z.read(n)
                rep.budget += len(data)
                src = f"{label}:H5包" if H5_RE.search(n) else f"{label}:assets"
                scan_text(rep, data.decode("utf-8", "ignore"), src, binary=low.endswith(".so"))
                if MANIFEST_RE.search(n):
                    parse_manifest(data, f"{label}:{n}", rep)
        except (zipfile.BadZipFile, OSError, RuntimeError, NotImplementedError) as e:
            rep.dexinfo.append(f"{label}：{n} 读不了（{e}）")


def scan_dir(d: Path, label, rep, found_apks):
    names = []
    for root, _dirs, files in os.walk(d, onerror=lambda _e: None):
        for f in files:
            p = os.path.join(root, f)
            rel = os.path.relpath(p, d).replace("\\", "/")
            names.append(rel)
            low = f.lower()
            if low.endswith((".apk", ".xapk", ".apks")):
                found_apks.append(Path(p))
                continue
            if not TEXT_EXT.search(low) or rep.late():
                continue
            try:
                size = os.path.getsize(p)
                if size > (40 << 20) or rep.budget > TEXT_BUDGET:
                    continue
                with open(p, "rb") as fh:
                    data = fh.read()
            except OSError:
                continue
            rep.budget += len(data)
            scan_text(rep, data.decode("utf-8", "ignore"), label)
            if MANIFEST_RE.search(rel):
                parse_manifest(data, f"{label}:{rel}", rep)
    detect_platform(names, label, rep)


def mount_roots():
    mt = CASE / "火眼" / "mounts.tsv"
    roots = []
    if mt.exists():
        for ln in mt.read_text(encoding="utf-8").splitlines()[1:]:
            parts = ln.split("\t")
            if len(parts) >= 3 and parts[2].strip() and Path(parts[2].strip()).is_dir():
                roots.append(Path(parts[2].strip()))
    return roots


def find_by_pkg(pkg):
    apks, dirs = [], []
    for r in mount_roots():
        for pat in (f"app/{pkg}-*/base.apk", f"app/~~*/{pkg}-*/base.apk",
                    f"data/app/{pkg}-*/base.apk", f"data/app/~~*/{pkg}-*/base.apk"):
            apks += [x for x in sorted(r.glob(pat)) if x.is_file()]
        for sub in (f"data/{pkg}", f"data/data/{pkg}", f"user/0/{pkg}", f"user_de/0/{pkg}",
                    f"Android/data/{pkg}", f"0/Android/data/{pkg}", f"media/0/Android/data/{pkg}"):
            q = r / sub
            if q.is_dir():
                dirs.append(q)
    return apks, dirs


def tsv_hint(pkg):
    hits = []
    for tsv in sorted(CASE.glob("*/files.tsv")):
        try:
            with open(tsv, encoding="utf-8", errors="ignore") as fh:
                for ln in fh:
                    if pkg in ln and ln.rstrip("\n").split("\t")[1:2] and ln.split("\t")[1].endswith(".apk"):
                        hits.append((tsv.parent.name, ln.split("\t")[0], ln.split("\t")[1]))
        except OSError:
            continue
    if not hits:
        print(f"火眼挂载和 case/*/files.tsv 里都没找到 {pkg} 的 APK。先 cs {pkg} 确认包名，或直接给 APK 路径。")
        return
    print("火眼挂载里没找到（火眼没开或没挂载）。镜像里的 APK（镜像路径见 case/MAP.md）：")
    for name, fs, path in hits[:6]:
        print(f'  [{name}] dx tools/fslist.py cp <镜像> "{fs}:{path}" -o tmp/   然后 python tools/apkpack.py tmp/{path.rsplit("/", 1)[-1]}')


def ranked(rep, cat, top):
    items = []
    for val, c in rep.cnt[cat].items():
        srcs = rep.src[(cat, val)]
        items.append((not any(not s.endswith((":dex", ":资源")) for s in srcs), -c, val, c, srcs))
    items.sort()
    return [(v, c, s) for _x, _y, v, c, s in items[:top]]


def cn_names(rep):
    maxext = Counter()
    for s, c in rep.cn.items():
        parent = s[1:]
        if len(parent) >= 4:
            maxext[parent] = max(maxext[parent], c)
    keep = {s: c for s, c in rep.cn.items() if c > maxext[s]}
    # "您已成为XX的用户" 这类带前文的长串：有出现更多的短后缀（XX）就不再单列
    return {s: c for s, c in keep.items() if not any(keep.get(s[i:], 0) > c for i in range(1, len(s) - 3))}


def fmt_src(srcs):
    return "、".join(sorted(srcs))[:80]


def show(rep, top, list_so):
    print("打包平台：")
    if rep.platform:
        dcloud = any(n.startswith("DCloud") for n in rep.platform)
        for name, ev in rep.platform.items():
            ev = list(dict.fromkeys(ev))
            note = "（uni-app 的 nvue 渲染引擎自带，不是另一个打包平台）" if name == "Weex" and dcloud else ""
            print(f"  ✔ {name}{note}：{'；'.join(ev[:3])}{' 等' if len(ev) > 3 else ''}")
        if dcloud:
            kinds = [m.split(" ", 1)[0] for m in rep.manifest]
            fw = "uni-app" if "uni-app" in kinds else ("5+App" if kinds else "uni-app 或 5+App（没找到 manifest.json）")
            print(f"  开发框架：{fw}")
            print(f"  答题：问「打包平台」答 DCloud；问「打包工具 / 开发工具（IDE）」答 HBuilderX；"
                  f"问「开发框架 / 用什么框架开发」才答 {fw.split('（')[0]}")
    else:
        print("  未命中常见跨平台框架特征（多半是原生 Java/Kotlin 开发）")
    for m in rep.manifest:
        print(f"  {m}")
    for h in list(dict.fromkeys(rep.h5))[:6]:
        print(f"  H5 包位置 {h}")
    print("加固：")
    for p in rep.packer or ["未命中常见加固特征（可能未加固，或是不常见的壳）"]:
        print(f"  {p}")
    for d in rep.dexinfo:
        print(f"  {d}")

    names = []
    for s, c in cn_names(rep).items():
        srcs = rep.cn_src[s]
        names.append((not any(not x.endswith((":dex", ":资源")) for x in srcs), -c, s, c, srcs))
    for v, c, srcs in ranked(rep, "产品名", 10 ** 9):
        names.append((not any(not x.endswith((":dex", ":资源")) for x in srcs), -c, v, c, srcs))
    names.sort()
    print("产品名候选（包里写死的名字，改名换皮的 App 常留着原项目名）：")
    for _a, _b, v, c, srcs in names[:top] or []:
        print(f"  {v}  ×{c}  （{fmt_src(srcs)}）")
    if not names:
        print("  无")
    for cat, title in (("标题", "页面标题 / 应用名"), ("版权", "版权行"), ("源码链接", "源码链接"),
                       ("服务器", "服务器（按主机）"), ("IP", "IP / 端口"), ("接口配置", "接口配置")):
        rows = ranked(rep, cat, 5 if cat == "版权" and top == TOP else top)
        print(f"{title}：" + ("" if rows else "无"))
        for v, c, srcs in rows:
            extra = ""
            if cat == "服务器" and rep.paths.get(v):
                extra = "  路径例 " + ", ".join(p for p, _n in rep.paths[v].most_common(3))
            mark = "  [第三方/平台]" if cat == "服务器" and SDK_HOST.search(v.split("://", 1)[-1].split(":")[0]) else ""
            print(f"  {v}  ×{c}{mark}{extra}  （{fmt_src(srcs)}）")
    if list_so:
        print(".so 列表：")
        for s in rep.sos:
            print(f"  {s}")
    if rep.truncated:
        print(f"⚠ 超过 {TIME_CAP} 秒，后面的内容没扫完，结果可能不全。")


def run_one(target, top, list_so):
    rep = Rep()
    p = Path(target)
    apks, dirs = [], []
    if p.is_file():
        apks = [p]
    elif p.is_dir():
        dirs = [p]
    elif re.fullmatch(r"[A-Za-z][\w]*(\.[\w]+)+", target):
        apks, dirs = find_by_pkg(target)
        if not apks and not dirs:
            tsv_hint(target)
            return 1
    else:
        print(f"找不到：{target}（给包名、APK 路径或目录）")
        return 1
    print(f"== {target} ==")
    found = []
    for d in dirs:
        print(f"目录：{d}")
        scan_dir(d, "数据目录" if p != d else "目录", rep, found)
    seen = set()
    for i, a in enumerate(apks + found):
        key = str(a).lower()
        if key in seen:
            continue
        seen.add(key)
        try:
            size = a.stat().st_size
        except OSError:
            size = 0
        label = "APK" if len(apks + found) == 1 else f"APK{i + 1}"
        print(f"{label}：{a}（{size / 1048576:.1f} MB）")
        try:
            with zipfile.ZipFile(a) as z:
                scan_zip(z, label, rep)
        except (zipfile.BadZipFile, OSError) as e:
            print(f"  打不开：{e}（不是 zip，或文件不完整）")
    show(rep, top, list_so)
    print(f"用时 {time.time() - rep.t0:.1f} 秒")
    return 0


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    flags = {a for a in sys.argv[1:] if a.startswith("--")}
    if not args:
        print(__doc__)
        return 1
    top = 10 ** 9 if "--all" in flags else TOP
    rc = 0
    for a in args:
        rc |= run_one(a, top, "--list" in flags)
    return rc


if __name__ == "__main__":
    sys.exit(main())
