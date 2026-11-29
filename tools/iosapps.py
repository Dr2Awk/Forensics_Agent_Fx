r"""iPhone 上装了哪些 App、各是什么名字、版本、什么时候装的、最近什么时候用过：一次列全，每个值都带出处。
适用：iTunes 备份解开的提取目录（var/mobile/Applications/<包名>/…），也认文件系统级提取（Containers/Data/Application/<UUID>/ 靠元数据 plist 认包名）。
看的地方：每个 App 自己的 Library/Preferences/*.plist（和它的 group 容器）里名字带 install / fresh / first launch / version / last launch 的键；
Documents 下的 locales/<版本>_<构建号> 目录名；version_history.plist；iTunes 的 Manifest.plist / Info.plist；文件系统级提取里的 iTunesMetadata.plist、
mobile_installation.log；KeyChain.json 里属于这个 App 的条目的最早创建时间（只取时间，不输出任何口令/账号内容）。

用法：
  python tools/iosapps.py <case 目录 / 提取目录>                  全部第三方 App 一览（苹果自带的用 --all 才列）
  python tools/iosapps.py <…> --app instagram                      只看名字/包名含这个词的 App，列出所有相关键
选项：--tz 8  --all
"""
import argparse
import json
import os
import plistlib
import re
import struct
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
TZH = 8.0
UNIX0 = datetime(1970, 1, 1, tzinfo=timezone.utc)
COCOA0 = datetime(2001, 1, 1, tzinfo=timezone.utc)

# 常见包名 → App 名（只收确定的；容易认错的特别标出来）
NAMES = {
    "com.burbn.instagram": "Instagram", "com.burbn.barcelona": "Threads（Meta 的 Threads，不是 Instagram）",
    "net.whatsapp.WhatsApp": "WhatsApp", "net.whatsapp.WhatsAppSMB": "WhatsApp Business", "com.tencent.xin": "微信 WeChat",
    "com.tencent.mqq": "QQ", "com.tencent.ww": "企业微信", "ph.telegra.Telegraph": "Telegram", "jp.naver.line": "LINE",
    "org.whispersystems.signal": "Signal", "com.facebook.Facebook": "Facebook", "com.facebook.Messenger": "Messenger",
    "com.atebits.Tweetie2": "X（Twitter）", "com.zhiliaoapp.musically": "TikTok", "com.ss.iphone.ugc.Aweme": "抖音",
    "com.alipay.iphoneclient": "支付宝", "com.taobao.taobao4iphone": "淘宝", "com.google.chrome.ios": "Chrome",
    "com.google.Gmail": "Gmail", "com.google.Maps": "Google 地图", "com.google.ios.youtube": "YouTube",
    "com.hammerandchisel.discord": "Discord", "com.viber": "Viber", "com.skype.skype": "Skype", "com.openai.chat": "ChatGPT",
    "com.quora.app.Experts": "Poe", "com.estmob.paprika": "Send Anywhere", "im.token.app": "imToken", "io.metamask.MetaMask": "MetaMask",
    "com.sixdays.trust": "Trust Wallet", "com.czzhao.binance": "Binance", "com.vilcsak.bitcoin2": "Coinbase",
    "com.xingin.discover": "小红书", "com.sina.weibo": "微博", "com.laiwang.DingTalk": "钉钉", "com.baidu.netdisk": "百度网盘",
    "us.zoom.videomeetings": "Zoom", "com.toyopagroup.picaboo": "Snapchat", "com.iwilab.KakaoTalk": "KakaoTalk",
    "com.spotify.client": "Spotify", "com.netflix.Netflix": "Netflix", "com.ubercab.UberClient": "Uber", "com.waze.iphone": "Waze",
    "com.apple.mobilesafari": "Safari", "com.apple.MobileSMS": "信息 iMessage", "com.apple.mobilenotes": "备忘录",
    "com.apple.mobileslideshow": "照片", "com.apple.Maps": "苹果地图", "com.apple.mobilemail": "邮件", "com.apple.mobilephone": "电话",
    "com.apple.freeform": "无边记 Freeform", "com.apple.AppStore": "App Store", "com.apple.tv": "Apple TV", "is.workflow.my.app": "快捷指令",
}
K_INSTALL = re.compile(r"install|(?<!re)fresh|first.?(launch|run|open|start|use|seen)|firstlaunch|firstrun|onboard.?date", re.I)
K_LAST = re.compile(r"last.?(launch|open|active|run|foreground|login|used|session)|recent.?launch", re.I)
K_VER = re.compile(r"(^|[^a-z])(short)?version|build.?(num|ver)|app.?ver|bundleversion", re.I)
VER_RE = re.compile(r"^\d+(\.\d+){1,4}( ?\(\d+\))?$")
LOCALE_DIR = re.compile(r"^(\d+(?:\.\d+){2,4})_(\d{5,})$")

try:
    _plist_read = plistlib._BinaryPlistParser._read_object

    def _plist_safe(self, ref):
        try:
            return _plist_read(self, ref)
        except OverflowError:
            self._fp.seek(self._object_offsets[ref])
            if self._fp.read(1)[0] == 0x33:
                return struct.unpack(">d", self._fp.read(8))[0]
            raise
    plistlib._BinaryPlistParser._read_object = _plist_safe
except AttributeError:
    pass


def loc(dt):
    return (dt + timedelta(hours=TZH)).strftime("%Y-%m-%d %H:%M:%S")


def as_time(v):
    """尽量把值解释成时间，返回 (本地时间串, 说明) 或 None"""
    if isinstance(v, datetime):
        if v.tzinfo is None:
            v = v.replace(tzinfo=timezone.utc)
        return loc(v), "plist 日期(UTC)"
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        f = float(v)
        if 1e15 < f < 1e17:
            return loc(UNIX0 + timedelta(microseconds=f)), "Unix 微秒"
        if 1e11 < f < 1e14:
            return loc(UNIX0 + timedelta(milliseconds=f)), "Unix 毫秒"
        if 1.3e9 < f < 2.2e9:
            return loc(UNIX0 + timedelta(seconds=f)), "Unix 秒"
        if 3e8 < f < 1.3e9:
            return loc(COCOA0 + timedelta(seconds=f)), "Cocoa 秒(2001 起)"
        return None
    if isinstance(v, str):
        s = v.strip()
        m = re.match(r"^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.\d+)?Z$", s)
        if m:
            return loc(datetime(*map(int, m.groups()), tzinfo=timezone.utc)), "UTC 串"
        try:
            d = datetime.fromisoformat(s.replace("Z", "+00:00"))
            if d.year > 2000:
                return (loc(d) if d.tzinfo else d.strftime("%Y-%m-%d %H:%M:%S") + "（原文无时区）"), "ISO 串"
        except ValueError:
            pass
        if re.fullmatch(r"\d{10}(\.\d+)?|\d{13}", s):
            return as_time(float(s))
    return None


def walk(o, path="", depth=0):
    if depth > 6:
        return
    if isinstance(o, dict):
        for k, v in o.items():
            yield from walk(v, f"{path}/{k}", depth + 1)
    elif isinstance(o, list):
        for i, v in enumerate(o[:100]):
            yield from walk(v, f"{path}[{i}]", depth + 1)
    else:
        yield path, o


def load_plist(p: Path):
    try:
        if p.stat().st_size > 30_000_000:
            return None
        with open(p, "rb") as fh:
            return plistlib.load(fh)
    except Exception:  # noqa: BLE001  坏 plist 跳过
        return None


def find_layouts(root: Path):
    """返回 [(bundle, 容器目录, 来源说明)]"""
    apps, groups = {}, {}
    for n, (dp, dns, fns) in enumerate(os.walk(root)):
        dpp = Path(dp)
        low = dp.replace("\\", "/").lower()
        dns[:] = [d for d in dns if not d.lower().startswith(("ileapp", "aleapp", "node_modules"))]
        if low.endswith("/var/mobile/applications") or low.endswith("/mobile/applications"):
            for d in dns:
                key = groups if d.startswith(("group.", "systemgroup.")) or ".groups." in d else apps
                key.setdefault(d, []).append(dpp / d)
            dns[:] = []
            continue
        if low.endswith("/containers/data/application") or low.endswith("/containers/shared/appgroup"):
            for d in dns:
                md = load_plist(dpp / d / ".com.apple.mobile_container_manager.metadata.plist") or {}
                bid = md.get("MCMMetadataIdentifier") if isinstance(md, dict) else None
                if bid:
                    (groups if "appgroup" in low else apps).setdefault(bid, []).append(dpp / d)
            dns[:] = []
            continue
        if n > 400000:
            break
    return apps, groups


def related_groups(bid, groups):
    parts = bid.split(".")
    stem = ".".join(parts[:3]) if len(parts) >= 3 else bid
    out = []
    for g, ps in groups.items():
        gl = g.lower()
        if bid.lower() in gl or (stem.lower() in gl and len(stem) > 8):
            out += ps
    return out


def scan_container(c: Path, prefix):
    """返回 install/last/version 三类命中：[(类别, 值, 出处)]"""
    hits = []
    pls = []
    pref = c / "Library" / "Preferences"
    if pref.is_dir():
        pls += sorted(pref.glob("*.plist"))
    for sub in ("Documents", "Library"):
        d = c / sub
        if d.is_dir():
            pls += [x for x in sorted(d.glob("*.plist")) if x not in pls]
    for p in pls:
        d = load_plist(p)
        if d is None:
            continue
        rel = f"{prefix}/{p.relative_to(c).as_posix()}"
        if p.name == "version_history.plist" and isinstance(d, list):
            hits.append(("version", f"version_history: {', '.join(map(str, d[-5:]))}", rel))
            continue
        for k, v in walk(d):
            leaf = k.rsplit("/", 1)[-1]
            if K_INSTALL.search(leaf):
                t = as_time(v)
                if t:
                    hits.append(("install", f"{t[0]}（{t[1]}，原值 {str(v)[:40]}）", f"{rel} :: {k[-80:]}"))
            elif K_LAST.search(leaf):
                t = as_time(v)
                if t:
                    hits.append(("last", f"{t[0]}（{t[1]}）", f"{rel} :: {k[-80:]}"))
            elif K_VER.search(leaf) and isinstance(v, (str, int)) and not isinstance(v, bool):
                s = str(v).strip()
                if VER_RE.match(s) and len(hits) < 400:
                    hits.append(("version", s, f"{rel} :: {k[-80:]}"))
    # locales/<版本>_<构建号> 这种目录名（Meta 系 App 常见）
    for dp, dns, fns in os.walk(c):
        depth = len(Path(dp).relative_to(c).parts)
        for dn in dns:
            m = LOCALE_DIR.match(dn)
            if m:
                hits.append(("version", f"{m.group(1)} ({m.group(2)})", f"{prefix}/{Path(dp, dn).relative_to(c).as_posix()}（目录名=版本_构建号）"))
        if depth >= 3:
            dns[:] = []
    return hits


def keychain_times(root: Path):
    kc = []
    for p in list(root.rglob("KeyChain.json"))[:3]:
        try:
            data = json.loads(p.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            continue
        for e in data if isinstance(data, list) else []:
            if isinstance(e, dict):
                kc.append((str(e.get("AccessGroup") or ""), str(e.get("Service") or ""), e.get("CreatedDate"), e.get("ModifiedDate")))
    return kc


def install_logs(root: Path):
    out = []
    for p in root.rglob("mobile_installation.log*"):
        try:
            for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
                if re.search(r"Install(ing)?\b|Uninstall|Made container live|Destroying container", line):
                    out.append((p.name, line.strip()))
        except OSError:
            continue
    return out


def manifest_versions(root: Path):
    """iTunes 备份 Manifest.plist / Info.plist 里的 Applications 段"""
    out = {}
    for name in ("Manifest.plist", "Info.plist"):
        for p in list(root.rglob(name))[:20]:
            d = load_plist(p)
            if not isinstance(d, dict):
                continue
            appsd = d.get("Applications")
            if isinstance(appsd, dict):
                for bid, info in appsd.items():
                    if isinstance(info, dict):
                        v = info.get("CFBundleShortVersionString") or info.get("CFBundleVersion")
                        if v:
                            out.setdefault(bid, []).append((str(v), f"{p.name} Applications/{bid}"))
                        meta = info.get("iTunesMetadata")
                        if isinstance(meta, bytes):
                            try:
                                md = plistlib.loads(meta)
                                for k in ("bundleShortVersionString", "bundleVersion", "purchaseDate", "itemName", "artistName"):
                                    if k in md:
                                        out.setdefault(bid, []).append((f"{k}={md[k]}", f"{p.name} iTunesMetadata"))
                            except Exception:  # noqa: BLE001
                                pass
    for p in list(root.rglob("iTunesMetadata.plist"))[:500]:
        md = load_plist(p)
        if isinstance(md, dict) and md.get("softwareVersionBundleId"):
            bid = md["softwareVersionBundleId"]
            for k in ("bundleShortVersionString", "bundleVersion", "purchaseDate", "itemName"):
                if k in md:
                    out.setdefault(bid, []).append((f"{k}={md[k]}", "iTunesMetadata.plist（.app 包旁）"))
    return out


def main():
    global TZH
    ap = argparse.ArgumentParser(description="iPhone App 一览：名字、版本、安装时间、最近使用（带出处）")
    ap.add_argument("path")
    ap.add_argument("--app")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--tz", type=float, default=8.0)
    a = ap.parse_args()
    TZH = a.tz
    root = Path(a.path)
    apps, groups = find_layouts(root)
    if not apps:
        print("没找到 App 数据容器（var/mobile/Applications/<包名> 或 Containers/Data/Application/<UUID>）")
        return 1
    kc = keychain_times(root)
    logs = install_logs(root)
    mv = manifest_versions(root)
    key = (a.app or "").lower()
    print(f"# iPhone App 一览（时间 UTC{TZH:+g}）  {root}")
    print("安装时间看哪个：App 自己配置里的 install-date 类键 = 当前这次安装（卸载重装会刷新，题目问“安装时间”一般取它）；"
          "mobile_installation.log = 系统安装记录；钥匙串条目最早创建时间 = 最早一次安装（钥匙串卸载后保留，重装不刷新）；"
          "解压后的目录时间不可信（是解压时间）。几个来源不一致时都写进口径。")
    print("包名先认准：com.burbn.instagram=Instagram，com.burbn.barcelona=Threads；扩展（.widgetextension/.ServiceExtension 等）和主 App 分开看。")
    shown = 0
    for bid in sorted(apps):
        if bid.startswith("com.apple.") and not a.all and not key:
            continue
        name = NAMES.get(bid, "")
        if key and key not in bid.lower() and key not in name.lower():
            continue
        if not key and any(bid.startswith(b + ".") for b in apps if b != bid):
            continue  # 扩展/小组件跟主 App 一起列
        shown += 1
        print(f"\n## {bid}" + (f"  {name}" if name else ""))
        exts = [b for b in apps if b.startswith(bid + ".")]
        if exts:
            print("扩展：" + "，".join(exts))
        hits = []
        for c in apps[bid]:
            hits += scan_container(c, bid)
        for b in exts:
            for c in apps[b]:
                hits += scan_container(c, b)
        for g in related_groups(bid, groups):
            hits += scan_container(g, g.name)
        stem = bid.split(".")[-1].lower()
        # 共享容器（group.*）里常有同一开发商别的 App 的键，比如 Instagram 的组容器里有 com.barcelona.app-install-date（Threads 的）
        others = {b.split(".")[-1].lower() for b in apps
                  if b != bid and not b.startswith(bid + ".") and len(b.split(".")[-1]) > 4} - {stem}

        def foreign(src):
            leaf = src.rsplit("::", 1)[-1].lower()
            return "" if stem in leaf else next((o for o in sorted(others) if o in leaf), "")

        for cat, lab in (("install", "安装时间候选"), ("last", "最近使用候选"), ("version", "版本候选")):
            xs = [h for h in hits if h[0] == cat]
            if cat == "version":
                xs += [("version", v, s) for v, s in mv.get(bid, [])]
            if cat == "install":  # 键名里直接带 install 的、App 自己目录里的排前面，键名指向别的 App 的排最后
                xs.sort(key=lambda h: (1 if foreign(h[2]) else 0,
                                       0 if re.search(r"install", h[2].rsplit("::", 1)[-1], re.I) else 1,
                                       0 if h[2].startswith(bid + "/") else 1))
            if not xs:
                continue
            seen = set()
            print(f"- {lab}：")
            for _, v, src in xs:
                if (v, src) in seen:
                    continue
                seen.add((v, src))
                fo = foreign(src)
                fname = next((NAMES.get(b, "") for b in apps if b.lower().endswith("." + fo)), "") if fo else ""
                print(f"    {v}   ← {src}" + (f"   （键名是 {fo}{'=' + fname if fname else ''} 的，不是本 App）" if fo else ""))
                if len(seen) >= (60 if key else 12):
                    print("    …（--app 看全部）")
                    break
            if cat == "install":
                own = sorted({str(v)[:16] for _, v, src in xs if src.startswith(bid + "/") and not foreign(src)
                              and re.search(r"install|fresh", src.rsplit("::", 1)[-1], re.I)})
                if len(own) > 1:
                    print(f"  注意：App 自己的几个安装键不一致（{' / '.join(own)}）。version_history / locales 有多个构建号说明升级过，"
                          "有的键（如 ds-app-install-date）可能随升级刷新，FBSDK…InstallTimestamp / mc_freshinstall_time 更接近这次安装后首次启动；"
                          "按题意取，几个值都写进口径")
        mine = [x for x in kc if bid.lower() in (x[0] + x[1]).lower() or (len(stem) > 4 and stem in (x[0] + x[1]).lower())]
        if mine:
            cs = sorted(t for t in (as_time(x[2]) for x in mine) if t)
            ags = sorted({x[0] for x in mine})
            shared = [g for g in ags if bid.lower() not in g.lower()]
            if cs:
                print(f"- 钥匙串条目 {len(mine)} 个，最早创建 {cs[0][0]}，最晚创建 {cs[-1][0]}（KeyChain.json，按访问组/服务名含“{stem}”匹配；"
                      f"钥匙串卸载后仍保留，代表更早的安装）")
                if shared:
                    print(f"  其中访问组 {'，'.join(shared[:4])} 不是这个 App 独有的（同一开发商的几个 App 共用），时间可能是别的 App 写的")
        lg = [x for x in logs if bid in x[1]]
        if lg:
            print(f"- 安装日志 {len(lg)} 行：")
            for f, line in lg[:12]:
                print(f"    {f}: {line[:220]}")
    if not shown:
        print("（没有匹配的 App；苹果自带的加 --all）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
