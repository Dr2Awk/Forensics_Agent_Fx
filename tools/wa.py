r"""WhatsApp 一次列全：iOS ChatStorage.sqlite（连同 CallHistory / ContactsV2 / LID 库和账号 plist），安卓 msgstore.db / wa.db / shared_prefs。
给出：本机账号；会话总览（单聊/群组/社群/频道/广播/状态，归档=封存、隐藏、已移除、静音）；群组（创建者、建群时间（以“建群”系统提示为准，ZCREATIONDATE 旁证）、群描述、
管理员、在群和已不在群的成员、加入/退出/移出记录、群头像文件及 SHA256）；社群和它下属的群；投票（问题、选项、谁投了哪项、本机投没投、
有没有投票记录）；通话；位置、文件、名片；联系人和 LID 对照；消息类型统计；另存全部消息和全部群成员两张 TSV（cs 能搜到）。
只读：库和 -wal/-shm 先拷到 tmp/wa/ 再查。列名按实际存在的取，版本不同也能跑；查不动的一节会写原因，不会整体失败。

用法：
  python tools/wa.py <提取目录 / case 目录 / ChatStorage.sqlite / msgstore.db>      汇总 + whatsapp_messages.tsv / whatsapp_members.tsv
  python tools/wa.py <…> --chat 群名或JID片段   这个会话的全部消息（按时间，带发送者、类型、坐标、文件），名称或 JID 包含即可
  python tools/wa.py <…> --jid 号码片段         这个号：联系人名、在哪些群（在群/已不在/管理员）、发过多少消息
  python tools/wa.py <…> --grep 关键词          所有消息文本/文件名/名片里搜
  --grep 和 --chat 的名称默认简体、繁体、港式写法一起认（投资 也命中 投資），--grep 还会补港式说法（短信 也搜 短訊）；只搜原字加 --exact
选项：--tz 8（默认北京时间）  --out 目录（TSV 放哪，默认 tmp/wa/…）  --limit 0（--chat/--grep 最多列几条，0 不限）
"""
import argparse
import base64
import collections
import hashlib
import json
import os
import plistlib
import re
import shutil
import sqlite3
import struct
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
ROOT = Path(__file__).resolve().parent.parent
try:  # 简繁体一起搜；这个模块出任何问题都退回按字面搜
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import zhvar
except Exception:  # noqa: BLE001
    zhvar = None
COCOA0 = datetime(2001, 1, 1, tzinfo=timezone.utc)
UNIX0 = datetime(1970, 1, 1, tzinfo=timezone.utc)
TZH = 8.0

# iOS ZWACHATSESSION.ZSESSIONTYPE
SESS = {0: "单聊", 1: "群组", 2: "广播", 3: "状态", 4: "社群", 5: "频道"}
# iOS ZWAMESSAGE.ZMESSAGETYPE（带 ? 的是按样本推断的）
IMT = {0: "文本", 1: "图片", 2: "视频", 3: "语音", 4: "名片", 5: "位置", 6: "群事件", 7: "链接", 8: "文件", 10: "系统提示",
       11: "GIF", 12: "系统(无内容)?", 14: "已删除?", 15: "贴纸", 38: "图片(类型38，一次性?)", 39: "视频(类型39，一次性?)", 46: "投票",
       55: "频道系统?", 59: "通话"}
MEDIA_T = {1, 2, 3, 7, 11, 15, 38, 39}
# iOS 群事件（ZMESSAGETYPE=6 时的 ZGROUPEVENTTYPE）。不带 ? 的在真实库里和别的记录对上过（时间、头像文件名、描述时间）
IEVT = {1: "改群名", 2: "加入/被拉入(成员=被拉的人，内容=操作者)", 4: "改群头像", 7: "被移出(成员=被移出的人，内容=操作者)", 12: "建群",
        15: "经邀请链接加入?(内容=批准的管理员)", 17: "改群描述", 26: "限时消息设置(内容=秒)", 31: "社群关联群组", 50: "拉人入群(内容=操作者;被拉入者)",
        51: "社群关联群组", 60: "群挂到社群下/从社群移出?(内容里 parent_group_jid/parent_group_name 是社群，reason 区分)"}
# iOS ZWAGROUPMEMBERSCHANGE.ZCHANGETYPE：4 和“被移出”群事件同一时间对上；5 的人都已不在群，群里却没有提示（WhatsApp 退群只通知管理员）
ICHG = {4: "被移出", 5: "退出"}
# 安卓 message.message_type
AMT = {0: "文本", 1: "图片", 2: "语音/音频", 3: "视频", 4: "名片", 5: "位置", 7: "系统", 9: "文件", 13: "GIF", 15: "已删除",
       16: "实时位置", 20: "贴纸", 42: "一次性图片", 43: "一次性视频", 66: "投票?"}

try:  # 有些 plist 里存了超出 datetime 范围的日期（distantFuture），默认解析会整个失败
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


# ---------------------------------------------------------------- 小工具
def ct(v):
    """Cocoa 秒（2001 起）→ 本地时间"""
    if v in (None, "", 0):
        return ""
    try:
        return (COCOA0 + timedelta(seconds=float(v), hours=TZH)).strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError, OverflowError):
        return str(v)


def ut(v):
    """Unix 秒或毫秒 → 本地时间"""
    if v in (None, "", 0):
        return ""
    try:
        f = float(v)
        if f > 1e11:
            f /= 1000.0
        return (UNIX0 + timedelta(seconds=f, hours=TZH)).strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError, OverflowError):
        return str(v)


def _vi(b, i):
    v = s = 0
    while True:
        c = b[i]
        i += 1
        v |= (c & 0x7F) << s
        if c < 0x80:
            return v, i
        s += 7
        if s > 70:
            raise ValueError("varint")


def pb(b):
    """最小 protobuf 解析：[(字段号, 值)]，长度字段给 bytes；解析失败返回 None"""
    if not isinstance(b, (bytes, bytearray)) or not b:
        return None
    out, i, n = [], 0, len(b)
    try:
        while i < n:
            k, i = _vi(b, i)
            f, wt = k >> 3, k & 7
            if f == 0:
                return None
            if wt == 0:
                v, i = _vi(b, i)
            elif wt == 1:
                v, i = bytes(b[i:i + 8]), i + 8
            elif wt == 2:
                ln, i = _vi(b, i)
                v, i = bytes(b[i:i + ln]), i + ln
            elif wt == 5:
                v, i = bytes(b[i:i + 4]), i + 4
            else:
                return None
            if i > n:
                return None
            out.append((f, v))
    except (IndexError, ValueError):
        return None
    return out


def pg(m, f):
    return [v for k, v in (m or []) if k == f]


def p1(m, f, d=None):
    for k, v in (m or []):
        if k == f:
            return v
    return d


def ps(v):
    if isinstance(v, (bytes, bytearray)):
        return v.decode("utf-8", "replace")
    return "" if v is None else str(v)


def b64pb(s):
    """iOS ZWAGROUPINFO 里以 + 或 * 开头的 base64 protobuf"""
    if not isinstance(s, str) or s[:1] not in "+*" or len(s) < 4:
        return None
    t = s[1:]
    try:
        return pb(base64.b64decode(t + "=" * (-len(t) % 4)))
    except (ValueError, TypeError):
        return None


def one_line(s, n=160):
    s = re.sub(r"\s+", " ", ps(s)).strip()
    return s if len(s) <= n else s[:n] + "…"


def file_hashes(p: Path):
    h1, h2 = hashlib.sha256(), hashlib.md5()
    with open(p, "rb") as fh:
        for blk in iter(lambda: fh.read(1 << 20), b""):
            h1.update(blk)
            h2.update(blk)
    return h1.hexdigest().upper(), h2.hexdigest().upper()


def wdir(src: Path):
    rp = src.resolve()
    parts = [x.lower() for x in rp.parts]
    label = rp.parts[parts.index("case") + 1] if "case" in parts[:-1] else "wa"
    h = hashlib.md5(str(rp).encode("utf-8")).hexdigest()[:6]
    d = ROOT / "tmp" / "wa" / f"{label}-{h}"
    d.mkdir(parents=True, exist_ok=True)
    return d


def opendb(src, d: Path):
    if not src or not Path(src).is_file():
        return None
    src = Path(src)
    for suf in ("", "-wal", "-shm"):
        s, t = Path(str(src) + suf), d / (src.name + suf)
        if s.is_file():
            shutil.copyfile(s, t)
        elif t.exists():
            t.unlink()
    try:
        con = sqlite3.connect(str(d / src.name))
        con.execute("SELECT count(*) FROM sqlite_master").fetchone()
        return con
    except sqlite3.DatabaseError as e:
        print(f"（{src.name} 打不开：{e}。加密库或不是 SQLite）")
        return None


def tables(con):
    try:
        return {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    except sqlite3.DatabaseError:
        return set()


def cols(con, t):
    try:
        return [r[1] for r in con.execute(f'PRAGMA table_info("{t}")')]
    except sqlite3.DatabaseError:
        return []


def sel(con, t, want, tail=""):
    """只取存在的列（缺的给 None），返回 dict 列表"""
    if con is None:
        return []
    have = set(cols(con, t))
    if not have:
        return []
    ex = ", ".join((f'"{c}"' if c in have else "NULL") + f' AS "{c}"' for c in want)
    try:
        return [dict(zip(want, r)) for r in con.execute(f'SELECT {ex} FROM "{t}" {tail}')]
    except sqlite3.DatabaseError as e:
        print(f"（查 {t} 失败：{e}）")
        return []


def tsv_write(path: Path, header, rows):
    with open(path, "w", encoding="utf-8-sig", newline="") as fh:
        fh.write("\t".join(header) + "\n")
        for r in rows:
            fh.write("\t".join(re.sub(r"[\t\r\n]+", " ", ps(x)) for x in r) + "\n")


def num_of(jid):
    return ps(jid).split("@")[0].split(":")[0]


# ---------------------------------------------------------------- 找库
def find_sources(p: Path):
    if p.is_file():
        n = p.name.lower()
        if n.startswith("chatstorage") and n.endswith(".sqlite"):
            return [("ios", p)]
        if n.startswith("msgstore") or n == "wa.db":
            return [("android", p.parent)]
        return []
    hits = []
    for n, (dp, dns, fns) in enumerate(os.walk(p)):
        if Path(dp) == ROOT:
            dns[:] = [x for x in dns if x.lower() != "tmp"]
        dns[:] = [x for x in dns if not x.lower().startswith(("ileapp", "node_modules"))]
        low = {f.lower(): f for f in fns}
        if "chatstorage.sqlite" in low:
            hits.append(("ios", Path(dp) / low["chatstorage.sqlite"]))
        if ("msgstore.db" in low or "wa.db" in low) and "whatsapp" in dp.lower():
            hits.append(("android", Path(dp)))
        if n > 300000:
            break
    # 同一个 App 只要一份；ALEAPP 等报告目录里的拷贝排后面
    hits.sort(key=lambda h: ("leapp" in str(h[1]).lower(), len(str(h[1]))))
    out, seen = [], set()
    for kind, path in hits:
        m = re.search(r"(group\.net\.whatsapp\.[^\\/]+|com\.whatsapp(?:\.w4b)?)", str(path), re.I)
        key = (kind, (m.group(1).lower() if m else str(path).lower()))
        if key not in seen:
            seen.add(key)
            out.append((kind, path))
    return out


# ---------------------------------------------------------------- iOS
class IOS:
    def __init__(self, db: Path, args):
        self.db, self.args = db, args
        self.base = db.parent
        self.d = wdir(db)
        self.con = opendb(db, self.d)
        self.names = {}
        self.own = set()
        self.ownjid = ""
        self.extra_gone = {}

    def name(self, jid):
        n = self.names.get(jid)
        if n is None and "@lid" in ps(jid):
            ph = self.lid.get(jid.split(":")[0]) if hasattr(self, "lid") else None
            if ph:
                n = self.names.get(ph, (9, ""))
                return f"{n[1]} ={ph}" if n[1] else f"={ph}"
        return n[1] if n else ""

    def who(self, jid):
        if not jid:
            return ""
        if jid in self.own:
            return f"本机 {jid}"
        n = self.name(jid)
        return f"{jid}({n})" if n else jid

    def addn(self, jid, n, pri):
        n = ps(n).strip()
        if not jid or not n or n[:1] in "+*" and len(n) < 12:
            return
        if jid not in self.names or self.names[jid][0] > pri:
            self.names[jid] = (pri, n)

    # -------------------------------------------------- 读全部
    def load(self):
        con, base = self.con, self.base
        # 账号
        self.acct = []
        pls = [base / "Library" / "Preferences" / f"{base.name}.plist"]
        pdir = base / "Library" / "Preferences"
        if pdir.is_dir():
            pls += [x for x in pdir.glob("*.plist") if x not in pls]
        app = base.parent / base.name.replace("group.", "").replace(".shared", "")
        if (app / "Library" / "Preferences").is_dir():
            pls += list((app / "Library" / "Preferences").glob("*.plist"))
        for pl in pls:
            if not pl.is_file():
                continue
            try:
                with open(pl, "rb") as fh:
                    dd = plistlib.load(fh)
            except Exception as e:  # noqa: BLE001  plist 坏了不影响别的
                self.acct.append(f"（{pl.name} 解析失败：{e}）")
                continue
            if not isinstance(dd, dict):
                continue
            for k in ("OwnJabberID", "LastOwnJabberID", "OwnDeviceID", "lid", "lidd", "FullUserName", "PushName",
                      "OwnPushName", "SPClientVersion", "CurrentVersion", "AppVersionString"):
                if k in dd and isinstance(dd[k], (str, int, float)):
                    self.acct.append(f"{k} = {dd[k]}  （{pl.name}）")
            for k in ("OwnJabberID", "LastOwnJabberID", "lid"):
                if isinstance(dd.get(k), str) and "@" in dd[k]:
                    self.own.add(dd[k])
            if isinstance(dd.get("OwnJabberID"), str):
                self.ownjid = dd["OwnJabberID"]
            if isinstance(dd.get("FullUserName"), str) and self.ownjid:
                self.addn(self.ownjid, dd["FullUserName"], 0)
        # 联系人、LID
        self.ab = []
        abcon = opendb(base / "ContactsV2.sqlite", self.d)
        if abcon:
            acs = cols(abcon, "ZWAADDRESSBOOKCONTACT")
            want = [c for c in ("ZFULLNAME", "ZGIVENNAME", "ZLASTNAME", "ZBUSINESSNAME", "ZPHONENUMBER", "ZPHONENUMBERLABEL",
                                "ZWHATSAPPID", "ZLID", "ZUSERNAME", "ZABOUTTEXT", "ZABOUTTIMESTAMP") if c in acs]
            self.ab = sel(abcon, "ZWAADDRESSBOOKCONTACT", want) if want else []
            for r in self.ab:
                if r.get("ZWHATSAPPID"):
                    self.addn(r["ZWHATSAPPID"], r.get("ZFULLNAME") or r.get("ZBUSINESSNAME"), 1)
                if r.get("ZLID"):
                    self.addn(r["ZLID"], r.get("ZFULLNAME"), 1)
        self.lid = {}
        lcon = opendb(base / "LID.sqlite", self.d)
        if lcon and "ZWAZACCOUNT" in tables(lcon):
            for r in sel(lcon, "ZWAZACCOUNT", ["ZIDENTIFIER", "ZPHONENUMBER", "ZDISPLAYNAME", "ZUSERNAME"]):
                if r["ZIDENTIFIER"] and r["ZPHONENUMBER"]:
                    self.lid[r["ZIDENTIFIER"]] = f"{r['ZPHONENUMBER']}@s.whatsapp.net"
                if r["ZIDENTIFIER"] and r["ZDISPLAYNAME"]:
                    self.addn(r["ZIDENTIFIER"], r["ZDISPLAYNAME"], 4)
        # 会话
        self.S = sel(con, "ZWACHATSESSION", ["Z_PK", "ZSESSIONTYPE", "ZCONTACTJID", "ZPARTNERNAME", "ZARCHIVED", "ZHIDDEN",
                                             "ZREMOVED", "ZUNREADCOUNT", "ZLASTMESSAGEDATE", "ZGROUPINFO", "ZFLAGS"])
        self.SP = {r["Z_PK"]: r for r in self.S}
        for r in self.S:
            if r["ZSESSIONTYPE"] in (0, 1, 4, 5):
                self.addn(r["ZCONTACTJID"], r["ZPARTNERNAME"], 2 if r["ZSESSIONTYPE"] == 0 else 1)
        self.mute = {}
        for r in sel(con, "ZWACHATPUSHCONFIG", ["ZJID", "ZMUTEDUNTIL"]):
            if r["ZMUTEDUNTIL"]:
                self.mute[r["ZJID"]] = r["ZMUTEDUNTIL"]
        for r in sel(con, "ZWAPROFILEPUSHNAME", ["ZJID", "ZPUSHNAME"]):
            self.addn(r["ZJID"], f"~{ps(r['ZPUSHNAME']).strip()}" if r["ZPUSHNAME"] else "", 5)
        # 群
        self.G = {}
        for r in sel(con, "ZWAGROUPINFO", ["Z_PK", "ZCHATSESSION", "ZCREATORJID", "ZCREATIONDATE", "ZOWNERJID",
                                           "ZSUBJECTOWNERJID", "ZSUBJECTTIMESTAMP", "ZSTATE", "ZPICTUREID", "ZPICTUREPATH",
                                           "ZSOURCEJID"]):
            desc = dtime = ""
            for c in ("ZPICTUREID", "ZPICTUREPATH", "ZSOURCEJID"):
                m = b64pb(r.get(c))
                if m and p1(m, 1) is not None:
                    dm = pb(p1(m, 1))
                    if dm and p1(dm, 3) is not None:
                        desc, dtime = ps(p1(dm, 3)), ut(p1(dm, 2))
                        break
            r["desc"], r["desctime"] = desc, dtime
            self.G[r["ZCHATSESSION"]] = r
        self.M = sel(con, "ZWAGROUPMEMBER", ["Z_PK", "ZCHATSESSION", "ZMEMBERJID", "ZCONTACTNAME", "ZFIRSTNAME", "ZISACTIVE",
                                              "ZISADMIN"])
        self.MP = {r["Z_PK"]: r for r in self.M}
        for r in self.M:
            self.addn(r["ZMEMBERJID"], r["ZCONTACTNAME"] or r["ZFIRSTNAME"], 3)
        self.CHG = sel(con, "ZWAGROUPMEMBERSCHANGE", ["ZCHANGETYPE", "ZCHANGEDATE", "ZGROUPJID", "ZMEMBERJIDS"],
                       "ORDER BY ZCHANGEDATE")
        # 消息
        mc = cols(con, "ZWAMESSAGE")
        want = ["Z_PK", "ZCHATSESSION", "ZISFROMME", "ZFROMJID", "ZTOJID", "ZGROUPMEMBER", "ZTEXT", "ZMESSAGETYPE",
                "ZGROUPEVENTTYPE", "ZMESSAGEDATE", "ZSENTDATE", "ZMEDIAITEM", "ZMESSAGEINFO", "ZSTARRED", "ZPARENTMESSAGE",
                "ZSTANZAID", "ZPUSHNAME", "ZFLAGS"]
        self.MSG = sel(con, "ZWAMESSAGE", [c for c in want if c in mc] + [c for c in want if c not in mc],
                       "ORDER BY ZMESSAGEDATE, Z_PK")
        self.MED = {r["Z_PK"]: r for r in sel(con, "ZWAMEDIAITEM", ["Z_PK", "ZMEDIALOCALPATH", "ZTITLE", "ZLATITUDE",
                                                                    "ZLONGITUDE", "ZFILESIZE", "ZVCARDNAME", "ZVCARDSTRING",
                                                                    "ZAUTHORNAME", "ZMOVIEDURATION", "ZMEDIAURL"])}
        self.INFO = {}
        if "ZWAMESSAGEINFO" in tables(con):
            for pk, blob in con.execute("SELECT Z_PK, ZRECEIPTINFO FROM ZWAMESSAGEINFO"):
                self.INFO[pk] = blob
        self.PIC = sel(con, "ZWAPROFILEPICTUREITEM", ["ZJID", "ZPATH", "ZPICTUREID", "ZREQUESTDATE"])
        # 通话
        self.CALLS = []
        ch = opendb(base / "CallHistory.sqlite", self.d)
        if ch:
            agg = {r["Z_PK"]: r for r in sel(ch, "ZWAAGGREGATECALLEVENT", ["Z_PK", "ZINCOMING", "ZMISSED", "ZVIDEO",
                                                                          "ZFIRSTDATE"])}
            parts = collections.defaultdict(list)
            for r in sel(ch, "ZWACDCALLEVENTPARTICIPANT", ["Z1PARTICIPANTS", "ZJIDSTRING", "ZOUTCOME"]):
                parts[r["Z1PARTICIPANTS"]].append(r)
            for r in sel(ch, "ZWACDCALLEVENT", ["Z_PK", "Z1CALLEVENTS", "ZDATE", "ZDURATION", "ZOUTCOME", "ZCALLIDSTRING",
                                                "ZGROUPCALLCREATORUSERJIDSTRING", "ZGROUPJIDSTRING", "ZBYTESSENT",
                                                "ZBYTESRECEIVED"], "ORDER BY ZDATE"):
                r["agg"] = agg.get(r["Z1CALLEVENTS"], {})
                r["parts"] = parts.get(r["Z_PK"], [])
                self.CALLS.append(r)
        self.nagg = len(agg) if ch else 0

    # -------------------------------------------------- 单条消息的可读内容
    def sender(self, m):
        if m["ZISFROMME"]:
            return self.ownjid or "本机"
        if m["ZGROUPMEMBER"] and m["ZGROUPMEMBER"] in self.MP:
            return self.MP[m["ZGROUPMEMBER"]]["ZMEMBERJID"]
        return m["ZFROMJID"] or ""

    def mtype(self, m):
        t = m["ZMESSAGETYPE"]
        return IMT.get(t, f"类型{t}")

    def mfile(self, med):
        if not med or not med.get("ZMEDIALOCALPATH"):
            return None
        rel = ps(med["ZMEDIALOCALPATH"]).lstrip("/\\")
        for c in (self.base / rel, self.base / "Message" / rel):
            if c.is_file():
                return c
        return None

    def geo(self, m):
        """真正的位置坐标：只认位置消息（类型 5）。图片/视频/链接的 ZLATITUDE/ZLONGITUDE 存的是高和宽，不是坐标"""
        med = self.MED.get(m["ZMEDIAITEM"]) if m["ZMEDIAITEM"] else None
        if not med:
            return None
        la, lo = med.get("ZLATITUDE"), med.get("ZLONGITUDE")
        if la in (None, 0, 0.0) and lo in (None, 0, 0.0):
            return None
        try:
            fa, fo = float(la), float(lo)
        except (TypeError, ValueError):
            return None
        if not (-90 <= fa <= 90 and -180 <= fo <= 180):
            return None
        if m["ZMESSAGETYPE"] == 5 or (m["ZMESSAGETYPE"] not in MEDIA_T and not (fa.is_integer() and fo.is_integer())):
            return la, lo
        return None

    def content(self, m):
        t, med = m["ZMESSAGETYPE"], self.MED.get(m["ZMEDIAITEM"]) if m["ZMEDIAITEM"] else None
        txt = ps(m["ZTEXT"])
        extra = []
        if t == 6:
            ev = m["ZGROUPEVENTTYPE"]
            mem = self.MP.get(m["ZGROUPMEMBER"], {}).get("ZMEMBERJID") if m["ZGROUPMEMBER"] else ""
            s = f"[群事件 {ev} {IEVT.get(ev, '')}]".replace(" ]", "]")
            if mem:
                s += f" 成员 {self.who(mem)}"
            if txt:
                s += f" 内容 {one_line(txt, 300)}"
            return s
        if med:
            if med.get("ZTITLE") and t != 14:
                extra.append(f"{'地点名' if t == 5 else '标题/文件名'} {one_line(med['ZTITLE'], 120)}")
            if t == 4:
                vc = ps(med.get("ZVCARDSTRING"))
                tels = re.findall(r"TEL[^:]*:([+\d\- ()]+)", vc)
                extra.append(f"名片 {ps(med.get('ZVCARDNAME'))} {' '.join(x.strip() for x in tels)}".strip())
            geo = self.geo(m)
            if geo:
                extra.append(f"坐标 {geo[0]},{geo[1]}" + (f" 子类型{m['ZGROUPEVENTTYPE']}" if m.get("ZGROUPEVENTTYPE") else ""))
            elif t in MEDIA_T and med.get("ZLATITUDE") and med.get("ZLONGITUDE"):
                extra.append(f"尺寸 {int(med['ZLONGITUDE'])}x{int(med['ZLATITUDE'])}")  # 媒体消息这两列存的是宽高（核对过 JPEG 实际尺寸）
            if med.get("ZMEDIALOCALPATH"):
                extra.append(f"文件 {med['ZMEDIALOCALPATH']}")
            if med.get("ZFILESIZE"):
                extra.append(f"{med['ZFILESIZE']}B")
            if med.get("ZMOVIEDURATION") and t in (2, 3, 39):
                extra.append(f"时长{med['ZMOVIEDURATION']}s")
        s = one_line(txt, 400)
        return (s + (" | " if s and extra else "") + " | ".join(extra)).strip()

    # -------------------------------------------------- 投票
    def polls(self):
        out = []
        bymi = {m["ZMESSAGEINFO"]: m for m in self.MSG if m["ZMESSAGEINFO"]}
        for mi, blob in self.INFO.items():
            top = pb(blob) if isinstance(blob, (bytes, bytearray)) else None
            p = pb(p1(top, 8)) if top else None
            if not p or p1(p, 2) is None or not pg(p, 3):
                continue
            m = bymi.get(mi)
            if not m:
                continue
            opts = [ps(p1(pb(o), 1)) for o in pg(p, 3)]
            votes = []
            for v in pg(p, 5):
                vf = pb(v)
                votes.append((ps(p1(vf, 4)), [x for x in pg(vf, 1) if isinstance(x, int)], p1(vf, 2)))
            mine = []
            for v in pg(p, 6):
                vf = pb(v)
                mine.append(([x for x in pg(vf, 1) if isinstance(x, int)], p1(vf, 2)))
            for vj, sel_, ts in list(votes):
                if vj and vj in self.own:
                    mine.append((sel_, ts))
            agg = {}
            for a in pg(pb(p1(p, 9)) or [], 1):
                af = pb(a)
                if af and isinstance(p1(af, 1), bytes):
                    agg[p1(af, 1).hex()] = p1(af, 2)
            out.append(dict(m=m, q=ps(p1(p, 2)), opts=opts, votes=[v for v in votes if v[0] not in self.own],
                            mine=mine, agg=agg))
        out.sort(key=lambda x: (x["m"]["ZMESSAGEDATE"] or 0))
        return out

    # -------------------------------------------------- 输出：汇总
    def report(self):
        P = print
        P(f"# WhatsApp（iOS）  {self.db}")
        P(f"时间都按 UTC{TZH:+g}。库已拷到 {self.d}（含 -wal），原件没动。")
        P("\n## 本机账号")
        for x in self.acct or ["（账号 plist 没找到）"]:
            P("- " + x)
        own_pic = [r for r in self.PIC if r["ZJID"] in self.own and r["ZPATH"]]
        for r in own_pic:
            self.pic_line(r, "本机头像")
        # 会话总览
        cnt = collections.Counter(r["ZSESSIONTYPE"] for r in self.S)
        mc = collections.defaultdict(lambda: [0, 0, None, None])
        for m in self.MSG:
            x = mc[m["ZCHATSESSION"]]
            x[0] += 1
            x[1] += 1 if m["ZISFROMME"] else 0
            d = m["ZMESSAGEDATE"]
            if d:
                x[2] = d if x[2] is None or d < x[2] else x[2]
                x[3] = d if x[3] is None or d > x[3] else x[3]
        P("\n## 会话总览（ZSESSIONTYPE：0 单聊 1 群组 2 广播 3 状态 4 社群 5 频道；ZARCHIVED=1 就是“归档/封存”）")
        P("合计：" + "，".join(f"{SESS.get(k, k)} {v}" for k, v in sorted(cnt.items(), key=lambda kv: (kv[0] is None, kv[0]))))
        flags = {"归档(封存)": "ZARCHIVED", "隐藏": "ZHIDDEN", "已移除": "ZREMOVED"}
        for lab, c in flags.items():
            xs = [r for r in self.S if r.get(c)]
            if xs:
                P(f"{lab}：" + "；".join(f"{SESS.get(r['ZSESSIONTYPE'], r['ZSESSIONTYPE'])}「{r['ZPARTNERNAME']}」{r['ZCONTACTJID']}"
                                        for r in xs))
        P("频道（关注/追踪的 newsletter）数：" + str(sum(1 for r in self.S if r["ZSESSIONTYPE"] == 5 and not r.get("ZREMOVED"))))
        P("Z_PK | 类型 | 名称 | JID | 消息条数(本机发) | 首条 ~ 末条 | 标记")
        for r in sorted(self.S, key=lambda r: (r["ZSESSIONTYPE"] if r["ZSESSIONTYPE"] is not None else 99, r["Z_PK"])):
            x = mc.get(r["Z_PK"], [0, 0, None, None])
            tag = [lab for lab, c in flags.items() if r.get(c)]
            if r["ZCONTACTJID"] in self.mute:
                tag.append(f"静音到 {ct(self.mute[r['ZCONTACTJID']])}")
            if r.get("ZUNREADCOUNT"):
                tag.append(f"未读 {r['ZUNREADCOUNT']}")
            P(f"[{r['Z_PK']}] {SESS.get(r['ZSESSIONTYPE'], r['ZSESSIONTYPE'])} | {r['ZPARTNERNAME'] or ''} | {r['ZCONTACTJID']} | "
              f"{x[0]}({x[1]}) | {ct(x[2])} ~ {ct(x[3])} | {'，'.join(tag)}")
        self.report_groups()
        self.report_polls()
        self.report_calls()
        self.report_misc()
        self.report_contacts()

    def pic_line(self, r, lab):
        hit = False
        for ext in (".jpg", ".thumb", ""):
            f = self.base / (ps(r["ZPATH"]) + ext)
            if f.is_file():
                sha, md5 = file_hashes(f)
                print(f"- {lab}：{r['ZPATH']}{ext}  {f.stat().st_size}B  SHA256 {sha}  MD5 {md5}")
                hit = True
        if not hit and r.get("ZPATH"):
            print(f"- {lab}：{r['ZPATH']}（.jpg/.thumb 文件都不在）")

    def report_groups(self):
        P = print
        grp = [r for r in self.S if r["ZSESSIONTYPE"] in (1, 4)]
        if not grp:
            return
        mem = collections.defaultdict(list)
        for r in self.M:
            mem[r["ZCHATSESSION"]].append(r)
        evs = collections.defaultdict(list)
        for m in self.MSG:
            if m["ZMESSAGETYPE"] in (6, 10):
                evs[m["ZCHATSESSION"]].append(m)
        pics = {r["ZJID"]: r for r in self.PIC}
        chg = collections.defaultdict(list)
        for r in self.CHG:
            chg[r["ZGROUPJID"]].append(r)
        jid2pk = {r["ZCONTACTJID"]: r["Z_PK"] for r in self.S}
        # 社群 → 关联的群（社群主群和公告群里的“关联群组”系统消息，内容是 JSON）
        links = collections.defaultdict(dict)
        for pk, ms in evs.items():
            for m in ms:
                t = ps(m["ZTEXT"])
                if m["ZMESSAGETYPE"] == 6 and t.startswith("{") and "linked_groups" in t:
                    try:
                        js = json.loads(t)
                    except ValueError:
                        continue
                    for g in js.get("linked_groups") or []:
                        if isinstance(g, dict) and g.get("groupJID"):
                            links[pk][g["groupJID"]] = (g.get("subject") or "", ct(m["ZMESSAGEDATE"]), m["ZGROUPEVENTTYPE"])
        P("\n## 社群（ZSESSIONTYPE=4 是社群本身；社群下面的“公告群”和各个群是普通群组会话）")
        comm = [r for r in grp if r["ZSESSIONTYPE"] == 4]
        if not comm:
            P("（没有社群）")
        for c in comm:
            sub = dict(links.get(c["Z_PK"], {}))
            for j in list(sub):  # 公告群里记的关联也算这个社群的
                if j in jid2pk:
                    sub.update(links.get(jid2pk[j], {}))
            P(f"- 社群「{c['ZPARTNERNAME']}」 {c['ZCONTACTJID']}  Z_PK {c['Z_PK']}")
            for j, (subj, when, ev) in sub.items():
                cur = self.SP.get(jid2pk.get(j), {}).get("ZPARTNERNAME")
                P(f"    下属群：「{cur or subj}」 {j}  （关联记录 {when}，事件 {ev}{'' if j in jid2pk else '，本机没有这个群的会话'}）")
        P("\n## 群组明细（创建者/时间、描述、管理员、成员在不在群、加入退出记录、群头像哈希）")
        P("建群时间：取聊天里“建群”系统提示（群事件 12）的消息时间，取证软件显示的建群时间就是它，答题用它。"
          "ZWAGROUPINFO.ZCREATIONDATE 是服务器给的整秒时间戳，常比它早 1 秒，只写进口径做旁证；聊天里没有建群提示时才用它。")
        for r in grp:
            g = self.G.get(r["Z_PK"], {})
            ms = mem.get(r["Z_PK"], [])
            act = [x for x in ms if x["ZISACTIVE"]]
            gone = [x for x in ms if not x["ZISACTIVE"]]
            adm = [x for x in ms if x["ZISADMIN"]]
            P(f"\n### {SESS.get(r['ZSESSIONTYPE'])}「{r['ZPARTNERNAME']}」 {r['ZCONTACTJID']}  Z_PK {r['Z_PK']}"
              + ("  已归档(封存)" if r.get("ZARCHIVED") else ""))
            P(f"- 创建者 ZCREATORJID：{self.who(g.get('ZCREATORJID')) or '（空）'}；群主 ZOWNERJID：{self.who(g.get('ZOWNERJID')) or '（空）'}")
            cre = [m for m in evs.get(r["Z_PK"], []) if m["ZMESSAGETYPE"] == 6 and m["ZGROUPEVENTTYPE"] == 12]
            sysm = [m for m in evs.get(r["Z_PK"], []) if m["ZMESSAGETYPE"] == 10]
            zc = ct(g.get("ZCREATIONDATE")) or "（空）"
            if cre:
                line = (f"- 建群时间：{ct(cre[0]['ZMESSAGEDATE'])}（“建群”系统提示，群事件 12；取证软件显示的就是这个，答题用它）"
                        f"；旁证 ZCREATIONDATE {zc}（服务器整秒）")
            else:
                line = f"- 建群时间：ZCREATIONDATE {zc}（服务器整秒；聊天里没有“建群”系统提示，只有这个）"
            if sysm and g.get("ZCREATIONDATE") and abs((sysm[0]["ZMESSAGEDATE"] or 0) - g["ZCREATIONDATE"]) < 600 \
                    and (not cre or sysm[0]["ZMESSAGEDATE"] != cre[0]["ZMESSAGEDATE"]):
                line += f"；建群时的系统提示 {ct(sysm[0]['ZMESSAGEDATE'])}（类型 10）"
            P(line)
            if g.get("ZSUBJECTOWNERJID") or g.get("ZSUBJECTTIMESTAMP"):
                P(f"- 群名最后由 {self.who(g.get('ZSUBJECTOWNERJID'))} 在 {ct(g.get('ZSUBJECTTIMESTAMP'))} 设置")
            if g.get("desc"):
                P(f"- 群描述" + (f"（{g['desctime']}）" if g["desctime"] else "") + f"：{one_line(g['desc'], 300)}")
            if r["ZCONTACTJID"] in pics and pics[r["ZCONTACTJID"]].get("ZPATH"):
                self.pic_line(pics[r["ZCONTACTJID"]], "群头像")
            own_old = [x for x in gone if x["ZMEMBERJID"] in self.own]
            P(f"- 成员：在群 {len(act)}，已不在 {len(gone)}（ZWAGROUPMEMBER.ZISACTIVE=0"
              + (f"，其中 {len(own_old)} 条是本机自己的旧记录（号码/LID 两种 JID）" if own_old and any(x["ZMEMBERJID"] in self.own for x in act) else "")
              + f"）；管理员 {len(adm)}")
            if adm:
                P("  管理员：" + "；".join(self.who(x["ZMEMBERJID"]) + ("" if x["ZISACTIVE"] else "（已不在群）") for x in adm))
            if act and len(act) <= 40:
                P("  在群：" + "；".join(self.who(x["ZMEMBERJID"]) for x in act))
            if gone:
                P("  已不在：" + "；".join(self.who(x["ZMEMBERJID"]) for x in gone[:60]) + (f" …共 {len(gone)}" if len(gone) > 60 else ""))
            cl = chg.get(r["ZCONTACTJID"], [])
            if cl:
                P(f"  成员变动 ZWAGROUPMEMBERSCHANGE（4=被移出，5=退出；退群在聊天里没有提示，只有这里有）：" + "；".join(
                    f"{ct(x['ZCHANGEDATE'])} {ICHG.get(x['ZCHANGETYPE'], x['ZCHANGETYPE'])} {x['ZMEMBERJIDS']}" for x in cl[:30])
                  + (f" …共 {len(cl)}" if len(cl) > 30 else ""))
                inmem = {x["ZMEMBERJID"]: x["ZISACTIVE"] for x in ms}
                only = sorted({j for x in cl for j in re.split(r"[,;\s]+", ps(x["ZMEMBERJIDS"])) if "@" in j and j not in inmem})
                back = sorted({j for x in cl for j in re.split(r"[,;\s]+", ps(x["ZMEMBERJIDS"])) if inmem.get(j)})
                if only:
                    P(f"  只在成员变动里出现、成员表里已没有的（同样算离开过这个群）{len(only)} 人：" + "；".join(self.who(j) for j in only))
                    self.extra_gone[r["Z_PK"]] = only
                if back:
                    P(f"  变动过、现在又在群里的：" + "；".join(self.who(j) for j in back))
            el = [m for m in evs.get(r["Z_PK"], []) if m["ZMESSAGETYPE"] == 6]
            if el:
                P(f"  群事件 {len(el)} 条（全部见 --chat）：" + "；".join(
                    f"{ct(m['ZMESSAGEDATE'])} {self.content(m)[:120]}" for m in el[:12]) + (" …" if len(el) > 12 else ""))
        # 已不在群的成员反查（成员表 ZISACTIVE=0 + 只在成员变动里出现的）
        gone = [x for x in self.M if not x["ZISACTIVE"]]
        for pk, js in self.extra_gone.items():
            gone += [{"ZMEMBERJID": j, "ZCHATSESSION": pk} for j in js]
        if gone:
            by = collections.defaultdict(list)
            for x in gone:
                s = self.SP.get(x["ZCHATSESSION"], {})
                by[x["ZMEMBERJID"]].append(f"「{s.get('ZPARTNERNAME')}」{s.get('ZCONTACTJID')}")
            P(f"\n## 曾在群、现在已不在群（按成员反查，共 {len(by)} 人；含只在成员变动表里出现的）")
            for j, gs in list(by.items())[:80]:
                P(f"- {self.who(j)}：" + "；".join(gs))
            if len(by) > 80:
                P(f"…其余见 whatsapp_members.tsv（在群列=0）")

    def report_polls(self):
        P = print
        pl = self.polls()
        P("\n## 投票")
        if not pl:
            P("（没有投票）")
            return
        st = collections.Counter(SESS.get(self.SP.get(x["m"]["ZCHATSESSION"], {}).get("ZSESSIONTYPE"), "?") for x in pl)
        mine_c = sum(1 for x in pl if x["m"]["ZISFROMME"])
        has_votes = sum(1 for x in pl if x["votes"] or x["mine"])
        i_voted = sum(1 for x in pl if x["mine"])
        P(f"共 {len(pl)} 个（" + "，".join(f"{k} {v}" for k, v in st.items()) + f"）；本机发起 {mine_c}；"
          f"有投票记录的 {has_votes}（群/单聊的投票存了每个人的选择，频道只存选项和汇总数）；本机投过票的 {i_voted}")
        P("题目只问“在多少个投票中作出了投票”这类没说是谁的，三种口径（有人投过 / 本机投过 / 本机发起）都在上面，按题意选，口径里写明。")
        for x in pl:
            m = x["m"]
            s = self.SP.get(m["ZCHATSESSION"], {})
            P(f"- [{m['Z_PK']}] {ct(m['ZMESSAGEDATE'])} {SESS.get(s.get('ZSESSIONTYPE'), '?')}「{s.get('ZPARTNERNAME')}」 "
              f"发起：{self.who(self.sender(m))}  问题：{one_line(x['q'], 120)}")
            for i, o in enumerate(x["opts"]):
                who = [self.who(v[0]) for v in x["votes"] if i in v[1]]
                mine = any(i in s_ for s_, _ in x["mine"])
                h = hashlib.sha256(o.encode("utf-8")).hexdigest()
                agg = x["agg"].get(h)
                P(f"    选项{i + 1} {one_line(o, 80)}" + (f"  ← 本机投" if mine else "") + (f"  ← {'；'.join(who)}" if who else "")
                  + (f"  （频道汇总 {agg} 票）" if agg is not None else ""))
            P(f"    投票记录 {len(x['votes']) + len(x['mine'])} 条（他人 {len(x['votes'])}，本机 {len(x['mine'])}）")

    def report_calls(self):
        P = print
        P("\n## 通话（CallHistory.sqlite）")
        if not self.CALLS:
            P("（没有通话记录或库不在）")
            return
        inc = sum(1 for c in self.CALLS if c["agg"].get("ZINCOMING"))
        mis = sum(1 for c in self.CALLS if c["agg"].get("ZMISSED"))
        vid = sum(1 for c in self.CALLS if c["agg"].get("ZVIDEO"))
        P(f"通话事件 {len(self.CALLS)} 条（呼入 {inc}，呼出 {len(self.CALLS) - inc}，未接 {mis}，视频 {vid}）；聚合记录 ZWAAGGREGATECALLEVENT {self.nagg} 条")
        for c in self.CALLS:
            a = c["agg"]
            peer = "；".join(self.who(p["ZJIDSTRING"]) for p in c["parts"]) or self.who(c.get("ZGROUPCALLCREATORUSERJIDSTRING"))
            P(f"- {ct(c['ZDATE'])} {'呼入' if a.get('ZINCOMING') else '呼出'}{'·未接' if a.get('ZMISSED') else ''}"
              f"{'·视频' if a.get('ZVIDEO') else '·语音'} 时长 {round(float(c['ZDURATION'] or 0), 1)}s 结果码 {c['ZOUTCOME']} "
              f"对方 {peer}" + (f" 群 {c['ZGROUPJIDSTRING']}" if c.get("ZGROUPJIDSTRING") else "")
              + (f" 发起人 {self.who(c['ZGROUPCALLCREATORUSERJIDSTRING'])}" if c.get("ZGROUPCALLCREATORUSERJIDSTRING") else ""))

    def report_misc(self):
        P = print
        tc = collections.Counter(self.mtype(m) for m in self.MSG)
        P("\n## 消息类型统计（ZMESSAGETYPE）")
        P("，".join(f"{k} {v}" for k, v in tc.most_common()))
        loc = [m for m in self.MSG if self.geo(m)]
        P(f"\n## 位置（位置消息 {len(loc)} 条，ZWAMEDIAITEM.ZLATITUDE/ZLONGITUDE，WGS84 原始精度；子类型非 0 的可能是实时位置）")
        for m in loc:
            med = self.MED[m["ZMEDIAITEM"]]
            s = self.SP.get(m["ZCHATSESSION"], {})
            P(f"- {ct(m['ZMESSAGEDATE'])} 「{s.get('ZPARTNERNAME')}」{s.get('ZCONTACTJID')} 发送者 {self.who(self.sender(m))} "
              f"坐标 {med['ZLATITUDE']},{med['ZLONGITUDE']}" + (f" 子类型{m['ZGROUPEVENTTYPE']}" if m.get("ZGROUPEVENTTYPE") else "")
              + (f" 地点名 {one_line(med.get('ZTITLE'), 80)}" if med.get("ZTITLE") else "")
              + (f" 附言 {one_line(m['ZTEXT'], 80)}" if m.get("ZTEXT") else ""))
        docs = [m for m in self.MSG if m["ZMESSAGETYPE"] == 8]
        if docs:
            P(f"\n## 文件（类型 8，{len(docs)} 条；文件在的给 SHA256）")
            for m in docs:
                med = self.MED.get(m["ZMEDIAITEM"], {})
                s = self.SP.get(m["ZCHATSESSION"], {})
                f = self.mfile(med)
                hs = ""
                if f:
                    sha, md5 = file_hashes(f)
                    hs = f" SHA256 {sha} MD5 {md5}"
                P(f"- {ct(m['ZMESSAGEDATE'])} 「{s.get('ZPARTNERNAME')}」 {self.who(self.sender(m))} 文件名 {one_line(m['ZTEXT'] or med.get('ZTITLE'), 100)} "
                  f"| {med.get('ZMEDIALOCALPATH') or '（无本地文件）'} {med.get('ZFILESIZE') or ''}B{hs}")
        vc = [m for m in self.MSG if m["ZMESSAGETYPE"] == 4]
        if vc:
            P(f"\n## 名片（类型 4，{len(vc)} 条）")
            for m in vc:
                s = self.SP.get(m["ZCHATSESSION"], {})
                P(f"- {ct(m['ZMESSAGEDATE'])} 「{s.get('ZPARTNERNAME')}」 {self.who(self.sender(m))} {self.content(m)[:200]}")
        star = [m for m in self.MSG if m.get("ZSTARRED")]
        if star:
            P(f"\n## 星标消息 {len(star)} 条")
            for m in star[:40]:
                s = self.SP.get(m["ZCHATSESSION"], {})
                P(f"- {ct(m['ZMESSAGEDATE'])} 「{s.get('ZPARTNERNAME')}」 {self.who(self.sender(m))} {self.content(m)[:160]}")

    def report_contacts(self):
        P = print
        if self.ab:
            P(f"\n## 通讯录联系人（ContactsV2.sqlite，{len(self.ab)} 个）")
            for r in self.ab[:200]:
                if isinstance(r.get("ZABOUTTIMESTAMP"), (int, float)):
                    r["ZABOUTTIMESTAMP"] = ct(r["ZABOUTTIMESTAMP"]) if r["ZABOUTTIMESTAMP"] > 0 else None
                P("- " + " | ".join(f"{k[1:].lower()}={one_line(v, 80)}" for k, v in r.items() if v not in (None, "")))
        if self.lid:
            P(f"\n## LID 对照（LID.sqlite，{len(self.lid)} 个；群成员里的 …@lid 用它换成手机号）")
            used = {x["ZMEMBERJID"].split(":")[0] for x in self.M if "@lid" in ps(x["ZMEMBERJID"])}
            for k in sorted(used):
                P(f"- {k} → {self.lid.get(k, '（不在 LID 库）')}")

    # -------------------------------------------------- TSV
    def write_tsv(self, out: Path, tag=""):
        rows = []
        for m in self.MSG:
            s = self.SP.get(m["ZCHATSESSION"], {})
            med = self.MED.get(m["ZMEDIAITEM"], {}) if m["ZMEDIAITEM"] else {}
            snd = self.sender(m)
            rows.append([m["Z_PK"], ct(m["ZMESSAGEDATE"]), SESS.get(s.get("ZSESSIONTYPE"), ""), s.get("ZPARTNERNAME") or "",
                         s.get("ZCONTACTJID") or "", "发" if m["ZISFROMME"] else "收", snd, self.name(snd), self.mtype(m),
                         self.content(m), med.get("ZMEDIALOCALPATH") or "",
                         ",".join(str(x) for x in self.geo(m)) if self.geo(m) else "",
                         m.get("ZSTANZAID") or "", "星标" if m.get("ZSTARRED") else ""])
        tsv_write(out / f"whatsapp_messages{tag}.tsv", ["Z_PK", f"时间(UTC{TZH:+g})", "会话类型", "会话名", "会话JID", "方向", "发送者JID",
                                                        "发送者名", "类型", "内容", "媒体文件", "经纬度", "消息ID", "星标"], rows)
        mrows = []
        for x in self.M:
            s = self.SP.get(x["ZCHATSESSION"], {})
            mrows.append([s.get("ZPARTNERNAME") or "", s.get("ZCONTACTJID") or "", SESS.get(s.get("ZSESSIONTYPE"), ""),
                          x["ZMEMBERJID"], self.name(x["ZMEMBERJID"]), 1 if x["ZISACTIVE"] else 0, 1 if x["ZISADMIN"] else 0])
        tsv_write(out / f"whatsapp_members{tag}.tsv", ["群名", "群JID", "类型", "成员JID", "成员名", "在群", "管理员"], mrows)
        return len(rows), len(mrows)

    # -------------------------------------------------- 交互查询
    def find_sessions(self, key):
        hit = mk_search([key], getattr(self.args, "exact", False), vocab=False)[0]  # 会话名：只认简繁写法，不补港式说法
        return [r for r in self.S if hit(ps(r["ZPARTNERNAME"])) or hit(ps(r["ZCONTACTJID"]))]

    def show_chat(self, key, limit):
        ss = self.find_sessions(key)
        if not ss:
            print(f"没有名称或 JID 含“{key}”的会话")
            return
        for s in ss:
            ms = [m for m in self.MSG if m["ZCHATSESSION"] == s["Z_PK"]]
            print(f"\n# {SESS.get(s['ZSESSIONTYPE'])}「{s['ZPARTNERNAME']}」 {s['ZCONTACTJID']}  Z_PK {s['Z_PK']}  共 {len(ms)} 条"
                  + ("  已归档(封存)" if s.get("ZARCHIVED") else ""))
            g = self.G.get(s["Z_PK"])
            if g:
                # 和汇总里的群组明细一致：建群时间先给取证软件显示的那个（建群系统提示），ZCREATIONDATE 放后面做旁证
                cre = [m for m in ms if m["ZMESSAGETYPE"] == 6 and m.get("ZGROUPEVENTTYPE") == 12]
                zc = ct(g.get("ZCREATIONDATE")) or "（空）"
                print(f"创建者 {self.who(g.get('ZCREATORJID'))}；"
                      + (f"建群时间 {ct(cre[0]['ZMESSAGEDATE'])}（“建群”系统提示，群事件 12；取证软件显示的就是这个，答题用它）；"
                         f"旁证 ZCREATIONDATE {zc}（服务器整秒）" if cre else
                         f"建群时间 ZCREATIONDATE {zc}（服务器整秒；聊天里没有“建群”系统提示）")
                      + (f"；描述：{one_line(g['desc'], 200)}" if g.get("desc") else ""))
            for i, m in enumerate(ms):
                if limit and i >= limit:
                    print(f"…（还有 {len(ms) - limit} 条，--limit 0 看全部）")
                    break
                print(f"[{m['Z_PK']}] {ct(m['ZMESSAGEDATE'])} {'→' if m['ZISFROMME'] else '←'} {self.who(self.sender(m))} "
                      f"<{self.mtype(m)}> {self.content(m)}")

    def show_jid(self, key):
        k = key.lower()
        js = {j for j in list(self.names) + [x["ZMEMBERJID"] for x in self.M] + [r["ZCONTACTJID"] for r in self.S]
              if j and k in ps(j).lower()}
        js |= {lid for lid, ph in self.lid.items() if k in ph.lower()}
        if not js:
            print(f"没有含“{key}”的 JID")
            return
        for j in sorted(js):
            print(f"\n# {j}  名称：{self.name(j) or '（无）'}" + ("  ← 本机" if j in self.own else "")
                  + (f"  LID→{self.lid[j]}" if j in self.lid else ""))
            for r in self.S:
                if r["ZCONTACTJID"] == j:
                    print(f"- 会话：{SESS.get(r['ZSESSIONTYPE'])}「{r['ZPARTNERNAME']}」 Z_PK {r['Z_PK']}")
            for x in self.M:
                if x["ZMEMBERJID"] == j:
                    s = self.SP.get(x["ZCHATSESSION"], {})
                    print(f"- 群：「{s.get('ZPARTNERNAME')}」{s.get('ZCONTACTJID')}  {'在群' if x['ZISACTIVE'] else '已不在群'}"
                          + ("  管理员" if x["ZISADMIN"] else ""))
            for r in self.CHG:
                if j in ps(r["ZMEMBERJIDS"]):
                    print(f"- 成员变动：{ct(r['ZCHANGEDATE'])} {ICHG.get(r['ZCHANGETYPE'], r['ZCHANGETYPE'])} 群 {r['ZGROUPJID']}")
            for m in self.MSG:
                if m["ZMESSAGETYPE"] == 6 and (j in ps(m["ZTEXT"]) or self.MP.get(m["ZGROUPMEMBER"], {}).get("ZMEMBERJID") == j):
                    s = self.SP.get(m["ZCHATSESSION"], {})
                    print(f"- 群事件：{ct(m['ZMESSAGEDATE'])} 「{s.get('ZPARTNERNAME')}」 {self.content(m)[:200]}")
            sent = collections.Counter(self.SP.get(m["ZCHATSESSION"], {}).get("ZPARTNERNAME") for m in self.MSG
                                       if self.sender(m) == j)
            if sent:
                print("- 发过的消息：" + "；".join(f"「{a}」{b} 条" for a, b in sent.most_common()))
            for c in self.CALLS:
                if any(p["ZJIDSTRING"] == j for p in c["parts"]) or c.get("ZGROUPCALLCREATORUSERJIDSTRING") == j:
                    print(f"- 通话：{ct(c['ZDATE'])} {'呼入' if c['agg'].get('ZINCOMING') else '呼出'} 时长 {round(float(c['ZDURATION'] or 0), 1)}s")

    def grep(self, key, limit):
        hit, note = mk_search([key], getattr(self.args, "exact", False))
        n = 0
        for m in self.MSG:
            c = self.content(m)
            if hit(c):
                s = self.SP.get(m["ZCHATSESSION"], {})
                print(f"[{m['Z_PK']}] {ct(m['ZMESSAGEDATE'])} 「{s.get('ZPARTNERNAME')}」 {self.who(self.sender(m))} <{self.mtype(m)}> {c[:300]}")
                n += 1
                if limit and n >= limit:
                    print("…（--limit 0 看全部）")
                    break
        print(f"共 {n} 条" + (f"（{note}）" if note else ""))


# ---------------------------------------------------------------- 安卓
class Android:
    def __init__(self, dbdir: Path, args):
        self.dir, self.args = dbdir, args
        self.pkg = dbdir.parent
        self.d = wdir(dbdir / "msgstore.db")
        self.ms = opendb(dbdir / "msgstore.db", self.d)
        self.wa = opendb(dbdir / "wa.db", self.d)
        self.names, self.own = {}, set()
        self.J = {}

    def name(self, j):
        return self.names.get(j, "")

    def who(self, j):
        if not j:
            return ""
        if j in self.own:
            return f"本机 {j}"
        n = self.name(j)
        return f"{j}({n})" if n else j

    def load(self):
        self.acct = []
        sp = self.pkg / "shared_prefs"
        keys = re.compile(r"jid|^ph$|^cc$|push_name|lid|registration|display_name|my_current_status|^version$|self_", re.I)
        if sp.is_dir():
            for f in sorted(sp.glob("*.xml")):
                try:
                    root = ET.parse(f).getroot()
                except ET.ParseError:
                    continue
                for e in root:
                    nm = e.get("name") or ""
                    if keys.search(nm):
                        v = e.get("value") if e.get("value") is not None else (e.text or "")
                        self.acct.append(f"{nm} = {one_line(v, 100)}  （{f.name}）")
                        if "jid" in nm.lower() and "@" in v:
                            self.own.add(v.strip())
            pref = {e.get("name"): (e.get("value") or e.text or "") for f in sp.glob("*.xml")
                    for e in (ET.parse(f).getroot() if f.stat().st_size < 2_000_000 else [])} if sp.is_dir() else {}
            if pref.get("cc") and pref.get("ph"):
                self.own.add(f"{pref['cc']}{pref['ph']}@s.whatsapp.net")
        me = self.pkg / "files" / "me"
        if me.is_file():
            raw = me.read_bytes()
            for x in re.findall(rb"\d{6,16}@s\.whatsapp\.net", raw):
                self.own.add(x.decode())
            self.acct.append(f"files/me 里的号：{' '.join(sorted(self.own)) or '（没解析出）'}")
        if self.wa:
            wc = cols(self.wa, "wa_contacts")
            self.contacts = sel(self.wa, "wa_contacts", [c for c in ("jid", "display_name", "wa_name", "given_name", "family_name",
                                                                     "nickname", "number", "status", "is_whatsapp_user")
                                                         if c in wc])
            for r in self.contacts:
                n = r.get("display_name") or r.get("wa_name") or r.get("nickname")
                if r.get("jid") and n:
                    self.names.setdefault(r["jid"], n)
        else:
            self.contacts = []
        self.C, self.news, self.gby, self.pby, self.mrows, self.T = {}, {}, {}, {}, [], set()
        if not self.ms:
            return
        T = tables(self.ms)
        self.T = T
        ms = self.ms
        if "jid" in T:
            for r in sel(ms, "jid", ["_id", "user", "server", "raw_string"]):
                self.J[r["_id"]] = r["raw_string"] or (f"{r['user']}@{r['server']}" if r["user"] else ps(r["server"]))
        if "message" not in T:
            return
        chats = sel(ms, "chat", ["_id", "jid_row_id", "subject", "created_timestamp", "archived", "hidden", "group_type",
                                 "sort_timestamp", "ephemeral_expiration"])
        self.C = {c["_id"]: c for c in chats}
        for c in chats:
            c["jid"] = self.jid(c["jid_row_id"])
            if c["subject"]:
                self.names.setdefault(c["jid"], c["subject"])
        if "newsletter" in T:
            for r in sel(ms, "newsletter", ["chat_row_id", "name", "description", "handle", "subscribers_count", "membership",
                                            "verified", "deleted", "suspended"]):
                self.news[r["chat_row_id"]] = r
                if r["name"]:
                    self.names.setdefault(self.C.get(r["chat_row_id"], {}).get("jid", ""), r["name"])
        try:
            self.gby, self.pby = collections.defaultdict(list), collections.defaultdict(list)
            for r in sel(ms, "group_participant_user", ["group_jid_row_id", "user_jid_row_id", "rank", "pending"]):
                self.gby[self.jid(r["group_jid_row_id"])].append(r)
            for r in sel(ms, "group_past_participant_user", ["group_jid_row_id", "user_jid_row_id", "state", "timestamp"]):
                self.pby[self.jid(r["group_jid_row_id"])].append(r)
            for gj in sorted(set(self.gby) | set(self.pby)):
                for r in self.gby.get(gj, []):
                    j = self.jid(r["user_jid_row_id"]) or "本机"
                    self.mrows.append([self.name(gj), gj, "群组", j, self.name(j), 1, r["rank"] or 0])
                for r in self.pby.get(gj, []):
                    j = self.jid(r["user_jid_row_id"])
                    self.mrows.append([self.name(gj), gj, "群组", j, self.name(j), 0, ""])
        except sqlite3.DatabaseError as e:
            print(f"（群成员查询失败：{e}）")

    def jid(self, rid):
        return self.J.get(rid, "") if rid else ""

    def report(self):
        P = print
        P(f"# WhatsApp（安卓）  {self.dir}")
        P(f"时间按 UTC{TZH:+g}（库里是毫秒时间戳）。库已拷到 {self.d}，原件没动。")
        P("\n## 本机账号（shared_prefs / files/me）")
        for x in self.acct or ["（shared_prefs 没找到）"]:
            P("- " + x)
        if self.contacts:
            P(f"\n## 联系人 wa.db/wa_contacts（{len(self.contacts)} 个，前 150）")
            for r in self.contacts[:150]:
                P("- " + " | ".join(f"{k}={one_line(v, 60)}" for k, v in r.items() if v not in (None, "")))
        if not self.ms:
            P("\n（msgstore.db 不在或打不开：没有聊天记录。备份可能是 Databases/msgstore.db.crypt14/15，需要 key 文件，不在本工具范围）")
            return
        T = self.T
        if "message" not in T:
            P(f"\n（旧版库结构，没有 message 表；表有：{', '.join(sorted(T))[:400]}。用 sqlq 手查 messages / chat_list / group_participants）")
            return
        ms = self.ms
        chats = list(self.C.values())
        news = self.news

        def kind(c):
            j = c["jid"]
            if c["_id"] in news or j.endswith("@newsletter"):
                return "频道"
            if j.endswith("@g.us"):
                return "群组" if not c.get("group_type") else f"群组(group_type={c['group_type']})"
            if j.endswith("@broadcast"):
                return "广播/状态"
            return "单聊"
        cnt = {r[0]: r[1:] for r in ms.execute("SELECT chat_row_id, count(*), sum(from_me), min(timestamp), max(timestamp) FROM message GROUP BY 1")}
        P("\n## 会话总览（chat 表；archived=1 就是“归档/封存”；group_type 非 0 的是社群相关群，具体值随版本变）")
        P("合计：" + "，".join(f"{k} {v}" for k, v in collections.Counter(kind(c) for c in chats).most_common()))
        arch = [c for c in chats if c.get("archived")]
        if arch:
            P("归档(封存)：" + "；".join(f"「{c['subject'] or self.name(c['jid'])}」{c['jid']}" for c in arch))
        P(f"频道（newsletter 表）数：{len(news)}")
        for c in chats:
            x = cnt.get(c["_id"], (0, 0, None, None))
            P(f"[{c['_id']}] {kind(c)} | {c['subject'] or self.name(c['jid'])} | {c['jid']} | {x[0]}({x[1] or 0}) | {ut(x[2])} ~ {ut(x[3])}"
              + (" | 归档" if c.get("archived") else "") + (" | 隐藏" if c.get("hidden") else "")
              + (f" | 建群 {ut(c['created_timestamp'])}" if c.get("created_timestamp") else ""))
        # 群成员
        P("\n## 群成员（group_participant_user：rank 0 成员 1 管理员 2 超级管理员/创建者；user_jid_row_id 为空/0 的是本机；"
          "group_past_participant_user 是已不在群的）")
        by, pby = self.gby, self.pby
        for gj in sorted(set(by) | set(pby)):
            rs, pr = by.get(gj, []), pby.get(gj, [])
            adm = [r for r in rs if r["rank"]]
            P(f"\n### 「{self.name(gj)}」 {gj}：在群 {len(rs)}，已不在 {len(pr)}，管理员 {len(adm)}")
            if adm:
                P("  管理员：" + "；".join(f"{self.who(self.jid(r['user_jid_row_id']) or '本机')}(rank {r['rank']})" for r in adm))
            if rs and len(rs) <= 40:
                P("  在群：" + "；".join(self.who(self.jid(r["user_jid_row_id"]) or "本机") for r in rs))
            if pr:
                P("  已不在：" + "；".join(f"{self.who(self.jid(r['user_jid_row_id']))} {ut(r['timestamp'])} state={r['state']}" for r in pr[:60]))
        # 社群相关表
        for t in sorted(T):
            if re.search(r"communit|subgroup|parent_group|group_relationship", t):
                try:
                    rows = sel(ms, t, cols(ms, t), "LIMIT 50")
                except sqlite3.DatabaseError:
                    rows = []
                if rows:
                    P(f"\n## 社群相关表 {t}（{len(rows)} 行，*_jid_row_id 已换成 JID）")
                    for r in rows:
                        P("- " + " | ".join(f"{k}={self.jid(v) if k.endswith('jid_row_id') else one_line(v, 60)}"
                                            for k, v in r.items() if v not in (None, "")))
        self.report_polls()
        self.report_calls()
        self.report_misc()

    def report_polls(self):
        P, ms, T = print, self.ms, self.T
        P("\n## 投票")
        if "message_poll_option" not in T:
            P("（没有 message_poll_option 表）")
            return
        try:
            opts = collections.defaultdict(list)
            for r in sel(ms, "message_poll_option", ["_id", "message_row_id", "option_name", "vote_total"], "ORDER BY _id"):
                opts[r["message_row_id"]].append(r)
            votes = collections.defaultdict(list)
            if {"message_add_on", "message_add_on_poll_vote_selected_option"} <= T:
                for r in ms.execute("""SELECT a.parent_message_row_id, a.from_me, a.sender_jid_row_id, a.timestamp, s.message_poll_option_id
                                       FROM message_add_on a JOIN message_add_on_poll_vote_selected_option s ON s.message_add_on_row_id=a._id"""):
                    votes[r[0]].append(r)
            msg = {r["_id"]: r for r in sel(ms, "message", ["_id", "chat_row_id", "from_me", "sender_jid_row_id", "timestamp",
                                                             "text_data"], f"WHERE _id IN ({','.join(str(int(k)) for k in opts) or '0'})")}
            mine = sum(1 for k in opts if msg.get(k, {}).get("from_me"))
            anyv = sum(1 for k in opts if votes.get(k) or any(o["vote_total"] for o in opts[k]))
            iv = sum(1 for k in opts if any(v[1] for v in votes.get(k, [])))
            P(f"共 {len(opts)} 个；本机发起 {mine}；有投票记录的 {anyv}；本机投过票的 {iv}（三种口径按题意选）")
            for k, os_ in opts.items():
                m = msg.get(k, {})
                c = self.C.get(m.get("chat_row_id"), {})
                snd = "本机" if m.get("from_me") else self.who(self.jid(m.get("sender_jid_row_id")) or c.get("jid"))
                P(f"- [{k}] {ut(m.get('timestamp'))} 「{c.get('subject') or self.name(c.get('jid', ''))}」 发起：{snd} 问题：{one_line(m.get('text_data'), 120)}")
                for i, o in enumerate(os_):
                    who = [("本机" if v[1] else self.who(self.jid(v[2]))) for v in votes.get(k, []) if v[4] == o["_id"]]
                    P(f"    选项{i + 1} {one_line(o['option_name'], 80)} 票数 {o['vote_total']}" + (f" ← {'；'.join(who)}" if who else ""))
        except sqlite3.DatabaseError as e:
            P(f"（投票查询失败：{e}）")

    def report_calls(self):
        P, ms, T = print, self.ms, self.T
        if "call_log" not in T:
            return
        try:
            rows = sel(ms, "call_log", ["_id", "jid_row_id", "from_me", "timestamp", "video_call", "duration", "call_result",
                                        "group_jid_row_id", "call_creator_device_jid_row_id"], "ORDER BY timestamp")
            parts = collections.defaultdict(list)
            if "call_log_participant_v2" in T:
                for r in sel(ms, "call_log_participant_v2", ["call_log_row_id", "jid_row_id", "call_result"]):
                    parts[r["call_log_row_id"]].append(self.jid(r["jid_row_id"]))
            P(f"\n## 通话 call_log（{len(rows)} 条；呼出 {sum(1 for r in rows if r['from_me'])}，呼入 {sum(1 for r in rows if not r['from_me'])}）")
            for r in rows:
                peer = "；".join(self.who(j) for j in parts.get(r["_id"], [])) or self.who(self.jid(r["jid_row_id"]))
                P(f"- {ut(r['timestamp'])} {'呼出' if r['from_me'] else '呼入'}{'·视频' if r['video_call'] else '·语音'} 时长 {r['duration']}s "
                  f"结果码 {r['call_result']} 对方 {peer}" + (f" 群 {self.jid(r['group_jid_row_id'])}" if r.get("group_jid_row_id") else ""))
        except sqlite3.DatabaseError as e:
            P(f"（通话查询失败：{e}）")

    def messages(self):
        ms, T = self.ms, self.T
        if hasattr(self, "_msgs"):
            return self._msgs
        loc = {r["message_row_id"]: r for r in sel(ms, "message_location", ["message_row_id", "latitude", "longitude",
                                                                            "place_name", "place_address"])} if "message_location" in T else {}
        med = {r["message_row_id"]: r for r in sel(ms, "message_media", ["message_row_id", "file_path", "file_size", "mime_type",
                                                                         "media_name", "media_caption", "file_hash"])} if "message_media" in T else {}
        vc = {r["message_row_id"]: r for r in sel(ms, "message_vcard", ["message_row_id", "vcard"])} if "message_vcard" in T else {}
        sysm = {r["message_row_id"]: r for r in sel(ms, "message_system", ["message_row_id", "action_type"])} if "message_system" in T else {}
        part = {}
        if "message_system_chat_participant" in T:
            for r in sel(ms, "message_system_chat_participant", ["message_row_id", "user_jid_row_id"]):
                part.setdefault(r["message_row_id"], []).append(self.jid(r["user_jid_row_id"]))
        out = []
        for m in sel(ms, "message", ["_id", "chat_row_id", "from_me", "key_id", "sender_jid_row_id", "timestamp", "message_type",
                                     "text_data", "starred"], "ORDER BY timestamp, _id"):
            c = self.C.get(m["chat_row_id"], {})
            snd = "本机" if m["from_me"] else (self.jid(m["sender_jid_row_id"]) or c.get("jid", ""))
            bits = [one_line(m["text_data"], 400)] if m["text_data"] else []
            if m["_id"] in sysm:
                bits.append(f"[系统 action_type={sysm[m['_id']]['action_type']}] " + "；".join(self.who(j) for j in part.get(m["_id"], [])))
            if m["_id"] in loc:
                L = loc[m["_id"]]
                bits.append(f"坐标 {L['latitude']},{L['longitude']} {ps(L['place_name'])} {ps(L['place_address'])}".strip())
            if m["_id"] in med:
                x = med[m["_id"]]
                fh = ""
                if x.get("file_hash"):
                    try:
                        fh = " SHA256 " + base64.b64decode(x["file_hash"]).hex().upper()
                    except (ValueError, TypeError):
                        fh = f" file_hash {x['file_hash']}"
                bits.append(f"文件 {ps(x['media_name'])} {ps(x['file_path'])} {ps(x['mime_type'])} {x['file_size'] or ''}B{fh}"
                            + (f" 说明 {one_line(x['media_caption'], 120)}" if x.get("media_caption") else ""))
            if m["_id"] in vc:
                bits.append("名片 " + one_line(vc[m["_id"]]["vcard"], 200))
            out.append(dict(m=m, chat=c, sender=snd, type=AMT.get(m["message_type"], f"类型{m['message_type']}"),
                            content=" | ".join(b for b in bits if b), loc=loc.get(m["_id"])))
        self._msgs = out
        return out

    def report_misc(self):
        P = print
        try:
            msgs = self.messages()
        except sqlite3.DatabaseError as e:
            P(f"（消息查询失败：{e}）")
            return
        P("\n## 消息类型统计（message.message_type）")
        P("，".join(f"{k} {v}" for k, v in collections.Counter(x["type"] for x in msgs).most_common()))
        locs = [x for x in msgs if x["loc"]]
        if locs:
            P(f"\n## 位置（message_location，{len(locs)} 条）")
            for x in locs:
                P(f"- {ut(x['m']['timestamp'])} 「{x['chat'].get('subject') or self.name(x['chat'].get('jid', ''))}」 {self.who(x['sender'])} {x['content'][:200]}")
        docs = [x for x in msgs if x["type"] == "文件"]
        if docs:
            P(f"\n## 文件（{len(docs)} 条，file_hash 是 base64 的 SHA256，已换成十六进制）")
            for x in docs:
                P(f"- {ut(x['m']['timestamp'])} 「{x['chat'].get('subject') or self.name(x['chat'].get('jid', ''))}」 {self.who(x['sender'])} {x['content'][:300]}")

    def write_tsv(self, out: Path, tag=""):
        if not self.ms or "message" not in getattr(self, "T", set()):
            return 0, 0
        rows = [[x["m"]["_id"], ut(x["m"]["timestamp"]), "", x["chat"].get("subject") or self.name(x["chat"].get("jid", "")),
                 x["chat"].get("jid", ""), "发" if x["m"]["from_me"] else "收", x["sender"], self.name(x["sender"]), x["type"],
                 x["content"], "", f"{x['loc']['latitude']},{x['loc']['longitude']}" if x["loc"] else "", x["m"]["key_id"],
                 "星标" if x["m"].get("starred") else ""] for x in self.messages()]
        tsv_write(out / f"whatsapp_messages{tag}.tsv", ["_id", f"时间(UTC{TZH:+g})", "会话类型", "会话名", "会话JID", "方向", "发送者JID",
                                                        "发送者名", "类型", "内容", "媒体文件", "经纬度", "消息ID", "星标"], rows)
        mrows = getattr(self, "mrows", [])
        tsv_write(out / f"whatsapp_members{tag}.tsv", ["群名", "群JID", "类型", "成员JID", "成员名", "在群", "管理员"], mrows)
        return len(rows), len(mrows)

    def show_chat(self, key, limit):
        hit = mk_search([key], getattr(self.args, "exact", False), vocab=False)[0]  # 会话名：只认简繁写法，不补港式说法
        cs_ = [c for c in self.C.values() if hit(ps(c.get("subject"))) or hit(ps(c.get("jid")))
               or hit(ps(self.name(c.get("jid", ""))))]
        if not cs_:
            print(f"没有名称或 JID 含“{key}”的会话")
            return
        for c in cs_:
            ms = [x for x in self.messages() if x["m"]["chat_row_id"] == c["_id"]]
            print(f"\n# 「{c.get('subject') or self.name(c['jid'])}」 {c['jid']}  共 {len(ms)} 条")
            for i, x in enumerate(ms):
                if limit and i >= limit:
                    print(f"…（还有 {len(ms) - limit} 条）")
                    break
                print(f"[{x['m']['_id']}] {ut(x['m']['timestamp'])} {'→' if x['m']['from_me'] else '←'} {self.who(x['sender'])} <{x['type']}> {x['content']}")

    def show_jid(self, key):
        k = key.lower()
        js = {j for j in self.J.values() if k in ps(j).lower()}
        for j in sorted(js):
            print(f"\n# {j}  名称：{self.name(j) or '（无）'}")
            for r in getattr(self, "mrows", []):
                if r[3] == j:
                    print(f"- 群：「{r[0]}」{r[1]}  {'在群' if r[5] else '已不在群'}" + (f"  rank {r[6]}" if r[6] else ""))
            n = collections.Counter(x["chat"].get("subject") or x["chat"].get("jid") for x in self.messages() if x["sender"] == j)
            if n:
                print("- 发过的消息：" + "；".join(f"「{a}」{b} 条" for a, b in n.most_common()))

    def grep(self, key, limit):
        hit, note = mk_search([key], getattr(self.args, "exact", False))
        n = 0
        for x in self.messages():
            if hit(x["content"]):
                print(f"[{x['m']['_id']}] {ut(x['m']['timestamp'])} 「{x['chat'].get('subject') or x['chat'].get('jid')}」 {self.who(x['sender'])} <{x['type']}> {x['content'][:300]}")
                n += 1
                if limit and n >= limit:
                    break
        print(f"共 {n} 条" + (f"（{note}）" if note else ""))


def mk_search(words, exact=False, vocab=True):
    """返回 (search, 说明)。search(文字) → (起点, 长度) 或 None，几个词任一命中，不分大小写。
    默认简体、繁体、港式写法一起认，vocab 时再补常见的港式说法（表在 tools/zhvar.py）；
    exact 或 zhvar 用不了时按字面搜（和以前一样）。说明是给人看的一句话，没做折叠时是空串。"""
    words = [w for w in words if w]
    if zhvar is not None and not exact:
        try:
            return zhvar.searcher(words, vocab)
        except Exception:  # noqa: BLE001
            pass
    low = [w.lower() for w in words]

    def lit(text):
        t = text.lower()
        for w in low:
            k = t.find(w)
            if k >= 0:
                return k, len(w)
        return None

    return lit, ""


# ---------------------------------------------------------------- 主程序
def main():
    global TZH
    ap = argparse.ArgumentParser(description="WhatsApp 一次列全（iOS / 安卓）")
    ap.add_argument("path")
    ap.add_argument("--chat")
    ap.add_argument("--jid")
    ap.add_argument("--grep")
    ap.add_argument("--exact", action="store_true")
    ap.add_argument("--tz", type=float, default=8.0)
    ap.add_argument("--out")
    ap.add_argument("--limit", type=int, default=0)
    a = ap.parse_args()
    TZH = a.tz
    p = Path(a.path)
    if not p.exists():
        print(f"路径不存在：{p}")
        return 2
    srcs = find_sources(p)
    if not srcs:
        print("没找到 WhatsApp 库（iOS ChatStorage.sqlite / 安卓 msgstore.db、wa.db）。")
        return 1
    if len(srcs) > 1:
        print(f"找到 {len(srcs)} 份 WhatsApp 数据（普通版和 Business 版各算一份），逐份列出：" +
              "；".join(f"{k} {s}" for k, s in srcs) + "\n")
    tags = set()
    for i, (kind, path) in enumerate(srcs):
        x = IOS(path, a) if kind == "ios" else Android(path, a)
        if kind == "ios" and not x.con:
            continue
        x.load()
        if a.chat:
            x.show_chat(a.chat, a.limit)
        elif a.jid:
            x.show_jid(a.jid)
        elif a.grep:
            x.grep(a.grep, a.limit)
        else:
            x.report()
            out = Path(a.out) if a.out else x.d
            out.mkdir(parents=True, exist_ok=True)
            # 同一输出目录里有第二份（多半是 Business 版）时换个文件名，免得互相覆盖
            tag = "-business" if re.search(r"w4b|smb|business", str(path), re.I) else ""
            if tag in tags:
                tag += f"-{i + 1}"
            tags.add(tag)
            n1, n2 = x.write_tsv(out, tag)
            print(f"\n全部消息 {n1} 条 → {out / f'whatsapp_messages{tag}.tsv'}；群成员 {n2} 行 → {out / f'whatsapp_members{tag}.tsv'}")
            print("下一步：python tools/wa.py <同一路径> --chat 名称或JID（读整段对话） / --jid 号码（这个人在哪些群、在不在） / --grep 关键词")
        print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
