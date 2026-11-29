#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""查 MYOS 计算机取证插件的结果库结构（插件名 → 表名 → 字段中文含义），写 sqlite_query 前先查，别猜列名。

数据来源：MYOS 安装目录 MYAppPlugins\Computer\<插件>\<插件>.xml（表/字段定义）和 PluginConfig.ini（中文名、
插件按哪些文件名/路径取证 = 原始文件线索）。只读，不连 MCP。

  python scripts/mfs_schema.py 预取                 关键词搜索（插件名/中文名/表名/字段中文名，可多个词 AND）
  python scripts/mfs_schema.py --plugin Win_Prefetch 列出该插件全部表和字段（含枚举代码 EnumCode）
  python scripts/mfs_schema.py --list               列出全部插件（插件名 + 中文名 + 分组）
  python scripts/mfs_schema.py ... --root D:/MYOS/MYAppPlugins/Computer   指定插件目录

结果库路径：<案件根>/dev/<检材名>/data/IntegrateForensics/<插件名>.mfs（用 MCP sqlite_query 读，只能 SELECT）。
没有 .xml 的插件（.pyd 插件）表结构是运行时建的：sqlite_query 跑 SELECT name, sql FROM sqlite_master 看。
"""
import argparse
import configparser
import glob
import os
import sys
import xml.etree.ElementTree as ET

CANDIDATE_ROOTS = [
    os.environ.get("MYOS_PLUGINS", ""),
    r"D:\MYOS\MYAppPlugins\Computer",
    r"C:\MYOS\MYAppPlugins\Computer",
    r"E:\MYOS\MYAppPlugins\Computer",
    r"C:\Program Files\MYOS\MYAppPlugins\Computer",
]


def find_root(user_root):
    if user_root:
        if os.path.isdir(user_root):
            return user_root
        sys.exit(f"插件目录不存在：{user_root}")
    for r in CANDIDATE_ROOTS:
        if r and os.path.isdir(r):
            return r
    for drive in "CDEFG":
        hits = glob.glob(f"{drive}:/*/MYAppPlugins/Computer")
        if hits:
            return hits[0]
    sys.exit("找不到 MYOS 插件目录（MYAppPlugins\\Computer）。用 MCP query_case_settings 看安装目录，再用 --root 指定。")


def read_ini(path):
    """PluginConfig.ini：UTF-8（有时带 BOM），分号注释，值里可能有等号。"""
    info = {}
    if not os.path.isfile(path):
        return info
    cp = configparser.RawConfigParser(strict=False, comment_prefixes=(";", "#"), inline_comment_prefixes=None)
    cp.optionxform = str
    for enc in ("utf-8-sig", "gb18030"):
        try:
            with open(path, encoding=enc) as f:
                cp.read_file(f)
            break
        except (UnicodeDecodeError, configparser.Error):
            cp = configparser.RawConfigParser(strict=False, comment_prefixes=(";", "#"))
            cp.optionxform = str
            continue
    if cp.has_section("Main"):
        for k in ("AppGroup", "AppName", "OSType", "RoughPathAnalyze", "RoughNameAnalyze", "PluginType"):
            if cp.has_option("Main", k):
                info[k] = cp.get("Main", k).strip()
    if cp.has_section("CN"):
        info["CN"] = {k.strip(): v.strip() for k, v in cp.items("CN")}
    return info


def load_plugin(root, name):
    d = os.path.join(root, name)
    ini = read_ini(os.path.join(d, "PluginConfig.ini"))
    cn = ini.get("CN", {})
    plugin = {
        "name": name,
        "zh": cn.get(ini.get("AppName", ""), ini.get("AppName", "")),
        "group": cn.get(ini.get("AppGroup", ""), ini.get("AppGroup", "")),
        "rough_path": ini.get("RoughPathAnalyze", ""),
        "rough_name": ini.get("RoughNameAnalyze", ""),
        "type": ini.get("PluginType", ""),
        "subnodes": {k: v for k, v in cn.items() if k.startswith("IDS_")},
        "tables": [],
        "xml": "",
    }
    xmls = [os.path.join(d, name + ".xml")] + sorted(glob.glob(os.path.join(d, "*.xml")))
    for x in xmls:
        if not os.path.isfile(x):
            continue
        plugin["xml"] = x
        try:
            tree = ET.parse(x)
        except ET.ParseError as e:
            plugin["xml_error"] = str(e)
            break
        for t in tree.getroot().iter("TABLE"):
            fields = []
            for f in t.iter("FIELD"):
                fields.append({
                    "name": f.get("name", ""),
                    "zh": f.get("zh-cn", ""),
                    "type": f.get("dataType", ""),
                    "enum": f.get("EnumCode", ""),
                    "show": f.get("show", ""),
                })
            plugin["tables"].append({"name": t.get("name", ""), "zh": t.get("zh-cn", ""), "fields": fields})
        break
    return plugin


def all_plugins(root):
    return sorted(n for n in os.listdir(root) if os.path.isdir(os.path.join(root, n)) and n != "installerResources")


HIDDEN = {"RELATION_TABLE_NAME", "RELATION_ID", "INDEX_ID", "SOURCE_INFO", "EXTRA_INFO"}


def print_plugin(p, only_tables=None, show_hidden=False):
    head = f"## {p['name']}  {p['zh']}  [{p['group']}]"
    print(head)
    if p["rough_name"] or p["rough_path"]:
        print(f"   原始文件线索：文件名含 {p['rough_name'] or '-'}；路径含 {p['rough_path'] or '-'}")
    if not p["tables"]:
        subs = "、".join(p["subnodes"].values())
        print(f"   （无 XML 表定义，{p['type'] or '?'} 插件；结果节点：{subs or '-'}）")
        print("   → sqlite_query: SELECT name, sql FROM sqlite_master WHERE type='table'")
        return
    for t in p["tables"]:
        if only_tables and t["name"] not in only_tables:
            continue
        print(f"   表 {t['name']}  （{t['zh']}）")
        for f in t["fields"]:
            if not show_hidden and f["name"] in HIDDEN:
                continue
            enum = f"  枚举={f['enum']}" if f["enum"] else ""
            print(f"      {f['name']:<28} {f['zh']}{enum}")


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass
    ap = argparse.ArgumentParser(description="MYOS 计算机取证插件结果库结构查询")
    ap.add_argument("keywords", nargs="*", help="关键词（多个=同时满足），如：USB 序列号")
    ap.add_argument("--plugin", help="插件名，如 Win_Prefetch")
    ap.add_argument("--list", action="store_true", help="列出全部插件")
    ap.add_argument("--root", help="MYAppPlugins\\Computer 目录")
    ap.add_argument("--all-fields", action="store_true", help="同时显示 INDEX_ID/SOURCE_INFO 等内部字段")
    a = ap.parse_args()
    root = find_root(a.root)

    if a.list:
        for n in all_plugins(root):
            p = load_plugin(root, n)
            print(f"{n:<32} {p['zh']:<20} [{p['group']}] {'xml' if p['tables'] else p['type']}")
        return
    if a.plugin:
        names = [n for n in all_plugins(root) if n.lower() == a.plugin.lower()]
        if not names:
            sys.exit(f"没有插件 {a.plugin}；用 --list 或关键词搜索")
        print_plugin(load_plugin(root, names[0]), show_hidden=a.all_fields)
        return
    if not a.keywords:
        ap.error("给关键词，或用 --plugin / --list")
    kws = [k.lower() for k in a.keywords]
    hits = 0
    for n in all_plugins(root):
        p = load_plugin(root, n)
        plugin_text = " ".join([p["name"], p["zh"], p["group"], " ".join(p["subnodes"].values())]).lower()
        matched_tables = []
        for t in p["tables"]:
            ttext = " ".join([plugin_text, t["name"], t["zh"]] + [f["name"] + " " + f["zh"] for f in t["fields"]]).lower()
            if all(k in ttext for k in kws):
                matched_tables.append(t["name"])
        if matched_tables:
            hits += 1
            print_plugin(p, only_tables=set(matched_tables), show_hidden=a.all_fields)
        elif not p["tables"] and all(k in plugin_text for k in kws):
            hits += 1
            print_plugin(p)
    print(f"（命中 {hits} 个插件；插件目录 {root}）")


if __name__ == "__main__":
    main()
