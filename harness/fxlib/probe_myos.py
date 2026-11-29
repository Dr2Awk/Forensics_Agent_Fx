"""fx check 用：问超级取证大师在不在、这一轮的案件和每块检材的状态，最后一行打印 JSON。

单独一个进程跑（fx 用子进程调它，卡住了按超时收掉，不拖住 fx）。只读：health_check_dbus、按名字查案件、
列检材——不建案、不加检材、不提交任务、不导出。连美亚、认这一轮的案件都照 tools/myos.py 的写法。
"""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "tools"))


def main():
    out = {"ready": False}
    try:
        import myos
    except Exception as e:  # noqa: BLE001
        out["error"] = f"读不了 tools/myos.py：{e}"
        return out
    try:
        name = myos.CASE_FILE.read_text(encoding="utf-8").strip() or None
    except OSError:
        name = None
    out["case"] = name
    try:
        m = myos.Myos()
    except Exception as e:  # noqa: BLE001  没装美亚 MCP、超级取证大师没开或没就绪
        out["error"] = str(e)[:200]
        return out
    try:
        out["ready"] = True
        if not name:
            return out
        c = m.find_case(name)
        if c == "多个":
            out["case_state"] = "多个"
        elif not c:
            out["case_state"] = "没有"
        else:
            out["case_state"] = "有"
            mats = []
            for x in m.materials(c["caseId"]):
                nm = x.get("name") or ""
                sig = f"{x.get('materialId')}|{x.get('lastFrscTime')}"  # 和 myos.py harvest 写的 .stamp 一样
                try:
                    fresh = (myos.OUT / nm / ".stamp").read_text(encoding="utf-8").strip() == sig
                except OSError:
                    fresh = False
                mats.append({"name": nm, "phone": x.get("typeCode") in myos.PHONE_TYPES,
                             "status": x.get("frscStatusText") or "", "terminal": bool(x.get("isTerminal")),
                             "success": bool(x.get("isSuccess")), "harvested": fresh})
            out["materials"] = mats
    except Exception as e:  # noqa: BLE001
        out["error"] = f"查案件出错：{e}"[:200]
    finally:
        m.close()
    return out


if __name__ == "__main__":
    print(json.dumps(main(), ensure_ascii=False))
