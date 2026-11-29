@echo off
rem DatCon 4.3.0（大疆 DAT 黑匣子日志 → CSV / KML），图形界面，给人用。自带便携 JRE 8，不用装 Java。
rem 用法：双击；或把 .DAT 文件拖到本文件上（DatCon 不认命令行参数时，在界面里再选一次）。
rem 转出来的 CSV 放回工作区后：python tools\drone.py <那个.csv>
start "" "%~dp0jre\bin\javaw.exe" -Xmx2g -jar "%~dp0DatCon.4.3.0.jar" %*
