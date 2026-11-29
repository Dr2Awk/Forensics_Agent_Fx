@echo off
rem ExtractDJI：从飞机机身存储导出的 DJI_ASSISTANT_EXPORT_FILE_*.DAT 大包里拆出各个 FLYxxx.DAT，图形界面，给人用。
start "" "%~dp0jre\bin\javaw.exe" -Xmx2g -jar "%~dp0ExtractDJI.jar" %*
