@echo off
rem Compose one message for pi and put it on the clipboard:  ask 12-19 --ev COM-01   |   ask --paste --ev COM-01   |   ask --list
rem Register the question sheet first:  ask --load questions.md  (or a saved exam page .html, or: ask --load clip)
rem See the handbook in this folder for how to batch questions.
setlocal
set PYTHONUTF8=1
"C:\ProgramData\miniconda3\python.exe" "%~dp0tools\ask.py" %*
