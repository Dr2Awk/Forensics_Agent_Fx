@echo off
rem fx: route questions to evidence, batch them, run headless pi workers, flag risky answers, grade replays.
rem   fx plan   |   fx run [--backend cloud -j 6]   |   fx board   |   fx grade --key answers.txt   (see harness\fx.py)
setlocal
set PYTHONUTF8=1
"C:\ProgramData\miniconda3\python.exe" "%~dp0harness\fx.py" %*
