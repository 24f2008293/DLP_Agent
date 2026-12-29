@echo off
REM Step 13: measure the agent's CPU and RAM (idle, scanning 300 files, cleanup).
REM Start the agent first with scripts\start_all.bat. Takes about 2 minutes.
cd /d "%~dp0.."
".venv\Scripts\python.exe" scripts\measure_performance.py %*
pause
