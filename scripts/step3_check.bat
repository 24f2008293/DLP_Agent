@echo off
REM Step 3 checks: runs tests, app list and process list, saves output to data\checks\
REM Double-click to run as normal user. Right-click > Run as administrator for the admin run.
cd /d "%~dp0.."
if not exist data\checks mkdir data\checks

net session >nul 2>&1
if %errorlevel%==0 (set MODE=admin) else (set MODE=user)
echo Running Step 3 checks as %MODE% ...

REM Use the project's own Python directly (activate.bat breaks if the folder is moved)
set PY=.venv\Scripts\python.exe
if not exist %PY% (echo .venv not found. Run: py -3 -m venv .venv ^&^& .venv\Scripts\python.exe -m pip install -r requirements.txt & pause & exit /b 1)
%PY% -m pip install -q -r requirements.txt > data\checks\pip_%MODE%.txt 2>&1
%PY% -m pytest -q > data\checks\pytest_%MODE%.txt 2>&1
%PY% -m agent.main --list-apps > data\checks\apps_%MODE%.txt 2>&1
%PY% -m agent.main --list-processes > data\checks\processes_%MODE%.txt 2>&1

echo.
echo Done. Results saved in data\checks\ (*_%MODE%.txt)
pause
