@echo off
REM Step 5 check: prove no events are lost while the Collector is down.
REM 1. queue 1000 numbered test events  2. try to send with the Collector DOWN
REM 3. start the Collector  4. send again  5. verify all 1000 arrived exactly once
REM Close any Collector window that is already running before you start.
cd /d "%~dp0.."
if not exist data\checks mkdir data\checks
REM Use the project's own Python directly (activate.bat breaks if the folder is moved)
set PY=.venv\Scripts\python.exe
if not exist %PY% (echo .venv not found. Run: py -3 -m venv .venv ^&^& .venv\Scripts\python.exe -m pip install -r requirements.txt & pause & exit /b 1)
%PY% -m pip install -q -r requirements.txt

set /p TOKEN=Paste your token and press Enter: 
if "%TOKEN%"=="" (echo No token given. & pause & exit /b 1)
set DLP_AGENT_TOKEN=%TOKEN%
set OUT=data\checks\step5.txt
echo Step 5 check %date% %time% > %OUT%

echo [1/5] Running tests...
%PY% -m pytest -q >> %OUT% 2>&1

echo [2/5] Queueing 1000 test events (Collector is DOWN)...
%PY% -m agent.main --queue-test-events 1000 >> %OUT% 2>&1
%PY% -m agent.main --buffer-status >> %OUT% 2>&1

echo [3/5] Trying to send while the Collector is down (should fail and keep events)...
%PY% -m agent.main --flush --flush-timeout 15 >> %OUT% 2>&1
%PY% -m agent.main --buffer-status >> %OUT% 2>&1

echo [4/5] Starting the Collector and sending again...
if exist server\otelcol\events.json move /y server\otelcol\events.json server\otelcol\events.previous.json >nul
start "OTel Collector" cmd /k "cd /d server\otelcol && set DLP_COLLECTOR_TOKEN=%TOKEN%&& otelcol-contrib.exe --config config.yaml"
timeout /t 6 /nobreak >nul
%PY% -m agent.main --flush >> %OUT% 2>&1
%PY% -m agent.main --buffer-status >> %OUT% 2>&1

echo [5/5] Verifying what reached the Collector...
timeout /t 3 /nobreak >nul
%PY% scripts\verify_events.py server\otelcol\events.json >> %OUT% 2>&1
set DLP_AGENT_TOKEN=

echo.
findstr /c:"passed" /c:"failed" /c:"Events waiting" /c:"received" /c:"RESULT" %OUT%
echo.
echo Full results: %OUT%
echo You can close the Collector window now (Ctrl+C in it).
pause
