@echo off
REM Step 4 check: start the Collector, send the inventory over TLS + token,
REM test a wrong token, then verify what arrived in events.json.
REM Close any Collector window that is already running before you start.
cd /d "%~dp0.."
if not exist data\checks mkdir data\checks
REM Use the project's own Python directly (activate.bat breaks if the folder is moved)
set PY=.venv\Scripts\python.exe
if not exist %PY% (echo .venv not found. Run: py -3 -m venv .venv ^&^& .venv\Scripts\python.exe -m pip install -r requirements.txt & pause & exit /b 1)

set /p TOKEN=Paste your token and press Enter: 
if "%TOKEN%"=="" (echo No token given. & pause & exit /b 1)

if exist server\otelcol\events.json move /y server\otelcol\events.json server\otelcol\events.previous.json >nul

echo Starting the Collector in a new window...
start "OTel Collector" cmd /k "cd /d server\otelcol && set DLP_COLLECTOR_TOKEN=%TOKEN%&& otelcol-contrib.exe --config config.yaml"
timeout /t 6 /nobreak >nul

echo Sending app + process inventory...
set DLP_AGENT_TOKEN=%TOKEN%
%PY% -m agent.main --send-inventory > data\checks\step4_send.txt 2>&1
echo   exit code %errorlevel% >> data\checks\step4_send.txt

echo Trying a wrong token (should be rejected)...
set DLP_AGENT_TOKEN=wrong-token
%PY% -m agent.main --send-test-event > data\checks\step4_wrong_token.txt 2>&1
echo   exit code %errorlevel% >> data\checks\step4_wrong_token.txt
set DLP_AGENT_TOKEN=

timeout /t 3 /nobreak >nul
%PY% scripts\verify_events.py server\otelcol\events.json > data\checks\step4_verify.txt 2>&1

echo.
type data\checks\step4_verify.txt | findstr /b /c:"Events" /c:"  " /c:"Malformed" /c:"RESULT"
echo.
echo Results saved in data\checks\step4_*.txt
echo You can close the Collector window now (Ctrl+C in it).
pause
