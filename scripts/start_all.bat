@echo off
REM Start everything: Loki, OTel Collector, Grafana, and the agent (--run).
REM Each opens in its own window. Close any old ones first (or run stop_all.bat).
setlocal
cd /d "%~dp0.."
set "ROOT=%CD%"
set "PY=%ROOT%\.venv\Scripts\python.exe"
if not exist "%PY%" (echo .venv not found. Run: py -3 -m venv .venv ^&^& .venv\Scripts\python.exe -m pip install -r requirements.txt & pause & exit /b 1)
"%PY%" -m pip install -q -r requirements.txt

sc query DLPAgent >nul 2>&1 && echo NOTE: the DLP Agent Windows service is installed. Use the SAME token you gave install_service.ps1, or the Collector will refuse the agent (401).
set /p TOKEN=Paste your token and press Enter: 
if "%TOKEN%"=="" (echo No token given. & pause & exit /b 1)
set "DLP_COLLECTOR_TOKEN=%TOKEN%"
set "DLP_AGENT_TOKEN=%TOKEN%"

if not exist server\certs\server.crt "%PY%" server\certs\generate_certs.py
if not exist data\sample_files "%PY%" scripts\make_test_data.py data\sample_files

REM ---- Loki ----
set "LOKI="
for /f "delims=" %%f in ('where /r "%ROOT%\server\loki" loki*.exe 2^>nul') do if not defined LOKI set "LOKI=%%f"
if not defined LOKI (
  echo WARNING: Loki not found in server\loki - dashboard will be empty. Collector still writes events.json.
) else (
  echo Starting Loki...
  start "Loki" /D "%ROOT%\server\loki" cmd /k ""%LOKI%" -config.file=loki-config.yaml"
  timeout /t 5 /nobreak >nul
)

REM ---- OTel Collector ----
if not exist server\otelcol\otelcol-contrib.exe (echo otelcol-contrib.exe missing in server\otelcol & pause & exit /b 1)
echo Starting OTel Collector...
start "OTel Collector" /D "%ROOT%\server\otelcol" cmd /k "otelcol-contrib.exe --config config.yaml"

REM ---- Grafana ----
set "GFEXE=" & set "GFMODE="
for /f "delims=" %%f in ('where /r "%ROOT%\server\grafana" grafana.exe 2^>nul') do if not defined GFEXE (set "GFEXE=%%f" & set "GFMODE=server")
if not defined GFEXE for /f "delims=" %%f in ('where /r "%ROOT%\server\grafana" grafana-server.exe 2^>nul') do if not defined GFEXE set "GFEXE=%%f"
if not defined GFEXE (echo WARNING: Grafana not found in server\grafana - skipping dashboard. & goto :agent)
REM (plain lines, not a ( ) block, so variables set here are seen by the next lines)
for %%d in ("%GFEXE%\..\..") do set "GFHOME=%%~fd"
call :provision
if not exist data\grafana-data mkdir data\grafana-data
set "GF_PATHS_PROVISIONING=%ROOT%\data\grafana-provisioning"
set "GF_PATHS_DATA=%ROOT%\data\grafana-data"
set "GF_AUTH_ANONYMOUS_ENABLED=true"
set "GF_AUTH_ANONYMOUS_ORG_ROLE=Viewer"
set "GF_ANALYTICS_REPORTING_ENABLED=false"
echo Starting Grafana...
start "Grafana" /D "%GFHOME%" cmd /k ""%GFEXE%" %GFMODE% --homepath "%GFHOME%""

:agent
timeout /t 6 /nobreak >nul
sc query DLPAgent 2>nul | find "RUNNING" >nul
if not errorlevel 1 goto agent_service
echo Starting the DLP agent...
start "DLP Agent" /D "%ROOT%" cmd /k ""%PY%" -m agent.main --run"
goto agent_done
:agent_service
echo The DLP Agent Windows service is already running; not starting a second agent.
:agent_done

if defined LOKI (
  echo Starting the alert mailer...
  start "DLP Alert Mailer" /D "%ROOT%" cmd /k ""%PY%" server\alert_mailer\alert_mailer.py"
)

timeout /t 10 /nobreak >nul
if defined GFEXE start "" http://localhost:3000/d/dlp-agent-overview
echo.
echo All started. Dashboard: http://localhost:3000/d/dlp-agent-overview  (login admin / admin to edit)
echo Sample files (fake data): %ROOT%\data\sample_files
echo Watched folder: see policy.yaml (watched_folders)
echo Alert emails: data\outbox\*.eml until SMTP is set in server\alert_mailer\mailer.yaml
echo Stop everything: scripts\stop_all.bat
pause
exit /b 0

:provision
if not exist data\grafana-provisioning\datasources mkdir data\grafana-provisioning\datasources
if not exist data\grafana-provisioning\dashboards mkdir data\grafana-provisioning\dashboards
if not exist data\grafana-provisioning\plugins mkdir data\grafana-provisioning\plugins
if not exist data\grafana-provisioning\alerting mkdir data\grafana-provisioning\alerting
copy /y server\grafana-config\datasources\loki.yaml data\grafana-provisioning\datasources\loki.yaml >nul
> data\grafana-provisioning\dashboards\dlp.yaml (
  echo apiVersion: 1
  echo providers:
  echo   - name: DLP
  echo     folder: DLP Agent
  echo     type: file
  echo     options:
  echo       path: '%ROOT%\server\grafana-config\dashboards'
)
exit /b 0
