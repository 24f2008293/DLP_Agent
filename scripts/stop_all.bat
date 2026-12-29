@echo off
REM Stop the servers (Loki, Collector, Grafana). Stop the agent with Ctrl+C in its window first
REM (so it shuts down cleanly; unsent events stay in the buffer anyway).
taskkill /fi "WINDOWTITLE eq DLP Agent*" >nul 2>&1
taskkill /fi "WINDOWTITLE eq DLP Alert Mailer*" >nul 2>&1
taskkill /im otelcol-contrib.exe /f >nul 2>&1
for %%p in (loki.exe loki-windows-amd64.exe grafana.exe grafana-server.exe) do taskkill /im %%p /f >nul 2>&1
taskkill /fi "WINDOWTITLE eq Loki*" >nul 2>&1
taskkill /fi "WINDOWTITLE eq OTel Collector*" >nul 2>&1
taskkill /fi "WINDOWTITLE eq Grafana*" >nul 2>&1
echo Stopped.
timeout /t 2 >nul
