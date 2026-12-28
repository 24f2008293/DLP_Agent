# Remove the DLP agent auto-start task. Run in an ADMINISTRATOR PowerShell.
Stop-ScheduledTask -TaskName "DLP Agent" -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName "DLP Agent" -Confirm:$false -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process -Filter "Name='python.exe'" |
    Where-Object { $_.CommandLine -like "*agent.main --run*" } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
[Environment]::SetEnvironmentVariable("DLP_AGENT_TOKEN", $null, "Machine")
Write-Host "DLP Agent auto-start removed." -ForegroundColor Green
