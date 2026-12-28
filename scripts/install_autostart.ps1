# Step 11: start the DLP agent automatically at boot, as SYSTEM, restarting on failure.
# Run in an ADMINISTRATOR PowerShell from the project folder:
#   powershell -ExecutionPolicy Bypass -File scripts\install_autostart.ps1
# Uses Windows Task Scheduler (built in, nothing to download). SYSTEM gives the agent
# the rights it needs (user of every process, all users' registry hives).
$ErrorActionPreference = "Stop"
$root = (Resolve-Path "$PSScriptRoot\..").Path
$py = Join-Path $root ".venv\Scripts\python.exe"
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "Please run this in an Administrator PowerShell." -ForegroundColor Red; exit 1 }
if (-not (Test-Path $py)) { Write-Host ".venv not found at $py" -ForegroundColor Red; exit 1 }

$token = Read-Host "Agent token (stored as a machine environment variable, readable by admins only)"
if (-not $token) { Write-Host "No token given." -ForegroundColor Red; exit 1 }
[Environment]::SetEnvironmentVariable("DLP_AGENT_TOKEN", $token, "Machine")

$action   = New-ScheduledTaskAction -Execute $py -Argument "-m agent.main --run --config `"$root\config.yaml`"" -WorkingDirectory $root
$trigger  = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
            -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
Register-ScheduledTask -TaskName "DLP Agent" -Action $action -Trigger $trigger -Principal $principal `
    -Settings $settings -Description "Endpoint monitoring and DLP agent" -Force | Out-Null
Start-ScheduledTask -TaskName "DLP Agent"
Start-Sleep -Seconds 3
Get-ScheduledTask -TaskName "DLP Agent" | Select-Object TaskName, State | Format-Table
Write-Host "Installed. The agent now starts at every boot and restarts if it stops." -ForegroundColor Green
Write-Host "Log: $root\data\agent.log    Remove: scripts\uninstall_autostart.ps1"
