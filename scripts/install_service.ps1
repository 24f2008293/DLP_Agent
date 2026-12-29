# Install the DLP agent as a real Windows service ("DLP Agent" in services.msc).
# Starts at boot (before anyone logs in), runs as LocalSystem, restarts if it fails.
# Run in an ADMINISTRATOR PowerShell from the project folder:
#   powershell -ExecutionPolicy Bypass -File scripts\install_service.ps1
# Replaces the Task Scheduler auto-start (install_autostart.ps1) if that was installed.
$ErrorActionPreference = "Stop"
$root = (Resolve-Path "$PSScriptRoot\..").Path
$py = Join-Path $root ".venv\Scripts\python.exe"
$name = "DLPAgent"
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "Please run this in an Administrator PowerShell." -ForegroundColor Red; exit 1 }
if (-not (Test-Path $py)) { Write-Host ".venv not found at $py" -ForegroundColor Red; exit 1 }
Set-Location $root

Write-Host "Installing pywin32 into .venv (needed for Windows services)..."
& $py -m pip install --quiet -r requirements.txt
if ($LASTEXITCODE -ne 0) { Write-Host "pip install failed." -ForegroundColor Red; exit 1 }

# Old Task Scheduler auto-start would run a second agent: remove it.
if (Get-ScheduledTask -TaskName "DLP Agent" -ErrorAction SilentlyContinue) {
    Write-Host "Removing the old Task Scheduler auto-start..."
    Stop-ScheduledTask -TaskName "DLP Agent" -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName "DLP Agent" -Confirm:$false
}
# Stop any agent already running by hand (start_all.bat window), so there is only one.
Get-CimInstance Win32_Process -Filter "Name='python.exe'" |
    Where-Object { $_.CommandLine -like "*agent.main*--run*" } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force }

if (Get-Service $name -ErrorAction SilentlyContinue) {
    Write-Host "Service exists; reinstalling..."
    & $py -m agent.winservice stop 2>$null | Out-Null
    & $py -m agent.winservice remove | Out-Null
    Start-Sleep -Seconds 2
}

$token = Read-Host "Agent token (same as the Collector's)"
if (-not $token) { Write-Host "No token given." -ForegroundColor Red; exit 1 }

& $py -m agent.winservice --startup auto install
if ($LASTEXITCODE -ne 0) { Write-Host "Service install failed." -ForegroundColor Red; exit 1 }

# Token only for this service (not a machine-wide variable); registry key is admin/SYSTEM only.
$key = "HKLM:\SYSTEM\CurrentControlSet\Services\$name"
New-ItemProperty -Path $key -Name Environment -PropertyType MultiString -Value @("DLP_AGENT_TOKEN=$token") -Force | Out-Null
# Service keys are readable by all users by default: limit this one to SYSTEM and Administrators.
$acl = Get-Acl $key
$acl.SetAccessRuleProtection($true, $false)
foreach ($r in @($acl.Access)) { [void]$acl.RemoveAccessRule($r) }
foreach ($sid in "S-1-5-18", "S-1-5-32-544") {     # SYSTEM, Administrators
    $id = New-Object System.Security.Principal.SecurityIdentifier($sid)
    $acl.AddAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule(
        $id, "FullControl", "ContainerInherit", "None", "Allow")))
}
Set-Acl -Path $key -AclObject $acl
Write-Host "Token stored for the service (readable only by SYSTEM and Administrators)."
Write-Host "Use this SAME token for the Collector in start_all.bat." -ForegroundColor Yellow
# Restart after 1 minute on every failure (also on error exits), reset the count daily.
sc.exe failure $name reset= 86400 actions= restart/60000/restart/60000/restart/60000 | Out-Null
sc.exe failureflag $name 1 | Out-Null
sc.exe config $name start= delayed-auto | Out-Null

& $py -m agent.winservice start
Start-Sleep -Seconds 5
Get-Service $name | Select-Object Name, DisplayName, Status, StartType | Format-Table
if ((Get-Service $name).Status -ne "Running") {
    Write-Host "Service did not start. Check data\agent.log and Event Viewer -> Windows Logs -> Application." -ForegroundColor Red
    exit 1
}
Write-Host "Installed. The agent now runs as the 'DLP Agent' Windows service." -ForegroundColor Green
Write-Host "Log: $root\data\agent.log    Remove: scripts\uninstall_service.ps1"
