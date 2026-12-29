# Remove the DLP Agent Windows service. Run in an ADMINISTRATOR PowerShell from the project folder.
$root = (Resolve-Path "$PSScriptRoot\..").Path
$py = Join-Path $root ".venv\Scripts\python.exe"
Set-Location $root
if (Get-Service DLPAgent -ErrorAction SilentlyContinue) {
    & $py -m agent.winservice stop 2>$null | Out-Null
    Start-Sleep -Seconds 3
    & $py -m agent.winservice remove
    Write-Host "DLP Agent service removed." -ForegroundColor Green
} else {
    Write-Host "DLP Agent service is not installed."
}
