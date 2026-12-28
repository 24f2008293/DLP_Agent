# Step 11 hardening: only SYSTEM and Administrators may change the agent's config,
# policy, agent ID and buffer; normal users can read config/policy but not the data folder.
# Run in an ADMINISTRATOR PowerShell. Undo: scripts\harden_permissions.ps1 -Undo
param([switch]$Undo)
$root = (Resolve-Path "$PSScriptRoot\..").Path
$files = @("$root\config.yaml", "$root\policy.yaml")
$data = "$root\data"
if ($Undo) {
    foreach ($f in $files + $data) { if (Test-Path $f) { icacls $f /reset /T /Q | Out-Null } }
    Write-Host "Permissions reset to inherited defaults." -ForegroundColor Green; exit 0 }
foreach ($f in $files) {
    icacls $f /inheritance:r /grant:r "SYSTEM:F" "Administrators:F" "Users:R" /Q | Out-Null }
New-Item -ItemType Directory -Force $data | Out-Null
icacls $data /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" /T /Q | Out-Null
Write-Host "Hardened:" -ForegroundColor Green
foreach ($f in $files + $data) { icacls $f }
Write-Host "Note: scripts that read data\ (e.g. step5_check.bat, --buffer-status) now need an Administrator window."
