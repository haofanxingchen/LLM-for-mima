# Register a daily Windows Scheduled Task for gap-driven literature updates.
# Usage:
#   powershell -ExecutionPolicy Bypass -File scripts\install_literature_task.ps1
#   powershell -ExecutionPolicy Bypass -File scripts\install_literature_task.ps1 -Time 04:10
param(
    [string]$TaskName = "SymAgent Literature Auto",
    [string]$Time = "03:30"
)
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$script = Join-Path $PSScriptRoot "literature_auto.ps1"
if (-not (Test-Path $script)) {
    throw "missing script: $script"
}
$action = New-ScheduledTaskAction `
    -Execute "powershell.exe" `
    -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$script`"" `
    -WorkingDirectory $root
$trigger = New-ScheduledTaskTrigger -Daily -At $Time
Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $action `
    -Trigger $trigger `
    -Description "SymAgent: gap-driven literature search, classification and ingest" `
    -Force | Out-Null
Write-Host "registered scheduled task: $TaskName (daily $Time)"
Write-Host "run now: Start-ScheduledTask -TaskName `"$TaskName`""
Write-Host "remove:  Unregister-ScheduledTask -TaskName `"$TaskName`" -Confirm:`$false"
