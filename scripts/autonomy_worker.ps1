# Run the SymAgent autonomy loop for a bounded number of hours.
# Each cycle is one `symagent loop`; direct pilots are preferred, otherwise a
# rotating fallback experiment runs.  A stop file stops the worker cleanly.
#
# Usage:
#   .\scripts\autonomy_worker.ps1 -Hours 48 -IntervalMinutes 120
# Stop:
#   New-Item logs\autonomy.stop -ItemType File
param(
    [double]$Hours = 48,
    [int]$IntervalMinutes = 120,
    [int]$Limit = 20,
    [double]$Timeout = 90
)

chcp 65001 > $null
$env:PYTHONIOENCODING = "utf-8"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$exe = Join-Path $root ".venv\Scripts\symagent.exe"
$logDir = Join-Path $root "logs"
$log = Join-Path $logDir "autonomy-worker.log"
$stop = Join-Path $logDir "autonomy.stop"
$pidFile = Join-Path $logDir "autonomy-worker.pid"
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
Set-Content -Path $pidFile -Value $PID
$deadline = (Get-Date).AddHours($Hours)

while ((Get-Date) -lt $deadline) {
    if (Test-Path $stop) {
        "[$(Get-Date -Format o)] stop file found" | Add-Content -Path $log
        break
    }
    $stamp = Get-Date -Format o
    "=== cycle $stamp ===" | Add-Content -Path $log
    try {
        Push-Location $root
        & $exe loop --limit $Limit --run-pilots 1 --timeout $Timeout 2>&1 |
            Tee-Object -FilePath $log -Append
    } catch {
        "[$stamp] error: $_" | Add-Content -Path $log
    } finally {
        Pop-Location
    }
    Start-Sleep -Seconds ($IntervalMinutes * 60)
}
"[$(Get-Date -Format o)] worker finished" | Add-Content -Path $log
