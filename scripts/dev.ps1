# Run SymAgent with UTF-8 console output on Windows.
# Usage:  .\scripts\dev.ps1 init
#         .\scripts\dev.ps1 demo
#         .\scripts\dev.ps1 web
chcp 65001 > $null
$env:PYTHONIOENCODING = "utf-8"
$exe = Join-Path $PSScriptRoot "..\.venv\Scripts\symagent.exe"
& $exe @args
