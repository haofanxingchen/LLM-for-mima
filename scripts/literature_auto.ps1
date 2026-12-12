# Run one gap-driven literature cycle.
# This script is safe to schedule: network failures are recorded in the report,
# and collected entries are marked status=auto (not verified).
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
chcp 65001 > $null
$env:PYTHONIOENCODING = "utf-8"
$exe = Join-Path $root ".venv\Scripts\python.exe"
$since = (Get-Date).AddYears(-2).ToString("yyyy-MM-dd")
$out = Join-Path $root "docs\literature-auto-report.md"
& $exe -m symagent literature-auto `
    --sources "crossref,arxiv,openalex,eprint" `
    --since $since `
    --max-queries 8 `
    --limit 8 `
    --out $out
exit $LASTEXITCODE
