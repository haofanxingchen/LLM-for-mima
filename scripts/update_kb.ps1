# Update the SymAgent literature inbox from public sources.
# Usage:
#   .\scripts\update_kb.ps1
#   .\scripts\update_kb.ps1 -Query "PRESENT linear" -Limit 10 -Source all
#   .\scripts\update_kb.ps1 -Source github
#   .\scripts\update_kb.ps1 -Source openalex,crossref,arxiv
#   .\scripts\update_kb.ps1 -Query "differential cryptanalysis" -Require PRESENT
#   .\scripts\update_kb.ps1 -Query "GIFT differential cryptanalysis" -DryRun
#   .\scripts\update_kb.ps1 -Query "Ascon linear" -Since 2025-01-01
param(
    [string]$Query = "",
    [int]$Limit = 10,
    [string]$Source = "all",
    [string[]]$Require = @(),
    [switch]$DryRun,
    [string]$Since = ""
)

chcp 65001 > $null
$env:PYTHONIOENCODING = "utf-8"
$exe = Join-Path $PSScriptRoot "..\.venv\Scripts\symagent.exe"

$argsList = @("update", "--limit", "$Limit", "--source", $Source)
if ($Query) { $argsList += @("--query", $Query) }
foreach ($r in $Require) { $argsList += @("--require", $r) }
if ($Since) { $argsList += @("--since", $Since) }
if ($DryRun) {
    $argsList += "--dry-run"
} else {
    $argsList += "--ingest"
}
& $exe @argsList
