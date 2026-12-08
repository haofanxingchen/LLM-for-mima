# Update the SymAgent literature inbox from ePrint and GitHub.
# Usage:
#   .\scripts\update_kb.ps1
#   .\scripts\update_kb.ps1 -Query "PRESENT linear" -Limit 10 -Source both
#   .\scripts\update_kb.ps1 -Source github
#   .\scripts\update_kb.ps1 -Query "differential cryptanalysis" -Require PRESENT
param(
    [string]$Query = "",
    [int]$Limit = 10,
    [ValidateSet("eprint", "github", "both")]
    [string]$Source = "both",
    [string[]]$Require = @()
)

chcp 65001 > $null
$env:PYTHONIOENCODING = "utf-8"
$exe = Join-Path $PSScriptRoot "..\.venv\Scripts\symagent.exe"

$argsList = @("update", "--limit", "$Limit", "--source", $Source, "--ingest")
if ($Query) { $argsList += @("--query", $Query) }
foreach ($r in $Require) { $argsList += @("--require", $r) }
& $exe @argsList
