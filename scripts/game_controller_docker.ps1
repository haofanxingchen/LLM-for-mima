param(
  [ValidateSet("start", "stop", "status", "logs")]
  [string]$Action = "start",
  [string]$Token = $env:GAME_TOKEN
)

$ErrorActionPreference = "Stop"
$Root = Resolve-Path (Join-Path $PSScriptRoot "..")
$Compose = Join-Path $Root "docker\docker-compose.game.yml"

function Require-Docker {
  if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw "未找到 docker。安装 Docker Desktop 后重试，或使用本地 `symagent game-controller`。"
  }
}

Require-Docker

switch ($Action) {
  "start" {
    if ($Token) { $env:GAME_TOKEN = $Token }
    docker compose -f $Compose up -d --build
    Write-Host ""
    Write-Host "Game controller: http://127.0.0.1:8765"
    if ($Token) {
      Write-Host "Token required; set: `$env:SYMAGENT_GAME_TOKEN='$Token'"
      Write-Host "SymAgent:  `$env:SYMAGENT_GAME_URL='http://127.0.0.1:8765'"
    } else {
      Write-Host "No GAME_TOKEN set: the controller has no authentication (local demo only)."
      Write-Host "SymAgent:  `$env:SYMAGENT_GAME_URL='http://127.0.0.1:8765'"
    }
  }
  "stop" { docker compose -f $Compose down }
  "status" { docker compose -f $Compose ps }
  "logs" { docker compose -f $Compose logs --tail=100 -f }
}
