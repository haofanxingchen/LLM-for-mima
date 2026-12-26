---
name: symagent-core
description: Use Antigravity as the core autonomous orchestrator over the SymAgent symmetric cryptanalysis platform (76 verified ciphers, 195 KATs, 76/76 attack complexity frontiers, 240 live paper reproductions, and long-horizon autonomous discovery missions).
---

# SymAgent × Antigravity 核心协同工作流

当你在本工作区（`d:\毕设相关\symagent`）以 **Antigravity 为核心** 开展对称密码分析、论文复现或长程自主探索时，请按以下标准流程调用 SymAgent 平台能力：

## 1. 启动前必查：算法最新攻击复杂度前沿（76/76 全覆盖）
在提出任何新猜想或搜索计划前，先获取目标算法的官方规范、KAT 核验与**最新已知最佳攻击复杂度前沿**：
```powershell
.\.venv\Scripts\symagent.exe attack-frontier <cipher_slug> --json
.\.venv\Scripts\symagent.exe verify --cipher <cipher_slug>
```
或通过 MCP 工具 `symagent_cipher_frontier(cipher="<cipher_slug>")` 读取 `best_rounds_reached`、`security_margin_pct`、`time_log2`、`data_log2`、`memory_log2` 与文献出处。

## 2. 长程自主探索循环（Long-Horizon Discovery）
当用户希望在某一方向持续自主尝试、直到发现新结果（如更高轮差分/差分-线性偏差、立方零和、分量代数性质、误用伪造）时：
```powershell
# 启动长程探索任务（支持前台步进或 --background 后台守护运行）
.\.venv\Scripts\symagent.exe mission start --cipher simeck --direction differential --max-iterations 30 --stop-on-discovery --goal "探索 Simeck32/64 降轮差分与差分-线性边界"

# 查看实时进展、去重尝试记录与新发现
.\.venv\Scripts\symagent.exe mission status <mission_id> --json

# 继续推进或随时优雅停止
.\.venv\Scripts\symagent.exe mission step <mission_id> --steps 10
.\.venv\Scripts\symagent.exe mission stop <mission_id>
```
也可在 Web 界面 `/missions` 页面可视化新建、一键后台运行、监控每轮尝试和停止任务，或通过 MCP `symagent_mission_start / step / status / stop` 驱动。

## 3. MCP 原生接入配置（将 SymAgent 挂载为 Antigravity 工具集）
```json
{
  "mcpServers": {
    "symagent": {
      "command": "d:\\毕设相关\\symagent\\.venv\\Scripts\\symagent.exe",
      "args": ["mcp"]
    }
  }
}
```

## 4. 学术纪律与边界守则
- 任何降轮、缩放模型、半自由起始或 Nonce 误用条件下发现的区分器/伪造，必须显式标注 `scope_boundary`，严禁外推为标准全轮密码破解。
- 每次新发现自动落盘 SQLite（`long_horizon_attempts`），建议同步写入有界活记忆（`SYMBOLIC_CARDS` / `GRAVEYARD`）并提交独立盲审（`symagent blind-review`）。
