# 与 OpenCode / Codex 的集成思路

平台不重复造一个通用编码智能体，而是把“密码学知识库 + 实验执行”做成工具，供成熟智能体调用。这样：

- LLM 负责规划、读文献、写建模代码；
- SymAgent 负责精确参数、求解器执行、复核、落库；
- 两者通过 CLI 或 MCP 解耦。

## 1. 当前可用方式：CLI 工具

OpenCode / Codex 可以直接在项目目录执行：

```powershell
symagent search --cipher present --rounds 4 --timeout 60 --json
symagent research --cipher present --max-rounds 5 --timeout 60
symagent experiment 3
symagent cipher present
```

优点：零集成成本；缺点：智能体需要自己解析输出。

## 2. 推荐方式：MCP Server（已实现）

`src/symagent/mcp_server.py` 已通过 stdio JSON-RPC 暴露以下工具：

| 工具 | 作用 |
| --- | --- |
| `kb_search(query)` | 检索算法/文献/基准/代码模板 |
| `get_cipher(slug)` | 读取算法完整档案 |
| `list_methods()` | 查看已实现/计划中的搜索方法 |
| `run_search(cipher, method, rounds, objective, timeout)` | 跑一次搜索，返回统一 JSON |
| `run_experiment(cipher, max_rounds, timeout)` | 跑完整实验并落库 |
| `get_experiment(ident)` | 读取实验、运行、复核、报告 |
| `get_benchmark(cipher, method)` | 读取已核验基准 |

配置示例（OpenCode MCP 配置，具体字段以当前版本为准）：

```json
{
  "mcp": {
    "symagent": {
      "type": "local",
      "command": ["D:\\毕设相关\\symagent\\.venv\\Scripts\\python.exe", "-m", "symagent.mcp_server"],
      "enabled": true
    }
  }
}
```

然后在 OpenCode 中可以直接说：

> “先用 symagent 的 kb_search 查 PRESENT 的差分基准，再跑 4 轮搜索，把结果和报告路径给我。”

## 3. 设计原则

1. **工具只返回事实**：不返回“我认为这是新攻击”之类的主观结论；
2. **复核在工具内部完成**：`run_search` 返回 `verification` 字段；
3. **实验落库**：每次 `run_experiment` 都有 ID、报告、事件日志；
4. **权限最小化**：MCP 只暴露 KB 与求解器，不暴露任意文件写入；
5. **可离线**：没有 LLM 也能通过 CLI 跑完整流水线。

## 4. 与 Codex/OpenCode 的差异

| 维度 | OpenCode/Codex | SymAgent |
| --- | --- | --- |
| 定位 | 通用编码智能体 | 对称密码领域研究平台 |
| 核心能力 | 读写代码、执行命令 | 知识库、求解器、复核、实验库 |
| 结果可信度 | 依赖测试与人工 | 内置 DDT/LAT 独立复核 |
| 数据 | 仓库文件 | SQLite + YAML + 报告 |
| LLM | 必需 | 可选（离线模式可用） |

## 5. 下一步

- 实现 stdio MCP server（`initialize`、`tools/list`、`tools/call`）；
- 增加 `get_report(experiment_id)` 返回 Markdown；
- 增加 `propose_next_experiment()`，根据失败日志给建议；
- 在 OpenCode 中做一次端到端演示并录屏，作为答辩材料。
