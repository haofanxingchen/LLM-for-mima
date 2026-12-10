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
| `search_kb(query, limit)` | FTS5 检索算法/文献/基准/代码模板/任务 |
| `get_cipher(slug)` | 读取算法完整档案（含变体、组件、测试向量、攻击记录） |
| `search_differential(cipher, rounds, objective, timeout)` | 跑一次差分特征搜索，返回统一 JSON 与复核结果 |
| `run_experiment(cipher, method, max_rounds, objective, timeout)` | 跑完整实验并落库 |
| `list_experiments(limit)` | 列出最近实验 |
| `get_experiment(ident)` | 读取实验、运行、复核、报告 |
| `read_file(path)` / `write_file(path, content)` | 在工作区内读写文本 |
| `run_python(code, timeout)` | 在工作区执行短 Python 脚本 |
| `get_research_context(cipher, method, goal, budget_chars)` | 预算受限知识包（档案/基准/缺口/记忆/文献/标准/契约） |
| `get_knowledge_graph(focus, depth, max_nodes)` | 知识图谱邻域/出处链 |
| `get_research_memory(cipher, method, limit)` | 研究结果/教训/决策 |
| `check_claim_contract(experiment, record)` | 声明契约/证据覆盖检查 |
| `extract_kb_record(paper/query, engine, apply)` | 从论文摘要提出未核验攻击记录候选 |
| `start_game` / `game_query` / `game_submit` / `game_submit_key` / `game_challenge` / `game_guess` / `game_replay` | 本地安全游戏（differential/TKR/IND-CPA） |
| `finish(summary)` | 结束会话并给出总结 |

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
4. **权限最小化**：`read_file`/`write_file` 只能在 workspace 内；`run_python` 使用 sandbox_env，仍建议把不可信代码放 Docker/受限用户；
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

- 增加 `get_report(experiment_id)` 返回 Markdown；
- 增加 `get_benchmark(cipher, method)` 与 `validate_kb()`；
- 增加 `propose_next_experiment()`，根据失败日志/研究记忆给建议；
- 接入 arxiv/Zotero MCP，把文献发现结果写进 `kb/literature/inbox.yaml`；
- 在 OpenCode 中做一次端到端演示并录屏，作为答辩材料。

已可用：`get_research_context` / `get_knowledge_graph` / `get_research_memory` / `check_claim_contract` / `extract_kb_record`，见 `docs/llm-research-core.md`。

## 6. 外部文献 MCP 配置模板

> 先按各仓库 README 安装，命令/参数以当前版本为准；这里只给接入位置。

### 6.1 arxiv-mcp-server

```json
{
  "mcp": {
    "arxiv": {
      "type": "local",
      "command": ["python", "-m", "arxiv_mcp_server"],
      "enabled": true
    }
  }
}
```

用途：搜索 arXiv、读 LaTeX 分节、生成 BibTeX。建议把检索结果整理成 `kb/literature/inbox.yaml`，再人工分类。

### 6.2 Zotero MCP

```json
{
  "mcp": {
    "zotero": {
      "type": "local",
      "command": ["python", "-m", "zotero_mcp"],
      "env": {
        "ZOTERO_API_KEY": "…",
        "ZOTERO_LIBRARY_ID": "…",
        "ZOTERO_LIBRARY_TYPE": "group"
      },
      "enabled": true
    }
  }
}
```

用途：检索团队 Zotero 库、读笔记、按 DOI/arXiv ID 入库。没有 Zotero 库时先不要接。

### 6.3 本平台 MCP + 文献 MCP 的组合用法

1. OpenCode 先用 `arxiv`/`zotero` MCP 找论文；
2. 让智能体把候选论文整理为 YAML 草稿，写入 `kb/literature/inbox.yaml`；
3. 用 `symagent inbox` 人工分类；
4. `symagent ingest` 后，再用本平台的 `search_kb`/`get_cipher`/`run_experiment` 做攻击实验。
