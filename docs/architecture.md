# 平台架构设计

> 2026-12 修订：本文件已按当前代码状态更新。最新能力矩阵、统计指标与缺口审计见 `README.md`、`docs/platform-gaps.md`、`docs/scorecard.md` 与 `docs/teacher-kb-gaps.md`。

## 1. 设计目标

SymAgent 要解决的不是“单次跑一个脚本”，而是让对称密码的自动研究**可积累、可复核、可复现**：

1. **知识可积累**：论文、参数、S 盒、攻击战绩、代码模板进入统一知识库；
2. **实验可复核**：求解器输出必须经过独立验证，不能把模型自证当成正确；
3. **结果可比较**：统一复杂度口径（2 的幂次）、攻击模型、轮数定义；
4. **过程可复现**：配置、随机性、求解器版本、路径、耗时全部落库；
5. **智能体可扩展**：LLM 只负责规划与调用工具，核心计算仍由确定性代码完成。

## 2. 分层架构

```text
┌─────────────────────────────────────────────────────────────┐
│  交互层：CLI (symagent) / Web (Flask) / LLM Agent / MCP      │
├─────────────────────────────────────────────────────────────┤
│  编排层：research.pipeline + campaign + contracts + oracle   │
│    Planner → Executor → Verifier → Contract → Recorder       │
├─────────────────────────────────────────────────────────────┤
│  研究核心：context_fs + graph + live_memory + skills         │
│    LLM 只读检索/规划；执行走 plans/sandbox/workspace/evidence │
├─────────────────────────────────────────────────────────────┤
│  求解层：analysis.registry（6/17 后端可用）                   │
│    PySAT / OR-Tools CP-SAT / Z3 / MILP / bit_expr / trail    │
├─────────────────────────────────────────────────────────────┤
│  算法层：ciphers（43 个参考实现 + 123 组测试向量）            │
│    SPN / Feistel / GFN / ARX / Hash / Stream / AEAD          │
├─────────────────────────────────────────────────────────────┤
│  数据层：kb (YAML) → SQLite + FTS5（实验/证据/记忆/会话）     │
└─────────────────────────────────────────────────────────────┘
```

### 2.1 数据层

- **YAML 是唯一事实源**：方便 diff、审核、版本控制；
- **SQLite 是查询与实验索引**：不把 YAML 当数据库用；
- `symagent ingest` 幂等导入；种子基准表每次刷新；
- 实验、运行、结果、事件只增不改（除状态更新），保留完整历史。

### 2.1.1 全文检索与数据质量

- **FTS5 统一索引**：`search_docs` 虚表把算法、文献、攻击、模板、任务拼成统一文档，trigram 分词支持英文子串和中文（≥3 字）；短查询/中文 2 字回退到 LIKE 二元组检索。
- **检索入口**：`symagent find`、Web `/search`、`/api/search`、MCP `search_kb`。
- **数据校验**：`symagent validate` 检查缺失来源、重复攻击、空轮数、无测试向量、论文缺年份等；错误/警告分级。
- **文献采集**：`scripts/search_eprint.py` 直接检索 ePrint，生成 `kb/literature/inbox.yaml` 草稿，人工分类后再 `symagent ingest`。
- **SQL 探索**：`symagent datasette --port 8001` 启动 Datasette（元数据 `configs/datasette-metadata.json`），支持 facets/CSV/JSON API。
- **外部工具**：Datasette/Zotero MCP/arxiv-mcp-server 的接入建议见 `docs/integrations.md`。

### 2.1.2 LLM 研究核心

- **知识图谱**：`graph.py` 从结构化表派生 typed nodes/edges，支持邻域查询、Mermaid、缺口雷达；SQLite 仍是事实源。
- **研究上下文包**：`research/context.py` 按目标/预算加载算法档案、已验证基准、缺口、实验、记忆、文献、标准、模板和声明契约；带 provenance，不把 RAG 当事实。
- **研究记忆**：`memory.py` 把实验/计划/reflection 提炼为 `result/lesson/decision`，通过 `research_memory` 表检索；只做经验复用，不改实验状态。
- **声明契约**：`contracts.py` 检查独立复核、证据 bundle、基准/novelty、复现、seed 和越界文本；campaign 每步自动记录 `claim_contract_check`。
- **知识增长**：`kb_extract.py` 从摘要提出攻击记录候选，写 `kb/benchmarks/candidates.yaml`，人工核验后才进入 `collected.yaml`。
- **中英检索**：`kb/terms.yaml` 为 FTS/LIKE 提供术语别名扩展，解决“中文查询、英文文献”的常见问题。

### 2.2 算法层

- 每个算法一个模块，统一 `BlockCipher` 接口；
- 所有实现必须通过官方测试向量，`verified` 字段记录状态；
- 参数（S 盒、pLayer、移位常数）同时存在于 YAML 与代码中，测试保证一致。

### 2.3 求解层

- `analysis/registry.py` 是方法矩阵：`(cipher, method) -> engine`；
- 已接入 6/17 个外部后端（PySAT、OR-Tools CP-SAT、Z3、PyCryptoSAT 等），覆盖 43 个结构模型（18 个完整/未标注 + 21 个 reduced-round + 4 个 component）；
- 已实现能力包括：SPN/GFN/Feistel 差分与线性搜索（含 `spn.py`、`bit_expr.py`、`trail_graph.py`）、PRESENT/GIFT/RECTANGLE 的 division property 与不可能差分证明、ARX 模加精确概率与 beam search、Hash 压缩 trace 与单步消息修改，以及 AES 3 轮积分 / 4 轮 Square / 5 轮 retracing boomerang / 10 轮 fault-model DFA 等专用模型；
- 对尚无专用特征/证明模型的算法族由 `analysis/method_plans.py` 提供 `generic method-planner`（仅规划，明确标注 `planner_ciphers`，不冒充已验证特征或证明）；
- 每个搜索返回统一结构：轮数、状态、活跃 S 盒、概率、输入/输出差分、逐轮路径、耗时、`model_boundary` 与复核状态。

### 2.4 编排层

实验流水线：

```text
create_experiment
  → for r in 1..R:
       run_search(r)
       verify_trail(result)
       save artifact JSON
       insert run + result
       log event
  → compare_with_benchmark
  → write Markdown report
  → update experiment status
```

关键原则：

- **逐轮记录**：即使 5 轮超时，前面 4 轮的结果仍然保留；
- **复核优先**：`verified=false` 的结果不能进入“最佳结果”；
- **失败也记录**：超时、不可行、异常都写事件日志，方便分析平台瓶颈。

### 2.5 交互层

- **CLI**：适合批处理与服务器；
- **Web**：适合答辩展示与日常浏览；
- **Agent**：LLM 通过工具调用完成“查 KB → 选方法 → 跑实验 → 读报告”；
- **MCP**：已实现 `symagent mcp`（stdio JSON-RPC），将 KB 与实验能力暴露给 OpenCode/Codex 等外部智能体。

## 3. 数据库模型

### 3.1 知识库表

| 表 | 作用 | 关键字段 |
| --- | --- | --- |
| `papers` | 文献与方法论 | category/subcategory（A–K）、title、authors、venue、tags、status |
| `standards` | 算法标准/规范 | standard_id、organization、year、status、algorithms、scope、url、verified |
| `ciphers` | 算法主档案 | family、structure、block/key bits、rounds、spec_json、verified |
| `cipher_variants` | 参数版本 | block/key bits、rounds |
| `components` | S 盒/线性层/常数 | kind、spec_json、properties_json、source |
| `test_vectors` | 官方测试向量 | key/pt/ct、variant、source、verified |
| `attacks` | 最佳攻击记录 | attack_type、model、distinguisher/rounds、time/data/memory log2、source、verified |
| `code_templates` | 建模代码与仓库 | category、language、solver、repo_url、path、tags |
| `method_cards` | 可执行方法论（A–K） | category、attack_type、status、summary、spec_json |
| `tasks` | 毕设任务看板 | module、category、priority、status、deliverable |
| `research_memory` | 研究记忆（可检索、可归档） | kind、cipher/method、title/body、status、confidence、source_kind/source_id |
| `agent_sessions` | 可恢复 LLM 会话 | goal、status、provider/model、tokens、tool_calls、messages_json、summary |

### 3.2 实验表

| 表 | 作用 |
| --- | --- |
| `experiments` | 一次研究任务：算法、方法、目标轮数、配置、状态、最佳结果、基准对比、报告路径 |
| `runs` | 每个轮数的一次求解：状态、目标值、完整结果 JSON、路径、日志 |
| `results` | 结构化指标：probability_log2、active_sboxes、verified |
| `events` | 规划/执行/复核/异常事件，支持审计 |

### 3.3 复杂度口径

- 时间/数据/存储统一记为 `log2` 浮点数，例如 `2^45.6` 存 `45.6`；
- 轮数必须区分：总轮数、区分器轮数、密钥恢复轮数；
- 攻击模型枚举：`single-key`、`related-key`、`CPA`、`KPA`、`CCA`、`public-message`；
- 任何 `verified=false` 的记录不得用于“新结果”结论。

## 4. 关键设计决策

### 4.1 为什么用 SQLite 而不是图数据库/向量库？

- 当前数据规模（数千条）完全够用；
- 零运维、单文件、易备份；
- 复杂检索可以先用 SQL + 标签，后续再引入向量检索；
- 论文中可清楚说明“结构化知识优先于语义检索”，避免 RAG 幻觉。

### 4.2 为什么先做 PRESENT 差分 SAT？

- PRESENT 结构简单、S 盒小、DDT 可精确枚举；
- SAT 编码直接、可验证；
- 结果可与大量文献对照；
- 能完整跑通“建模 → 求解 → 复核 → 报告”闭环，作为平台样板。

### 4.3 为什么不用 LLM 直接算？

- LLM 不擅长精确概率、模加约束和长路径推导；
- 平台把 LLM 限制在“规划、调用工具、总结”；
- 所有数值由求解器 + 独立复核产生，降低幻觉风险。

### 4.4 与原 PDF 四大子库的对应

| PDF 子库 | 平台实现 |
| --- | --- |
| 文献与方法论库 | `kb/literature/` + `papers` 表 + 文献页 |
| 算法与组件参数库 | `kb/ciphers/` + `components`/`test_vectors` 表 + 算法页 |
| 最佳攻击记录基准库 | `kb/benchmarks/` + `attacks` 表 + 基准页 |
| 自动化建模与代码模板库 | `kb/code/` + `analysis/` + `code_templates` 表 |

## 5. 扩展点

### 5.1 新增一个算法

1. `kb/ciphers/<slug>.yaml` 填参数、组件、测试向量；
2. `src/symagent/ciphers/<slug>.py` 实现 `BlockCipher`；
3. 在 `ciphers/__init__.py` 注册；
4. `symagent ingest && symagent verify`；
5. 在 `analysis/registry.py` 注册可用的搜索方法。

### 5.2 新增一个搜索方法

1. 新建 `analysis/<method>_<cipher>.py`；
2. 返回统一结果字典（参考 `present_diff.SearchResult.as_dict()`）；
3. 实现独立 `verify_*` 函数；
4. 在 `registry.methods()` 与 `run_search()` 注册；
5. 在 `research/pipeline.py` 中按需扩展结果字段与报告模板。

### 5.3 接入新的 LLM

- 所有 LLM 调用走 `agent/llm.py` 的 OpenAI-compatible 接口；
- 只需改 `base_url` / `model` / `api_key`；
- 工具 schema 在 `agent/tools.py`，新增工具后同步 system prompt。

## 6. 已知局限（2026-12 更新）

- **通用 IR 与自动密钥恢复仍未打通**：目前 38 个算法依赖 `generic method-planner`，真正端到端可运行的密钥恢复仍集中在 AES reduced-round / fault-model 等少数专用模型；
- **求解深度边界**：43 个结构模型中有 21 个为 reduced-round、4 个为 component，5+ 轮积分部分和、通用回旋镖/差分-线性自动搜索、Hash 完整碰撞路径仍待加强；
- **证据与评测覆盖不均衡**：核心实验的 `reproduction_coverage` 仍较低（约 29%），`llm_review`（rubric 审稿）与真实 Agent 会话沉淀不足；
- **代码模块化待重构**：`cli.py`、`agent/tools.py`、`research/pipeline.py` 等文件已超过 1,900–3,700 行，后续应按域拆分；
- **检索与抽取边界**：上下文包目前仍以 FTS5/LIKE 词法检索与结构化查询为主，文献抽取以摘要级候选为主，需人工核验后入库；
- **Web 与安全边界**：Web 面板定位为本地只读浏览与轻量管理，不适合直接暴露公网；长求解任务仍以 CLI / 异步作业队列为主。

这些局限本身就是论文“未来工作”与答辩问答的材料。
