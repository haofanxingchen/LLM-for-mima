# 平台架构设计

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
│  编排层：research.pipeline                                   │
│    Planner → Executor → Verifier → Recorder → Comparator    │
├─────────────────────────────────────────────────────────────┤
│  求解层：analysis.registry                                   │
│    PRESENT-SAT / ARX-SAT(planned) / MILP(planned) / CP       │
├─────────────────────────────────────────────────────────────┤
│  算法层：ciphers (AES/SM4/SPECK/PRESENT)                     │
│    参考实现 + 测试向量 + 组件参数                             │
├─────────────────────────────────────────────────────────────┤
│  数据层：kb (YAML) → SQLite (索引 + 实验记录)                 │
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

### 2.2 算法层

- 每个算法一个模块，统一 `BlockCipher` 接口；
- 所有实现必须通过官方测试向量，`verified` 字段记录状态；
- 参数（S 盒、pLayer、移位常数）同时存在于 YAML 与代码中，测试保证一致。

### 2.3 求解层

- `analysis/registry.py` 是方法矩阵：`(cipher, method) -> engine`；
- 已实现：`present/differential`（SAT + MaxSAT，`--engine sat`）、`present/differential`（OR-Tools CP-SAT，`--engine cpsat`）、`present/linear`（LAT + CP-SAT）、`speck/differential`（精确模加差分概率 + beam search）；
- 计划：`present/integral`、`aes/differential`、Hash 模差分；
- 每个搜索返回统一结构：轮数、状态、活跃 S 盒、概率、输入/输出差分、逐轮路径、耗时、消息。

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
- **MCP（计划）**：把 KB 与实验能力暴露给 OpenCode/Codex，避免重复造聊天界面。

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
| `tasks` | 毕设任务看板 | module、category、priority、status、deliverable |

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

## 6. 已知局限

- 目前只实现 PRESENT 差分 SAT，方法覆盖不足；
- ARX 模加约束、线性/积分/回旋镖、Hash 模块尚未实现；
- 基准库大量记录仍是“待补录”，不能用于新颖性结论；
- 实验运行是同步的，长任务会阻塞 CLI/Agent；
- 尚未接入真正的密钥恢复与复杂度自动核算；
- Web 面板只读，不能从页面启动长任务（避免误操作与阻塞）。

这些局限本身就是论文“未来工作”与答辩问答的材料。
