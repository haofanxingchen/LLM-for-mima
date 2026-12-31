# 平台架构设计

> **2027-01-01 最新同步（Wave-58）**：平台已演进为全栈零门槛对称密码分析与自主科研成稿平台，知识库工程就绪度评分卡达到 **100.0/100.0**：
> - **数据与知识层**：**380/380 算法（822/822 官方 KAT 全过，全量配备 5 级使用定位 `⭐ 常用 153 / 🔥 热门 87 / ⛔ 废弃 45 / 🕰️ 遗留 56 / 🔬 学术 39` 与 SQLite 机器可调用能力索引 `cipher_action_index`）**、**1,050 篇唯一结构化文献与 1,050 篇 3 级深度可运行复现（0 短摘要 · 100% 规范分类零未分类、2024–2026 零空白缺口子类、Tier-1+2 深度占比 83.3%）**、**275 项标准（380/380 算法 100.0% 关联）**、**832 条 100% 已核验带出处攻击基准（概率/模型/积分平衡位 100.0% 覆盖、0 个 2019+ 现代薄覆盖算法）**、**62/62 全部已实现方法卡**、**92 条双语术语**、**175 模板**、**1,116 `SKILL.md`**、**15 份全文 PDF/60 张核准卡**、**首启零配置自动建库（`kb.ensure_kb_initialized`）**、**一键知识库全量同步流水线（`kb_sync.py` / `symagent kb-sync`）**、**17 维 `kb-audit`（17/17 零异常，已入 CI）** 与 **0 孤立知识图谱（2,524 节点 / 9,369 边）**；
> - **AI 首席研究员统筹、机器可调用知识库调度、一键全自动分析与每日简报层（`lifecycle.py` · `kb_dispatch.py` · `automation_hub.py` · `playground.py` · `portfolio.py` · `dossier.py` · `heatmap.py` · `director.py` · `lit_review.py` · `projects.py` · `notifications.py` · `paper_drafter.py` · `autopipeline.py` · `prior_art.py` · `watchlist.py` · `inbox_curator.py`）**：提供 **中文/标准别名解析与 `/ciphers/<alias>` 自动重定向**、**12 项求解能力索引与废弃算法自动迁移顾问（一键 `/compare` 新旧对比）**、**通用一键全自动密码分析工作台（`/auto-analyze`）**、**每日自动科研简报与批量合规审计中心（`/briefing`）**、**380 算法实时加解密与 SAC 雪崩调试器（`/playground`）**、**8 大权威组合一键安全评估与 CSV/LaTeX 导出（`/portfolio`）**、**一键单算法综合安全体检档案（`/ciphers/<slug>/dossier`）**、**交互式家族×攻击方法安全热力图（`/heatmap`）**、**AI 首席研究员单员 Clean-Room 隔离重试 + 成本遥测 + 一键归档课题工作台（`/director`）**、**Overleaf 论文草稿自动内嵌 1-to-1 BibTeX 对齐的 SOTA `booktabs` 对比表（`paper_drafter.py`）**、**多论文综述（`/lit-review`）**、**持久科研课题项目工作台与 SHA-256 交付包（`/projects`）**、**全局实时预警铃铛（🔔）与智能空白猎手（`symagent gap-hunter`）**、无人值守科研批处理（`autopipeline.py`）与待审文献草稿箱分诊（`inbox_curator.py`）；
> - **求解与分析层**：**24 个统一 SPN（100% 接入密钥恢复与精确 BCT/DLCT 三明治评估） / 52 个 `CipherDAG` 统一 IR（含 ChiLow-32/ChiChi/Vistrutah/TinyJAMBU/BipBip/SCARF）**、**28 个真实 8-bit S 盒 FWHT/ANF**、**11 大 TWEAKEY CP-SAT 证明器**、**16 算法 ID/ZC 形式化证明器**、**24 个后量子 MAXDEPTH 模型**、**4 格式导出（CNF/SMT2/LP/MZN）**、**36 密码跨家族自动化密钥恢复缝合 + 精确 BCT/DLCT 三明治引擎（`/api/key-recovery/sandwich.json`）+ SVG/LaTeX TikZ 传播图**、**自定义新密码 4 架构零代码体检（`/designer`）**、**ZK 素域 Gröbner/CICO**、**51 高级分析引擎**、**九大实时攻防实验室**与 **21 大科学基准评测**；
> - **智能体与交互层**：**DeepSeek V3/R1 双模型路由 + `hybrid-deepseek` 混合编排 + 多供应商 Failover 容灾链 + 保 KV 缓存上下文压缩 + 交互式成本模拟器（`/usage` · `/api/usage/simulate`）与费用熔断护栏**、**实时工程就绪度评分卡与一键基线核验（`/scorecard`）**、**99 Agent 工具（动态意图路由）**、**67 原生 MCP 2.9 工具**、**首页 5 级定位速览 + `/ciphers` 可执行求解器能力筛选胶囊 + 废弃算法自动迁移卡片**、**全局 `Ctrl+K` 速跳**、**可选 `SYMAGENT_WEB_TOKEN` 鉴权** 与 **Docker 一键部署**。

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
│  编排层：research.pipeline + campaign + contracts            │
│    Planner → Executor → Verifier → Contract → Recorder       │
├─────────────────────────────────────────────────────────────┤
│  研究核心：context（知识包）+ graph（图谱）+ memory（记忆）  │
│    LLM 只读检索/规划；执行仍走 plans/workspace/evidence       │
├─────────────────────────────────────────────────────────────┤
│  求解层：analysis.registry                                   │
│    PRESENT-SAT / ARX-SAT(planned) / MILP(planned) / CP       │
├─────────────────────────────────────────────────────────────┤
│  算法层：ciphers (AES/SM4/SPECK/PRESENT)                     │
│    参考实现 + 测试向量 + 组件参数                             │
├─────────────────────────────────────────────────────────────┤
│  数据层：kb (YAML) → SQLite (索引 + 实验记录 + 研究记忆)      │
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

## 6. 已知局限

- 目前只实现 PRESENT 差分 SAT，方法覆盖不足；
- ARX 模加约束、线性/积分/回旋镖、Hash 模块尚未实现；
- 基准库大量记录仍是“待补录”，不能用于新颖性结论；
- 实验运行是同步的，长任务会阻塞 CLI/Agent；
- 尚未接入真正的密钥恢复与复杂度自动核算；
- Web 面板只读，不能从页面启动长任务（避免误操作与阻塞）；
- 知识图谱的文献→算法边仍稀疏（只通过攻击出处连接），164 个孤立文献节点；
- 上下文包是词法检索 + 结构化查询，不是向量语义检索；
- 声明契约的文本扫描是否定感知的启发式，仍可能漏检/误检；
- 文献抽取只做摘要级候选，未读全文，也未自动提升为 `verified`；
- 尚未实现 CryptanalysisBench 式安全游戏（TKR/IND-CPA/CCA/forgery）。

这些局限本身就是论文“未来工作”与答辩问答的材料。
