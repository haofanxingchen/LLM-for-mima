# SymAgent · 智能体对称密码分析与自主研究平台

> **一句话说出你的研究目标，让 AI 自动检索知识库、自主规划多步求解方案、调用密码分析工具并输出可复核证据报告。**
> 覆盖 **56 个已核验算法**（153 组官方测试向量 100% 通过）、**436 篇结构化文献**、**59 项国际/国密标准**、**202 条攻击基准**、**80 篇可运行论文复现**、**40 张可执行方法卡**、**220 套技能包**、**78 个 Agent 工具** 与 **21+ 前沿密码分析原语**。

> 📖 **第一次使用？请先阅读 [《SymAgent 用户指南》](docs/用户指南.md)** —— 安装、启动、Web 副驾 / 可视化工作台 / 命令行三种用法、典型任务实战与常见问题排查。
> 注：当前实测规模以 `symagent quickstart` 与《用户指南》为准（55 算法 / 149 测试向量 / 433 文献 / 80 论文复现 / 40 方法卡 / 219 技能包）；下文第 2 节起保留历史模块清单，个别早期数字（如 43 算法、366 文献）未逐条回填。

## ⚡ 30 秒快速上手（打开即 Web，可视化 + 命令行双模式）

- **打开即用 Web 工作台**：双击仓库根目录的 **`启动SymAgent.bat`**，或在终端直接输入 **`symagent`**（无参数）——自动启动服务并弹出浏览器打开 **`http://127.0.0.1:8000`**！
- **Web 内三种工作方式自由切换**：
  1. **✨ 智能副驾（`/copilot`）**：说一句话，AI 自动规划、调用求解器、独立复核并出报告；
  2. **🎛️ 可视化工作台（`/workbench`）**：纯鼠标点选运行 55 算法 KAT 验签、CLAASP 差分/线性/雪崩、**一键下载 CNF/SMT2/LP/MZN 模型**、sboxU S 盒深度对比、80 篇论文复现与语义检索；
  3. **⌨️ 命令行工作台（`/console` & 任意页面按 `` Ctrl+` `` 弹出底部终端）**：在网页内直接运行全部 `symagent` 命令，同时完全兼容本地 PowerShell/Terminal CLI！

```powershell
# 方式 A：直接打开 Web 一体化工作台（自动弹出浏览器）
symagent                 # 等同于 symagent web（加 --no-browser 可不自动弹窗）

# 方式 B：在本地终端直接使用命令行
symagent quickstart      # 查看平台实时规模与示例
symagent ask "帮我全面分析 SPECK32 的差分、线性与进化区分器，并导出 SAT CNF 和 SMT-LIB2 模型"
symagent ask "对比 PRESENT 和 GIFT 的 S 盒分支数、回旋镖均匀度与仿射等价性"
symagent ask             # 进入交互式多轮副驾（输入 1/2/3 一键追问）
```

> **在线大模型自动升级**：只需在 `.env` 配置 DeepSeek / OpenAI / Qwen 或本地 Ollama，默认的 `auto` 模式会自动切换为完整 LLM ReAct 自主智能体；未配置或离线时自动无缝回退至内置自主规划执行引擎，保证 100% 可用。

## 1. 平台核心能力全景

| 维度 | 当前实测规模 | 代表能力 |
| --- | --- | --- |
| **自主智能副驾（Copilot）** | Web `/copilot` + `symagent ask` | 自然语言意图理解、跨语种语义检索、自主多步规划、工具执行、可复核报告、一键追问 |
| **参考算法动物园** | **56/56 算法 · 153/153 KAT** | AES/DES/SM4/ARIA/PRESENT/GIFT/SKINNY/SPECK/SIMON/Ascon/ChaCha20-Poly1305/Chaskey/RIPEMD-128/BLAKE2s/BLAKE3/SipHash/Deoxys-BC/Poseidon2/Poly1305/QARMA-64/Serpent/LowMC 等 |
| **形式化建模与导出** | **CLAASP 级 IR + 4 格式导出** | `CipherDAG` 精确差分/线性自动机（含 Wallén 模加掩码）、雪崩统计测试；一键导出并下载 DIMACS CNF（PySAT）/ SMT-LIB2（Z3）/ CPLEX LP / MiniZinc |
| **S 盒与前沿原语** | **sboxU 级 + 21+ 原语** | CCZ 不变量/仿射等价判定、AutoDiVer 轨迹可达性、AlphaEvolve 进化区分器、CryptanalysisBench 5 项盲测发现基准（5/5=100%） |
| **知识库与论文复现** | **436 文献 · 80 论文复现 · 220 技能** | A–K 全覆盖 + 2024–2026 前沿（FHE/密钥承诺 AEAD/ZK 哈希/可调柄密码/国际标准/RIPEMD-128）；40 张可执行方法卡（0 仅参考）；离线跨语种语义+FTS5 混合检索 |
| **智能体与工程治理** | **78 工具 · 多角色团队 · 独立盲审** | OpenAI-compatible 工具调用、MCP Server、Web 后台队列、不可变首稿独立盲审（`/reviews`）、纪律 #1 分层路由、工具枚举自纠、有界活记忆、证据链哈希校验 |

---

## 2. 原始设计定位与详细模块清单

目标不是一开始就“自动攻破某个密码”，而是先建好一个能持续产出研究结果的平台：

1. **知识库（KB）**：把文献、算法参数、S 盒、测试向量、最佳攻击记录、建模代码整理成结构化数据；
2. **算法动物园**：为每个目标算法提供可执行的参考实现，并用官方测试向量校验；
3. **自动求解器**：把密码学问题转成 SAT / MILP / SMT / CP 模型，自动搜索差分、线性、积分等路径；
4. **实验流水线**：`规划 → 搜索 → 独立复核 → 写数据库 → 与基准比较 → 生成报告`；
5. **研究智能体**：像 Codex / OpenCode 一样通过工具调用查知识库、跑实验、写代码、记录结论；
6. **可视化面板**：浏览算法档案、文献、基准、实验详情和任务进度。

如果跑出超越文献的结果，就写“结果章”；如果没有，就写“平台设计 + 复现实验 + 工程评测”。这套仓库按这个策略组织。

## 2. 当前已实现（MVP）

| 模块 | 状态 | 说明 |
| --- | --- | --- |
| SQLite 数据模型 | ✅ | 文献、算法、组件、测试向量、攻击、代码模板、实验、运行、结果、事件、任务 |
| YAML 知识库 | ✅ | `kb/` 为唯一事实源，`symagent ingest` 导入 SQLite |
| 标准文档库 | ✅ | `kb/standards/`，覆盖 FIPS/SP、GB/T、ISO/IEC、RFC、3GPP、eSTREAM、设计规范 |
| 文献自助维护 | ✅ | Web/CLI 添加论文；ePrint/OpenAlex/Crossref/arXiv/GitHub 自动更新到 inbox；不接绕过验证的爬虫 |
| 全文检索 | ✅ | SQLite FTS5（trigram）+ LIKE 回退，支持中英文；`symagent find` 与 Web 搜索页 |
| 数据校验 | ✅ | `symagent validate` 检查缺失来源、重复记录、空轮数、无测试向量等 |
| KB 完整性报告 | ✅ | `symagent kb-report`：字段覆盖率、按算法缺口、论文/标准完整性，输出 `docs/kb-report.md` |
| 文献自动更新 | ✅ | `symagent literature-auto`：从知识库缺口生成查询 → OpenAlex/Crossref/arXiv/ePrint → 去重 → A–K 启发式分类 → `kb/literature/auto.yaml` → ingest；支持 Windows 每日计划任务 |
| 摘要补全 | ✅ | `symagent paper-abstracts`：DOI/标题精确匹配 OpenAlex 补摘要，写入 enrichment 层并重新 ingest |
| 组件结构检查 | ✅ | `symagent component-check`：检查 S 盒/置换/常数表，计算 DDT/LAT/非线性度，输出 `docs/component-check.md` |
| 参考实现基线实验 | ✅ | `symagent verify --record`：为每个算法记录 `vector-verify` 实验，与密码分析实验区分 |
| Datasette 探索 | ✅ | `symagent datasette`，SQLite Web UI/API、facets、CSV 导出 |
| 参考实现 | ✅ | 43/43 算法、121 组测试向量全部通过；AES、DES、SM4、SPECK、SIMON、PRESENT、GIFT-64、TEA、XTEA、Hash/XOF 及全部轻量级目标 |
| 方法卡知识层 | ✅ | `kb/methods/method-cards.yaml`：28 张 A–K 方法卡（2026-12-24 新增代数/快速相关与量子分析 2 张），A–K 每类至少 2 张；接入 SQLite/FTS、`context`、agent、Web 与 `symagent method-cards` |
| 检索优化 | ✅ | 一次 FTS 查询 + BM25 字段权重 + 中文规范化 + 标题锚点 + 统一短查询 LIKE；基准中位延迟 1–12ms |
| 统计区分器复核 | ✅ | `symagent distinguisher-eval`：差分/线性 fresh-key 两半验证、置信区间/p 值/数据复杂度；`--record` 写入实验/证据 |
| 积分区分器评估 | ✅ | `symagent integral-eval`：PRESENT/GIFT 枚举活跃位集合，跨密钥/基值取平衡位交集；已验证 PRESENT 7 轮 16 阶 rightmost-bit 零和 |
| division property | ✅ | `symagent division-search`：PRESENT/GIFT/RECTANGLE 的 bit-based division property；PRESENT 6 轮低 5 位平衡、7 轮 bit0 不再由 BDP 证明 |
| 不可能差分证明 | ✅ | `symagent impossible-check`：固定端点差分用 CP-SAT 判不可满足；支持单比特端点随机搜索 |
| ARX 差分 | ✅ | `symagent search`：LEA/CHAM/SPARX 模加概率精确 + beam search（heuristic） |
| Hash 差分 | ✅ | `symagent hash-diff`：MD5/SHA-1/SM3 全摘要 XOR 差分采样；`symagent hash-modify`：MD5/SHA-1 单步消息修改；三者的 compression trace 均与 hashlib 对齐 |
| 闭环发现 | ✅ | `symagent discover`：搜索 trail → 独立模型复核 → 统计确认，生成两份关联实验与 discovery 报告 |
| 老师四子库审计 | ✅ | `symagent teacher-audit`：A–K、算法字段、攻击字段、可执行覆盖，生成 `docs/teacher-kb-gaps.md` |
| 平台能力审计 | ✅ | `symagent platform-gaps`：从 live capability registry 统计分析搜索/方法家族/后端/记录一致性，生成 `docs/platform-gaps.md` |
| 攻击成本估算 | ✅ | `symagent attack-cost`：差分/线性区分器或 KB 攻击记录 → Data/Time/Memory、成功率与暴力搜索差距；明确记录公式假设 |
| 密钥恢复规划 | ✅ | `symagent key-recovery-plan`：从 PRESENT/GIFT/RECTANGLE 差分 trail 推活跃恢复 S 盒、猜测密钥位数、Data/Time/Memory 与暴力搜索差距 |
| Boomerang / DL | ✅ | `symagent boomerang-search` / `dl-search`：上/下差分共享中间差，或差分+线性共享中间掩码，输出 p²q² / p·c 估计 |
| 自动搜索 | ✅ | PRESENT 差分 SAT/CP-SAT/SMT/MILP + 线性 CP-SAT；GIFT-64 差分/线性 CP-SAT；SIMON active-AND 差分；SM4 DDT+线性层差分与 5 轮聚类下界；SPECK 模加差分 DP + beam search；AES active-byte/wide-trail 下界；RECTANGLE/SKINNY/LED/MIDORI 通用 SPN 差分/线性；TWINE GFN 差分/线性；LBlock Feistel 差分/线性；WARP 32-nibble GFN 差分/线性；Piccolo-64 Feistel F-DDT beam；CRAFT 线性先行 SPN 差分；DES 6-bit S-box DDT + Feistel beam；Ascon 320-bit 5-bit S-box 差分；LEA/CHAM/SPARX ARX 模加概率 + beam search |
| 独立复核 | ✅ | 对求解器输出重新计算 DDT/LAT 概率、pLayer 与模加概率，避免只信模型 |
| 实验流水线 | ✅ | 逐轮搜索、路径 JSON、Markdown 报告、基准对比、事件日志；research/hull/sample 都可入库并按配置重放 |
| Web 面板 | ✅ | 算法库 / 文献库 / 基准库 / 实验 / 研究计划 / 证据 / LLM 用量 / 任务 / API |
| 工具调用智能体 | 🟡 | OpenAI-compatible 工具调用骨架；离线模式可用，在线模式需配置 Key 实测 |
| MCP Server | ✅ | `symagent mcp`，stdio JSON-RPC，供 OpenCode/Codex 调用 KB 与实验 |
| 知识图谱 | ✅ | `graph.py`：算法/文献/攻击/标准/实验/计划/假设/能力节点与 provenance 边；`symagent graph`、`symagent gaps` |
| 研究上下文包 | ✅ | `research/context.py`：预算受限的知识包（档案/基准/缺口/记忆/文献/标准/契约），agent/campaign 自动加载 |
| 研究记忆 | ✅ | `memory.py`：从实验/计划/reflection 提炼 result/lesson/decision，支持检索/归档 |
| 声明契约 | ✅ | `contracts.py`：独立复核/证据/基准/novelty/复现/越界文本检查，campaign 自动调用 |
| 文献结构化抽取 | 🟡 | `kb_extract.py`：LLM/保守正则从摘要提出攻击记录候选，写 `candidates.yaml`，永不自动 verified |
| 中英术语检索 | ✅ | `kb/terms.yaml` + FTS/LIKE 别名扩展（差分↔differential、聚类↔hull/clustering 等） |
| 研究就绪度评分卡 | ✅ | `scorecard.py`：KB/证据/实验广度/LLM 核心四个维度，透明子分数与建议 |
| Agent 会话 | ✅ | `agent_sessions` + `agent --session`：完整消息轨迹、token/tool 统计、Web 审计、可恢复、旧工具输出压缩 |
| Agent 评测 | ✅ | `evals.py`：8 项离线检查 + 4 个 live 任务 + 1 个 blind 游戏任务；独立内存 DB，不污染实验库 |
| 上下文消融 | ✅ | `ablation.py`：五模式 × 10 任务 × 3 次；通过率 22/21/27/27/30 of 30 |
| 安全游戏 | ✅ | `game.py` + `game_controller.py`：differential/TKR/IND-CPA；GIFT/PRESENT/SPECK reduced rounds；独立 controller，key 不落 SQLite |
| Game 容器 | ✅ | Dockerfile + compose + token；WSL Docker 实测 health/session/query/submit won |
| ARX 搜索 | 🟡 | 已实现模加差分精确概率（carry DP）+ SPECK beam search；SAT/MILP 精确建模待补 |
| 线性搜索 | ✅ | PRESENT/GIFT-64 线性特征 CP-SAT 搜索，带相关性独立复核 |
| 聚类估计 | 🟡 | PRESENT/GIFT 差分+线性 trail 枚举；PRESENT 4 轮差分 gap≈0.34 bit、5 轮线性 gap≈0.32 bit |
| GPU 采样 | 🟡 | GIFT-64 位切片 PyTorch/CUDA 固定差分概率估计；`--record` 写入实验/报告/证据，可重放 |
| 连续自主工作 | 🟡 | 手动 `symagent loop --hybrid` / `agent --autonomous`；不默认后台跑 |
| 多角色团队 | ✅ | `roles.py` + `team.py`：lead/scout/theorist/experimenter/verifier(clean_room)/steward/critic/clean_room；工具白名单硬拦截、隔离模式、黑板、步骤级检查点与 `team-resume` |
| 有界活记忆 | ✅ | `living_memory.py`：PRIMITIVES(4K)/SYMBOLIC_CARDS(8K)/GRAVEYARD(3K)/ASSUMPTIONS(2.5K)/ACTIVE_LEDGER(4K)/CAMPAIGN_SUMMARY(4K) + ARCHIVE_LOG；硬字节上限、自动同步、按隔离模式注入 |
| 全文文献库与知识卡 | ✅ | `library.py`：PDF/TXT/MD 内容寻址归档、分页抽取、页面检索、版本化待审→批准知识卡；Web `/library` |
| 异步长程计算 | ✅ | `async_compute.py` + `compute_worker.py`：detached worker、超时杀进程树、outputs/result.json 收集、并发上限、指纹去重、取消/等待；Agent 工具 `submit_compute_job` 等 |
| 技能包 Skills | ✅ | `kb/skills/` 7 套 SKILL.md（假设检验/计算工程/知识整理/文献侦察/独立核查/范式反转/蒸馏选材）；`load_skill` 按需加载 |
| 论文蒸馏选材与导出 | ✅ | `distill.py`：A–K 均衡 + 证据强度选材；导出 `papers/tasks/verification_refs/dataset_card/manifest`；Web `/distill` |
| 护栏与韧性 | ✅ | LLM 瞬时错误退避重试；重复工具调用/只读 2-周期振荡拦截；墙钟 deadline 透传到 `run_python`/异步作业；团队/会话级检查点 |
| LLM 提供商 | ✅ | DeepSeek 已接入；`providers.yaml` + `.env` 可切换 OpenAI/Moonshot/Qwen/Ollama |
| LLM 建模智能体 | 🟡 | `agent --autonomous`：前端雷达 → 选方向 → `create_plan/scaffold/fill_plan` → 执行 → 记录任务；有 token/时间预算 |
| 计划/证据链 | ✅ | `plans` + `evidence`；计划 spec 校验、审批后批量执行；LLM 填写/修复 + 失败反馈；证据不可变快照、git/source 哈希、`evidence-verify`；`experiment-replay` |
| 积分/回旋镖 | ⬜ | 先 PRESENT，再抽象通用接口 |
| Hash 碰撞/原像 | ⬜ | 模差分路径 + 消息修改，后续 MitM |
| 密钥恢复自动化 | ⬜ | 区分器外围拼接与复杂度核算 |

**当前知识库规模**：43 个算法档案（按老师五字段口径 43/43 完整）、45 条标准/规范、366 条文献/来源（2026-12-24 增补 7 篇流密码/置换基础设计文献 + 29 篇 ePrint 流密码分析 + 23 篇 arXiv 近期对称密码分析文献；A–K 分类 331/366、abstract≥80 262/366、URL 359/366；2024+ 178 条，教材/综述/教程 10 条）、188 条结构化攻击记录（143 条已核验，43/43 算法至少 1 条；distinguisher_rounds 120/142（相关攻击），balanced_bits 22/23（积分相关），access_model 188/188；分析搜索覆盖 23/43 个算法：PRESENT/GIFT/AES/SKINNY/SM4/SIMON/SPECK/RECTANGLE/TWINE/LED/MIDORI/LBLOCK/WARP/PICCOLO/CRAFT/DES/ASCON/LEA/CHAM/SPARX/MD5/SHA-1/SM3；方法含 differential/linear/integral/division-property/impossible-differential/boomerang/differential-linear/key-recovery/hash-differential/message-modification）、62 个算法组件、28 个 S 盒条目、121 组测试向量（全部通过校验）、56 个代码/工具模板、28 张方法卡（A–K 每类 ≥2）、122 项任务、115 个实验（含 43 个 vector-verify 基线与统计复核实验）；另含 73 条活跃研究记忆、5 条抽取提升记录（1 条全文本核验 + 4 条摘要级）、5 条已标记为 attacks 重复的候选。
攻击记录覆盖 AES、PRESENT、GIFT、SKINNY、SIMON、SPECK、SM4、DES、LEA、HIGHT、CHAM、TWINE、CLEFIA、Camellia、LBlock、Piccolo、WARP、CRAFT、Trivium、Grain、ZUC、ChaCha20、Salsa20、Ascon、MD5/SHA-1/SHA-256/SM3/SHA3。
汇总报告：`docs/benchmark-report.md`；核验日志：`docs/verification-log.md`；标准清单：`docs/standards.md`；S 盒报告：`docs/sbox-report.md`；测试向量清单：`docs/test-vectors.md`；计划覆盖对照：`docs/plan-coverage.md`；求解后端对比：`docs/engine-comparison.md`；线性搜索：`docs/linear-search.md`；文献更新：`docs/kb-update.md`；文献覆盖：`docs/kb-coverage.md`；数据库审计：`docs/db-audit.md`；验证覆盖：`docs/validation.md`；KB 完整性：`docs/kb-report.md`；组件检查：`docs/component-check.md`；老师任务覆盖：`docs/teacher-kb-coverage.md`；SHA-3 全文状态：`docs/sha3-verification.md`；LLM 研究核心：`docs/llm-research-core.md`；知识图谱：`docs/knowledge-graph.md`、`docs/knowledge-graph-snapshot.md`、`docs/research-gaps.md`；研究上下文：`docs/research-context.md`；研究记忆：`docs/research-memory.md`；声明契约：`docs/claim-contracts.md`；文献抽取：`docs/kb-extraction.md`；评分卡：`docs/scorecard.md`；Agent 会话：`docs/agent-sessions.md`；Agent 评测：`docs/agent-evaluation.md`、`docs/agent-eval-offline.md`、`docs/agent-eval-live.md`、`docs/agent-eval-blind.md`、`docs/agent-eval-all.md`；Agent 消融：`docs/agent-ablation.md`、`docs/agent-ablation-pilot.md`、`docs/agent-ablation-matrix.md`、`docs/agent-ablation-repeat3.md`、`docs/agent-ablation-full3.md`；安全游戏：`docs/differential-game.md`、`docs/game-controller-docker.md`；最新方向雷达：`docs/frontier.md`、`docs/frontier-notes.md`；跨方向假设：`docs/exploration-plan.md`；自主循环：`docs/autonomy-log.md`、`docs/autonomy-worker.md`；GIFT 分析：`docs/gift-analysis.md`；SIMON 差分：`docs/simon-analysis.md`；SM4 差分：`docs/sm4-analysis.md`；聚类估计：`docs/clustering.md`；GPU：`docs/gpu.md`；LLM 提供商：`docs/llm-provider.md`；计划/证据：`docs/plans-evidence.md`；实验汇总：`docs/experiments-summary.md`；新颖性风险：`docs/novelty.md`；LLM campaign：`docs/campaigns.md`；审稿：`docs/review.md`；成果边界：`docs/results-summary.md`；生成脚本：`scripts/build_benchmarks.py`；原始索引：`data/external/cryptarena/`；平台优化方案：`docs/platform-optimization-2026-12.md`；老师四子库严格审计：`docs/teacher-kb-gaps.md`；平台能力与缺口：`docs/platform-gaps.md`；算法分析覆盖：`docs/algorithm-coverage.md`；文献自动更新：`docs/literature-auto.md`、`docs/literature-auto-plan.md`、`docs/literature-auto-report.md`；方法卡说明：`docs/method-cards.md`；检索优化：`docs/search-optimization.md`。

### 2026-12-24 平台升级（参考 CipherLab）+ 蒸馏准备

详细对比与边界见 [`docs/cipherlab-borrowings.md`](docs/cipherlab-borrowings.md)。新增常用命令：

```powershell
# 多角色团队（失败/预算截断可 team-resume 续跑）
symagent roles
symagent team --goal "为 PRESENT 寻找可复核的 5 轮区分器候选" --cipher present --roles scout,theorist,experimenter,verifier,steward
symagent team-runs; symagent team-show 1; symagent team-resume 1

# 有界活记忆（硬字节上限 + 自动同步负结果/研究记忆/假设）
symagent living-memory --sync
symagent living-memory --append "GRAVEYARD:[sm4:5轮hull] -> 仅1条trail，不能写完整hull"

# 全文文献库与知识卡（选中的 PDF 归档后，蒸馏样本升级为 fulltext 级）
symagent library-add papers\ --paper-slug present --ingest
symagent library-search "DDT active S-box"; symagent library-read <paper> --pages 3-5
symagent library-card-add <paper> --title "..." --body "..." --pages 5
symagent library-card-review <id> --approve --reviewer 我

# 异步长程计算作业
symagent compute-submit --file my_search.py --timeout 900 --wait 120
symagent compute-list; symagent compute-show <job_id>; symagent compute-cancel <job_id>

# 论文蒸馏选材与导出（面向后续教师模型蒸馏）
symagent distill-select --per-category 4 --limit 60 --out docs/distill-selection.md
symagent distill-export --out data/distill/pack-01 --per-category 4 --limit 60
symagent distill-verify teacher_outputs.jsonl --pack data/distill/pack-01 --strict
```

- 新增文档：[`docs/living-memory.md`](docs/living-memory.md)、[`docs/library-and-distillation.md`](docs/library-and-distillation.md)、[`docs/async-compute.md`](docs/async-compute.md)、[`docs/team.md`](docs/team.md)。
- 负结果库：`kb/exploration/negative-results.yaml`（9 条来自平台真实实验/计划/新颖性记录，自动同步至 `GRAVEYARD.md`）。
- 知识库实际补全：
  - `scripts/fetch_eprint_abstracts.py` 从 ePrint 官方摘要页补全 37 篇缺失/过短摘要（`kb/literature/eprint-abstracts.yaml`）；
  - `scripts/fetch_arxiv_metadata.py` 用 arXiv 官方 API 严格标题匹配补全 4 篇摘要/链接（`arxiv-enrichment.yaml`）；`abstract≥80` 覆盖 169→**210/314**；
  - `scripts/fill_missing_urls.py` 通过 ePrint 标题匹配 + 官方页面人工核对补全 7 条缺失 URL（`url-fixes.yaml`），URL 覆盖 300→**307/314**；
  - `scripts/classify_literature.py` 依据关联攻击 `attack_type` 与关键词把 101 篇未分类 + 26 篇方法同义子类归入 A–K（`classification.yaml`，带 basis/confidence），A–K 覆盖 145→**282/314**；剩余 32 篇为 LLM/tool/github/unclassified 等扩展子类（分类脚本升级后，后续新增论文同样自动归类）；
  - `scripts/supplement_eprint.py` 从 ePrint 官方搜索/摘要页累计补充 **29 篇** 流密码分析论文（Trivium/Grain/ChaCha/Salsa/ZUC/keystream/多变量相关/快速相关/量子退火/近碰撞/TMTO 等），写入 `kb/literature/eprint-stream-2026.yaml`（对 original vs extended 版本做去重）；
  - `scripts/supplement_arxiv.py` 用 arXiv 官方 API 的 9 组查询（标题/摘要词边界匹配 + 标题分析类关键词 + 排除 LDPC/格/协议等误匹配）累计补充 **23 篇** 2024–2026 论文（Masked DL、神经区分器、量子 Even-Mansour/Grover、量子 Keccak 原像、SHA-256 碰撞 SAT、Gleeok-128 分析、CryptoBench-SC、AI Grinding、Chinese NGCC AI 密码分析等），并下载开放获取 PDF 归档；写入 `kb/literature/arxiv-recent-2026.yaml`；论文 314→**366**（A–K **331/366**、abstract≥80 **262/366**、URL **359/366**、2024+ **178**）；
  - `data/library/` 现有 **33 篇论文 / 682 页 / 33 张 approved 原文摘录卡**（自动生成后逐张核对摘录文本与第 1 页原文逐字匹配再批准，非 LLM 结论）；Web `/library` 支持全文检索、按页阅读详情页以及知识卡 approve/reject/withdraw 表单审核；
  - `symagent distill-verify <outputs.jsonl> --pack data/distill/pack-01 [--strict]` 校验教师模型输出（schema/未核验标记/数值与原 KB 冲突/证据等级夸大/越界措辞）；
  - `distill-select` 候选 145→**331**；`distill-export` 重新导出后证据等级提升为 **25 fulltext / 24 abstract / 1 metadata**（625 个全文分块，150 条蒸馏任务）。
- 真实团队试跑：`symagent team` 用 DeepSeek 跑通 scout→theorist→steward（team run #1），验证了检查点恢复与黑板交接；结论已回写 `ASSUMPTIONS.md`/`ACTIVE_LEDGER.md`/`SYMBOLIC_CARDS.md`/`GRAVEYARD.md`。
- 新增 Web 页面：`/library`（全文库与知识卡）、`/living-memory`（活记忆）、`/team`（团队运行与角色）、`/distill`（蒸馏选材预览）。

### 最新攻击记录速览（节选）

| 算法 | 最佳结果（口径见报告） |
| --- | --- |
| AES-128 | Biclique 全 10 轮，2^126.18 |
| PRESENT-80 | Biclique 全 31 轮，2^79.49；线性 28/31，2^77.4；统计饱和 24/31，2^57 |
| PRESENT-128 | 差分-线性 18/31，2^124；线性 30/31（2026，待核） |
| GIFT-64 | 相关密钥矩形 26/28，2^110.06；线性 19/28，2^127.11 |
| SKINNY-128/384 | 相关 tweakey 矩形 32/56，2^357.37 |
| SIMON128/256 | 线性壳 53/72，2^248 |
| SPECK32/64 | 差分 15/22，2^63.39；48/72、48/96、64/128、96/96、96/144 已补 |
| SM4 | 多线性 25/32，2^125.95（2026）；线性 24/32，相关度 2^-60 |
| CRAFT | 单密钥全 32/32，2^121 时间 / 2^120 存储（2026，首个全轮攻击） |
| Trivium | 立方攻击 845/1152，复杂度 <2^56（2025） |
| Ascon-128 | 条件立方 7/12，2^103.9 |
| SHA-256 | 实用碰撞 38/64，2^54.8；39/64 估计 2^108.8 |
| SM3 | 实用碰撞 23/64，2^54.5（2026） |

> 这些是“文献/索引中的最佳记录”，不是本平台已经复现的结果；`verified` 语义见 `docs/benchmark-curation.md`。

## 3. 快速开始

> 需要 Python 3.10+。项目已在 `D:\毕设相关\symagent` 建好虚拟环境。

```powershell
cd D:\毕设相关\symagent
.\.venv\Scripts\activate

# 安装为可编辑包（只需一次）
pip install -e .

# 1) 初始化数据库并导入知识库
symagent init

# 2) 用官方测试向量校验算法实现
symagent verify

# 3) 一键演示：导入 + 校验 + PRESENT 1..4 轮差分特征搜索
symagent demo

# 4) 启动 Web 面板
symagent web
# 浏览器打开 http://127.0.0.1:8000
# 研究上下文/图谱/记忆/契约：http://127.0.0.1:8000/research
# 文献抽取候选：http://127.0.0.1:8000/candidates
# 评测/评分卡：http://127.0.0.1:8000/eval
# 差分挑战：http://127.0.0.1:8000/games
```

常用命令：

```powershell
symagent status                          # 交接巡检：统计/后端/最近实验/告警
symagent graph --focus cipher:sm4 --depth 2   # 知识图谱邻域/出处链
symagent graph --focus cipher:gift --mermaid  # 导出 Mermaid
symagent gaps --out docs/research-gaps.md     # 缺口雷达：核验/实验/标准/文献
symagent context --cipher sm4 --method differential  # LLM 知识包
symagent memory-sync                     # 从实验/计划提炼研究记忆
symagent memory --cipher sm4             # 查看相关记忆
symagent contract-check 49               # 声明契约/证据覆盖检查
symagent kb-extract --paper eprint-2026-1563 --engine heuristic --apply  # 抽取候选
symagent kb-candidates                   # 查看待核验候选
symagent scorecard --out docs/scorecard.md  # 研究就绪度评分卡
symagent agent-sessions                     # 查看持久化 Agent 会话
symagent agent-show 3                       # 查看消息轨迹
symagent agent-compact 3                    # 压缩旧工具输出
symagent agent --session 3 --goal "继续..." # 恢复会话
symagent agent-eval --suite offline         # Agent 离线评测（无需 Key）
symagent agent-eval --suite live --limit 2  # 真实 LLM 任务（可选）
symagent agent-eval --suite blind            # 仅 oracle 的盲测接口
symagent agent-ablation --repeat 1           # 上下文/记忆/契约消融
symagent game-start --game differential --rounds 4 --threshold -16  # 差分挑战
symagent game-start --game tkr --cipher present --rounds 3 --key-bits 16  # scaled TKR
symagent game-replay <id> --trials 3        # 新 key 独立重放
symagent game-list                          # 查看挑战会话
symagent db-audit                        # 数据库完整性/重复/孤儿/FTS/索引审计
symagent db-audit --fix-indexes --fix-stale --fix-fts --optimize --vacuum
                                          # 安全维护（不删除论文/攻击/计划/证据）
symagent db-backup                       # SQLite 在线备份到 data/backups/
symagent doctor --verify --out docs/validation.md # DB + validate + 实跑测试向量综合体检
symagent doctor --strict                 # warning 也返回非零，适合 CI
symagent paper-add --title "论文标题" --authors "作者" --year 2026 --url "https://..." --ingest
symagent paper-enrich --limit 20          # Crossref 精确标题匹配，dry-run 补 URL/摘要
symagent paper-enrich --limit 20 --apply --ingest
                                          # 写入 enrichment.yaml 并导入
symagent update --limit 10 --ingest      # 自动更新官方源文献草稿
symagent literature-backfill --start-year 2024 --end-year 2026 --prune --ingest
                                          # 回填 2024–2026 文献，去重并导入
symagent coverage --out docs/kb-coverage.md
                                          # 年度/方向覆盖统计与近年缺口
symagent frontier --since 2025-01-01     # 按方向生成最新文献雷达
symagent explore --live --run-pilot 1    # 生成跨方向假设，跑一个 proxy pilot
symagent llm                             # 查看当前 LLM 提供商/模型
symagent llm --test                      # 测试 DeepSeek/OpenAI 等连通性
symagent usage                           # 查看 LLM token 使用统计
symagent agent --autonomous --max-tool-rounds 10  # LLM 自主建模/验证一轮
symagent plans                            # 查看 LLM/人工研究计划
symagent plan-approve <id>                # 审批 LLM 计划
symagent plan-run <id>                    # 执行结构化计划并写证据
symagent plan-scaffold <id>               # 为 needs_model 计划生成模型骨架
symagent plan-fill <id> --run --attempts 2 # LLM 填写骨架并执行/修复（有时间/token 预算）
symagent plan-run-approved --limit 5   # 批量执行已审批计划
symagent evidence-verify --all         # 校验证据文件 sha256/不可变快照/本地签名
symagent evidence-sign --all           # 为历史证据补本地 HMAC 签名
symagent experiments-summary           # 按算法/方法汇总最佳实验
symagent experiments-summary --out docs/experiments-summary.md  # 生成 Markdown 汇总
symagent experiments-repair            # 修复中断后残留的 running 实验
symagent experiment-replay 31          # 按保存的配置重放实验
symagent experiment-reproduce 35       # 重放并对比关键结果，记录复现证据
symagent novelty 37 --since 2022-01-01 # 多源检查重复/新颖性风险
symagent review 49                      # rubric LLM 审稿（只读）
symagent evidence-export               # 导出证据清单 JSON
symagent loop --limit 20 --run-pilots 1 --hybrid  # 自主循环 + DeepSeek 规划
symagent loop --limit 20 --run-pilots 1 --literature  # 先自动更新文献，再生成假设/跑 pilot
symagent loop --limit 5 --run-pilots 0 --no-fallback --run-approved 1 # 执行已审批计划
symagent campaign-start --title "SM4 gap" --goal "寻找未覆盖的 clustering 结构" --steps 3
symagent campaign-run <slug> --autonomous --steps 1 --timeout 120
symagent campaign-observe <slug>       # 只读分析，不执行
symagent campaign-branch <slug> --branches 2  # LLM 生成 best-of-N 分支
symagent campaign-tree <slug>           # 查看计划树/最佳叶子
symagent capabilities                  # 算法/方法/后端/验证器能力矩阵
.\scripts\autonomy_worker.ps1 -Hours 5     # 手动 5 小时 worker（也可 48）
symagent backends                        # 查看外部求解器/平台是否可用
symagent ciphers                         # 列出算法
symagent standards --algorithm SM4       # 查看算法对应的标准/规范
symagent sbox                            # 查看 S 盒 DU/LAT/逆表属性
symagent cipher present                  # 查看一个算法的结构化档案
symagent benchmarks --cipher present     # 查看某算法的最佳攻击基准
symagent method-cards                    # 列出 28 张 A–K 方法卡
symagent method-cards --slug differential --json
python scripts\bench_search.py --repeat 20  # 检索延迟基准（median/p95）
symagent literature-auto --plan                       # 按知识库缺口生成文献检索计划
symagent literature-auto --sources crossref,arxiv,openalex --out docs/literature-auto-report.md
                                                      # 检索 → 分类 → auto.yaml → ingest
symagent teacher-audit --out docs/teacher-kb-gaps.md  # 老师四子库严格覆盖审计
symagent platform-gaps --out docs/platform-gaps.md   # 平台能力/方法覆盖/求解层缺口审计
symagent attack-cost --attack <id>                  # 攻击记录 → Data/Time/Memory 估算
symagent attack-cost --cipher present --probability-log2 -62 --key-bits 80 --block-bits 64 \
  --guessed-key-bits 4 --distinguisher-rounds 14 --key-recovery-rounds 2
symagent distinguisher-eval --cipher present --rounds 1 --method differential \
  --input-diff 0b00000000000000 --output-diff 4000000000000000 --samples 20000
symagent distinguisher-eval --cipher present --rounds 1 --method linear \
  --input-mask 00b0000000000000 --output-mask 2000000000000000 --samples 20000 --record
symagent discover --cipher present --method differential --max-rounds 2 --samples 20000
                                          # 搜索 trail → 独立复核 → fresh-key 统计确认
symagent integral-eval --cipher present --rounds 7 --active-bits 0-15
                                          # 经验积分区分器：跨密钥/基值取平衡位交集
symagent division-search --cipher present --rounds 6 --active-bits 0-15 --bits 0-7
                                          # bit-based division property
symagent impossible-check --cipher present --rounds 3 --search-single-bit
                                          # 搜索/证明不可能差分
symagent search --cipher lea --method differential --rounds 3
                                          # LEA/CHAM/SPARX ARX beam search
symagent hash-diff --algorithm md5 --message 0000000000000000 \
  --diff 0000000000000000 --samples 100 --target 00000000000000000000000000000000
symagent hash-modify --block <128 hex chars> --step 0 --target-b 12345678
                                          # MD5 单步消息修改
symagent key-recovery-plan --cipher present --rounds 4 --recovery-rounds 1 --key-bits 80
                                          # trail → 密钥恢复成本规划
symagent boomerang-search --cipher present --upper-rounds 3 --lower-rounds 3
symagent dl-search --cipher present --differential-rounds 2 --linear-rounds 2
symagent find "PRESENT linear"           # FTS5 全文检索知识库
symagent validate                        # 检查知识库数据质量
symagent kb-report --out docs/kb-report.md  # 字段完整性/维护视图
symagent component-check --out docs/component-check.md  # 组件结构/DDT/LAT
symagent verify --record                 # 校验向量并记录 baseline 实验
symagent paper-abstracts --limit 100 --apply --ingest  # OpenAlex 补缺失摘要
symagent inbox                           # 查看待分类的文献草稿
symagent datasette --port 8001           # Datasette SQL 探索/CSV/facets
symagent export --out data\exports\benchmarks.csv   # 导出 CSV 给 Excel/论文
symagent methods                         # 查看已实现/计划中的搜索方法

# 从 ePrint 检索候选论文（生成草稿，人工分类）
python scripts\search_eprint.py "SM4 linear" --limit 5 --append-draft kb\literature\inbox.yaml
symagent search --cipher present --rounds 4 --timeout 60
symagent search --cipher present --rounds 5 --engine cpsat --timeout 60
symagent search --cipher present --rounds 2 --engine milp --timeout 30
symagent search --cipher present --method linear --rounds 4 --timeout 30
symagent research --cipher gift --max-rounds 4 --timeout 30
symagent research --cipher gift --method linear --max-rounds 7 --timeout 60
symagent research --cipher simon --max-rounds 8 --timeout 30 --engine cpsat
symagent research --cipher sm4 --max-rounds 4 --timeout 60 --engine cpsat
symagent hull --cipher gift --rounds 4 --max-trails 5 --timeout 60
symagent hull --cipher simon --rounds 8 --max-trails 4 --timeout 60
symagent hull --cipher present --rounds 5 --max-trails 20 --same-weight --record
symagent hull --cipher sm4 --rounds 5 --max-trails 4 --same-weight --record
symagent hull --cipher present --method linear --rounds 5 --max-trails 20 --same-weight --endpoint-attempts 5 --record
symagent gpu
symagent sample --cipher gift --rounds 4 --input-diff 0000f60000000000 --output-diff 4400220010000000 --samples 1000000 --record
symagent search --cipher present --rounds 3 --input-diff 0000000000090000 --output-diff 0000400400004004
symagent compare --max-rounds 5 --timeout 30
symagent compare --max-rounds 2 --engines sat,cpsat --timeout 20 --record   # SAT vs CP-SAT 交叉验证
symagent compare --max-rounds 3 --engines sat,cpsat,smt --timeout 30 --record # 三后端交叉验证
symagent compare --max-rounds 3 --engines sat,cpsat,milp --timeout 30
symagent arx --variant SPECK32/64 --rounds 5 --beam 20 --candidates 80
symagent research --cipher present --max-rounds 5 --engine cpsat --timeout 60
symagent experiments                     # 列出实验
symagent experiment 1                    # 查看实验详情
symagent agent --offline                 # 离线研究循环
symagent mcp                             # 启动 MCP stdio server（OpenCode/Codex）
```

## 4. 目录结构

```
symagent/
├─ configs/platform.yaml        # 平台配置（LLM、求解器、Web）
├─ kb/                          # 知识库（YAML 唯一事实源）
│  ├─ ciphers/                  # 算法、组件、测试向量
│  ├─ literature/index.yaml     # 文献与类别 A–K
│  ├─ benchmarks/               # 最佳攻击记录 + candidates.yaml（待核验抽取候选）
│  ├─ code/templates.yaml       # MILP/SAT/CP/智能体参考仓库
│  ├─ terms.yaml                # 中英术语/方法别名（检索扩展）
│  └─ tasks.yaml                # 毕设任务看板
├─ src/symagent/
│  ├─ ciphers/                  # AES/SM4/SPECK/PRESENT 参考实现
│  ├─ analysis/                 # SAT 差分模型、搜索注册表
│  ├─ research/                 # 实验流水线、报告生成、context.py（知识包）
│  ├─ agent/                    # 工具调用智能体（OpenAI-compatible）
│  ├─ graph.py                  # 知识图谱 + 缺口雷达
│  ├─ memory.py                 # 研究记忆
│  ├─ contracts.py              # 声明契约/证据门
│  ├─ kb_extract.py             # 文献结构化抽取候选
│  ├─ scorecard.py              # 研究就绪度评分卡
│  ├─ game.py / game_controller.py  # 安全游戏 client + 独立 controller
│  ├─ ablation.py               # 上下文/记忆/契约消融
│  ├─ web/                      # Flask 面板（/research、/candidates、/eval、/games）
│  ├─ db.py / kb.py / cli.py
├─ data/                        # SQLite、路径 JSON、报告（不提交 git）
├─ workspace/                   # 智能体工作区
├─ tests/                       # 单元测试
└─ docs/                        # 架构、任务分解、论文提纲、参考文献
```

## 5. 自动研究循环

```text
┌────────────┐     ┌────────────┐     ┌────────────┐     ┌────────────┐
│  Planner   │ ──▶ │  Executor  │ ──▶ │  Verifier  │ ──▶ │  Contract  │
│ 知识包/图谱│     │ SAT/MILP   │     │ 独立复核   │     │ 声明/证据门│
└────────────┘     └────────────┘     └────────────┘     └────────────┘
       ▲                                                        │
       │            ┌────────────┐     ┌────────────┐          │
       └────────────│  Memory    │◀────│  Recorder  │◀─────────┘
                    │ 经验/教训  │     │ DB + 报告  │
                    └────────────┘     └────────────┘
```

- **Planner**：读取知识包/图谱/记忆，选择目标轮数与目标函数；
- **Executor**：构建 SAT/MILP/SMT/CP 模型并求解；
- **Verifier**：重新计算 DDT/LAT 概率、pLayer/线性层传播、模加概率，拒绝“求解器说对但其实不对”；
- **Contract**：检查复核/证据/基准/novelty/复现/越界文本，决定能写什么；
- **Recorder**：把配置、模型、路径、概率、耗时、复核结论写入 SQLite，并生成 Markdown 报告；
- **Memory**：从实验/计划/reflection 提炼 result/lesson/decision，供下一轮检索。

详细设计见 [`docs/auto-research.md`](docs/auto-research.md)。

## 5.1 LLM 研究核心（本轮新增）

平台现在把 LLM 的“研究上下文”显式化为五层：

| 层 | 模块 | 作用 |
| --- | --- | --- |
| 知识组织 | `graph.py` | 算法/文献/攻击/标准/实验/计划/假设/能力 + provenance 边；缺口雷达 |
| 方法知识 | `kb/methods/` + `method_cards` | 28 张可执行方法卡：适用条件、复杂度、建模、复核、陷阱、工具、论文 |
| 知识加载 | `research/context.py` | 预算受限知识包：档案、方法卡、已验证基准、缺口、记忆、文献、标准、契约 |
| 统计复核 | `distinguisher.py` | 差分/线性 fresh-key 两半验证；confirmed/candidate/inconclusive；可写入实验/证据 |
| 经验复用 | `memory.py` | 从实验/计划/reflection 提炼 result/lesson/decision |
| 声明边界 | `contracts.py` | 独立复核、证据、基准、novelty、复现、越界文本检查 |
| 知识增长 | `kb_extract.py` | 摘要→攻击记录候选→人工核验，永不自动 verified |
| 评测 | `evals.py` + `scorecard.py` | 离线确定性检查、真实 LLM 只读任务、平台就绪度评分 |

工作流：

```text
用户目标 → get_research_context + get_method_card + get_research_memory
        → campaign/plan → 求解器 → 独立模型复核 → 统计复核（fresh-key）
        → 实验/报告 → contract-check → novelty/review → reflection
        → memory-sync → 下一步
```

详见 [`docs/llm-research-core.md`](docs/llm-research-core.md)、[`docs/knowledge-graph.md`](docs/knowledge-graph.md)、[`docs/research-context.md`](docs/research-context.md)、[`docs/research-memory.md`](docs/research-memory.md)、[`docs/claim-contracts.md`](docs/claim-contracts.md)、[`docs/kb-extraction.md`](docs/kb-extraction.md)。

平台工程评测：`symagent scorecard --out docs/scorecard.md`，当前总分 91.67/100（KB、证据、广度、LLM 核心四维；具体分项见报告）。这是就绪度，不是安全性指标；广度含 vector-verify 基线，证据维度只统计密码分析实验。

## 6. 知识库怎么加

以算法为例，在 `kb/ciphers/` 新建 YAML：

```yaml
cipher:
  slug: my-cipher
  name: MyCipher
  family: block
  structure: SPN
  block_bits: 64
  key_bits: 128
  rounds: 20
  verified: false
  description: "..."
  spec:
    round_function: "..."
variants:
  - {name: MyCipher-128, block_bits: 64, key_bits: 128, rounds: 20}
components:
  - kind: sbox
    name: MyCipher S-box
    spec: {bits: 4, table: [12, 5, 6, 11, 9, 0, 10, 13, 3, 14, 15, 8, 4, 7, 1, 2]}
test_vectors:
  - variant: MyCipher-128
    key_hex: "..."
    plaintext_hex: "..."
    ciphertext_hex: "..."
    source: "..."
    verified: false
```

然后：

```powershell
symagent ingest
symagent verify          # 如果平台有该算法实现，会自动更新 verified
```

基准攻击记录放在 `kb/benchmarks/*.yaml`，文献放在 `kb/literature/index.yaml`。**没有核验的记录必须写 `verified: false` 并在 `notes` 里说明待补。**

## 7. 数据与路径

- 数据库：`data/symagent.sqlite3`
- 路径 JSON：`data/artifacts/<experiment-slug>/round-<r>.json`
- Markdown 报告：`data/reports/<experiment-slug>.md`
- 智能体工作区：`workspace/`
- 原始任务 PDF：`docs/source/智能体对称密码分析与设计领域知识库搭建的基本任务分解.pdf`

C 盘空间紧张，所有运行数据默认都写到项目目录（D 盘）。如需改路径，设置环境变量 `SYMAGENT_DATA` / `SYMAGENT_DB`。

## 8. 配置 LLM 智能体（可选）

复制 `.env.example` 为 `.env`，或在 PowerShell 中设置：

```powershell
$env:SYMAGENT_LLM_BASE_URL="https://api.deepseek.com/v1"
$env:SYMAGENT_LLM_API_KEY="sk-..."
$env:SYMAGENT_LLM_MODEL="deepseek-chat"
symagent agent --goal "先查 PRESENT 的已知差分记录，再决定是否跑 4 轮搜索并写入实验库。"
```

也支持本地 Ollama（`http://127.0.0.1:11434/v1`）或其他 OpenAI-compatible 服务。没有配置 Key 时，`symagent agent` 会自动退化为离线研究循环。

## 9. 参考项目

- **CryptoSMT** — SAT/SMT 对称密码分析框架：<https://github.com/kste/cryptosmt>
- **CLAASP** — 自动生成 MILP/SAT/SMT/CP 模型：<https://github.com/ranea/CLAASP>
- **YAARX** — ARX 差分分析工具箱：<https://github.com/vesselinv/yaarx>
- **Grain of Salt** — 流密码 SAT 建模：<https://github.com/msoos/grain-of-salt>
- **DKG** — 双层知识图谱 + LLM 抽取 + 闭环分析：<https://eprint.iacr.org/2026/2838>
- **MechCrypto** — 任务契约 + 类型化 provenance + 独立验证门：<https://eprint.iacr.org/2026/3050>
- **CryptanalysisBench** — 安全游戏 + 自动验证的 LLM 密码分析基准：<https://arxiv.org/abs/2607.18538>
- **KryptoPilot** — 细粒度知识增强 + 持久 workspace + 成本路由：<https://arxiv.org/abs/2601.09129>
- **Pilot–Sailor** — LLM 提命题/证明计划 + proof assistant 验证门：<https://eprint.iacr.org/2026/1687>
- **AlphaEvolve / PHILOX–THREEFRY** — LLM 进化式区分器发现：<https://eprint.iacr.org/2025/2161>
- **zero / mpt / splitandcancel / Boomerang / Autoguess** — 积分、回旋镖、MitM/猜测基自动化工具
- **Generic key recovery (ePrint 2024/288)** — 区分器到外围密钥恢复的自动拼接与复杂度核算
- **OpenCode / Codex CLI** — 工具调用型编码智能体的交互与沙箱设计参考
- **The AI Scientist / Agent Laboratory** — 自动科研流水线与 human-in-the-loop 设计参考

完整列表见 [`docs/references.md`](docs/references.md)。可改装项目的接入建议见 [`docs/integrations.md`](docs/integrations.md)（Datasette、Zotero MCP、arxiv-mcp-server、CLAASP 等）；同方向平台对比见 [`docs/related-platforms.md`](docs/related-platforms.md)（CryptoSMT、CLAASP、AlphaEvolve、KryptoPilot、CryptanalysisBench）。

## 10. 论文写作策略

- **有结果**：结果章写“在 PRESENT/SPECK 等目标上，平台自动搜索到的差分/线性路径与文献对比”，并明确复核与局限性；
- **无结果**：论文主线写“面向对称密码自动研究的领域知识库与多智能体平台”，章节包括需求分析、架构设计、数据库与知识建模、求解器接口、实验流水线、可视化、工程评测与案例分析。

提纲见 [`docs/thesis-outline.md`](docs/thesis-outline.md)，任务分解见 [`docs/task-plan.md`](docs/task-plan.md)。交接/续作请先读 [`docs/handover.md`](docs/handover.md)。
