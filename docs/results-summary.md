# 可抽取成果与不可声称的结论

> 时间：2026-12。基于当前平台实跑结果与 2025–2026 文献雷达。
> 原则：可以写“平台/复现/比较/失败模式”，不要写“首次攻击/首次发现”，除非逐条核对全文与实验设置。

## 1. 可以直接写成论文成果的内容

| 成果 | 证据 | 可写的结论 |
| --- | --- | --- |
| 知识库 + 实验数据库 | 43 算法、45 标准、301 文献、181 攻击（136 verified）、61 组件、28 S 盒条目、118 测试向量、47 代码模板、114 实验（42 baseline） | 结构化 KB + 实验证据链可支撑自动分析 |
| KB 字段核验/维护 | 175/181 source/year/rounds/model；136 verified；probability 75/181（概率类 74/74）；access_model 59/181；balanced_bits 9/181；4 条 second-preimage；无核验攻击/无组件/无标准/无实验/无能力算法均为 0；算法级缺口雷达为空 | 可写“KB 可作为可审计研究基础设施”；字段覆盖仍不均，`balanced_bits`/`access_model` 仍稀疏 |
| 四后端差分搜索 | SAT/CP-SAT/SMT/MILP 对同一 PRESENT DDT/pLayer 模型 | 同一模型的多编码交叉验证；不同后端可扩展性差异明显 |
| GIFT-64 差分/线性模型 | CP-SAT + DDT/LAT/PermBits 独立复核；差分 1–5 轮、线性 1–7 轮 optimal | 平台可覆盖第二个 SPN 目标，支持跨算法比较 |
| GIFT-64 差分聚类下界 | 固定端点枚举不同权重 trail，输出 best vs lower-bound gap | 可做聚类/ hull 的初步实验，但不等同完整 hull |
| PRESENT 4 轮差分聚类 | best 2^-12, lower 2^-11.66, gap≈0.34 bit | 有可测聚类贡献；仍不是完整 hull/攻击改进 |
| PRESENT 5 轮线性聚类 | best 2^-8, sum_sq 2^-15.68, gap≈0.32 bit | 线性 trail 聚类也有可测贡献 |
| PRESENT 5 轮差分同权重聚类 | best 2^-20, lower 2^-19.0705, gap≈0.9295 bit, 20 trails | 同权重 blocking 方法有效；novelty medium，需核对 2026 clustering 工作 |
| PRESENT 5 轮线性同权重聚类 | 实验 #54，3 个端点扫描取最大 gap，20 trails，sum_sq 2^-15.0856，gap≈0.9144 bit | 比旧 0.323 bit 更强；novelty high/covered，非新攻击 |
| GIFT 4 轮差分/线性聚类 | 差分 2^-11.415；线性 2^-5，均 1 条不同权重 trail | 当前端点下未发现聚类 gap；不能反证无聚类 |
| CP-SAT 扩展到 10 轮 | PRESENT 10 轮 2^-41、20 活跃 S 盒、26.65s | CP-SAT 在此实例上显著优于 SAT/MILP；属于计算/工程结果 |
| 独立复核 | DDT/pLayer、LAT、模加概率 | 求解器输出不能单独作为结论，必须重算 |
| 线性搜索 | PRESENT 5 轮 2^-8 | 平台可统一差分/线性建模与报告 |
| 文献雷达 | 10 个方向、2025+ 文献 | 可复现的“开题前防重复”流程 |
| 官方 API 文献更新 | OpenAlex/Crossref/arXiv/ePrint/GitHub | 不依赖绕过验证的稳定更新链路 |
| 失败模式 | SAT 5/6 轮超时；SMT 5 轮超时；MILP 3 轮只得较差可行解；`compare --record` 写入实验 #55/#56 | 自动密码分析的可扩展性/失败分类可复现 |
| GPU 差分采样 | GIFT-64 位切片 CUDA；3 轮 2^-7.07，4 轮 2^-11.39 | GPU 用于 Monte Carlo 聚类估计，不替代 CP-SAT |
| SIMON 差分特征 | CP-SAT active-AND 权重，8 轮 weight=18（2^-18），结构复核通过 | 平台覆盖 Feistel 目标；这是 reduced-round 特征，不是密钥恢复 |
| SM4 差分特征 | 精确 DDT + 线性层 CP-SAT；4 轮 2^-6，5 轮 2^-12（实验 #49），DDT/L/x4 复核通过 | 平台覆盖 SM4；低轮存在零权重路径，不能写成高轮攻击 |
| SM4 5 轮差分聚类 | best 2^-12，lower 2^-12，gap=0，trail_count=1（实验 #57） | 只找到单 trail，不能写成 hull 概率或新攻击；定位为工具链基线 |
| SIMON 8 轮差分聚类 | best 2^-18，lower 2^-17.5405，gap≈0.4595 bit，4 条不同权重 trail | 平台聚类基线；人工复核 covered（2021/2025 SIMON clustering），不能写新结果 |
| 实验重放与证据快照 | `experiment-replay`、`experiment-reproduce`、`evidence-verify`、`evidence-export`、`data/evidence/` | 每个结果可按配置重跑并对比关键字段；报告/生成代码有不可变哈希，证据可导出清单 |
| 连续自主循环 | `symagent loop --hybrid`、手动 `autonomy_worker.ps1`、fallback 轮换 | 确定性执行 + DeepSeek 规划；executable 有 direct pilot 校验；有界、可停止 |
| LLM 建模智能体 | `agent --autonomous`、`plan-fill`、手动 worker | DeepSeek 在 workspace 写原型/跑小规模验证/提任务；不改 src/；有 token/时间预算 |
| 计划/证据链 | `plans`/`evidence`、`plan-fill`、`plan-run-approved`、`evidence-verify`、`experiment-replay` | spec 校验 → LLM 填写/修复 → 平台执行 → JSON 合同验证 → 不可变证据快照 → 可重放 |
| 跨方向探索器 | Hash↔对称密码迁移矩阵；OpenAlex 风险检查；proxy pilot | 不是自动新颖性证明，而是可审查的假设生成流程 |
| 多源新颖性风险扫描 | ePrint/OpenAlex/Crossref/arXiv/DBLP + 本地 KB；SM4/SIMON 当前为 high，PRESENT hull 为 medium | 当前结果先按复现/基线写；不能声称首次/新颖 |
| LLM+KB research campaign | LLM 生成 2-4 步、平台执行、novelty 扫描、reflection 决定下一步 | 平台从“跑实验”升级为“带记忆的 research director”；partial 不会伪装 done |
| LLM 研究核心（v2） | 知识图谱 686 节点/542 边、知识包、59 条活跃记忆、声明契约、文献抽取 | 可写“面向对称密码的 LLM 研究上下文/记忆/证据门”工程贡献；不声称新攻击 |
| 声明契约检查 | #49 warn（可写复现/基线）、#57 warn（只能写固定端点 hull 下界）、partial/failed 直接 fail | 把“能写什么”变成可执行检查；越界文本是否定感知扫描 |
| 缺口雷达 | 43 算法排序；0 个无核验攻击/无组件/无标准/无实验/无能力、17 个缺概率字段、5 个平台落后同方法公开轮数、1 个近年文献不足 | 可写“可量化的 KB 缺口发现与优先级” |
| 研究就绪度评分卡 | 总分 91.67/100（KB、证据、广度、LLM 核心四维；广度含 baseline） | 可写平台工程评测；必须注明不是安全性指标 |
| 差分挑战游戏 | GIFT-64 4 轮，已知特征 estimate 2^-11.55、Wilson 下界 2^-12.43、阈值 2^-16，won | 可写“安全游戏自动验证最小层”；不等于完整密钥恢复 |
| 上下文消融矩阵 | 10 任务 × 5 模式 × 3 次：baseline 22/30、dump 21/30、pack 27/30、pack+memory 27/30、pack+memory+contract 30/30；dump 平均 30.1k tokens vs pack 18.1k | 可写“契约工具显著提升任务通过率、全表 dump 更贵”；3 次重复 |

## 2. 不能直接声称“新”的结果

- PRESENT 5 轮差分 2^-20、线性 2^-8：经典/教学基线，必须引用原始文献。
- PRESENT 10 轮差分 2^-41：很可能是已有结果的复现；写论文前必须找到原始 10 轮特征或证明没有公开记录。
- GIFT/SKINNY 基础差分 SAT：2026/2999 已系统评估 CNF/SMT 编码。
- 通用 LLM 密码分析基准：CryptanalysisBench、ACTS、MechCrypto 已覆盖。
- SipHash 差分、QARMAv2 积分：2026 已有专门论文。
- “SAT 比 MILP 快”这类泛泛结论：需要限定实例、编码、超时与硬件。

## 3. 适合的论文题目

### 题目 A（最稳）

**面向对称密码自动分析的跨求解器可复现实验平台**

- 贡献：KB、实验库、三后端、独立复核、文献雷达。
- 证据：PRESENT 1–10 轮、线性 5 轮、SAT/CP-SAT/SMT/MILP 对比。
- 不要求新攻击。

### 题目 B

**SAT / CP-SAT / SMT / MILP 在分组密码差分搜索中的可扩展性实证研究**

- 贡献：同一 DDT/pLayer 模型的三编码比较、超时/可行解/最优解分类。
- 风险：2026/2999 已做 CNF/SMT 编码评估，需要强调 CP-SAT/MILP + 独立复核的差异。

### 题目 C

**带文献雷达与证据链的自动密码分析工作流**

- 贡献：每个实验绑定最新文献、模型、求解器、复核、失败原因。
- 适合平台/工程型毕业论文。

### 题目 D（本轮新增，LLM 核心）

**面向对称密码自动研究的 LLM 知识包、研究记忆与声明契约**

- 贡献：知识图谱/缺口雷达、预算受限知识包、研究记忆、声明契约、文献结构化抽取。
- 证据：`docs/research-gaps.md`、`docs/knowledge-graph-snapshot.md`、#49/#57 契约检查、10 条抽取候选（5 条已核验提升 / 5 条已存在重复）。
- 不要求新攻击；重点是“LLM 如何在可复核边界内做研究”。

## 4. 下一步最值得跑的实验

1. **LLM 核心消融**：无包 / 全表 dump / 知识包 / 知识包+记忆 / 知识包+记忆+契约；固定模型、预算、任务集，比较 token、工具轮数、重复实验、契约 fail 率。
2. **补齐 6–10 轮 SAT/MILP 的失败记录**（即使超时也要入库）。
3. **GIFT-64 单轮/多轮 CP-SAT 模型**：只作为跨后端比较，不声称新攻击。
4. **CryptanalysisBench 安全游戏接入**：复用基准，不重复造 LLM 评测。
5. **差分/线性聚类**：先读 2026/2973、2026/3079，再做可复现实验，不要直接声称新理论。
6. **固定输入/输出差分的已知路径复现**：用 `--input-diff/--output-diff` 验证文献路径。

## 5. 写作时的固定表述

- “本文平台复现/比较了……”
- “在本文实例与超时设置下……”
- “该结果与文献 X 的 Y 表一致/不一致……”
- “未发现公开记录”只能写成“据当前检索未发现”，不能写成“首次”。

避免：

- “首次提出”
- “首次攻破”
- “最优”而没有求解器证明或文献对照
- 把 `feasible` 写成 `optimal`
- 把差分特征概率写成完整密钥恢复复杂度
