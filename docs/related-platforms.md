# 相关工作：自动密码分析与自动研究平台

> 目的：给论文“相关工作”和平台定位提供依据；同时判断哪些项目可以改装进 SymAgent。
>
> 2026-12 更新：平台已新增方法卡、统计区分器复核、老师四子库审计；最新规模与路线见 `docs/platform-optimization-2026-12.md`。

## 1. 自动密码分析工具/库

| 项目 | 类型 | 核心能力 | 与 SymAgent 的关系 |
| --- | --- | --- | --- |
| **CryptoSMT** | SAT/SMT 库 | 差分/线性最优路径、概率估计、Hash 原像、密钥搜索 | 可作为 `analysis` 层外部求解后端；平台已有条目 |
| **CLAASP** | 自动化分析库 | 从 DAG 描述生成评估代码、统计测试、SAT/SMT/CP/MILP 模型、代数性质、神经区分器 | 最完整的“模型生成”参考；GPLv3 + SageMath，建议独立环境 |
| **YAARX** | ARX 工具 | 模加差分概率、Lipmaa-Moriai、路径搜索 | 补 SPECK/SIMON/LEA 的 ARX 分析 |
| **Grain of Salt** | 流密码 SAT | Grain/Trivium 等 SAT 实例生成 | 补流密码分析模块 |
| **zeroPlusPlus / zeroplus** | CP/SAT 工具 | 积分、不可能差分、零相关区分器与 partial-sum 密钥恢复 | 与 ePrint 2023/1701 配套；可做 CP 后端 |
| **SAND-Trail-Search** | 轨迹搜索 | 差分/线性轨迹自动搜索框架 | 可做轨迹搜索后端 |
| **SAT/MILP 生态** | 求解器 | CryptoMiniSat、CaDiCaL、Kissat、Gurobi、SCIP、OR-Tools | 平台已用 PySAT + OR-Tools CP-SAT；MILP 待接 |

**共同点**：它们强在“建模/求解”，弱在“知识管理、实验记录、独立复核、跨方法比较”。SymAgent 的差异点是后者。

## 2. LLM / 自动研究平台

| 项目/成果 | 类型 | 关键点 | 可借鉴 |
| --- | --- | --- | --- |
| **AlphaEvolve + ePrint 2025/2161** | LLM 进化式编码智能体 | 首次用 LLM 自动发现 PHILOX/THREEFRY 的复杂区分器 | “生成程序 → 评分 → 进化”的循环；可做区分器搜索 |
| **KryptoPilot** (arXiv 2601.09129) | 知识增强 LLM 智能体 | 开放世界、知识增强的密码利用智能体 | 知识检索 + 工具调用 + 规划；与本平台最接近 |
| **CryptanalysisBench** (NeurIPS 2026) | LLM 密码分析基准 | 形式化安全游戏（TKR/IND-CPA）、Harbor 任务、agent trace | 用安全游戏评测智能体；可做平台评测外部基准 |
| **DKG** (ePrint 2026/2838) | 双层知识图谱 + LLM 智能体 | 配置组件层 + 诊断策略层；LLM 三步抽取；闭环密钥恢复 | 本平台 `graph.py`/`context.py`/`kb_extract.py` 的直接参考 |
| **MechCrypto** (ePrint 2026/3050) | 持久图结构 + 密码分析 agent | 任务契约、类型化 provenance、自适应知识包、独立验证门 | 本平台 `contracts.py`/`memory.py`/`campaign` 的直接参考 |
| **ACTS** (arXiv 2609.26893) | LLM 密码识别基准 | 盲测条件下识别算法 | 辅助评测“模型是否真懂算法” |
| **The AI Scientist** | 自动科研流水线 | 想法 → 实验 → 写作 → 评审 | 研究循环、报告生成、自动评审 |
| **Agent Laboratory** | 三阶段科研助手 | 文献 → 实验 → 报告，human-in-the-loop | 角色分工、可复现实验记录 |
| **OpenCode / Codex CLI** | 编码智能体运行时 | 工具调用、工作区、事件日志 | 本平台的 Agent/MCP 交互参考 |

## 3. 与 SymAgent 的定位对比

| 维度 | CryptoSMT/CLAASP | AlphaEvolve/KryptoPilot | CryptanalysisBench | SymAgent |
| --- | --- | --- | --- | --- |
| 知识库 | 无/弱 | 有检索，但非结构化 | 任务内嵌 | **结构化四大子库 + 标准库 + 术语别名** |
| 知识图谱 | 无 | 部分（DKG 双层图） | 任务图 | **typed graph + provenance + 缺口雷达** |
| LLM 上下文 | 无 | 有检索 | 任务 prompt | **预算受限知识包（带 verified/出处）** |
| 研究记忆 | 无 | 部分（persistent workspace） | trace | **result/lesson/decision + 检索** |
| 声明契约 | 无 | 无 | 游戏胜利条件 | **证据覆盖 + 越界文本检查** |
| 算法参数 | 需手工输入/脚本 | 依赖环境 | 任务内置 | **42 个算法档案 + 测试向量** |
| 求解器 | 强 | 强（LLM 生成程序） | 安全游戏 | SAT/CP-SAT/SMT/MILP + ARX 基线；精确模型待补 |
| 实验记录 | 无 | 部分 | Harbor trace | **SQLite 实验/运行/结果/事件/证据** |
| 复核 | 部分 | 依赖评分器 | 游戏验证 | **DDT/pLayer/模加概率独立复核** |
| 智能体 | 无 | 有 | 有 | 有（工具调用 + campaign + contract/memory） |
| 标准/规范 | 无 | 无 | 无 | **44 条标准/规范** |
| 开源 | 是 | 部分/否 | 是（MIT） | 是（本项目） |

## 4. 最值得“改装”的三条路线

### 4.1 CryptanalysisBench 的安全游戏框架

- 它用 FastAPI 游戏控制器 + Harbor 任务，把“攻击是否成功”变成可自动验证的游戏。
- 可借鉴：给 SymAgent 增加 `security_game` 层，把“区分器/密钥恢复”包装成 TKR/IND-CPA 等游戏；
- 收益：智能体输出不再只是“路径”，而是“能否稳定赢游戏”的可验证结果。

### 4.2 KryptoPilot 的知识增强 + 工具调用

- 它的“开放世界知识增强”与本平台 KB 思路一致；
- 可借鉴：把 `search_kb`、`get_cipher`、`get_standard`、`run_experiment` 作为工具暴露给 LLM；
- 本平台已有 MCP，可把 KryptoPilot 作为对照/外部智能体接入。

### 4.3 AlphaEvolve 的“生成-评分-进化”循环

- ePrint 2025/2161 用 LLM 生成程序，按区分器质量评分，迭代进化；
- 可借鉴：在 `analysis` 层加一个 `evolve` 模式：
  1. LLM 生成候选区分器/建模代码；
  2. 平台执行并计算概率/偏置；
  3. 评分回传，保留最优；
  4. 落库并复核。
- 注意：必须保留独立复核，避免 LLM 自评。

## 5. 本平台的差异化

1. **结构化知识库**：不是 RAG 一堆 PDF，而是算法/标准/攻击/代码四类结构化表；
2. **可复核实验**：每条结果有 DDT/pLayer/模加概率复核、运行 JSON、事件日志；
3. **可比较基准**：136 条攻击记录、统一 2^x 复杂度口径；
4. **标准库**：44 条 FIPS/GB/ISO/RFC/设计规范，回答“算法由什么定义”；
5. **可扩展求解器**：SAT + CP-SAT 已跑通，MILP/ARX 精确模型有明确适配点；
6. **MCP/Agent 友好**：可被 OpenCode/Codex/KryptoPilot 类智能体直接调用。

## 6. 结论

这个方向已经有成熟的“求解器工具”（CryptoSMT/CLAASP/YAARX/zeroPlusPlus）和正在出现的“LLM 自动密码分析”成果（AlphaEvolve、KryptoPilot、CryptanalysisBench）。SymAgent 不应该重复造求解器，而应该做**领域知识库 + 实验数据库 + 复核层 + 智能体编排**，把现有工具串起来。下一阶段最值得接的是 CryptanalysisBench 的安全游戏和 AlphaEvolve 式的生成-评分循环。
