# 2026 相关开源项目与论文借鉴

> 目的：看别人怎么把“自动搜索 + LLM + 可复现证据”做成系统，再决定 SymAgent 该补什么。
> 检索时间：2026-12。星数为检索时约值，会变化。

## 1. 自动密码分析工具

### CLAASP

- GitHub: https://github.com/Crypto-TII/claasp
- 约 81 stars；SageMath/Python；SAT/SMT/MILP/CP 多后端。
- 关键经验：
  - 把 **primitive / component / model / solver / report** 分层；
  - 一个算法支持多个求解器，结果可以交叉检查；
  - 有 fully-automatic 入口和大量测试；
  - Docker 化，依赖 SageMath 这种重环境。

对 SymAgent 的启发：我们的 `analysis/` 目前是按算法分文件，缺少统一的模型/后端元数据；后续可以把 `registry.py` 升级成“能力矩阵 + 模型 + 验证器”注册表。

### CryptoSMT

- GitHub: https://github.com/kste/cryptosmt
- 约 110 stars；SAT/SMT；PRESENT、SIMON、SPECK 等。
- 关键经验：
  - 先找最优单 trail，再做 differential effect / clustering；
  - 参数化轮数、输入/输出差分、求解器；
  - 结果输出适合论文表格。

对 SymAgent 的启发：我们的 hull 枚举思路与它一致；下一步应补“同权重多 trail”枚举，而不只 distinct-weight。

### CASCADA

- GitHub: https://github.com/ranea/CASCADA
- 基于 bit-vector SMT，面向 ARX 区分器。
- 关键经验：
  - ARX 用 SMT bit-vector 建模更自然；
  - 明确区分 **characteristic** 和 **differential**；
  - 支持多种攻击类型（differential/linear/...）。

对 SymAgent 的启发：我们的 SPECK/SIMON 主要靠 CP-SAT 或启发式；若要更强 ARX 结果，应补 SMT/bit-vector 后端。

### Open-CP / OCP

- GitHub: https://github.com/Open-CP/OCP
- 约 21 stars；Python；variables/operators/primitives/attacks/solving/implementations/visualizations。
- 关键经验：
  - 攻击模块和算法模块解耦；
  - 自动生成 C/Python/Verilog 实现；
  - 可视化 distinguisher 和 attack。

对 SymAgent 的启发：我们的 workspace 原型是“LLM 写代码”，但缺少可复用的 operator 库；可以借鉴 operator 抽象，减少每个算法重复建模。

## 2. AI 科研智能体

### AI Scientist v2

- GitHub: https://github.com/SakanaAI/AI-Scientist-v2
- 约 7.6k stars；agentic tree search + experiment manager。
- 关键经验：
  - 不只是线性 plan，而是 **树搜索**：多个候选实验，按结果扩展/剪枝；
  - experiment manager 负责预算和失败恢复；
  - 明确提示“可能生成危险代码”，要求沙箱。

对 SymAgent 的启发：我们的 campaign 还是线性步骤；下一步应允许一个步骤产生多个分支，并根据 novelty/结果选择继续。

### Agent Laboratory

- GitHub: https://github.com/SamuelSchmidgall/AgentLaboratory
- 约 6k stars；literature review → experimentation → report writing。
- 关键经验：
  - 专门角色：文献、规划、实验、写作；
  - 人类是 pilot，保留关键决策；
  - AgentRxiv 让 agent 检索/上传/复用研究结果。

对 SymAgent 的启发：
- 我们已有 planner/executor/reflection，但缺少 **reviewer/writer** 角色；
- campaign 的 YAML 记忆可以进一步做成可检索的“研究记忆”。

### PaperBench / PaperBench Code-Dev

- GitHub: https://github.com/openai/frontier-evals/tree/main/project/paperbench
- 关键经验：
  - 用 rubric 分解“复现论文”的要求；
  - 在干净容器里重新执行提交；
  - LLM judge 按 rubric 打分，而不是看代码像不像。

对 SymAgent 的启发：
- 我们的 evidence/reproduction 已经有基础；
- 应加 **rubric-based LLM reviewer**，把 soundness/reproducibility/novelty/claim boundary 显式打分。

### KryptoPilot

- arXiv: https://arxiv.org/abs/2601.09129
- 关键经验：
  - 细粒度外部知识比“泛泛的推理”更重要；
  - persistent workspace 复用知识；
  - governance subsystem：行为约束 + cost-aware model routing。

对 SymAgent 的启发：
- campaign prompt 应给论文摘要/攻击记录，而不是只给标题；
- 需要 token/时间预算与行为约束（我们已有部分）。

### DescryptTool

- 论文：https://doi.org/10.1080/01611194.2026.2693460
- 关键经验：
  - 明确分离 **Observer**（只读分析、建议）和 **Orchestrator**（有权限执行）；
  - SQLite 持久记忆、日志、随机种子；
  - 承认 stochastic solver 不可 bit-reproducible，必须记录 seed；
  - LLM 建议可能错，需专家验证。

对 SymAgent 的启发：
- campaign 应增加只读 `observe`，不要每次观察都执行；
- 所有随机采样记录 seed；
- LLM 结论必须经过 novelty/manual review。

### CryptanalysisBench

- arXiv: https://arxiv.org/abs/2607.18538
- 191 个任务，分 tier；自动验证；包含 LLM 产生的新攻击案例。
- 关键经验：
  - 任务需要 **自动 verifier**，不是人工看答案；
  - 分“已知破解 / 无已知破解 / 生产级”三级；
  - 允许 LLM 提出新攻击，但必须有可验证证据。

对 SymAgent 的启发：
- 我们的 experiment/evidence 是 verifier 基础；
- 应把“已知/未知/挑战”分层，避免把复现当创新。

### DKG（ePrint 2026/2838）

- 论文：<https://eprint.iacr.org/2026/2838>
- 双层知识图谱（配置组件层 + 诊断策略层）+ LLM 三步抽取（Locate & Rewrite、Triple Extraction、Knowledge Fusion）+ 闭环攻击。
- 166 篇文档 → 1,334 实体 / 1,813 关系；8 个数据集上 97.5% 端到端密钥恢复，显著高于 ReAct-RAG 的 68.8%。
- 关键经验：
  - 领域知识必须**显式组织**，而不是只做文本 RAG；
  - 图谱可以由 LLM 从文档抽取，但需要 schema 和融合；
  - 运行时有检索到的知识驱动闭环。

对 SymAgent 的启发：
- 新增 `graph.py`（typed nodes/edges + gap radar）和 `kb_extract.py`（摘要→候选记录）；
- SymAgent 不做侧信道，图谱聚焦“算法/文献/攻击/标准/实验/证据”；
- 抽取结果必须人工核验，不能自动 `verified`。

### MechCrypto（ePrint 2026/3050）

- 论文：<https://eprint.iacr.org/2026/3050>
- 面向 NGCC 第一轮 119 个候选的密码分析 agent；持久图结构、显式任务契约、类型化跨工件 provenance、自适应知识包、独立验证门。
- 关键经验：
  - **task contract** 比“让模型自由发挥”更能防止越界；
  - 证据门要同时检查 soundness 和 contract coverage；
  - 知识包按任务动态加载，而不是固定 system prompt。

对 SymAgent 的启发：
- 新增 `research/context.py`、`contracts.py`；
- `campaign.run_step` 自动跑契约检查并进入 reflection；
- 这是本轮“LLM 研究核心”最主要的两个借鉴点。

### Pilot–Sailor（ePrint 2026/1687）

- 论文：<https://eprint.iacr.org/2026/1687>
- 关键经验：
  - Pilot 负责提出中间命题与证明计划，Sailor 尝试形式证明；
  - proof assistant 只把“已检查声明”加入已验证上下文；
  - 在布尔函数与对称密码的 14 个数学案例上产出新结果。
- 对 SymAgent 的启发：为“零相关/不可能差分/证明型结论”增加形式化验证门；LLM 可以提出命题，但不能自己宣布证明通过。

### AlphaEvolve 与 PHILOX/THREEFRY（ePrint 2025/2161）

- 论文：<https://eprint.iacr.org/2025/2161>
- 关键经验：
  - 用 LLM 进化式编码智能体自动搜索复杂区分器；
  - 候选程序需要可执行评分器，而不是 LLM 自评；
  - 与人工分析结合，仍保留密码学解释。
- 对 SymAgent 的启发：在 `analysis/` 增加“候选区分器程序 → 统计评分 → 保留/变异”的循环；评分器直接复用 `distinguisher-eval`。

### Do LLMs Make Neural Distinguishers Wise?（arXiv 2606.10692）

- 论文：<https://arxiv.org/abs/2606.10692>
- 关键经验：
  - 神经区分器必须用未见密钥/样本复测；
  - 训练集/测试集共享密钥或数据会导致“虚假区分”；
  - 与经典 DDT 区分器对比，而不是只看准确率。
- 对 SymAgent 的启发：统计复核的 fresh-key 两半验证是神经区分器的必要门；未来接 PyTorch 时沿用同一评分器。

### Benchmarking LLMs for Cryptanalysis（arXiv 2505.24621）

- 论文：<https://arxiv.org/abs/2505.24621>
- 关键经验：
  - 用多领域明文/密文对评估解密准确率、语义理解与失配泛化；
  - 与形式化安全游戏互补。
- 对 SymAgent 的启发：agent eval 除“能否跑工具”外，还应测“是否理解算法/攻击模型”；可加入轻量概念题与盲测。

## 3. 对 SymAgent 的具体改造

本轮已做：

1. **知识图谱 + 缺口雷达**：`graph.py`，`symagent graph/gaps`，Web `/research`，agent `get_knowledge_graph`；
2. **自适应知识包**：`research/context.py`，预算受限、带 provenance/契约，agent/campaign 自动使用；
3. **研究记忆**：`memory.py`，从实验/计划/reflection 提炼 result/lesson/decision；
4. **声明契约**：`contracts.py`，检查复核/证据/基准/novelty/复现/越界文本，campaign 自动调用；
5. **文献结构化抽取**：`kb_extract.py`，LLM/保守正则 → `candidates.yaml` → 人工核验；
6. **中英术语检索**：`kb/terms.yaml` + `kb.search` 别名扩展，中文“差分/聚类/密钥恢复”可召回英文文献。

本轮追加（2026-12-12）：

7. **方法卡**：19 张 A–K 方法卡，接入 FTS/context/agent/Web；
8. **统计区分器复核**：`distinguisher-eval`，fresh-key 两半验证，可写入实验/证据；
9. **老师四子库严格审计**：`teacher-audit` + `docs/teacher-kb-gaps.md`。

仍待做：

1. **完整安全游戏**：TKR/IND-CPA/CCA/forgery 的自动 verifier（CryptanalysisBench 风格）；
2. **AlphaEvolve 式 evolve**：生成候选区分器程序 → 评分 → 保留最优；
3. **全文抽取**：从摘要级升级到 PDF 分段/多跳抽取；
4. **ARX 精确 SAT/MILP** 与 **MILP 凸包**；
5. **自动密钥恢复复杂度核算**；
6. **多智能体角色分工**（literature scout / critic / writer）与预算路由。

## 4. 不直接照搬的地方

- CLAASP 依赖 SageMath，SymAgent 保持纯 Python + OR-Tools，降低部署成本；
- AI Scientist 的全自动论文写作不适合当前毕业设计阶段，先做“可验证研究步骤”；
- PaperBench 的容器评分很重，先用轻量 rubric + evidence；
- KryptoPilot 的开放世界知识抓取需要严格防注入，SymAgent 仍以官方 API/KB 为主。
