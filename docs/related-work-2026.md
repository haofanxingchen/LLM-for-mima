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

## 3. 对 SymAgent 的具体改造

优先做：

1. **LLM reviewer（rubric）**：对实验给 soundness/reproducibility/novelty/claim boundary 评分，写 `llm_review` 证据。
2. **Campaign Observer**：只读分析当前 campaign，不执行；与 Orchestrator/`campaign-run` 分离。
3. **同权重多 trail 枚举**：借鉴 CryptoSMT，补 hull 的 blocking clause。
4. **SMT/bit-vector 后端**：借鉴 CASCADA，为 ARX 增加 cvc5/Z3 适配。
5. **论文摘要级 RAG**：campaign context 不只看标题，加入 abstract/结论段。
6. **Budget/seed 记录**：所有随机实验记录 seed 和总预算。

## 4. 不直接照搬的地方

- CLAASP 依赖 SageMath，SymAgent 保持纯 Python + OR-Tools，降低部署成本；
- AI Scientist 的全自动论文写作不适合当前毕业设计阶段，先做“可验证研究步骤”；
- PaperBench 的容器评分很重，先用轻量 rubric + evidence；
- KryptoPilot 的开放世界知识抓取需要严格防注入，SymAgent 仍以官方 API/KB 为主。
