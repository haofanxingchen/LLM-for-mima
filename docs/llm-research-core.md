# LLM 研究核心：从“会调用工具”到“可审计的自主科研”

> 这一轮改造的主线：把 LLM 从“会调几个工具的聊天框”提升为**有知识、有记忆、有边界、可评测**的研究核心。
> 相关模块：`graph.py`、`research/context.py`、`memory.py`、`contracts.py`、`kb_extract.py`
> 对外入口：CLI / Web `/research` / MCP / agent tools / campaign

## 1. 总体结构

```text
                    ┌────────────────────────────────────────────┐
                    │              LLM Research Core             │
                    │  planner / campaign director / reviewer    │
                    └───────────────┬────────────────────────────┘
                                    │ tools
        ┌───────────────────────────┼────────────────────────────┐
        │                           │                            │
┌───────▼────────┐        ┌─────────▼─────────┐        ┌─────────▼─────────┐
│ Knowledge Pack │        │ Knowledge Graph   │        │ Research Memory   │
│ context.py     │        │ graph.py          │        │ memory.py         │
│ 预算/优先级    │        │ 节点/边/出处      │        │ result/lesson     │
└───────┬────────┘        └─────────┬─────────┘        └─────────┬─────────┘
        │                           │                            │
        └───────────────┬───────────┴──────────────┬─────────────┘
                        │                          │
                ┌───────▼────────┐        ┌────────▼────────┐
                │ Planner/Executor│        │ Claim Contract  │
                │ plans/campaign  │        │ contracts.py    │
                │ SAT/CP/SMT/MILP │        │ evidence gate   │
                └───────┬────────┘        └────────┬────────┘
                        │                          │
                ┌───────▼──────────────────────────▼────────┐
                │ Experiment / Evidence / Novelty / Review  │
                │ SQLite + artifacts + HMAC evidence        │
                └───────────────────────────────────────────┘
```

## 2. 六个能力，对应六个模块

| 能力 | 模块 | 解决的问题 | 论文可写的点 |
| --- | --- | --- | --- |
| 知识组织 | `graph.py` | 四张表之间没有显式关系 | 领域知识图谱、出处链、缺口雷达 |
| 知识加载 | `research/context.py` | prompt 太长/无优先级 | 预算受限知识包、结构化检索 |
| 经验复用 | `memory.py` | 重复失败/重复配置 | 研究记忆、结果/教训/决策 |
| 声明边界 | `contracts.py` | 把复现写成新攻击 | 声明契约、证据覆盖门 |
| 知识增长 | `kb_extract.py` | 人工录入慢 | LLM 辅助结构化抽取 + 人工核验 |
| 自动验证 | `game.py` | 结果停留在离线特征 | GIFT-64 hidden-key 差分挑战 + Wilson 统计验证 |
| 自主编排 | `campaign.py` + `agent/` | 线性步骤、无反思 | 计划→执行→契约→反思→记忆 |

## 3. 一次研究的完整轨迹

```text
用户目标
  → agent 先调 get_research_context
       → 算法档案 + 已核验基准 + 缺口 + 历史记忆 + 文献 + 契约
  → 选择 direct pilot / 创建 plan
  → 平台执行 SAT/CP-SAT/SMT/MILP/ARX
  → 独立复核（DDT/LAT/模加/线性层）
  → 写 experiments/runs/results/artifacts/report
  → contract-check
       → status/verification/evidence/benchmark/novelty/reproduction/文本扫描
  → novelty.scan + review.review_experiment（可选）
  → campaign reflection
  → memory.sync_experiments + record_campaign_decision
  → 下一步（continue/stop/needs_human）
```

关键点：**LLM 不直接改 `src/`，也不直接写 `verified`**；所有执行都走 plans/workspace/evidence，所有数值都来自求解器 + 独立复核。

## 4. 为什么这是“LLM 为核心”而不是“LLM 当装饰”

1. **LLM 决定研究问题**：campaign director 读知识包/缺口/记忆，提出 2–4 个可执行步骤；
2. **LLM 决定工具组合**：context/graph/memory/experiment/hull/sample/plan；
3. **LLM 读结果做反思**：contract fail、partial、novelty high 都会改变下一步；
4. **LLM 写知识**：`kb-extract` 把论文摘要变成候选记录，但必须人工核验；
5. **LLM 受边界约束**：契约、证据、能力矩阵、预算、审批，防止“自证正确”。

## 5. 与同方向工作的关系

| 工作 | 核心思想 | 本平台对应 |
| --- | --- | --- |
| DKG（ePrint 2026/2838） | 双层知识图谱 + LLM 抽取 + 闭环攻击 | `graph.py` + `kb_extract.py`；当前是分组密码/轻量级方向，不是侧信道 |
| MechCrypto（ePrint 2026/3050） | 持久图结构、任务契约、跨工件 provenance、独立验证门 | `contracts.py` + `graph.py` + evidence |
| CryptanalysisBench（NeurIPS 2026） | 安全游戏、自动验证、tier 分层 | 平台的独立复核 + benchmark/novelty 分层；未实现完整安全游戏 |
| KryptoPilot（arXiv 2601.09129） | 知识增强、持久 workspace、cost-aware routing | `context.py` + `memory.py` + LLM usage/budget |
| AlphaEvolve + ePrint 2025/2161 | 生成-评分-进化发现区分器 | 未实现 evolve 循环；当前先做可复核的单步搜索 |
| AI Scientist v2 / Agent Laboratory | 树搜索、角色分工、实验管理 | campaign best-of-N / reflection；未做自动写论文 |

**差异化**：SymAgent 不重复造求解器，而是做“结构化 KB + 实验库 + 复核 + 契约 + 记忆”的领域研究基础设施。

## 6. 论文实验设计建议

### 6.1 研究问题

- RQ1：知识包/图谱/记忆能否减少 LLM 的无效工具调用和重复实验？
- RQ2：声明契约能否降低越界声明（首次/新颖/密钥恢复）？
- RQ3：LLM 辅助抽取能否提高 KB 覆盖率，同时保持 `verified` 语义？
- RQ4：这套核心在 PRESENT/GIFT/SM4/SIMON/SPECK 上能否稳定产出可复核结果？

### 6.2 评分卡

`symagent scorecard --out docs/scorecard.md` 把指标压成四个维度：

| 维度 | 权重 | 当前 | 组成 |
| --- | ---: | ---: | --- |
| KB | 40% | 68.09 | 向量验证/标准覆盖/核验攻击/能力覆盖 |
| 证据 | 30% | 73.21 | bundle/复核/复现/契约 |
| 广度 | 20% | 47.62 | 有实验算法比例/方法覆盖 |
| LLM 核心 | 10% | 100 | 记忆/知识包/novelty/review |

总分 91.74/100（2026-12-11）。这是工程就绪度，不是安全性或攻击能力指标；广度含 vector-verify baseline，分数上升不代表攻击更强。

### 6.2.1 Agent 评测

`symagent agent-eval` 分两层：

- `offline`：8 个确定性检查（知识包/图谱/记忆/契约/计划/抽取/检索/评分卡），无需 LLM；
- `live`：4 个真实 LLM 只读任务（SM4 知识包、契约检查、GIFT 计划、文献抽取），每个任务使用独立内存 DB，不污染实验库。

当前结果：

```text
offline: 8/8 pass, 100.0, ~0.8s
live:    4/4 pass, 100.0, ~26s（DeepSeek deepseek-chat）
blind:   1/1 pass, 100.0, ~18s（仅游戏 oracle）
all:     13/13 pass, 100.0, ~50s
```

live 评测还暴露并修复了两个真实平台 bug：`research + hull kind` 计划会被错误执行成单特征；`linear_hull` 计划中的 `method=linear-hull` 被校验器误拒。详见 `docs/agent-evaluation.md`。

### 6.2.2 上下文消融

`symagent agent-ablation` 固定模型/任务/预算，只改变初始上下文和工具：

| 模式 | pass（10 任务 × 3 次） | 平均 tokens | 初始字符 |
| --- | ---: | ---: | ---: |
| baseline | 22/30 | 19886 | 70 |
| dump | 21/30 | 30132 | 14086 |
| pack | 27/30 | 18126 | 5198 |
| pack_memory | 27/30 | 18594 | 5370 |
| pack_memory_contract | **30/30** | 20620 | 5444 |

观察：全表 dump 初始上下文约 2.7× 知识包，平均 tokens 最高且计划任务易超预算；契约工具是契约任务的决定性差异；`pack_memory_contract` 30/30。详见 `docs/agent-ablation.md`、`docs/agent-ablation-full3.md`。

### 6.3 指标

| 指标 | 定义 | 数据来源 |
| --- | --- | --- |
| 任务成功率 | 完成目标轮数 + 独立复核通过 | experiments |
| 契约通过率 | `pass+warn` / 总实验；fail 原因分布 | `claim_contract_check` |
| 越界声明率 | 人工标注报告中的未支持声明 / 总声明 | 人工 rubric |
| 重复实验率 | 同 cipher/method/rounds/config 的重复次数 | experiments |
| 工具效率 | tool calls、tokens、wall-clock / 任务 | events/llm_usage |
| 知识覆盖率 | 有 verified 攻击/标准/实验的算法比例 | graph/gaps |
| 抽取准确率 | 候选经人工核对后的 precision | candidates + 人工 |
| 复现率 | reproduction_check ok / 抽样实验 | evidence |

### 6.4 消融

固定模型（DeepSeek/GLM/Claude 任一）、温度、预算、任务集：

1. **无上下文包**：只给系统 prompt + 目标；
2. **全表 dump**：把 KB 相关表直接拼进 prompt；
3. **上下文包**：本模块；
4. **上下文包 + 记忆**；
5. **上下文包 + 记忆 + 契约**。

比较 token、工具轮数、事实错误、重复实验、契约 fail 率。预期：3 明显优于 1/2；4 减少重复；5 降低越界声明但可能增加一次检查调用。

### 6.5 案例

- 成功：SM4 5 轮差分（#49），契约 warn，允许写“复现/基线”；
- 边界：SM4 5 轮 hull（#57），只能写“固定端点下界”，不能写完整 hull；
- 失败：campaign #12 预算截断，reflection 正确识别并提诊断 #15；
- 抽取：`eprint-2026-1563` 的 4 轮 AES 线性候选，以及 `eprint-2026-2107`/`3041` 的 9 条 SHA-3 碰撞/近碰撞候选；人工核对后才可入库。

## 7. 当前边界（答辩要主动说）

1. 没有完整安全游戏（TKR/IND-CPA）验证，只有区分器/特征级复核；
2. 没有自动密钥恢复复杂度核算；
3. 图谱的文献→算法边仍稀疏（164 个孤立文献节点）；
4. 上下文包是词法检索，不是向量 RAG；
5. 记忆/契约的置信度是启发式，不是统计保证；
6. LLM 抽取只做摘要级候选，未读全文；
7. 没有多用户权限/第三方时间戳；
8. 没有自动 evolve/beam search 发现新区分器。

这些边界本身就是“未来工作”，也避免把平台能力说过头。

## 8. 复现命令

```powershell
symagent init
symagent verify
symagent graph --out docs/knowledge-graph-snapshot.md
symagent gaps --out docs/research-gaps.md
symagent memory-sync
symagent context --cipher sm4 --method differential --out data/contexts/sm4-differential.md
symagent contract-check 49
symagent contract-check 57 --record
symagent kb-extract --paper eprint-2026-1563 --engine heuristic --apply
symagent kb-candidates
symagent web   # /research 页面
```

## 9. 参考

- DKG: <https://eprint.iacr.org/2026/2838>
- MechCrypto: <https://eprint.iacr.org/2026/3050>
- CryptanalysisBench: <https://arxiv.org/abs/2607.18538>
- KryptoPilot: <https://arxiv.org/abs/2601.09129>
- AlphaEvolve / PHILOX-THREEFRY: <https://eprint.iacr.org/2025/2161>
- AI Scientist v2: <https://github.com/SakanaAI/AI-Scientist-v2>
- Agent Laboratory: <https://github.com/SamuelSchmidgall/AgentLaboratory>
- PaperBench: <https://github.com/openai/frontier-evals/tree/main/project/paperbench>
