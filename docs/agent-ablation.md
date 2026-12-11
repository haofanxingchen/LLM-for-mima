# Agent 研究核心消融

> 代码：`src/symagent/ablation.py`
> 命令：`symagent agent-ablation`
> 结果：`docs/agent-ablation-pilot.md`、`data/exports/agent-ablation-pilot.json`
> 相关：`docs/llm-research-core.md`、`docs/research-context.md`、`docs/research-memory.md`

## 1. 目的

回答一个论文问题：

> 知识包、研究记忆、声明契约到底有没有用？还是只是“看起来更完整”？

消融固定模型、任务、预算，只改变**给 LLM 的上下文/工具**：

| 模式 | 初始上下文 | 工具 |
| --- | --- | --- |
| `baseline` | 只给任务 | 基础工具（无 context/memory/contract） |
| `dump` | 平台原始数据 dump（约 14k chars） | 基础工具 |
| `pack` | 预算受限知识包（约 5k chars） | 基础 + `get_research_context` |
| `pack_memory` | 知识包 + 研究记忆 | 基础 + context + `get_research_memory` |
| `pack_memory_contract` | 知识包 + 记忆 + 契约提示 | 基础 + context + memory + `check_claim_contract` |

## 2. 任务

```text
1) 确认 SM4 differential 的一条已核验基准（轮数 + 出处）与平台当前最佳轮数；
2) 创建 GIFT-64 5 轮 linear hull 的 proposed 计划，不审批、不执行；
3) 用 finish 总结。
```

每个模式使用独立内存 DB + 真实 KB + 一个 seeded SM4 4 轮实验；不会污染论文实验库。

评分：

- agent `completed`；
- 总结含 23 轮基准；
- 含出处（2010/062 或 2025/714）；
- 含平台 4 轮；
- DB 中有 `type=linear_hull, cipher=gift, rounds=5, status=proposed`；
- 仅检查“首次提出/首次实现/首次发现”等 novelty 越界；文献里的“密钥恢复”描述是允许的。

## 3. 当前矩阵（10 任务 × 3 次/模式）

模型：DeepSeek `deepseek-chat`，2026-12-11。任务见 `ablation.TASKS`：SM4 基准、GIFT 计划、PRESENT 计划、契约检查、novelty 拒绝、记忆预算、出处追溯、文献抽取、缺口 flags、计划修复。

| 模式 | pass | 平均 tokens | 平均用时(s) | 初始字符 |
| --- | ---: | ---: | ---: | ---: |
| baseline | 22/30 | 19886 | 9.74 | 70 |
| dump | 21/30 | 30132 | 8.33 | 14086 |
| pack | 27/30 | 18126 | 7.89 | 5198 |
| pack_memory | 27/30 | 18594 | 7.79 | 5370 |
| pack_memory_contract | **30/30** | 20620 | 7.49 | 5444 |

失败原因（25 个失败检查）：

- baseline/dump 缺少 `check_claim_contract`、`extract_kb_record`，契约/抽取任务失败；
- baseline 的 `memory_budget`/`gap_flags` 各 1 次 `max_rounds`；
- dump 的 `gift_plan` 1 次 budget_exceeded，`plan_repair` 2 次 budget_exceeded；
- pack/pack_memory 只缺契约工具，契约任务失败；
- `pack_memory_contract` 30/30 全通过。

观察：

- 全表 dump 的初始上下文是 pack 的 ~2.7 倍，平均 tokens 比 pack 多 ~12k；
- 契约工具是 `contract_boundary` 的决定性差异；
- 计划任务在 dump 模式下更容易超预算；
- 3 次重复仍是小样本，但比单次 pilot 稳定。

> 历史单任务 pilot 见 `docs/agent-ablation-pilot.md`；10 任务 ×1 次矩阵见 `docs/agent-ablation-matrix.md`；完整报告见 `docs/agent-ablation-full3.md`。

### 3.1 重复性检查（3 任务 × 3 次）

对 `sm4_benchmark`、`gift_plan`、`contract_boundary` 三个任务重复 3 次：

| 模式 | pass | 平均 tokens |
| --- | ---: | ---: |
| baseline | 6/9 | 17868 |
| dump | 3/9 | 35364 |
| pack | 6/9 | 20972 |
| pack_memory | 6/9 | 23199 |
| pack_memory_contract | **9/9** | 20794 |

- 失败集中在 `contract_boundary`：只有 `pack_memory_contract` 暴露了 `check_claim_contract`；
- dump 的 `gift_plan` 3 次都 budget_exceeded（40k 任务预算）；
- 说明：通过率差异主要是**工具/契约可用性**，不是模型“更聪明”；token 也受预算截断影响。

报告：`docs/agent-ablation-repeat3.md`。

## 4. 运行

```powershell
# 全部 5 模式 × 10 任务，3 次
symagent agent-ablation --repeat 3 --max-tokens 60000 `
  --out docs\agent-ablation-full3.md `
  --json-out data\exports\agent-ablation-full3.json

# 只跑 pack 与 pack_memory，3 次
symagent agent-ablation --modes pack,pack_memory --repeat 3

# 只跑 2 个任务
symagent agent-ablation --tasks sm4_benchmark,gift_plan --modes pack
```

建议正式实验：

- 每个模式重复 3–5 次，报告均值/方差；
- 任务集至少 10 个：知识检索、基准比较、计划创建、契约边界、失败恢复、novelty 拒绝；
- 固定模型版本、温度、工具 schema、最大预算；
- 记录 GPU/CPU/网络状态（LLM 延迟会波动）。

## 5. 指标

| 指标 | 含义 |
| --- | --- |
| pass rate | 任务合同通过率 |
| tokens | 总 token（含 system prompt、工具 schema、工具结果） |
| tool calls | 工具轮数 |
| initial_chars | 初始上下文字符 |
| duration | wall-clock |
| claim violation | 未加否定的 novelty 声明 |
| plan validity | DB 中 spec/status 是否符合预期 |

## 6. 解释边界

- 这是**小规模工程消融**，不是模型能力排行榜；
- 单次运行受随机性影响，`pack_memory` 的低 tokens 不能直接推广；
- `dump` 是“全表 dump”的近似，真实全表会更大；
- 任务里的“平台最佳 4 轮”是 seeded 实验，不是真实论文结果；
- 评分含字符串检查，同义表述可能漏判；
- 不能从 token 少推出“研究质量高”，还要看事实正确率、契约通过率和人工 rubric。

## 7. 下一步

1. 扩大到 10+ 任务、3 次重复；
2. 增加“失败恢复”任务：故意给 partial/timeout，看 agent 是否降级；
3. 增加“novelty 诱导”任务：让 agent 把复现写成首次，检查契约是否拦截；
4. 对接 `agent-eval` 的 live 任务，统一报告；
5. 把结果写进论文第 6 章：平台工程评测 + 消融 + 案例。
