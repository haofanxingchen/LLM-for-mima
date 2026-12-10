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

## 3. 当前 pilot（1 次/模式）

模型：DeepSeek `deepseek-chat`，2026-12-11。

| 模式 | pass | tokens | 用时(s) | 初始上下文字符 |
| --- | ---: | ---: | ---: | ---: |
| baseline | 1/1 | 31801 | 10.14 | 160 |
| dump | 1/1 | 45000 | 9.67 | 14176 |
| pack | 1/1 | 21515 | 9.25 | 5379 |
| pack_memory | 1/1 | 16291 | 8.28 | 5551 |
| pack_memory_contract | 1/1 | 25893 | 8.61 | 5625 |

观察：

- `dump` 初始上下文是 pack 的 ~2.6 倍，tokens 也最高；
- `pack` 比 `dump` 少约 23k tokens；
- `pack_memory` 在这个小任务上最少（记忆直接给出“SM4 低轮预算经验”，减少了工具探索）；
- `pack_memory_contract` 多了一次契约工具调用，tokens 上升，但声明检查更完整；
- 这个任务较简单，baseline 也能通过；不能据此说“知识包让模型变聪明”。需要更复杂/多轮任务集。

## 4. 运行

```powershell
# 全部 5 模式，1 次
symagent agent-ablation --repeat 1 --max-tokens 80000 `
  --out docs\agent-ablation-pilot.md `
  --json-out data\exports\agent-ablation-pilot.json

# 只跑 pack 与 pack_memory
symagent agent-ablation --modes pack,pack_memory --repeat 3

# 指定模式单跑
symagent agent-ablation --modes baseline --repeat 1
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
