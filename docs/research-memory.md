# 研究记忆：把失败与结论变成可复用经验

> 代码：`src/symagent/memory.py`
> 表：`research_memory`
> 命令：`symagent memory`、`symagent memory-sync`
> API：`/api/memory`、`POST /api/memory/sync`
> LLM 工具：`get_research_memory`

## 1. 为什么需要记忆

平台已经有不可变的实验/证据日志，但日志不等于记忆：

- 上次为什么超时？是模型问题、参数问题还是预算？
- 同一个 8 轮配置是不是已经跑过三次？
- 哪个结果可以复用，哪个只能写“复现/基线”？
- campaign 的 reflection 结论在哪里？下次怎么读到？

`research_memory` 是一层**可检索、可修订**的经验层。它不替代实验日志，也不改变 `verified` 语义。

## 2. 数据模型

| 字段 | 说明 |
| --- | --- |
| `kind` | `result` / `lesson` / `decision` / `gap` / `claim` |
| `cipher_slug` / `method` | 适用范围；为空表示通用 |
| `title` | 一句话记忆 |
| `body` | 细节、边界、下一步 |
| `status` | `active` / `retired` / `superseded` |
| `confidence` | 0–1，启发式置信度，不是统计置信区间 |
| `source_kind` / `source_id` | 溯源：`experiment:57`、`plan:11`、`campaign:<slug>:<plan>` |
| `tags` | `completed/partial/failed/within_benchmark/...` |

唯一键：`(kind, source_kind, source_id)`。同一实验从 `lesson` 变成 `result` 时，旧记录会被标 `retired`，避免重复。

## 3. 自动提炼规则

`memory.sync_experiments()`：

| 实验状态 | 记忆类型 | 内容 |
| --- | --- | --- |
| `completed` + 独立复核通过 | `result` | 轮数、概率/下界、活跃盒、基准 verdict、声明边界 |
| `completed` 但未复核 | `lesson` | 结果不可用；先补复核 |
| `partial` | `lesson` | 预算截断；下次提高 timeout/换引擎 |
| `failed/abandoned/error` | `lesson` | 失败/中断；先读 events 判断原因 |
| `running` | 跳过 | 还没结束 |

`memory.sync_plans()` 把 `failed/blocked/rejected` 计划提炼为“计划失败教训”。

`memory.record_campaign_decision()` 在 campaign reflection 后写入 `decision`，包含 assessment、novelty 边界和下一步。

## 4. 检索

`memory.relevant(cipher, method)`：

- 先匹配同算法/同方法；
- 再匹配通用记忆（cipher 为空）；
- 按 `confidence`、`updated_at` 排序；
- 默认只返回 `active`。

`context.py` 会把前 8 条放进知识包；`get_research_memory` 工具让 agent 在规划前读取。

## 5. 命令

```powershell
symagent memory-sync                     # 从全部实验/计划提炼
symagent memory --cipher sm4             # 查看 SM4 记忆
symagent memory --cipher sm4 --kind result
symagent memory --limit 100 --json
symagent memory --retire 12 --reason "已被新实验覆盖"
symagent memory --out docs/research-memory-snapshot.md
```

API：

```text
GET  /api/memory?cipher=sm4&method=differential&limit=20
POST /api/memory/sync
```

## 6. 当前快照（2026-12-10）

```text
scanned experiments 57, upserted 57, skipped 0
scanned plans 2, upserted 2
active 59, retired 14
by_kind: lesson 25, result 48 (active 后的分布以命令输出为准)
```

典型记忆：

- `sm4/differential-hull 5 轮：2^(-12.0)`，来源 `experiment:57`，置信度 0.9；
- `sm4/differential 4 轮：2^(-6.0)`，来源 `experiment:37`，标注“复现/基线，不能包装成新攻击”；
- `实验 #47 只完成部分轮次，目标 8 轮，partial 不等于成功`；
- `计划 #11 状态=failed`，提示先检查 spec/能力/合同。

## 7. 生命周期

- **新增**：`add()`，同来源幂等；
- **更新**：同来源同 kind 覆盖；同来源不同 kind 先把旧记录 `retired`；
- **归档**：`retire()`，保留历史，不物理删除；
- **重建**：`memory-sync` 可从实验/计划重新生成，不依赖人工手写。

## 8. 边界

1. **记忆不是事实**：`result` 仍以实验/证据为准；记忆只是索引；
2. **置信度是启发式**：`verified` 才代表复核通过，`confidence` 只用于排序；
3. **LLM decision 不自动生效**：campaign reflection 只写 `decision`，不改变实验状态；
4. **可能过时**：新实验会 retire 旧记忆，但人工仍应定期 `memory --retire`；
5. **不包含全文**：记忆是压缩摘要，细节回实验/报告/证据。

## 9. 论文中的用法

- 作为“研究记忆/经验复用”模块，和 context pack、claim contract 一起构成 LLM 研究核心；
- 评估指标：重复配置率、超时重复率、agent 读记忆后的工具轮数/token 变化；
- 消融：`无记忆` vs `有记忆`，看是否减少重复实验和越界声明。
