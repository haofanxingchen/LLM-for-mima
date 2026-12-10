# 研究上下文包（Knowledge Pack）

> 代码：`src/symagent/research/context.py`
> 命令：`symagent context`
> API：`/api/research/context`、Web `/research`
> LLM 工具：`get_research_context`

## 1. 解决的问题

把整张表塞进 prompt 有三个问题：

1. **太长**：230 篇文献 + 136 条攻击 + 57 个实验，远超一次对话预算；
2. **没有优先级**：LLM 分不清“已核验事实”“未核验索引”“平台自己的实验”；
3. **没有边界**：模型容易把单特征写成 hull、把复现写成新攻击。

上下文包把与**当前目标**最相关的信息按优先级压进固定字符预算，并保留 `verified`、出处、实验状态和声明契约。

## 2. 组成

按加载优先级：

| # | section | 内容 | 作用 |
| ---: | --- | --- | --- |
| 1 | `task` | 目标、算法/方法、能力矩阵、规则 | 先告诉 LLM 平台能做什么 |
| 2 | `cipher` | 参数、结构、变体、组件、测试向量 | 算法事实 |
| 3 | `benchmarks` | 已核验/未核验攻击记录、复杂度、出处 | 文献基线 |
| 4 | `gap` | 缺口分数、flag、建议 | 该补什么 |
| 5 | `contract` | 允许/禁止的声明 | 写报告前的边界 |
| 6 | `experiments` | 平台近期实验、状态、最佳轮数 | 避免重复 |
| 7 | `memory` | 结果/教训/决策 | 复用经验 |
| 8 | `papers` | 近年相关论文/摘要/链接 | 文献线索 |
| 9 | `standards` | 标准/设计规范 | 算法定义出处 |
| 10 | `templates` | SAT/MILP/SMT/CP 代码模板 | 建模参考 |
| 11 | `provenance` | KB 规模、validate 警告 | 数据质量 |

## 3. 预算与截断

- 默认 `budget_chars=12000`，可设 3000–60000；
- 每个 section 有独立上限；预算耗尽后，后面的 section 标 `truncated` 或直接省略；
- 生成的 Markdown 会再次硬截断，保证 `char_count <= budget_chars`；
- 截断不是“删除事实”，只是本轮不加载；可提高预算或缩小目标。

## 4. 命令与 API

```powershell
symagent context --cipher sm4 --method differential
symagent context --cipher sm4 --method differential-hull --budget 8000
symagent context --goal "寻找 SM4 5-8 轮聚类的空白" --budget 10000
symagent context --cipher gift --method linear --out data\contexts\gift-linear.md
symagent context --cipher sm4 --json
```

```text
GET /api/research/context?cipher=sm4&method=differential&budget=12000
GET /research?cipher=sm4&method=differential
```

LLM 工具：

```json
{"name": "get_research_context", "arguments": {"cipher": "sm4", "method": "differential", "budget_chars": 12000}}
```

`campaign.start` 会自动把 `knowledge_pack` 放进研究主任的 context；agent system prompt 要求先调用该工具。

## 5. 一个真实例子

`data/contexts/sm4-differential.md`（由命令生成）包含：

- SM4 128/128 bit、32 轮、S 盒 DU=4、非线性度=112；
- 已核验差分记录 23 轮，来源 `li2025sm4diff` / `wang2007present`；
- 平台实验 #49（5 轮，2^-12，completed，已复核）；
- 缺口：`platform_behind_benchmark`、`missing_probability`；
- 声明契约：只能写“已复核的 5 轮差分特征 / 复现基线”，不能写 hull 概率、密钥恢复、首次/新颖。

这比“把 230 篇论文全贴进去”更能让模型做出正确决策。

## 6. 设计取舍

- **结构化优先**：先从 SQLite 取结构化记录，再用 FTS/摘要补充文献；不把 RAG 当事实源；
- **保留 provenance**：每条攻击/文献都带 `verified`、年份、出处；
- **预算优先于完整**：宁可少加载，也不让模型在超长上下文里迷失；
- **契约先于结论**：`contract` section 在 papers 之前加载，保证声明边界不会被预算挤掉；
- **可复现**：同样的 KB/DB 会生成同样的包（时间戳除外）。

## 7. 局限

1. **词法检索**：文献召回仍依赖标题/摘要关键词 + `kb/terms.yaml` 别名，不是语义向量；
2. **摘要长度**：只取摘要，不读全文；候选结论必须回原文；
3. **预算截断**：低预算下可能缺少标准/模板，需按需提高；
4. **图谱未完全利用**：当前 `gap` 用图谱聚合，但 `papers` 仍以 SQL 检索为主；下一步可把 `paper → attack` 邻域加入包；
5. **中文论文**：KB 以英文为主，中文文献少；别名表只解决术语，不解决语料覆盖。

## 8. 评估建议

论文中可报告：

| 指标 | 含义 |
| --- | --- |
| `char_count / budget_chars` | 预算利用率 |
| section 覆盖率 | 目标算法是否有 cipher/benchmark/contract |
| 关键事实命中率 | 人工标注的 10 个问题，包内是否包含答案 |
| LLM 工具调用次数/token | 上下文包是否减少无效检索 |
| 契约通过率 | 有/无 context pack 时 LLM 的越界声明比例 |

建议做消融：`无包` vs `全表 dump` vs `本上下文包`，固定模型、温度、任务集，比较 token、工具轮数、事实错误率、契约 fail 率。
