# LLM + KB 研究 Campaign

> 目的：让平台以“研究主任”的方式持续推进，而不是只会跑固定实验。

## 1. 工作方式

```text
用户给目标
  → LLM 读本地 KB / 最近实验 / 已验证攻击 / 文献检索
  → 生成 2-4 个结构化步骤（research/hull/linear_hull/sample/needs_model）
  → 平台创建 plans（source=campaign）
  → campaign-run 执行、自动 novelty 扫描
  → LLM 根据结果决定：continue / stop / needs_human
  → 新步骤回到平台执行
```

LLM 不能直接改 `src/`；所有执行都走 `plans`、workspace 和 evidence pipeline。

## 2. 命令

```powershell
symagent campaign-start `
  --title "SM4 clustering gap search" `
  --goal "寻找 5-8 轮 SM4 differential clustering/hull 的空白，不重复 4 轮基线" `
  --steps 3

symagent campaign-list
symagent campaign-show campaign-20261210000908-sm4-clustering-gap-search

# 只批准并执行一个步骤
symagent campaign-run <slug> --autonomous --steps 1 --timeout 120

# needs_model 步骤允许自动 scaffold + plan-fill
symagent campaign-run <slug> --autonomous --fill --steps 1
```

`--autonomous` 是显式策略：只对 campaign 自己创建的计划自动审批；普通 LLM 计划仍然需要人工审批。

每步执行后会自动跑 novelty 扫描，并调用 rubric reviewer 写 `llm_review`；结果、novelty、review 一起交给 LLM reflection 决定下一步。

## 3. 实测

Campaign：

```text
SM4 clustering gap search
```

LLM 生成：

```text
#12 SM4 5-8 轮 differential 多 trail 扫描
#13 SM4 differential hull 最小模型 pilot（needs_model）
#14 SM4 6-8 轮 differential hull 搜索（needs_model）
```

执行 #12 时发现：

```text
max_rounds=8，但 120s campaign budget 内只完成 4 轮
```

平台后来把实验/计划标成 `partial`，而不是 `done`；LLM reflection 也正确指出：

```text
这不能说明 SM4 5-8 轮无 differential 特征；
失败更像预算/参数截断，不是模型结论。
```

并自动提出诊断步骤 #15。
后续审批执行 #15（总预算 300s）得到 5/5 轮完成，SM4 5 轮 2^-12，确认 #12 是预算截断而不是引擎失效。

后续手工实现了 `analysis/sm4_hull.py`，实验 #57 记录 5 轮 clustering 下界：
`best=2^-12`、`lower=2^-12`、`gap=0`、`trail_count=1`。这只能算单 trail 下界，
不能写成完整 hull 概率；campaign 的 #13 成功标准要求至少 2 条 trail，因此仍未达成。

这说明闭环是真实的：

```text
LLM 规划 → 平台执行 → 结果 → LLM 发现异常 → 提出诊断步骤
```

## 4. 状态语义

| 状态 | 含义 |
| --- | --- |
| done | 目标轮数全部完成且有可复核结果 |
| partial | 有结果，但时间/轮数预算截断 |
| failed | 没有可复核结果或合同失败 |
| blocked | needs_model / 不支持 |
| proposed | 等待批准 |
| approved | 已批准，等待执行 |

**partial 不等于成功。** LLM 和报告不能把 partial 写成 done。

## 4.1 Best-of-N 分支

```powershell
symagent campaign-branch <slug> --branches 2
symagent campaign-branch <slug> --branches 2 --parent 12
symagent campaign-tree <slug>
symagent campaign-run <slug> --autonomous --steps 1
```

LLM 可以为下一步生成多个**参数/端点/方法不同**的候选计划：

- 第一个分支失败或 partial，下一次 `campaign-run` 会尝试下一个分支；
- 第一个分支成功时，其余同组分支自动标 `superseded`；
- 写 `branch_selection` 证据；
- `campaign-tree` 把初始步骤、reflection 派生步骤、分支和 scaffold 子计划显示成树；
- `--parent` 指定分支挂在哪个计划下，缺省挂到最近执行步骤；
- 这只是受控 best-of-N + 树视图，尚未实现自动 beam search/UCT 选择。

示例树：

```text
campaign-... [active]
nodes=4  depth=1  best=15
├─ #12 [partial] SM4 5-8 轮 differential 多 trail 扫描 score=0.4
│  └─ #15 [done] 诊断 SM4 research 引擎 max_rounds 行为并重跑 5-8 轮 score=1.0
├─ #13 [proposed] SM4 differential hull 最小模型 pilot
└─ #14 [proposed] SM4 6-8 轮 differential hull 搜索
```

## 5. Observer（只读）

借鉴 DescryptTool 的 Observer/Orchestrator 分离：

```powershell
symagent campaign-observe <slug>
```

Observer 只能读：

- campaign brief/gap/steps/history；
- 计划状态；
- 最近实验；
- capability matrix。

它**不能执行实验、不能创建计划、不能改代码**，输出 `state/known/gaps/evidence_quality/budget_risk/recommended_next/should_stop/needs_human`，并写 `campaign_observation` 证据。

实测：

```text
state = SM4 5 轮单 trail 已可复核，6-8 轮/hull 缺失
evidence_quality = mixed
budget_risk = medium
recommended_next = 先做 plan #13 的 hull pilot，再补 6-8 轮
```

## 6. 边界

- 自动 novelty 扫描只能是风险提示，不是新颖性证明；
- `--autonomous` 仍然只执行 campaign 计划，不绕过 evidence；
- 时间预算按整个步骤计算，避免 LLM 写 `timeout=600` 导致失控；
- 如果结果被文献覆盖，reflection 应引导停止或转方向，而不是继续堆实验。
