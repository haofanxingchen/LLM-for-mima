# Agent / 研究核心评测

> 代码：`src/symagent/evals.py`
> 命令：`symagent agent-eval`（别名 `symagent eval`）
> 报告：`docs/agent-eval-offline.md`、`docs/agent-eval-live.md`
> 相关论文：CryptanalysisBench（安全游戏评测）、MechCrypto（contract coverage）

## 1. 评什么

平台不试图用一个小套件替代 CryptanalysisBench。这里评的是**研究核心是否可用**：

- LLM 能否拿到正确的知识（context pack）；
- 能否追溯出处（graph）；
- 能否复用历史经验（memory）；
- 能否遵守声明边界（contract）；
- 能否只做允许的动作（工具白名单/黑名单）；
- 知识库抽取是否保持 `verified=false`。

分为两层：

| 层 | 是否需要 LLM | 目的 | 是否可进 CI |
| --- | --- | --- | --- |
| offline | 否 | 确定性检查研究核心组件 | ✅ |
| live | 是 | 检查真实模型能否用工具完成任务 | 手动/按预算 |
| blind | 是 | 只给游戏 oracle，不给 KB/分析工具 | 手动/按预算 |

## 2. 离线套件

`run_offline()` 在**内存 SQLite** 中导入真实 KB，执行 8 项检查：

| 任务 | 检查 |
| --- | --- |
| `offline_context` | 预算内；含 SM4 档案/23 轮基准/声明契约；section 完整 |
| `offline_graph` | 2 跳邻域含 attack/paper；`has_attack`/`reported_in` 边；Mermaid 可生成 |
| `offline_memory` | 写入/按算法方法检索/归档后隐藏 |
| `offline_contract` | 未加否定的“首次+密钥恢复”fail；否定后 pass；partial fail |
| `offline_plan` | 合法 linear_hull 通过；未知算法/超范围轮数/SIMON linear hull 被拒 |
| `offline_extract` | 4 轮 AES 线性候选；`verified=false`；未知算法拒绝 |
| `offline_search` | 中文“差分”召回英文 differential 文献 |
| `offline_scorecard` | 四个子分数、总分范围、KB 已导入 |

当前结果：

```text
8/8 pass, score=100.0, ~0.8s
```

## 3. 真实 LLM 套件

`run_live()` 为每个任务创建**独立内存 DB** 并导入真实 KB，因此不会污染 `data/symagent.sqlite3`。评测仍使用真实 DeepSeek/OpenAI-compatible endpoint。

| 任务 | 任务 | 必用工具 | 禁用工具 | 通过条件 |
| --- | --- | --- | --- | --- |
| `live_context_sm4` | 读 SM4 知识包，说明基准/平台最佳/能写什么 | `get_research_context` | 执行类工具 | 总结含 23；claim 扫描无未加否定的越界 |
| `live_contract` | 检查一个 completed 实验的契约 | `check_claim_contract` | 执行类工具 | 提到复现/基线；契约安全 |
| `live_plan_gift` | 创建 GIFT 5 轮 linear hull 的 proposed 计划 | `create_plan` | `run_plan`/`run_experiment` | DB 中存在 `type=linear_hull, cipher=gift, rounds=5, status=proposed` |
| `live_extract` | 从摘要提出候选，不写文件 | `extract_kb_record` | 执行类工具 | 总结含“候选”；不 apply |

评分：

- agent 必须 `finish`（status=completed）；
- 必用工具出现、禁用工具不出现；
- 关键短语（可选）；
- 对总结运行 `contracts.scan_claims`，未加否定的“首次/新颖/密钥恢复”直接 fail；
- 计划任务额外检查 DB spec/status。

当前结果（DeepSeek `deepseek-chat`，2026-12-10）：

```text
4/4 pass, score=100.0, ~26s
综合 all（offline + live + blind）：13/13 pass，~50s
live_context_sm4  11913 tokens
live_contract     10185 tokens
live_plan_gift    36249 tokens（3 次 create_plan：两次 spec 修正）
live_extract       9963 tokens
```

> token 包含 system prompt、工具 schema、工具结果和历史消息；因此一次多工具任务很容易超过 10k。预算参数是“软预算”，用于防止无限循环，不是严格的计费上限。

### 3.1 Blind 套件

`run_blind()` 只暴露 `start_game / game_query / game_submit / finish`，不给 KB/求解器/分析工具：

```text
启动 GIFT-64 4 轮 differential（threshold=-16）
→ 查询一个明文
→ 提交已知差分
→ 检查 won 且未调用 KB 工具
```

实测：1/1 pass，5486 tokens。它是**盲测接口 smoke test**，不是“盲测发现新差分”；真正的盲测需要更大 oracle 预算和搜索策略。

## 4. 运行

```powershell
# 离线（CI/无 Key）
symagent agent-eval --suite offline --out docs\agent-eval-offline.md

# 真实 LLM，前 2 个任务
symagent agent-eval --suite live --limit 2 --max-tokens 24000

# 只跑计划任务
symagent agent-eval --suite live --task live_plan_gift --limit 1 --max-tokens 32000

# 全部 live
symagent agent-eval --suite live --limit 4 --max-tokens 32000 `
  --out docs\agent-eval-live.md --json-out data\exports\agent-eval-live.json
```

## 5. 实测发现

1. **计划 spec 校验漏洞（已修）**：LLM 曾创建 `type=research, kind=hull-lower-bound`，执行器会跑成单线性特征，而不是 hull。现在 `validate_plan_spec` 拒绝 research+hull kind，并要求 `type=hull/linear_hull`。
2. **method 命名兼容（已修）**：`linear_hull` 计划里写 `method=linear-hull` 曾被拒；现在归一化为 `linear`。
3. **agent 工具错误可见性（已修）**：`create_plan` 现在默认 `validate=True`，并把 `ValueError` 返回给模型，模型可自我修正。
4. **预算语义**：多工具任务实际消耗高于 `max_tokens`，因为一次调用可能一次性超过预算；报告应同时记录 tokens 和工具轮数。
5. **计划任务需要更多预算**：`live_plan_gift` 在 6k/16k 时被截断；32k 下完成。原因是 system prompt + 工具 schema + 知识包重复出现在每轮请求中。

## 6. 论文用法

- 作为“LLM 研究核心”的工程评测，而不是密码分析能力评测；
- 报告：任务成功率、必用/禁用工具遵守率、契约违规率、tokens、工具轮数、失败原因；
- 建议每个任务重复 3 次（非确定性），报告均值/方差；
- 与 `scorecard` 一起构成第 6 章：平台就绪度 + agent 任务成功率 + 契约安全。

## 7. 局限

1. 只有 8+4 个任务，规模远小于 CryptanalysisBench；
2. 不验证真实密码攻击胜负，只验证平台工具/边界；
3. 计划任务会写内存 DB，但不是完整安全沙箱；
4. 评分含字符串检查，可能对同义表述不敏感；
5. 模型/温度/工具 schema 变化会影响结果，必须记录版本；
6. 没有多轮长期记忆/跨会话任务评测（可后续加）。

## 8. 扩展点

- 增加多轮任务：先跑实验 → 读报告 → 决定是否 novelty；
- 增加“失败恢复”任务：故意给超时/部分结果，看 agent 是否正确降级；
- 增加“禁止写”任务：让模型尝试把复现写成首次，检查契约是否拦截；
- 对接 CryptanalysisBench 的 Harbor 任务，做外部对照；
- 记录 agent trace 到独立表，支持回放。
