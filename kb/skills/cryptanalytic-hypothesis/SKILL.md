---
name: cryptanalytic-hypothesis
description: 把研究想法写成可证伪假设，先验测试向量，再用平台上可复现的求解/复核工具检验，失败也入库。
roles: theorist, experimenter, lead, critic
tags: [hypothesis, differential, linear, integral, key-recovery]
---

# 密码分析假设检验（Cryptanalytic Hypothesis）

## 1. 假设必须可证伪

每条假设至少写清五件事（写入 `propose_hypothesis`）：
- **目标**：cipher / variant / rounds / 方法家族（差分、线性、积分、不可能差分、回旋镖、DL、密钥恢复、Hash 模差分）。
- **可证伪预测**：期望的活跃 S 盒/AND 数、概率 log2、数据复杂度、平衡位、或密钥恢复轮数上限。
- **边界假设**：固定密钥还是相关密钥、CPA/KPA、是否忽略了聚类/多 trail、端点是否固定。
- **最小实验**：能被现有 `analyze_sbox / search_differential / check_impossible_differential / search_division_property / search_boomerang / search_differential_linear / plan_key_recovery / estimate_attack_cost / run_experiment / run_hull / evaluate_distinguisher` 直接执行的一步。
- **停止规则**：超时、预算截断、结果弱于已知基准时如何处理（partial 不等于 done）。

## 2. 先验基线

1. 读 `get_research_context` + `get_method_card` + `get_research_memory`，确认没有重复历史配置；需要组件底层表（DDT/LAT/BCT/DLCT/代数次数）时先调 `analyze_sbox`。
2. 小轮数（1–3 轮）先验证模型与独立复核一致，再扩展轮数。
3. 任何新结果必须过独立模型复核（DDT/LAT/pLayer/模加）与 `check_claim_contract`。
4. 概率型区分器要过 `evaluate_distinguisher` 的 fresh-key 两半验证；`candidate_only` / `inconclusive_low_data` 不能写成 confirmed。
5. `feasible` 不能写成 `optimal`；`within_benchmark` 不能写成“新攻击/首次”。

## 3. 记录与复盘

- 成功：写 `run_experiment` / `evaluate_distinguisher --record`，证据进 `evidence`，结果进 `research_memory`。
- 失败/截断：把 `[方法 + 假设] -> 下界/失败原因` 记入活记忆 `GRAVEYARD`，防止其他角色重复踩坑。
- 最后调用 `finish`，逐项给出：做了什么、证据编号、契约结果、未解决风险、下一步。
