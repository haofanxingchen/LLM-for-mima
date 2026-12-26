---
name: zero-import-verification
description: 独立核查员（zero_import / clean_room）从原语出发独立复算，首稿前不读同伴结论，防止自我确认偏差。
roles: verifier, critic
tags: [verification, isolation, clean-room, zero-import, contract]
---

# 独立核查（Zero-Import Verification）

## 1. 隔离原则

- 首稿前只依赖：题面目标、公开原语定义（`PRIMITIVES`）、方法卡、自己的脚本与作业。
- **不得**读取实验 `best_result` / 报告 / 活记忆 K3 后再“逆向凑答案”；需要对照时先提交自己的独立复算结论。
- 允许调用 `get_cipher` / `get_method_card` / `get_capabilities` / `analyze_sbox` / `check_impossible_differential` / `search_division_property` / `search_boomerang` / `search_differential_linear` / `plan_key_recovery` / `estimate_attack_cost` 与参考实现，自行重写或复算 DDT/LAT/BCT/DLCT/pLayer/模加/加密路径。

## 2. 核查清单

1. **实现一致**：用官方测试向量核对参考实现（`verify` / `get_cipher`）。
2. **模型一致**：自行计算每轮活跃 S 盒/AND 数与概率 log2，对比求解器输出；报告不一致处。
3. **统计一致**：差分/线性区分器用 fresh-key、held-out 样本复核；报告 Wilson 区间/p 值。
4. **声明一致**：用 `check_claim_contract` 检查“能写什么/不能写什么”；`feasible`≠`optimal`，基线≠新攻击。
5. **证据一致**：`verify_evidence` 重算 sha256；确认实验/报告/证据编号对应。

## 3. 输出

- `verified: pass/fail/inconclusive` + 独立复算数值 + 差异原因；
- 失败时给出最小反例或复现命令；
- 不修改他人原始实验记录；只写自己的核查结论与证据。
