---
name: paper-biham1999-miss-in-middle
description: Paper reproduction playbook for Biham, Biryukov & Shamir (FSE 1999, biham1999miss) Miss-in-the-Middle impossible differential cryptanalysis verified on 4-round PRESENT-80.
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, run_experiment, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, impossible-differential, miss-in-the-middle, PRESENT, biham1999miss]
---

# 论文复现指南：中间不相容（Miss-in-the-Middle）不可能差分分析（FSE 1999）

## 1. 论文信息与边界声明
- **论文**：Eli Biham, Alex Biryukov, Adi Shamir, *"Miss in the Middle Attacks on IDEA and Khufu"*（FSE 1999，DOI `10.1007/3-540-48519-8_10`，库内 slug `biham1999miss`）。
- **复现范围**：在 4 轮 PRESENT-80 上复现 Miss-in-the-Middle 原理——通过正向 1 轮与逆向 3 轮的三值传播在中间位产生 `0/1` 矛盾，再用精确 DDT/CP-SAT 证明 UNSAT，并跨 16 把随机密钥实测 1024 对明文确认 0 命中。
- **严格边界**：复现的是 4/31 轮 PRESENT 区分器级不可能差分证明与实测，不是完整 31 轮密钥恢复。

## 2. 论文核心思想
1. **以“概率 0”代替“高概率”**：传统差分分析寻找高概率特征，而 Miss-in-the-Middle 将两个**概率为 1**的截断差分（正向 $E_0$ 与逆向 $E_1^{-1}$）在中间相遇，只要中间某比特/字同时被要求“必为 0”和“必为非 0”，即可证明端点差分对的真实转移概率严格为 0。
2. **筛除错误密钥**：在密钥恢复阶段，只要某候选子密钥把一对明密文部分加解密成该不可能差分，该候选密钥即可被 100% 确定性排除（无需统计阈值）。

## 3. 平台复现思路与实测结果
- **入口**：`src/symagent/analysis/paper_repro_batch7.py::repro_biham1999_miss`
- **实测结果**：
  - `impossible.auto_search("present", 4)` 在 0.09s 内找到 4 轮矛盾端点：`input_diff = 0000000000000010`、`output_diff = 0000000000000001`（`split_rounds = [1, 3]`，冲突位 `bit 0`）；
  - 精确 DDT + pLayer CP-SAT 在 0.464s 内返回 `status = impossible`（UNSAT 认证）；
  - 在真实 4 轮 `PresentCipher` 上采样 `1024` 对明文（16 把随机密钥），命中数 `empirical_hits = 0`。

## 4. 复现关键要点与易错陷阱
- **必须区分 `INFEASIBLE` 与 `UNKNOWN`**：求解器超时不能证明不可能差分，只有明确 `INFEASIBLE` 才允许置 `verified=true`。
- **实测 0 命中只是必要检验而非证明**：64-bit 密码上随机 1024 对不命中本就常见，因此“形式化 UNSAT 证明 + 实测一致性”必须结合，不可单靠采样声称不可能差分。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper biham1999miss
```
- 实现：`src/symagent/analysis/paper_repro_batch7.py`、`src/symagent/analysis/impossible.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch7.py::_repro_243_biham1999_miss`｜命令：`symagent repro-paper biham1999miss`
- **严格边界**：使用 CP-SAT 形式化证明 PRESENT 4 轮中间相遇矛盾不可能差分（并验证 3 轮可达对照）及 AES 4 轮 25 活跃 S 盒界；非 IDEA/Khufu 完整密钥恢复。
- **实测耗时**：`0.651s`
- **实测指标**：
  - `present_4r_impossible_proved`: `True`
  - `present_1r_feasible_sanity`: `True`
  - `aes_4r_active_sboxes`: `25`
  - `verified`: `True`
