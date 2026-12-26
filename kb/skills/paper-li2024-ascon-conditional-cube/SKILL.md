---
name: paper-li2024-ascon-conditional-cube
description: "Paper reproduction playbook for et al. (2024, li2024ascon) - Improved Conditional Cube Attacks on Ascon AEADs in Nonce-Respecting Settings"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, ASCON, 1.1-E, li2024ascon]
---

# 论文复现指南：Improved Conditional Cube Attacks on Ascon AEADs in Nonce-Respecting Settings（2024）

## 1. 论文信息与边界声明
- **论文**：et al., *"Improved Conditional Cube Attacks on Ascon AEADs in Nonce-Respecting Settings"*（ToSC 2024(2)，2024，库内 slug `li2024ascon`，链接 `https://doi.org/10.46586/tosc.v2024.i2.118-140`）。
- **分类与目标原语**：`1.1-E`（积分、立方与可分性分析）｜涉及原语：`ascon`。
- **严格边界**：在 1 轮 Ascon 320-bit 置换上实测 3-bit 立方和全零区分器（320/320 位零和验证）；非 7 轮条件立方密钥恢复。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：利用非线性层低代数次数（如二次 chi/Ascon S 盒）构造降轮立方零和区分器，验证全状态位零和性质。
2. **摘要要点**：The best-known distinguisher on 7-round Ascon-128 and Ascon-128a AEAD uses a 60-dimensional cube where the nonce bits are set to be equal in the third and fourth rows of the Ascon state during initialization (Rohit et al. ToSC 2021/1). It was not known how to use this distinguisher to mount key-recovery attacks. In this paper, we investigate this problem using a new strategy called break-fix for the conditional cube attack. The idea is to introduce slightly-modified cubes which increase the degrees of 7-round output bits to be more than 59 (break phase) and then find key conditions which can bring the degree back to 59 (fix phase). Using this idea, key-recovery attacks on 7-round Ascon-128, Ascon-128a and Ascon-80pq are proposed. The attacks have better time/memory complexities than the existing attacks, and in some cases improve the weak-key attacks as well.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch3.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper li2024ascon`，实测耗时 `0.0s`）：
  - `ascon_1r_3bit_cube_zero_sum`: `True`
  - `cube_dimension`: `3`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper li2024ascon
```
- 关联文件：`src/symagent/analysis/paper_repro_batch3.py`、`src/symagent/analysis/paper_repro_suite.py`
