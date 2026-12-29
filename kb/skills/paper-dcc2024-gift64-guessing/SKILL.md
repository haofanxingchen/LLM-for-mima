---
name: paper-dcc2024-gift64-guessing
description: "Paper reproduction playbook for Federico Canale, María Naya-Plasencia (2024, doi-10-1007-s10623-024-01527-2) - Guessing less and better: improved attacks on GIFT-64"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, GIFT, 1.1-A, doi-10-1007-s10623-024-01527-2]
---

# 论文复现指南：Guessing less and better: improved attacks on GIFT-64（2024）

## 1. 论文信息与边界声明
- **论文**：Federico Canale, María Naya-Plasencia, *"Guessing less and better: improved attacks on GIFT-64"*（Designs, Codes and Cryptography，2024，库内 slug `doi-10-1007-s10623-024-01527-2`，链接 `https://doi.org/10.1007/s10623-024-01527-2`）。
- **分类与目标原语**：`1.1-A`（差分分析与相关密钥差分）｜涉及原语：`gift`。
- **严格边界**：核验 GIFT-64 双向加解密一致性与单比特差分全轮雪崩权重；非 26 轮完整密钥猜测攻击。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：精确建模非线性层差分均匀度（DU）、模加/AND-RX 转移概率或最小活跃 S 盒下界，并在降轮或组件级实测验证差分传播规律。
2. **摘要要点**：GIFT-64 is a block cipher that has received a lot of attention from the community since its proposal in 2017. The attack on the highest number of rounds is a differential related-key attack on 26 rounds. We studied this attack, in particular with respect to some recent generic frameworks for improving key recovery, and we realised that this framework, combined with an efficient parallel key guessing of interesting subsets of the key and a consequent list merging applied to the partial solutions, can improve the complexity of the attack. We propose two different trade-offs, as a result of the improved key-recovery. We believe that the techniques are quite generic and that it is possible to apply them to improve other differential attacks.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch4.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper doi-10-1007-s10623-024-01527-2`，实测耗时 `0.001s`）：
  - `gift64_kat_roundtrip_ok`: `True`
  - `gift64_full_avalanche_hw`: `35`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper doi-10-1007-s10623-024-01527-2
```
- 关联文件：`src/symagent/analysis/paper_repro_batch4.py`、`src/symagent/analysis/paper_repro_suite.py`
