---
name: paper-eprint-2021-194-ascon-7r
description: "Paper reproduction playbook for Raghvendra Rohit, Kai Hu, Sumanta Sarkar, Siwei Sun (2021, eprint-2021-194) - Misuse-Free Key-Recovery and Distinguishing Attacks on 7-Round Ascon"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, ASCON, 1.1-E, eprint-2021-194]
---

# 论文复现指南：Misuse-Free Key-Recovery and Distinguishing Attacks on 7-Round Ascon（2021）

## 1. 论文信息与边界声明
- **论文**：Raghvendra Rohit, Kai Hu, Sumanta Sarkar, Siwei Sun, *"Misuse-Free Key-Recovery and Distinguishing Attacks on 7-Round Ascon"*（ePrint 2021/194，2021，库内 slug `eprint-2021-194`，链接 `https://eprint.iacr.org/2021/194`）。
- **分类与目标原语**：`1.1-E`（积分、立方与可分性分析）｜涉及原语：`ascon`。
- **严格边界**：在 2 轮 Ascon 320-bit 置换上实测 5-bit 立方和 320/320 位全零区分器（验证 2 轮代数次数 <= 4）；非 7 轮完整密钥恢复。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：利用非线性层低代数次数（如二次 chi/Ascon S 盒）构造降轮立方零和区分器，验证全状态位零和性质。
2. **摘要要点**：Being one of the winning algorithms of the CAESAR competition and currently a second round candidate of the NIST lightweight cryptography standardization project, the authenticated encryption scheme Ascon (designed by Dobraunig, Eichlseder, Mendel, and Schl{ä}ffer) has withstood extensive self and third-party cryptanalysis. The best known attack on Ascon could only penetrate up to $7$ (out of $12$) rounds due to Li et al. (ToSC Vol I, 2017). However, it violates the data limit of $2^{64}$ blocks per key specified by the designers. Moreover, the best known distinguishers of Ascon in the AEAD context reach only 6 rounds. To fill these gaps, we revisit the security of 7-round Ascon in the nonce-respecting setting without violating the data limit as specified in the design. First, we introduce a new superpoly-recovery technique named as \textit{partial polynomial multiplication} for which computations take place between the so-called degree-$d$ homogeneous parts of the involved Boolean functions for a $2d$-dimensional cube. We apply this method to 7-round Ascon and present several key recovery attacks. Our best attack can recover the 128-bit secret key with a time complexity of about $2^{123}$ 7-round Ascon permutations and requires $2^{64}$ data and $2^{101}$ bits memory. Also, based on division properties, we identify several 60 dimensional cubes whose superpolies are constant zero after 7 rounds. We further improve the cube distinguishers for 4, 5 and 6 rounds. Although our results are far from threatening the security of full 12-round Ascon, they provide new insights in the security analysis of Ascon.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch3.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2021-194`，实测耗时 `0.0s`）：
  - `ascon_2r_5bit_cube_zero_sum`: `True`
  - `cube_dimension`: `5`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2021-194
```
- 关联文件：`src/symagent/analysis/paper_repro_batch3.py`、`src/symagent/analysis/paper_repro_suite.py`
