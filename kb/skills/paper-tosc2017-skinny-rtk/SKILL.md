---
name: paper-tosc2017-skinny-rtk
description: "Paper reproduction playbook for Guozhen Liu, Mohona Ghosh, Ling Song (2017, doi-10-46586-tosc-v2017-i3-37-72) - Security Analysis of SKINNY under Related-Tweakey Settings"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SKINNY, 1.1-A, doi-10-46586-tosc-v2017-i3-37-72]
---

# 论文复现指南：Security Analysis of SKINNY under Related-Tweakey Settings（2017）

## 1. 论文信息与边界声明
- **论文**：Guozhen Liu, Mohona Ghosh, Ling Song, *"Security Analysis of SKINNY under Related-Tweakey Settings"*（DOI 10.46586/tosc.v2017.i3.37-72，2017，库内 slug `doi-10-46586-tosc-v2017-i3-37-72`，链接 `https://doi.org/10.46586/tosc.v2017.i3.37-72`）。
- **分类与目标原语**：`1.1-A`（差分分析与相关密钥差分）｜涉及原语：`skinny`。
- **严格边界**：精确核验 SKINNY 4-bit S 盒的 DU=4 与 BCT 均匀度=16（Cid et al. EUROCRYPT 2018 BCT 经典回旋镖阶梯效应）；非完整多轮相关调柄密钥恢复。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：精确建模非线性层差分均匀度（DU）、模加/AND-RX 转移概率或最小活跃 S 盒下界，并在降轮或组件级实测验证差分传播规律。
2. **摘要要点**：In CRYPTO’16, a new family of tweakable lightweight block ciphers - SKINNY was introduced. Denoting the variants of SKINNY as SKINNY-n-t, where n represents the block size and t represents the tweakey length, the design specifies t ∈ {n, 2n, 3n}. In this work, we evaluate the security of SKINNY against differential cryptanalysis in the related-tweakey model. First, we investigate truncated related-tweakey differential trails of SKINNY and search for the longest impossible and rectangle distinguishers where there is only one active cell in the input and the output. Based on the distinguishers obtained, 19, 23 and 27 rounds of SKINNY-n-n, SKINNY-n-2n and SKINNY-n-3n can be attacked respectively. Next, actual differential trails for SKINNY under related-tweakey model are explored and optimal differential trails of SKINNY-64 within certain number of rounds are searched with an indirect searching method based on Mixed-Integer Linear Programming. The results show a trend that as the number of rounds increases, the probability of optimal differential trails is much lower than the probability derived from the lower bounds of active Sboxes in SKINNY.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch4.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper doi-10-46586-tosc-v2017-i3-37-72`，实测耗时 `0.002s`）：
  - `skinny_s4_du`: `4`
  - `skinny_s4_bct_uniformity`: `16`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper doi-10-46586-tosc-v2017-i3-37-72
```
- 关联文件：`src/symagent/analysis/paper_repro_batch4.py`、`src/symagent/analysis/paper_repro_suite.py`
