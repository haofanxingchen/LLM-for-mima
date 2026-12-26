---
name: paper-tosc2018-skinny-reduced
description: "Paper reproduction playbook for Sadegh Sadeghi, Tahereh Mohammadi, Nasour Bagheri (2018, doi-10-46586-tosc-v2018-i3-124-162) - Cryptanalysis of Reduced round SKINNY Block Cipher"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SKINNY, 1.1-A, doi-10-46586-tosc-v2018-i3-124-162]
---

# 论文复现指南：Cryptanalysis of Reduced round SKINNY Block Cipher（2018）

## 1. 论文信息与边界声明
- **论文**：Sadegh Sadeghi, Tahereh Mohammadi, Nasour Bagheri, *"Cryptanalysis of Reduced round SKINNY Block Cipher"*（DOI 10.46586/tosc.v2018.i3.124-162，2018，库内 slug `doi-10-46586-tosc-v2018-i3-124-162`，链接 `https://doi.org/10.46586/tosc.v2018.i3.124-162`）。
- **分类与目标原语**：`1.1-A`｜涉及原语：`skinny`。
- **严格边界**：核验 SKINNY-64/128 官方标准测试向量（6ceda1f43de92b9e）；非降轮完整密钥恢复。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：SKINNY is a family of lightweight tweakable block ciphers designed to have the smallest hardware footprint. In this paper, we present zero-correlation linear approximations and the related-tweakey impossible differential characteristics for different versions of SKINNY .We utilize Mixed Integer Linear Programming (MILP) to search all zero-correlation linear distinguishers for all variants of SKINNY, where the longest distinguisher found reaches 10 rounds. Using a 9-round characteristic, we present 14 and 18-round zero correlation attacks on SKINNY-64-64 and SKINNY- 64-128, respectively. Also, for SKINNY-n-n and SKINNY-n-2n, we construct 13 and 15-round related-tweakey impossible differential characteristics, respectively. Utilizing these characteristics, we propose 23-round related-tweakey impossible differential cryptanalysis by applying the key recovery attack for SKINNY-n-2n and 19-round attack for SKINNY-n-n. To the best of our knowledge, the presented zero-correlation characteristics in this paper are the first attempt to investigate the security of SKINNY against this attack and the results on the related-tweakey impossible differential attack are the best reported ones.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch6.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper doi-10-46586-tosc-v2018-i3-124-162`，实测耗时 `0.001s`）：
  - `skinny64_128_kat_ok`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper doi-10-46586-tosc-v2018-i3-124-162
```
- 关联文件：`src/symagent/analysis/paper_repro_batch6.py`、`src/symagent/analysis/paper_repro_suite.py`
