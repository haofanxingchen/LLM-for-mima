---
name: paper-ijcis2012-present-rectified
description: "Paper reproduction playbook for Manoj Kumar (2012, crossref-10-5121-ijcis-2012-2404) - Rectified Differential Cryptanalysis of 16 Round Present"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, PRESENT, 1.1-A, crossref-10-5121-ijcis-2012-2404]
---

# 论文复现指南：Rectified Differential Cryptanalysis of 16 Round Present（2012）

## 1. 论文信息与边界声明
- **论文**：Manoj Kumar, *"Rectified Differential Cryptanalysis of 16 Round Present"*（International Journal on Cryptography and Information Security，2012，库内 slug `crossref-10-5121-ijcis-2012-2404`，链接 `https://doi.org/10.5121/ijcis.2012.2404`）。
- **分类与目标原语**：`1.1-A`｜涉及原语：`present`。
- **严格边界**：精确计算 PRESENT 4-bit S 盒完整 DDT 最大值（4）；非 16 轮完整差分密钥恢复。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：In this paper, we have suggested rectifications in differential cryptanalysis of ultra-lightweight block cipher PRESENT reduced to 16 rounds. We have shown that proposed differential attack by Wang [3] on 16 round PRESENT can recover at the most 30 subkey bits, although the author has claimed to recover 32 bits of subkey for last two rounds. We have also computed data complexity and success probability for recovering 30 subkey bits accordingly by the differential attack on 16 round PRESENT.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch6.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper crossref-10-5121-ijcis-2012-2404`，实测耗时 `0.0s`）：
  - `present_ddt_max`: `4`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper crossref-10-5121-ijcis-2012-2404
```
- 关联文件：`src/symagent/analysis/paper_repro_batch6.py`、`src/symagent/analysis/paper_repro_suite.py`
