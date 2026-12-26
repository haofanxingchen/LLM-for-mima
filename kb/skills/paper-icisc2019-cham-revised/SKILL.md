---
name: paper-icisc2019-cham-revised
description: "Paper reproduction playbook for Dongyoung Roh, Bonwook Koo, Younghoon Jung, Il Woong Jeong, Dong-Geon Lee, Daesung Kwon, Woo-Hwan Kim (2019, doi-10-1007-978-3-030-40921-0-1) - Revised Version of Block Cipher CHAM"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, CHAM, 1.3-B, doi-10-1007-978-3-030-40921-0-1]
---

# 论文复现指南：Revised Version of Block Cipher CHAM（2019）

## 1. 论文信息与边界声明
- **论文**：Dongyoung Roh, Bonwook Koo, Younghoon Jung, Il Woong Jeong, Dong-Geon Lee, Daesung Kwon, Woo-Hwan Kim, *"Revised Version of Block Cipher CHAM"*（DOI 10.1007/978-3-030-40921-0_1，2019，库内 slug `doi-10-1007-978-3-030-40921-0-1`，链接 `https://doi.org/10.1007/978-3-030-40921-0_1`）。
- **分类与目标原语**：`1.3-B`｜涉及原语：`cham`。
- **严格边界**：核验 CHAM-64/128 修订版 88 轮 ARX GFN 双向加解密一致性。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：聚焦对称密码核心非线性/线性组件、标准测试向量与降轮攻击复杂度界限的可验证刻画。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch5.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper doi-10-1007-978-3-030-40921-0-1`，实测耗时 `0.0s`）：
  - `cham64_128_roundtrip_ok`: `True`
  - `cham64_128_ct`: `3c45bc63fadc4ebf`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper doi-10-1007-978-3-030-40921-0-1
```
- 关联文件：`src/symagent/analysis/paper_repro_batch5.py`、`src/symagent/analysis/paper_repro_suite.py`
