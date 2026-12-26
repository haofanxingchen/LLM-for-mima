---
name: paper-schneier1998-twofish
description: "Paper reproduction playbook for Bruce Schneier, John Kelsey, Doug Whiting, David Wagner, Chris Hall, Niels Ferguson (1998, schneier1998twofish) - Twofish: A 128-Bit Block Cipher"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, TWOFISH, 1.3-B, schneier1998twofish]
---

# 论文复现指南：Twofish: A 128-Bit Block Cipher（1998）

## 1. 论文信息与边界声明
- **论文**：Bruce Schneier, John Kelsey, Doug Whiting, David Wagner, Chris Hall, Niels Ferguson, *"Twofish: A 128-Bit Block Cipher"*（First AES Candidate Conference 1998，1998，库内 slug `schneier1998twofish`，链接 `https://www.schneier.com/academic/paperfiles/paper-twofish-paper.pdf`）。
- **分类与目标原语**：`1.3-B`｜涉及原语：`twofish`。
- **严格边界**：核验 AES 决赛算法 Twofish-128 官方向量、q0/q1 双射性与 4 轮密钥相关 S 盒扩散。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：Specification of the AES finalist Twofish featuring key-dependent S-boxes derived via Reed-Solomon codes, a 4x4 MDS matrix, and PHT.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch5.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper schneier1998twofish`，实测耗时 `0.012s`）：
  - `aes_finalist_kat_ok`: `True`
  - `q0_q1_bijective`: `True`
  - `twofish_4r_avalanche`: `0.49512`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper schneier1998twofish
```
- 关联文件：`src/symagent/analysis/paper_repro_batch5.py`、`src/symagent/analysis/paper_repro_suite.py`
