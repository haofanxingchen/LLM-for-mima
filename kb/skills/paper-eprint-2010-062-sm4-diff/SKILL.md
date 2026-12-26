---
name: paper-eprint-2010-062-sm4-diff
description: "Paper reproduction playbook for Bozhan Su, Wenling Wu, Wentao Zhang (2010, eprint-2010-062) - Differential Cryptanalysis of SMS4 Block Cipher"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SM4, 1.1-A, eprint-2010-062]
---

# 论文复现指南：Differential Cryptanalysis of SMS4 Block Cipher（2010）

## 1. 论文信息与边界声明
- **论文**：Bozhan Su, Wenling Wu, Wentao Zhang, *"Differential Cryptanalysis of SMS4 Block Cipher"*（ePrint 2010/062，2010，库内 slug `eprint-2010-062`，链接 `https://eprint.iacr.org/2010/062`）。
- **分类与目标原语**：`1.1-A`（差分分析与相关密钥差分）｜涉及原语：`sm4`。
- **严格边界**：精确核验 SM4 8-bit S 盒的 DU=4 与代数次数 7；非 22/23 轮完整差分密钥恢复。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：精确建模非线性层差分均匀度（DU）、模加/AND-RX 转移概率或最小活跃 S 盒下界，并在降轮或组件级实测验证差分传播规律。
2. **摘要要点**：SMS4 is a 128-bit block cipher used in the WAPI standard for wireless networks in China. In this paper, we analyze the security of SMS4 block cipher against differential cryptanalysis. Firstly, we prove three theorems and one corollary that reflect relationships of 5- and 6-round SMS4. Nextly, by these relationships, we clarify the minimum number of differentially active S-boxes in 6-, 7- and 12-round SMS4 respectively. Finally, based on the above results, we present a family of about $2^{14}$ differential characteristics for 19-round SMS4, which leads to an attack on 23-round SMS4 with $2^{115}$ chosen plaintexts and $2^{124.3}$ encryptions. Our attack is the best known attack on SMS4 so far.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch4.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2010-062`，实测耗时 `0.011s`）：
  - `sm4_sbox_du`: `4`
  - `sm4_sbox_deg`: `7`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2010-062
```
- 关联文件：`src/symagent/analysis/paper_repro_batch4.py`、`src/symagent/analysis/paper_repro_suite.py`
