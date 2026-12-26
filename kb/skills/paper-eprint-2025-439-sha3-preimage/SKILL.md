---
name: paper-eprint-2025-439-sha3-preimage
description: "Paper reproduction playbook for Zhongyi Zhang, Chengan Hou, Meicheng Liu (2025, eprint-2025-439-sha3-preimage) - Preimage Attacks on up to 5 Rounds of SHA-3 Using Internal Differentials"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SHA3, 1.2-J, eprint-2025-439-sha3-preimage]
---

# 论文复现指南：Preimage Attacks on up to 5 Rounds of SHA-3 Using Internal Differentials（2025）

## 1. 论文信息与边界声明
- **论文**：Zhongyi Zhang, Chengan Hou, Meicheng Liu, *"Preimage Attacks on up to 5 Rounds of SHA-3 Using Internal Differentials"*（EUROCRYPT 2025 / ePrint 2025/439，2025，库内 slug `eprint-2025-439-sha3-preimage`，链接 `https://eprint.iacr.org/2025/439`）。
- **分类与目标原语**：`1.2-J`（杂凑原像与海绵结构分析）｜涉及原语：`sha3`。
- **严格边界**：提取并验证 Keccak/SHA-3 5-bit chi 层的精确二次代数次数（deg=2）、DU=8、NL=8；非 5 轮 SHA-3 完整原像。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：分析海绵/置换非线性层的正向与逆向代数次数非对称性及降轮特征边界。
2. **摘要要点**：Introduces squeeze meet-in-the-middle preimage attacks using internal differentials and a value-difference distribution table; obtains 5-round preimages for SHAKE128, SHA3-224, SHA3-256 and SHAKE256.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch3.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2025-439-sha3-preimage`，实测耗时 `0.011s`）：
  - `keccak_chi_du`: `8`
  - `keccak_chi_nl`: `8.0`
  - `keccak_chi_deg`: `2`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2025-439-sha3-preimage
```
- 关联文件：`src/symagent/analysis/paper_repro_batch3.py`、`src/symagent/analysis/paper_repro_suite.py`
