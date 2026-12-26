---
name: paper-eprint-2013-626-sm4-linear
description: "Paper reproduction playbook for Mingjie Liu, Jiazhe Chen (2013, eprint-2013-626) - Improved Linear Attacks on the Chinese Block Cipher Standard"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SM4, 1.1-B, eprint-2013-626]
---

# 论文复现指南：Improved Linear Attacks on the Chinese Block Cipher Standard（2013）

## 1. 论文信息与边界声明
- **论文**：Mingjie Liu, Jiazhe Chen, *"Improved Linear Attacks on the Chinese Block Cipher Standard"*（ePrint 2013/626，2013，库内 slug `eprint-2013-626`，链接 `https://doi.org/10.1007/s11390-014-1495-9`）。
- **分类与目标原语**：`1.1-B`｜涉及原语：`sm4`。
- **严格边界**：核验 SM4 官方向量与 8-bit S 盒 DU=4；非 23 轮完整线性密钥恢复。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：The block cipher used in the Chinese Wireless LAN Standard (WAPI), SMS4, was recently renamed as SM4, and became the block cipher standard issued by the Chinese government. This paper improves the previous linear cryptanalysis of SMS4 by giving the first 19-round one-dimensional approximations. The 19-round approximations hold with bias 2^{&#8722;62.27}; we use one of them to leverage a linear attack on 23-round SMS4. Our attack improves the previous 23-round attacks by reducing the time complexity. Furthermore, the data complexity of our attack is further improved by the multidimensional linear approach.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch6.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2013-626`，实测耗时 `0.011s`）：
  - `sm4_kat_ok`: `True`
  - `sm4_sbox_du`: `4`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2013-626
```
- 关联文件：`src/symagent/analysis/paper_repro_batch6.py`、`src/symagent/analysis/paper_repro_suite.py`
