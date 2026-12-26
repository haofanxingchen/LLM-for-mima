---
name: paper-nist-sp800-38d-aes-gcm
description: "Paper reproduction playbook for Morris Dworkin (2007, nist-sp800-38d-aes-gcm) - Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC (NIST SP 800-38D)"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, AES-GCM, 1.3-B, nist-sp800-38d-aes-gcm]
---

# 论文复现指南：Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC (NIST SP 800-38D)（2007）

## 1. 论文信息与边界声明
- **论文**：Morris Dworkin, *"Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC (NIST SP 800-38D)"*（NIST Special Publication 800-38D，2007，库内 slug `nist-sp800-38d-aes-gcm`，链接 `https://csrc.nist.gov/publications/detail/sp/800-38d/final`）。
- **分类与目标原语**：`1.3-B`｜涉及原语：`aes-gcm`。
- **严格边界**：核验 NIST SP 800-38D AES-128-GCM Test Case 1 & 2 官方向量与双向加解密一致性。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：Official NIST specification of AES-GCM authenticated encryption combining AES-CTR with GHASH universal hashing over GF(2^128).

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch5.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper nist-sp800-38d-aes-gcm`，实测耗时 `0.001s`）：
  - `nist_sp800_38d_tc1_tc2_ok`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper nist-sp800-38d-aes-gcm
```
- 关联文件：`src/symagent/analysis/paper_repro_batch5.py`、`src/symagent/analysis/paper_repro_suite.py`
