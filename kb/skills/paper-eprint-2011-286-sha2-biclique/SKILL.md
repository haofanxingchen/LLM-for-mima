---
name: paper-eprint-2011-286-sha2-biclique
description: "Paper reproduction playbook for Dmitry Khovratovich, Christian Rechberger, Alexandra Savelieva (2011, eprint-2011-286) - Bicliques for Preimages: Attacks on Skein-512 and the SHA-2 Family"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SHA256, SHA512, 1.2-J, eprint-2011-286]
---

# 论文复现指南：Bicliques for Preimages: Attacks on Skein-512 and the SHA-2 Family（2011）

## 1. 论文信息与边界声明
- **论文**：Dmitry Khovratovich, Christian Rechberger, Alexandra Savelieva, *"Bicliques for Preimages: Attacks on Skein-512 and the SHA-2 Family"*（ePrint 2011/286，2011，库内 slug `eprint-2011-286`，链接 `https://eprint.iacr.org/2011/286`）。
- **分类与目标原语**：`1.2-J`｜涉及原语：`sha256`, `sha512`。
- **严格边界**：核验 SHA-256 与 SHA-512 FIPS 180-4 官方向量；非完整双团原像穷举。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：We present the new concept of biclique as a tool for preimage attacks, which employs many powerful techniques from differential cryptanalysis of block ciphers and hash functions. The new tool has proved to be widely applicable by inspiring many authors to publish new results of the full versions of AES, KASUMI, IDEA, Square, and others. In this paper, we demonstrate how our concept results in the first cryptanalysis of the Skein hash function, and describe an attack on the SHA-2 hash function with more rounds than before.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch6.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2011-286`，实测耗时 `0.0s`）：
  - `sha256_kat_ok`: `True`
  - `sha512_kat_ok`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2011-286
```
- 关联文件：`src/symagent/analysis/paper_repro_batch6.py`、`src/symagent/analysis/paper_repro_suite.py`
