---
name: paper-eprint-2026-3220-onevec-zk
description: "Paper reproduction playbook for Danilo Gligoroski (2026, eprint-2026-3220-onevec-zk-preimage) - OneVec: Compact Zero-Knowledge Preimage Proofs for SHA3-256 and Ascon-Hash256"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SHA3, ASCON, 1.2-J, eprint-2026-3220-onevec-zk-preimage]
---

# 论文复现指南：OneVec: Compact Zero-Knowledge Preimage Proofs for SHA3-256 and Ascon-Hash256（2026）

## 1. 论文信息与边界声明
- **论文**：Danilo Gligoroski, *"OneVec: Compact Zero-Knowledge Preimage Proofs for SHA3-256 and Ascon-Hash256"*（IACR ePrint 2026/3220，2026，库内 slug `eprint-2026-3220-onevec-zk-preimage`，链接 `https://eprint.iacr.org/2026/3220`）。
- **分类与目标原语**：`1.2-J`｜涉及原语：`sha3`, `ascon`。
- **严格边界**：联合核验 SHA3-256 与 Ascon-Hash 官方摘要向量；不含完整零知识原像电路证明生成。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：提出 OneVec 紧凑单向量二进制表示方法，针对 SHA3-256 与 Ascon-Hash256 的哈希原像知识零知识证明 大幅压缩轮状态约束规模并量化算术/布尔原像电路复杂度。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch6.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2026-3220-onevec-zk-preimage`，实测耗时 `0.0s`）：
  - `sha3_256_kat_ok`: `True`
  - `ascon_hash_len_hex`: `64`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2026-3220-onevec-zk-preimage
```
- 关联文件：`src/symagent/analysis/paper_repro_batch6.py`、`src/symagent/analysis/paper_repro_suite.py`
