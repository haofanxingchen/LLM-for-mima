---
name: paper-rfc4269-seed
description: "Paper reproduction playbook for H. J. Lee, S. J. Lee, J. H. Yoon, D. H. Cheon, J. I. Lee (2005, rfc4269-seed) - The SEED Encryption Algorithm (IETF RFC 4269)"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SEED, 1.3-B, rfc4269-seed]
---

# 论文复现指南：The SEED Encryption Algorithm (IETF RFC 4269)（2005）

## 1. 论文信息与边界声明
- **论文**：H. J. Lee, S. J. Lee, J. H. Yoon, D. H. Cheon, J. I. Lee, *"The SEED Encryption Algorithm (IETF RFC 4269)"*（IETF RFC 4269 / ISO-IEC 18033-3，2005，库内 slug `rfc4269-seed`，链接 `https://datatracker.ietf.org/doc/html/rfc4269`）。
- **分类与目标原语**：`1.3-B`｜涉及原语：`seed`。
- **严格边界**：核验 ISO/IEC 18033-3 / RFC 4269 SEED-128 官方向量并实测 16 轮 Feistel 雪崩扩散。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：Official IETF specification of the Korean 128-bit 16-round Feistel block cipher standard SEED.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch5.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper rfc4269-seed`，实测耗时 `0.0s`）：
  - `rfc4269_kat_ok`: `True`
  - `seed_avalanche`: `0.50415`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper rfc4269-seed
```
- 关联文件：`src/symagent/analysis/paper_repro_batch5.py`、`src/symagent/analysis/paper_repro_suite.py`
