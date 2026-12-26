---
name: paper-aes1998-serpent
description: "Paper reproduction playbook for Ross Anderson, Eli Biham, Lars R. Knudsen (1998, aes1998-anderson-biham-knudsen-serpent) - Serpent: A Proposal for the Advanced Encryption Standard"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SERPENT, 1.3-B, aes1998-anderson-biham-knudsen-serpent]
---

# 论文复现指南：Serpent: A Proposal for the Advanced Encryption Standard（1998）

## 1. 论文信息与边界声明
- **论文**：Ross Anderson, Eli Biham, Lars R. Knudsen, *"Serpent: A Proposal for the Advanced Encryption Standard"*（NIST First AES Candidate Conference (1998)，1998，库内 slug `aes1998-anderson-biham-knudsen-serpent`，链接 `https://www.cl.cam.ac.uk/~rja14/serpent.html`）。
- **分类与目标原语**：`1.3-B`｜涉及原语：`serpent`。
- **严格边界**：核验 Serpent NESSIE 官方向量并对全部 8 套 4-bit S 盒执行密码学属性审计。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：AES 竞赛亚军分组密码 Serpent 设计规范：32 轮位切片 SPN、8 个各异的最优 4-bit S 盒与 高扩散 128-bit 线性变换 LT，以保守高安全边际著称。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch5.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper aes1998-anderson-biham-knudsen-serpent`，实测耗时 `0.018s`）：
  - `serpent_sbox_audit_ok`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper aes1998-anderson-biham-knudsen-serpent
```
- 关联文件：`src/symagent/analysis/paper_repro_batch5.py`、`src/symagent/analysis/paper_repro_suite.py`
