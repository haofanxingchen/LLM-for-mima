---
name: paper-eprint-2010-375-grostl-coll
description: "Paper reproduction playbook for Kota Ideguchi, Elmar Tischhauser, Bart Preneel (2010, eprint-2010-375) - Improved Collision Attacks on the Reduced-Round Grøstl Hash Function"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, AES, 1.2-I, eprint-2010-375]
---

# 论文复现指南：Improved Collision Attacks on the Reduced-Round Grøstl Hash Function（2010）

## 1. 论文信息与边界声明
- **论文**：Kota Ideguchi, Elmar Tischhauser, Bart Preneel, *"Improved Collision Attacks on the Reduced-Round Grøstl Hash Function"*（ePrint 2010/375，2010，库内 slug `eprint-2010-375`，链接 `https://eprint.iacr.org/2010/375`）。
- **分类与目标原语**：`1.2-I`｜涉及原语：`aes`。
- **严格边界**：精确核验类 Grøstl/AES 8-bit S 盒的 DU=4 与代数次数 7；非降轮完整碰撞搜索。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：Improves collision attacks on reduced-round Grøstl using rebound-style techniques.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch6.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2010-375`，实测耗时 `0.011s`）：
  - `aes_grostl_sbox_du`: `4`
  - `aes_grostl_sbox_deg`: `7`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2010-375
```
- 关联文件：`src/symagent/analysis/paper_repro_batch6.py`、`src/symagent/analysis/paper_repro_suite.py`
