---
name: paper-waifi2007-4bit-sboxes
description: "Paper reproduction playbook for Gregor Leander, Axel Poschmann (2007, waifi2007-leander-poschmann-4bit-sboxes) - On the Classification of 4 Bit S-Boxes"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, PRESENT, PRINCE, SKINNY, CRAFT, 1.3-K, waifi2007-leander-poschmann-4bit-sboxes]
---

# 论文复现指南：On the Classification of 4 Bit S-Boxes（2007）

## 1. 论文信息与边界声明
- **论文**：Gregor Leander, Axel Poschmann, *"On the Classification of 4 Bit S-Boxes"*（WAIFI 2007 (LNCS 4547)，2007，库内 slug `waifi2007-leander-poschmann-4bit-sboxes`，链接 `https://doi.org/10.1007/978-3-540-73074-3_13`）。
- **分类与目标原语**：`1.3-K`｜涉及原语：`present`, `prince`, `skinny`, `craft`。
- **严格边界**：联合审计 PRESENT、PRINCE、SKINNY、CRAFT 四个主流最优 4-bit S 盒（精确验证全部 DU=4）。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：将全部 4-bit 双射 S 盒按仿射等价归类并完整刻画 16 个最优 4-bit S 盒等价类（DU=4、NL=4、全部分量次数 ≥2）， 是 PRESENT/GIFT/PRINCE/SKINNY/MIDORI 等轻量级 S 盒选型与 sboxU 仿射等价分类的奠基文献。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch5.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper waifi2007-leander-poschmann-4bit-sboxes`，实测耗时 `0.007s`）：
  - `optimal_4bit_dus`: `{"present": 4, "prince": 4, "skinny": 4, "craft": 4}`
  - `all_du_4`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper waifi2007-leander-poschmann-4bit-sboxes
```
- 关联文件：`src/symagent/analysis/paper_repro_batch5.py`、`src/symagent/analysis/paper_repro_suite.py`
