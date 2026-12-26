---
name: paper-eprint-2020-1143-rescue-prime
description: "Paper reproduction playbook for Alan Szepieniec, Tomer Ashur, Siemen Dhooghe (2020, eprint-2020-1143-rescue-prime) - Rescue-Prime: a Standard Specification (SoK)"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, RESCUE-PRIME, 1.3-H, eprint-2020-1143-rescue-prime]
---

# 论文复现指南：Rescue-Prime: a Standard Specification (SoK)（2020）

## 1. 论文信息与边界声明
- **论文**：Alan Szepieniec, Tomer Ashur, Siemen Dhooghe, *"Rescue-Prime: a Standard Specification (SoK)"*（ePrint 2020/1143，2020，库内 slug `eprint-2020-1143-rescue-prime`，链接 `https://eprint.iacr.org/2020/1143`）。
- **分类与目标原语**：`1.3-H`｜涉及原语：`rescue-prime`。
- **严格边界**：在 Goldilocks 素域上精确验证 Rescue-Prime 交替 x^7 / x^{1/7} 幂映射双射与 4x4 MDS 全扩散。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：系统化梳理并标准化面向 STARK 的算术化友好海绵哈希 Rescue-Prime（交替正向幂次 x^alpha 与逆幂次 x^{1/alpha}）， 同时作为 Marvell/Rescue 系列设计原则与代数安全分析的 SoK 综述。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch5.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2020-1143-rescue-prime`，实测耗时 `0.007s`）：
  - `bijection_ok`: `True`
  - `full_4elem_diffusion`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2020-1143-rescue-prime
```
- 关联文件：`src/symagent/analysis/paper_repro_batch5.py`、`src/symagent/analysis/paper_repro_suite.py`
