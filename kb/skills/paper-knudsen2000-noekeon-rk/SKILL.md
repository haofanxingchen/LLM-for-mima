---
name: paper-knudsen2000-noekeon-rk
description: "Paper reproduction playbook for Lars R. Knudsen, Vincent Rijmen (2000, knudsen2000noekeon-rk) - Related-Key Differential Attack on Direct-Mode NOEKEON"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, NOEKEON, 1.1-A, knudsen2000noekeon-rk]
---

# 论文复现指南：Related-Key Differential Attack on Direct-Mode NOEKEON（2000）

## 1. 论文信息与边界声明
- **论文**：Lars R. Knudsen, Vincent Rijmen, *"Related-Key Differential Attack on Direct-Mode NOEKEON"*（NESSIE Public Report 2000，2000，库内 slug `knudsen2000noekeon-rk`，链接 `https://gro.noekeon.org/`）。
- **分类与目标原语**：`1.1-A`（差分分析与相关密钥差分）｜涉及原语：`noekeon`。
- **严格边界**：对比 NOEKEON Direct 与 Indirect 模式在单比特主密钥差分下的工作密钥扩散度（1 bit vs >=40 bits），验证 Indirect 模式的防护机制。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：精确建模非线性层差分均匀度（DU）、模加/AND-RX 转移概率或最小活跃 S 盒下界，并在降轮或组件级实测验证差分传播规律。
2. **摘要要点**：Demonstrates related-key differential vulnerabilities of Direct-Mode NOEKEON due to its trivial key schedule, motivating Indirect Mode.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch3.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper knudsen2000noekeon-rk`，实测耗时 `0.0s`）：
  - `direct_working_key_diff_hw`: `1`
  - `indirect_working_key_diff_hw`: `63`
  - `indirect_diffuses_key_diff`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper knudsen2000noekeon-rk
```
- 关联文件：`src/symagent/analysis/paper_repro_batch3.py`、`src/symagent/analysis/paper_repro_suite.py`
