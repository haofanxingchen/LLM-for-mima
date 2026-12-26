---
name: paper-hadipour2024-sboxanalyzer
description: Paper reproduction playbook for Hadipour-Nageler-Eichlseder SboxAnalyzer (FBCT/UBCT/LBCT invariants and pure-Python minimized SAT CNF & MILP inequality export for 4-bit S-boxes).
roles: lead, theorist, experimenter
tags: [paper-reproduction, sboxanalyzer, BCT, FBCT, UBCT, LBCT, DLCT, CNF, MILP, S-box]
---

# 论文复现指南：SboxAnalyzer — 高阶回旋镖表与自动 CNF/MILP 约束化简

## 1. 论文与工具背景
- **参考工具与文献**：Hosein Hadipour, Marcel Nageler, Maria Eichlseder (*SboxAnalyzer*)；关联理论：Cid et al. BCT（EUROCRYPT 2018）、Wang–Peyrin UBCT/LBCT（ToSC 2019）、Boukerrou et al. FBCT（ToSC 2020）、Bar-On et al. DLCT（EUROCRYPT 2019）。
- **复现目标**：在无 SageMath / 外部 ESPRESSO 二进制的纯 Python 环境中，实现 4-bit S 盒的完整密码学表（DDT/LAT/BCT/FBCT/UBCT/LBCT/DLCT）、数学不变量自检，以及基于 Quine-McCluskey 素蕴含项 + 贪心集合覆盖的 SAT CNF 与 MILP 线性不等式自动导出与全表精确性复核。

## 2. 平台实测复现数据（6 个主流轻量级 4-bit S 盒）

| 算法 | DU | NL | BU (BCT) | FBCT | DLCT max | 代数次数 | 全部不变量 | DDT CNF 子句数（压缩比） | BCT CNF 子句数（压缩比） |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: |
| PRESENT | 4 | 4.0 | 16 | 8 | 8 | 3 | ✅ | 42 (×3.79) | 39 (×2.74) |
| GIFT-64 | 6 | 4.0 | 16 | 8 | 8 | 3 | ✅ | 36 (×4.36) | 35 (×2.91) |
| RECTANGLE | 4 | 4.0 | 16 | 8 | 8 | 3 | ✅ | 36 (×4.42) | 31 (×3.45) |
| SKINNY-4 | 4 | 4.0 | 16 | 8 | 8 | 3 | ✅ | 32 (×4.97) | 26 (×3.96) |
| MIDORI-Sb0 | 4 | 4.0 | 16 | 8 | 8 | 3 | ✅ | 48 (×3.31) | 42 (×2.55) |
| PRINCE | 4 | 4.0 | 10 | 4 | 4 | 3 | ✅ | 57 (×2.63) | 52 (×2.02) |

- 全部 6 个 S 盒均独立通过以下数学不变量校验：
  - $\sum_{\Delta_o}\mathrm{UBCT}(\Delta_i,\Delta_o,\nabla_o) = \mathrm{BCT}(\Delta_i,\nabla_o)$；
  - $\sum_{\nabla_i}\mathrm{LBCT}(\Delta_i,\nabla_i,\nabla_o) = \mathrm{BCT}(\Delta_i,\nabla_o)$；
  - $\mathrm{BCT} \ge \mathrm{DDT}$、BCT 全偶数、边界恒为 $2^n$、FBCT 对称；
  - 导出的每条 CNF 子句与 MILP 不等式均经 256 个输入输出点穷举验证（`allowed_ok && forbidden_ok == True`）。
- 结构洞察：**PRINCE S 盒**在 6 个 4-bit S 盒中拥有明显更优的高阶连接抗性（`BU=10, FBCT=4, DLCT=4`），代价是其 DDT/BCT 不可行域碎片化更强（需要 57 / 52 条 CNF 子句）。

## 3. 复现入口与关联文件
- 实现：[sbox_analyzer.py](file:///d:/毕设相关/symagent/src/symagent/analysis/sbox_analyzer.py)
- Agent 工具：`analyze_sbox`（设 `export_constraints="ddt|lat|bct|fbct|dlct"`）
- 测试：[test_platform_improvements.py](file:///d:/毕设相关/symagent/tests/test_platform_improvements.py)
