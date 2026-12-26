---
name: method-sboxu-equivalence-audit
description: "sboxU-style S-box cryptographic invariant audit & exact 4-bit affine equivalence solver: CCZ-invariant DDT/LAT spectra, differential/linear branch numbers, ANF component degree spectrum, graph algebraic immunity, and verified affine witnesses."
roles: lead, theorist, experimenter
tags: [sboxU, S-box, CCZ-equivalence, affine-equivalence, branch-number, algebraic-immunity, boomerang, optimal-4bit]
---

# 方法指南：`sboxU` 范式 S 盒不变量审计与精确仿射等价判定

## 1. 核心能力
借鉴 Léo Perrin 的 **sboxU** 库，在 `src/symagent/analysis/sbox_analyzer.py` 提供纯 Python 精确分析：
- **CCZ 不变量指纹**：完整 DDT 频谱与 `|LAT|` 频谱（若两 S 盒指纹不等，可立即严格证明既非仿射等价亦非 CCZ 等价）。
- **分支数与代数指标**：差分分支数 $\text{BN}_d$、线性分支数 $\text{BN}_l$、全部分量函数 ANF 次数直方图、4-bit 图代数免疫度、回旋镖均匀度与最优 4-bit（Leander–Poschmann）判定。
- **精确 4-bit 仿射等价回溯求解器**：`check_affine_equivalence(s1, s2)` 搜索可逆 $4 \times 4$ 矩阵 $(A, B)$ 与常数 $(a, b)$ 使 $S_2(x) = A \cdot S_1(B \cdot x \oplus b) \oplus a$，并在全部 16 个输入点独立验算见证。

## 2. 平台调用入口
- Agent 工具：`run_advanced_primitive(primitive="sbox_invariants_and_equiv", cipher="present", params={"compare_cipher": "gift"})`
- 源码：[sbox_analyzer.py](file:///d:/毕设相关/symagent/src/symagent/analysis/sbox_analyzer.py)

## 3. 严格边界
- 精确仿射等价回溯求解器目前面向 4-bit 双射 S 盒（耗时 `<10ms`）；8-bit 通用 EA/CCZ 等价判定需接入外部 C++/Sage 版 `sboxU`。
