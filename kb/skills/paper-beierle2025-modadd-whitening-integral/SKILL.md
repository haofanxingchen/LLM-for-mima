---
name: paper-beierle2025-modadd-whitening-integral
description: "Paper reproduction playbook for Christof Beierle, Phil Hebborn, Gregor Leander, Yevhen Perehuda (2025, eprint-2025-1050) - Integral Resistance of Block Ciphers with Key Whitening by Modular Addition"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, 1.1-E, eprint-2025-1050]
---

# 论文复现指南：Integral Resistance of Block Ciphers with Key Whitening by Modular Addition（2025）

## 1. 论文信息与边界声明
- **论文**：Christof Beierle, Phil Hebborn, Gregor Leander, Yevhen Perehuda, *"Integral Resistance of Block Ciphers with Key Whitening by Modular Addition"*（ePrint 2025/1050，2025；分类 `1.1-E`；库内 slug `eprint-2025-1050`）。
- **原始链接**：https://eprint.iacr.org/2025/1050
- **研究领域与目标原语**：积分、可分性与单项式预测分析（Integral / Division Property / Zero-Sum）｜关联算法：`present`。
- **严格边界**：在 4-bit S 盒上对比 XOR 与模加密钥白化对子空间积分和的影响，验证全集双射零和保留而子空间进位破坏低次平衡；属组件级机制验证。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `积分、可分性与单项式预测分析（Integral / Division Property / Zero-Sum）`，针对 `present` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Presents a unified framework for analyzing integral resistance of primitives with word-wise modular-addition key whitening, filling the gap in security arguments for modular-addition key addition and avoiding the heavy cost of XOR-whitening models.
- **知识库审校注记**：2025 年模加密钥白化下的积分安全性下界；与 ARX 设计理论相关。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch9.py::_repro_323_beierle2025_modadd_whitening`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper eprint-2025-1050`）。
- **实测核心指标**：
  - `full_set_modadd_always_zero`: `True`
  - `subspace_xor_distinct_sums`: `2`
  - `subspace_modadd_distinct_sums`: `8`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **充分条件边界与高阶可整除性**：传统可分性给出的平衡位是充分而非必要条件（未知不代表不平衡）；扩展至三子集可分性、单项式预测或 Split-and-Cancel 时，务必在多组随机密钥下实测异或和为 0 以排除位序错误。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2025-1050
symagent repro-paper eprint-2025-1050 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch9.py`、`src/symagent/analysis/paper_repro_suite.py`
