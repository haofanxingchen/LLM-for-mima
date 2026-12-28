---
name: paper-yadav2025-quantum-sbox-synth
description: "Paper reproduction playbook for Tarun Yadav, Shweta Singh, Sudha Yadav (2025, eprint-2025-1664) - Quantum Synthesis of Large S-Boxes: Heuristic and MILP-Based Transpiled-Depth Optimization"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, AES, 4-tooling, eprint-2025-1664]
---

# 论文复现指南：Quantum Synthesis of Large S-Boxes: Heuristic and MILP-Based Transpiled-Depth Optimization（2025）

## 1. 论文信息与边界声明
- **论文**：Tarun Yadav, Shweta Singh, Sudha Yadav, *"Quantum Synthesis of Large S-Boxes: Heuristic and MILP-Based Transpiled-Depth Optimization"*（ePrint 2025/1664，2025；分类 `4-tooling`；库内 slug `eprint-2025-1664`）。
- **原始链接**：https://eprint.iacr.org/2025/1664
- **研究领域与目标原语**：自动化 MILP / SAT / CP 密码分析建模工具（Automated Solvers & Tooling）｜关联算法：`aes`。
- **严格边界**：核验 AES 8-bit S 盒酉双射可逆性、代数次数 7 与 Grover 查询下界；不含 NISQ u+cx 门级编译深度优化。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `自动化 MILP / SAT / CP 密码分析建模工具（Automated Solvers & Tooling）`，针对 `aes` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Quantum cryptanalysis of block ciphers with Grover’s search requires synthesis of round function, where the non-linear S-boxes dominate the circuit cost. Efficient quantum implementations of these S-boxes are a bottleneck for cryptanalysis. In this work, we address this problem and present new generic strategy for synthesis of quantum circuit for large S-boxes that reduces the NISQ-era transpiled depth after decomposition into the hardware-oriented universal basis gate set u+cx. We...
- **知识库审校注记**：由 SymAgent 自动更新生成；更新时间 2025-09-13，已分类，仍需核验原文。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch13.py::_repro_486_yadav2025_quantum_sbox_synth`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.012s`（命令：`symagent repro-paper eprint-2025-1664`）。
- **实测核心指标**：
  - `aes_sbox_reversible_unitary`: `True`
  - `aes_sbox_deg`: `7`
  - `grover_log2`: `63.651`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **模型完备性与求解器交叉核验**：MILP/SAT/CP 约束若漏掉合法转移会给出虚假高下界，若包含非法转移则会产出伪轨迹；任何最优解必须用真实算法或独立后端（如 CP-SAT vs Z3）交叉验真。
- **AES 有限域与宽轨迹边界**：SubBytes 基于 $\mathrm{GF}(2^8)/(x^8+x^4+x^3+x+1)$（`0x11B`）求逆加仿射变换，4 轮宽轨迹最小活跃 S 盒为 25；任何降轮或组件级结论不得外推为全 10/12/14 轮单密钥破译。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2025-1664
symagent repro-paper eprint-2025-1664 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch13.py`、`src/symagent/analysis/paper_repro_suite.py`
