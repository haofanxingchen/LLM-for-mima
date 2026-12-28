---
name: paper-bak2025-algebraic-cheaplunch
description: "Paper reproduction playbook for Antoine Bak, Augustin Bariant, Aurélien Boeuf, Pierre Briaud, Morten Øygarden, Atharva Phanse (2025, eprint-2025-2040-algebraic-cheaplunch) - The Algebraic CheapLunch: Extending FreeLun..."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, POSEIDON2, 1.1-F, eprint-2025-2040-algebraic-cheaplunch]
---

# 论文复现指南：The Algebraic CheapLunch: Extending FreeLunch Attacks Beyond CICO-1（2025）

## 1. 论文信息与边界声明
- **论文**：Antoine Bak, Augustin Bariant, Aurélien Boeuf, Pierre Briaud, Morten Øygarden, Atharva Phanse, *"The Algebraic CheapLunch: Extending FreeLunch Attacks Beyond CICO-1"*（ePrint 2025/2040，2025；分类 `1.1-F`；库内 slug `eprint-2025-2040-algebraic-cheaplunch`）。
- **原始链接**：https://eprint.iacr.org/2025/2040
- **研究领域与目标原语**：代数攻击、立方攻击与流密码分析（Algebraic / XL / Cube / Superpoly / Correlation）｜关联算法：`poseidon2`。
- **知识库关联攻击基准**：Poseidon2-KoalaBear-t16 algebraic-cico (12/24r)。
- **严格边界**：复现 Poseidon2 缩减轮 CICO 代数插值与部分轮次数增长验证；不含 KoalaBear-t16 12 轮完整多变量 Gröbner 基计算。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `代数攻击、立方攻击与流密码分析（Algebraic / XL / Cube / Superpoly / Correlation）`，针对 `poseidon2` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：将 CRYPTO 2024 的 FreeLunch 零成本 Gröbner 基代数攻击从 CICO-1 推广至高阶 CICO-k（k>1）， 系统研究算术化友好密码上的加权多项式系统建模、初始 Gröbner 基构造与理想次数上界。
- **关键攻击指标（Poseidon2-KoalaBear-t16）**：类型 `algebraic-cico`，攻击/区分轮数 `12/24`，时间 $2^{48.0}$，数据 $2^{0.0}$，内存 $2^{32.0}$。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch9.py::_repro_345_bak2025_cheaplunch`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.003s`（命令：`symagent repro-paper eprint-2025-2040-algebraic-cheaplunch`）。
- **实测核心指标**：
  - `poseidon2_cico_ok`: `True`
  - `partial_2r_interp_degree`: `None`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **超多项式退化与缩放参数边界**：立方攻击中 BLR 线性检验须配合多组独立随机密钥验真以防常量 0 退化；代数（XL/Gröbner/CICO）与快速相关攻击在缩减规模上验证原理，外推至全尺寸须计入矩阵秩与内存指数爆炸。
- **Poseidon2 / AO 素域算术与 CICO 边界**：算术化友好密码基于大素域 $\mathbb{F}_p$ 幂映射 $x^\alpha$，缩减轮小素域（如 $p=257$）的插值/Graeffe/Gröbner 验证用于检验代数增长规律，外推至 64–256 位素域时必须计入 NTT 访存与 Macaulay 矩阵内存下界。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2025-2040-algebraic-cheaplunch
symagent repro-paper eprint-2025-2040-algebraic-cheaplunch --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch9.py`、`src/symagent/analysis/paper_repro_suite.py`
