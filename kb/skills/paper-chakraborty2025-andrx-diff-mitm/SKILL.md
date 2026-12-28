---
name: paper-chakraborty2025-andrx-diff-mitm
description: "Paper reproduction playbook for Debasmita Chakraborty, Soumya Sahoo, Phuong Hoa Nguyen, Santanu Sarkar (2025, curated-2025-automated-differential-mitm-andrx) - An Automated Model to Search For Differential Meet-In-The..."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SIMON, SIMECK, 1.1-G, curated-2025-automated-differential-mitm-andrx]
---

# 论文复现指南：An Automated Model to Search For Differential Meet-In-The-Middle Attack: Applications to AndRX Ciphers（2025）

## 1. 论文信息与边界声明
- **论文**：Debasmita Chakraborty, Soumya Sahoo, Phuong Hoa Nguyen, Santanu Sarkar, *"An Automated Model to Search For Differential Meet-In-The-Middle Attack: Applications to AndRX Ciphers"*（ePrint 2025/1249，2025；分类 `1.1-G`；库内 slug `curated-2025-automated-differential-mitm-andrx`）。
- **原始链接**：https://eprint.iacr.org/2025/1249
- **研究领域与目标原语**：结构攻击、相关密钥、滑移、双团与猜测确定（Structural / RK / Slide / Biclique / Autoguess）｜关联算法：`simon, simeck`。
- **严格边界**：联合核验 SIMON32/64 官方向量与 Simeck 4 轮差分分析基元；不含高轮 AndRX 完整差分 MITM 密钥恢复。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `结构攻击、相关密钥、滑移、双团与猜测确定（Structural / RK / Slide / Biclique / Autoguess）`，针对 `simon, simeck` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：给出面向 AndRX 的 bit-level CP 模型，自动构造差分 MITM 攻击，并结合等价子密钥、 选择性猜测、并行划分等优化；在 SIMON/Simeck 上改进多组轮数结果。
- **知识库审校注记**：2025；与平台 CP-SAT 后端最接近的 MITM 自动化建模参考。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch10.py::_repro_359_chakraborty2025_andrx_diff_mitm`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper curated-2025-automated-differential-mitm-andrx`）。
- **实测核心指标**：
  - `simeck_4r_diff_ok`: `True`
  - `simon32_kat_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **攻击前提与密钥空间边界**：滑移、不变子空间与弱密钥攻击强依赖特定轮常量或弱密钥子集；双团（Biclique）仅提供相对穷举的常数比特加速（如 1–2 bit），不可误述为实用级破解。
- **SIMON / Simeck AND 门二次非线性**：轮函数 $f(x)=(x^{\lll 1}\& x^{\lll 8})\oplus x^{\lll 2}$ 具有显著的差分壳聚类与低代数次数特性，单条 trail 概率常低估真实差分壳概率数个数量级。
- **Simeck 移位参数与聚类效应**：Simeck 采用 `(0, 5, 1)` 循环移位而非 SIMON 的 `(1, 8, 2)`，且轮密钥复用轮函数本身，动态密钥猜测与路径聚类须按正确参数建模。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper curated-2025-automated-differential-mitm-andrx
symagent repro-paper curated-2025-automated-differential-mitm-andrx --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch10.py`、`src/symagent/analysis/paper_repro_suite.py`
