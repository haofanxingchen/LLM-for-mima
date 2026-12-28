---
name: paper-baum2023-faest-vole
description: "Paper reproduction playbook for Carsten Baum, Lennart Braun, Cyprien Delpech de Saint Guilhem, Michael Klooß, Emmanuela Orsini, Lawrence Roy, Peter Scholl (2023, eprint-2023-996-faest) - Publicly Verifiable Zero-Knowl..."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, AES, 1.3-K, eprint-2023-996-faest]
---

# 论文复现指南：Publicly Verifiable Zero-Knowledge and Post-Quantum Signatures from VOLE-in-the-Head（2023）

## 1. 论文信息与边界声明
- **论文**：Carsten Baum, Lennart Braun, Cyprien Delpech de Saint Guilhem, Michael Klooß, Emmanuela Orsini, Lawrence Roy, Peter Scholl, *"Publicly Verifiable Zero-Knowledge and Post-Quantum Signatures from VOLE-in-the-Head"*（CRYPTO 2023 / ePrint 2023/996，2023；分类 `1.3-K`；库内 slug `eprint-2023-996-faest`）。
- **原始链接**：https://eprint.iacr.org/2023/996
- **研究领域与目标原语**：对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）｜关联算法：`aes`。
- **严格边界**：在 GF(2^8) 上验证 32 组 VOLE 线性相关性 u·Δ+v=w 与底层 AES-128 单向函数官方向量；非完整 FAEST 签名协议。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）`，针对 `aes` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：提出基于 VOLE-in-the-Head 与标准 AES 对称原语的后量子数字签名方案 FAEST（NIST 附加签名竞赛候选）， 展示经典对称分组密码作为零知识后量子签名底层单向函数的前沿范式。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch11.py::_repro_422_baum2023_faest_vole`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper eprint-2023-996-faest`）。
- **实测核心指标**：
  - `vole_gf256_correlation_32_ok`: `True`
  - `aes128_owf_kat_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **设计规范与跨模型一致性**：对算法规范类文献应以官方 KAT 双向一致性与核心组件不变量（DU/NL/deg/BN）为铁律；对工作模式（GCM/GCM-SIV/HCTR2/Adiantum）必须严格区分原语安全与模式误用边界。
- **AES 有限域与宽轨迹边界**：SubBytes 基于 $\mathrm{GF}(2^8)/(x^8+x^4+x^3+x+1)$（`0x11B`）求逆加仿射变换，4 轮宽轨迹最小活跃 S 盒为 25；任何降轮或组件级结论不得外推为全 10/12/14 轮单密钥破译。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2023-996-faest
symagent repro-paper eprint-2023-996-faest --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch11.py`、`src/symagent/analysis/paper_repro_suite.py`
