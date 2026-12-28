---
name: paper-palaniswamy2026-meridian-toroid
description: "Paper reproduction playbook for Basker Palaniswamy, Paolo Palmieri (2026, eprint-2026-856) - MERIDIAN-v3.1: A Toroid-Inspired Block Cipher, Hash Function and AEAD for Constrained"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, AES, 1.3-K, eprint-2026-856]
---

# 论文复现指南：MERIDIAN-v3.1: A Toroid-Inspired Block Cipher, Hash Function and AEAD for Constrained（2026）

## 1. 论文信息与边界声明
- **论文**：Basker Palaniswamy, Paolo Palmieri, *"MERIDIAN-v3.1: A Toroid-Inspired Block Cipher, Hash Function and AEAD for Constrained"*（ePrint 2026/856，2026；分类 `1.3-K`；库内 slug `eprint-2026-856`）。
- **原始链接**：https://eprint.iacr.org/2026/856
- **研究领域与目标原语**：对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）｜关联算法：`aes`。
- **严格边界**：核验 MERIDIAN-v3.1 所用 FIPS-197 S 盒 DU=4 与 ℤ₄×ℤ₄ 环面循环平移双射性；非完整 MERIDIAN AEAD/Hash 套件。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）`，针对 `aes` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：MERIDIAN-v3.1 is a family built from one round function: a 16-round block cipher with the AES-128 interface and the FIPS-197 S-box, keyless permutations P₂, P₄ and the 32-round P₄×, sponge hashes Hash-256 (P₄) and Hash-512 (P₄×), both with capacity 384, a keyed-duplex AEAD with a 256-bit tag and a leakage-resilient tag check, a nonce-misuse-resistant SIV mode, and v3.1-GCM. The 4×4 byte state is read as the torus ℤ₄×ℤ₄. A round applies the S-box with a rotation steered by two backward...
- **知识库审校注记**：由 SymAgent 自动更新生成；更新时间 2026-12-07，已分类，仍需核验原文。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch11.py::_repro_434_palaniswamy2026_meridian`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.011s`（命令：`symagent repro-paper eprint-2026-856`）。
- **实测核心指标**：
  - `aes_sbox_du`: `4`
  - `torus_z4xz4_bijective`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **设计规范与跨模型一致性**：对算法规范类文献应以官方 KAT 双向一致性与核心组件不变量（DU/NL/deg/BN）为铁律；对工作模式（GCM/GCM-SIV/HCTR2/Adiantum）必须严格区分原语安全与模式误用边界。
- **AES 有限域与宽轨迹边界**：SubBytes 基于 $\mathrm{GF}(2^8)/(x^8+x^4+x^3+x+1)$（`0x11B`）求逆加仿射变换，4 轮宽轨迹最小活跃 S 盒为 25；任何降轮或组件级结论不得外推为全 10/12/14 轮单密钥破译。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2026-856
symagent repro-paper eprint-2026-856 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch11.py`、`src/symagent/analysis/paper_repro_suite.py`
