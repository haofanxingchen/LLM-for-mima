---
name: paper-knudsen2011-block-cipher-companion
description: "Paper reproduction playbook for Lars R. Knudsen, Matthew J. B. Robshaw (2011, knudsen2011block-cipher-companion) - The Block Cipher Companion"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, LED, MIDORI, PRESENT, 1.3-K, knudsen2011block-cipher-companion]
---

# 论文复现指南：The Block Cipher Companion（2011）

## 1. 论文信息与边界声明
- **论文**：Lars R. Knudsen, Matthew J. B. Robshaw, *"The Block Cipher Companion"*（Springer，2011；分类 `1.3-K`；库内 slug `knudsen2011block-cipher-companion`）。
- **原始链接**：https://doi.org/10.1007/978-3-642-17342-4
- **研究领域与目标原语**：对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）｜关联算法：`led, midori, present`。
- **严格边界**：对比 MDS（BN=5）与近 MDS（BN=4）扩散层分支数并核验 PRESENT-80 官方向量；属分组密码专著设计核验。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）`，针对 `led, midori, present` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：系统介绍分组密码的设计、结构与分析方法，覆盖 Feistel/SPN、差分/线性、密钥编排和实现权衡，适合作为平台设计理论的总览教材。
- **知识库审校注记**：老师模块一教材类补充；DOI 指向 Springer 专著。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch11.py::_repro_406_knudsen2011_companion`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.305s`（命令：`symagent repro-paper knudsen2011block-cipher-companion`）。
- **实测核心指标**：
  - `mds_bn`: `5`
  - `almost_mds_bn`: `4`
  - `present_kat_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **设计规范与跨模型一致性**：对算法规范类文献应以官方 KAT 双向一致性与核心组件不变量（DU/NL/deg/BN）为铁律；对工作模式（GCM/GCM-SIV/HCTR2/Adiantum）必须严格区分原语安全与模式误用边界。
- **Midori/Blink 弱密钥不变子空间边界**：Midori64 的对合 S 盒 `Sb0` 存在仿射/非线性不变量，但仅对特定弱密钥类（如 $2^{32}$ 或 $2^{96}$ 弱密钥子集）成立，切勿混淆为全密钥空间破解。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper knudsen2011block-cipher-companion
symagent repro-paper knudsen2011block-cipher-companion --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch11.py`、`src/symagent/analysis/paper_repro_suite.py`
