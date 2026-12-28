---
name: paper-m47-lowmc-2021-2024-algebraic
description: "Paper reproduction playbook for Itai Dinur (EUROCRYPT 2021), Fukang Liu, Takanori Isobe, Willi Meier (ASIACRYPT 2021 / ToSC 2022), Ren-Li-Wang (SAC 2024) (2024, m47-lowmc-2021-2024-algebraic) - Low-Memory Algebraic Li..."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, LOWMC, 2.3-algebraic-mitm, m47-lowmc-2021-2024-algebraic]
---

# 论文复现指南：Low-Memory Algebraic Linearization and 3-Stage MitM Attacks on LowMC / Picnic (2021–2024)（2024）

## 1. 论文信息与边界声明
- **论文**：Itai Dinur (EUROCRYPT 2021), Fukang Liu, Takanori Isobe, Willi Meier (ASIACRYPT 2021 / ToSC 2022), Ren-Li-Wang (SAC 2024), *"Low-Memory Algebraic Linearization and 3-Stage MitM Attacks on LowMC / Picnic (2021–2024)"*（EUROCRYPT 2021 / ASIACRYPT 2021 / ToSC 2022 / SAC 2024，2024；分类 `2.3-algebraic-mitm`；库内 slug `m47-lowmc-2021-2024-algebraic`）。
- **原始链接**：https://eprint.iacr.org/2024/1304
- **研究领域与目标原语**：现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）｜关联算法：`lowmc`。
- **知识库关联攻击基准**：LowMC-128-m10-single-data algebraic-mitm (4/4r)。
- **严格边界**：运行 LowMC 3-bit χ S 盒代数次数与线性化分析验证；不含完整 Picnic 单数据 4 轮 3-Stage MITM 密钥恢复。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）`，针对 `lowmc` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Breaks full/near-full single-data LowMC instances used in Picnic via polynomial solvers, low-memory algebraic MitM, and 3-stage MitM key recovery.
- **关键攻击指标（LowMC-128-m10-single-data）**：类型 `algebraic-mitm`，攻击/区分轮数 `4/4`，时间 $2^{118.0}$，数据 $2^{1.0}$，内存 $2^{64.0}$。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch12.py::_repro_469_m47_lowmc_algebraic`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.159s`（命令：`symagent repro-paper m47-lowmc-2021-2024-algebraic`）。
- **实测核心指标**：
  - `lowmc_algebraic_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **SOTA 轮数与攻击口径严格对齐**：区分区分器轮数（distinguisher rounds）与密钥恢复轮数（key-recovery rounds），以及单密钥（SK）、相关密钥（RK/RTK）、半自由起始（SFS）与完整哈希碰撞的不同前提。
- **LowMC 极低数据复杂度与参数敏感性**：LowMC 的代数/MITM 安全性高度依赖每轮 S 盒个数 $m$ 与允许数据量 $D$（如 Picnic 单数据场景），复现时必须明确 $(n, k, m, r)$ 具体参数元组。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper m47-lowmc-2021-2024-algebraic
symagent repro-paper m47-lowmc-2021-2024-algebraic --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch12.py`、`src/symagent/analysis/paper_repro_suite.py`
