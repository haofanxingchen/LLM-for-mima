---
name: paper-dolejs2025-e0-algebraic
description: "Paper reproduction playbook for Jan Dolejš, Martin Jureček (2025, eprint-2025-466) - Algebraic Cryptanalysis of Small-Scale Variants of Stream Cipher E0"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, TRIVIUM, 1.1-F, eprint-2025-466]
---

# 论文复现指南：Algebraic Cryptanalysis of Small-Scale Variants of Stream Cipher E0（2025）

## 1. 论文信息与边界声明
- **论文**：Jan Dolejš, Martin Jureček, *"Algebraic Cryptanalysis of Small-Scale Variants of Stream Cipher E0"*（ePrint 2025/466，2025；分类 `1.1-F`；库内 slug `eprint-2025-466`）。
- **原始链接**：https://eprint.iacr.org/2025/466
- **研究领域与目标原语**：代数攻击、立方攻击与流密码分析（Algebraic / XL / Cube / Superpoly / Correlation）｜关联算法：`trivium`。
- **严格边界**：穷举全部 64 组 E0 组合器输入与 2-bit 进位 FSM 状态精确验证代数进位-奇偶关系式；非蓝牙 E0 全尺寸 Gröbner 基攻击。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `代数攻击、立方攻击与流密码分析（Algebraic / XL / Cube / Superpoly / Correlation）`，针对 `trivium` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：This study explores the algebraic cryptanalysis of small-scale variants of the E0 stream cipher, a legacy cipher used in the Bluetooth protocol. By systematically reducing the size of the linear feedback shift registers (LFSRs) while preserving the cipher’s core structure, we investigate the relationship between the number of unknowns and the number of consecutive keystream bits required to recover the internal states of the LFSRs. Our work demonstrates an approximately linear relationship between the number of consecutive keystream bits and the size of small-scale E0 variants, as indicated by our experimental results. To this end, we utilize two approaches: the computation of Gröbner bases using Magma’s F4 algorithm and the application of CryptoMiniSat’s SAT solver. Our experimental results show that increasing the number of keystream bits significantly improves computational efficiency, with the F4 algorithm achieving a speedup of up to 733× when additional equations are supplied. Furthermore, we verify the non-existence of equations of degree four or lower for up to seven consecutive keystream bits, and the non-existence of equations of degree three or lower for up to eight consecutive keystream bits, extending prior results on the algebraic properties of E0.
- **知识库审校注记**：ePrint 搜索自动采集（2025-03-12，keyword=stream design/variant/medium）；轮数/复杂度等数值待按原文人工核验。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch9.py::_repro_349_dolejs2025_e0_algebraic`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper eprint-2025-466`）。
- **实测核心指标**：
  - `e0_combiner_states_verified`: `64`
  - `exact_carry_parity_identity`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **超多项式退化与缩放参数边界**：立方攻击中 BLR 线性检验须配合多组独立随机密钥验真以防常量 0 退化；代数（XL/Gröbner/CICO）与快速相关攻击在缩减规模上验证原理，外推至全尺寸须计入矩阵秩与内存指数爆炸。
- **Trivium 1152 轮初始化与位序**：Trivium 三个移位寄存器总长 288 比特，初始化 1152 轮后才输出首比特；缩减轮立方攻击须标明精确初始化轮数并区分全密钥与弱密钥超多项式。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2025-466
symagent repro-paper eprint-2025-466 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch9.py`、`src/symagent/analysis/paper_repro_suite.py`
