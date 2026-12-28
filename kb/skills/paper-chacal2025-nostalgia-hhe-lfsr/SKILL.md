---
name: paper-chacal2025-nostalgia-hhe-lfsr
description: "Paper reproduction playbook for Nabil Chacal, Antonio Guimarães, Ange Martinelli, Pierrick Méaux, Romain Poussier (2025, eprint-2025-2140) - Nostalgia Cipher: Can Filtered LFSRs Be Secure Again? An Application to Hybr..."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, GRAIN-128, 1.1-F, eprint-2025-2140]
---

# 论文复现指南：Nostalgia Cipher: Can Filtered LFSRs Be Secure Again? An Application to Hybrid Homomorphic Encryption with Sub-50 ms Latency（2025）

## 1. 论文信息与边界声明
- **论文**：Nabil Chacal, Antonio Guimarães, Ange Martinelli, Pierrick Méaux, Romain Poussier, *"Nostalgia Cipher: Can Filtered LFSRs Be Secure Again? An Application to Hybrid Homomorphic Encryption with Sub-50 ms Latency"*（ePrint 2025/2140，2025；分类 `1.1-F`；库内 slug `eprint-2025-2140`）。
- **原始链接**：https://eprint.iacr.org/2025/2140
- **研究领域与目标原语**：代数攻击、立方攻击与流密码分析（Algebraic / XL / Cube / Superpoly / Correlation）｜关联算法：`grain-128`。
- **严格边界**：构造 8-bit 本原多项式最大周期 LFSR（周期 255）配乘法深度 1 的 HHE 友好二次滤波函数并核验输出平衡性；属缩减参数原型。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `代数攻击、立方攻击与流密码分析（Algebraic / XL / Cube / Superpoly / Correlation）`，针对 `grain-128` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Linear Feedback Shift Registers (LFSRs) combined with non linear filtering functions have long been a fundamental design for stream ciphers, offering a well-understood structure that remains easy to analyze. However, the introduction of algebraic attacks in 2003 shifted the focus toward more complex designs, as filtered LFSRs required larger registers to maintain security. While this was seen as a drawback at the time, it is no longer a limiting factor, and emerging cryptographic applications benefit from specialized designs—challenges that filtered LFSRs can effectively address. In this work, we propose a new filtered LFSR design, called Nostalgia, tailored for Hybrid Homomorphic Encryption (HHE). We use a weightwise quadratic function as filtering function, leveraging its efficiency in the HHE setting while ensuring security against classical attacks. We also discuss the parameter selection of our design and demonstrate its efficiency in this setting by providing a proof-of-concept implementation. In terms of latency, our HHE solution outperforms current state-of-the-art for TFHE-based HHE (Baudrin et. al. Crypto 2025) by a factor of 6.1 times. By revisiting filtered LFSRs in light of modern security requirements, we aim to renew interest in their potential applications and stimulate further cryptanalysis efforts.
- **知识库审校注记**：ePrint 搜索自动采集（2025-11-23，keyword=stream+stream-specific attack/high）；轮数/复杂度等数值待按原文人工核验。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch9.py::_repro_346_chacal2025_nostalgia_hhe`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper eprint-2025-2140`）。
- **实测核心指标**：
  - `lfsr8_maximal_period_255`: `True`
  - `depth1_filter_ones_of_255`: `128`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **超多项式退化与缩放参数边界**：立方攻击中 BLR 线性检验须配合多组独立随机密钥验真以防常量 0 退化；代数（XL/Gröbner/CICO）与快速相关攻击在缩减规模上验证原理，外推至全尺寸须计入矩阵秩与内存指数爆炸。
- **Grain-128 / Grain-128AEAD 初始化时钟与认证截断**：Grain-128 需 256 轮初始化（Grain-128AEADv2 为 320 轮，且隔位抽取密钥流与认证位），动态立方与近碰撞复现须严格对齐抽头索引。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2025-2140
symagent repro-paper eprint-2025-2140 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch9.py`、`src/symagent/analysis/paper_repro_suite.py`
