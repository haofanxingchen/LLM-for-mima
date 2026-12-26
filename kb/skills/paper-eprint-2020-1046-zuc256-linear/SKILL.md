---
name: paper-eprint-2020-1046-zuc256-linear
description: "Paper reproduction playbook for On the Linear Distinguishing Attack against ZUC-256 Stream Cipher (2020, eprint-2020-1046): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, ZUC, ZUC-256, linear, Walsh, S-box, stream-cipher, eprint-2020-1046]
---

# 论文复现指南：ZUC-256 流密码非线性部件 Walsh 谱与差分轨迹分析（2020）

## 1. 论文信息与边界声明
- **论文**：Bin Zhang, Dengguo Feng, Chenhui Jin, Wen-Feng Qi, Wenling Wu, Chao Xu, Yanfeng Wang, Lin Jiao, *"On the Linear Distinguishing Attack against ZUC-256 Stream Cipher"*（ePrint 2020/1046, 2020；分类 `1.1-B`；库内 slug `eprint-2020-1046`）。
- **原始链接**：https://eprint.iacr.org/2020/1046
- **严格边界**：精确计算 ZUC 8-bit S 盒 S0/S1 的 Walsh/LAT/非线性度，并验证 ZUC BitTrail 差分路径；不含 ZUC-256 全周期线性掩码区分器。

## 2. 核心方法与建模要点
- **ZUC 非线性层**：ZUC 的非线性函数 $F$ 交替使用两个 8-bit S 盒 $S_0$ 与 $S_1$（其中 $S_1$ 仿射等价于 AES S 盒，而 $S_0$ 为硬件轻量构造），两者的最大线性逼近偏差决定了流密码线性区分器的理论天花板。
- **复现计算**：使用快速 Walsh–Hadamard 变换（FWHT）精确计算 $S_0$、$S_1$ 的全 256×256 LAT 峰值与非线性度，同时调用 `spn.sbox_profile` 获取精确 DU 与代数次数，并运行 `zuc_trail.search` 求解并核验 ZUC 差分轨迹。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`5.139s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2020-1046`
- **zuc_s0_du**：`8`
- **zuc_s0_nl**：`96`
- **zuc_s0_lat_max**：`32`
- **zuc_s0_degree**：`5`
- **zuc_s1_du**：`4`
- **zuc_s1_nl**：`112`
- **zuc_s1_lat_max**：`16`
- **zuc_s1_degree**：`7`
- **zuc_trail_active_bits**：`5`
- **zuc_trail_verified**：`True`

## 4. 易错陷阱与方法边界
- 8-bit S 盒若用朴素 $O(2^{24})$ 三重循环求 LAT 极慢，必须采用 $O(n 2^n)$ FWHT 精确计算。
- ZUC 的 $S_0$（NL=96, DU=8, deg=5）显著弱于 $S_1$（NL=112, DU=4, deg=7），线性掩码设计应优先穿过 $S_0$。

## 5. 复现入口与关联文件
- Agent 工具：`analyze_sbox`、`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2020-1046 --json`
- [zuc_trail.py](file:///d:/毕设相关/symagent/src/symagent/analysis/zuc_trail.py)
- [zuc.py](file:///d:/毕设相关/symagent/src/symagent/ciphers/zuc.py)
