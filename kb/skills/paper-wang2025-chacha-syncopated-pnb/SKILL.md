---
name: paper-wang2025-chacha-syncopated-pnb
description: "Paper reproduction playbook for Shichang Wang, Meicheng Liu, Shiqi Hou, Chengan Hou, Dongdai Lin (2025, eprint-2025-2334) - Moving a Step of ChaCha in Syncopated Rhythm (Extended Version)"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, CHACHA20, 1.1-F, eprint-2025-2334]
---

# 论文复现指南：Moving a Step of ChaCha in Syncopated Rhythm (Extended Version)（2025）

## 1. 论文信息与边界声明
- **论文**：Shichang Wang, Meicheng Liu, Shiqi Hou, Chengan Hou, Dongdai Lin, *"Moving a Step of ChaCha in Syncopated Rhythm (Extended Version)"*（ePrint 2025/2334，2025；分类 `1.1-F`；库内 slug `eprint-2025-2334`）。
- **原始链接**：https://eprint.iacr.org/2025/2334
- **研究领域与目标原语**：代数攻击、立方攻击与流密码分析（Algebraic / XL / Cube / Superpoly / Correlation）｜关联算法：`chacha20`。
- **严格边界**：在 2 轮 ChaCha 上实测跨列密钥位翻转的概率中性比特（PNB）高保持度（γ>0.6）；不含 7 轮完整同步化 PNB 密钥恢复。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `代数攻击、立方攻击与流密码分析（Algebraic / XL / Cube / Superpoly / Correlation）`，针对 `chacha20` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：The stream cipher ChaCha is one of the most widely used ciphers in the real world, such as in TLS, SSH and so on. In this paper, we study the security of ChaCha via differential cryptanalysis based on probabilistic neutral bits (PNBs). We introduce the syncopation technique for the PNB-based approximation in the backward direction, which significantly amplifies its correlation by utilizing the property of ARX structure. In virtue of this technique, we present a new and efficient method for finding a good set of PNBs, and then a refined framework of key-recovery attack is formalized for round-reduced ChaCha. Further, we generalize the PNB-based approximation by a concept called probabilistic neutral expressions (PNEs). In the PNE-based framework, a new key guessing strategy is presented along with the carry-preserving technique. The new techniques allow us to break 7.5 rounds of 256-bit ChaCha, as well as to bring faster attacks on 7 rounds of 256-bit ChaCha. In addition, to the best of our knowledge, we present the first related-key attack on 256-bit ChaCha8 which is one out of three original ciphers in the ChaCha family. Regarding 128-bit ChaCha, our techniques permit us to defeat 7 rounds when excluding the last rotation.
- **知识库审校注记**：ePrint 搜索自动采集（2025-12-29，keyword=stream+stream-specific attack/high）；轮数/复杂度等数值待按原文人工核验。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch9.py::_repro_347_wang2025_chacha_syncopated_pnb`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.015s`（命令：`symagent repro-paper eprint-2025-2334`）。
- **实测核心指标**：
  - `chacha_2r_pnb_neutrality_gamma`: `0.9531`
  - `samples`: `256`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **超多项式退化与缩放参数边界**：立方攻击中 BLR 线性检验须配合多组独立随机密钥验真以防常量 0 退化；代数（XL/Gröbner/CICO）与快速相关攻击在缩减规模上验证原理，外推至全尺寸须计入矩阵秩与内存指数爆炸。
- **ChaCha20 列/对角轮与小端序**：ChaCha 交替执行列轮（偶数轮）与对角轮（奇数轮）并在末轮叠加初始状态（feed-forward）；差分-线性与 PNB 实验必须在多组随机新鲜密钥（fresh keys）下统计以排除固定密钥符号偏差。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2025-2334
symagent repro-paper eprint-2025-2334 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch9.py`、`src/symagent/analysis/paper_repro_suite.py`
