---
name: paper-m47-sparkle-2022-mitm-dist
description: "Paper reproduction playbook for Donghoon Chang et al. / André Schrottenloher, Marc Stevens (2022, m47-sparkle-2022-mitm-dist) - 6/7-Step Distinguishers on Sparkle384/512 and 4-Step MitM Preimage on Esch"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SPARKLE, 2.1-mitm-and-distinguisher, m47-sparkle-2022-mitm-dist]
---

# 论文复现指南：6/7-Step Distinguishers on Sparkle384/512 and 4-Step MitM Preimage on Esch（2022）

## 1. 论文信息与边界声明
- **论文**：Donghoon Chang et al. / André Schrottenloher, Marc Stevens, *"6/7-Step Distinguishers on Sparkle384/512 and 4-Step MitM Preimage on Esch"*（CRYPTO 2022 / IACR ToSC，2022；分类 `2.1-mitm-and-distinguisher`；库内 slug `m47-sparkle-2022-mitm-dist`）。
- **原始链接**：https://eprint.iacr.org/2022/1025
- **研究领域与目标原语**：现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）｜关联算法：`sparkle`。
- **知识库关联攻击基准**：Sparkle512 integral-and-mitm (dist 7/12r)。
- **严格边界**：运行 Sparkle 4 步差分分析并核验 Esch256 256-bit 摘要输出；不含 6/7 步完整区分器与 4 步 Esch 原像。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）`，针对 `sparkle` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Advances Sparkle/Esch cryptanalysis with 6-step Sparkle384 and 7-step Sparkle512 distinguishers and 4-step MitM preimage on Esch256.
- **关键攻击指标（Sparkle512）**：类型 `integral-and-mitm`，攻击/区分轮数 `7/12`，时间 $2^{64.0}$，数据 $2^{64.0}$，内存 $2^{32.0}$。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch12.py::_repro_456_m47_sparkle_mitm_dist`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.003s`（命令：`symagent repro-paper m47-sparkle-2022-mitm-dist`）。
- **实测核心指标**：
  - `sparkle_4step_diff_ok`: `True`
  - `esch256_len`: `32`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **SOTA 轮数与攻击口径严格对齐**：区分区分器轮数（distinguisher rounds）与密钥恢复轮数（key-recovery rounds），以及单密钥（SK）、相关密钥（RK/RTK）、半自由起始（SFS）与完整哈希碰撞的不同前提。
- **Sparkle / Alzette 64-bit ARX-box 边界**：Sparkle 置换以 4 轮 Alzette 作为大 S 盒与线性 Feistel 混合层组合，复现时须区分单 Alzette 路径、Sparkle 置换区分器与 Esch256 原像界。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper m47-sparkle-2022-mitm-dist
symagent repro-paper m47-sparkle-2022-mitm-dist --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch12.py`、`src/symagent/analysis/paper_repro_suite.py`
