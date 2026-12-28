---
name: paper-siddhanti2026-draco-cube-dfa
description: "Paper reproduction playbook for Akhilesh Siddhanti (2026, eprint-2026-3118) - Differential Fault Analysis and Reduced-Round Cube Cryptanalysis of Draco V1"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, TRIVIUM, 1.1-E, eprint-2026-3118]
---

# 论文复现指南：Differential Fault Analysis and Reduced-Round Cube Cryptanalysis of Draco V1（2026）

## 1. 论文信息与边界声明
- **论文**：Akhilesh Siddhanti, *"Differential Fault Analysis and Reduced-Round Cube Cryptanalysis of Draco V1"*（ePrint 2026/3118，2026；分类 `1.1-E`；库内 slug `eprint-2026-3118`）。
- **原始链接**：https://eprint.iacr.org/2026/3118
- **研究领域与目标原语**：积分、可分性与单项式预测分析（Integral / Division Property / Zero-Sum）｜关联算法：`trivium`。
- **严格边界**：在小状态流密码缩减初始化（64 轮）上复现 3 维选择 IV 立方求和与单比特 IV 故障敏感性测试；非完整 Draco V1 密钥恢复。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `积分、可分性与单项式预测分析（Integral / Division Property / Zero-Sum）`，针对 `trivium` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Lightweight stream ciphers such as Draco V1 reduce volatile storage by keeping the internal state small and reusing key bits dur- ing keystream generation. This design motivates 2 questions: what alge- braic relations remain after reduced initialization, and what can single- bit faults reveal after full initialization? We address these questions using chosen-IVqueriesanddifferentialfaultanalysis,respectively.Forreduced initialization, exact Boolean differentiation and...
- **知识库审校注记**：由 SymAgent 自动更新生成；更新时间 2026-11-29，已分类，仍需核验原文。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch9.py::_repro_326_siddhanti2026_draco_cube_dfa`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.048s`（命令：`symagent repro-paper eprint-2026-3118`）。
- **实测核心指标**：
  - `cube_rounds`: `64`
  - `cube_is_linear_or_const`: `True`
  - `fault_iv_outputs`: `[0, 0]`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **充分条件边界与高阶可整除性**：传统可分性给出的平衡位是充分而非必要条件（未知不代表不平衡）；扩展至三子集可分性、单项式预测或 Split-and-Cancel 时，务必在多组随机密钥下实测异或和为 0 以排除位序错误。
- **Trivium 1152 轮初始化与位序**：Trivium 三个移位寄存器总长 288 比特，初始化 1152 轮后才输出首比特；缩减轮立方攻击须标明精确初始化轮数并区分全密钥与弱密钥超多项式。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2026-3118
symagent repro-paper eprint-2026-3118 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch9.py`、`src/symagent/analysis/paper_repro_suite.py`
