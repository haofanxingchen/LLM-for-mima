---
name: paper-m47-lol-mini-fca-2025
description: "Paper reproduction playbook for Cryptanalysis Community (ToSC / ePrint 2024–2025) (2025, m47-lol-mini-fca-2025) - Fast Correlation Attack on LOL-MINI"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, LOL, 2.2-correlation-attack, m47-lol-mini-fca-2025]
---

# 论文复现指南：Fast Correlation Attack on LOL-MINI（2025）

## 1. 论文信息与边界声明
- **论文**：Cryptanalysis Community (ToSC / ePrint 2024–2025), *"Fast Correlation Attack on LOL-MINI"*（IACR ToSC / ePrint 2024–2025，2025；分类 `2.2-correlation-attack`；库内 slug `m47-lol-mini-fca-2025`）。
- **原始链接**：https://eprint.iacr.org/2024/1612
- **研究领域与目标原语**：现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）｜关联算法：`lol`。
- **知识库关联攻击基准**：LOL-MINI fast-correlation (12/12r)。
- **严格边界**：核验 LOL-MINI 双向加解密一致性并在 10-bit LFSR 缩放模型上运行快速相关攻击；非 2^250.5 完整攻击。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）`，针对 `lol` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Fast correlation cryptanalysis targeting the full LOL-MINI stream cipher with time complexity ~2^250.5, motivating the LOL 2.0 strengthened instances.
- **关键攻击指标（LOL-MINI）**：类型 `fast-correlation`，攻击/区分轮数 `12/12`，时间 $2^{250.5}$，数据 $2^{240.0}$，内存 $2^{220.0}$。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch12.py::_repro_464_m47_lol_mini_fca`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.065s`（命令：`symagent repro-paper m47-lol-mini-fca-2025`）。
- **实测核心指标**：
  - `lol_mini_rt_ok`: `True`
  - `scaled_fca_recovered`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **SOTA 轮数与攻击口径严格对齐**：区分区分器轮数（distinguisher rounds）与密钥恢复轮数（key-recovery rounds），以及单密钥（SK）、相关密钥（RK/RTK）、半自由起始（SFS）与完整哈希碰撞的不同前提。
- **LOL 框架变体区分（LOL-MINI vs LOL-DOUBLE）**：两个变体的 FSM 状态宽度与线性反馈参数不同，针对 LOL-MINI 的快速相关复杂度不可直接套用到 LOL-DOUBLE 或 LOL 2.0。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper m47-lol-mini-fca-2025
symagent repro-paper m47-lol-mini-fca-2025 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch12.py`、`src/symagent/analysis/paper_repro_suite.py`
