---
name: paper-m47-dunkelman2008-serpent-12r
description: "Paper reproduction playbook for Orr Dunkelman, Sebastiaan Indesteege, Nathan Keller (2008, m47-dunkelman2008-serpent-12r) - A Differential-Linear Attack on 12-Round Serpent-256"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SERPENT, 2.2-differential-linear, m47-dunkelman2008-serpent-12r]
---

# 论文复现指南：A Differential-Linear Attack on 12-Round Serpent-256（2008）

## 1. 论文信息与边界声明
- **论文**：Orr Dunkelman, Sebastiaan Indesteege, Nathan Keller, *"A Differential-Linear Attack on 12-Round Serpent-256"*（INDOCRYPT 2008 / ePrint 2008/254，2008；分类 `2.2-differential-linear`；库内 slug `m47-dunkelman2008-serpent-12r`）。
- **原始链接**：https://eprint.iacr.org/2008/254
- **研究领域与目标原语**：现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）｜关联算法：`serpent`。
- **知识库关联攻击基准**：Serpent-256 differential-linear (12/32r)。
- **严格边界**：对 Serpent 全部 8 套 4-bit S 盒执行完整差分/线性/DLCT 组件审计；不含 12 轮 Serpent-256 完整攻击。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）`，针对 `serpent` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Advances single-key cryptanalysis of Serpent-256 from 11 to 12 out of 32 rounds (T=2^228.8, D=2^123.5).
- **关键攻击指标（Serpent-256）**：类型 `differential-linear`，攻击/区分轮数 `12/32`，时间 $2^{228.8}$，数据 $2^{123.5}$，内存 $2^{128.0}$。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch12.py::_repro_465_m47_serpent_12r_dl`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.013s`（命令：`symagent repro-paper m47-dunkelman2008-serpent-12r`）。
- **实测核心指标**：
  - `serpent_8_sboxes_verified`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **SOTA 轮数与攻击口径严格对齐**：区分区分器轮数（distinguisher rounds）与密钥恢复轮数（key-recovery rounds），以及单密钥（SK）、相关密钥（RK/RTK）、半自由起始（SFS）与完整哈希碰撞的不同前提。
- **Serpent 8 套 4-bit S 盒轮转顺序**：Serpent 每 8 轮循环使用 `S0..S7` 不同 S 盒（且位片实现与标准表实现位序映射易混淆），差分-线性分析须精确锁定起始轮索引。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper m47-dunkelman2008-serpent-12r
symagent repro-paper m47-dunkelman2008-serpent-12r --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch12.py`、`src/symagent/analysis/paper_repro_suite.py`
