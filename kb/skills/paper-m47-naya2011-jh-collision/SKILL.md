---
name: paper-m47-naya2011-jh-collision
description: "Paper reproduction playbook for María Naya-Plasencia, Florian Mendel, Martin Schläffer (2011, m47-naya2011-jh-collision) - Differential and Rebound Cryptanalysis of Reduced-Round JH"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, JH, 2.1-rebound-attack, m47-naya2011-jh-collision]
---

# 论文复现指南：Differential and Rebound Cryptanalysis of Reduced-Round JH（2011）

## 1. 论文信息与边界声明
- **论文**：María Naya-Plasencia, Florian Mendel, Martin Schläffer, *"Differential and Rebound Cryptanalysis of Reduced-Round JH"*（ASIACRYPT 2011 / FSE，2011；分类 `2.1-rebound-attack`；库内 slug `m47-naya2011-jh-collision`）。
- **原始链接**：https://eprint.iacr.org/2011/317
- **研究领域与目标原语**：现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）｜关联算法：`jh`。
- **知识库关联攻击基准**：JH-256 rebound-collision (16/42r)。
- **严格边界**：核验 JH-256 官方向量并精确计算 JH 双 4-bit S 盒（S0/S1）差分均匀度 DU=4；不含 16/19 轮完整 Rebound 碰撞。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）`，针对 `jh` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Best-known collision attacks on reduced-round JH-256 reaching 16/42 rounds (hash) and 19/42 rounds (compression function).
- **关键攻击指标（JH-256）**：类型 `rebound-collision`，攻击/区分轮数 `16/42`，时间 $2^{96.0}$，数据 $2^{0.0}$，内存 $2^{64.0}$。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch12.py::_repro_460_m47_jh_collision`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.006s`（命令：`symagent repro-paper m47-naya2011-jh-collision`）。
- **实测核心指标**：
  - `jh256_kat_ok`: `True`
  - `jh_s0_du`: `4`
  - `jh_s1_du`: `4`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **SOTA 轮数与攻击口径严格对齐**：区分区分器轮数（distinguisher rounds）与密钥恢复轮数（key-recovery rounds），以及单密钥（SK）、相关密钥（RK/RTK）、半自由起始（SFS）与完整哈希碰撞的不同前提。
- **JH 动态 S 盒选择与 1024-bit 分组**：JH 每轮依轮常量动态在 `S0` 与 `S1`（DU 均为 4）间选择，分析缩减轮碰撞时须准确追踪每半字节所用 S 盒索引。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper m47-naya2011-jh-collision
symagent repro-paper m47-naya2011-jh-collision --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch12.py`、`src/symagent/analysis/paper_repro_suite.py`
