---
name: paper-m47-acorn-committing-cube-2024
description: "Paper reproduction playbook for CAESAR / ToSC AEAD Cryptanalysis Literature (2024, m47-acorn-committing-cube-2024) - Key-Committing, Cube, and SMT State-Recovery Cryptanalysis of ACORN-128 v3"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, ACORN, 2.3-cube-and-committing, m47-acorn-committing-cube-2024]
---

# 论文复现指南：Key-Committing, Cube, and SMT State-Recovery Cryptanalysis of ACORN-128 v3（2024）

## 1. 论文信息与边界声明
- **论文**：CAESAR / ToSC AEAD Cryptanalysis Literature, *"Key-Committing, Cube, and SMT State-Recovery Cryptanalysis of ACORN-128 v3"*（IACR ToSC / ePrint 2024，2024；分类 `2.3-cube-and-committing`；库内 slug `m47-acorn-committing-cube-2024`）。
- **原始链接**：https://eprint.iacr.org/2024/1068
- **研究领域与目标原语**：现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）｜关联算法：`acorn`。
- **知识库关联攻击基准**：ACORN-128v3 cube (703/1792r)。
- **严格边界**：核验 ACORN-128 v3 认证往返与跨密钥标签分离特性；不含 703 步完整立方区分器与 SMT 状态恢复。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）`，针对 `acorn` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Analyzes reduced-initialization cube distinguishers (~703/1792 steps), key-committing FROB/CMT attacks, and SMT state recovery on ACORN-128 v3.
- **关键攻击指标（ACORN-128v3）**：类型 `cube`，攻击/区分轮数 `703/1792`，时间 $2^{64.0}$，数据 $2^{32.0}$，内存 $2^{32.0}$。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch12.py::_repro_470_m47_acorn_committing_cube`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.014s`（命令：`symagent repro-paper m47-acorn-committing-cube-2024`）。
- **实测核心指标**：
  - `acorn_rt_ok`: `True`
  - `distinct_keys_distinct_tags`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **SOTA 轮数与攻击口径严格对齐**：区分区分器轮数（distinguisher rounds）与密钥恢复轮数（key-recovery rounds），以及单密钥（SK）、相关密钥（RK/RTK）、半自由起始（SFS）与完整哈希碰撞的不同前提。
- **ACORN-128 v3 293-bit 串联 LFSR 状态**：初始化 1792 步、关联数据/明文逐比特更新，任何缩减步立方或 SMT 状态恢复须显式注明初始化步数与是否假设已知内部状态。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper m47-acorn-committing-cube-2024
symagent repro-paper m47-acorn-committing-cube-2024 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch12.py`、`src/symagent/analysis/paper_repro_suite.py`
