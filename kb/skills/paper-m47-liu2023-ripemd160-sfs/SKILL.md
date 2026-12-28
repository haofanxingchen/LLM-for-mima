---
name: paper-m47-liu2023-ripemd160-sfs
description: "Paper reproduction playbook for Fukang Liu, Florian Mendel, Gaoli Wang, Willi Meier (2023, m47-liu2023-ripemd160-sfs) - Improved Collision and Preimage Cryptanalysis of Reduced-Round RIPEMD-160"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, RIPEMD160, 2.1-hash-collision, m47-liu2023-ripemd160-sfs]
---

# 论文复现指南：Improved Collision and Preimage Cryptanalysis of Reduced-Round RIPEMD-160（2023）

## 1. 论文信息与边界声明
- **论文**：Fukang Liu, Florian Mendel, Gaoli Wang, Willi Meier, *"Improved Collision and Preimage Cryptanalysis of Reduced-Round RIPEMD-160"*（IACR ToSC / EUROCRYPT–ASIACRYPT Literature，2023；分类 `2.1-hash-collision`；库内 slug `m47-liu2023-ripemd160-sfs`）。
- **原始链接**：https://eprint.iacr.org/2023/1158
- **研究领域与目标原语**：现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）｜关联算法：`ripemd160`。
- **知识库关联攻击基准**：RIPEMD-160 collision (42/80r)。
- **严格边界**：核验 RIPEMD-160 官方向量、单比特雪崩与 32-bit 模加 MSB 概率基元；不含 36/42 步半自由起始碰撞搜索。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）`，针对 `ripemd160` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Best-known reduced-step RIPEMD-160 attacks reaching 36/80 steps (hash collision), 42/80 steps (semi-free-start compression collision), and 31/80 steps (preimage).
- **关键攻击指标（RIPEMD-160）**：类型 `collision`，攻击/区分轮数 `42/80`，时间 $2^{75.5}$，数据 $2^{0.0}$，内存 $2^{40.0}$。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch12.py::_repro_453_m47_ripemd160_sfs`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper m47-liu2023-ripemd160-sfs`）。
- **实测核心指标**：
  - `ripemd160_kat_ok`: `True`
  - `avalanche_hw_160b`: `78`
  - `arx_msb_prob`: `1.0`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **SOTA 轮数与攻击口径严格对齐**：区分区分器轮数（distinguisher rounds）与密钥恢复轮数（key-recovery rounds），以及单密钥（SK）、相关密钥（RK/RTK）、半自由起始（SFS）与完整哈希碰撞的不同前提。
- **RIPEMD-160 双并行支路差分同步**：RIPEMD-160 左右两条 80 步压缩支路独立运行并在末尾合并，碰撞攻击需同时控制左右支路差分抵消（单支路局部碰撞不足以形成整函数碰撞）。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper m47-liu2023-ripemd160-sfs
symagent repro-paper m47-liu2023-ripemd160-sfs --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch12.py`、`src/symagent/analysis/paper_repro_suite.py`
