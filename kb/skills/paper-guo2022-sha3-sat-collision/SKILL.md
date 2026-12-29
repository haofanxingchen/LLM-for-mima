---
name: paper-guo2022-sha3-sat-collision
description: "Paper reproduction playbook for Guo, Liu, Song, Tu (2022, eprint-2022-184) - Exploring SAT for Cryptanalysis: (Quantum) Collision Attacks against 6-Round SHA-3 (Full Version)"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SHA3, 1.1-H, eprint-2022-184]
---

# 论文复现指南：Exploring SAT for Cryptanalysis: (Quantum) Collision Attacks against 6-Round SHA-3 (Full Version)（2022）

## 1. 论文信息与边界声明
- **论文**：Guo, Liu, Song, Tu, *"Exploring SAT for Cryptanalysis: (Quantum) Collision Attacks against 6-Round SHA-3 (Full Version)"*（ePrint 2022/184，2022；分类 `1.1-H`；库内 slug `eprint-2022-184`）。
- **原始链接**：https://eprint.iacr.org/2022/184
- **研究领域与目标原语**：哈希与初始化差分/SAT/矩阵碰撞分析（Hash Collision / Modular-Diff / Cayley）｜关联算法：`sha3`。
- **知识库关联攻击基准**：Keccak-256 collision (6/24r)。
- **严格边界**：精确核验 Keccak 5-bit χ 层单比特输入差分最大 DDT=8（最小权值 2）与 SHA3-256 官方向量；不含 6 轮完整 SAT/量子碰撞。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `哈希与初始化差分/SAT/矩阵碰撞分析（Hash Collision / Modular-Diff / Cayley）`，针对 `sha3` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：In this work, we focus on collision attacks against instances of SHA-3 hash family in both classical and quantum settings. Since the 5-round collision attacks on SHA3-256 and other variants proposed by Guo et al. at JoC~2020, no other essential progress has been published. With a thorough investigation, we identify that the challenges of extending such collision attacks on SHA-3 to more rounds lie in the inefficiency of differential trail search. To overcome this obstacle, we develop a SAT-based automatic search toolkit. The tool is used in multiple intermediate steps of the collision attacks and exhibits surprisingly high efficiency in differential trail search and other optimization problems encountered in the process. As a result, we present the first 6-round classical collision attack on SHAKE-128 with time complexity $2^{123.5}$, which also forms a quantum collision attack with quantum time ${{2^{67.25}}/{\sqrt{S}}}$, and the first 6-round quantum collision attack on SHA3-224 and SHA3-256 with quantum time ${{2^{97.75}}/{\sqrt{S}}}$ and ${{2^{104.25}}/{\sqrt{S}}}$, both with negligible requirement of classical and quantum memory. The fact that classical collision attacks do not apply to 6-round SHA3-224 and SHA3-256 shows the higher coverage of quantum collision attacks, which is consistent with that on SHA-2 observed by Hosoyamada and Sasaki at CRYPTO~2021.
- **知识库审校注记**：已核验元数据与技术摘要（ePrint 2022/184, 2022），并在平台完成可运行复现。
- **关键攻击指标（Keccak-256）**：类型 `collision`，攻击/区分轮数 `6/24`，时间 $2^{104.25}$。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch10.py::_repro_368_guo2022_sha3_sat_collision`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper eprint-2022-184`）。
- **实测核心指标**：
  - `keccak_chi_w1_max_ddt`: `8`
  - `keccak_chi_min_diff_weight`: `2.0`
  - `sha3_256_kat_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **自由起始/缩减步/小素数边界**：压缩函数半自由起始（SFS）碰撞、单步消息修改或小素数 $SL_2(\mathbb{F}_p)$ Cayley 碰撞用于验证核心机制，不可等同于标准完整参数下的实用碰撞攻击。
- **Keccak / SHA-3 填充与 χ 层次数非对称**：SHA-3 使用 `01` 域分离后缀加 `10*1` 填充（区别于原版 Keccak）；5-bit χ 层正向次数 2、逆向次数 3，影响原像与碰撞的线性化自由度。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2022-184
symagent repro-paper eprint-2022-184 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch10.py`、`src/symagent/analysis/paper_repro_suite.py`
