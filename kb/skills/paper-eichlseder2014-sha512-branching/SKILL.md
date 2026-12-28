---
name: paper-eichlseder2014-sha512-branching
description: "Paper reproduction playbook for Maria Eichlseder, Florian Mendel, Martin Schläffer (2014, eprint-2014-302) - Branching Heuristics in Differential Collision Search with Applications to SHA-512"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SHA512, 1.1-H, eprint-2014-302]
---

# 论文复现指南：Branching Heuristics in Differential Collision Search with Applications to SHA-512（2014）

## 1. 论文信息与边界声明
- **论文**：Maria Eichlseder, Florian Mendel, Martin Schläffer, *"Branching Heuristics in Differential Collision Search with Applications to SHA-512"*（ePrint 2014/302，2014；分类 `1.1-H`；库内 slug `eprint-2014-302`）。
- **原始链接**：https://eprint.iacr.org/2014/302
- **研究领域与目标原语**：哈希与初始化差分/SAT/矩阵碰撞分析（Hash Collision / Modular-Diff / Cayley）｜关联算法：`sha512`。
- **知识库关联攻击基准**：SHA-512 collision (38/80r)。
- **严格边界**：核验 FIPS 180-4 SHA-512 官方向量与 64-bit 模加 MSB（1.0）及中间比特（0.5）差分分支概率；不含 38 步半自由起始碰撞搜索。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `哈希与初始化差分/SAT/矩阵碰撞分析（Hash Collision / Modular-Diff / Cayley）`，针对 `sha512` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：We present practical semi-free-start collisions for SHA-512 on up to 38 (out of 80) steps with complexity 2^40.5. The attack extends local collisions and improves the branching heuristic of the guess-and-determine approach.
- **知识库审校注记**：摘要级核验 2026-12-11；38/80 steps 半自由起始碰撞，2^40.5 来自摘要。
- **关键攻击指标（SHA-512）**：类型 `collision`，攻击/区分轮数 `38/80`，时间 $2^{40.5}$。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch10.py::_repro_366_eichlseder2014_sha512_branching`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper eprint-2014-302`）。
- **实测核心指标**：
  - `sha512_kat_ok`: `True`
  - `mod64_msb_prob`: `1.0`
  - `mod64_bit10_prob`: `0.5`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **自由起始/缩减步/小素数边界**：压缩函数半自由起始（SFS）碰撞、单步消息修改或小素数 $SL_2(\mathbb{F}_p)$ Cayley 碰撞用于验证核心机制，不可等同于标准完整参数下的实用碰撞攻击。
- **SHA-512 64-bit 模加与消息扩展耦合**：64-bit 字上的局部碰撞与多步消息修改会通过消息扩展 $\sigma_0/\sigma_1$ 产生非线性进位扩散，需逐步校验每步模差与异或差兼容性。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2014-302
symagent repro-paper eprint-2014-302 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch10.py`、`src/symagent/analysis/paper_repro_suite.py`
