---
name: paper-mckemmie2026-bsv-cayley-hash
description: "Paper reproduction playbook for Eilidh McKemmie (2026, arxiv-2611-13459) - Bounding the security of the Bromberg-Shpilrain-Vdovina hash function"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SHA256, 1.1-H, arxiv-2611-13459]
---

# 论文复现指南：Bounding the security of the Bromberg-Shpilrain-Vdovina hash function（2026）

## 1. 论文信息与边界声明
- **论文**：Eilidh McKemmie, *"Bounding the security of the Bromberg-Shpilrain-Vdovina hash function"*（arXiv 2611.13459，2026；分类 `1.1-H`；库内 slug `arxiv-2611-13459`）。
- **原始链接**：https://arxiv.org/abs/2611.13459
- **研究领域与目标原语**：哈希与初始化差分/SAT/矩阵碰撞分析（Hash Collision / Modular-Diff / Cayley）｜关联算法：`sha256`。
- **严格边界**：在 SL_2(F_p) 上实现 BSV Cayley 矩阵哈希，验证行列式为 1、同态拼接性质并在 F_17 上实时搜出非平凡短碰撞；参数缩放至小素数。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `哈希与初始化差分/SAT/矩阵碰撞分析（Hash Collision / Modular-Diff / Cayley）`，针对 `sha256` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：The Bromberg-Shpilrain-Vdovina hash functions are a family of Cayley hash functions indexed by an integer parameter $k\ge 2$. Hashes are matrices in $SL_2(p)$ where $p$ is a large prime. We present an attack which finds collisions of length $O(\log p)$ whose average-case time complexity is $O(p^{0.28})$ when $k=2$ and $O(p^{0.36})$ when $k=3$ under an assumption in the spirit of Zaremba's Conjecture on continued fractions. This is an improvement on the more general attacks of Mullan-Tsaban and Slaughter which have average-case time complexity $O(\sqrt{p})$. For any $k$, the average-case time complexity of our attack is $O(p^{1-δ_k+o(1)})$ where $δ_k$ is the Hausdorff dimension of a certain Cantor set. This tends to $O(\sqrt{p})$ as $k\to\infty$, so our attack has time complexity comparable to Mullan-Tsaban and Slaughter's attacks as $k$ grows. We give examples of collisions for large primes found by our attack when $k=2, 3$.
- **知识库审校注记**：arXiv 自动采集（published 2026-11-10，keyword=hash+collision/medium）；数值/分类待人工复核。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch10.py::_repro_369_mckemmie2026_bsv_cayley`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper arxiv-2611-13459`）。
- **实测核心指标**：
  - `sl2_determinant_1_ok`: `True`
  - `homomorphic_hash_ok`: `True`
  - `sl2_f17_collision_found`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **自由起始/缩减步/小素数边界**：压缩函数半自由起始（SFS）碰撞、单步消息修改或小素数 $SL_2(\mathbb{F}_p)$ Cayley 碰撞用于验证核心机制，不可等同于标准完整参数下的实用碰撞攻击。
- **SHA-256 压缩函数与全哈希边界**：单步/缩减步消息修改或半自由起始（SFS）碰撞/原像仅针对压缩函数内部条件，不等价于带标准 IV 与 Merkle–Damgård 长度填充的完整 SHA-256 碰撞。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper arxiv-2611-13459
symagent repro-paper arxiv-2611-13459 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch10.py`、`src/symagent/analysis/paper_repro_suite.py`
