---
name: paper-mckemmie2025-zemor-cayley-preimage
description: "Paper reproduction playbook for Eilidh McKemmie, Amol Srivastava (2025, openalex-preimages-for-z-mor-s-cayley-hash-function) - Preimages for Zémor's Cayley hash function"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SHA256, 1.2-H, openalex-preimages-for-z-mor-s-cayley-hash-function]
---

# 论文复现指南：Preimages for Zémor's Cayley hash function（2025）

## 1. 论文信息与边界声明
- **论文**：Eilidh McKemmie, Amol Srivastava, *"Preimages for Zémor's Cayley hash function"*（arXiv，2025；分类 `1.2-H`；库内 slug `openalex-preimages-for-z-mor-s-cayley-hash-function`）。
- **原始链接**：https://doi.org/10.48550/arxiv.2511.15842
- **研究领域与目标原语**：经典与前沿哈希碰撞分析（MD5 / SHA-1 / SHA-2 / SAT / Feed-Forward Sponge）｜关联算法：`sha256`。
- **严格边界**：在 SL_2(Z) 上实现 Zémor Cayley 哈希并利用欧几里得列消去法 100% 精确分解目标矩阵恢复 8-bit 原始消息原像；非大整数分解提升阶段。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `经典与前沿哈希碰撞分析（MD5 / SHA-1 / SHA-2 / SAT / Feed-Forward Sponge）`，针对 `sha256` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：In 1991, Zémor proposed a hash function which provides data security using the difficulty of writing a given matrix as a product of generator matrices. Tillich and Zémor subsequently provided an algorithm finding short collisions for this hash function. We extend this collision attack to a stronger preimage attack, under the assumption that we can factor large integers efficiently. The Euclidean algorithm will factor a $2\times 2$ matrix with non-negative integer entries and determinant $1$. This factorization is short if the matrix entries are all roughly the same size. Therefore, to factor a matrix we need only find an integer matrix with the listed properties which is congruent to the target matrix modulo $p$; finding such an integer matrix is equivalent to solving a Diophantine equation. We give an algorithm to solve this equation.
- **知识库审校注记**：已核验元数据与技术摘要（arXiv, 2025），并在平台完成可运行复现。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch10.py::_repro_391_mckemmie2025_zemor_preimage`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper openalex-preimages-for-z-mor-s-cayley-hash-function`）。
- **实测核心指标**：
  - `target_sl2_matrix`: `[25, 18, 18, 13]`
  - `recovered_preimage_bits`: `[0, 1, 1, 0, 1, 0, 0, 1]`
  - `exact_preimage_match`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **局部碰撞充分条件与标准填充**：验证单步消息修改、线性消息扩展或截断选择前缀碰撞时，须清晰标注与完整 64/80 步多块碰撞在搜索空间与进位控制上的差距。
- **SHA-256 压缩函数与全哈希边界**：单步/缩减步消息修改或半自由起始（SFS）碰撞/原像仅针对压缩函数内部条件，不等价于带标准 IV 与 Merkle–Damgård 长度填充的完整 SHA-256 碰撞。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper openalex-preimages-for-z-mor-s-cayley-hash-function
symagent repro-paper openalex-preimages-for-z-mor-s-cayley-hash-function --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch10.py`、`src/symagent/analysis/paper_repro_suite.py`
