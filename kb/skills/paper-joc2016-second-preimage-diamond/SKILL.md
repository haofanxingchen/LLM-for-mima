---
name: paper-joc2016-second-preimage-diamond
description: "Paper reproduction playbook for New Second-Preimage Attacks on Hash Functions (2016, doi-10-1007-s00145-015-9206-4): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, second-preimage, herding, diamond-structure, Merkle-Damgard, SHA-256, doi-10-1007-s00145-015-9206-4]
---

# 论文复现指南：Merkle–Damgård 第二原像与 Kelsey–Kohno 钻石树 Herding 实证构造（2016）

## 1. 论文信息与边界声明
- **论文**：Elena Andreeva, Charles Bouillaguet, Orr Dunkelman, Pierre-Alain Fouque, Jonathan J. Hoch, John Kelsey, Adi Shamir, Sebastien Zimmer, *"New Second-Preimage Attacks on Hash Functions"*（Journal of Cryptology, 2016；分类 `1.2-J`；库内 slug `doi-10-1007-s00145-015-9206-4`）。
- **原始链接**：https://doi.org/10.1007/s00145-015-9206-4
- **严格边界**：在缩减 12-bit 截断 SHA-256 上完整构建 16 叶子 Kelsey–Kohno 钻石树并完成真实目标前缀 herding 与 16/16 路径全验证；参数按比例缩减至 12-bit。

## 2. 核心方法与建模要点
- **核心结构**：对迭代型 $n$-bit Merkle–Damgård 哈希函数，Kelsey–Kohno 钻石结构（Diamond Structure）离线从 $2^k$ 个不同初始链接值出发，逐层两两寻找压缩函数碰撞构造完全二叉树，汇合至单一承诺根摘要 $H_{\text{root}}$（理论离线代价 $O(2^{(n+k)/2})$）。在线阶段对任意新目标前缀仅需 $O(2^{n-k})$ 尝试即可链接到任一叶子，顺树走至 $H_{\text{root}}$。
- **实证全验证**：调用 `advanced_primitives.build_diamond_structure(hash_bits=12, leaf_log2=4)` 在截断 12-bit SHA-256 上完整构建 16 叶子 4 层钻石树（1914 次压缩评估，根摘要 `0xd7c`），逐条独立验证全部 **16/16** 叶子路径，并现场完成对新前缀消息的在线 herding（91 次评估命中 4 号叶子，5 块消息精确哈希至 `0xd7c`）。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`0.004s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper doi-10-1007-s00145-015-9206-4`
- **hash_bits**：`12`
- **num_leaves**：`16`
- **root_digest_hex**：`0xd7c`
- **build_compress_evals**：`1914`
- **link_compress_evals**：`91`
- **verified_leaf_paths**：`16`
- **herding_verified**：`True`

## 4. 易错陷阱与方法边界
- 评估第二原像/Herding 复杂度时必须同时列出离线建树成本 $O(2^{(n+k)/2})$ 与在线链接成本 $O(2^{n-k})$，不可只报在线阶段。
- 真实 Merkle–Damgård 还需配合可扩展消息（expandable message）满足 MD-strengthening 末块消息长度填充。

## 5. 复现入口与关联文件
- Agent 工具：`run_advanced_primitive`、`reproduce_paper`
- 命令行：`symagent repro-paper doi-10-1007-s00145-015-9206-4 --json`
- [advanced_primitives.py](file:///d:/毕设相关/symagent/src/symagent/analysis/advanced_primitives.py)
- [paper_repro_suite.py](file:///d:/毕设相关/symagent/src/symagent/analysis/paper_repro_suite.py)
