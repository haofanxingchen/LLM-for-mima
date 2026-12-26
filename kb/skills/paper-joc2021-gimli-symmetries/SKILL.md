---
name: paper-joc2021-gimli-symmetries
description: "Paper reproduction playbook for Internal Symmetries and Linear Properties: Full-permutation Distinguishers and Improved Collisions on Gimli (2021, doi-10-1007-s00145-021-09413-z): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, Gimli, symmetry, collision, permutation, sponge, doi-10-1007-s00145-021-09413-z]
---

# 论文复现指南：Gimli 内部对称性、扩散敏感性与截断碰撞实测（2021）

## 1. 论文信息与边界声明
- **论文**：Antonio Flórez-Gutiérrez, Gaëtan Leurent, María Naya-Plasencia, Léo Perrin, André Schrottenloher, Ferdinand Sibleyras, *"Internal Symmetries and Linear Properties: Full-permutation Distinguishers and Improved Collisions on Gimli"*（Journal of Cryptology, 2021；分类 `1.1-E`；库内 slug `doi-10-1007-s00145-021-09413-z`）。
- **原始链接**：https://doi.org/10.1007/s00145-021-09413-z
- **严格边界**：在真实 Gimli 置换上完成 16-bit 截断生日碰撞与单比特对称性破缺扩散测试；不含全 24 轮零和内部对称性碰撞构造。

## 2. 核心方法与建模要点
- **内部对称性机制**：Gimli 384-bit 置换采用 4 列对称结构，仅每 4 轮向第 0 列注入一次轮常数，导致无常数的中间轮保持强列对称性与慢扩散窗口。
- **复现实验**：(1) 调用 `nextgen_primitives.sponge_truncated_collision_and_zerosum('gimli', trunc_bits=16)` 在真实 Gimli 置换上于 533 次评估内找到并独立验证 16-bit 截断碰撞（`0x0b33`）；(2) 从 4 列全对称初始状态出发翻转单比特破缺对称性，验证全 24 轮后差异汉明重量扩散至 `191/384` bits（接近理想 192）。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`0.063s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper doi-10-1007-s00145-021-09413-z`
- **gimli_16bit_collision_evals**：`533`
- **gimli_16bit_collision_digest**：`0x0b33`
- **gimli_16bit_collision_verified**：`True`
- **gimli_1bit_symmetry_break_hw_bits**：`191`

## 4. 易错陷阱与方法边界
- 利用 Gimli 列对称性构造全置换区分器需精确补偿每 4 轮第 0 列轮常数的差分注入。
- 16-bit 截断生日碰撞用于验证置换接口与碰撞管线，不可混淆为完整 256-bit Gimli-Hash 碰撞。

## 5. 复现入口与关联文件
- Agent 工具：`run_advanced_primitive`、`reproduce_paper`
- 命令行：`symagent repro-paper doi-10-1007-s00145-021-09413-z --json`
- [nextgen_primitives.py](file:///d:/毕设相关/symagent/src/symagent/analysis/nextgen_primitives.py)
- [gimli.py](file:///d:/毕设相关/symagent/src/symagent/ciphers/gimli.py)
