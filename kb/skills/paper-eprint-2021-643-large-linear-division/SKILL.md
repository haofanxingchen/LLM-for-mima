---
name: paper-eprint-2021-643-large-linear-division
description: "Paper reproduction playbook for On MILP-Based Automatic Search for Bit-Based Division Property for Ciphers with (Large) Linear Layers (2021, eprint-2021-643): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, division-property, integral, LED, PRINCE, COPY-XOR, CP-SAT, eprint-2021-643]
---

# 论文复现指南：大线性层密码（LED/PRINCE）的 COPY+XOR 比特级可分性证明（2021）

## 1. 论文信息与边界声明
- **论文**：Muhammad ElSheikh, Amr M. Youssef, *"On MILP-Based Automatic Search for Bit-Based Division Property for Ciphers with (Large) Linear Layers"*（ACISP 2021 / ePrint 2021/643, 2021；分类 `1.1-E`；库内 slug `eprint-2021-643`）。
- **原始链接**：https://eprint.iacr.org/2021/643
- **严格边界**：用广义 GF(2) COPY+XOR 比特可分性 CP-SAT 模型证明非置换大线性层密码 LED 与 PRINCE 2 轮全部 64/64 平衡比特；不含大型 128-bit 置换 MILP 压缩。

## 2. 核心方法与建模要点
- **大线性层建模挑战**：LED 采用 $\text{GF}(2^4)$ MDS 矩阵、PRINCE 采用 16×16 稀疏二进制块矩阵，每输出比特依赖多达 3–9 个输入比特。将其拆解为标准 `COPY` 分裂与 `XOR` 汇合布尔关系后，可由 CP-SAT 精确判定任意输出比特的单位向量可达性。
- **复现结果**：调用广义 `division.search_for` 在 60 活跃输入比特、2 轮配置下，CP-SAT 严格证明 LED 与 PRINCE 全部 **64/64** 输出比特均平衡（状态 `optimal`）。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`46.858s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2021-643`
- **led_2r_balanced_bits**：`64`
- **led_2r_status**：`optimal`
- **prince_2r_balanced_bits**：`64`
- **prince_2r_status**：`optimal`

## 4. 易错陷阱与方法边界
- 大线性层直接逐比特展开后辅助拷贝变量数随矩阵汉明重量线性增长，高轮数需使用可逆子矩阵分解或紧凑线性约束压缩。
- 务必先校验线性层 GF(2) 满秩性（`rank=64`），避免矩阵录错产生伪平衡位。

## 5. 复现入口与关联文件
- Agent 工具：`search_division_property`、`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2021-643 --json`
- [division.py](file:///d:/毕设相关/symagent/src/symagent/analysis/division.py)
- [spn_ciphers.py](file:///d:/毕设相关/symagent/src/symagent/analysis/spn_ciphers.py)
