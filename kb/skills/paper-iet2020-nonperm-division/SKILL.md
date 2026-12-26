---
name: paper-iet2020-nonperm-division
description: "Paper reproduction playbook for MILP-aided bit-based division property for primitives with non-bit-permutation linear layers (2020, doi-10-1049-iet-ifs-2018-5283): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, division-property, integral, COPY-XOR, SKINNY, MIDORI, CP-SAT, doi-10-1049-iet-ifs-2018-5283]
---

# 论文复现指南：非比特置换线性层的广义 COPY+XOR 比特可分性积分证明（2020）

## 1. 论文信息与边界声明
- **论文**：Ling Sun, Wei Wang, Meiqin Wang, *"MILP-aided bit-based division property for primitives with non-bit-permutation linear layers"*（IET Information Security, 2020；分类 `1.1-E`；库内 slug `doi-10-1049-iet-ifs-2018-5283`）。
- **原始链接**：https://doi.org/10.1049/iet-ifs.2018.5283
- **严格边界**：使用广义 GF(2) COPY+XOR 比特可分性 CP-SAT 模型证明非比特置换密码 SKINNY-64 与 MIDORI-64 的 2 轮精确平衡比特；不含 6+ 轮大型 MILP。

## 2. 核心方法与建模要点
- **突破点**：早期比特级可分性（bit-based division property）仅易于编码纯比特置换（PRESENT/GIFT/RECTANGLE）。对含矩阵混合层（MixColumns）的密码，论文将任意 GF(2) 线性变换 $y = M x$ 拆解为逐比特 `COPY` 分裂与 `XOR` 汇合约束，在 MILP/CP-SAT 中无损建模可分性传播。
- **平台验证**：调用广义化后的 `division.search_for` 对 SKINNY-64 与 MIDORI-64（60 活跃输入比特，2 轮）逐一检测全部 64 个输出比特的单位向量可达性，CP-SAT 严格证明两者全部 64/64 输出比特均平衡。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`23.893s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper doi-10-1049-iet-ifs-2018-5283`
- **skinny_2r_balanced_bits**：`64`
- **skinny_2r_status**：`optimal`
- **midori_2r_balanced_bits**：`64`
- **midori_2r_status**：`optimal`

## 4. 易错陷阱与方法边界
- 直接按字/nibble 粒度建模 MixColumns 会丢失比特级取消效应，通常比比特级 COPY+XOR 少 1–2 轮。
- 需用独立小数据集经验积分或低轮全枚举核对 GF(2) 矩阵行/列转置方向无误。

## 5. 复现入口与关联文件
- Agent 工具：`search_division_property`、`reproduce_paper`
- 命令行：`symagent repro-paper doi-10-1049-iet-ifs-2018-5283 --json`
- [division.py](file:///d:/毕设相关/symagent/src/symagent/analysis/division.py)
- [spn_ciphers.py](file:///d:/毕设相关/symagent/src/symagent/analysis/spn_ciphers.py)
