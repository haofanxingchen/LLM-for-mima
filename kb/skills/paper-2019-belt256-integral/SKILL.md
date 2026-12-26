---
name: paper-2019-belt256-integral
description: "Paper reproduction playbook for Integral Attacks on Round-Reduced Bel-T-256 (2019, doi-10-1007-978-3-030-10970-7-4): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, Bel-T, integral, S-box, avalanche, BitTrail, doi-10-1007-978-3-030-10970-7-4]
---

# 论文复现指南：Bel-T-256 8-bit S 盒代数指标、BitTrail 差分与扩散完备性（2019）

## 1. 论文信息与边界声明
- **论文**：Muhammad ElSheikh, Mohamed Tolba, Amr M. Youssef, *"Integral Attacks on Round-Reduced Bel-T-256"*（SAC 2018 / LNCS 11349, 2019；分类 `1.1-E`；库内 slug `doi-10-1007-978-3-030-10970-7-4`）。
- **原始链接**：https://doi.org/10.1007/978-3-030-10970-7_4
- **严格边界**：计算 Bel-T 8-bit S 盒 H 的代数次数/非线性度/DU、验证 1 轮 BitTrail 活跃门与全轮雪崩完备性；不含多轮 Bel-T-256 完整积分区分器。

## 2. 核心方法与建模要点
- **结构分析**：白俄罗斯国家标准分组密码 Bel-T 采用 8-bit 替换表 $H$ 与 ARX 型 GFN 轮函数，积分与高阶差分抗性取决于 S 盒代数次数（最大 7）及轮间位扩散速度。
- **复现计算**：用 FWHT 与 `sbox_profile` 精确测定 Bel-T S 盒 $H$ 的 DU=8、NL=102、max|LAT|=26、代数次数=7；调用 `belt_trail.search(rounds=1)` 验证 1 轮 BitTrail 活跃门数（17）；并用 `avalanche.evaluate_avalanche('belt')` 测定全轮雪崩均值（0.49802）与扩散完备性（1.0）。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`26.334s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper doi-10-1007-978-3-030-10970-7-4`
- **belt_sbox_du**：`8`
- **belt_sbox_nl**：`102`
- **belt_sbox_lat_max**：`26`
- **belt_sbox_degree**：`7`
- **belt_1r_active_bits**：`17`
- **belt_avalanche_mean**：`0.49802`
- **belt_completeness**：`1.0`

## 4. 易错陷阱与方法边界
- Bel-T 字节/字端序遵循白俄标准 STB 34.101.31 小端约定，验证前必须先确认官方测试向量通过。
- 全轮雪崩完备（1.0）仅验证强扩散，不能替代缩减轮积分/可分性证明。

## 5. 复现入口与关联文件
- Agent 工具：`evaluate_avalanche`、`analyze_sbox`、`reproduce_paper`
- 命令行：`symagent repro-paper doi-10-1007-978-3-030-10970-7-4 --json`
- [belt_trail.py](file:///d:/毕设相关/symagent/src/symagent/analysis/belt_trail.py)
- [avalanche.py](file:///d:/毕设相关/symagent/src/symagent/analysis/avalanche.py)
