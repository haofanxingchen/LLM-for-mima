---
name: paper-2018-hight-id-biclique
description: "Paper reproduction playbook for Improved impossible differential and biclique cryptanalysis of HIGHT (2018, doi-10-1002-dac-3382): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, HIGHT, biclique, ARX, BitTrail, key-partition, doi-10-1002-dac-3382]
---

# 论文复现指南：HIGHT 缩减轮差分轨迹与全 32 轮 Biclique 密钥划分复杂度核算（2018）

## 1. 论文信息与边界声明
- **论文**：Seyyed Arash Azimi, Siavash Ahmadi, Zahra Ahmadian, Javad Mohajeri, Mohammad Reza Aref, *"Improved impossible differential and biclique cryptanalysis of HIGHT"*（DOI 10.1002/dac.3382, 2018；分类 `1.1-G`；库内 slug `doi-10-1002-dac-3382`）。
- **原始链接**：https://doi.org/10.1002/dac.3382
- **严格边界**：复现 HIGHT 4 轮 BitTrail 活跃门差分验证与 32 轮 Biclique 密钥划分复杂度核算（增益 > 1 bit）；不含全状态具体 biclique 差分路径构造。

## 2. 核心方法与建模要点
- **核心组成**：HIGHT 是 64-bit 分组、128-bit 密钥、32 轮 ARX 广义 Feistel 轻量密码。Biclique 攻击将 $2^{128}$ 密钥空间划分为 $2^{128 - (d_\Delta + d_\nabla)}$ 组，利用最后数轮构造独立 $\Delta/\nabla$ 差分二分图，并通过部分重算压低每组验证开销。
- **复现步骤**：(1) 调用 `arx_trails.hight_search(rounds=4)` 验证 HIGHT 4 轮 BitTrail 活跃门差分路径；(2) 调用 `advanced_primitives.evaluate_biclique_partition` 按 Bogdanov–Khovratovich–Rechberger 精确公式核算 32 轮 HIGHT（4 轮 biclique, $d_\Delta=d_\nabla=8$）总时间复杂度 $2^{126.7635}$（相对穷举增益 `+1.2365` bits）。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`2.733s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper doi-10-1002-dac-3382`
- **hight_4r_active_bits**：`12`
- **hight_4r_trail_verified**：`True`
- **biclique_32r_time_log2**：`126.7635`
- **biclique_32r_gain_bits**：`1.2365`

## 4. 易错陷阱与方法边界
- Biclique 复杂度核算必须把建图 $C_{\text{biclique}}$、预计算 $C_{\text{precomp}}$、重算 $C_{\text{recomp}}$ 与假阳性过滤 $C_{\text{falsepos}}$ 全部加总，缺项会虚增增益。
- Biclique 优势通常仅 1–2 bits，仅属于理论快于穷举，不代表实用破解。

## 5. 复现入口与关联文件
- Agent 工具：`run_advanced_primitive`、`reproduce_paper`
- 命令行：`symagent repro-paper doi-10-1002-dac-3382 --json`
- [arx_trails.py](file:///d:/毕设相关/symagent/src/symagent/analysis/arx_trails.py)
- [advanced_primitives.py](file:///d:/毕设相关/symagent/src/symagent/analysis/advanced_primitives.py)
