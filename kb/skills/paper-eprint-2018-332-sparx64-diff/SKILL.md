---
name: paper-eprint-2018-332-sparx64-diff
description: "Paper reproduction playbook for Differential Cryptanalysis of Round-Reduced Sparx-64/128 (2018, eprint-2018-332): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SPARX, ARX, long-trail, differential, avalanche, eprint-2018-332]
---

# 论文复现指南：SPARX-64/128 长轨迹 ARX 差分特征与扩散完备性复现（2018）

## 1. 论文信息与边界声明
- **论文**：Ralph Ankele, Eik List, *"Differential Cryptanalysis of Round-Reduced Sparx-64/128"*（ePrint 2018/332, 2018；分类 `1.1-D`；库内 slug `eprint-2018-332`）。
- **原始链接**：https://eprint.iacr.org/2018/332
- **严格边界**：复现 SPARX-64/128 2 步与 3 步 ARX 差分特征独立验证与全轮雪崩完备性（1.0）；不含完整 16 轮 SPARX-64/128 密钥恢复。

## 2. 核心方法与建模要点
- **长轨迹设计哲学**：SPARX 是首个采用长轨迹（Long-Trail）策略证明抗差分/线性界的 ARX 分组密码，以 SPECKEY 32-bit ARX-box 取代传统 S 盒并配合 Feistel 线性混合层 $L$。
- **复现步骤**：调用 `arx_ciphers.search_sparx` 求解并经 Lipmaa–Moriai 独立核验 SPARX-64/128 2 步（`-3.0`）与 3 步（`-11.0`）差分特征，同时用 `avalanche.evaluate_avalanche('sparx')` 验证全轮雪崩均值（`0.49768`）与完备扩散（`1.0`）。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`0.117s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2018-332`
- **sparx_2r_diff_log2**：`-3.0`
- **sparx_3r_diff_log2**：`-11.0`
- **sparx_avalanche_mean**：`0.49768`
- **sparx_completeness**：`1.0`

## 4. 易错陷阱与方法边界
- SPARX 的步（step）由多个 SPECKEY 轮加一次线性混合组成，比较轮数时必须明确标注“轮（rounds）”与“步（steps）”的换算关系。
- ARX-box 内多轮连续模加存在相关性，独立轮概率乘积仅作参考估界。

## 5. 复现入口与关联文件
- Agent 工具：`evaluate_avalanche`、`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2018-332 --json`
- [arx_ciphers.py](file:///d:/毕设相关/symagent/src/symagent/analysis/arx_ciphers.py)
- [avalanche.py](file:///d:/毕设相关/symagent/src/symagent/analysis/avalanche.py)
