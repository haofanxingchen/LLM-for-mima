---
name: paper-crypto2016-auto-mitm-id
description: "Paper reproduction playbook for Automatic Search of Meet-in-the-Middle and Impossible Differential Attacks (2016, doi-10-1007-978-3-662-53008-5-6): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, MITM, impossible-differential, Autoguess, key-bridge, PRESENT, doi-10-1007-978-3-662-53008-5-6]
---

# 论文复现指南：Derbez–Fouque 统一框架：不可能差分与 MITM 密钥桥联合求解（2016）

## 1. 论文信息与边界声明
- **论文**：Patrick Derbez, Pierre-Alain Fouque, *"Automatic Search of Meet-in-the-Middle and Impossible Differential Attacks"*（CRYPTO 2016 / LNCS 9815, 2016；分类 `1.1-G`；库内 slug `doi-10-1007-978-3-662-53008-5-6`）。
- **原始链接**：https://doi.org/10.1007/978-3-662-53008-5_6
- **严格边界**：联合复现 PRESENT 4 轮 CP-SAT 不可能差分与 Autoguess 最小猜测基 MITM 密钥桥求解；不含大型 AES 完整 MITM 截断自由度模型。

## 2. 核心方法与建模要点
- **核心贡献**：Derbez & Fouque（CRYPTO 2016）指出不可能差分（ID）密钥恢复与中间相遇（MITM）攻击共享同一底层推理结构——在区分器两端追踪已知/未知状态传播，并最小化需要猜测的密钥/状态变量数。
- **联合复现**：(1) 用 `impossible.search_single_bit` 证明 PRESENT 4 轮单比特不可能差分；(2) 用 `autoguess.solve_guess_and_determine` 对 3 轮密钥桥方程组自动求出最小猜测基（大小 2：`['x0', 'y0']`），并经独立前向传播器验证全部目标变量被完整推出。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`0.604s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper doi-10-1007-978-3-662-53008-5-6`
- **present_4r_id_found**：`True`
- **present_4r_id_input**：`0002000000000000`
- **present_4r_id_output**：`0020000000000000`
- **autoguess_min_basis_size**：`2`
- **autoguess_basis**：`['x0', 'y0']`
- **autoguess_verified**：`True`

## 4. 易错陷阱与方法边界
- 将不可能差分区分器外扩密钥恢复时，若未检验两端密钥变量之间的密钥编排关联（key-bridge），往往严重高估时间复杂度。
- Autoguess 推导链路必须检查是否存在非法循环依赖。

## 5. 复现入口与关联文件
- Agent 工具：`check_impossible_differential`、`solve_guess_and_determine`、`reproduce_paper`
- 命令行：`symagent repro-paper doi-10-1007-978-3-662-53008-5-6 --json`
- [impossible.py](file:///d:/毕设相关/symagent/src/symagent/analysis/impossible.py)
- [autoguess.py](file:///d:/毕设相关/symagent/src/symagent/analysis/autoguess.py)
