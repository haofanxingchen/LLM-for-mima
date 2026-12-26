---
name: paper-eprint-2026-3406-fast-corr-cube
description: "Paper reproduction playbook for Fast Correlation Cube Attacks: Applications to Grain-128 , Grain-128AEAD and Trivium (2026, eprint-2026-3406): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, cube-attack, Trivium, Grain-128, Grain-128AEAD, BLR, stream-cipher, eprint-2026-3406]
---

# 论文复现指南：快速相关立方攻击：Trivium、Grain-128 与 Grain-128AEAD 缩减轮立方恢复（2026）

## 1. 论文信息与边界声明
- **论文**：Haoran Li, Meicheng Liu, Shichang Wang, Willi Meier, Xiaobin Yu, Dongdai Lin, *"Fast Correlation Cube Attacks: Applications to Grain-128 , Grain-128AEAD and Trivium"*（ePrint 2026/3406, 2026；分类 `1.1-F`；库内 slug `eprint-2026-3406`）。
- **原始链接**：https://eprint.iacr.org/2026/3406
- **严格边界**：在缩减轮 Trivium(140r)、Grain-128(32r) 与 Grain-128AEAD(32r) 上完成 2-cube BLR 线性检验与 fresh-key 超多项式精确恢复；不含 800+ 轮快速相关立方攻击。

## 2. 核心方法与建模要点
- **核心流程**：立方攻击（Cube Attack）对初始化轮缩减的流密码/AEAD 对 IV 立方集合 $I$ 求和 $p_I(K) = \bigoplus_{v_I \in \{0,1\}^{|I|}} f(K, v_I)$，再通过 Blum–Luby–Rubinfeld（BLR）线性检验验证超多项式 $p_I(K)$ 是否为线性/常量，并在独立新鲜密钥上逐位核验恢复的表达式。
- **跨算法实测**：调用 `stream_cube.search_cube` 同步在 Trivium（140 轮）、Grain-128（32 轮）与 Grain-128AEAD（32 轮）上执行 2-cube BLR 检验与 8/8 新鲜密钥独立复核。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`1.405s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2026-3406`
- **trivium_140r**：`verified=True`, `cube=[0, 1]`, `superpoly=0`, `fresh_key_matches=8/8`
- **grain128_32r**：`verified=True`, `cube=[0, 1]`, `superpoly=0`, `fresh_key_matches=8/8`
- **grain128aead_32r**：`verified=True`, `cube=[0, 1]`, `superpoly=0`, `fresh_key_matches=8/8`

## 4. 易错陷阱与方法边界
- 常量零超多项式（`superpoly='0'`）属于代数次数上界区分器（零和性质），本身不直接泄露密钥位，必须明确区分于非常量线性超多项式。
- BLR 仅通过少量随机检验仍可能将高次稀疏多项式误判为线性，必须追加独立新鲜密钥复核。

## 5. 复现入口与关联文件
- Agent 工具：`search_cube_attack`、`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2026-3406 --json`
- [stream_cube.py](file:///d:/毕设相关/symagent/src/symagent/analysis/stream_cube.py)
- [paper_repro_suite.py](file:///d:/毕设相关/symagent/src/symagent/analysis/paper_repro_suite.py)
