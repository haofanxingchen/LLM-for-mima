---
name: paper-bellini2025-neural-partial-dec
description: "Paper reproduction playbook for Emanuele Bellini, Rocco Brunelli, David Gérault, Anna Hambitzer, Marco Pedicini (2025, eprint-2025-1443) - Generic Partial Decryption as Feature Engineering for Neural Distinguishers."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, neural-distinguisher, partial-decryption, feature-engineering, PRESENT, eprint-2025-1443]
---

# 论文复现指南：通用部分解密作为神经区分器特征工程（ePrint 2025/1443）

## 1. 论文信息与边界声明
- **论文**：Emanuele Bellini, Rocco Brunelli, David Gérault, Anna Hambitzer, Marco Pedicini, *"Generic Partial Decryption as Feature Engineering for Neural Distinguishers"*（ePrint 2025/1443，2025，库内 slug `eprint-2025-1443`，链接 `https://eprint.iacr.org/2025/1443`）。
- **复现边界**：3-round PRESENT-80 controlled comparison of raw ciphertext diff vs 1-round partial-decryption feature accuracy (2048 fresh-key samples)。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 神经区分器直接输入原始密文对在较高轮数下极易受扩散掩盖而退化为 50% 随机猜测；Bellini 等将**通用部分解密（Generic Partial Decryption）**系统化为自动化特征工程步骤，剥离末轮线性/S 盒扩散，大幅提升区分器准确率与有效轮数。
2. 该方法无需人工针对每个密码设计启发式特征，即可在 SIMON/Simeck/Aradi 上媲美专用方案。

## 3. 平台复现思路与实测结果
- **复现思路**：在 3 轮 PRESENT-80（2048 组 fresh-key 平衡样本：50% 真实差分对 vs 50% 随机对）上做对照实验：原始 3 轮密文特征准确率仅 `53.03%`，经 1 轮部分解密特征工程后准确率跃升至 **`76.81%`**（净提升 **`+23.78%`**）。
- **实测验证结果**（`symagent paper-repro --paper eprint-2025-1443`）：
  - `samples`: `2048`
  - `raw_3r_accuracy`: `0.5303`
  - `partial_decryption_accuracy`: `0.7681`
  - `accuracy_gain`: `0.2378`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- 必须使用 fresh random keys 与 50/50 平衡测试集，并在未见密钥上评估，防止区分器过拟合固定密钥。
- 部分解密在真实密钥恢复场景中需要配合外围末轮子密钥猜测，不能忽略猜测密钥比特带来的时间复杂度代价。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2025-1443
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch2.py`、`src/symagent/ciphers/present.py`
